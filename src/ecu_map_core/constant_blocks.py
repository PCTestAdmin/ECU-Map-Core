"""Headerless constant storage hypotheses; dimensions and semantics unresolved."""
import numpy as np
from hashlib import sha256
import math

FEATURE_COUNT = 32


def shape_options(n):
    if type(n) is not int or not 4 <= n <= 1024:
        raise ValueError('invalid cell count')
    return ([(1,n)] if n<=32 else [])+[(r,n//r) for r in range(2,33) if n%r==0 and 2<=n//r<=32]


def scan_constant_blocks(data, *, max_candidates=200000):
    """Return complete bounded storage inventory and aligned numeric features.

    Keys: (file offset, cell count, cell width). Only maximal runs with
    observed transitions at both ends qualify. Unaligned interpretations
    stay separate; erased all-ones blocks are excluded. All-zero blocks
    remain possible (padding is not automatically a map).
    """
    if not isinstance(data,bytes) or len(data)>16*1024*1024 or type(max_candidates) is not int or not 1<=max_candidates<=200000:
        raise ValueError('invalid scan configuration')
    byte=np.frombuffer(data,np.uint8)
    keys=[]; matrices=[]; runs_examined=0;truncated=False
    allowed=np.array([False]*4+[bool(shape_options(n)) for n in range(4,1025)])
    for w in (1,2,4):
        for align in range(w):
            count=(len(data)-align)//w
            if count<3:continue
            x=np.frombuffer(data,dtype=f'<u{w}',offset=align,count=count)
            xb=x.byteswap() if w>1 else x
            edges=np.r_[0,np.flatnonzero(x[1:]!=x[:-1])+1,count]
            lengths=np.diff(edges); runs_examined+=len(lengths)
            ids=np.flatnonzero((lengths>=4)&(lengths<=1024))
            ids=ids[(ids>0)&(ids<len(lengths)-1)]
            ids=ids[allowed[lengths[ids]]&(x[edges[ids]]!=2**(8*w)-1)]
            remaining=max_candidates-len(keys)
            if len(ids)>remaining:ids=ids[:remaining];truncated=True
            for start in range(0,len(ids),8192):
                i=ids[start:start+8192];p=edges[i];n=lengths[i];at=align+p*w;end=at+n*w
                v=x[p].astype(float);vb=xb[p].astype(float)
                b=byte[at[:,None]+np.arange(w)].astype(float)
                pre=byte[np.clip(at[:,None]+np.arange(-32,0),0,len(data)-1)].astype(float)
                post=byte[np.clip(end[:,None]+np.arange(32),0,len(data)-1)].astype(float)
                def stats(z):return [z.mean(1)/255,z.std(1)/255,(z==0).mean(1),(z==255).mean(1),np.abs(np.diff(z,axis=1)).mean(1)/255]
                def diff(a,b):return np.log1p(np.abs(a.astype(float)-b))
                # 32 features: dimensions, width, alignment, repeated-cell
                # bytes, local context, edge contrasts, neighbouring runs,
                # shape ambiguity and local pattern prevalence. No address.
                f=np.column_stack([np.log1p(n),*[np.full(len(i),w==q) for q in (1,2,4)],at%2,at%4,at%8,
                    b.mean(1)/255,b.std(1)/255,(b==0).mean(1),(b==255).mean(1),
                    (1+(np.diff(np.sort(b,axis=1),axis=1)!=0).sum(1))/w,
                    np.log1p(v),np.log1p(vb),*stats(pre),*stats(post),
                    diff(x[p-1],v),diff(x[p+n],v),diff(xb[p-1],vb),diff(xb[p+n],vb),
                    np.log1p(lengths[i-1]),np.log1p(lengths[i+1]),
                    np.log1p([len(shape_options(int(q))) for q in n]),
                    (np.concatenate((pre,post),axis=1)==b[:,0,None]).mean(1)]).astype(np.float32)
                matrices.append(f);keys.extend((int(a),int(c),w) for a,c in zip(at,n))
            if truncated:break
        if truncated:break
    features=np.concatenate(matrices) if matrices else np.empty((0,FEATURE_COUNT),np.float32)
    return keys,features,{'truncated':truncated,'runs_examined':runs_examined,'block_count':len(keys)}


def recognize_constant_blocks(data,model=None,*,threshold=.5,max_candidates=200000):
    """Score storage intervals, not individual typed geometry alternatives."""
    if not math.isfinite(threshold) or not 0<=threshold<=1:raise ValueError('invalid threshold')
    keys,x,diag=scan_constant_blocks(data,max_candidates=max_candidates)
    if model is not None:
        if model.get('schema_version')!=4 or model.get('feature_count')!=FEATURE_COUNT:
            raise ValueError('constant-block model required')
        if diag['truncated']:raise ValueError('incomplete constant-block scan')
        from .ranking import score_features
        scores=score_features(x,model)
    else:scores=[None]*len(keys)
    accepted=[];rejected=[]
    for (at,n,w),s in zip(keys,scores):
        row={'data_offset':at,'end_offset':at+n*w,'cell_count':n,'cell_width':w,
             'shape_hypotheses':[list(a) for a in shape_options(n)],
             'datatype_hypotheses':{1:['uint8','int8'],2:['uint16','int16'],4:['uint32','int32']}[w],
             'byte_order_hypotheses':['not_applicable'] if w==1 else ['little','big'],
             'rank_score':None if s is None else float(s),'status':'constant_storage_hypothesis',
             'verified_function':False,'verified_shape':False}
        (accepted if s is None or s>=threshold else rejected).append(row)
    return {'schema_version':1,'backend':'constant_block_inventory','firmware_sha256':sha256(data).hexdigest(),
            'address_kind':'file_offset_bytes','candidates':accepted,'rejected':rejected,
            'threshold':threshold if model is not None else None,'diagnostics':diag,'verified_function':False}


def constant_block_evidence(segments, hybrid, model=None, *, threshold=.5,max_candidates=200000):
    """Attach separate interval evidence without changing hybrid selections."""
    from .context_transfer import _segments,mapped_digest,_WIDTH
    original=_segments(segments)
    if (hybrid.get('backend')!='studio_and_independent_hybrid' or
        hybrid.get('address_kind')!='mapped_addresses' or
        hybrid.get('image_sha256')!=mapped_digest(original)):
        raise ValueError('hybrid image mismatch')
    reports=[];accepted=[];rejected=[]
    for base,data in original:
        result=recognize_constant_blocks(data,model,threshold=threshold,max_candidates=max_candidates)
        reports.append({'base_address':base,**result['diagnostics']})
        for bucket,dest in [('candidates',accepted),('rejected',rejected)]:
            dest.extend(dict(r,address=base+r['data_offset'],end_address=base+r['end_offset'],segment_base=base)
                        for r in result[bucket])
    def key(r):return r['address'],r['cell_count'],r['cell_width']
    index={key(r):r for r in accepted}
    for r in accepted:r['hybrid_interval_counts']={b:0 for b in ('candidates','rejected','unscored')}
    for bucket in ('candidates','rejected','unscored'):
        for row in hybrid[bucket]:
            k=(row['address'],math.prod(row['shape']),_WIDTH[row['datatype']])
            if k in index:index[k]['hybrid_interval_counts'][bucket]+=1
    for r in accepted:r['new_storage_hypothesis']=not any(r['hybrid_interval_counts'].values())
    return {'schema_version':1,'backend':'constant_block_evidence','address_kind':'mapped_addresses',
            'image_sha256':hybrid['image_sha256'],'candidates':accepted,'rejected':rejected,
            'segment_reports':reports,'truncated':any(r['truncated'] for r in reports),
            'threshold':threshold if model is not None else None,
            'verified_function':False,'verified_shape':False}
