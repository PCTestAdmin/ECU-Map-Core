"""Portable candidate ranking from numeric payload and local context features.

Training labels are reference matches / nonmatches, not verified map/nonmap
classes. No model or private examples are bundled. NumPy for inference,
scikit-learn only for optional local training.
"""
import math
import numpy as np

_DT={'uint8':'u1','int8':'i1','uint16':'u2','int16':'i2','uint32':'u4','int32':'i4','float32':'f4'}
FEATURE_COUNT=38


def candidate_features(data,keys):
    """Return sorted unique typed keys and 38 finite numeric features.

    Keys use (offset, rows, columns, datatype, byte_order). Alignment
    modulo 2/4 is included, but never absolute addresses or names.
    Context at segment edges is replicated, not read outside the image.
    """
    if not isinstance(data,bytes) or len(data)>128*1024*1024:
        raise ValueError("invalid image")
    keys=sorted(set(keys))
    if len(keys)>1000000:
        raise ValueError("candidate limit exceeded")
    out=np.zeros((len(keys),FEATURE_COUNT),dtype=np.float32)
    groups={}
    for i,(at,ny,nx,kind,bo) in enumerate(keys):
        if kind not in _DT or bo not in ("little","big","not_applicable") or any(type(v) is not int for v in (at,ny,nx)) or not 1<=ny<=64 or not 2<=nx<=64:
            raise ValueError("invalid candidate key")
        w=np.dtype(_DT[kind]).itemsize
        if (w==1)!=(bo=="not_applicable") or not 0<=at<=len(data)-w*nx*ny:
            raise ValueError("invalid candidate storage")
        groups.setdefault((ny,nx,kind,bo),[]).append((i,at))
    b=np.frombuffer(data,np.uint8)
    for (ny,nx,kind,bo),items in groups.items():
        dt=np.dtype(('>' if bo=='big' else '<')+_DT[kind]);w=dt.itemsize;n=ny*nx
        v=np.ndarray((len(data)-w+1,),dtype=dt,buffer=data,strides=(1,))
        batch=max(1,65536//n)
        for j in range(0,len(items),batch):
            ix,at=np.array(items[j:j+batch],dtype=np.int64).T
            x=v[at[:,None]+np.arange(n)*w].astype(np.float64)
            if not np.isfinite(x).all():
                raise ValueError("nonfinite candidate")
            lo=x.min(1);hi=x.max(1);span=hi-lo
            z=(x-lo[:,None])/np.maximum(span,1e-30)[:,None]
            d=np.diff(z,axis=1);mat=z.reshape(-1,ny,nx)
            h=np.abs(np.diff(mat,axis=2)).mean((1,2))
            vert=np.abs(np.diff(mat,axis=1)).mean((1,2)) if ny>1 else np.zeros(len(ix))
            seam=np.abs(mat[:,1:,0]-mat[:,:-1,-1]).mean(1) if ny>1 else np.zeros(len(ix))
            raw=np.sort(x,axis=1);uniq=(1+(np.diff(raw,axis=1)!=0).sum(1))/n
            def slog(q):return np.sign(q)*np.log1p(np.abs(q))
            pre=b[np.clip(at[:,None]+np.arange(-16,0),0,len(b)-1)].astype(float)
            post=b[np.clip(at[:,None]+n*w+np.arange(16),0,len(b)-1)].astype(float)
            out[ix]=np.column_stack([np.full(len(ix),np.log1p(nx)),np.full(len(ix),np.log1p(ny)),
                np.full(len(ix),w),np.full(len(ix),bo=='big'),*[np.full(len(ix),kind==k) for k in _DT],
                slog(lo),slog(hi),np.log1p(span),z.mean(1),z.std(1),np.abs(d).mean(1),np.abs(d).max(1),
                (d==0).mean(1),(d>=0).mean(1),(d<=0).mean(1),uniq,(x==0).mean(1),h,vert,seam,at%2,at%4,
                pre.mean(1)/255,pre.std(1)/255,post.mean(1)/255,post.std(1)/255,(pre==0).mean(1),
                (post==0).mean(1),(pre==255).mean(1),(post==255).mean(1),
                np.abs(np.diff(pre,axis=1)).mean(1)/255,np.abs(np.diff(post,axis=1)).mean(1)/255])
    if not np.isfinite(out).all():
        raise ValueError("nonfinite features")
    return keys,out



def context_features(keys, features):
    """Append eight local candidate-competition features to the base 38.

    Use the complete, sorted, unique candidate population of one segment.
    These features depend on the discovery configuration and are not
    absolute addresses, definitions or labels.
    """
    features=_matrix(features,FEATURE_COUNT)
    n=len(keys)
    if len(features)!=n or list(keys)!=sorted(set(keys)):
        raise ValueError("context requires sorted unique aligned keys")
    if n==0:return np.empty((0,46),dtype=np.float32)
    starts=np.array([k[0] for k in keys],dtype=np.int64)
    size=np.array([k[1]*k[2]*np.dtype(_DT[k[3]]).itemsize for k in keys],dtype=np.int64)
    ends=starts+size
    sorted_ends=np.sort(ends)
    left=np.searchsorted(starts,starts,'left');right=np.searchsorted(starts,starts,'right')
    endlo=np.searchsorted(sorted_ends,ends,'left');endhi=np.searchsorted(sorted_ends,ends,'right')
    near=np.searchsorted(starts,starts+32,'right')-np.searchsorted(starts,starts-32,'left')
    nearend=np.searchsorted(starts,ends+32,'right')-np.searchsorted(starts,ends-32,'left')
    inside=np.searchsorted(starts,ends,'left')-left
    prevends=np.searchsorted(sorted_ends,starts,'right')
    overlap=right-prevends
    prevgap=starts-sorted_ends[np.maximum(prevends-1,0)];prevgap=np.where(prevends>0,prevgap,4096)
    nextstart=np.searchsorted(starts,ends,'left');nextgap=starts[np.minimum(nextstart,n-1)]-ends;nextgap=np.where(nextstart<n,nextgap,4096)
    extra=np.column_stack([right-left,endhi-endlo,near,nearend,inside,overlap,np.minimum(prevgap,4096),np.minimum(nextgap,4096)])
    return np.column_stack([features,np.log1p(np.maximum(extra,0)).astype(np.float32)])


def _matrix(x,feature_count=FEATURE_COUNT):
    x=np.asarray(x,dtype=np.float32)
    if x.ndim!=2 or x.shape[1]!=feature_count or len(x)>2000000 or not np.isfinite(x).all():
        raise ValueError("invalid feature matrix")
    return x


def unique_training_rows(x,y,*,feature_count=FEATURE_COUNT):
    """Remove exact duplicate feature vectors and drop conflicting labels."""
    x=_matrix(x,feature_count);y=np.asarray(y)
    if y.shape!=(len(x),) or not np.isin(y,[0,1]).all():
        raise ValueError("binary reference-match labels required")
    u,inv=np.unique(x,axis=0,return_inverse=True)
    pos=np.bincount(inv,weights=y);n=np.bincount(inv)
    ok=(pos==0)|(pos==n)
    return u[ok],pos[ok]>0


def fit_ranker(x,y,*,expanded=False,context=False,hybrid=False,constant_blocks=False,record_context=False,max_nonmatches=160000):
    """Train locally on generated candidate keys matched to reviewed truth.

    Output contains private learned parameters. Never commit it.
    Weighting improves rare-match ranking; the result is not a probability.
    """
    from sklearn.ensemble import HistGradientBoostingClassifier
    if sum(bool(v) for v in (hybrid,context,constant_blocks,record_context))>1:
        raise ValueError('choose one feature schema')
    feature_count=60 if record_context else (32 if constant_blocks else (48 if hybrid else (46 if context else FEATURE_COUNT)))
    x,y=unique_training_rows(x,y,feature_count=feature_count)
    if min(int(y.sum()),int((~y).sum()))<10:
        raise ValueError("insufficient distinct examples of both labels")
    if type(max_nonmatches) is not int or not 10<=max_nonmatches<=1000000:
        raise ValueError("invalid training sample budget")
    if expanded or context or hybrid or constant_blocks or record_context:
        neg=np.flatnonzero(~y);pos=np.flatnonzero(y)
        keep=neg if len(neg)<=max_nonmatches else np.random.default_rng(0).choice(neg,max_nonmatches,replace=False)
        idx=np.sort(np.concatenate((pos,keep)))
        weights=np.where(y[idx],5.,len(neg)/len(keep))
        m=HistGradientBoostingClassifier(max_iter=120 if hybrid or constant_blocks or record_context else 180,max_leaf_nodes=63,min_samples_leaf=12,
                    l2_regularization=1,random_state=0,early_stopping=False)
        m.fit(x[idx],y[idx],sample_weight=weights)
    else:
        m=HistGradientBoostingClassifier(max_iter=150,max_leaf_nodes=31,min_samples_leaf=15,
                    l2_regularization=1,random_state=0,early_stopping=False)
        m.fit(x,y,sample_weight=np.where(y,5.,1.))
    # Numeric-only export. Private sklearn structure checked against actual
    # predict_proba before returning; no pickled executable objects.
    trees=[]
    for stage in m._predictors:
        if len(stage)!=1 or any(stage[0].nodes['is_categorical']):
            raise ValueError("unsupported trained tree")
        trees.append([[int(n['feature_idx']),float(n['num_threshold']),int(n['left']),
                       int(n['right']),float(n['value']),bool(n['is_leaf'])] for n in stage[0].nodes])
    model={"schema_version":5 if record_context else (4 if constant_blocks else (3 if hybrid else (2 if context else 1))),"feature_count":feature_count,
           "base":float(m._baseline_prediction[0,0]),"trees":trees}
    check=x[::max(1,len(x)//3000)]
    if not np.allclose(score_features(check,model),m.predict_proba(check)[:,1],atol=1e-10,rtol=0):
        raise ValueError("portable model failed parity check")
    return model


def _validate(model):
    if not isinstance(model,dict) or (model.get("schema_version"),model.get("feature_count")) not in ((1,38),(2,46),(3,48),(4,32),(5,60)):
        raise ValueError("unsupported rank model schema")
    feature_count=model["feature_count"]
    base=model.get("base");trees=model.get("trees")
    if type(base) not in (int,float) or not math.isfinite(base) or abs(base)>1e6 or not isinstance(trees,list) or not 1<=len(trees)<=200:
        raise ValueError("invalid model limits")
    arrays=[]
    for tree in trees:
        if not isinstance(tree,list) or not 1<=len(tree)<=127:
            raise ValueError("invalid tree size")
        for i,node in enumerate(tree):
            if not isinstance(node,list) or len(node)!=6:
                raise ValueError("invalid tree node")
            f,t,l,r,v,leaf=node
            if type(f) is not int or not 0<=f<feature_count or type(l) is not int or type(r) is not int or type(leaf) is not bool or any(type(a) not in (int,float) or not math.isfinite(a) for a in (t,v)) or abs(v)>1e6:
                raise ValueError("invalid tree values")
            if not leaf and not (i<l<len(tree) and i<r<len(tree)):
                raise ValueError("invalid tree edges")
        arrays.append(np.asarray(tree,dtype=np.float64))
    return float(base),arrays


def score_features(x,model):
    """Portable bounded numeric inference. Values are uncalibrated scores."""
    base,trees=_validate(model);x=_matrix(x,model['feature_count']);out=np.empty(len(x),dtype=np.float64)
    for start in range(0,len(x),16384):
        batch=x[start:start+16384];z=np.full(len(batch),base,dtype=np.float64)
        for a in trees:
            idx=np.zeros(len(batch),dtype=np.int64)
            for _ in range(len(a)):
                active=np.flatnonzero(a[idx,5]==0)
                if not len(active):break
                n=a[idx[active]]
                idx[active]=np.where(batch[active,n[:,0].astype(int)]<=n[:,1],n[:,2],n[:,3]).astype(int)
            else:raise ValueError("nonterminating tree")
            z+=a[idx,4]
        out[start:start+len(batch)]=1/(1+np.exp(-np.clip(z,-700,700)))
    return out


def rank_candidates(data,keys,model,*,threshold=.5):
    """Keep accepted and rejected keys explicitly; do not infer function names."""
    if not math.isfinite(threshold) or not 0<=threshold<=1:
        raise ValueError("invalid threshold")
    if model.get('schema_version') in (3,4,5):
        raise ValueError('model requires its dedicated population features')
    keys,x=candidate_features(data,keys)
    if model.get('schema_version')==2:x=context_features(keys,x)
    scores=score_features(x,model)
    ranked=sorted(zip(keys,map(float,scores)),key=lambda r:(-r[1],r[0]))
    return {"status":"uncalibrated_reference_match_ranking","threshold":threshold,
            "candidates":[(k,s) for k,s in ranked if s>=threshold],
            "rejected":[(k,s) for k,s in ranked if s<threshold],
            "verified_function":False}


def discover_ranked(data,model,*,threshold=.5,profiles=None,expanded=False,**scan_options):
    """Independent raw-segment discovery followed by optional local ranking."""
    from hashlib import sha256
    from .fast_scan import scan_inline_keys,EXTENDED_PROFILES,broad_profiles
    contextual=model.get('schema_version')==2
    if expanded or contextual:
        scan_options={**{'allow_constant':True,'allow_repeated':True,'allow_descending':True},**scan_options}
    keys,diagnostics=scan_inline_keys(data,profiles=(broad_profiles() if contextual else EXTENDED_PROFILES) if profiles is None else profiles,**scan_options)
    if contextual and diagnostics['truncated']:
        raise ValueError('contextual ranking requires a complete candidate scan')
    result=rank_candidates(data,keys,model,threshold=threshold)
    def row(item):
        (at,ny,nx,kind,bo),score=item
        return {"data_offset":at,"shape":[ny,nx],"datatype":kind,"byte_order":bo,
                "rank_score":score,"label":None,"verified_function":False}
    return dict(result,schema_version=1,firmware_sha256=sha256(data).hexdigest(),
                address_kind="file_offset_bytes",backend="independent_core",independent_core=True,
                candidates=[row(r) for r in result["candidates"]],
                rejected=[row(r) for r in result["rejected"]],
                raw_candidate_count=len(keys),truncated=diagnostics["truncated"],scan=diagnostics)
