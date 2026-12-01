"""Portable ranking for pre-fusion code-backed table descriptors."""
from bisect import bisect_right
from collections import Counter
import math
import numpy as np
from .context_transfer import _segments,mapped_digest
from .ranking import candidate_features,unique_training_rows

FEATURE_COUNT=74
_INTEGER_TYPES={'uint8','int8','uint16','int16','uint32','int32'}


def _slog(v):
    return math.copysign(math.log1p(abs(v)),v)


def _axis_features(axis):
    if axis is None:return [0.]*8
    try:
        count=axis['count'];width=axis['width'];s=axis['numeric_summary']
        values=(s['first'],s['last'],s['span'],s['zero_step_fraction'],
                s['nondecreasing_fraction'],s['step_regularity'])
    except (KeyError,TypeError):
        raise ValueError('missing axis summary')
    if (type(count) is not int or not 1<=count<=1024 or type(width) is not int or
            width not in (1,2,4) or any(type(v) not in (int,float) or not math.isfinite(v) for v in values)):
        raise ValueError('invalid axis summary')
    first,last,span,zero,up,regular=map(float,values)
    if span<0 or not 0<=zero<=1 or not 0<=up<=1 or not 0<=regular<=1:
        raise ValueError('invalid axis statistics')
    return [math.log1p(count),width,_slog(first),_slog(last),math.log1p(abs(span)),
            zero,up,regular]


def code_candidate_features(segments,descriptor_result):
    """Return descriptor rows and 74 numeric features without names/references.

    The first 38 columns are ordinary payload/local-context features. The
    remainder summarize code provenance, call reuse and already-parsed axes.
    Absolute addresses and routine IDs are used only to compute local counts;
    they are not emitted as numeric model features.
    """
    original=_segments(segments);digest=mapped_digest(original)
    if (not isinstance(descriptor_result,dict) or
        descriptor_result.get('backend')!='studio_code_descriptors' or
        descriptor_result.get('address_kind')!='mapped_addresses' or
        descriptor_result.get('image_sha256')!=digest):
        raise ValueError('descriptor image mismatch')
    rows=descriptor_result.get('candidates')
    if not isinstance(rows,list) or len(rows)>100000:
        raise ValueError('invalid descriptor population')
    rows=sorted(rows,key=lambda r:(r.get('address',-1),tuple(r.get('shape',())),
                                   r.get('datatype',''),r.get('byte_order','')))
    bases=[a for a,_ in original];seen=set();by_segment=[[] for _ in original]
    for i,r in enumerate(rows):
        try:
            at=r['address'];ny,nx=r['shape'];kind=r['datatype'];bo=r['byte_order']
        except (KeyError,TypeError,ValueError):
            raise ValueError('invalid descriptor row')
        key=(at,ny,nx,kind,bo)
        if (key in seen or any(type(v) is not int for v in (at,ny,nx)) or
                not 1<=ny<=64 or not 2<=nx<=64 or kind not in _INTEGER_TYPES or
                bo not in ('little','big','not_applicable')):
            raise ValueError('invalid or duplicate descriptor key')
        width=1 if kind.endswith('8') else 2 if kind.endswith('16') else 4
        if (width==1)!=(bo=='not_applicable'):raise ValueError('invalid descriptor byte order')
        j=bisect_right(bases,at)-1
        if j<0 or at+ny*nx*width>original[j][0]+len(original[j][1]):
            raise ValueError('descriptor outside mapped bytes')
        seen.add(key);by_segment[j].append((i,(at-original[j][0],ny,nx,kind,bo)))
    payload=np.empty((len(rows),38),np.float32)
    for j,items in enumerate(by_segment):
        if not items:continue
        indexes=[i for i,_ in items];local=[k for _,k in items]
        ordered,x=candidate_features(original[j][1],local)
        lookup={k:v for k,v in zip(ordered,x)}
        for i,k in items:payload[i]=lookup[k]
    routine=Counter(r.get('routine_group_id') for r in rows)
    address=Counter(r['address'] for r in rows)
    extra=[]
    for r in rows:
        ny,nx=r['shape'];kind=r['datatype'];axes=r.get('axes')
        if not isinstance(axes,list) or len(axes) not in (1,2):
            raise ValueError('invalid descriptor axes')
        calls=r.get('call_sites')
        group=r.get('routine_group_id')
        curve=r.get('curve_mode','')
        state=r.get('axis_state','')
        scope=r.get('pre_scope','')
        if (not isinstance(calls,list) or len(calls)>100000 or
                type(r.get('record')) is not bool or type(r.get('prelookup')) is not bool or
                type(r.get('pointer_descriptor')) is not bool or
                type(r.get('routine_cell_width_known')) is not bool or
                type(r.get('routine_cell_signed_known')) is not bool or
                not isinstance(state,str) or not isinstance(scope,str) or not isinstance(curve,str)):
            raise ValueError('invalid descriptor metadata')
        values=[math.log1p(ny),math.log1p(nx),math.log1p(ny*nx),
                float(kind.startswith('int')),float(kind.startswith('uint')),
                math.log1p(len(calls)),float(r['record']),float(r['prelookup']),
                float(r['pointer_descriptor']),float(len(axes)==2),
                float(r['routine_cell_width_known']),float(r['routine_cell_signed_known']),
                float(bool(state)),float('plateau' in state),float('blank' in state),
                float(scope=='function'),float(curve=='exact'),float(curve=='routine'),
                math.log1p(routine[group]),math.log1p(address[r['address']])]
        values+=_axis_features(axes[0])
        values+=_axis_features(axes[1] if len(axes)==2 else None)
        extra.append(values)
    x=np.column_stack((payload,np.asarray(extra,dtype=np.float32))).astype(np.float32)
    if x.shape!=(len(rows),FEATURE_COUNT) or not np.isfinite(x).all():
        raise ValueError('invalid code feature matrix')
    return rows,x


def _validate(model):
    if (not isinstance(model,dict) or model.get('schema_version')!=1 or
            model.get('backend')!='code_extra_trees' or model.get('feature_count')!=FEATURE_COUNT):
        raise ValueError('unsupported code model schema')
    trees=model.get('trees')
    if not isinstance(trees,list) or not 1<=len(trees)<=512:
        raise ValueError('invalid code model tree count')
    for tree in trees:
        if not isinstance(tree,list) or not 1<=len(tree)<=4095:
            raise ValueError('invalid code tree size')
        for i,node in enumerate(tree):
            if not isinstance(node,list) or len(node)!=6:
                raise ValueError('invalid code tree node')
            feature,threshold,left,right,probability,leaf=node
            if (type(feature) is not int or not 0<=feature<FEATURE_COUNT or
                type(left) is not int or type(right) is not int or type(leaf) is not bool or
                type(threshold) not in (int,float) or not math.isfinite(threshold) or
                type(probability) not in (int,float) or not math.isfinite(probability) or
                not 0<=probability<=1):
                raise ValueError('invalid code tree values')
            if not leaf and not (i<left<len(tree) and i<right<len(tree)):
                raise ValueError('invalid code tree edges')
    return trees


def score_code_features(x,model):
    """Average bounded leaf probabilities from a numeric-only Extra Trees export."""
    trees=_validate(model);x=np.asarray(x,dtype=np.float32)
    if x.ndim!=2 or x.shape[1]!=FEATURE_COUNT or len(x)>100000 or not np.isfinite(x).all():
        raise ValueError('invalid code feature matrix')
    out=np.zeros(len(x),np.float64)
    for tree in trees:
        for start in range(0,len(x),8192):
            batch=x[start:start+8192];idx=np.zeros(len(batch),np.int32)
            for _ in range(len(tree)):
                active=np.fromiter((not tree[j][5] for j in idx),dtype=bool,count=len(idx))
                if not active.any():break
                ii=np.flatnonzero(active)
                for q in ii:
                    feature,threshold,left,right,_,_=tree[idx[q]]
                    idx[q]=left if batch[q,feature]<=threshold else right
            else:
                raise ValueError('nonterminating code tree')
            out[start:start+len(batch)]+=np.fromiter((tree[j][4] for j in idx),dtype=float,count=len(idx))
    return out/len(trees)


def fit_code_ranker(x,y,*,n_estimators=240):
    """Train locally; output numeric private parameters, never firmware or labels."""
    from sklearn.ensemble import ExtraTreesClassifier
    if type(n_estimators) is not int or not 50<=n_estimators<=512:
        raise ValueError('invalid tree count')
    x,y=unique_training_rows(x,y,feature_count=FEATURE_COUNT)
    if min(int(y.sum()),int((~y).sum()))<10:
        raise ValueError('insufficient distinct code examples')
    m=ExtraTreesClassifier(n_estimators=n_estimators,min_samples_leaf=3,
                           class_weight='balanced',n_jobs=1,random_state=0,max_features=.8)
    m.fit(x,y);trees=[]
    for estimator in m.estimators_:
        t=estimator.tree_;nodes=[]
        if t.node_count>4095:raise ValueError('code tree exceeds portable node limit')
        for i in range(t.node_count):
            leaf=t.children_left[i]<0
            values=t.value[i][0];total=float(values.sum())
            probability=float(values[1]/total) if total else 0.0
            nodes.append([int(t.feature[i]) if not leaf else 0,
                          float(t.threshold[i]) if not leaf else 0.0,
                          int(t.children_left[i]) if not leaf else 0,
                          int(t.children_right[i]) if not leaf else 0,
                          probability,bool(leaf)])
        trees.append(nodes)
    model={'schema_version':1,'backend':'code_extra_trees','feature_count':FEATURE_COUNT,
           'tree_count':len(trees),'min_samples_leaf':3,'max_features':.8,'trees':trees}
    check=x[::max(1,len(x)//3000)]
    if not np.allclose(score_code_features(check,model),m.predict_proba(check)[:,1],
                       atol=1e-12,rtol=0):
        raise ValueError('portable code model parity check failed')
    return model


def rank_code_descriptors(segments,descriptor_result,model,*,threshold=.5,hybrid=None):
    """Rank code evidence separately and annotate overlap with blind hybrid results."""
    if type(threshold) not in (int,float) or not math.isfinite(threshold) or not 0<=threshold<=1:
        raise ValueError('invalid code rank threshold')
    original=_segments(segments);digest=mapped_digest(original)
    rows,x=code_candidate_features(original,descriptor_result);scores=score_code_features(x,model)
    known={}
    if hybrid is not None:
        if (hybrid.get('backend')!='studio_and_independent_hybrid' or
                hybrid.get('address_kind')!='mapped_addresses' or
                hybrid.get('image_sha256')!=digest):
            raise ValueError('hybrid image mismatch')
        for bucket in ('candidates','rejected','unscored'):
            for r in hybrid[bucket]:
                key=(r['address'],tuple(r['shape']),r['datatype'],r['byte_order'])
                if key in known and known[key]!=bucket:raise ValueError('conflicting hybrid status')
                known[key]=bucket
    accepted=[];rejected=[]
    for row,score in zip(rows,scores):
        key=(row['address'],tuple(row['shape']),row['datatype'],row['byte_order'])
        item=dict(row,code_rank_score=float(score),
                  blind_status=known.get(key,'not_detected') if hybrid is not None else 'not_compared',
                  verified_function=False,verified_axes=False)
        (accepted if score>=threshold else rejected).append(item)
    return {'schema_version':1,'backend':'ranked_code_descriptors','address_kind':'mapped_addresses',
            'image_sha256':digest,'threshold':float(threshold),'candidates':accepted,
            'rejected':rejected,'new_candidates':[r for r in accepted if r['blind_status']=='not_detected'],
            'verified_function':False,'verified_axes':False}


def recognize_code_ranked(segments,model,*,threshold=.5,hybrid=None,
                          preserve_address_gaps=False,max_candidates=100000):
    from .code_descriptors import recognize_code_descriptors
    raw=recognize_code_descriptors(segments,preserve_address_gaps=preserve_address_gaps,
                                   max_candidates=max_candidates)
    return rank_code_descriptors(segments,raw,model,threshold=threshold,hybrid=hybrid)
