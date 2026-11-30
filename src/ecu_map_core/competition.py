"""Optional joint selection of competing packed payload hypotheses.

The optimizer chooses a nonoverlapping preferred list, not verified maps.
Shared or aliased payloads can be legitimate; every alternative stays visible.
"""
import math
import numpy as np

_WIDTH={'uint8':1,'int8':1,'uint16':2,'int16':2,'uint32':4,'int32':4,'float32':4}


def select_indices(starts, ends, scores, *, threshold=.5, mode='interval'):
    """Return preferred indices (ascending input index), with half-open intervals.

    'raw' retains every above-threshold score, 'start' selects the highest
    score per start, and 'interval' maximizes the sum of score-threshold
    over mutually nonoverlapping intervals, using dynamic programming.
    Scores are not probabilities. Equal scores have deterministic tie breaks.
    """
    if mode not in ('raw','start','interval') or not math.isfinite(threshold) or not 0<=threshold<=1:
        raise ValueError('invalid selection options')
    a=np.asarray(starts);z=np.asarray(ends);s=np.asarray(scores,dtype=np.float64)
    if a.ndim!=1 or z.shape!=a.shape or s.shape!=a.shape or len(a)>2_000_000:
        raise ValueError('invalid candidate arrays')
    if not len(a):return np.empty(0,dtype=np.int64)
    if a.dtype.kind not in 'iu' or z.dtype.kind not in 'iu' or np.any(a<0) or np.any(z<=a) or not np.isfinite(s).all() or np.any((s<0)|(s>1)):
        raise ValueError('invalid interval or score')
    ids=np.flatnonzero(s>=threshold)
    if mode=='raw' or not len(ids):return ids
    if mode=='start':
        order=ids[np.lexsort((ids,-s[ids],a[ids]))]
        return np.sort(order[np.r_[True,a[order][1:]!=a[order][:-1]]])
    order=ids[np.lexsort((ids,a[ids],z[ids]))]
    end=z[order];prev=np.searchsorted(end,a[order],side='right')
    utility=np.maximum(s[order]-threshold,0)+1e-12
    dp=np.zeros(len(order)+1);take=np.zeros(len(order),dtype=bool)
    for j in range(len(order)):
        value=dp[prev[j]]+utility[j]
        if value>dp[j]:dp[j+1]=value;take[j]=True
        else:dp[j+1]=dp[j]
    chosen=[];j=len(order)
    while j:
        if take[j-1]:chosen.append(order[j-1]);j=prev[j-1]
        else:j-=1
    return np.sort(np.asarray(chosen,dtype=np.int64))


def select_hybrid_competitors(hybrid, *, threshold=.5, mode='interval'):
    """Re-evaluate scored hybrid rows without changing any input bucket.

    Only packed payload intervals participate. Unscored candidates remain
    unscored. Ranker-incomplete results are rejected, and no reference
    proposals or inferred axis intervals are used in selection.
    """
    if (hybrid.get('backend')!='studio_and_independent_hybrid' or
        hybrid.get('address_kind')!='mapped_addresses' or
        hybrid.get('ranker_used') is not True or hybrid.get('inline_truncated') is not False):
        raise ValueError('complete scored hybrid population required')
    rows=hybrid['candidates']+hybrid['rejected']
    items=[];keys=set()
    for row in rows:
        at=row['address'];shape=row['shape'];kind=row['datatype'];bo=row['byte_order'];score=row['rank_score']
        if (type(at) is not int or at<0 or at>=2**64 or len(shape)!=2 or
            any(type(n) is not int or not 1<=n<=64 for n in shape) or kind not in _WIDTH or
            bo not in ('little','big','not_applicable') or (_WIDTH[kind]==1)!=(bo=='not_applicable') or
            type(score) not in (int,float) or not math.isfinite(score) or not 0<=score<=1):
            raise ValueError('invalid scored hybrid key')
        end=at+math.prod(shape)*_WIDTH[kind]
        if end>=2**64:raise ValueError('interval exceeds supported address range')
        k=(at,*shape,kind,bo)
        if k in keys:raise ValueError('duplicate hybrid key')
        keys.add(k);items.append((k,end,row))
    items.sort(key=lambda i:i[0])
    a=np.array([i[0][0] for i in items],dtype=np.uint64)
    z=np.array([i[1] for i in items],dtype=np.uint64)
    s=np.array([i[2]['rank_score'] for i in items],dtype=np.float64)
    indices=select_indices(a,z,s,threshold=threshold,mode=mode)
    chosen=set(map(int,indices));preferred=[];alternatives=[];below=[]
    for i,(_,_,row) in enumerate(items):
        bucket=preferred if i in chosen else (alternatives if s[i]>=threshold else below)
        bucket.append(dict(row,verified_function=False))
    return {'schema_version':1,'backend':'hybrid_competition_selection',
            'address_kind':'mapped_addresses','image_sha256':hybrid['image_sha256'],
            'mode':mode,'threshold':threshold,'candidates':preferred,
            'competing_alternatives':alternatives,'below_threshold':below,
            'unscored':list(hybrid['unscored']),'verified_function':False,
            'studio_exhaustive':hybrid.get('studio_exhaustive')}
