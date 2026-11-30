"""Optional non-overlapping primary review list for scored packed payload hypotheses."""
from bisect import bisect_right
import math

_WIDTH={'uint8':1,'int8':1,'uint16':2,'int16':2,'uint32':4,'int32':4,'float32':4}


def select_nonoverlapping(keys,scores,*,threshold=.5,method='weighted'):
    """Return indices of compatible primary hypotheses, not verified maps.

    Weighted mode maximizes the sum of positive log-odds above the
    threshold. Greedy mode gives highest score first priority. Exact ties
    are deterministic; all discarded alternatives must remain reviewable.
    Caller must not assume overlapping real maps are impossible.
    """
    if not math.isfinite(threshold) or not 0<threshold<1 or method not in ('weighted','greedy') or len(keys)!=len(scores) or len(keys)>2000000:
        raise ValueError('invalid conflict selection configuration')
    eligible=[];seen=set()
    def logit(s):
        s=min(1-1e-12,max(1e-12,s));return math.log(s)-math.log1p(-s)
    floor=logit(threshold)
    for i,(k,s) in enumerate(zip(keys,scores)):
        a,ny,nx,kind,order=k
        if (type(a) is not int or type(ny) is not int or type(nx) is not int or a<0 or not 1<=ny<=1024 or not 1<=nx<=1024 or kind not in _WIDTH or order not in ('little','big','not_applicable') or (_WIDTH[kind]==1)!=(order=='not_applicable') or a+ny*nx*_WIDTH[kind]>2**64 or k in seen):raise ValueError('invalid or duplicate typed key')
        seen.add(k)
        if not math.isfinite(s) or not 0<=s<=1:raise ValueError('invalid rank score')
        if s<threshold:continue
        eligible.append((a,a+ny*nx*_WIDTH[kind],float(s),max(1e-12,logit(s)-floor),i))
    if method=='greedy':
        # Coordinate compression + Fenwick trees for overlap queries.
        from bisect import bisect_left
        coords=sorted({v for a,b,*_ in eligible for v in (a,b)})
        n=len(coords);tree=[0]*(n+1);ends=[0]*(n+1)
        def add(t,i):
            i+=1
            while i<=n:t[i]+=1;i+=i&-i
        def count(t,i):
            k=0
            while i>0:k+=t[i];i-=i&-i
            return k
        keep=[]
        for a,b,s,w,i in sorted(eligible,key=lambda v:(-v[2],keys[v[4]])):
            l=bisect_left(coords,a);r=bisect_left(coords,b)
            if count(tree,r)-count(ends,l+1)==0:
                keep.append(i);add(tree,l);add(ends,r)
        return sorted(keep)
    e=sorted(eligible,key=lambda v:(v[1],v[0],keys[v[4]]));ends=[v[1] for v in e]
    dp=[0.0];prev=[];take=[]
    for j,(a,b,s,w,i) in enumerate(e):
        p=bisect_right(ends,a,0,j);v=dp[p]+w
        prev.append(p);take.append(v>dp[-1]);dp.append(max(v,dp[-1]))
    chosen=[];j=len(e)
    while j:
        if take[j-1]:chosen.append(e[j-1][4]);j=prev[j-1]
        else:j-=1
    return sorted(chosen)


def review_hybrid(result,*,threshold=.5,method='weighted'):
    """Produce a separate primary review list; never mutate original results."""
    if result.get('backend')!='studio_and_independent_hybrid' or result.get('address_kind')!='mapped_addresses' or result.get('ranker_used') is not True or result.get('inline_truncated') is not False:
        raise ValueError('complete scored hybrid population required')
    rows=result['candidates']+result['rejected']
    keys=[(r['address'],*r['shape'],r['datatype'],r['byte_order']) for r in rows]
    scores=[r['rank_score'] for r in rows]
    keep=set(select_nonoverlapping(keys,scores,threshold=threshold,method=method))
    return {'schema_version':1,'backend':'hybrid_overlap_review','address_kind':'mapped_addresses','image_sha256':result['image_sha256'],
        'threshold':threshold,'method':method,'candidates':[r for i,r in enumerate(rows) if i in keep],
        'competing':[r for i,r in enumerate(rows) if i not in keep and scores[i]>=threshold],
        'below_threshold':[r for r in rows if r['rank_score']<threshold],
        'unscored':list(result['unscored']),'verified_function':False,'verified_geometry':False}
