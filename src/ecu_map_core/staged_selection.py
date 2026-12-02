"""Segment-qualified candidate context and staged overlap-aware selection.

All inputs are local candidate hypotheses. No label, private reference or
trained model is shipped. Scores are caller-provided, not probabilities.
"""
from bisect import bisect_left,bisect_right
from collections import defaultdict
import heapq
import math
import numpy as np
from .context_transfer import _segments,mapped_digest,_WIDTH as W

FEATURE_NAMES=("record_start_multiplicity","payload_start_multiplicity","payload_end_multiplicity",
               "record_start_density_16","record_start_density_64","record_start_density_256",
               "payload_start_density_16","payload_start_density_64","record_to_nearest_end",
               "end_to_nearest_record","record_overlap_count","payload_bytes","payload_fraction",
               "ambiguous_record_start")


def _population(src,doc,max_rows):
    if doc.get("address_kind")!="mapped_addresses" or doc.get("image_sha256")!=mapped_digest(src):
        raise ValueError("candidate image mismatch")
    rows=doc.get("candidates")
    if not isinstance(rows,list) or len(rows)>max_rows:raise ValueError("candidate row budget")
    bases=[a for a,_ in src];out=[];seen=set()
    for r in rows:
        at=r["address"];shape=r["shape"];t=r["datatype"];bo=r["byte_order"]
        if type(at) is not int or not isinstance(shape,(list,tuple)) or len(shape)!=2 or any(type(n) is not int or not 1<=n<=1024 for n in shape) or math.prod(shape)>65536 or t not in W or bo not in ("little","big","not_applicable") or (W[t]==1)!=(bo=="not_applicable"):
            raise ValueError("invalid candidate key")
        end=at+math.prod(shape)*W[t];j=bisect_right(bases,at)-1
        if j<0 or end>bases[j]+len(src[j][1]):raise ValueError("candidate crosses mapped boundary")
        key=(at,tuple(shape),t,bo)
        if key in seen:raise ValueError("duplicate typed key")
        seen.add(key);options=r.get("layout_alternatives",[])
        if not isinstance(options,list) or len(options)>128:raise ValueError("invalid layout alternatives")
        starts=set()
        for v in options:
            p=v.get("record_start")
            if type(p) is not int or not bases[j]<=p<=at:raise ValueError("record start crosses mapped boundary")
            starts.add(p)
        if "record_start" in r:
            p=r["record_start"]
            if type(p) is not int or not bases[j]<=p<=at:raise ValueError("invalid record start")
            starts.add(p)
        # No fabricated representative when alternatives disagree.
        start=next(iter(starts)) if len(starts)==1 else at
        out.append((key,j,start,end,len(starts)>1))
    return out


def _limit(max_rows):
    if type(max_rows) is not int or not 1<=max_rows<=1000000:raise ValueError("invalid row limit")


def layout_population_features(segments,result,*,max_rows=200000):
    """Return log-transformed context features in original candidate order.

    All distances use segment-relative offsets, including at high mapped
    addresses. An ambiguous record start uses payload-only context and an
    explicit flag. Do not mix this feature schema with existing rankers.
    """
    _limit(max_rows);src=_segments(segments);rows=_population(src,result,max_rows)
    out=np.empty((len(rows),len(FEATURE_NAMES)),dtype=np.float32);groups=defaultdict(list)
    for i,r in enumerate(rows):groups[r[1]].append(i)
    for seg,ix in groups.items():
        base=src[seg][0]
        at=np.asarray([rows[i][0][0]-base for i in ix],dtype=np.int64)
        start=np.asarray([rows[i][2]-base for i in ix],dtype=np.int64)
        end=np.asarray([rows[i][3]-base for i in ix],dtype=np.int64);size=end-at
        def density(a,b,r):
            return np.searchsorted(b,a+r,side="right")-np.searchsorted(b,a-r,side="left")
        def multi(a):
            _,inv,c=np.unique(a,return_inverse=True,return_counts=True)
            return c[inv]
        def nearest(a,b):
            b=np.unique(b);k=np.searchsorted(b,a)
            return np.minimum(np.abs(a-b[np.maximum(0,k-1)]),np.abs(a-b[np.minimum(k,len(b)-1)]))
        ss=np.sort(start);aa=np.sort(at);ee=np.sort(end)
        data=np.column_stack([multi(start),multi(at),multi(end),density(start,ss,16),density(start,ss,64),
                              density(start,ss,256),density(at,aa,16),density(at,aa,64),nearest(start,end),
                              nearest(end,start),np.searchsorted(ss,end,side="left")-np.searchsorted(ee,start,side="right"),
                              size,size/(end-start),[int(rows[i][4]) for i in ix]])
        out[ix]=np.log1p(data).astype(np.float32)
    return dict(schema_version=1,backend="layout_population_context",image_sha256=result["image_sha256"],
                keys=[r[0] for r in rows],feature_names=list(FEATURE_NAMES),features=out,
                verified_function=False)


class _Coverage:
    """Disjoint covered intervals; touching intervals are merged."""
    def __init__(self):self.starts=[];self.ends=[]
    def add(self,a,b):
        i=bisect_left(self.ends,a);j=bisect_right(self.starts,b)
        if i<j:a=min(a,self.starts[i]);b=max(b,self.ends[j-1])
        self.starts[i:j]=[a];self.ends[i:j]=[b]
    def fraction(self,a,b):
        i=bisect_right(self.ends,a);j=bisect_left(self.starts,b)
        return sum(max(0,min(b,self.ends[k])-max(a,self.starts[k])) for k in range(i,j))/(b-a)


def _scores(values,n):
    x=np.asarray(values,dtype=float)
    if x.shape!=(n,) or not np.isfinite(x).all() or np.any(x<0) or np.any(x>1):
        raise ValueError("scores must be finite in [0,1] and aligned with candidates")
    return x


def rank_staged_candidates(segments,narrow,broad,narrow_scores,broad_scores,*,budget=2000,
                           novel_fraction=.1,overlap_penalty=.5,max_rows=200000,max_updates=1000000):
    """Choose a bounded set from distinct candidate pools.

    Compare scores only inside each stage. Reserve space for novel typed
    keys from the broader search, fill unused quota from the other stage,
    and softly penalize covered payload bytes. Overlap is not a rejection.
    This orders hypotheses; it never verifies layouts or functions.
    """
    _limit(max_rows)
    if type(budget) is not int or not 0<=budget<=max_rows or type(max_updates) is not int or not 1<=max_updates<=10000000:
        raise ValueError("invalid selection budget")
    if any(type(x) not in (int,float) or not math.isfinite(x) for x in (novel_fraction,overlap_penalty)) or not 0<=novel_fraction<=1 or not 0<=overlap_penalty<1:
        raise ValueError("invalid selection options")
    src=_segments(segments);d=_population(src,narrow,max_rows);b=_population(src,broad,max_rows)
    ds=_scores(narrow_scores,len(d));bs=_scores(broad_scores,len(b))
    known={r[0] for r in d};novel=[i for i,r in enumerate(b) if r[0] not in known]
    total=min(budget,len(d)+len(novel))
    n=min(len(novel),int(total*novel_fraction));m=min(len(d),total-n);n=min(len(novel),total-m)
    covered=defaultdict(_Coverage);updates=0;selected=[]
    def select(rows,scores,indices,count,stage):
        nonlocal updates
        if not count:return
        heap=[(-float(scores[i]),rows[i][0],i) for i in indices];heapq.heapify(heap)
        while heap and count:
            priority,key,i=heapq.heappop(heap)
            _,seg,_,end,_=rows[i];at=key[0];cov=covered[seg]
            fraction=cov.fraction(at,end);new=-float(scores[i])*(1-overlap_penalty*fraction)
            if new>priority+1e-14:
                updates+=1
                if updates>max_updates:raise ValueError("selection update budget exceeded")
                heapq.heappush(heap,(new,key,i));continue
            selected.append(dict(address=at,shape=list(key[1]),datatype=key[2],byte_order=key[3],
                                 stage=stage,source_index=i,raw_score=float(scores[i]),
                                 adjusted_score=-new,covered_fraction=fraction,verified_function=False))
            cov.add(at,end);count-=1
    select(d,ds,range(len(d)),m,"narrow")
    select(b,bs,novel,n,"novel")
    return dict(schema_version=1,backend="staged_candidate_selection",address_kind="mapped_addresses",
                image_sha256=narrow["image_sha256"],candidates=selected,
                diagnostics=dict(budget=total,narrow_selected=m,novel_selected=n,
                                 broad_duplicate_keys=len(b)-len(novel),heap_updates=updates),
                verified_function=False)
