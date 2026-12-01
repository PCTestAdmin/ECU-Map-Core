"""Unsupervised recurrence and original-engine neighborhood features."""
from collections import defaultdict
import numpy as np
from .fast_scan import _DT

WIDTH={k:np.dtype(v).itemsize for k,v in _DT.items()}


def _population(keys):
    if len(keys)>1000000 or list(keys)!=sorted(set(keys)):
        raise ValueError('expected complete sorted unique candidate population')
    groups=defaultdict(list)
    for i,k in enumerate(keys):
        at,ny,nx,kind,bo=k
        if any(type(v) is not int for v in (at,ny,nx)) or not 0<=at<2**32 or not 1<=ny<=64 or not 2<=nx<=64 or kind not in WIDTH or bo not in ('little','big','not_applicable') or (WIDTH[kind]==1)!=(bo=='not_applicable'):
            raise ValueError('invalid typed key')
        groups[k[1:]].append(i)
    p=np.asarray([k[0] for k in keys],np.int64)
    size=np.asarray([k[1]*k[2]*WIDTH[k[3]] for k in keys],np.int64)
    return groups,p,size


def recurrence_features(data,keys):
    """16 features from repeated typed neighborhoods, with no reference input.

    Hashes are local sampled recurrence signatures, not identity proofs.
    No hash or absolute address is itself returned as a learned feature.
    """
    if not isinstance(data,bytes) or len(data)>128*1024*1024:raise ValueError('invalid segment')
    groups,starts,sizes=_population(keys);n=len(keys)
    out=np.zeros((n,16),np.float32)
    if not n:return out
    if np.any(starts+sizes>len(data)):raise ValueError('candidate outside segment')
    raw=np.frombuffer(data,np.uint8)
    for (ny,nx,kind,bo),indices in groups.items():
        ix=np.array(indices,np.int64);p=starts[ix];size=ny*nx*WIDTH[kind];end=p+size
        prev=np.searchsorted(p,p-size,'right')-1;nxt=np.searchsorted(p,end,'left')
        gl=np.where(prev>=0,p-p[np.maximum(prev,0)],65536)
        gr=np.where(nxt<len(p),p[np.minimum(nxt,len(p)-1)]-p,65536)
        near=np.searchsorted(p,p+4096,'right')-np.searchsorted(p,p-4096,'left')
        overlap=np.searchsorted(p,p+size-1,'right')-np.searchsorted(p,p-size+1,'left')
        def exists(q):
            j=np.searchsorted(p,q)
            return (j<len(p))&(p[np.minimum(j,len(p)-1)]==q)
        validl=gl<65536;validr=gr<65536
        chainl=validl&exists(p-2*gl);chainr=validr&exists(p+2*gr)
        offsets=np.unique(np.linspace(0,size-1,min(size,24),dtype=np.int64))
        hp=np.full(len(p),np.uint64(0xcbf29ce484222325));hc=hp.copy();ht=hp.copy()
        for q in offsets:hp=(hp^raw[p+q].astype(np.uint64))*np.uint64(1099511628211)
        for q in range(-16,0):hc=(hc^raw[np.clip(p+q,0,len(raw)-1)].astype(np.uint64))*np.uint64(1099511628211)
        for q in range(8):ht=(ht^raw[np.clip(end+q,0,len(raw)-1)].astype(np.uint64))*np.uint64(1099511628211)
        def counts(h):
            order=np.lexsort((p,h));hs=h[order];ps=p[order]
            lo=np.searchsorted(hs,h,'left');hi=np.searchsorted(hs,h,'right')
            a=np.empty(len(p),dtype=[('h','<u8'),('p','<i8')]);a['h']=hs;a['p']=ps
            def bound(q,side):
                b=np.empty(len(p),dtype=a.dtype);b['h']=h;b['p']=q
                return np.searchsorted(a,b,side)
            nl=bound(p-size,'right')-lo;nr=hi-bound(end,'left')
            local=bound(p+4096,'right')-bound(p-4096,'left')
            return np.maximum(nl+nr,0),np.maximum(local-1,0)
        a,al=counts(hp);b,bl=counts(hc);c,cl=counts(ht);d,dl=counts(hp^hc)
        out[ix]=np.column_stack([np.log1p(len(p))*np.ones(len(p)),np.log1p(np.minimum(gl,65536)),
            np.log1p(np.minimum(gr,65536)),np.log1p(np.maximum(near-overlap,0)),np.log1p(overlap),
            validl&validr&(gl==gr),chainl,chainr,np.log1p(a),np.log1p(al),np.log1p(b),
            np.log1p(bl),np.log1p(c),np.log1p(cl),np.log1p(d),np.log1p(dl)]).astype(np.float32)
    return out


def native_graph_features(keys,flags):
    """12 relative features describing nearby original-engine observations.

    Flags are source membership, not verified positives. Distances exclude
    the current start when computing nearest distinct neighbors.
    """
    groups,p,size=_population(keys);n=len(keys);e=p+size
    flags=np.asarray(flags)
    if flags.shape!=(n,) or not np.isin(flags,[0,1]).all():raise ValueError('invalid source flags')
    flags=flags.astype(bool);out=np.zeros((n,12),np.float32)
    if not n or not flags.any():return out
    sp=np.unique(p[flags]);se=np.unique(e[flags])
    def distance(v,q):
        left=np.searchsorted(v,q,'left')-1;right=np.searchsorted(v,q,'right')
        dl=np.where(left>=0,q-v[np.maximum(left,0)],65536)
        dr=np.where(right<len(v),v[np.minimum(right,len(v)-1)]-q,65536)
        return np.minimum(dl,65536),np.minimum(dr,65536)
    def count(v,q,r):return np.searchsorted(v,q+r,'right')-np.searchsorted(v,q-r,'left')
    dl,dr=distance(sp,p);el,er=distance(se,p);fl,fr=distance(sp,e)
    out[:,:10]=np.column_stack([np.log1p(dl),np.log1p(dr),np.log1p(el),np.log1p(fr),
        np.log1p(count(sp,p,128)),np.log1p(count(sp,p,2048)),np.log1p(count(sp,p,16384)),
        np.log1p(np.maximum(np.searchsorted(sp,e,'left')-np.searchsorted(sp,p,'right'),0)),
        np.log1p(count(se,p,8)),np.log1p(count(sp,e,8))])
    native=defaultdict(list)
    for i,k in enumerate(keys):
        if flags[i]:native[k[1:]].append(k[0])
    for k,ix in groups.items():
        if k not in native:continue
        pos=np.asarray(sorted(set(native[k])),np.int64);i=np.asarray(ix,np.int64)
        l,r=distance(pos,p[i]);out[i,10]=np.log1p(np.minimum(l,r));out[i,11]=np.log1p(count(pos,p[i],4096))
    return out
