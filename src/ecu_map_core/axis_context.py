"""Local axis/header evidence for typed payload hypotheses (no definitions)."""
import numpy as np
from collections import defaultdict
from .fast_scan import broad_profiles,_DT

AXIS_FEATURE_COUNT=12


def axis_context_features(data,keys):
    """Summarize compatible preceding packed headers and neighboring boundaries.

    Reconstruct count fields and nonconstant monotone axes for each typed
    payload hypothesis. The features do not assert axis identity or meaning.
    """
    if not isinstance(data,bytes) or len(data)>128*1024*1024 or len(keys)>1000000:
        raise ValueError('invalid population')
    n=len(keys);out=np.zeros((n,AXIS_FEATURE_COUNT),dtype=np.float32)
    if not n:return out
    groups=defaultdict(list);ends=np.empty(n,np.int64);min_headers=np.full(n,len(data)+1,np.int64);max_headers=np.full(n,-1,np.int64);starts=np.empty(n,np.int64)
    for i,k in enumerate(keys):
        at,ny,nx,z,bo=k
        if z not in _DT or any(type(v) is not int for v in (at,ny,nx)) or not 1<=ny<=64 or not 2<=nx<=64 or bo not in ('little','big','not_applicable'):
            raise ValueError('invalid key')
        w=np.dtype(_DT[z]).itemsize
        if not 0<=at<=len(data)-ny*nx*w or (w==1)!=(bo=='not_applicable'):
            raise ValueError('invalid bounds')
        ends[i]=at+ny*nx*w;starts[i]=at;groups[(ny,nx,z,bo)].append(i)
    profiles=defaultdict(list)
    for p in broad_profiles():profiles[(p[0],p[4])].append(p)
    views={}
    def view(kind,order):
        key=kind,order
        if key not in views:
            dt=np.dtype(('>' if order=='big' else '<')+_DT[kind])
            views[key]=np.ndarray((max(0,len(data)-dt.itemsize+1),),dtype=dt,buffer=data,strides=(1,)) if len(data)>=dt.itemsize else np.empty(0,dtype=dt)
        return views[key]
    def axis(v,at,w,count):
        vals=v[at[:,None]+np.arange(count)*w].astype(np.float64);d=np.diff(vals,axis=1);ad=np.abs(d);span=np.ptp(vals,axis=1)
        good=np.isfinite(vals).all(1)&((d>=0).all(1)|(d<=0).all(1))&(span>0)
        return good,(d!=0).mean(1),1/(1+ad.std(1)/np.maximum(ad.mean(1),1e-30)),np.log1p(span),(d>=0).all(1),np.log1p(np.abs(vals).mean(1))
    for (ny,nx,z,bo),indexes in groups.items():
        for batch_start in range(0,len(indexes),8192):
            ids=np.asarray(indexes[batch_start:batch_start+8192],np.int64);at=starts[ids];dim=1 if ny==1 else 2
            for p in profiles[dim,z]:
                _,ct,xt,yt,_,pad=p;cw=np.dtype(_DT[ct]).itemsize;xw=np.dtype(_DT[xt]).itemsize;yw=np.dtype(_DT[yt]).itemsize if yt else 0
                distance=dim*cw+pad+nx*xw+ny*yw;h=at-distance
                valid=h>=0
                if not valid.any():continue
                j=ids[valid];hh=h[valid];xo=hh+dim*cw+pad;yo=xo+nx*xw
                orders=('little','big') if bo=='not_applicable' and max(cw,xw,yw)>1 else ('little',) if bo=='not_applicable' else (bo,)
                for order in orders:
                    c=view(ct,order);ok=c[hh]==nx
                    if dim==2:ok&=c[hh+cw]==ny
                    if not ok.any():continue
                    ii=j[ok];head=hh[ok];xx=xo[ok];yy=yo[ok]
                    g,unique,regular,span,ascending,magnitude=axis(view(xt,order),xx,xw,nx)
                    if dim==2:
                        gy,uy,ry,sy,ay,my=axis(view(yt,order),yy,yw,ny)
                        g&=gy;unique=np.minimum(unique,uy);regular=np.minimum(regular,ry);span=np.minimum(span,sy);ascending&=ay;magnitude=(magnitude+my)/2
                    if not g.any():continue
                    ii=ii[g];head=head[g];out[ii,0]+=1
                    for col,arr in [(1,unique[g]),(2,regular[g]),(3,span[g]),(4,magnitude[g]),(5,(head%2==0)),(6,ascending[g]),(7,np.full(len(ii),cw==2))]:
                        out[ii,col]=np.maximum(out[ii,col],arr)
                    min_headers[ii]=np.minimum(min_headers[ii],head);max_headers[ii]=np.maximum(max_headers[ii],head)
    valid=out[:,0]>0
    out[:,0]=np.log1p(out[:,0]);out[valid,8]=np.log1p(starts[valid]-max_headers[valid]);out[valid,9]=np.log1p(starts[valid]-min_headers[valid])
    hs=np.sort(np.r_[min_headers[valid],max_headers[valid & (max_headers!=min_headers)]])
    es=np.sort(ends[valid])
    if len(hs):
        out[valid,10]=np.log1p(np.searchsorted(es,min_headers[valid],'right')-np.searchsorted(es,min_headers[valid]-4,'left'))
        out[:,11]=np.log1p(np.searchsorted(hs,ends+4,'right')-np.searchsorted(hs,ends,'left'))
    if not np.isfinite(out).all():raise ValueError('nonfinite axis features')
    return out
