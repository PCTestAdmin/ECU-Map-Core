"""Recover numeric evidence from possible inline record headers and axis chains."""
import numpy as np
from .fast_scan import broad_profiles,_DT
from .ranking import _matrix


def record_features(data,keys,features,*,profiles=None):
    """Append 12 numeric features to the complete 48-feature hybrid population.

    Reverse-check compatible packed layouts at each payload, verify counts
    and nonconstant monotone axes, then measure exact record-boundary links.
    No reference addresses, names, labels or absolute offsets are features.
    """
    if not isinstance(data,bytes) or len(data)>128*1024*1024:
        raise ValueError('invalid image')
    x=_matrix(features,48);n=len(keys)
    if n!=len(x) or n>1000000 or list(keys)!=sorted(set(keys)):
        raise ValueError('sorted unique complete hybrid population required')
    if not n:return np.empty((0,60),np.float32)
    profiles=tuple(broad_profiles() if profiles is None else profiles)
    if not 1<=len(profiles)<=128:raise ValueError('invalid profile count')
    at=np.asarray([k[0] for k in keys],np.int64);ny=np.asarray([k[1] for k in keys],np.int64);nx=np.asarray([k[2] for k in keys],np.int64)
    types=np.asarray([k[3] for k in keys]);orders=np.asarray([k[4] for k in keys]);widths=np.asarray([np.dtype(_DT[k[3]]).itemsize for k in keys],np.int64)
    if np.any((at<0)|(nx<2)|(nx>64)|(ny<1)|(ny>64)|(at+nx*ny*widths>len(data))):raise ValueError('invalid payload keys')
    if any((w==1)!=(bo=='not_applicable') or bo not in ('little','big','not_applicable') for w,bo in zip(widths,orders)):raise ValueError('invalid payload order')
    ends=at+nx*ny*widths;sorted_ends=np.sort(ends)
    f=np.zeros((n,12),np.float32);reps=np.full(n,1.,np.float32)
    headers=[];views={}
    def view(kind,order):
        key=(kind,order)
        if key not in views:
            dt=np.dtype(('>' if order=='big' else '<')+_DT[kind]);w=dt.itemsize
            views[key]=np.ndarray((max(0,len(data)-w+1),),dtype=dt,buffer=data,strides=(1,)) if len(data)>=w else np.empty(0,dtype=dt)
        return views[key]
    def axis(v,p,counts,w):
        a=v[p].astype(np.float64);last=v[p+(counts-1)*w].astype(np.float64)
        up=last>a;good=np.isfinite(a)&np.isfinite(last)&(last!=a);rep=np.zeros(len(p),np.int32)
        for j in range(1,int(counts.max())):
            i=np.flatnonzero(good&(counts>j))
            if not len(i):continue
            v0=v[p[i]+(j-1)*w];v1=v[p[i]+j*w]
            good[i]&=np.isfinite(v1)&np.where(up[i],v1>=v0,v1<=v0);rep[i]+=v1==v0
        return good,up,rep/(counts-1),np.log1p(np.abs(last-a))
    for profile in profiles:
        if len(profile) not in (5,6):raise ValueError('invalid profile')
        dim,ct,xt,yt,zt=profile[:5];pad=profile[5] if len(profile)==6 else 0
        if dim not in (1,2) or ct not in ('uint8','uint16','uint32') or xt not in _DT or zt not in _DT or (dim==2 and yt not in _DT) or (dim==1 and yt is not None) or type(pad) is not int or not 0<=pad<=8:raise ValueError('invalid profile')
        cw=np.dtype(_DT[ct]).itemsize;xw=np.dtype(_DT[xt]).itemsize;yw=np.dtype(_DT[yt]).itemsize if yt else 0;zw=np.dtype(_DT[zt]).itemsize
        base_mask=(types==zt)&((ny==1) if dim==1 else (ny>1))
        for order in (('little',) if cw==xw==zw==1 and yw in (0,1) else ('little','big')):
            ids=np.flatnonzero(base_mask&((orders==order) if zw>1 else True))
            if not len(ids):continue
            h=at[ids]-dim*cw-pad-nx[ids]*xw-ny[ids]*yw
            ok=h>=0;ids,h=ids[ok],h[ok]
            if not len(ids):continue
            cv=view(ct,order);ok=cv[h]==nx[ids]
            if dim==2:ok&=cv[h+cw]==ny[ids]
            ids,h=ids[ok],h[ok]
            if not len(ids):continue
            xo=h+dim*cw+pad
            good,up,rep,span=axis(view(xt,order),xo,nx[ids],xw)
            ids,h,xo,up,rep,span=[a[good] for a in (ids,h,xo,up,rep,span)]
            if not len(ids):continue
            if dim==2:
                good,yup,yrep,yspan=axis(view(yt,order),xo+nx[ids]*xw,ny[ids],yw)
                ids,h,up,rep,span,yup,yrep,yspan=[a[good] for a in (ids,h,up,rep,span,yup,yrep,yspan)]
                up=up&yup;rep=(rep+yrep)/2
            else:yspan=np.zeros(len(ids))
            if not len(ids):continue
            f[ids,0]+=1
            for col,val in ((1,rep==0),(2,up),(3,span),(4,yspan),(6,xw),(7,yw),(8,cw),(9,h%2==0)):
                np.maximum.at(f[:,col],ids,val)
            np.minimum.at(reps,ids,rep)
            pred=np.searchsorted(sorted_ends,h,'right')-np.searchsorted(sorted_ends,h,'left')
            np.maximum.at(f[:,10],ids,np.log1p(pred))
            headers.append(np.column_stack((ids,h)))
    if headers:
        pairs=np.unique(np.concatenate(headers),axis=0);starts=np.sort(pairs[:,1]);f[:,11]=np.log1p(np.searchsorted(starts,ends,'right')-np.searchsorted(starts,ends,'left'))
    f[:,5]=np.where(f[:,0]>0,reps,0);f[:,0]=np.log1p(f[:,0])
    result=np.column_stack((x,f))
    if not np.isfinite(result).all():raise ValueError('nonfinite record evidence')
    return result
