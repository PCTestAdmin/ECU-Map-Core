"""Recover numeric evidence from compatible counted inline record headers."""
import numpy as np
from .fast_scan import broad_profiles,_DT

HEADER_FEATURE_COUNT=20


def inline_header_features(data,keys):
    """20 features from candidate-compatible packed count/axis hypotheses.

    No labels, absolute addresses, reference data or true layout are used.
    Counted axes must be finite nonconstant and monotone, possibly repeated.
    Features summarize competing layouts rather than declaring one correct.
    """
    if not isinstance(data,bytes) or len(data)>128*1024*1024 or len(keys)>1000000:
        raise ValueError('invalid input')
    n=len(keys);out=np.zeros((n,HEADER_FEATURE_COUNT),np.float32)
    if not n:return out
    if any(type(k[0]) is not int or any(type(v) is not int for v in k[1:3]) or k[3] not in _DT or k[4] not in ('big','little','not_applicable') for k in keys):raise ValueError('invalid keys')
    at=np.array([k[0] for k in keys],np.int64);ny=np.array([k[1] for k in keys],np.int64);nx=np.array([k[2] for k in keys],np.int64)
    kinds=np.array([k[3] for k in keys]);bo=np.array([k[4] for k in keys])
    width=np.array([np.dtype(_DT[k]).itemsize for k in kinds]);end=at+ny*nx*width
    if np.any((at<0)|(end>len(data))|(nx<2)|(ny<1)|(nx>64)|(ny>64)|((width==1)!=(bo=='not_applicable'))):raise ValueError('invalid typed bounds')
    best=np.full(n,-1.,np.float64)
    for dim,ct,xt,yt,zt,pad in broad_profiles():
        eligible=(kinds==zt)&(nx>=4)&(nx<=32)&((ny==1) if dim==1 else ((ny>=4)&(ny<=32)))
        cw=np.dtype(_DT[ct]).itemsize;xw=np.dtype(_DT[xt]).itemsize;yw=np.dtype(_DT[yt]).itemsize if yt else 0
        header=at-nx*xw-ny*yw-dim*cw-pad
        eligible &= header>=0
        orders=('little',) if all(np.dtype(_DT[k]).itemsize==1 for k in (ct,xt,yt,zt) if k) else ('little','big')
        for order in orders:
            ids=np.flatnonzero(eligible&((bo==order)|(bo=='not_applicable')))
            if not len(ids):continue
            p='<' if order=='little' else '>'
            def view(kind):
                d=np.dtype(p+_DT[kind]);return np.ndarray((len(data)-d.itemsize+1,),dtype=d,buffer=data,strides=(1,))
            cv=view(ct);h=header[ids]
            ok=cv[h]==nx[ids]
            if dim==2:ok &= cv[h+cw]==ny[ids]
            ids=ids[ok]
            if not len(ids):continue
            xv=view(xt);yv=view(yt) if yt else None
            for start in range(0,len(ids),2048):
                q=ids[start:start+2048];h=header[q];xpos=h+dim*cw+pad
                def axis(v,pos,length,w):
                    j=np.arange(int(length.max()));mask=j[None,:]<length[:,None]
                    ix=pos[:,None]+np.minimum(j[None,:],length[:,None]-1)*w
                    arr=v[ix].astype(np.float64);d=np.diff(arr,axis=1);dm=mask[:,1:]
                    valid=np.isfinite(arr).all(1)&(((d>=0)|~dm).all(1)|((d<=0)|~dm).all(1))
                    lo=arr.min(1);hi=arr.max(1);span=hi-lo;valid&=span>0
                    diff=np.abs(d)*dm
                    strict=((diff>0)&dm).sum(1)/np.maximum(length-1,1)
                    peak=diff.max(1)/np.maximum(span,1e-30)
                    return valid,strict,peak,np.log1p(span),np.sign(lo)*np.log1p(np.abs(lo))
                vx,sx,px,rx,lx=axis(xv,xpos,nx[q],xw)
                if dim==2:
                    vy,sy,py,ry,ly=axis(yv,xpos+nx[q]*xw,ny[q],yw)
                else:
                    vy=np.ones(len(q),bool);sy=sx;py=px;ry=np.zeros(len(q));ly=np.zeros(len(q))
                ok=vx&vy
                if not ok.any():continue
                q=q[ok];h=h[ok];sx,sy,px,py,rx,ry,lx,ly=[v[ok] for v in (sx,sy,px,py,rx,ry,lx,ly)]
                quality=(sx+sy)/2-.25*(px+py)/2
                out[q,0]+=1
                out[q,1 if cw==1 else 2]=1
                if pad:out[q,3]=1
                if xt!=yt and dim==2:out[q,4]=1
                if xt.startswith('int') or (yt and yt.startswith('int')):out[q,5]=1
                if xw>1 or yw>1:out[q,6]=1
                if order=='big':out[q,7]=1
                else:out[q,8]=1
                better=quality>best[q];chosen=q[better];best[chosen]=quality[better]
                out[chosen,9:]=np.column_stack([sx,sy,px,py,rx,ry,lx,ly,h%2,h%4,np.full(len(q),pad)])[better]
    out[:,0]=np.log1p(out[:,0]);return out
