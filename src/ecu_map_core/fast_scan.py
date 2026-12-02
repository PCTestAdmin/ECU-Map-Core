"""Bounded vectorized inline record discovery, no reference inputs."""
import numpy as np

_DT={'uint8':'u1','int8':'i1','uint16':'u2','int16':'i2','uint32':'u4','int32':'i4','float32':'f4'}
# Original seven public profiles (dim,count,x,y,payload).
PROFILES=((2,'uint16','uint16','uint16','uint16'),(2,'uint8','uint8','uint8','uint8'),(2,'uint16','uint16','uint16','int16'),(2,'uint16','int16','int16','int32'),(2,'uint16','uint16','uint16','float32'),(1,'uint16','uint16',None,'uint16'),(1,'uint16','uint16',None,'int16'))

EXTENDED_PROFILES=PROFILES+tuple((2,"uint8",axis,axis,z,0) for axis in ("uint16","int16") for z in ("uint8","int8","uint16","int16"))+tuple((1,"uint8",axis,None,z,pad) for axis in ("uint16","int16") for z in ("uint8","int8","uint16","int16") for pad in (0,1))

def scan_inline_keys(data, *, profiles=PROFILES, min_axis=4, max_axis=32, stride=1, max_candidates=1000000, max_checks=2_000_000_000, allow_descending=False, allow_constant=False, allow_repeated=False, bounded_flat_axes=False, float_sanity=False):
    if not isinstance(data,bytes) or not 2<=min_axis<=max_axis<=64 or stride not in (1,2) or not 1<=max_candidates<=1000000 or not 1<=max_checks<=2_000_000_000 or not 1<=len(profiles)<=128:
        raise ValueError('invalid scan configuration')
    if type(bounded_flat_axes) is not bool or type(float_sanity) is not bool or (bounded_flat_axes and not allow_repeated):
        raise ValueError('bounded flat axis mode requires repeated points')
    keys=set(); checks=0; stop=None; completed=0
    for profile in profiles:
        dim,ct,xt,yt,zt=profile[:5]; pad=profile[5] if len(profile)==6 else 0
        if type(pad) is not int or not 0<=pad<=8:raise ValueError("invalid header padding")
        if dim not in (1,2) or ct not in ('uint8','uint16','uint32') or xt not in _DT or zt not in _DT or (dim==2 and yt not in _DT) or (dim==1 and yt is not None): raise ValueError('invalid profile')
        orders=('little',) if all(np.dtype(_DT[k]).itemsize==1 for k in (ct,xt,yt,zt) if k) else ('little','big')
        for order in orders:
            prefix='<' if order=='little' else '>'
            dtypes=[np.dtype(prefix+_DT[k]) if k else None for k in (ct,xt,yt,zt)]
            c,x,y,z=dtypes; cw,xw,zw=c.itemsize,x.itemsize,z.itemsize; yw=y.itemsize if y else 0
            # Views indexed by byte offset, including unaligned reads.
            def view(dt):
                return np.ndarray((max(0,len(data)-dt.itemsize+1),),dtype=dt,buffer=data,strides=(1,)) if len(data)>=dt.itemsize else np.empty(0,dtype=dt)
            cv,xv,zv=view(c),view(x),view(z); yv=view(y) if y else None
            for start in range(0,len(data),65536):
                pos=np.arange(start,min(start+65536,len(data)-dim*cw+1),stride,dtype=np.int64)
                if checks+len(pos)>max_checks: stop='check_limit';break
                checks+=len(pos)
                nx=cv[pos].astype(np.int64); ny=cv[pos+cw].astype(np.int64) if dim==2 else np.ones(len(pos),dtype=np.int64)
                ok=(nx>=min_axis)&(nx<=max_axis)
                if dim==2: ok&=(ny>=min_axis)&(ny<=max_axis)
                pos,nx,ny=[a[ok] for a in (pos,nx,ny)]
                xo=pos+dim*cw+pad; yo=xo+nx*xw; zo=yo+ny*yw; end=zo+nx*ny*zw
                ok=end<=len(data)
                pos,nx,ny,xo,yo,zo=[a[ok] for a in (pos,nx,ny,xo,yo,zo)]
                def finite(v):
                    valid=np.isfinite(v)
                    if float_sanity and v.dtype.kind=='f':
                        a=np.abs(v);valid&=(a==0)|((a>=1e-12)&(a<=1e12))
                    return valid
                def axis_mask(v,at,n,w):
                    good=np.ones(len(at),dtype=bool)
                    if not len(at):return good
                    first=v[at]; second=v[at+w]; rising=second>first
                    if allow_repeated:
                        up=np.ones(len(at),dtype=bool); down=up.copy(); changed=np.zeros(len(at),dtype=bool)
                        for j in range(1,int(n.max())):
                            ids=np.flatnonzero((up|down)&(n>j))
                            if not len(ids):continue
                            a=v[at[ids]+(j-1)*w]; b=v[at[ids]+j*w]
                            pair_ok=finite(a)&finite(b)
                            up[ids]&=pair_ok&(b>=a);down[ids]&=pair_ok&(b<=a);changed[ids]|=b!=a
                        return (up|(down if allow_descending else False)) if bounded_flat_axes else changed&(up|(down if allow_descending else False))
                    good&=finite(first)&finite(second)&((second!=first) if allow_descending else rising)
                    for j in range(2,int(n.max())):
                        ids=np.flatnonzero(good&(n>j))
                        if not len(ids): continue
                        a=v[at[ids]+(j-1)*w]; b=v[at[ids]+j*w]
                        good[ids]&=finite(b)&np.where(rising[ids],b>a,b<a)
                    return good
                ok=axis_mask(xv,xo,nx,xw)
                pos,nx,ny,xo,yo,zo=[a[ok] for a in (pos,nx,ny,xo,yo,zo)]
                if bounded_flat_axes:
                    xflat=xv[xo]==xv[xo+(nx-1)*xw]
                    def bounded(v,a,n,w):
                        before=a-w; after=a+n*w; good=(before>=0)&(after<len(v))
                        ids=np.flatnonzero(good)
                        good[ids]&=(v[before[ids]]!=v[a[ids]])&(v[after[ids]]!=v[a[ids]])
                        return good
                    bx=bounded(xv,xo,nx,xw)
                if dim==2:
                    ok=axis_mask(yv,yo,ny,yw)
                    if bounded_flat_axes:
                        yflat=yv[yo]==yv[yo+(ny-1)*yw]
                        by=bounded(yv,yo,ny,yw)
                        ok&=(xflat|yflat)&(~xflat|bx)&(~yflat|by)
                    pos,nx,ny,zo=[a[ok] for a in (pos,nx,ny,zo)]
                elif bounded_flat_axes:
                    ok=xflat&bx
                    pos,nx,ny,zo=[a[ok] for a in (pos,nx,ny,zo)]
                # Payload checks are vectorized by cell count; bounded batch size.
                counts=nx*ny
                for n in np.unique(counts):
                    ids=np.flatnonzero(counts==n)
                    for j in range(0,len(ids),max(1,65536//int(n))):
                        ix=ids[j:j+max(1,65536//int(n))]
                        vals=zv[zo[ix,None]+np.arange(n)*zw]
                        valid=finite(vals).all(axis=1)
                        if not allow_constant: valid&=(vals.min(axis=1)!=vals.max(axis=1))
                        for k in ix[valid]:
                            key=(int(zo[k]),int(ny[k]),int(nx[k]),zt,'not_applicable' if zw==1 else order)
                            if key not in keys and len(keys)>=max_candidates: stop='candidate_limit';break
                            keys.add(key)
                        if stop:break
                    if stop:break
                if stop:break
            if stop:break
            completed+=1
        if stop:break
    return keys,{'truncated':stop is not None,'stop_reason':stop,'header_checks':checks,'profile_orders_completed':completed}


def broad_profiles():
    """Generic mixed-width profile catalog, with independent X/Y storage types."""
    items=[tuple(p)+(0,) if len(p)==5 else p for p in EXTENDED_PROFILES]
    for x in ("uint8","uint16","int16"):
        for y in ("uint8","uint16","int16"):
            for z in ("uint8","int8","uint16","int16"):
                items.append((2,"uint8",x,y,z,0))
        for z in ("uint8","int8","uint16","int16"):
            for pad in (0,1):
                items.append((1,"uint8",x,None,z,pad))
    return tuple(dict.fromkeys(items))
