"""Numerical evidence for typed calibration hypotheses; no semantic verification."""
import math
import numpy as np


def _vector(values, maximum=65536):
    if not isinstance(values, (list, tuple, np.ndarray)) or not 1 <= len(values) <= maximum:
        raise ValueError("invalid numeric vector length")
    v = np.asarray(values, dtype=np.float64)
    if v.ndim != 1 or not np.isfinite(v).all() or np.max(np.abs(v)) > 1e100:
        raise ValueError("invalid numeric vector")
    return v


def axis_fingerprint(values):
    """Directed, affine-invariant knot positions and normalized step widths."""
    v = _vector(values, 1024)
    d = np.diff(v)
    if len(v) < 3 or not (np.all(d > 0) or np.all(d < 0)):
        return None
    knots = (v-v[0])/(v[-1]-v[0])
    return dict(count=len(v), direction=1 if d[0] > 0 else -1,
                knots=knots.tolist(), steps=np.diff(knots).tolist())


def compare_axis_fingerprints(first, second, *, allow_partial=False, max_windows=1024):
    """Compare complete axes, or a contiguous subsection (never extrapolate)."""
    if type(max_windows) is not int or not 1 <= max_windows <= 1024:
        raise ValueError("invalid window budget")
    a,b = axis_fingerprint(first),axis_fingerprint(second)
    if a is None or b is None or a["direction"] != b["direction"]:
        return None
    if a["count"] > b["count"]:
        a,b = b,a
    n,m = a["count"],b["count"]
    if n != m and (not allow_partial or n < 4):
        return None
    if m-n+1 > max_windows:
        raise ValueError("axis comparison budget exceeded")
    x=np.asarray(a["knots"]); y=np.asarray(b["knots"])
    distances=[]
    for i in range(m-n+1):
        z=y[i:i+n]; z=(z-z[0])/(z[-1]-z[0])
        distances.append(max(float(np.max(np.abs(x-z))),
                             float(np.mean(np.abs(np.diff(x)-np.diff(z))))))
    best=min(distances)
    return dict(distance=best, window_start=distances.index(best),
                coverage=n/m, ambiguous=sum(abs(d-best)<1e-10 for d in distances)>1)


def surface_evidence(values, shape, *, storage_order="ROW_DIR"):
    """Assess both directions, curvature, isolated spikes and plateaus.

    The normalized profile represents storage geometry, not physical units.
    A constant or repeated-row table is not automatically a false positive.
    """
    if (not isinstance(shape,(list,tuple)) or len(shape)!=2 or
        any(type(n) is not int or not 1<=n<=1024 for n in shape) or
        math.prod(shape)>65536 or storage_order not in ("ROW_DIR","COLUMN_DIR")):
        raise ValueError("invalid surface geometry")
    a=_vector(values)
    if len(a)!=math.prod(shape):
        raise ValueError("surface cell count mismatch")
    z=a.reshape(shape,order="F" if storage_order=="COLUMN_DIR" else "C")
    span=float(np.ptp(z))
    if span==0:
        return dict(score=None,constant=True,profile=None,flat_fraction=1.0,
                    directions=[],curvature=None,spike_fraction=None,
                    mixed_curvature=None,row_seam_contrast=None)
    z=(z-z.min())/span
    directions=[];curvature=[];flat=[];spikes=[]
    for axis in (0,1):
        if z.shape[axis]<2:continue
        d=np.diff(z,axis=axis)
        directions.append(float(np.mean(np.abs(d))))
        flat.append(float(np.mean(np.abs(d)<1e-8)))
        if z.shape[axis]>=3:
            d2=np.diff(d,axis=axis)
            curvature.append(float(np.mean(np.abs(d2))))
            a0,a1=np.moveaxis(d,axis,0)[:-1],np.moveaxis(d,axis,0)[1:]
            spikes.append(float(np.mean((a0*a1<0)&(np.minimum(abs(a0),abs(a1))>.2))))
    bend=max(curvature,default=0.); spike=max(spikes,default=0.)
    variation=float(np.mean(directions)) if directions else 0.
    mixed=(float(np.mean(np.abs(np.diff(np.diff(z,axis=0),axis=1))))
           if min(shape)>1 else None)
    seams=(float(np.mean(np.abs(z[1:,0]-z[:-1,-1]))-directions[-1])
           if min(shape)>1 else None)
    score=max(0.,1.-.45*min(1.,variation*2)-.35*min(1.,bend*2)-.2*spike)
    # A fixed raster plus native directional statistics supports comparisons
    # without storing all raw cells. Preserve short axes instead of inventing
    # a second dimension for curves.
    ny,nx=shape; tx=np.linspace(0,1,min(nx,16));ty=np.linspace(0,1,min(ny,16))
    h=np.stack([np.interp(tx,np.linspace(0,1,nx),r) for r in z])
    raster=np.stack([np.interp(ty,np.linspace(0,1,ny),r) for r in h.T],axis=1)
    return dict(score=score,constant=False,profile=raster.tolist(),
                flat_fraction=float(np.mean(flat)) if flat else 0.,
                directions=directions,curvature=bend,spike_fraction=spike,
                mixed_curvature=mixed,row_seam_contrast=seams)


def fit_affine_scaling(raw_values, physical_values, *, tolerance=1e-6):
    """Fit on alternating unique raw levels; validate on held-out levels.

    Returns no conversion for nonlinear, insufficient or contradictory data.
    It cannot identify a physical unit from raw ECU bytes alone.
    """
    if type(tolerance) not in (int,float) or not math.isfinite(tolerance) or not 0<tolerance<=.01:
        raise ValueError("invalid scale tolerance")
    x,y=_vector(raw_values),_vector(physical_values)
    if x.shape!=y.shape:raise ValueError("scale length mismatch")
    ux,inv=np.unique(x,return_inverse=True)
    if len(ux)<4:return None
    lo=np.full(len(ux),np.inf);hi=np.full(len(ux),-np.inf)
    np.minimum.at(lo,inv,y);np.maximum.at(hi,inv,y)
    span=float(np.ptp(y))
    if span==0 or np.max(hi-lo)>tolerance*span:return None
    uy=(lo+hi)/2
    train=np.arange(len(ux))%2==0
    xt=ux[train];yt=uy[train];xspan=float(np.ptp(xt))
    xc=(xt-xt.mean())/xspan
    factor=float(np.dot(xc,yt-yt.mean())/np.dot(xc,xc)/xspan)
    offset=float(yt.mean()-factor*xt.mean())
    residual=float(np.max(np.abs(factor*x+offset-y))/span)
    heldout=float(np.max(np.abs(factor*ux[~train]+offset-uy[~train]))/span)
    if not all(math.isfinite(v) for v in (factor,offset,residual)) or factor==0 or residual>tolerance:
        return None
    return dict(factor=factor,offset=offset,relative_error=residual,
                heldout_error=heldout,unique_levels=len(ux),raw_range=[float(x.min()),float(x.max())])
