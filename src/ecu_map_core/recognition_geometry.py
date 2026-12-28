"""Bounded axis-coordinate matching and payload interval competition."""
import math
import numpy as np
from .context_transfer import _WIDTH


def native_axis_surface(values,shape,axes,order):
    """Retain a small native-knot surface for resolution-change comparisons."""
    if (not axes or math.prod(shape)>4096 or
        (shape[0]>1 and order not in ("ROW_DIR","COLUMN_DIR"))):
        return None
    z=np.asarray(values,dtype=float).reshape(shape,order="F" if order=="COLUMN_DIR" else "C")
    span=float(np.ptp(z))
    if span<=0:return None
    return (z-z.min())/span


def _sample(z,axes,targets):
    """Interpolate at normalized axis knots, not evenly spaced array indices."""
    x=axes[0]["knots"];tx=targets[0]["knots"]
    h=np.stack([np.interp(tx,x,r) for r in z])
    if len(axes)==1:return h
    y=axes[1]["knots"];ty=targets[1]["knots"]
    return np.stack([np.interp(ty,y,r) for r in h.T],axis=1)


def resized_distance(a,b):
    """Bidirectional native-knot residual between different grid resolutions.

    Only matching-dimensional, axis-bearing maps, at most 2x size change
    per dimension. Row/column layout may differ if both are known. Any
    unexplained native peak contributes to the distance, including between
    coarse knots. A similarity match never proves the function or units.
    """
    if (a["shape"]==b["shape"] or a["native"] is None or b["native"] is None or
        len(a["axis"])!=len(b["axis"]) or
        any(max(x,y)>2*min(x,y) for x,y in zip(a["shape"],b["shape"])) or
        any(x["direction"]!=y["direction"] for x,y in zip(a["axis"],b["axis"]))):
        return None
    distances=[]
    for p,q in ((a,b),(b,a)):
        d=p["native"]-_sample(q["native"],q["axis"],p["axis"])
        distances.extend((float(np.sqrt(np.mean(d*d))),float(np.max(np.abs(d)))/2))
    return max(distances)


def overlapping_rivals(rows,*,minimum_overlap,margin,max_checks):
    """Cross-start competition for eligible typed payloads.

    Compare overlap relative to shorter payload, not transitive clusters.
    A strong or near-tied alternative blocks a preference; retain all
    original rows. The caller handles same-start alternatives separately.
    """
    spans=sorted((r["address"],r["address"]+math.prod(r["shape"])*_WIDTH[r["datatype"]],i)
                 for i,r in enumerate(rows) if r["eligible"])
    active=[];rivals={};checks=0
    for start,end,i in spans:
        active=[(a,b,j) for a,b,j in active if b>start]
        for a,b,j in active:
            checks+=1
            if checks>max_checks:raise RuntimeError("intelligence overlap budget exceeded")
            if a==start or min(end,b)-start<minimum_overlap*min(end-start,b-a):continue
            si,sj=rows[i]["rank_score"],rows[j]["rank_score"]
            if sj>=si-margin:rivals[i]=max(rivals.get(i,-1.),sj)
            if si>=sj-margin:rivals[j]=max(rivals.get(j,-1.),si)
        active.append((start,end,i))
    return rivals,checks
