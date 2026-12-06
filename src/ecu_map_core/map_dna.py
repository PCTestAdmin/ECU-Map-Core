"""Scale-independent structural similarity for local review, not naming.

The magnitude-aware knowledge search remains unchanged. This weaker view
can retrieve shapes across numeric storage types and positive affine
rescalings, but cannot establish units, conversion factors or function.
"""
import math
import numpy as np
from .knowledge import _canonical
from .knowledge_similarity import _thresholds


def _resample(z,positions,targets):
    h=np.stack([np.interp(targets[0],positions[0],r) for r in z])
    return np.stack([np.interp(targets[1],positions[1],r) for r in h.T],axis=1) if len(positions)==2 else h


def _shape(example):
    e=_canonical(example)
    a=[np.asarray(x,dtype=float) for x in e["axes"]]
    nx=len(a[0]);ny=len(a[1]) if len(a)==2 else 1
    z=np.asarray(e["values"],dtype=float).reshape(ny,nx)
    span=float(np.ptp(z))
    if span<=0:return None
    positions=[(x-x[0])/(x[-1]-x[0]) for x in a]
    z=(z-z.min())/span
    levels=[_resample(z,positions,[np.linspace(0,1,n)]*len(a)) for n in (8,16)]
    profiles=[np.interp(np.linspace(0,1,16),np.linspace(0,1,len(x)),x) for x in positions]
    return dict(datatype=e["datatype"],shape=[ny,nx],directions=tuple(x[-1]>x[0] for x in a),
                positions=positions,axis_profiles=profiles,surfaces=levels,native=z)


def map_dna(example):
    """Portable multiresolution structural descriptor; keep source-derived data local."""
    s=_shape(example)
    if s is None:return dict(schema_version=1,status="constant_surface",verified_function=False)
    return dict(schema_version=1,status="shape_descriptor",datatype=s["datatype"],shape=s["shape"],
                directions=[bool(v) for v in s["directions"]],
                axis_profiles=[x.tolist() for x in s["axis_profiles"]],
                surfaces=[z.tolist() for z in s["surfaces"]],
                verified_function=False)


def _distance(a,b,allow_resize):
    if a is None or b is None or a["directions"]!=b["directions"]:return None
    if not allow_resize and a["shape"]!=b["shape"]:return None
    if any(max(x,y)>4*min(x,y) for x,y in zip(a["shape"],b["shape"])):return None
    axis=max(float(np.sqrt(np.mean((x-y)**2))) for x,y in zip(a["axis_profiles"],b["axis_profiles"]))
    surface=gradient=0.
    for x,y in zip(a["surfaces"],b["surfaces"]):
        d=x-y
        surface=max(surface,float(np.sqrt(np.mean(d*d))),float(np.max(np.abs(d)))/3)
        for k in (0,1):
            if x.shape[k]>1:
                g=np.diff(d,axis=k)
                gradient=max(gradient,float(np.sqrt(np.mean(g*g))))
    # Bidirectional native-knot residual catches details hidden by raster.
    x,y=a["native"],b["native"]
    native=max(float(np.max(np.abs(x-_resample(y,b["positions"],a["positions"])))),
               float(np.max(np.abs(y-_resample(x,a["positions"],b["positions"])))))
    return dict(axis_distance=axis,surface_distance=surface,gradient_distance=gradient,
                native_peak=native,distance=max(axis,surface,gradient,native/3))


def compare_map_dna(first,second,*,allow_resize=True):
    """Compare shape only; positive scale/offset changes are intentionally ignored."""
    if type(allow_resize) is not bool:raise ValueError("invalid resize option")
    d=_distance(_shape(first),_shape(second),allow_resize)
    return dict(status="shape_comparison" if d is not None else "incompatible_or_constant",
                metrics=d,verified_function=False)


def search_shape_index(index,example,*,allow_resize=True,max_distance=.08,min_margin=.02,
                       limit=5,max_comparisons=10000,max_cells=10000000):
    """Exhaustive reviewed shape retrieval, never a concrete name assignment."""
    _thresholds(max_distance,min_margin,allow_resize,limit)
    for n,cap in ((max_comparisons,10000),(max_cells,100000000)):
        if type(n) is not int or not 1<=n<=cap:raise ValueError("invalid shape search budget")
    query=_shape(example);items=index._items
    if len(items)>max_comparisons:raise ValueError("shape comparison budget exceeded")
    ranked=[];compared=cells=0
    if query is not None:
        for id,digest,group,name,fingerprint,sig in items:
            e=sig[0];cells+=len(e["values"])+query["native"].size
            if cells>max_cells:raise ValueError("shape cell budget exceeded")
            d=_distance(query,_shape(e),allow_resize)
            if d is None:continue
            compared+=1
            ranked.append(dict(observation_id=id,group=group,name=name,datatype=e["datatype"],**d))
    ranked.sort(key=lambda r:(r["distance"],r["name"],r["observation_id"]))
    names={}
    for r in ranked:names.setdefault(r["name"],r)
    best=list(names.values());winner=best[0] if best else None
    margin=best[1]["distance"]-winner["distance"] if len(best)>1 else None
    status=("unknown_shape" if winner is None or winner["distance"]>max_distance else
            "ambiguous_shape" if margin is not None and margin<min_margin else "shape_review_suggestion")
    return dict(schema_version=1,backend="knowledge_shape_review",status=status,name_hypothesis=None,
                alternatives=best[:limit],compared=compared,margin=margin,compared_cells=int(cells),
                snapshot_sha256=index.snapshot_sha256,verified_function=False)
