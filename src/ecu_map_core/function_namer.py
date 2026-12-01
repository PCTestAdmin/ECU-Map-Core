"""Locally learned function-name hypotheses from decoded table topology."""
from collections import defaultdict
import math
import numpy as np
from .semantic import semantic_features, fingerprint
from .context_transfer import _segments, mapped_digest, _WIDTH
from .similar_records import _values, _span

FEATURE_COUNT=56
_TYPES=dict(uint8="UBYTE",int8="SBYTE",uint16="UWORD",int16="SWORD",
            uint32="ULONG",int32="SLONG",float32="FLOAT32_IEEE")


def function_features(example):
    """30 legacy numeric features plus 26 order-aware surface features."""
    # Validate the original decoded record before canonicalizing storage.
    fingerprint(example)
    axes=example["axes"]
    order=example.get("storage_order")
    if order not in ("ROW_DIR","COLUMN_DIR"):
        raise ValueError("explicit storage order required")
    nx=len(axes[0]);ny=len(axes[1]) if len(axes)==2 else 1
    for axis in axes:
        d=np.diff(np.asarray(axis,dtype=float))
        if not (np.all(d>0) or np.all(d<0)):
            raise ValueError("strict monotonic axis required")
    raw=np.ascontiguousarray(np.asarray(example["values"],dtype=float).reshape((ny,nx),order="C" if order=="ROW_DIR" else "F"))
    base=semantic_features(dict(example,values=raw.ravel().tolist(),storage_order="ROW_DIR"))
    z=(raw-raw.min())/max(float(np.ptp(raw)),1e-30)
    # Resampled coarse surface in logical X/Y order, not file order.
    grid=np.linspace(0,1,4)
    h=np.stack([np.interp(grid,np.linspace(0,1,nx),row) for row in z])
    surface=np.stack([np.interp(grid,np.linspace(0,1,ny),col) for col in h.T],axis=1)
    def gradients(d):
        return [float(d.mean()),float(np.abs(d).mean()),float(d.std()),float((d>0).mean())] if d.size else [0.]*4
    dx=np.diff(z,axis=1);dy=np.diff(z,axis=0)
    curvature=lambda d:float(np.abs(d).mean()) if d.size else 0.
    extra=np.r_[surface.ravel(),gradients(dx),gradients(dy),
                curvature(np.diff(z,n=2,axis=1)),curvature(np.diff(z,n=2,axis=0))]
    out=np.r_[base,extra]
    if out.shape!=(FEATURE_COUNT,) or not np.isfinite(out).all():
        raise ValueError("invalid function features")
    return out


def _samples(rows):
    unique=defaultdict(list)
    for i,r in enumerate(rows):
        if i>=100000:raise ValueError("training row budget")
        label=r.get("name");group=r.get("group")
        if r.get("reviewed") is not True:
            continue
        if not isinstance(label,str) or not label.strip() or len(label)>256 or not isinstance(group,str) or not group.strip() or len(group)>256:
            raise ValueError("reviewed name and lineage group required")
        e=r["example"];x=function_features(e)
        unique[np.round(x,10).tobytes()].append((x,label,group,fingerprint(e)))
    # Duplicate numeric vectors are counted once. Conflicting labels are
    # excluded; repeated vectors cannot manufacture lineage support.
    result=[]
    for rr in unique.values():
        if len({r[1] for r in rr})==1:
            result.append(rr[0])
    return result


def fit_function_namer(rows,*,min_groups=2,min_examples=4):
    """Train a portable group-balanced nearest-prototype classifier locally."""
    if type(min_groups) is not int or not 2<=min_groups<=100 or type(min_examples) is not int or not 4<=min_examples<=1000:
        raise ValueError("invalid support thresholds")
    samples=_samples(rows);groups=defaultdict(list)
    for x,label,group,_ in samples:groups[label].append((x,group))
    groups={k:v for k,v in groups.items() if len(v)>=min_examples and len({g for _,g in v})>=min_groups}
    if not 2<=len(groups)<=256:raise ValueError("at least two independently supported names required")
    all_x=np.stack([x for rr in groups.values() for x,_ in rr])
    mean=all_x.mean(0);scale=np.maximum(all_x.std(0),0.05)
    # Both feature blocks contribute, with extra emphasis on spatial shape.
    weights=np.r_[np.full(30,0.5),np.full(26,2.)]
    names=sorted(groups);centers=[];radii=[];counts=[]
    for name in names:
        by_group=defaultdict(list)
        z=[]
        for x,g in groups[name]:
            value=(x-mean)/scale;by_group[g].append(value);z.append(value)
        center=np.stack([np.mean(v,axis=0) for v in by_group.values()]).mean(0)
        distances=np.sqrt(np.average((np.stack(z)-center)**2,axis=1,weights=weights))
        centers.append(center.tolist());radii.append(float(distances.max()+0.35));counts.append(len(by_group))
    return dict(schema_version=1,backend="topology_function_namer",feature_count=FEATURE_COUNT,
                names=names,mean=mean.tolist(),scale=scale.tolist(),centers=centers,
                radii=radii,group_counts=counts,training_count=sum(map(len,groups.values())))


def _model_arrays(model):
    if not isinstance(model,dict) or model.get("schema_version")!=1 or model.get("backend")!="topology_function_namer" or model.get("feature_count")!=FEATURE_COUNT:
        raise ValueError("invalid function naming model")
    names=model.get("names")
    if not isinstance(names,list) or not 2<=len(names)<=256 or any(not isinstance(n,str) or not n.strip() or len(n)>256 for n in names) or len(set(names))!=len(names):
        raise ValueError("invalid names")
    mean,scale,centers,radii=[np.asarray(model[k],dtype=float) for k in ("mean","scale","centers","radii")]
    if mean.shape!=(FEATURE_COUNT,) or scale.shape!=mean.shape or centers.shape!=(len(names),FEATURE_COUNT) or radii.shape!=(len(names),) or not all(np.isfinite(v).all() for v in (mean,scale,centers,radii)) or np.any(scale<=0) or np.any(radii<=0):
        raise ValueError("invalid function model arrays")
    return names,mean,scale,centers,radii


def _predict(x,arrays,min_margin):
    names,mean,scale,centers,radii=arrays
    weights=np.r_[np.full(30,0.5),np.full(26,2.)]
    distances=np.sqrt(np.average(((x-mean)/scale-centers)**2,axis=1,weights=weights))
    best,second=np.argsort(distances)[:2]
    d=float(distances[best]);margin=float(distances[second]-d)
    accepted=d<=radii[best] and margin>=min_margin
    return dict(name_hypothesis=names[best] if accepted else None,
                status="learned_name_hypothesis" if accepted else "unknown_or_ambiguous",
                alternatives=[dict(name=names[i],distance=float(distances[i])) for i in np.argsort(distances)[:3]],
                distance=d,margin=margin,verified_function=False)


def predict_function_name(example,model,*,min_margin=0.15):
    if type(min_margin) not in (int,float) or not math.isfinite(min_margin) or not 0<min_margin<=10:
        raise ValueError("invalid name margin")
    return _predict(function_features(example),_model_arrays(model),min_margin)


def evaluate_function_namer(train,test,*,min_margin=0.15):
    """Require disjoint caller-defined lineage groups and drop duplicates."""
    if type(min_margin) not in (int,float) or not math.isfinite(min_margin) or not 0<min_margin<=10:
        raise ValueError('invalid name margin')
    train,test=list(train),list(test)
    if {r["group"] for r in train if r.get("reviewed") is True}&{r["group"] for r in test if r.get("reviewed") is True}:
        raise ValueError("training/test lineage overlap")
    model=fit_function_namer(train);arrays=_model_arrays(model)
    seen_vectors={np.round(function_features(r["example"]),10).tobytes() for r in train if r.get("reviewed") is True}
    seen_fingerprints={fingerprint(r["example"]) for r in train if r.get("reviewed") is True}
    total=accepted=correct=unseen=excluded=0
    for x,label,_,key in _samples(test):
        if key in seen_fingerprints or np.round(x,10).tobytes() in seen_vectors:
            excluded+=1;continue
        total+=1;unseen+=int(label not in model["names"])
        p=_predict(x,arrays,min_margin)["name_hypothesis"]
        accepted+=int(p is not None);correct+=int(p==label)
    return dict(test_count=total,accepted=accepted,correct=correct,wrong=accepted-correct,
                unknown=total-accepted,unseen_name=unseen,duplicate_excluded=excluded),model


_NATIVE_TYPES=dict(u8="uint8",s8="int8",u16="uint16",s16="int16",
                   u32="uint32",s32="int32",f32="float32")


def _native_layout(row,read):
    """Use only mutually consistent native axis metadata and stored bytes."""
    observations=row.get("studio_observations")
    if not isinstance(observations,list) or not 1<=len(observations)<=32:
        raise ValueError("no bounded native layouts")
    options=[]
    ny,nx=row["shape"];kind=row["datatype"]
    for obs in observations:
        record=obs["record"];base=obs["scan_base_address"];size=obs["scan_image_bytes"]
        dtype=record["dtype"]
        if (type(base) is not int or base<0 or type(size) is not int or size<=0 or
            type(record["offset"]) is not int or base+record["offset"]!=row["address"] or
            (record["rows"],record["cols"])!=(ny,nx) or _NATIVE_TYPES[dtype]!=kind or
            record["endian"] not in ("little","big") or
            (record["endian"] if _WIDTH[kind]>1 else "not_applicable")!=row["byte_order"] or
            record["major_stride_bits"] not in (0,8*_WIDTH[kind]) or record["minor_stride_bits"]!=0 or
            any(t!=dtype for t in record.get("dtype_alternatives",[]))):
            raise ValueError("conflicting native payload layout")
        storage={"row-major":"ROW_DIR","column-major":"COLUMN_DIR"}[record["storage_order"]]
        axes=[]
        for axis,count in (("x",nx),("y",ny)):
            if axis=="y" and ny==1:continue
            offset=record["axis_"+axis+"_offset"]
            typ=_NATIVE_TYPES[record["axis_"+axis+"_dtype"]]
            w=_WIDTH[typ];step=record["axis_"+axis+"_step"]
            stated=record["axes_"+axis]
            if (not record.get("axis_"+axis+"_type_source") or type(offset) is not int or
                not 0<=offset<=size-count*w or step not in (0,w) or
                not isinstance(stated,list) or len(stated)!=count):
                raise ValueError("incomplete native axis")
            # Native axis byte order is not independently stated. Confirm it
            # against the actual recorded raw points; refuse ambiguous reads.
            matches=[]
            for bo in (("not_applicable",) if w==1 else ("little","big")):
                values=read(base+offset,count,typ,bo)
                if tuple(stated)==values:
                    matches.append(bo)
            if len(matches)!=1:raise ValueError("axis byte order not corroborated")
            axes.append(dict(address=base+offset,count=count,datatype=typ,byte_order=matches[0]))
        options.append((axes,storage))
    if any(x!=options[0] for x in options[1:]):
        raise ValueError("conflicting native layouts")
    return options[0]


def _decode_mapped_candidates(segments,result,*,max_candidates=10000,max_cells=10000000):
    """Annotate mapped candidates with explicitly decoded axis/layout metadata.

    No source reference image is required at inference. Missing or ambiguous
    axes/storage order remain unscored. Existing names and discovery decisions
    are never changed. No physical scaling or unknown axis types are guessed.
    """
    src=_segments(segments);digest=mapped_digest(src)
    if result.get("address_kind")!="mapped_addresses" or result.get("image_sha256")!=digest:
        raise ValueError("candidate image mismatch")
    if type(max_candidates) is not int or not 1<=max_candidates<=100000 or type(max_cells) is not int or not 1<=max_cells<=100000000:
        raise ValueError("invalid naming limits")
    rows=result.get("candidates")
    if not isinstance(rows,list) or len(rows)>max_candidates:raise ValueError("candidate naming budget")
    out=[];cells=0
    def read(at,n,kind,order):
        if type(at) is not int or type(n) is not int or at<0 or not 2<=n<=4096 or kind not in _WIDTH or order not in ("little","big","not_applicable") or (_WIDTH[kind]==1)!=(order=="not_applicable"):
            raise ValueError("invalid typed storage")
        return _values(_span(src,at,n*_WIDTH[kind]),kind,order)
    for row in rows:
        try:
            at=row["address"];ny,nx=row["shape"];kind=row["datatype"];order=row["byte_order"]
            key=dict(address=at,shape=[ny,nx],datatype=kind,byte_order=order)
        except (KeyError,TypeError,ValueError):
            raise ValueError("malformed candidate identity")
        try:
            if any(type(n) is not int for n in (nx,ny)) or not 2<=nx<=1024 or not 1<=ny<=1024 or not 4<=nx*ny<=4096 or kind not in _WIDTH or row.get("axis_conflict") or row.get("type_ambiguous"):
                raise ValueError("unsupported layout")
            cells+=nx*ny+nx+(ny if ny>1 else 0)
            if "axes" in row or "storage_order" in row:
                if row.get("packed") is not True:
                    raise ValueError("packed storage must be explicit")
                axes=row["axes"];storage=row["storage_order"]
            else:
                obs=row.get("studio_observations")
                if not isinstance(obs,list) or not 1<=len(obs)<=32:
                    raise ValueError("missing native observations")
                cells+=2*len(obs)*(nx+(ny if ny>1 else 0))
                if cells>max_cells:raise RuntimeError("naming numeric budget exceeded")
                axes,storage=_native_layout(row,read)
            if len(axes)!=(1 if ny==1 else 2) or storage not in ("ROW_DIR","COLUMN_DIR"):
                raise ValueError("unsupported axis layout")
            if cells>max_cells:raise RuntimeError("naming numeric budget exceeded")
            values=read(at,nx*ny,kind,order);axis_values=[]
            occupied=[(at,at+nx*ny*_WIDTH[kind])]
            for i,a in enumerate(axes):
                if a["count"]!=(nx if i==0 else ny):raise ValueError("axis shape mismatch")
                decoded=read(a["address"],a["count"],a["datatype"],a["byte_order"])
                lo=a["address"];hi=lo+a["count"]*_WIDTH[a["datatype"]]
                if any(lo<end and start<hi for start,end in occupied):
                    raise ValueError("overlapping axis/payload storage")
                occupied.append((lo,hi));axis_values.append(decoded)
            example=dict(axes=axis_values,values=values,datatype=_TYPES[kind],storage_order=storage)
            function_features(example)
            decoded=dict(example=example,axes=axes)
        except (KeyError,TypeError,ValueError,OverflowError):
            decoded=dict(example=None,axes=[])
        out.append(dict(key,existing_name=row.get("name"),**decoded))
    return digest,out


def name_mapped_candidates(segments,result,model,*,min_margin=0.15,max_candidates=10000,max_cells=10000000):
    """Annotate mapped candidates without changing detection or existing names."""
    if type(min_margin) not in (int,float) or not math.isfinite(min_margin) or not 0<min_margin<=10:
        raise ValueError("invalid name margin")
    arrays=_model_arrays(model)
    digest,rows=_decode_mapped_candidates(segments,result,max_candidates=max_candidates,max_cells=max_cells)
    out=[]
    for r in rows:
        prediction=_predict(function_features(r["example"]),arrays,min_margin) if r["example"] is not None else dict(name_hypothesis=None,status="unscored_layout",verified_function=False)
        out.append(dict({k:v for k,v in r.items() if k not in ("example","axes")},**prediction))
    return dict(schema_version=1,backend="learned_function_names",address_kind="mapped_addresses",image_sha256=digest,annotations=out,verified_function=False)
