"""Recover headerless inline records from reviewed exact typed axis anchors."""
from collections import defaultdict,Counter
import math
import struct
from .context_transfer import _segments,mapped_digest,_WIDTH
from .similar_records import _values
from .knowledge_similarity import _signature,_distance,_native_peak,_thresholds
from .knowledge import _text
from .function_namer import _TYPES

_FORMAT=dict(uint8="B",int8="b",uint16="H",int16="h",uint32="I",int32="i",float32="f")


def discover_axis_anchors(index,segments,*,group=None,storage_order=None,max_distance=.08,min_margin=.02,
                          max_search_bytes=2**34,max_hits=100000,max_cells=10000000):
    """Find exact full X/Y byte vectors immediately before a changed payload.

    No original firmware or count header is required. Only stored contiguous
    reviewed axes are eligible. 2D order must be independently established.
    Geometry is unchanged; this is reference-assisted, not blind discovery.
    """
    _thresholds(max_distance,min_margin,False,5)
    if group is not None:_text(group,"lineage")
    if storage_order not in (None,"ROW_DIR","COLUMN_DIR"):raise ValueError("invalid storage order")
    for v,cap in ((max_search_bytes,2**40),(max_hits,1000000),(max_cells,100000000)):
        if type(v) is not int or not 1<=v<=cap:raise ValueError("invalid anchor budget")
    src=_segments(segments);digest=mapped_digest(src)
    cache={};groups=defaultdict(list);rejected=Counter();search_bytes=hits=cells=0
    for item,layout in zip(index._items,index._layouts):
        id,sd,lineage,name,fp,sig=item
        if sd==digest:rejected["same_image"]+=1;continue
        typed,axes=layout;e=sig[0]
        if typed is None or axes is None:rejected["missing_layout"]+=1;continue
        at,shape,kind,bo=typed;ny,nx=shape;dim=len(e["axes"])
        if dim==2 and storage_order is None:rejected["storage_order_unknown"]+=1;continue
        if kind not in _WIDTH or len(axes)!=dim or _TYPES[kind]!=e["datatype"]:
            rejected["unsupported_layout"]+=1;continue
        # The stored source axes must be exactly adjacent to one another and
        # the source payload. Do not invent adjacency for external axes.
        chunks=[];cursor=axes[0]["address"];start=cursor
        try:
            for a,values in zip(axes,e["axes"]):
                t=a["datatype"];order=a["byte_order"];n=a["count"]
                if a["address"]!=cursor or n!=len(values) or t not in _WIDTH or order not in ("little","big","not_applicable") or (_WIDTH[t]==1)!=(order=="not_applicable"):
                    raise ValueError("noncontiguous axis")
                vals=values if t=="float32" else [int(v) for v in values]
                if any(v!=w for v,w in zip(vals,values)):raise ValueError("nonintegral axis")
                b=struct.pack((">" if order=="big" else "<")+str(n)+_FORMAT[t],*vals)
                chunks.append(b);cursor+=len(b)
            if cursor!=at:raise ValueError("noncontiguous payload")
        except (ValueError,TypeError,KeyError,OverflowError,struct.error):
            rejected["noncontiguous_or_invalid_axes"]+=1;continue
        prefix=b"".join(chunks)
        if len(prefix)<12 or len(set(prefix))<5:
            rejected["weak_axis_anchor"]+=1;continue
        if prefix not in cache:
            locations=[]
            for base,raw in src:
                search_bytes+=len(raw)
                if search_bytes>max_search_bytes:raise ValueError("axis anchor search budget exceeded")
                pos=raw.find(prefix)
                while pos>=0:
                    hits+=1
                    if hits>max_hits:raise ValueError("axis anchor hit budget exceeded")
                    locations.append((base,raw,pos));pos=raw.find(prefix,pos+1)
            cache[prefix]=locations
        options=[]
        for base,raw,pos in cache[prefix]:
            p=pos+len(prefix);end=p+nx*ny*_WIDTH[kind]
            if end>len(raw):continue
            cells+=nx*ny+sum(map(len,e["axes"]))
            if cells>max_cells:raise ValueError("axis anchor numeric budget exceeded")
            try:
                vals=_values(raw[p:end],kind,bo)
                query=_signature(dict(e,values=vals,storage_order=storage_order or "ROW_DIR"))
                dist=_distance(query,sig,allow_resize=False)
                if dist is None or max(dist)>max_distance or _native_peak(query,sig)>3*max_distance:continue
            except (ValueError,TypeError,OverflowError):continue
            newaxes=[dict(a,address=base+pos+a["address"]-start) for a in axes]
            options.append((max(dist),base+p,newaxes))
        options.sort(key=lambda t:(t[0],t[1]))
        separated=len(options)==1 or len(options)>1 and options[1][0]-options[0][0]>=min_margin
        for j,(score,address,newaxes) in enumerate(options):
            groups[(address,tuple(shape),kind,bo)].append(dict(observation_id=id,source_image=sd,
                name=name,group=lineage,distance=score,axes=newaxes,unique_best=separated and j==0))
    candidates=[];ambiguous=[]
    # Distinct typed layouts at one payload start cannot be resolved by names.
    counts=Counter(k[0] for k in groups)
    for (at,shape,kind,bo),obs in sorted(groups.items()):
        obs.sort(key=lambda r:(r["distance"],r["observation_id"]))
        best=obs[0];names=sorted({r["name"] for r in obs})
        identities={tuple((a["address"],a["count"],a["datatype"],a["byte_order"]) for a in r["axes"]) for r in obs}
        unique=counts[at]==1 and len(names)==1 and len(identities)==1 and all(r["unique_best"] for r in obs)
        name=names[0] if unique and group is not None and any(r["group"]==group for r in obs) else None
        row=dict(address=at,shape=list(shape),datatype=kind,byte_order=bo,
                 axes=best["axes"] if len(identities)==1 else [],storage_order=storage_order or "ROW_DIR",
                 name=name,name_alternatives=names,observations=obs,reference_assisted=True,
                 verified_function=False,verified_axes=False)
        (candidates if unique else ambiguous).append(row)
    return dict(schema_version=1,backend="knowledge_axis_anchors",address_kind="mapped_addresses",
                image_sha256=digest,snapshot_sha256=index.snapshot_sha256,candidates=candidates,
                ambiguous=ambiguous,rejected=dict(rejected),search_bytes_budgeted=search_bytes,
                axis_hits=hits,compared_cells=cells,truncated=False,verified_function=False)
