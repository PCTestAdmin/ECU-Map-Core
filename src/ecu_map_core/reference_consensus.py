"""Conservative consensus across separate reviewed neighborhood transfers."""
from collections import defaultdict,Counter
import math
import re
from .context_transfer import _segments,mapped_digest,_WIDTH as W
from .neighborhood_transfer import _Image


def _storage(kind,order):
    if kind not in W or order not in ("little","big","not_applicable") or (W[kind]==1)!=(order=="not_applicable"):
        raise ValueError("invalid typed storage")
    return W[kind]


def _parse_row(r,image):
    at=r.get("address");shape=r.get("shape");kind=r.get("datatype");bo=r.get("byte_order")
    if type(at) is not int or not isinstance(shape,(list,tuple)) or len(shape)!=2 or any(type(n) is not int or not 1<=n<=1024 for n in shape) or math.prod(shape)>65536:
        raise ValueError("invalid reference geometry")
    if image.segment(at,math.prod(shape)*_storage(kind,bo)) is None:raise ValueError("reference outside target")
    names=r.get("name_alternatives");name=r.get("name")
    if not isinstance(names,list) or not 1<=len(names)<=256 or any(not isinstance(n,str) or not n.strip() or len(n)>256 for n in names) or (name is not None and set(names)!={name}):
        raise ValueError("invalid reference names")
    axes=r.get("axes",[]);order=r.get("storage_order")
    if order not in ("ROW_DIR","COLUMN_DIR",None) or not isinstance(axes,list) or len(axes)>2 or (len(axes)==1 and shape[0]!=1):
        raise ValueError("invalid reference layout")
    parsed=[]
    for j,a in enumerate(axes):
        p=a.get("address");n=a.get("count");t=a.get("datatype");b=a.get("byte_order")
        if type(n) is not int or n!=shape[1-j]:raise ValueError("invalid axis count")
        w=_storage(t,b)
        if p is not None and (type(p) is not int or image.segment(p,n*w) is None):raise ValueError("axis outside target")
        parsed.append((p,n,t,b))
    for flag in ("axis_conflict","location_ambiguous"):
        if type(r.get(flag,False)) is not bool:raise ValueError("invalid conflict flag")
    return (at,tuple(shape),kind,bo),tuple(sorted(set(names))),name,tuple(parsed),order


def _layout_consensus(rows):
    # Compare every known component. A complete layout must be supplied
    # by at least one source; complementary partial axes are not stitched.
    orders={r["storage_order"] for r in rows if r["storage_order"] is not None}
    layouts=[r["axes"] for r in rows if r["axes"]]
    lengths={len(a) for a in layouts}
    conflict=any(r["axis_conflict"] for r in rows) or len(orders)>1 or len(lengths)>1
    if len(lengths)==1:
        for j in range(next(iter(lengths))):
            specs={a[j][1:] for a in layouts}
            addresses={a[j][0] for a in layouts if a[j][0] is not None}
            conflict|=len(specs)>1 or len(addresses)>1
    full={a for a in layouts if all(v[0] is not None for v in a)}
    if conflict:return (),None,False,True
    order=next(iter(orders)) if orders else None
    if len(full)==1:
        a=next(iter(full))
        # The complete tuple and storage order must coexist in one source.
        complete=order is not None and any(r["axes"]==a and r["storage_order"]==order for r in rows)
        return a,order,complete,False
    if len(set(layouts))==1:return layouts[0],order,False,False
    return (),order,False,False


def fuse_neighborhood_transfers(segments,documents,*,min_sources=1,max_rows=100000):
    """Combine complete per-source transfer results without majority overrides.

    Source image digests deduplicate input documents, not software lineage.
    Named support requires explicit same-lineage attestation in that source.
    Conflicting names, locations, storage orders or axes abstain. A full
    axis tuple must come from a single source, even if partial views agree.
    Results stay separate from blind discovery and are not verified maps.
    """
    if type(min_sources) is not int or not 1<=min_sources<=16 or type(max_rows) is not int or not 1<=max_rows<=100000:
        raise ValueError("invalid consensus budget")
    src=_segments(segments);image=_Image(src);digest=mapped_digest(src)
    seen=set();by=defaultdict(list);locations=defaultdict(set);count=0
    for i,doc in enumerate(documents):
        if i>=16:raise ValueError("source document limit exceeded")
        sd=doc.get("source_image_sha256");lineage=doc.get("same_lineage")
        if (doc.get("backend")!="neighborhood_reference_transfer" or doc.get("address_kind")!="mapped_addresses"
                or doc.get("image_sha256")!=digest or doc.get("truncated") is not False
                or not isinstance(sd,str) or re.fullmatch(r"[0-9a-f]{64}",sd) is None or sd==digest or sd in seen
                or type(lineage) is not bool):
            raise ValueError("invalid, duplicate or incomplete source result")
        seen.add(sd)
        for bucket in ("candidates","ambiguous"):
            rows=doc.get(bucket,[])
            if not isinstance(rows,list):raise ValueError("invalid reference population")
            for j,r in enumerate(rows):
                count+=1
                if count>max_rows:raise ValueError("consensus row budget exceeded")
                k,names,name,axes,order=_parse_row(r,image)
                for n in names:locations[n].add(k)
                by[k].append(dict(source_image_sha256=sd,source_index=i,row_index=j,bucket=bucket,
                                  name=name if lineage and bucket=="candidates" else None,names=names,
                                  axes=axes,storage_order=order,axis_conflict=r.get("axis_conflict",False),
                                  location_ambiguous=r.get("location_ambiguous",False) or bucket=="ambiguous"))
    if not seen:raise ValueError("empty source population")
    candidates=[];ambiguous=[];statuses=Counter()
    for (at,shape,kind,bo),rows in sorted(by.items()):
        names=sorted({n for r in rows for n in r["names"]})
        conflict=len(names)>1 or any(len(locations[n])>1 for n in names) or any(r["location_ambiguous"] for r in rows)
        axes,order,complete,axis_conflict=_layout_consensus(rows)
        support={r["source_image_sha256"] for r in rows if r["name"] is not None}
        status=("conflicting_name_or_location" if conflict else "conflicting_layout" if axis_conflict else
                "insufficient_named_sources" if len(support)<min_sources else "same_lineage_consensus")
        name=names[0] if status=="same_lineage_consensus" else None
        row=dict(address=at,shape=list(shape),datatype=kind,byte_order=bo,name=name,name_alternatives=names,
                 axes=[dict(address=a,count=n,datatype=t,byte_order=b) for a,n,t,b in axes],
                 storage_order=order,all_axes_located=complete and not conflict,axis_conflict=axis_conflict,
                 status=status,source_count=len({r["source_image_sha256"] for r in rows}),
                 named_source_count=len(support),source_observations=rows,
                 reference_assisted=True,verified_function=False,verified_axes=False)
        (ambiguous if conflict or axis_conflict else candidates).append(row);statuses[status]+=1
    return dict(schema_version=1,backend="multi_source_reference_consensus",address_kind="mapped_addresses",
                image_sha256=digest,candidates=candidates,ambiguous=ambiguous,status_counts=dict(statuses),
                source_count=len(seen),min_sources=min_sources,truncated=False,verified_function=False)
