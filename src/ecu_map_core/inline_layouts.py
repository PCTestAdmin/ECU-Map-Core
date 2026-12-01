"""Conservative inline layout reconstruction for the independent scan."""
from bisect import bisect_right
from collections import defaultdict
import math
from .context_transfer import _segments,mapped_digest,_WIDTH as WIDTH
from .fast_scan import broad_profiles
from .similar_records import _values


def recover_inline_layouts(segments,result,*,profiles=None,storage_order=None,
                           max_candidates=10000,max_checks=2000000,max_cells=10000000):
    """Return a separate candidate view; never change detection or guess order.

    Curves have no row/column ambiguity. For 2D tables storage_order must
    be supplied by a caller who has independently established the convention.
    Exactly one typed axis layout is required; all plausible layouts remain
    visible, and ambiguous or conflicting layouts are not promoted.
    """
    src=_segments(segments);bases=[p for p,_ in src];digest=mapped_digest(src)
    if result.get("address_kind")!="mapped_addresses" or result.get("image_sha256")!=digest:
        raise ValueError("candidate image mismatch")
    if storage_order not in (None,"ROW_DIR","COLUMN_DIR"):
        raise ValueError("invalid storage order")
    for value,cap in ((max_candidates,100000),(max_checks,20000000),(max_cells,100000000)):
        if type(value) is not int or not 1<=value<=cap:raise ValueError("invalid work limit")
    profiles=tuple(broad_profiles() if profiles is None else profiles)
    if not 1<=len(profiles)<=128:raise ValueError("invalid profile count")
    indexed=defaultdict(set)
    for p in profiles:
        if not isinstance(p,(tuple,list)) or len(p) not in (5,6):
            raise ValueError("invalid profile")
        dim,ct,xt,yt,zt=p[:5];pad=p[5] if len(p)==6 else 0
        if dim not in (1,2) or ct not in ("uint8","uint16","uint32") or xt not in WIDTH or zt not in WIDTH or (dim==1 and yt is not None) or (dim==2 and yt not in WIDTH) or type(pad) is not int or not 0<=pad<=8:
            raise ValueError("invalid inline profile")
        indexed[dim,zt].add((ct,xt,yt,pad))
    rows=result.get("candidates")
    if not isinstance(rows,list) or len(rows)>max_candidates:raise ValueError("inline layout candidate budget")
    out=[];audit=[];checks=cells=0
    for row in rows:
        at=row["address"];ny,nx=row["shape"];kind=row["datatype"];bo=row["byte_order"]
        if any(type(n) is not int for n in (at,ny,nx)) or not 0<=at<2**64 or not 1<=ny<=1024 or not 1<=nx<=1024 or kind not in WIDTH or bo not in ("little","big","not_applicable") or (WIDTH[kind]==1)!=(bo=="not_applicable"):
            raise ValueError("invalid candidate identity")
        j=bisect_right(bases,at)-1
        if j<0 or at+ny*nx*WIDTH[kind]>bases[j]+len(src[j][1]):
            raise ValueError("candidate outside mapped storage")
        item=dict(row)
        # Native and explicit evidence must not be overwritten. Hybrid rows
        # without native observations can be recovered from inline evidence.
        if row.get("studio_observations") or "axes" in row or "storage_order" in row or "inline" not in row.get("sources",[]) or row.get("type_ambiguous") or row.get("axis_conflict") or not 2<=nx<=64 or not 1<=ny<=64:
            out.append(item);continue
        base,raw=src[j];pos=at-base;dim=1 if ny==1 else 2
        options={}
        for ct,xt,yt,pad in sorted(indexed[dim,kind]):
            cw,xw=WIDTH[ct],WIDTH[xt];yw=WIDTH[yt] if yt else 0
            start=pos-dim*cw-pad-nx*xw-ny*yw
            if start<0:continue
            for order in (("little","big") if bo=="not_applicable" and max(cw,xw,yw)>1 else ("little",) if bo=="not_applicable" else (bo,)):
                checks+=1
                if checks>max_checks:raise ValueError("layout check budget exceeded")
                if _values(raw[start:start+dim*cw],ct,order)!=((nx,) if dim==1 else (nx,ny)):
                    continue
                cursor=start+dim*cw+pad;axes=[]
                for count,typ in ((nx,xt),(ny,yt))[:dim]:
                    width=WIDTH[typ];cells+=count
                    if cells>max_cells:raise ValueError("layout cell budget exceeded")
                    try:values=_values(raw[cursor:cursor+count*width],typ,order)
                    except ValueError:break
                    if not (all(a<b for a,b in zip(values,values[1:])) or all(a>b for a,b in zip(values,values[1:]))):break
                    axes.append(dict(address=base+cursor,count=count,datatype=typ,byte_order=order if width>1 else "not_applicable"))
                    cursor+=count*width
                if len(axes)!=dim or cursor!=pos:continue
                key=tuple((a["address"],a["count"],a["datatype"],a["byte_order"]) for a in axes)
                options.setdefault(key,dict(axes=axes,header_candidates=[]))["header_candidates"].append(dict(record_start=base+start,count_datatype=ct,count_byte_order=order if cw>1 else "not_applicable",padding=pad))
        layouts=list(options.values())
        status="no_inline_layout" if not layouts else "ambiguous_inline_layout" if len(layouts)>1 else "storage_order_unknown" if dim==2 and storage_order is None else "unique_inline_layout_hypothesis"
        if status=="unique_inline_layout_hypothesis":
            item.update(axes=layouts[0]["axes"],packed=True,storage_order=storage_order or "ROW_DIR",
                        layout_evidence="counted_inline_profile",verified_axes=False)
        out.append(item)
        audit.append(dict(address=at,shape=[ny,nx],datatype=kind,byte_order=bo,status=status,alternatives=layouts))
    return dict(result,candidates=out,inline_layout_audit=audit,
                inline_layout_checks=checks,inline_layout_cells=cells,verified_function=False)
