"""Recover headerless contiguous axes and payloads from bounded mapped gaps.

Only relative typed storage templates are reused, never source axis values
or names. Exact boundary fit is a constraint, not proof of a record.
"""
from bisect import bisect_right
from collections import defaultdict, Counter
import math
from .context_transfer import _segments, mapped_digest, _WIDTH as W
from .layout_catalog import _geometry, _direction
from .similar_records import _values


def _templates(catalog):
    if (catalog.get("schema_version") != 1 or
        catalog.get("backend") != "reviewed_layout_catalog" or
        not isinstance(catalog.get("profiles"), list) or
        len(catalog["profiles"]) > 10000):
        raise ValueError("invalid reviewed catalog")
    out = defaultdict(set)
    for r in catalog["profiles"]:
        if r.get("inferred", False) is not False or type(r.get("support")) is not int or r["support"] < 1:
            raise ValueError("use original reviewed catalog")
        _geometry(r["shape"],r["datatype"],r["byte_order"],r["count_datatype"],
                  r["count_byte_order"],r["padding"],r["axes"])
        key=(r["datatype"],r["byte_order"],tuple(tuple(v) for v in r["axes"]))
        out[key].add(tuple(r["shape"]))
    return out


def _seed_gaps(src, boundaries, max_gap, max_seeds):
    if (boundaries.get("address_kind") != "mapped_addresses" or
        boundaries.get("image_sha256") != mapped_digest(src)):
        raise ValueError("boundary image mismatch")
    spans=boundaries.get("spans")
    if not isinstance(spans,list) or len(spans)>max_seeds:
        raise ValueError("invalid boundary population")
    bases=[a for a,_ in src]; groups=defaultdict(list)
    for span in spans:
        if not isinstance(span,(list,tuple)) or len(span)!=2:
            raise ValueError("invalid boundary span")
        a,b=span
        if type(a) is not int or type(b) is not int or not a<b:
            raise ValueError("invalid boundary span")
        i=bisect_right(bases,a)-1
        if i<0 or b>bases[i]+len(src[i][1]):
            raise ValueError("boundary crosses mapped segment")
        groups[i].append((a,b))
    for i,spans in sorted(groups.items()):
        merged=[]
        for a,b in sorted(set(spans)):
            if merged and a<=merged[-1][1]:
                merged[-1]=(merged[-1][0],max(b,merged[-1][1]))
            else:merged.append((a,b))
        for (_,left),(right,_) in zip(merged,merged[1:]):
            if 4<=right-left<=max_gap:
                yield i,left,right


def _shapes(size,kind,axes,min_axis,max_axis,charge):
    """Solve exact byte-length equation rather than enumerate all nx,ny."""
    xw=W[axes[0][0]];zw=W[kind]
    if len(axes)==1:
        charge(1)
        n,rem=divmod(size,xw+zw)
        if not rem and min_axis<=n<=max_axis:yield (1,n)
        return
    yw=W[axes[1][0]]
    for nx in range(min_axis,max_axis+1):
        charge(1)
        rest=size-nx*xw
        if rest<=0:break
        ny,rem=divmod(rest,yw+nx*zw)
        if not rem and min_axis<=ny<=max_axis:yield (ny,nx)


def recover_headerless_gaps(segments,boundaries,catalog,*,payload_starts=None,
                            min_axis=2,max_axis=64,max_gap=65536,
                            use_direction=True,allow_flat_axes=False,
                            max_seeds=100000,max_checks=2000000,
                            max_cells=10000000,max_candidates=100000):
    """Propose one contiguous X[/Y]/Z record filling each bounded gap.

    The caller supplies occupied mapped spans, not target reference labels.
    No padding, dimensions header, fixed or external axes, or row/column
    order is inferred. Optional independently obtained payload starts are
    a strict filter. All competing interpretations of a gap are retained
    in the ambiguous bucket, even when they share the same typed payload.
    """
    for value,lo,hi in ((min_axis,2,64),(max_axis,2,64),(max_gap,4,65536),
                        (max_seeds,1,100000),(max_checks,1,10000000),
                        (max_cells,1,100000000),(max_candidates,1,200000)):
        if type(value) is not int or not lo<=value<=hi:raise ValueError("invalid recovery limit")
    if min_axis>max_axis or type(use_direction) is not bool or type(allow_flat_axes) is not bool:
        raise ValueError("invalid recovery options")
    src=_segments(segments);digest=mapped_digest(src);patterns=_templates(catalog)
    starts=None
    if payload_starts is not None:
        if not isinstance(payload_starts,(list,tuple,set)) or len(payload_starts)>100000:
            raise ValueError("invalid payload anchors")
        bases=[a for a,_ in src];starts=set()
        for p in payload_starts:
            if type(p) is not int:raise ValueError("invalid payload anchor")
            j=bisect_right(bases,p)-1
            if j<0 or p>=bases[j]+len(src[j][1]):raise ValueError("unmapped payload anchor")
            starts.add(p)
    checks=cells=gaps=total=0
    candidates=[];ambiguous=[];rejected=Counter()
    def charge(n):
        nonlocal checks
        checks+=n
        if checks>max_checks:raise ValueError("geometry check budget exceeded")
    def decode(raw,p,n,t,b):
        nonlocal cells
        cells+=n
        if cells>max_cells:raise RuntimeError("numeric cell budget exceeded")
        return _values(raw[p:p+n*W[t]],t,b)
    for i,left,right in _seed_gaps(src,boundaries,max_gap,max_seeds):
        gaps+=1;base,data=src[i];raw=data[left-base:right-base];options={}
        for (kind,bo,axes),observed in sorted(patterns.items()):
            for ny,nx in _shapes(len(raw),kind,axes,min_axis,max_axis,charge):
                dims=[nx] if len(axes)==1 else [nx,ny]
                offset=sum(n*W[t] for n,(t,b,d) in zip(dims,axes))
                at=left+offset
                if starts is not None and at not in starts:
                    rejected["payload_anchor_mismatch"]+=1;continue
                cursor=0;axis_rows=[];valid=True
                try:
                    for n,(t,b,d) in zip(dims,axes):
                        values=decode(raw,cursor,n,t,b);direction=_direction(values)
                        if (not allow_flat_axes and direction=="flat") or (use_direction and direction!=d):
                            valid=False;break
                        axis_rows.append(dict(address=left+cursor,count=n,datatype=t,byte_order=b,
                                              direction=direction))
                        cursor+=n*W[t]
                    if not valid:rejected["axis_direction"]+=1;continue
                    decode(raw,cursor,nx*ny,kind,bo)
                except RuntimeError as exc:
                    raise ValueError(str(exc)) from exc
                except ValueError:
                    rejected["invalid_numeric_layout"]+=1;continue
                key=(at,ny,nx,kind,bo,tuple((a["address"],a["count"],a["datatype"],a["byte_order"]) for a in axis_rows))
                if key in options:continue
                if total>=max_candidates:raise ValueError("recovery candidate budget exceeded")
                total+=1
                options[key]=dict(address=at,shape=[ny,nx],datatype=kind,byte_order=bo,
                                  axes=axis_rows,record_start=left,record_end=right,
                                  observed_shape=(ny,nx) in observed,
                                  payload_anchor_matched=starts is not None,name=None,
                                  verified_axes=False,verified_function=False)
        rows=list(options.values())
        if not rows:rejected["unresolved_gap"]+=1;continue
        for r in rows:r["competing_interpretations"]=len(rows)
        (candidates if len(rows)==1 else ambiguous).extend(rows)
    return dict(schema_version=1,backend="headerless_gap_recovery",
                address_kind="mapped_addresses",image_sha256=digest,
                candidates=candidates,ambiguous=ambiguous,
                diagnostics=dict(gaps_examined=gaps,templates=len(patterns),
                                 geometry_checks=checks,compared_cells=cells,
                                 rejected=dict(rejected),truncated=False),
                reference_assisted=True,verified_function=False)
