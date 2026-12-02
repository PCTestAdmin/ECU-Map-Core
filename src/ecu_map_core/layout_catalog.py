"""Reviewed count-layout catalog without stored calibration values or names."""
from collections import defaultdict,Counter
import math
from itertools import product
import struct
import numpy as np
from .fast_scan import _DT
from .context_transfer import _segments,mapped_digest,_WIDTH as W
from .similar_records import _span,_values

_UNSIGNED={"uint8","uint16","uint32"}
_ORDERS={"little","big","not_applicable"}


def _order(t,b):
    if t not in W or b not in _ORDERS or (W[t]==1)!=(b=="not_applicable"):
        raise ValueError("invalid typed storage")
    return b


def _direction(v):
    if all(a==b for a,b in zip(v,v[1:])):return "flat"
    if all(a<=b for a,b in zip(v,v[1:])):return "rising"
    if all(a>=b for a,b in zip(v,v[1:])):return "falling"
    raise ValueError("nonmonotone axis")


def _header(dims,t,b):
    return b"".join(n.to_bytes(W[t],"big" if b=="big" else "little") for n in dims)


def _geometry(shape,kind,bo,ct,cb,pad,axes):
    if not isinstance(shape,(list,tuple)) or len(shape)!=2:raise ValueError("invalid shape")
    ny,nx=shape;dim=len(axes)
    if any(type(n) is not int for n in (nx,ny)) or not 2<=nx<=64 or not 1<=ny<=64 or dim not in (1,2) or (dim==1)!=(ny==1):
        raise ValueError("invalid shape")
    _order(kind,bo);_order(ct,cb)
    if ct not in _UNSIGNED or type(pad) is not int or not 0<=pad<=8:raise ValueError("invalid count layout")
    dims=[nx] if dim==1 else [nx,ny]
    for (t,b,d),n in zip(axes,dims):
        _order(t,b)
        if d not in ("rising","falling","flat") or n<2:raise ValueError("invalid axis")
    return dims,_header(dims,ct,cb)


def fit_layout_catalog(segments,definitions,*,alignment=2,max_records=10000,max_profiles=10000):
    """Learn relative counted layouts from verified bytes and reviewed metadata.

    Exact dimension combinations and observed axis directions are retained.
    No payload values, axis values, absolute addresses or names enter the model.
    The optional alignment is a caller-selected constraint, not architecture inference.
    """
    src=_segments(segments);digest=mapped_digest(src)
    if definitions.get("address_kind")!="mapped_addresses" or definitions.get("image_sha256")!=digest:
        raise ValueError("source image mismatch")
    if type(alignment) is not int or alignment not in (1,2,4,8) or type(max_records) is not int or not 1<=max_records<=100000 or type(max_profiles) is not int or not 1<=max_profiles<=10000:
        raise ValueError("invalid catalog limits")
    groups={};skipped=Counter();seen=set()
    for i,r in enumerate(definitions["candidates"]):
        if i>=max_records:raise ValueError("record budget exceeded")
        try:
            if r.get("reviewed") is not True or r.get("packed") is not True or r.get("external") is not False:
                raise ValueError("not_reviewed_inline")
            start,at=r["record_start"],r["address"]
            if type(start) is not int or type(at) is not int or not 0<=start<at:raise ValueError("invalid addresses")
            shape=tuple(r["shape"]);kind,bo=r["datatype"],r["byte_order"]
            fields=r["count_fields"];axes=r["axes"];dim=len(axes)
            if dim not in (1,2) or len(fields)!=dim:raise ValueError("unsupported counts")
            _,ct,cb,_=fields[0];_order(ct,cb)
            if ct not in _UNSIGNED:raise ValueError("unsupported counts")
            pad=axes[0]["address"]-start-dim*W[ct]
            dims=[shape[1]] if dim==1 else [shape[1],shape[0]]
            if any(type(n) is not int or not 2<=n<=64 for n in dims) or fields!=[[j*W[ct],ct,cb,n] for j,n in enumerate(dims)]:
                raise ValueError("unsupported counts")
            cursor=start+dim*W[ct]+pad;spec=[]
            for axis,n in zip(axes,dims):
                t,b=axis["datatype"],axis["byte_order"];_order(t,b)
                if axis["address"]!=cursor or axis["count"]!=n:raise ValueError("noncontiguous axes")
                vals=_values(_span(src,cursor,n*W[t]),t,b);spec.append((t,b,_direction(vals)));cursor+=n*W[t]
            dims,h=_geometry(shape,kind,bo,ct,cb,pad,spec)
            if cursor!=at or _span(src,start,len(h))!=h:raise ValueError("layout mismatch")
            full=_span(src,start,at-start+math.prod(shape)*W[kind])
            _values(full[at-start:],kind,bo)
            key=(shape,kind,bo,ct,cb,pad,tuple(spec))
            if (start,key) in seen:continue
            seen.add((start,key))
            residues,support=groups.setdefault(key,(set(),[0]))
            residues.add(start%alignment);support[0]+=1
        except (ValueError,TypeError,KeyError,IndexError,OverflowError,struct.error) as exc:
            skipped[str(exc) if isinstance(exc,ValueError) else "invalid_metadata"]+=1
        if len(groups)>max_profiles:raise ValueError("layout profile budget exceeded")
    profiles=[]
    for (shape,kind,bo,ct,cb,pad,axes),(residues,support) in sorted(groups.items()):
        profiles.append(dict(shape=list(shape),datatype=kind,byte_order=bo,count_datatype=ct,count_byte_order=cb,
                             padding=pad,axes=[list(a) for a in axes],residues=sorted(residues),support=support[0]))
    return dict(schema_version=1,backend="reviewed_layout_catalog",alignment=alignment,profiles=profiles,
                skipped=dict(skipped),verified_function=False)


def expand_layout_catalog(model,*,axis_sizes=None,structural_variants=False,max_profiles=10000):
    """Generalize reviewed relative layouts, without target labels or values.

    New geometry/structure hypotheses carry zero reviewed support. Keep the
    original catalog for an independent narrow stage. The optional fallback
    varies one structural choice at a time: count width or header padding.
    """
    if model.get("schema_version")!=1 or model.get("backend")!="reviewed_layout_catalog" or not isinstance(model.get("profiles"),list):
        raise ValueError("invalid catalog")
    alignment=model.get("alignment")
    if type(alignment) is not int or alignment not in (1,2,4,8) or type(structural_variants) is not bool or type(max_profiles) is not int or not 1<=max_profiles<=10000:
        raise ValueError("invalid catalog expansion options")
    rows=model["profiles"]
    if len(rows)>max_profiles:raise ValueError("expanded profile budget exceeded")
    sizes=set();patterns={};out={}
    def key(r):
        return (tuple(r["shape"]),r["datatype"],r["byte_order"],r["count_datatype"],
                r["count_byte_order"],r["padding"],tuple(tuple(a) for a in r["axes"]))
    for r in rows:
        dims,_=_geometry(r["shape"],r["datatype"],r["byte_order"],r["count_datatype"],r["count_byte_order"],r["padding"],r["axes"])
        if type(r.get("support")) is not int or r["support"]<1 or r.get("inferred",False) is not False:
            raise ValueError("expansion requires original reviewed catalog")
        res=r["residues"]
        if not isinstance(res,list) or not res or any(type(n) is not int or not 0<=n<alignment for n in res):raise ValueError("invalid residues")
        k=key(r)
        if k in out:raise ValueError("duplicate reviewed geometry")
        out[k]=dict(r,shape=list(r["shape"]),axes=[list(a) for a in r["axes"]],residues=list(res))
        sizes.update(dims);patterns.setdefault(k[1:],set()).update(res)
    if axis_sizes is not None:
        if not isinstance(axis_sizes,(list,tuple,range)) or not 1<=len(axis_sizes)<=63 or any(type(n) is not int or not 2<=n<=64 for n in axis_sizes):
            raise ValueError("invalid axis sizes")
        sizes.update(axis_sizes)
    def add(shape,pattern,res):
        kind,bo,ct,cb,pad,axes=pattern
        k=(shape,*pattern)
        if k in out:
            if out[k].get("inferred") is True:out[k]["residues"]=sorted(set(out[k]["residues"])|set(res))
            return
        if len(out)>=max_profiles:raise ValueError("expanded profile budget exceeded")
        out[k]=dict(shape=list(shape),datatype=kind,byte_order=bo,count_datatype=ct,count_byte_order=cb,
                    padding=pad,axes=[list(a) for a in axes],residues=sorted(res),support=0,inferred=True)
    for pattern,res in sorted(patterns.items()):
        kind,bo,ct,cb,pad,axes=pattern
        variants=[pattern]
        if structural_variants:
            variants.extend((kind,bo,ct,cb,p,axes) for p in (0,1,2,3) if p!=pad)
            if ct=="uint8":
                variants.extend((kind,bo,"uint16",order,pad,axes) for order in ("little","big"))
        for dims in product(sorted(sizes),repeat=len(axes)):
            shape=(1,dims[0]) if len(axes)==1 else (dims[1],dims[0])
            for variant in variants:add(shape,variant,res)
    return dict(model,profiles=list(out.values()),expansion=dict(reviewed_profiles=len(rows),inferred_profiles=len(out)-len(rows)),
                verified_function=False)


def _monotone_runs(raw,t,b):
    """Finite rising, falling and flat run lengths on each byte residue."""
    w=W[t];n=max(0,len(raw)-w+1)
    runs=np.zeros((3,n),dtype=np.int32)
    if not n:return runs
    v=np.ndarray((n,),dtype=np.dtype((">" if b=="big" else "<")+_DT[t]),buffer=raw,strides=(1,))
    for residue in range(w):
        with np.errstate(invalid="ignore"):
            x=v[residue::w].astype(np.float64)
        m=len(x)
        if not m:continue
        ix=np.arange(m,dtype=np.int32);finite=np.isfinite(x);pair=finite[:-1]&finite[1:]
        with np.errstate(invalid="ignore"):
            predicates=(x[1:]>=x[:-1],x[1:]<=x[:-1],x[1:]==x[:-1])
        for j,p in enumerate(predicates):
            last=np.r_[np.where(pair&p,m-1,ix[:-1]),m-1].astype(np.int32)
            lengths=np.minimum.accumulate(last[::-1])[::-1]-ix+1
            runs[j,residue::w]=np.where(finite,lengths,0)
    return runs


def scan_layout_catalog(segments,model,*,use_alignment=True,use_direction=True,max_search_bytes=2**34,max_hits=1000000,max_cells=100000000,max_candidates=200000,max_prefilter_bytes=32*1024*1024):
    """Discover unknown values at known counted geometries, no target definitions.

    Group profiles by exact count-header bytes. Search each unique header once
    per segment and check axis directions and finite payloads. Keep conflicting
    axis layouts separate; never guess row/column storage order or function.
    """
    src=_segments(segments)
    if model.get("schema_version")!=1 or model.get("backend")!="reviewed_layout_catalog" or not isinstance(model.get("profiles"),list) or len(model["profiles"])>10000:
        raise ValueError("invalid layout catalog")
    alignment=model.get("alignment")
    if type(alignment) is not int or alignment not in (1,2,4,8) or type(use_alignment) is not bool or type(use_direction) is not bool:raise ValueError("invalid alignment or direction option")
    for n,cap in ((max_search_bytes,2**40),(max_hits,10000000),(max_cells,1000000000),(max_candidates,1000000)):
        if type(n) is not int or not 1<=n<=cap:raise ValueError("invalid work limit")
    if type(max_prefilter_bytes) is not int or not 0<=max_prefilter_bytes<=128*1024*1024:raise ValueError("invalid prefilter cache budget")
    by=defaultdict(list)
    for i,r in enumerate(model["profiles"]):
        axes=r["axes"];dims,h=_geometry(r["shape"],r["datatype"],r["byte_order"],r["count_datatype"],r["count_byte_order"],r["padding"],axes)
        residues=r["residues"]
        if not isinstance(residues,list) or not residues or any(type(n) is not int or not 0<=n<alignment for n in residues) or type(r["support"]) is not int or r["support"]<0 or type(r.get("inferred",False)) is not bool or (r["support"]==0)!=(r.get("inferred",False)):
            raise ValueError("invalid profile support")
        by[h].append((i,r,dims))
    rows={};search=hits=cells=checks=prefilter_types=0
    def charge(n):
        nonlocal cells
        cells+=int(n)
        if cells>max_cells:raise ValueError("layout cell budget exceeded")
    for base,data in src:
        views={};cache={};cache_bytes=0
        def view(t,b):
            k=t,b
            if k not in views:
                dt=np.dtype((">" if b=="big" else "<")+_DT[t]);w=dt.itemsize
                views[k]=np.ndarray((len(data)-w+1,),dtype=dt,buffer=data,strides=(1,)) if len(data)>=w else np.empty(0,dtype=dt)
            return views[k]
        for h,profiles in by.items():
            search+=len(data)
            if search>max_search_bytes:raise ValueError("layout search byte budget exceeded")
            pos=data.find(h)
            while pos>=0:
                batch=[]
                while pos>=0 and len(batch)<4096:
                    hits+=1
                    if hits>max_hits:raise ValueError("layout hit budget exceeded")
                    batch.append(pos);pos=data.find(h,pos+1)
                positions=np.asarray(batch,dtype=np.int64)
                for i,r,dims in profiles:
                    checks+=len(positions);charge(len(positions))
                    offset=len(h)+r["padding"]
                    total=offset+sum(n*W[t] for n,(t,b,d) in zip(dims,r["axes"]))
                    count=math.prod(dims);w=W[r["datatype"]]
                    starts=positions[positions+total+count*w<=len(data)]
                    if use_alignment:
                        # Python modulo of base first: no unsigned 64-bit overflow.
                        starts=starts[np.isin((base%alignment+starts)%alignment,r["residues"])]
                    axis_meta=[];cursor=offset
                    for n,(t,b,d) in zip(dims,r["axes"]):
                        if not len(starts):break
                        charge(len(starts)*n)
                        k=t,b
                        needed=12*max(0,len(data)-W[t]+1)
                        # Cache arrays are bounded per segment. Large images or
                        # exhausted cache use the original direct axis check.
                        if k not in cache and needed<=max_prefilter_bytes-cache_bytes and needed>0:
                            cache[k]=_monotone_runs(data,t,b)
                            cache_bytes+=cache[k].nbytes;prefilter_types+=1
                        if k in cache:
                            up,down,flat=cache[k][:,starts+cursor]>=n
                            ok=(flat if d=="flat" else up&~flat if d=="rising" else down&~flat) if use_direction else (up|down)
                        else:
                            v=view(t,b)
                            with np.errstate(invalid="ignore",over="ignore"):
                                x=v[starts[:,None]+cursor+np.arange(n)*W[t]].astype(np.float64)
                                delta=np.diff(x,axis=1)
                                up=(delta>=0).all(1);down=(delta<=0).all(1);flat=(delta==0).all(1)
                                ok=np.isfinite(x).all(1)
                                ok &= (flat if d=="flat" else up&~flat if d=="rising" else down&~flat) if use_direction else (up|down)
                        starts=starts[ok]
                        axis_meta.append((cursor,n,t,b));cursor+=n*W[t]
                    if not len(starts):continue
                    charge(len(starts)*count)
                    # Bound temporary payload matrices by cell count.
                    for j in range(0,len(starts),max(1,65536//count)):
                        st=starts[j:j+max(1,65536//count)]
                        if r["datatype"]=="float32":
                            vals=view(r["datatype"],r["byte_order"])[st[:,None]+total+np.arange(count)*w]
                            st=st[np.isfinite(vals).all(1)]
                        for start in st:
                            start=int(start);at=base+start+total
                            axes=[dict(address=base+start+o,count=n,datatype=t,byte_order=b) for o,n,t,b in axis_meta]
                            k=(at,tuple(r["shape"]),r["datatype"],r["byte_order"])
                            if k not in rows:
                                if len(rows)>=max_candidates:raise ValueError("layout candidate budget exceeded")
                                rows[k]=dict(address=k[0],shape=list(k[1]),datatype=k[2],byte_order=k[3],layout_alternatives=[],
                                             name=None,verified_function=False,verified_axes=False)
                            row=rows[k]
                            if len(row["layout_alternatives"])>=128:raise ValueError("layout alternatives budget exceeded")
                            row["layout_alternatives"].append(dict(record_start=base+start,axes=axes,profile_index=i,support=r["support"]))
    for row in rows.values():row["layout_alternatives"].sort(key=lambda r:(r["record_start"],r["profile_index"]))
    return dict(schema_version=1,backend="reviewed_layout_discovery",address_kind="mapped_addresses",
                image_sha256=mapped_digest(src),candidates=[rows[k] for k in sorted(rows)],
                diagnostics=dict(unique_headers=len(by),search_bytes=search,header_hits=hits,profile_checks=checks,
                                 cells_budgeted=cells,prefilter_types=prefilter_types,truncated=False),reference_assisted=True,verified_function=False)
