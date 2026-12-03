"""Reference-free external-axis proposals from image-bound static references.

The input payload shapes and static function membership are hypotheses.
Exact storage identities are preserved; co-reference is not argument proof.
"""
from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
import math
import struct
from .code_evidence import CodeEvidence
from .benchmark import candidate_key
from .context_transfer import _WIDTH as W

_FMT=dict(uint8="B",int8="b",uint16="H",int16="h",uint32="I",int32="i",float32="f")


@dataclass(frozen=True)
class ExternalAxisProfile:
    datatype: str
    byte_order: str
    count_type: str | None = None
    count_byte_order: str | None = None
    padding: int = 0

    def __post_init__(self):
        if self.datatype not in W or self.byte_order not in ("little","big","not_applicable") or (W[self.datatype]==1)!=(self.byte_order=="not_applicable"):
            raise ValueError("invalid axis storage type")
        if type(self.padding) is not int or not 0<=self.padding<=8:
            raise ValueError("invalid axis padding")
        if self.count_type is None:
            if self.count_byte_order is not None or self.padding:
                raise ValueError("headerless profile cannot have count fields or padding")
        elif (self.count_type not in ("uint8","uint16","uint32") or
              self.count_byte_order not in ("little","big","not_applicable") or
              (W[self.count_type]==1)!=(self.count_byte_order=="not_applicable")):
            raise ValueError("invalid count storage")


DEFAULT_EXTERNAL_PROFILES=tuple(
    ExternalAxisProfile(t,b,ct,cb,p)
    for t,b in (("uint8","not_applicable"),("uint16","little"),("uint16","big"),
                ("int16","little"),("int16","big"),("float32","little"),("float32","big"))
    for ct,cb,p in ((None,None,0),("uint8","not_applicable",0),("uint8","not_applicable",1),
                    ("uint16","little",0),("uint16","big",0)))


def _decode(data,evidence,target,n,profile,mode,ends,explicit):
    w=W[profile.datatype];cw=W[profile.count_type] if profile.count_type else 0
    prefix=cw+profile.padding
    if mode=="header":
        start=target;at=start+prefix
    else:
        at=target;start=at-prefix
    end=at+n*w
    if evidence.to_address(start,end-start) is None:return None
    if cw:
        if int.from_bytes(data[start:start+cw],"big" if profile.count_byte_order=="big" else "little")!=n:return None
        # Explicit padding may be any bytes: do not infer its content.
        boundary="stored_count"
    else:
        if (at,end) in explicit:boundary="supplied_extent"
        elif ends.get(at)==end:boundary="next_static_target"
        else:return None
    values=struct.unpack_from((">" if profile.byte_order=="big" else "<")+str(n)+_FMT[profile.datatype],data,at)
    if not all(math.isfinite(v) for v in values):return None
    up=all(a<=b for a,b in zip(values,values[1:]))
    down=all(a>=b for a,b in zip(values,values[1:]))
    if up and down:return None
    if not (up or down):return None
    return (at,end,n,profile.datatype,profile.byte_order),start,boundary,"rising" if up else "falling"


def recover_external_axes(data,evidence,fused,*,profiles=DEFAULT_EXTERNAL_PROFILES,
                          axis_extents=None,max_maps=10000,max_checks=2000000,
                          max_cells=20000000,max_options=64,max_pairs=1000000):
    """Propose axes at header or value pointers within shared static functions.

    Headerless extents require either an exact caller-supplied half-open
    interval in file offsets, or an adjacent static target at the end.
    The latter is weak evidence, not proof of allocation size. Complete
    X/Y pairs must be disjoint, and every viable pair remains explicit.
    No source ECU, A2L, trained model or runtime execution is needed.
    """
    if not isinstance(evidence,CodeEvidence):raise TypeError("CodeEvidence required")
    evidence.verify_image(data)
    if (fused.get("schema_version")!=1 or fused.get("status")!="hypotheses_only"
            or fused.get("address_kind")!="file_offset_bytes" or fused.get("firmware_sha256")!=sha256(data).hexdigest()):
        raise ValueError("candidate image mismatch")
    for value,cap in ((max_maps,100000),(max_checks,10000000),(max_cells,100000000),
                      (max_options,256),(max_pairs,10000000)):
        if type(value) is not int or not 1<=value<=cap:raise ValueError("invalid axis recovery limit")
    profiles=tuple(dict.fromkeys(profiles))
    if not 1<=len(profiles)<=128 or any(not isinstance(p,ExternalAxisProfile) for p in profiles):
        raise ValueError("invalid profiles")
    explicit=set()
    if axis_extents is not None:
        if not isinstance(axis_extents,dict) or axis_extents.get("firmware_sha256")!=fused["firmware_sha256"] or axis_extents.get("address_kind")!="file_offset_bytes":
            raise ValueError("axis extent image mismatch")
        spans=axis_extents.get("spans")
        if not isinstance(spans,list) or len(spans)>100000:raise ValueError("invalid axis extents")
        for a,b in spans:
            if type(a) is not int or type(b) is not int or evidence.to_address(a,b-a) is None:
                raise ValueError("unmapped axis extent")
            explicit.add((a,b))
    by_target=defaultdict(set);by_function=defaultdict(set)
    # Write-only references cannot corroborate a lookup axis.
    for ref in evidence.references:
        if ref.function is None or ref.kind not in ("read","read_write","data"):continue
        p=evidence.to_offset(ref.target)
        by_target[p].add(ref.function);by_function[ref.function].add(p)
    ends={}
    ordered=sorted(by_target)
    for p,q in zip(ordered,ordered[1:]):
        if evidence.to_address(p,q-p+1) is not None:ends[p]=q
    rows=fused.get("candidates")
    if not isinstance(rows,list) or len(rows)>max_maps:raise ValueError("map budget exceeded")
    checked=[];seen=set()
    for row in rows:
        k=candidate_key(row);ny,nx=k.shape;at=k.data_offset
        if not 2<=nx<=1024 or not 1<=ny<=1024 or nx*ny>65536 or (W[k.datatype]==1)!=(k.byte_order=="not_applicable"):
            raise ValueError("unsupported payload geometry or type")
        end=at+nx*ny*W[k.datatype]
        if k in seen or evidence.to_address(at,end-at) is None:raise ValueError("duplicate or unmapped payload")
        seen.add(k);checked.append((k,end))
    # Do not reinterpret a known candidate's payload start as an axis pointer.
    # This is deliberately conservative, since the input itself may be noisy.
    payloads={k.data_offset for k,_ in checked}
    checks=cells=pairs=0;maps=[];objects=defaultdict(set)
    for i,(k,end) in enumerate(checked):
        at=k.data_offset;ny,nx=k.shape;fns=by_target.get(at,set())
        targets=set()
        for f in fns:targets.update(by_function[f])
        options={}
        for role,n in (("x",nx),) if ny==1 else (("x",nx),("y",ny)):
            found={}
            for p in sorted(targets-payloads):
                common=fns&by_target[p]
                for profile in profiles:
                    modes=("header","values") if profile.count_type else ("values",)
                    for mode in modes:
                        checks+=1;cells+=n
                        if checks>max_checks or cells>max_cells:raise ValueError("axis recovery work budget exceeded")
                        hit=_decode(data,evidence,p,n,profile,mode,ends,explicit)
                        if hit is None:continue
                        key,start,boundary,direction=hit
                        if start<end and key[1]>at:continue
                        # Distinguish storage interpretations even when the
                        # typed vectors are identical but headers differ.
                        ident=(key,start,profile.count_type or "",profile.count_byte_order or "",profile.padding)
                        if ident not in found:
                            if len(found)>=max_options:raise ValueError("axis option budget exceeded")
                            found[ident]=dict(values_offset=key[0],end_offset=key[1],count=n,
                                datatype=key[3],byte_order=key[4],record_start=start,
                                count_type=profile.count_type,count_byte_order=profile.count_byte_order,
                                padding=profile.padding,direction=direction,extent_evidence=boundary,
                                pointer_modes=set(),functions=set(),targets=set())
                        r=found[ident];r["pointer_modes"].add(mode);r["functions"].update(common);r["targets"].add(p)
            rr=[]
            for ident,r in sorted(found.items()):
                for key in ("pointer_modes","functions","targets"):r[key]=sorted(r[key])
                rr.append(r);objects[ident].add((i,role))
            options[role]=rr
        assignments=[]
        if ny==1:
            for x in range(len(options["x"])):
                pairs+=1
                if pairs>max_pairs:raise ValueError("axis pair budget exceeded")
                assignments.append([x])
        else:
            for x,a in enumerate(options["x"]):
                for y,b in enumerate(options["y"]):
                    pairs+=1
                    if pairs>max_pairs:raise ValueError("axis pair budget exceeded")
                    if a["record_start"]<b["end_offset"] and b["record_start"]<a["end_offset"]:continue
                    # At least one static function references both axes and
                    # the payload, not merely separate pairwise edges.
                    if not set(a["functions"])&set(b["functions"]):continue
                    assignments.append([x,y])
        complete=evidence.complete and fused.get("truncated") is False and not fused.get("rank_omissions")
        if not complete:status="incomplete_input"
        elif not assignments:status="unresolved"
        elif len(assignments)>1:status="ambiguous"
        else:
            chosen=[options[r][j] for r,j in zip(("x","y"),assignments[0])]
            status="weak_extent_hypothesis" if any(r["extent_evidence"]=="next_static_target" for r in chosen) else "unique_layout_hypothesis"
        maps.append(dict(candidate_index=i,data_offset=at,shape=list(k.shape),datatype=k.datatype,
                         byte_order=k.byte_order,axes=options,assignments=assignments,status=status,
                         verified_axes=False,verified_function=False))
    shared=[]
    for ident,users in sorted(objects.items()):
        key,start,ct,cb,pad=ident
        shared.append(dict(values_offset=key[0],end_offset=key[1],count=key[2],
                           datatype=key[3],byte_order=key[4],record_start=start,
                           count_type=ct or None,count_byte_order=cb or None,padding=pad,
                           users=[dict(candidate_index=i,role=role) for i,role in sorted(users)],
                           distinct_map_count=len({i for i,_ in users}),verified_axes=False))
    return dict(schema_version=1,backend="external_axis_recovery",address_kind="file_offset_bytes",
                firmware_sha256=fused["firmware_sha256"],maps=maps,axis_objects=shared,
                diagnostics=dict(checks=checks,cells_budgeted=cells,pairs_checked=pairs,
                                 input_complete=evidence.complete and fused.get("truncated") is False and not fused.get("rank_omissions")),
                truncated=fused.get("truncated") is not False,reference_assisted=False,
                verified_function=False,verified_axes=False)
