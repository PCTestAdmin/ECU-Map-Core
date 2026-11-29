"""Bounded shared-axis hypotheses using static function co-references.

A shared address identifies a storage location, not a verified axis role.
No axis is chosen based on monotonicity or value similarity alone.
"""
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
import math
import struct

_FORMATS={"uint8":"B","int8":"b","uint16":"H","int16":"h",
          "uint32":"I","int32":"i","float32":"f"}


@dataclass(frozen=True)
class AxisProfile:
    count_type: str
    value_type: str
    byte_order: str

    def __post_init__(self):
        if self.count_type not in ("uint8","uint16") or self.value_type not in _FORMATS or self.byte_order not in ("little","big"):
            raise ValueError("invalid counted-axis profile")


DEFAULT_PROFILES=tuple(AxisProfile(c,v,b) for c in ("uint8","uint16")
                       for v in ("uint8","uint16","int16")
                       for b in (("little",) if c==v=="uint8" else ("little","big")))


def _read_axis(data,evidence,offset,profile,expected):
    prefix=">" if profile.byte_order=="big" else "<"
    count_fmt=struct.Struct(prefix+_FORMATS[profile.count_type])
    if evidence.to_address(offset,count_fmt.size) is None:
        return None
    n=count_fmt.unpack_from(data,offset)[0]
    if n!=expected:
        return None
    fmt=struct.Struct(prefix+str(n)+_FORMATS[profile.value_type])
    start=offset+count_fmt.size
    end=start+fmt.size
    if evidence.to_address(offset,end-offset) is None:
        return None
    values=fmt.unpack_from(data,start)
    if not all(math.isfinite(x) for x in values):
        return None
    rising=all(a<=b for a,b in zip(values,values[1:])) and values[0]<values[-1]
    falling=all(a>=b for a,b in zip(values,values[1:])) and values[0]>values[-1]
    if not (rising or falling):
        return None
    return {"header_offset":offset,"values_offset":start,"end_offset":end,
            "count":n,"count_type":profile.count_type,"datatype":profile.value_type,
            "byte_order":profile.byte_order,"direction":"ascending" if rising else "descending",
            "values":list(values)}


def link_axes(data, evidence, fused, *, profiles=DEFAULT_PROFILES,
              max_attempts=100000, max_maps=10000, max_options=16):
    """Suggest external counted axes at targets in the same static function.

    Only exact payload starts with imported function identities are eligible.
    Co-reference does not prove a lookup relationship. For equal dimensions,
    orientation is unresolved; candidates are never silently selected.
    All resource omissions are reported. The caller must keep outputs private.
    """
    from .code_evidence import CodeEvidence
    from .benchmark import candidate_key
    if not isinstance(evidence,CodeEvidence):
        raise TypeError("CodeEvidence required")
    evidence.verify_image(data)
    if fused.get("schema_version")!=1 or fused.get("status")!="hypotheses_only" or fused.get("address_kind")!="file_offset_bytes" or fused.get("firmware_sha256")!=sha256(data).hexdigest():
        raise ValueError("incompatible fusion result or image")
    profiles=tuple(dict.fromkeys(profiles))
    if not 1<=len(profiles)<=64 or any(not isinstance(p,AxisProfile) for p in profiles):
        raise ValueError("invalid profiles")
    if not (1<=max_attempts<=1_000_000 and 1<=max_maps<=10000 and 1<=max_options<=64):
        raise ValueError("invalid budgets")
    functions=defaultdict(set)
    targets=defaultdict(set)
    for ref in evidence.references:
        if ref.function is None or ref.kind not in ("read","read_write","data"):
            continue
        target=evidence.to_offset(ref.target)
        if target is not None:
            functions[target].add(ref.function)
            targets[ref.function].add(target)
    targets={f:tuple(sorted(t)) for f,t in targets.items()}
    maps=[]
    storage=defaultdict(dict)
    attempts=0
    stop=None
    for i,row in enumerate(fused["candidates"]):
        if i>=max_maps:
            stop="map_limit"
            break
        key=candidate_key(row)
        ny,nx=key.shape
        begin=key.data_offset
        end=begin+nx*ny*struct.calcsize(_FORMATS[key.datatype])
        if end>len(data):
            raise ValueError("candidate outside input image")
        result={"candidate_index":i,"data_offset":begin,"shape":[ny,nx],
                "datatype":key.datatype,"byte_order":key.byte_order,
                "status":"no_axis_evidence","axes":{},"omitted_options":0,
                "verified_axes":False}
        if evidence.to_address(begin,end-begin) is None:
            result["status"]="unmapped_payload"
            maps.append(result)
            continue
        roles=(("x",nx),("y",ny)) if ny>1 else (("x",nx),)
        for role,n in roles:
            result["axes"][role]=[]
            if n<2 or n>1024:
                continue
            found={}
            # Each candidate/function/target/profile attempt is bounded, even
            # when no viable axis exists. Duplicate sources merge after decode.
            for fn in sorted(functions.get(begin,())):
                for target in targets[fn]:
                    if stop:
                        break
                    for p in profiles:
                        if attempts>=max_attempts:
                            stop="attempt_limit"
                            break
                        attempts+=1
                        if begin<=target<end:
                            continue
                        a=_read_axis(data,evidence,target,p,n)
                        if a is None or a["header_offset"]<end and a["end_offset"]>begin:
                            continue
                        ident=(a["header_offset"],a["values_offset"],a["end_offset"],a["count"],a["count_type"],a["datatype"],a["byte_order"])
                        if ident not in found:
                            found[ident]=(a,set())
                        found[ident][1].add(fn)
                if stop:
                    break
            options=sorted(found.items(),key=lambda v:(-len(v[1][1]),v[0]))
            result["omitted_options"]+=max(0,len(options)-max_options)
            for ident,(a,fns) in options[:max_options]:
                obj=dict(a,functions=sorted(fns),status="co_reference_hypothesis")
                result["axes"][role].append(obj)
                storage[a["header_offset"]].setdefault(ident,set()).add((i,role))
            if stop:
                break
        if stop:
            result["status"]="incomplete_search"
        elif any(result["axes"].values()):
            result["status"]="orientation_unresolved" if nx==ny and ny>1 else "axis_hypotheses"
        maps.append(result)
        if stop:
            break
    objects=[]
    for header,interpretations in sorted(storage.items()):
        variants=[]
        for ident,users in sorted(interpretations.items()):
            _,start,end,n,ct,dt,bo=ident
            variants.append({"values_offset":start,"end_offset":end,"count":n,
                "count_type":ct,"datatype":dt,"byte_order":bo,
                "users":[{"candidate_index":i,"role_hypothesis":role} for i,role in sorted(users)]})
        objects.append({"header_offset":header,"interpretations":variants,
                        "status":"conflicting_storage_interpretations" if len(variants)>1 else "storage_hypothesis"})
    return {"schema_version":1,"firmware_sha256":fused["firmware_sha256"],
            "address_kind":"file_offset_bytes","attempts":attempts,
            "truncated":bool(stop or fused.get("truncated")),
            "stop_reason":stop,"input_truncated":bool(fused.get("truncated")),
            "input_rank_omissions":fused.get("rank_omissions"),
            "maps":maps,"axis_objects":objects,
            "status":"unverified_co_reference_hypotheses"}
