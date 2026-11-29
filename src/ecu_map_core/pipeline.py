"""Unified independent multi-detector pipeline; no ECU Studio runtime dependency."""
from hashlib import sha256
from collections import defaultdict
import struct

from .benchmark import candidate_key
from .core import ScanConfig
from .layouts import PROFILES
from .sdk import analyze
from .surfaces import SurfaceConfig,search_surfaces
from .geometry import search_anchored_geometry
from .axis_links import link_axes

_FORMAT={"uint8":"B","int8":"b","uint16":"H","int16":"h",
         "uint32":"I","int32":"i","float32":"f"}


def _key(row):
    # Byte order of a one-byte payload is immaterial even when its record
    # contains multi-byte header or axes. Keep original observations intact.
    if row["datatype"] in ("uint8","int8"):
        row=dict(row,byte_order="not_applicable")
    return candidate_key(row)


def analyze_full(data, *, code_evidence=None, detection_model=None,
                 semantic_model=None, reference_index=None, profiles=None,
                 inline_config=None, surface_config=None, geometry_config=None,
                 max_inline_attempts=1_000_000, include_surface=True,
                 include_axis_hypotheses=True, include_context=True,
                 suppress_pattern_only=False, flow=None, lookup_contracts=None):
    """Run independent inline, unanchored and optionally code-anchored searches.

    Results share one payload-key schema. No rank fusion or confidence
    inflation. Per-stage budgets and omission counts remain visible.
    All scans operate on immutable bytes. No external backend or I/O.
    """
    if not isinstance(data,bytes) or not data:
        raise ValueError("nonempty immutable image required")
    if len(data)>128*1024*1024:
        raise ValueError("image exceeds pipeline limit")
    if suppress_pattern_only and not include_context:
        raise ValueError('region suppression requires context inspection')
    digest=sha256(data).hexdigest()
    if code_evidence is not None:
        code_evidence.verify_image(data)
    config=inline_config or ScanConfig(max_bytes=max(4,len(data)),stride=1)
    inline=analyze(data,profiles=tuple(PROFILES.values()) if profiles is None else profiles,
                   config=config,max_attempts=max_inline_attempts,
                   code_evidence=code_evidence,detection_model=detection_model,
                   semantic_model=semantic_model,reference_index=reference_index)
    stages=[("inline",inline)]
    if include_surface:
        stages.append(("surface",search_surfaces(data,surface_config or SurfaceConfig())))
    if code_evidence is not None:
        stages.append(("anchored",search_anchored_geometry(data,code_evidence,geometry_config)))
    if flow is not None or lookup_contracts is not None:
        if code_evidence is None or flow is None or lookup_contracts is None:
            raise ValueError("lookup recovery requires evidence, flow and reviewed contracts")
        from .lookup import recover_lookup_maps
        stages.append(("lookup",recover_lookup_maps(data,code_evidence,flow,lookup_contracts)))
    groups={}
    starts=defaultdict(set)
    reports={}
    for name,result in stages:
        if result.get("firmware_sha256")!=digest:
            raise ValueError("internal stage image mismatch")
        reports[name]={k:v for k,v in result.items() if k not in ("candidates","firmware_sha256")}
        reports[name]["candidate_count"]=len(result["candidates"])
        for row in result["candidates"]:
            key=_key(row)
            starts[key.data_offset].add(key)
            g=groups.setdefault(key,{"data_offset":key.data_offset,"shape":list(key.shape),
                "datatype":key.datatype,"byte_order":key.byte_order,"observations":[],
                "verified_function":False,"status":"unverified_hypothesis"})
            g["observations"].append({"source":name,"candidate":row})
    rows=[]
    for key,g in sorted(groups.items(),key=lambda p:(p[0].data_offset,p[0].shape,p[0].datatype,p[0].byte_order)):
        g["sources"]=sorted({o["source"] for o in g["observations"]})
        g["same_start_alternatives"]=len(starts[key.data_offset])-1
        if g["same_start_alternatives"]:
            g["status"]="competing_hypothesis"
        # A learned payload score can apply even when axes are unknown.
        # Semantic prediction requires a decoded axis-bearing record.
        if detection_model is not None and 4<=key.shape[0]*key.shape[1]<=4096:
            from .learning import score_window
            from .sdk import _TYPES
            fmt=struct.Struct((">" if key.byte_order=="big" else "<")+
                              str(key.shape[0]*key.shape[1])+_FORMAT[key.datatype])
            values=fmt.unpack_from(data,key.data_offset)
            g["detection"]={"status":"uncalibrated_score",
                           "score":score_window(values,_TYPES[key.datatype],detection_model)}
        else:
            g["detection"]={"status":"not_requested" if detection_model is None else "unsupported_shape","score":None}
        rows.append(g)
    incomplete=any(r.get("truncated") is not False or
                   ("requested_range" in r and r["requested_range"]!=[0,len(data)])
                   for _,r in stages)
    result={"schema_version":1,"backend":"independent_core","independent_core":True,
            "firmware_sha256":digest,"address_kind":"file_offset_bytes","status":"hypotheses_only",
            "truncated":incomplete,"stages":reports,"candidates":rows,
            "rank_omissions":sum(r.get("omitted_by_rank_limit",0) for _,r in stages),
            "same_start_conflict_count":sum(len(v)>1 for v in starts.values())}
    if include_context:
        from .architecture import detect_architecture
        from .regions import inspect_regions, annotate_candidates
        regions=inspect_regions(data)
        result=annotate_candidates(data,result,regions,suppress_pattern_only=suppress_pattern_only)
        result['image_context']={'architecture':detect_architecture(data),'regions':regions}
    if code_evidence is not None and include_axis_hypotheses:
        result["external_axes"]=link_axes(data,code_evidence,result)
        result["truncated"]|=result["external_axes"]["truncated"]
    return result
