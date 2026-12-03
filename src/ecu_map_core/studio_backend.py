"""Headless adapter to the actual ECU Studio recognition engine.

This module uses an explicitly installed upstream package; it does not
copy or modify upstream code, start its GUI, or install anything itself.
The upstream detector's result is authoritative for this backend.
"""
from dataclasses import asdict,is_dataclass
from hashlib import sha256,sha1
from importlib.util import find_spec
from pathlib import Path
from importlib.metadata import version,distribution,PackageNotFoundError
import json
import math

BASELINE_VERSION="1.21.0"
BASELINE_COMMIT="e3ad456416785aa2d9fbaf368428bd6146567b48"
_TYPES={"u8":"uint8","s8":"int8","u16":"uint16","s16":"int16",
        "u32":"uint32","s32":"int32","f32":"float32"}
_MAX_BYTES=128*1024*1024


def _installed_version():
    try:
        found=version("ecu-studio-ai")
    except PackageNotFoundError as exc:
        raise RuntimeError("ECU Studio headless recognition dependency missing; see docs/STUDIO_BACKEND.md") from exc
    if found != BASELINE_VERSION:
        raise RuntimeError("Unsupported ECU Studio recognition version: "+found)
    return found


def installed_source_provenance():
    """PEP 610 installation origin, not a cryptographic build attestation."""
    result=dict(expected_commit=BASELINE_COMMIT,recorded_commit=None,
                status="unknown",verified_installed_commit=None)
    try:
        info=json.loads(distribution("ecu-studio-ai").read_text("direct_url.json") or "{}")
        vcs=info.get("vcs_info",{})
        commit=vcs.get("commit_id")
        if vcs.get("vcs")!="git" or not isinstance(commit,str):return result
        result.update(recorded_commit=commit,
                      status="recorded_pin_matches" if commit==BASELINE_COMMIT and info.get("url","").rstrip("/").removesuffix(".git").lower()=="https://github.com/pctestadmin/ecu-studio-ai" else "recorded_source_differs")
    except (PackageNotFoundError,ValueError,TypeError,AttributeError,OSError):
        pass
    return result


def verify_installed_source():
    """Compare actual installed package bytes to the pinned public Git tree.

    Verifies on-disk files, not loaded process state, dependencies or a
    signed reproducible build. No network or package import is required.
    """
    from .studio_manifest import BASELINE_PACKAGE_BLOBS, STABLE_WHEEL_OMISSIONS
    result=dict(expected_commit=BASELINE_COMMIT,verified_installed_commit=None,
                status="unknown",checked_files=0,mismatches=[],
                verification_scope=None,known_wheel_omissions=[])
    try:
        spec=find_spec("ecu_studio")
        if spec is None or not spec.origin:return result
        root=Path(spec.origin).parent
        files={str(p.relative_to(root)).replace(chr(92),"/") for p in root.rglob("*")
               if p.is_file() and "__pycache__" not in p.parts}
        expected=set(BASELINE_PACKAGE_BLOBS)
        # The tagged stable package-data configuration omits exactly two
        # support-matrix generator inputs (upstream issue #61). Verify
        # either the full source inventory or that exact installed subset.
        # Never permit an arbitrary missing file or a partial omission.
        omitted=expected-files
        wheel_subset=bool(STABLE_WHEEL_OMISSIONS) and omitted==STABLE_WHEEL_OMISSIONS
        required=expected-STABLE_WHEEL_OMISSIONS if wheel_subset else expected
        mismatch=set(files^required)
        for name,blob in BASELINE_PACKAGE_BLOBS.items():
            path=root/name
            if name not in files:continue
            if path.is_symlink():mismatch.add(name);continue
            data=path.read_bytes()
            if sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()!=blob:
                mismatch.add(name)
            result["checked_files"]+=1
        result.update(status="package_tree_mismatch" if mismatch else "package_tree_matches",
                      mismatches=sorted(mismatch)[:100],
                      verification_scope=None if mismatch else ("pinned_stable_wheel" if wheel_subset else "full_package_tree"),
                      known_wheel_omissions=sorted(omitted) if wheel_subset else [],
                      verified_installed_commit=None if mismatch else BASELINE_COMMIT)
    except (OSError,ValueError,ImportError):
        return result
    return result


def _check_read_only(image,data):
    if image.dirty_bytes!=0 or image.materialize()!=data:
        raise RuntimeError("upstream image changed during read-only recognition")


def _jsonable(obj):
    import numpy as np
    if is_dataclass(obj):return _jsonable(asdict(obj))
    if isinstance(obj,np.ndarray):return _jsonable(obj.tolist())
    if isinstance(obj,np.generic):return _jsonable(obj.item())
    if isinstance(obj,dict):return {str(k):_jsonable(v) for k,v in obj.items()}
    if isinstance(obj,(list,tuple)):return [_jsonable(v) for v in obj]
    if isinstance(obj,(set,frozenset)):return [_jsonable(v) for v in sorted(obj,key=repr)]
    if isinstance(obj,float) and not math.isfinite(obj):return None
    if obj is None or isinstance(obj,(str,bool,int,float)):return obj
    raise TypeError("Unsupported upstream result type: "+type(obj).__name__)


def recognize(data, *, use_definitions=True, include_u32=False, include_flow=False,
              progress=None, step=None, require_recorded_pin=False, require_verified_source=False):
    """Use the actual upstream recognition algorithm with its default limits.

    No independent scanning, model gating, or candidate suppression is
    performed. Bundled definitions are allowed by default (as upstream);
    set use_definitions=False for a reference-free benchmark. Experimental
    optional flow metadata does not alter the original candidate list.
    No automatic fallback if the upstream package is missing or fails.
    """
    if not isinstance(data,bytes) or not 0<len(data)<=_MAX_BYTES:
        raise ValueError("nonempty immutable bytes within the image limit required")
    if any(type(v) is not bool for v in (use_definitions,include_u32,include_flow,require_recorded_pin,require_verified_source)):
        raise TypeError("recognition flags must be bool")
    installed=_installed_version()
    provenance=installed_source_provenance()
    if require_verified_source:
        provenance['package_verification']=verify_installed_source()
        if provenance['package_verification']['status']!='package_tree_matches':
            raise RuntimeError('installed Studio source does not match pinned package tree')
    if require_recorded_pin and provenance['status']!='recorded_pin_matches':
        raise RuntimeError('pinned VCS installation origin not established')
    from ecu_studio.core.model import BinaryImage
    from ecu_studio.core.scoped_scan import scan_calibration_candidates
    from ecu_studio.core.architecture import detect_architecture
    from ecu_studio.core.profiles import identify_profile
    from ecu_studio.core.axis_refs import objects
    from ecu_studio.core import function_id

    image=BinaryImage(data)
    diagnostics={}
    maps=scan_calibration_candidates(image,use_definitions=use_definitions,
                                     include_u32=include_u32,progress=progress,
                                     step=step,diagnostics=diagnostics)
    _check_read_only(image,data)
    # Snapshot every upstream record before optional secondary analysis.
    # Keep all native fields including stride and axis provenance.
    rows=[]
    for m in maps:
        rows.append({"data_offset":m.offset,"shape":[m.rows,m.cols],
                     "datatype":_TYPES[m.dtype],
                     "byte_order":"not_applicable" if m.width==1 else m.endian,
                     "storage_order":m.storage_order,
                     "major_stride_bits":m.major_stride_bits,
                     "minor_stride_bits":m.minor_stride_bits,
                     "end_offset":m.offset+m.length,
                     "name":m.name,"kind":m.kind,"source":m.source,
                     "x_offset":m.axis_x_offset,"y_offset":m.axis_y_offset,
                     "verified_function":False,"upstream":_jsonable(m)})
    axes=objects(maps,data=data)
    relations=function_id.relations(maps)
    result={"schema_version":1,"backend":"ecu_studio_recognition",
            "independent_core":False,"installed_version":installed,
            "comparison_target_commit":BASELINE_COMMIT,"installed_source_provenance":provenance,
            "firmware_sha256":sha256(data).hexdigest(),"address_kind":"file_offset_bytes",
            "status":"upstream_recognition_hypotheses",
            "bundled_definitions_enabled":use_definitions,"include_u32":include_u32,
            "candidates":rows,"candidate_count":len(rows),
            "diagnostics":diagnostics,"axis_objects":axes,
            "architecture":detect_architecture(data),"profile":identify_profile(image),
            "truncated":None,"verified_function":False}
    if include_flow:
        from ecu_studio.core.tricore_flow import code_relations
        uses,links=code_relations(data)
        relations.extend(function_id.code_links(maps,links))
        result.update(table_uses=uses,code_relations=links,flow_status="experimental")
    result.update(function_hypotheses=function_id.identify(maps,relations),
                  function_groups=function_id.function_groups(maps,relations))
    _check_read_only(image,data)
    return _jsonable(result)
