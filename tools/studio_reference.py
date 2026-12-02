"""Explicit local reference backend; requires a separately installed ECU Studio.

No upstream implementation is copied. No automatic installs, upload, edits,
or bundled definitions. The caller must trust the selected local environment.
This tool is not the independent detector and is not a sandbox.
"""
import argparse
from dataclasses import asdict
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import math

BASELINE_VERSION="1.21.0-rc2"
BASELINE_COMMIT="0df29ee6360f2efdfd195a058966ae7586e4c29c"
MAX_BYTES=128*1024*1024


def _image(path):
    from ecu_studio.core.model import BinaryImage
    if path.stat().st_size>MAX_BYTES:
        raise ValueError("image exceeds local reference backend limit")
    return BinaryImage(path.read_bytes())


def _clean(obj):
    """Explicit JSON conversion of dataclasses, arrays and numeric scalars."""
    from dataclasses import is_dataclass
    import numpy as np
    if is_dataclass(obj):
        return _clean(asdict(obj))
    if isinstance(obj,np.ndarray):
        return _clean(obj.tolist())
    if isinstance(obj,np.generic):
        return _clean(obj.item())
    if isinstance(obj,dict):
        return {str(k):_clean(v) for k,v in obj.items()}
    if isinstance(obj,(list,tuple)):
        return [_clean(v) for v in obj]
    if isinstance(obj,set):
        return [_clean(v) for v in sorted(obj,key=repr)]
    if isinstance(obj,float) and not math.isfinite(obj):
        return None
    if obj is None or isinstance(obj,(str,bool,int,float)):
        return obj
    raise TypeError("unsupported reference result type: "+type(obj).__name__)


def _base(image):
    from ecu_map_core.studio_backend import installed_source_provenance
    return {"schema_version":1,"backend":"external_ecu_studio_reference",
            "installed_source_provenance":installed_source_provenance(),
            "installed_version":version("ecu-studio-ai"),
            "comparison_target_commit":BASELINE_COMMIT,
            "firmware_sha256":image.digest,"address_kind":"file_offset_bytes",
            "independent_core":False,"verified_function":False}


def scan(image,*,flow=False):
    from ecu_studio.core.scoped_scan import scan_calibration_candidates
    from ecu_studio.core.architecture import detect_architecture
    from ecu_studio.core.profiles import identify_profile
    from ecu_studio.core.axis_refs import objects
    from ecu_studio.core import function_id
    raw=image.read(0,image.size)
    diagnostics={}
    maps=scan_calibration_candidates(image,use_definitions=False,diagnostics=diagnostics)
    axes=objects(maps,data=raw)
    relations=function_id.relations(maps)
    out=_base(image)
    out.update({"operation":"scan","bundled_definitions":False,
                "architecture":detect_architecture(raw),"profile":identify_profile(image),
                "candidates":maps,"axis_objects":axes,"diagnostics":diagnostics})
    if flow:
        from ecu_studio.core.tricore_flow import code_relations
        uses,links=code_relations(raw)
        relations.extend(function_id.code_links(maps,links))
        out.update({"table_uses":uses,"code_relations":links,"flow_status":"experimental"})
    out.update({"function_hypotheses":function_id.identify(maps,relations),
                "function_groups":function_id.function_groups(maps,relations)})
    return _clean(out)


def definitions(image,path):
    from ecu_studio.core.name_transfer import definition_maps
    maps=definition_maps(str(path),image)
    out=_base(image)
    out.update({"operation":"definitions","candidates":maps,
                "note":"Upstream definition import; review identity and provenance"})
    return _clean(out)


def transfer(source,target,path):
    from ecu_studio.core.name_transfer import definition_maps,transfer_names,confirm_by_detection
    from ecu_studio.core.scoped_scan import scan_calibration_candidates
    maps=definition_maps(str(path),source)
    proposals=transfer_names(source,target,maps)
    found=scan_calibration_candidates(target,use_definitions=False)
    confirm_by_detection(proposals,found)
    out=_base(target)
    out.update({"operation":"transfer","source_sha256":source.digest,
                "proposals":list(proposals),"refused":getattr(proposals,"refused","")})
    return _clean(out)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation",choices=("scan","definitions","transfer"))
    parser.add_argument("firmware",type=Path,help="target for transfer")
    parser.add_argument("--definition",type=Path)
    parser.add_argument("--source",type=Path)
    parser.add_argument("--flow",action="store_true",help="experimental TriCore dataflow")
    parser.add_argument("--require-verified-source",action="store_true",help="verify installed package tree against reviewed Git blobs")
    args=parser.parse_args()
    # PEP 440 normalizes the prerelease version string.
    if version("ecu-studio-ai") not in ("1.21.0rc2",BASELINE_VERSION):
        raise ValueError("Install the explicitly reviewed reference version first")
    if args.require_verified_source:
        from ecu_map_core.studio_backend import verify_installed_source
        verification=verify_installed_source()
        if verification["status"]!="package_tree_matches":raise ValueError("pinned Studio package tree mismatch")
    image=_image(args.firmware)
    if args.operation=="scan":
        result=scan(image,flow=args.flow)
    elif args.operation=="definitions":
        if args.definition is None:
            parser.error("--definition required")
        result=definitions(image,args.definition)
    else:
        if args.source is None or args.definition is None:
            parser.error("--source and --definition required")
        result=transfer(_image(args.source),image,args.definition)
    if args.require_verified_source:result["installed_source_provenance"]["package_verification"]=verification
    print(json.dumps(result,ensure_ascii=True,allow_nan=False))


if __name__=="__main__":
    main()
