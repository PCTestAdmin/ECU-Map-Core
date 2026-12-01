"""Local comparison of independent Core and the explicitly installed Studio.

Only generated or lawfully usable local data may be supplied. No networking,
bundled definitions, firmware editing or persistent output is performed by
this script. Keep stdout private.
"""
import argparse
import json
from pathlib import Path
from hashlib import sha256
from time import monotonic
from importlib.metadata import version

from ecu_map_core import analyze_full, SurfaceConfig, CodeEvidence
from ecu_map_core.benchmark import candidate_key
from ecu_map_core.parity import compare_case

_TYPES={"u8":"uint8","s8":"int8","u16":"uint16","s16":"int16",
        "u32":"uint32","s32":"int32","f32":"float32"}
_WIDTH={"uint8":1,"int8":1,"uint16":2,"int16":2,"uint32":4,"int32":4,"float32":4}


def studio_keys(maps,size):
    keys=set()
    skipped=0
    for m in maps:
        if min(m.rows,m.cols)<2:
            continue
        if m.dtype not in _TYPES or m.endian not in ("little","big") or m.storage_order!="row-major" or m.major_stride_bits not in (0,m.width*8) or m.minor_stride_bits!=0:
            skipped+=1
            continue
        try:
            m.validate(size)
            keys.add(candidate_key({"data_offset":m.offset,"shape":[m.rows,m.cols],
                "datatype":_TYPES[m.dtype],"byte_order":m.endian if m.width>1 else "not_applicable"}))
        except ValueError:
            skipped+=1
    return keys,skipped


def _row(k):
    return {"data_offset":k.data_offset,"shape":list(k.shape),
            "datatype":k.datatype,"byte_order":k.byte_order}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("firmware",type=Path)
    parser.add_argument("truth",type=Path,help="private packed row-major typed 2D ground truth")
    parser.add_argument("--lineage",required=True)
    parser.add_argument("--independent",action="store_true",help="attest held-out independent lineage")
    parser.add_argument("--complete-reference",action="store_true",help="attest exhaustive reference for packed 2D maps")
    parser.add_argument("--code-evidence",type=Path,help="optional private static code evidence")
    parser.add_argument("--inline-attempts",type=int,default=1000000)
    parser.add_argument("--surface-cells",type=int,default=100000000)
    args=parser.parse_args()
    if args.firmware.stat().st_size>128*1024*1024:
        raise ValueError("image exceeds pipeline limit")
    raw=args.firmware.read_bytes()
    document=json.loads(args.truth.read_text(encoding="utf-8"))
    digest=sha256(raw).hexdigest()
    if document.get("firmware_sha256")!=digest or document.get("address_kind")!="file_offset_bytes":
        raise ValueError("truth image mismatch")
    truth={candidate_key(r) for r in document["candidates"]}
    if any(min(k.shape)<2 or k.data_offset+k.shape[0]*k.shape[1]*_WIDTH[k.datatype]>len(raw) for k in truth):
        raise ValueError("reference must contain packed 2D maps inside image")
    if not truth:
        raise ValueError("nonempty ground truth required")
    if version("ecu-studio-ai") not in ("1.21.0rc2","1.21.0-rc2"):
        raise ValueError("install reviewed reference version first")
    from ecu_map_core.studio_backend import verify_installed_source, _check_read_only
    provenance=verify_installed_source()
    if provenance["status"]!="package_tree_matches":
        raise ValueError("parity requires verified pinned Studio package files")
    from ecu_studio.core.model import BinaryImage
    from ecu_studio.core.scoped_scan import scan_calibration_candidates
    evidence=None
    if args.code_evidence:
        evidence=CodeEvidence(raw,json.loads(args.code_evidence.read_text(encoding="utf-8")))
    t=monotonic()
    diagnostics={}
    image=BinaryImage(raw)
    studio=scan_calibration_candidates(image,use_definitions=False,diagnostics=diagnostics)
    _check_read_only(image,raw)
    studio_seconds=monotonic()-t
    studio_set,skipped=studio_keys(studio,len(raw))
    t=monotonic()
    full=analyze_full(raw,code_evidence=evidence,max_inline_attempts=args.inline_attempts,
                      surface_config=SurfaceConfig(max_cells=args.surface_cells))
    core_seconds=monotonic()-t
    core=dict(full,candidates=[r for r in full["candidates"] if min(r["shape"])>=2])
    studio_doc={"firmware_sha256":digest,"address_kind":"file_offset_bytes",
                "candidates":[_row(k) for k in studio_set],
                "truncated":bool(skipped or diagnostics.get("scope")!=[0,len(raw)])}
    case=compare_case(core,studio_doc,document,lineage=args.lineage,
                      reference_complete=args.complete_reference,independent=args.independent)
    print(json.dumps({"scope":"packed 2D exact typed payload key; not function or axis accuracy",
        "case":case,"studio_seconds":studio_seconds,"core_seconds":core_seconds,
        "studio_unsupported_rows":skipped,"studio_scope":diagnostics.get("scope"),
        "studio_version":version("ecu-studio-ai"),"studio_source_provenance":provenance,"bundled_definitions":False,
        "core_stages":full["stages"],"core_rank_omissions":full["rank_omissions"],
        "warning":"Different search budgets and scope; not a controlled speed comparison. Keep stdout private."},
        indent=2,allow_nan=False))


if __name__=="__main__":
    main()
