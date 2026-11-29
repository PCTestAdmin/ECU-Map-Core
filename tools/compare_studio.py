"""Developer-only local comparison; requires a separately installed ECU Studio.

Run only with an authorized local installation. No networking, no bundled
definitions, no editing, no persistent output. Review license obligations
before any distribution or integration of the two programs.
"""
import argparse
import json
from pathlib import Path
from hashlib import sha256
from time import monotonic

from ecu_map_core import analyze, PROFILES, ScanConfig, SurfaceConfig, search_surfaces
from ecu_map_core.benchmark import candidate_key

_TYPES={"u8":"uint8","s8":"int8","u16":"uint16","s16":"int16",
        "u32":"uint32","s32":"int32","f32":"float32"}


def studio_keys(maps,size):
    keys=set()
    skipped=0
    for m in maps:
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


def metrics(keys,truth,complete):
    correct=len(keys&truth)
    return {"hypotheses":len(keys),"exact_reference_matches":correct,
            "reference_recall":correct/len(truth) if truth else None,
            "unmatched_hypotheses":len(keys-truth),
            "precision":correct/len(keys) if complete and keys else None}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("firmware",type=Path)
    parser.add_argument("truth",type=Path,help="private typed ground truth JSON in file offsets")
    parser.add_argument("--complete-reference",action="store_true",help="attest exhaustive ground truth")
    args=parser.parse_args()
    raw=args.firmware.read_bytes()
    document=json.loads(args.truth.read_text(encoding="utf-8"))
    if document.get("firmware_sha256")!=sha256(raw).hexdigest() or document.get("address_kind")!="file_offset_bytes":
        raise ValueError("truth image mismatch")
    truth={candidate_key(r) for r in document["candidates"]}
    if any(k.data_offset>=len(raw) for k in truth):
        raise ValueError("reference offset outside image")
    if not truth:
        raise ValueError("nonempty ground truth required")
    # This is deliberately not part of the independent SDK runtime.
    from ecu_studio.core.model import BinaryImage
    from ecu_studio.core.scoped_scan import scan_calibration_candidates
    t=monotonic()
    studio=scan_calibration_candidates(BinaryImage(raw),use_definitions=False)
    studio_seconds=monotonic()-t
    studio_set,skipped=studio_keys(studio,len(raw))
    t=monotonic()
    inline=analyze(raw,profiles=tuple(PROFILES.values()),config=ScanConfig(max_bytes=max(4,len(raw))),
                   max_attempts=1_000_000)
    surface=search_surfaces(raw,SurfaceConfig(max_cells=100_000_000))
    core_seconds=monotonic()-t
    core_set={candidate_key(r) for result in (inline,surface) for r in result["candidates"]}
    print(json.dumps({"scope":"typed payload match, not functional accuracy",
        "reference_complete_attested":args.complete_reference,"truth_count":len(truth),
        "studio":{"metrics":metrics(studio_set,truth,args.complete_reference),"seconds":studio_seconds,
                  "unsupported_rows":skipped,"bundled_definitions":False},
        "core":{"metrics":metrics(core_set,truth,args.complete_reference),"seconds":core_seconds,
                "inline_truncated":inline["truncated"],"surface_truncated":surface["truncated"],
                "surface_rank_omissions":surface["omitted_by_rank_limit"]},
        "warning":"Different search budgets; not a controlled speed comparison. Keep this output private."},indent=2,allow_nan=False))


if __name__=="__main__":
    main()
