"""Local exact-reference benchmark for a private reviewed inventory.

Outputs aggregate metrics only. Never uploads, writes models, or reads pickle.
"""
import argparse
import json
from pathlib import Path
from ecu_map_core import benchmark_hybrid_precision
from ecu_map_core.reference import parse_firmware


def read_json(path):
    p=Path(path)
    if p.stat().st_size>256*1024*1024:raise ValueError("JSON input exceeds limit")
    return json.loads(p.read_text(encoding="utf-8"))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("firmware",type=Path)
    parser.add_argument("inventory",type=Path,help="digest-bound reviewed mapped inventory JSON")
    parser.add_argument("--base",type=lambda s:int(s,0),default=0,help="BIN base only")
    parser.add_argument("--model",type=Path)
    parser.add_argument("--policy",type=Path)
    parser.add_argument("--scan-options",type=Path)
    parser.add_argument("--repeats",type=int,default=3)
    parser.add_argument("--preserve-address-gaps",action="store_true")
    parser.add_argument("--complete-reference",action="store_true",help="explicit caller assertion of complete reviewed truth")
    args=parser.parse_args()
    if args.firmware.stat().st_size>512*1024*1024:parser.error("firmware input exceeds limit")
    if args.firmware.suffix.lower() in (".hex",".s19",".srec",".s37",".mot"):
        with args.firmware.open(encoding="ascii") as f:segments=parse_firmware(f).segments
    else:segments=[(args.base,args.firmware.read_bytes())]
    metrics=benchmark_hybrid_precision(segments,read_json(args.inventory),
          model=read_json(args.model) if args.model else None,
          policy=read_json(args.policy) if args.policy else None,
          scan_options=read_json(args.scan_options) if args.scan_options else None,
          repeats=args.repeats,complete_reference=args.complete_reference,
          preserve_address_gaps=args.preserve_address_gaps)
    print(json.dumps(metrics,indent=2,sort_keys=True,allow_nan=False))


if __name__=="__main__":main()
