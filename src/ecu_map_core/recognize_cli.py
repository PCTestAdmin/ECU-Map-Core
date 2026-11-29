"""Headless JSON recognition command; no GUI or firmware editing."""
import argparse
import json
from pathlib import Path
from .studio_backend import recognize


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("firmware",type=Path)
    p.add_argument("--blind",action="store_true",help="disable upstream bundled definitions")
    p.add_argument("--include-u32",action="store_true",help="exploratory raw 32-bit candidates")
    p.add_argument("--flow",action="store_true",help="experimental upstream flow metadata")
    args=p.parse_args()
    if not 0<args.firmware.stat().st_size<=128*1024*1024:
        p.error("invalid firmware size")
    result=recognize(args.firmware.read_bytes(),use_definitions=not args.blind,
                     include_u32=args.include_u32,include_flow=args.flow)
    print(json.dumps(result,ensure_ascii=True,allow_nan=False))


if __name__=="__main__":
    main()
