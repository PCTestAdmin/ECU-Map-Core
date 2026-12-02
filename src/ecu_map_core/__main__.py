"""Local JSON adapter for non-Python host applications."""
import argparse
import json
from pathlib import Path
import sys

from .core import FeatureModel, ScanConfig, scan
from .layouts import PROFILES, scan_layouts


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only ECU map candidate scan")
    parser.add_argument("firmware", type=Path)
    parser.add_argument("--model", type=Path)
    parser.add_argument("--start", type=lambda s: int(s, 0), default=0)
    parser.add_argument("--stop", type=lambda s: int(s, 0))
    parser.add_argument("--byte-order", choices=("little", "big", "both"), default="both")
    parser.add_argument("--stride", type=int, choices=(1, 2), default=2)
    parser.add_argument("--layout", action="append", choices=sorted(PROFILES),
                        help="Select a v2 layout profile; repeat for alternatives")
    parser.add_argument("--allow-descending", action="store_true")
    parser.add_argument("--allow-constant", action="store_true")
    parser.add_argument("--max-attempts", type=int)
    args = parser.parse_args()
    try:
        if args.layout and args.model:
            raise ValueError("v1 classifier cannot label v2 layout hypotheses")
        if not args.layout and (args.allow_descending or args.allow_constant or args.max_attempts is not None):
            raise ValueError("v2 options require --layout")
        orders = ("little", "big") if args.byte_order == "both" else (args.byte_order,)
        cfg = ScanConfig(start=args.start, stop=args.stop,
                         endians=orders, stride=args.stride)
        # Bound input size before loading; large images can use the Python API.
        with args.firmware.open("rb") as stream:
            data = stream.read(cfg.max_bytes + 1)
        if len(data) > cfg.max_bytes:
            raise ValueError("CLI input exceeds 8 MiB; use the library scan range")
        model = FeatureModel.from_dict(json.loads(args.model.read_text("utf-8"))) if args.model else None
        if args.layout:
            result = scan_layouts(data, [PROFILES[name] for name in args.layout], cfg,
                                  allow_descending=args.allow_descending,
                                  allow_constant=args.allow_constant,
                                  max_attempts=10_000_000 if args.max_attempts is None else args.max_attempts)
        else:
            result = scan(data, cfg, model)
        print(json.dumps(result.to_dict(), allow_nan=False))
        return 0
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
