"""Local JSON adapter for non-Python host applications."""
import argparse
import json
from pathlib import Path
import sys

from .core import FeatureModel, ScanConfig, scan


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only ECU map candidate scan")
    parser.add_argument("firmware", type=Path)
    parser.add_argument("--model", type=Path)
    parser.add_argument("--start", type=lambda s: int(s, 0), default=0)
    parser.add_argument("--stop", type=lambda s: int(s, 0))
    parser.add_argument("--byte-order", choices=("little", "big", "both"), default="both")
    parser.add_argument("--stride", type=int, choices=(1, 2), default=2)
    args = parser.parse_args()
    try:
        orders = ("little", "big") if args.byte_order == "both" else (args.byte_order,)
        cfg = ScanConfig(start=args.start, stop=args.stop,
                         endians=orders, stride=args.stride)
        # Bound input size before loading; large images can use the Python API.
        with args.firmware.open("rb") as stream:
            data = stream.read(cfg.max_bytes + 1)
        if len(data) > cfg.max_bytes:
            raise ValueError("CLI input exceeds 8 MiB; use the library scan range")
        model = FeatureModel.from_dict(json.loads(args.model.read_text("utf-8"))) if args.model else None
        print(json.dumps(scan(data, cfg, model).to_dict(), allow_nan=False))
        return 0
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
