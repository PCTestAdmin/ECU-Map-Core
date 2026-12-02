"""Explicit binary layout profiles; no ECU-specific claims.

The v1 scan API and model feature schema remain unchanged. This module
enumerates structural hypotheses independently of semantic classification.
"""
from __future__ import annotations

from dataclasses import dataclass
import math
import struct
from typing import Sequence

from .core import ScanConfig

_FORMATS = {
    "uint8": "B", "int8": "b",
    "uint16": "H", "int16": "h",
    "uint32": "I", "int32": "i", "float32": "f",
}
_COUNTS = {"uint8", "uint16", "uint32"}
Number = int | float


@dataclass(frozen=True)
class LayoutSpec:
    name: str
    dimensions: int
    count_type: str
    x_type: str
    y_type: str | None
    value_type: str

    def __post_init__(self):
        if not self.name or self.dimensions not in (1, 2):
            raise ValueError("invalid layout name or dimensionality")
        if self.count_type not in _COUNTS:
            raise ValueError("counts must be unsigned integers")
        if self.x_type not in _FORMATS or self.value_type not in _FORMATS:
            raise ValueError("unsupported axis or value type")
        if self.dimensions == 1 and self.y_type is not None:
            raise ValueError("curve must not specify Y axis")
        if self.dimensions == 2 and self.y_type not in _FORMATS:
            raise ValueError("table requires a supported Y axis type")


PROFILES = {
    p.name: p for p in (
        LayoutSpec("u16_counts_inline_xy_u16", 2, "uint16", "uint16", "uint16", "uint16"),
        LayoutSpec("u8_counts_inline_xy_u8", 2, "uint8", "uint8", "uint8", "uint8"),
        LayoutSpec("u16_counts_inline_xy_s16", 2, "uint16", "uint16", "uint16", "int16"),
        LayoutSpec("u16_counts_inline_sxy_s32", 2, "uint16", "int16", "int16", "int32"),
        LayoutSpec("u16_counts_inline_xy_f32", 2, "uint16", "uint16", "uint16", "float32"),
        LayoutSpec("u16_count_inline_x_u16", 1, "uint16", "uint16", None, "uint16"),
        LayoutSpec("u16_count_inline_x_s16", 1, "uint16", "uint16", None, "int16"),
    )
}


def extended_record_profiles():
    """Return a bounded 30-profile set for packed mixed-width records.

    Counts and axes may have different widths; selected asymmetric axes
    are supported. Profiles are hypotheses, not ECU format identification.
    Existing public PROFILES and the legacy default remain unchanged.
    """
    choices=list(PROFILES.values())
    def add(dim,count,x,y,z):
        if not any((p.dimensions,p.count_type,p.x_type,p.y_type,p.value_type)==(dim,count,x,y,z)
                   for p in choices):
            choices.append(LayoutSpec(f"mixed_{dim}_{count}_{x}_{y or 'none'}_{z}",dim,count,x,y,z))
    for count in ("uint8","uint16"):
        for axis in ("uint8","uint16"):
            for payload in ("uint8","int8","uint16","int16"):
                add(2,count,axis,axis,payload)
            for payload in (axis,"int"+axis[4:]):
                add(1,count,axis,None,payload)
    for x,y in (("uint8","uint16"),("uint16","uint8")):
        for payload in ("uint16","int16"):
            add(2,"uint8",x,y,payload)
    return tuple(choices)


def _size(kind: str) -> int:
    return struct.calcsize("<" + _FORMATS[kind])


def _read(data: bytes, pos: int, count: int, kind: str, prefix: str) -> tuple[Number, ...]:
    return struct.unpack_from(prefix + str(count) + _FORMATS[kind], data, pos)


def _direction(axis: Sequence[Number]) -> str | None:
    if not all(math.isfinite(v) for v in axis):
        return None
    if all(a < b for a, b in zip(axis, axis[1:])):
        return "ascending"
    if all(a > b for a, b in zip(axis, axis[1:])):
        return "descending"
    return None


def _smoothness(values: Sequence[Number], nx: int, ny: int) -> float:
    lo, hi = min(values), max(values)
    if hi == lo:
        return 0.0  # no variation; no shape evidence
    normalized = [(v - lo) / (hi - lo) for v in values]
    steps = [abs(normalized[r * nx + c + 1] - normalized[r * nx + c])
             for r in range(ny) for c in range(nx - 1)]
    steps += [abs(normalized[(r + 1) * nx + c] - normalized[r * nx + c])
              for r in range(ny - 1) for c in range(nx)]
    return max(0.0, 1.0 - sum(steps) / len(steps))


@dataclass(frozen=True)
class LayoutCandidate:
    layout: LayoutSpec
    byte_order: str
    header_offset: int
    x_offset: int
    y_offset: int | None
    data_offset: int
    end_offset: int
    x: tuple[Number, ...]
    y: tuple[Number, ...]
    values: tuple[Number, ...]
    evidence: tuple[str, ...]
    structural_score: float

    @property
    def shape(self) -> tuple[int, int]:
        return len(self.y) or 1, len(self.x)

    def to_dict(self) -> dict:
        return {
            "layout": self.layout.name, "dimensions": self.layout.dimensions,
            "count_datatype": self.layout.count_type,
            "axis_datatypes": {"x": self.layout.x_type, "y": self.layout.y_type},
            "datatype": self.layout.value_type, "byte_order": self.byte_order,
            "header_offset": self.header_offset, "x_offset": self.x_offset,
            "y_offset": self.y_offset, "data_offset": self.data_offset,
            "end_offset": self.end_offset, "shape": list(self.shape),
            "x": list(self.x), "y": list(self.y), "values": list(self.values),
            "evidence": list(self.evidence), "structural_score": self.structural_score,
            "factor": None, "offset": None, "unit": None, "label": None,
            "status": "unverified_candidate",
        }


@dataclass(frozen=True)
class LayoutScanResult:
    candidates: tuple[LayoutCandidate, ...]
    requested_range: tuple[int, int]
    layouts: tuple[str, ...]
    attempts: int
    stop_reason: str | None
    stopped_at: int | None

    @property
    def truncated(self) -> bool:
        return self.stop_reason is not None

    def to_dict(self) -> dict:
        return {
            "schema_version": 2, "address_kind": "file_offset_bytes",
            "requested_range": list(self.requested_range),
            "layouts": list(self.layouts), "attempts": self.attempts,
            "truncated": self.truncated, "stop_reason": self.stop_reason,
            "stopped_at": self.stopped_at,
            "candidates": [c.to_dict() for c in self.candidates],
        }


def scan_layouts(data: bytes, layouts: Sequence[LayoutSpec],
                 config: ScanConfig | None = None, *,
                 allow_descending: bool = False, allow_constant: bool = False,
                 max_attempts: int = 10_000_000) -> LayoutScanResult:
    """Enumerate explicit inline record hypotheses; overlapping hits stay visible.

    A curve is [nx, X, Z]; a table is [nx, ny, X, Y, Z] in row-major
    order. Header, axes and payload share a byte order but may have
    independent datatypes. No padding or shared axes are inferred.
    The attempt budget counts each offset/profile/byte-order combination.
    """
    cfg = config or ScanConfig()
    if not isinstance(data, bytes):
        raise TypeError("immutable bytes required")
    profiles = tuple(layouts)
    if not profiles or len(profiles) > 32:
        raise ValueError("select 1 to 32 layout profiles")
    if any(not isinstance(p, LayoutSpec) for p in profiles):
        raise TypeError("LayoutSpec required")
    names = tuple(p.name for p in profiles)
    if len(set(names)) != len(names):
        raise ValueError("layout names must be unique")
    if not 1 <= max_attempts <= 100_000_000:
        raise ValueError("invalid attempt budget")
    stop = len(data) if cfg.stop is None else cfg.stop
    if not 0 <= cfg.start <= stop <= len(data):
        raise ValueError("invalid scan range")
    if stop - cfg.start > cfg.max_bytes:
        raise ValueError("scan range exceeds configured byte limit")
    found: list[LayoutCandidate] = []
    attempts = 0

    def result(reason=None, pos=None):
        return LayoutScanResult(tuple(found), (cfg.start, stop), names,
                                attempts, reason, pos)

    for pos in range(cfg.start, stop, cfg.stride):
        for p in profiles:
            kinds = (p.count_type, p.x_type, p.value_type) + ((p.y_type,) if p.y_type else ())
            orders = ("not_applicable",) if all(_size(k) == 1 for k in kinds) else tuple(dict.fromkeys(cfg.endians))
            for order in orders:
                if attempts >= max_attempts:
                    return result("attempt_limit", pos)
                attempts += 1
                prefix = ">" if order == "big" else "<"
                xo = pos + p.dimensions * _size(p.count_type)
                if xo > stop:
                    continue
                counts = _read(data, pos, p.dimensions, p.count_type, prefix)
                if any(not cfg.min_axis <= n <= cfg.max_axis for n in counts):
                    continue
                nx = counts[0]
                ny = counts[1] if p.dimensions == 2 else 1
                after_x = xo + nx * _size(p.x_type)
                yo = after_x if p.dimensions == 2 else None
                zo = after_x + ny * _size(p.y_type) if yo is not None else after_x
                end = zo + nx * ny * _size(p.value_type)
                if end > stop:
                    continue
                x = _read(data, xo, nx, p.x_type, prefix)
                y = _read(data, yo, ny, p.y_type, prefix) if yo is not None else ()
                xd, yd = _direction(x), _direction(y) if y else None
                allowed = {"ascending", "descending"} if allow_descending else {"ascending"}
                if xd not in allowed or (y and yd not in allowed):
                    continue
                z = _read(data, zo, nx * ny, p.value_type, prefix)
                if not all(math.isfinite(v) for v in z):
                    continue
                constant = min(z) == max(z)
                if constant and not allow_constant:
                    continue
                evidence = ["dimension_header", "bounds_checked", "finite_values",
                            "x_" + xd, "constant_payload" if constant else "nonconstant_payload"]
                if y:
                    evidence.append("y_" + yd)
                if len(found) == cfg.max_candidates:
                    return result("candidate_limit", pos)
                found.append(LayoutCandidate(p, order, pos, xo, yo, zo, end, x, y,
                                             z, tuple(evidence), _smoothness(z, nx, ny)))
    return result()
