"""Read-only reference implementation. Scores are not probabilities."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import math
import statistics
import struct
from typing import Iterable, Sequence


@dataclass(frozen=True)
class ScanConfig:
    min_axis: int = 4
    max_axis: int = 32
    endians: tuple[str, ...] = ("little", "big")
    max_bytes: int = 8 * 1024 * 1024
    max_candidates: int = 1000
    stride: int = 2
    start: int = 0
    stop: int | None = None

    def __post_init__(self):
        if not 2 <= self.min_axis <= self.max_axis <= 64:
            raise ValueError("axis dimensions must be between 2 and 64")
        if not self.endians or set(self.endians) - {"little", "big"}:
            raise ValueError("unsupported byte order")
        if self.stride not in (1, 2) or self.max_bytes < 4:
            raise ValueError("invalid stride or input limit")
        if not 1 <= self.max_candidates <= 10000:
            raise ValueError("invalid candidate limit")


@dataclass(frozen=True)
class Candidate:
    header_offset: int
    x_offset: int
    y_offset: int
    data_offset: int
    end_offset: int
    byte_order: str
    x: tuple[int, ...]
    y: tuple[int, ...]
    values: tuple[int, ...]
    evidence: tuple[str, ...]
    structural_score: float
    layout: str = "u16_counts_inline_xy_u16"
    label: str | None = None
    label_distance: float | None = None

    @property
    def shape(self) -> tuple[int, int]:
        return len(self.y), len(self.x)

    def to_dict(self) -> dict:
        return {**asdict(self), "shape": list(self.shape),
                "datatype": "uint16", "factor": None, "offset": None,
                "unit": None, "status": "unverified_candidate"}


@dataclass(frozen=True)
class ScanResult:
    candidates: tuple[Candidate, ...]
    truncated: bool
    scanned_start: int
    scanned_stop: int

    def to_dict(self) -> dict:
        return {"schema_version": 1, "address_kind": "file_offset_bytes",
                "truncated": self.truncated,
                "scanned_range": [self.scanned_start, self.scanned_stop],
                "candidates": [c.to_dict() for c in self.candidates]}


def _monotone(axis: Sequence[int]) -> bool:
    return all(a < b for a, b in zip(axis, axis[1:]))


def _features(c: Candidate) -> tuple[float, ...]:
    rows, cols = c.shape
    lo, hi = min(c.values), max(c.values)
    span = max(1, hi - lo)
    z = [(v - lo) / span for v in c.values]
    dx = [z[r * cols + j + 1] - z[r * cols + j]
          for r in range(rows) for j in range(cols - 1)]
    dy = [z[(r + 1) * cols + j] - z[r * cols + j]
          for r in range(rows - 1) for j in range(cols)]
    return (math.log1p(cols), math.log1p(rows), math.log1p(hi),
            math.log1p(c.x[-1] - c.x[0]), math.log1p(c.y[-1] - c.y[0]),
            statistics.fmean(z), statistics.pstdev(z),
            statistics.fmean(dx), statistics.fmean(dy),
            statistics.fmean(map(abs, dx)), statistics.fmean(map(abs, dy)))


@dataclass(frozen=True)
class FeatureModel:
    """Supervised nearest-centroid baseline with explicit abstention.

    Train only from verified labeled maps. Thresholds are distances in
    standardized feature space, NOT confidence or calibrated probabilities.
    """
    mean: tuple[float, ...]
    scale: tuple[float, ...]
    centroids: tuple[tuple[str, tuple[float, ...]], ...]
    max_distance: float = 2.0
    min_margin: float = 0.5

    def __post_init__(self):
        if len(self.mean) != 11 or len(self.scale) != 11:
            raise ValueError("invalid feature schema")
        if any(not math.isfinite(v) for v in self.mean + self.scale):
            raise ValueError("non-finite feature normalization")
        if any(v <= 0 for v in self.scale):
            raise ValueError("invalid feature scale")
        if (len(self.centroids) < 2 or
            len({label for label, _ in self.centroids}) != len(self.centroids)):
            raise ValueError("at least two distinct classes required")
        if any(not label or len(v) != 11 or
               any(not math.isfinite(x) for x in v)
               for label, v in self.centroids):
            raise ValueError("invalid class centroid")
        if (not math.isfinite(self.max_distance) or
            not math.isfinite(self.min_margin) or
            self.max_distance <= 0 or self.min_margin < 0):
            raise ValueError("invalid abstention threshold")

    @classmethod
    def fit(cls, examples: Iterable[tuple[Candidate, str]], *,
            max_distance: float = 2.0, min_margin: float = 0.5) -> FeatureModel:
        grouped: dict[str, list[tuple[float, ...]]] = {}
        for candidate, label in examples:
            if not isinstance(label, str) or not label.strip():
                raise ValueError("verified label required")
            grouped.setdefault(label, []).append(_features(candidate))
        if len(grouped) < 2 or any(len(v) < 2 for v in grouped.values()):
            raise ValueError("at least two examples per class and two classes required")
        vectors = [v for group in grouped.values() for v in group]
        mean = tuple(statistics.fmean(col) for col in zip(*vectors))
        scale = tuple(max(statistics.pstdev(col), 0.05) for col in zip(*vectors))
        centers = []
        for label, group in sorted(grouped.items()):
            center = tuple((statistics.fmean(col) - m) / s
                           for col, m, s in zip(zip(*group), mean, scale))
            centers.append((label, center))
        return cls(mean, scale, tuple(centers), max_distance, min_margin)

    def predict(self, c: Candidate) -> tuple[str | None, float]:
        v = tuple((x - m) / s for x, m, s in zip(_features(c), self.mean, self.scale))
        distances = sorted((math.dist(v, center), label)
                           for label, center in self.centroids)
        d, label = distances[0]
        if d > self.max_distance or distances[1][0] - d < self.min_margin:
            return None, d
        return label, d

    def to_dict(self) -> dict:
        return {"model_version": 1, **asdict(self)}

    @classmethod
    def from_dict(cls, d: dict) -> FeatureModel:
        if d.get("model_version") != 1:
            raise ValueError("unsupported model version")
        return cls(tuple(d["mean"]), tuple(d["scale"]),
                   tuple((label, tuple(v)) for label, v in d["centroids"]),
                   d["max_distance"], d["min_margin"])


def scan(data: bytes, config: ScanConfig | None = None,
         model: FeatureModel | None = None) -> ScanResult:
    """Find one explicit record layout, never modify input or access network.

    Layout: unsigned 16-bit nx, ny, nx ascending X values, ny ascending
    Y values, then nx*ny unsigned 16-bit values in row-major order.
    Header and axes share endianness. Other layouts are unsupported in v0.1.
    Offsets are relative to the input file, never claimed as ECU addresses.
    """
    from dataclasses import replace
    cfg = config or ScanConfig()
    if not isinstance(data, bytes):
        raise TypeError("immutable bytes required")
    stop = len(data) if cfg.stop is None else cfg.stop
    if not 0 <= cfg.start <= stop <= len(data):
        raise ValueError("invalid scan range")
    if stop - cfg.start > cfg.max_bytes:
        raise ValueError("scan range exceeds configured byte limit")
    found = []
    for pos in range(cfg.start, stop - 3, cfg.stride):
        for order in dict.fromkeys(cfg.endians):
            fmt = "<" if order == "little" else ">"
            nx, ny = struct.unpack_from(fmt + "HH", data, pos)
            if not (cfg.min_axis <= nx <= cfg.max_axis and
                    cfg.min_axis <= ny <= cfg.max_axis):
                continue
            xo = pos + 4
            yo = xo + 2 * nx
            zo = yo + 2 * ny
            end = zo + 2 * nx * ny
            if end > stop:
                continue
            x = struct.unpack_from(fmt + str(nx) + "H", data, xo)
            y = struct.unpack_from(fmt + str(ny) + "H", data, yo)
            if not (_monotone(x) and _monotone(y)):
                continue
            z = struct.unpack_from(fmt + str(nx * ny) + "H", data, zo)
            if min(z) == max(z):
                continue  # known recall limitation: constant maps
            c = Candidate(pos, xo, yo, zo, end, order, x, y, z,
                          ("dimension_header", "strictly_ascending_inline_axes",
                           "nonconstant_payload", "bounds_checked"), 1.0)
            # Heuristic smoothness ranks candidates; not a correctness estimate.
            f = _features(c)
            score = max(0.0, 1.0 - (f[-1] + f[-2]) / 2.0)
            c = replace(c, structural_score=score)
            if model is not None:
                label, distance = model.predict(c)
                c = replace(c, label=label, label_distance=distance)
            if len(found) == cfg.max_candidates:
                return ScanResult(tuple(found), True, cfg.start, stop)
            found.append(c)
    return ScanResult(tuple(found), False, cfg.start, stop)
