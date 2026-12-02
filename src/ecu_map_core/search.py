"""Bounded, definition-free enumeration of numeric payload hypotheses."""
from dataclasses import dataclass
import heapq
import math
import struct
from .learning import TYPES, score_window


@dataclass(frozen=True)
class WindowHit:
    offset: int
    datatype: str
    count: int
    byte_order: str
    score: float


@dataclass(frozen=True)
class WindowSearchResult:
    hits: tuple[WindowHit, ...]
    attempts: int
    scored: int
    truncated: bool
    next_offset: int | None


def search_windows(data, model, *, lengths=(4, 8, 16, 32, 64),
                   types=('UWORD', 'SWORD'), byte_orders=('little', 'big'),
                   stride=2, start=0, stop=None, max_attempts=10000, top_k=100):
    """Search without A2L; lengths/types are hypotheses, not inferred facts.

    Results rank sampled windows only. Overlaps remain visible. The attempt
    budget applies to each fitting hypothesis and may stop mid-offset.
    next_offset identifies the first partially processed offset, not a cursor.
    """
    if not isinstance(data, bytes):
        raise TypeError('immutable bytes required')
    stop = len(data) if stop is None else stop
    lengths, types, byte_orders = tuple(lengths), tuple(types), tuple(byte_orders)
    if not (0 <= start <= stop <= len(data) and 1 <= stride <= 64 and
            1 <= max_attempts <= 1_000_000 and 1 <= top_k <= 10000):
        raise ValueError('invalid search limits')
    if (not lengths or len(lengths) > 64 or any(not isinstance(n, int) or not 4 <= n <= 4096 for n in lengths)
            or not types or any(t not in TYPES for t in types)
            or not byte_orders or any(o not in ('little', 'big') for o in byte_orders)):
        raise ValueError('invalid search hypotheses')
    profiles = []
    for kind in dict.fromkeys(types):
        orders = ('not_applicable',) if struct.calcsize(TYPES[kind]) == 1 else tuple(dict.fromkeys(byte_orders))
        for order in orders:
            for n in dict.fromkeys(lengths):
                fmt = struct.Struct(('>' if order == 'big' else '<') + str(n) + TYPES[kind])
                profiles.append((kind, order, n, fmt))
    heap = []
    attempts = scored = 0

    def finish(pos):
        return WindowSearchResult(tuple(v[2] for v in sorted(heap, reverse=True)),
                                  attempts, scored, pos is not None, pos)

    for pos in range(start, stop, stride):
        for kind, order, n, fmt in profiles:
            if pos + fmt.size > stop:
                continue
            if attempts == max_attempts:
                return finish(pos)
            attempts += 1
            values = fmt.unpack_from(data, pos)
            # Reject nonfinite windows; malformed model errors must propagate.
            if not all(math.isfinite(v) for v in values):
                continue
            score = score_window(values, kind, model)
            scored += 1
            hit = WindowHit(pos, kind, n, order, score)
            entry = (score, -attempts, hit)
            if len(heap) < top_k:
                heapq.heappush(heap, entry)
            elif entry[:2] > heap[0][:2]:
                heapq.heapreplace(heap, entry)
    return finish(None)
