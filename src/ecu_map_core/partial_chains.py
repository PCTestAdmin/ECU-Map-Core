"""Bounded recovery when independently observed payload anchors are missing.

Reviewed storage types constrain all records. Novel shapes require opt-in.
An exact tiling is a conditional hypothesis, not proof of calibration data.
"""
from bisect import bisect_left, bisect_right
from collections import Counter

from .context_transfer import _segments, mapped_digest, _WIDTH as W
from .headerless_chains import _dimensions
from .headerless_gaps import _seed_gaps, _templates, _shapes
from .layout_catalog import _direction
from .similar_records import _values


def _bounded_shapes(limit, kind, specs, lo, hi, charge):
    """Enumerate only geometries fitting before the next record's axes."""
    xw, zw = W[specs[0][0]], W[kind]
    charge()
    if len(specs) == 1:
        for nx in range(lo, min(hi, limit // (xw + zw)) + 1):
            charge()
            yield 1, nx
        return
    yw = W[specs[1][0]]
    for nx in range(lo, hi + 1):
        charge()
        upper = (limit - nx*xw) // (yw + nx*zw)
        if upper < lo:
            break
        for ny in range(lo, min(upper, hi) + 1):
            charge()
            yield ny, nx


def _identity(row):
    return (row["record_start"], row["record_end"], row["address"],
            tuple(row["shape"]), row["datatype"], row["byte_order"],
            tuple((a["address"], a["count"], a["datatype"], a["byte_order"])
                  for a in row["axes"]))


def recover_partial_headerless_chains(
    segments, boundaries, catalog, payload_anchors, *,
    max_missing_anchors=1, min_axis=2, max_axis=64, max_gap=65536,
    max_records_per_gap=64, use_direction=True, allow_flat_axes=False,
    max_seeds=100000, max_checks=2000000, max_cells=10000000,
    max_edges=100000, max_states=100000, adaptive_shapes=False,
):
    """Propose exact gap tilings using all supplied anchors and up to N missing ones.

    At least one real anchor per gap is required. By default inferred
    anchors use observed shapes. Adaptive search allows one missing anchor
    and solves for novel dimensions under the same typed storage constraints.
    All records must fit without padding, overlap or crossing mapped segments.
    All complete paths are considered; a competing path prevents promotion
    of the entire gap. No names, physical units or verification are inferred.
    """
    for value, lo, hi in (
        (max_missing_anchors, 1, 4), (min_axis, 2, 64),
        (max_axis, 2, 64), (max_gap, 4, 65536),
        (max_records_per_gap, 2, 256), (max_seeds, 1, 100000),
        (max_checks, 1, 10000000), (max_cells, 1, 100000000),
        (max_edges, 1, 200000), (max_states, 1, 200000),
    ):
        if type(value) is not int or not lo <= value <= hi:
            raise ValueError("invalid partial chain limit")
    if min_axis > max_axis or type(use_direction) is not bool or type(allow_flat_axes) is not bool:
        raise ValueError("invalid partial chain options")
    if type(adaptive_shapes) is not bool or (adaptive_shapes and max_missing_anchors != 1):
        raise ValueError("adaptive shapes require exactly one allowed missing anchor")
    src = _segments(segments)
    digest = mapped_digest(src)
    patterns = sorted(_templates(catalog).items())
    if (not isinstance(payload_anchors, dict)
            or payload_anchors.get("address_kind") != "mapped_addresses"
            or payload_anchors.get("image_sha256") != digest):
        raise ValueError("payload anchor image mismatch")
    anchors = payload_anchors.get("addresses")
    if not isinstance(anchors, list) or len(anchors) > 100000:
        raise ValueError("invalid payload anchors")
    bases = [a for a, _ in src]
    for at in anchors:
        if type(at) is not int:
            raise ValueError("invalid payload anchor")
        i = bisect_right(bases, at)-1
        if i < 0 or at >= bases[i] + len(src[i][1]):
            raise ValueError("unmapped payload anchor")
    if len(set(anchors)) != len(anchors):
        raise ValueError("duplicate payload anchor")
    anchors = sorted(anchors)
    checks = cells = edges = states = gaps = 0
    candidates, ambiguous, reports = [], [], []
    rejected = Counter()

    def charge(amount=1):
        nonlocal checks
        checks += amount
        if checks > max_checks:
            raise ValueError("partial chain geometry budget exceeded")

    def decode(raw, offset, n, typ, order):
        nonlocal cells
        cells += n
        if cells > max_cells:
            # Distinct from invalid bytes: never swallow budget exhaustion.
            raise RuntimeError("partial chain cell budget exceeded")
        return _values(raw[offset:offset+n*W[typ]], typ, order)

    def geometry_options(start, next_anchor, can_infer):
        for (kind, order, specs), shapes in patterns:
            if next_anchor is not None and start < next_anchor:
                for ny, nx in _dimensions(next_anchor-start, specs, min_axis, max_axis, charge):
                    yield kind, order, specs, ny, nx, True, (ny, nx) in shapes
            if can_infer and adaptive_shapes:
                if next_anchor is None:
                    # Only the final record remains. Solve its exact extent.
                    options = _shapes(right-start, kind, specs, min_axis, max_axis, charge)
                else:
                    # The next observed payload has a nonempty axis prefix.
                    # Its first axis needs at least min_axis bytes.
                    limit = next_anchor-start-min_axis
                    options = _bounded_shapes(limit, kind, specs, min_axis, max_axis, charge)
                for ny, nx in options:
                    yield kind, order, specs, ny, nx, False, (ny, nx) in shapes
            elif can_infer:
                for ny, nx in sorted(shapes):
                    charge()
                    if min_axis <= nx <= max_axis and (ny == 1 or min_axis <= ny <= max_axis):
                        yield kind, order, specs, ny, nx, False, True

    for i, left, right in _seed_gaps(src, boundaries, max_gap, max_seeds):
        gaps += 1
        aa = anchors[bisect_left(anchors, left):bisect_left(anchors, right)]
        if not aa:
            rejected["no_payload_anchors"] += 1
            continue
        if len(aa) > max_records_per_gap:
            raise ValueError("partial chain record budget exceeded")
        base, data = src[i]
        raw = data[left-base:right-base]
        # State: next record start, number of observed anchors consumed,
        # missing anchors used. Every edge increases the total record count,
        # even when an observed anchor is missing.
        root = (left, 0, 0)
        frontier = {root}
        states += 1
        if states > max_states:
            raise ValueError("partial chain state budget exceeded")
        layers = []
        terminals = set()
        for _ in range(min(max_records_per_gap, len(aa)+max_missing_anchors)):
            layer = []
            following = set()
            for state in sorted(frontier):
                start, j, missing = state
                next_anchor = aa[j] if j < len(aa) else None
                if start >= right or (next_anchor is not None and start >= next_anchor):
                    continue
                seen = {}
                for kind, order, specs, ny, nx, matched, observed in geometry_options(
                        start, next_anchor, missing < max_missing_anchors):
                    dims = [nx] if len(specs) == 1 else [nx, ny]
                    at = start + sum(n*W[t] for n, (t, _, _) in zip(dims, specs))
                    end = at + nx*ny*W[kind]
                    if end > right:
                        continue
                    next_j = j + int(matched)
                    # A required anchor cannot be swallowed by a guessed
                    # record or lie in a different record's axis or payload.
                    if next_j < len(aa) and end >= aa[next_j]:
                        continue
                    if end == right and next_j != len(aa):
                        continue
                    cursor = start
                    axis_rows = []
                    try:
                        for n, (typ, bo, expected) in zip(dims, specs):
                            direction = _direction(decode(raw, cursor-left, n, typ, bo))
                            if (not allow_flat_axes and direction == "flat") or (use_direction and direction != expected):
                                break
                            axis_rows.append(dict(address=cursor, count=n, datatype=typ,
                                                  byte_order=bo, direction=direction))
                            cursor += n*W[typ]
                        if cursor != at:
                            continue
                        decode(raw, at-left, nx*ny, kind, order)
                    except RuntimeError as exc:
                        raise ValueError(str(exc)) from exc
                    except ValueError:
                        continue
                    row = dict(address=at, shape=[ny, nx], datatype=kind, byte_order=order,
                               axes=axis_rows, record_start=start, record_end=end,
                               gap=[left, right], observed_shape=observed,
                               payload_anchor_matched=matched, inferred_anchor=not matched,
                               name=None, verified_axes=False, verified_function=False)
                    key = _identity(row)
                    if key in seen:
                        seen[key][1]["observed_shape"] |= observed
                        continue
                    target = (end, next_j, missing+int(not matched))
                    seen[key] = (target, row)
                    edges += 1
                    if edges > max_edges:
                        raise ValueError("partial chain edge budget exceeded")
                for target, row in seen.values():
                    layer.append((state, target, row))
                    if target not in following:
                        states += 1
                        if states > max_states:
                            raise ValueError("partial chain state budget exceeded")
                        following.add(target)
                    if target[0] == right and target[1] == len(aa):
                        terminals.add(target)
            layers.append(layer)
            frontier = following - terminals
            if not frontier:
                break
        # Reverse reachability and path counting, saturated at two.
        # All generated states are reachable from the root; remove dead ends.
        counts = {state: 1 for state in terminals}
        viable = {}
        viable_edges = 0
        for layer in reversed(layers):
            for state, target, row in layer:
                n = counts.get(target, 0)
                if not n:
                    continue
                counts[state] = min(2, counts.get(state, 0)+n)
                viable_edges += 1
                key = _identity(row)
                if key in viable:
                    viable[key]["observed_shape"] |= row["observed_shape"]
                else:
                    viable[key] = row
        count = counts.get(root, 0)
        if not count:
            rejected["no_complete_chain"] += 1
            continue
        rows = [viable[key] for key in sorted(viable)]
        for row in rows:
            row["chain_unique"] = count == 1
        (candidates if count == 1 else ambiguous).extend(rows)
        reports.append(dict(gap=[left, right], anchor_count=len(aa),
                            complete_paths_capped=count, unique=count == 1,
                            viable_edges=viable_edges, distinct_records=len(rows),
                            inferred_records=sum(r["inferred_anchor"] for r in rows)))
    return dict(schema_version=1, backend="partial_headerless_chain_recovery",
                address_kind="mapped_addresses", image_sha256=digest,
                candidates=candidates, ambiguous=ambiguous, chains=reports,
                diagnostics=dict(gaps_examined=gaps, templates=len(patterns),
                                 geometry_checks=checks, compared_cells=cells,
                                 graph_edges=edges, graph_states=states,
                                 max_missing_anchors=max_missing_anchors, adaptive_shapes=adaptive_shapes,
                                 rejected=dict(rejected), truncated=False),
                reference_assisted=True, verified_function=False)
