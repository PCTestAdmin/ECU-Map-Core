"""Experimental axis-anchored, tolerance-based reference retrieval."""
from collections import defaultdict
import math
import struct
from .context_transfer import _segments, mapped_digest, _WIDTH as WIDTH
from .landmark_alignment import _records, _key

_FORMAT = dict(uint8="B", int8="b", uint16="H", int16="h",
               uint32="I", int32="i", float32="f")


def _values(raw, kind, order):
    values = tuple(v[0] for v in struct.iter_unpack(
        (">" if order == "big" else "<") + _FORMAT[kind], raw))
    if not all(math.isfinite(v) for v in values):
        raise ValueError("nonfinite values")
    return values


def _span(segments, address, size):
    for base, raw in segments:
        if base <= address and address + size <= base + len(raw):
            return raw[address-base:address-base+size]
    raise ValueError("unmapped span")


def _distance(old, new):
    # Raw numeric similarity, not a physical-unit or scaling inference.
    scale = max(max(old)-min(old), max(abs(v) for v in old)*0.1)
    if not scale:
        return math.inf, math.inf
    errors = [abs(a-b)/scale for a,b in zip(old,new)]
    return math.sqrt(sum(e*e for e in errors)/len(errors)), max(errors)


def _discover_records(source_segments, target_segments, definitions, *,
                             allow_axis_drift=False, max_axis_rmse=0.12,
                             same_lineage=False, hybrid=None, max_rmse=0.10,
                             min_margin=0.035, max_search_bytes=2**34,
                             max_hits=100000, max_cells=10000000):
    """Find relocated, numerically changed inline records using exact or tolerant axes.

    Only reviewed, packed source definitions are used. Target addresses are
    discovered from bytes; no target definitions are supplied. Ambiguous
    locations and conflicting names abstain. Scores are not probabilities.
    """
    src, dst = _segments(source_segments), _segments(target_segments)
    sd, td = mapped_digest(src), mapped_digest(dst)
    if sd == td or definitions.get("address_kind") != "mapped_addresses" or definitions.get("image_sha256") != sd:
        raise ValueError("source identity mismatch")
    if type(same_lineage) is not bool:
        raise ValueError("invalid lineage attestation")
    for value, cap in ((max_search_bytes, 2**40), (max_hits, 1000000), (max_cells, 100000000)):
        if type(value) is not int or not 1 <= value <= cap:
            raise ValueError("invalid work limit")
    if any(type(v) not in (int,float) or not math.isfinite(v) for v in (max_rmse,min_margin)) or not 0 < max_rmse <= 0.25 or not 0 < min_margin <= max_rmse:
        raise ValueError("invalid similarity thresholds")
    if type(allow_axis_drift) is not bool or type(max_axis_rmse) not in (int,float) or not math.isfinite(max_axis_rmse) or not 0 < max_axis_rmse <= 0.25:
        raise ValueError("invalid axis tolerance")
    known = {}
    if hybrid is not None:
        if hybrid.get("backend") != "studio_and_independent_hybrid" or hybrid.get("address_kind") != "mapped_addresses" or hybrid.get("image_sha256") != td:
            raise ValueError("hybrid image mismatch")
        for bucket in ("candidates","rejected","unscored"):
            for r in hybrid[bucket]:
                key = _key(r)
                if key in known and known[key] != bucket:
                    raise ValueError("conflicting hybrid status")
                known[key] = bucket
    hits_cache, groups, rejected = {}, defaultdict(list), defaultdict(int)
    search_bytes = hits = cells = 0

    def locations(prefix):
        nonlocal search_bytes, hits
        if prefix not in hits_cache:
            found = []
            for base, raw in dst:
                search_bytes += len(raw)
                if search_bytes > max_search_bytes:
                    raise ValueError("prefix search budget exceeded")
                pos = raw.find(prefix)
                while pos >= 0:
                    hits += 1
                    if hits > max_hits:
                        raise ValueError("prefix hit budget exceeded")
                    found.append((base, raw, pos))
                    pos = raw.find(prefix,pos+1)
            hits_cache[prefix] = found
        return hits_cache[prefix]

    unique_sources = set()
    for r in _records(definitions):
        at, start = r["address"], r["record_start"]
        shape, kind, order = tuple(r["shape"]), r["datatype"], r["byte_order"]
        n = math.prod(shape)
        # Restrict first prototype to complete inline axis evidence.
        if not 12 <= at-start <= 4096 or not 8 <= n <= 4096 or len(r["axes"]) != (1 if shape[0] == 1 else 2):
            rejected["unsupported_layout"] += 1
            continue
        identity = (at, shape, kind, order, r["name"], start,
                    tuple((a["address"],a["count"],a["datatype"],a["byte_order"]) for a in r["axes"]))
        if identity in unique_sources:
            continue
        unique_sources.add(identity)
        size = n*WIDTH[kind]
        try:
            record = _span(src,start,at-start+size)
            prefix = record[:at-start]
            old = _values(record[at-start:],kind,order)
            if len(set(prefix)) < 5 or len(set(old)) < 4:
                raise ValueError("uninformative record")
            spans = []
            source_axes = []
            for axis in r["axes"]:
                aa, count, typ, bo = (axis[k] for k in ("address","count","datatype","byte_order"))
                end = aa+count*WIDTH[typ]
                if not start <= aa < end <= at or count < 2:
                    raise ValueError("axis outside prefix")
                if any(aa < hi and lo < end for lo,hi in spans):
                    raise ValueError("overlapping axes")
                spans.append((aa,end))
                v = _values(_span(src,aa,end-aa),typ,bo)
                if not (all(a<b for a,b in zip(v,v[1:])) or all(a>b for a,b in zip(v,v[1:]))):
                    raise ValueError("nonmonotone axis")
                source_axes.append((aa-start, end-start, typ, bo, v))
        except ValueError:
            rejected["invalid_or_uninformative_source"] += 1
            continue
        anchor, anchor_offset, fixed_spans = prefix, 0, []
        if allow_axis_drift:
            try:
                anchor_offset, anchor, fixed_spans = _count_anchor(r, prefix, source_axes)
            except (ValueError, KeyError, TypeError):
                rejected["invalid_or_missing_count_fields"] += 1
                continue
        options = []
        for base, raw, hit in locations(anchor):
            pos = hit-anchor_offset
            p = pos+len(prefix)
            if pos < 0 or p+size > len(raw):
                continue
            cells += n + (sum(len(a[-1]) for a in source_axes) if allow_axis_drift else 0)
            if cells > max_cells:
                raise ValueError("numeric comparison budget exceeded")
            axis_scores = []
            axes_changed = False
            if allow_axis_drift:
                if any(raw[pos+off:pos+off+len(b)] != b for off,b in fixed_spans):
                    continue
                for lo,hi,typ,bo,old_axis in source_axes:
                    try:
                        new_axis = _values(raw[pos+lo:pos+hi],typ,bo)
                    except ValueError:
                        break
                    ascending = old_axis[-1] > old_axis[0]
                    if not all((a<b if ascending else a>b) for a,b in zip(new_axis,new_axis[1:])):
                        break
                    error, peak_axis = _axis_distance(old_axis,new_axis)
                    if error > max_axis_rmse or peak_axis > 2*max_axis_rmse:
                        break
                    axis_scores.append(error)
                    axes_changed |= old_axis != new_axis
                if len(axis_scores) != len(source_axes):
                    continue
            try:
                new = _values(raw[p:p+size],kind,order)
            except ValueError:
                continue
            score, peak = _distance(old,new)
            if score <= max_rmse and peak <= 3*max_rmse:
                joint = max(score, max(axis_scores, default=0.0))
                options.append((joint,base+p,peak,old != new,score,tuple(axis_scores),axes_changed))
        options.sort()
        if not options:
            rejected["no_similar_payload"] += 1
            continue
        separated = len(options) == 1 or options[1][0]-options[0][0] >= min_margin
        if not separated:
            rejected["ambiguous_location"] += 1
        # Keep all plausible alternatives, including nonwinning source rows.
        for i,(joint,address,peak,changed,score,axis_scores,axes_changed) in enumerate(options):
            axes = [dict(a,address=address+a["address"]-at) for a in r["axes"]]
            groups[(address,shape,kind,order)].append(dict(
                name=r["name"], source_address=at, axes=axes, rmse=score,
                peak_error=peak, payload_changed=changed, joint_score=joint,
                axis_rmse=list(axis_scores), axes_changed=axes_changed,
                unique_best_location=separated and i==0))

    candidates, ambiguous = [], []
    for key, observations in sorted(groups.items()):
        address,shape,kind,order = key
        observations.sort(key=lambda o:(o["joint_score"],o["source_address"],o["name"]))
        best = observations[0]
        names = sorted({o["name"] for o in observations})
        axis_keys = {tuple((a["address"],a["count"],a["datatype"],a["byte_order"])
                          for a in o["axes"]) for o in observations}
        # Do not let a weaker or ambiguous source observation force a name.
        unique = best["unique_best_location"] and len(axis_keys)==1 and (
            len(observations)==1 or observations[1]["joint_score"]-best["joint_score"] >= min_margin)
        row = dict(address=address,shape=list(shape),datatype=kind,byte_order=order,
                   name=names[0] if unique and same_lineage and len(names)==1 else None,
                   name_alternatives=names, axes=best["axes"] if len(axis_keys)==1 else [],
                   evidence=("count_anchored_axis_and_payload_similarity" if allow_axis_drift else "exact_inline_axes_numeric_similarity"), observations=observations,
                   blind_status=known.get(key,"not_detected") if hybrid is not None else "not_compared",
                   reference_assisted=True, verified_function=False, verified_axes=False)
        (candidates if unique else ambiguous).append(row)
    return dict(schema_version=1, backend=("adaptive_reference_records" if allow_axis_drift else "similar_reference_records"),
                address_kind="mapped_addresses", image_sha256=td,
                candidates=candidates, ambiguous=ambiguous, rejected=dict(rejected),
                search_bytes_budgeted=search_bytes, prefix_hits=hits, compared_cells=cells,
                truncated=False, verified_function=False)


def _axis_distance(old, new):
    # Compare axis magnitudes AND step pattern. Do not normalize away
    # arbitrary changes in physical units, scale or origin.
    scale = abs(old[-1]-old[0])
    errors = [abs(a-b)/scale for a,b in zip(old,new)]
    step_errors = [abs((b-a)-(d-c))/scale
                   for a,b,c,d in zip(old,old[1:],new,new[1:])]
    point_rms = math.sqrt(sum(x*x for x in errors)/len(errors))
    step_rms = math.sqrt(sum(x*x for x in step_errors)/len(step_errors))
    return max(point_rms,step_rms), max(errors+step_errors)


def _count_anchor(record, prefix, axes):
    """Only explicit reviewed count fields, never guessed target metadata."""
    fields = record.get("count_fields")
    if not isinstance(fields,(tuple,list)) or len(fields)!=len(axes):
        raise ValueError("missing count fields")
    used = set()
    for lo,hi,*_ in axes:
        used.update(range(lo,hi))
    count_bytes = {}
    counts = []
    for off,kind,order,count in fields:
        if kind not in WIDTH or kind=="float32" or order not in ("little","big","not_applicable") or (WIDTH[kind]==1)!=(order=="not_applicable"):
            raise ValueError("invalid count type")
        w=WIDTH[kind]
        if type(off) is not int or type(count) is not int or not 0<=off<=len(prefix)-w or count<2:
            raise ValueError("invalid count offset")
        positions=set(range(off,off+w))
        if positions & used or positions & count_bytes.keys():
            raise ValueError("overlapping count")
        raw=prefix[off:off+w]
        if _values(raw,kind,order)!=(count,):
            raise ValueError("source count mismatch")
        counts.append(count)
        count_bytes.update((off+i,b) for i,b in enumerate(raw))
    if sorted(counts)!=sorted(len(a[-1]) for a in axes):
        raise ValueError("count dimensions mismatch")
    def spans(cells):
        out=[]
        for i,b in sorted(cells.items()):
            if out and i==out[-1][0]+len(out[-1][1]):
                out[-1][1].append(b)
            else:
                out.append((i,bytearray([b])))
        return [(i,bytes(b)) for i,b in out]
    off,anchor=max(spans(count_bytes),key=lambda x:(len(x[1]),len(set(x[1]))))
    if len(anchor)<2 or len(set(count_bytes.values()))<2:
        raise ValueError("weak count anchor")
    fixed=spans({i:b for i,b in enumerate(prefix) if i not in used})
    return off,anchor,fixed


def discover_similar_records(source_segments,target_segments,definitions,**kwargs):
    """v0.33 exact-inline-axis reference retrieval (unchanged default)."""
    return _discover_records(source_segments,target_segments,definitions,**kwargs)


def discover_adaptive_records(source_segments,target_segments,definitions,**kwargs):
    """v0.34 reviewed count-anchored retrieval with bounded axis drift."""
    return _discover_records(source_segments,target_segments,definitions,
                             allow_axis_drift=True,**kwargs)
