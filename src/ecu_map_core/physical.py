"""Conservative physical interpretation from matched A2L metadata.

No unit or conversion is guessed from a semantic topic or from raw shape.
Supports identity, LINEAR and the uniquely invertible affine RAT_FUNC subset.
"""
from dataclasses import dataclass
import math
from .reference import tokens, ingest_references, nested


@dataclass(frozen=True)
class Conversion:
    unit: str | None
    factor: float
    offset: float

    def __post_init__(self):
        if not math.isfinite(self.factor) or not math.isfinite(self.offset):
            raise ValueError("non-finite conversion")

    def convert(self, values):
        converted = tuple(self.factor * v + self.offset for v in values)
        if not all(math.isfinite(v) for v in converted):
            raise ValueError("non-finite physical value")
        return converted


def metadata_blocks(text):
    """Read only the required blocks, retaining nested axis descriptions."""
    selected = {"COMPU_METHOD", "CHARACTERISTIC", "AXIS_PTS"}
    stack = []
    it = iter(tokens(text))
    for token in it:
        if token == "/begin":
            kind = next(it, None)
            if kind is None:
                raise ValueError("missing block type")
            for _, buf in stack:
                if buf is not None:
                    buf.extend((token, kind))
            stack.append((kind, [] if kind in selected else None))
        elif token == "/end":
            kind = next(it, None)
            if not stack or stack[-1][0] != kind:
                raise ValueError("invalid block nesting")
            _, buf = stack.pop()
            if buf is not None:
                yield kind, buf
            for _, parent in stack:
                if parent is not None:
                    parent.extend((token, kind))
        else:
            for _, buf in stack:
                if buf is not None:
                    buf.append(token)
    if stack:
        raise ValueError("unclosed block")


def _coefficients(body, keyword, n):
    if body.count(keyword) != 1:
        raise ValueError("missing or ambiguous coefficients")
    i = body.index(keyword)
    raw = body[i+1:i+1+n]
    if len(raw) != n:
        raise ValueError("incomplete coefficients")
    vals = tuple(float(v) for v in raw)
    if not all(math.isfinite(v) for v in vals):
        raise ValueError("non-finite coefficients")
    return vals


def parse_conversion(body):
    """Return a physical=raw*factor+offset conversion or None.

    A2L RAT_FUNC describes raw as a rational function of physical.
    Only the case raw=(b*physical+c)/f is supported here.
    """
    if len(body) < 5:
        return None
    kind = body[2]
    if not (body[4].startswith('"') and body[4].endswith('"')):
        return None
    unit = body[4][1:-1] or None
    tail = body[5:]
    try:
        # Do not accept alternate units, tables, formulas or other overrides.
        if kind == "IDENTICAL" and not tail:
            return Conversion(unit, 1., 0.)
        if kind == "LINEAR" and len(tail) == 3 and tail[0] == "COEFFS_LINEAR":
            a, b = _coefficients(tail, "COEFFS_LINEAR", 2)
            return Conversion(unit, a, b)
        if kind == "RAT_FUNC" and len(tail) == 7 and tail[0] == "COEFFS":
            a, b, c, d, e, f = _coefficients(tail, "COEFFS", 6)
            if a == d == e == 0 and b != 0 and f != 0:
                return Conversion(unit, f/b, -c/b)
    except (ValueError, OverflowError):
        pass
    return None


def read_metadata(text):
    methods, chars, axes = {}, {}, {}
    for kind, body in metadata_blocks(text):
        if not body:
            raise ValueError("empty metadata block")
        name = body[0]
        table = {"COMPU_METHOD": methods, "CHARACTERISTIC": chars,
                 "AXIS_PTS": axes}[kind]
        if name in table:
            raise ValueError("duplicate metadata symbol")
        if kind == "COMPU_METHOD":
            table[name] = parse_conversion(body)
        elif kind == "AXIS_PTS" and len(body) >= 8:
            table[name] = (body[3], None if "PHYS_UNIT" in body else body[6])
        elif kind == "CHARACTERISTIC" and len(body) >= 7:
            axis_specs = []
            for a in nested(body, "AXIS_DESCR"):
                if len(a) < 6:
                    raise ValueError("incomplete axis metadata")
                axis_specs.append(a)
            table[name] = (body[6], axis_specs, "PHYS_UNIT" in body)
    return methods, chars, axes


def _physical(values, method, methods, signal=None):
    conversion = methods.get(method)
    if conversion is None:
        return {"status": "unknown", "signal": signal, "unit": None,
                "factor": None, "offset": None, "values": None}
    try:
        physical = conversion.convert(values)
    except ValueError:
        return {"status": "unknown", "signal": signal, "unit": None,
                "factor": None, "offset": None, "values": None}
    return {"status": "reference_conversion", "signal": signal,
            "unit": conversion.unit, "factor": conversion.factor,
            "offset": conversion.offset, "values": physical}


def ingest_physical(a2l_text, firmware_lines):
    """Extract raw + physical values only after the firmware identity gate.

    External-axis conversions are used only if the AXIS_DESCR conversion
    and AXIS_PTS conversion agree. No conversion is transferred to a different
    firmware via identical raw content alone.
    """
    examples, skipped = ingest_references(a2l_text, firmware_lines)
    methods, chars, axes = read_metadata(a2l_text)
    for example in examples:
        method, specs, has_unit_override = chars[example["name"]]
        if method != example["conversion"]:
            raise ValueError("inconsistent value conversion")
        example["physical_payload"] = _physical(example["values"], None if has_unit_override else method, methods)
        physical_axes = []
        for raw, spec in zip(example["axes"], specs):
            mode, signal, method = spec[:3]
            if "PHYS_UNIT" in spec:
                method = None
            if signal == "NO_INPUT_QUANTITY":
                signal = None
            if mode == "COM_AXIS":
                names = [spec[i+1] for i in range(len(spec)-1) if spec[i]=="AXIS_PTS_REF"]
                external = axes.get(names[0]) if len(names)==1 else None
                if external is None or external[1] != method:
                    method = None
                if external is None or external[0] != signal:
                    signal = None
            physical_axes.append(_physical(raw, method, methods, signal))
        example["physical_axes"] = tuple(physical_axes)
    return examples, skipped
