"""Reference-derived inline and external payload windows, for local training."""
from hashlib import sha256
import struct
import numpy as np
from .reference import extract_external, extract_inline, _fields
from .learning import TYPES, features


def collect_payloads(image, refs, axes, layouts, order):
    """Only accepted reference layouts; inline payload must be final field."""
    result = []
    for ref in refs:
        try:
            if all(a[0] == 'COM_AXIS' for a in ref.axes):
                e = extract_external(image, ref, axes, layouts, order)
                start = ref.address
            elif all(a[0] == 'STD_AXIS' for a in ref.axes):
                fields = list(_fields(layouts[ref.layout]))
                if not fields or fields[-1][0] != 'FNC_VALUES':
                    continue
                e = extract_inline(image, ref, layouts, order)
                start = ref.address + ref.blob_size - len(e['values']) * struct.calcsize(TYPES[e['datatype']])
            else:
                continue
            if 4 <= len(e['values']) <= 4096:
                result.append((start, e['datatype'], len(e['values'])))
        except (ValueError, KeyError, IndexError, struct.error):
            continue
    return sorted(set(result))


def build_mixed_windows(image, refs, axes, layouts, order, seed=0):
    """Generate positives and shifted reference nonmatches, never definitive negatives.

    Low-level API requires caller-verified firmware identity.
    """
    payloads = collect_payloads(image, refs, axes, layouts, order)
    known = {r.address for r in refs} | {v[0] for v in axes.values()} | {p[0] for p in payloads}
    rng = np.random.default_rng(seed)
    rows = []
    for start, kind, n in payloads:
        fmt = ('<' if order == 'MSB_LAST' else '>') + str(n) + TYPES[kind]
        size = struct.calcsize(fmt)
        width = size // n
        for y, addr in ((1, start), (0, start-width), (0, start+width),
                        (0, start+width*int(rng.integers(2, n+1)))):
            if not y and addr in known:
                continue
            try:
                raw = image.read(addr, size)
                f = features(struct.unpack(fmt, raw), kind)
            except (ValueError, struct.error):
                continue
            key = sha256((kind+':'+order+':').encode()+raw).digest()
            rows.append((key, f, y))
    return rows


def read_mixed_pair(a2l_text, firmware_lines, seed=0):
    """Safe high-level entry point; identity gate precedes training extraction."""
    from .reference import load_a2l, parse_firmware, verify_identity
    refs, axes, layouts, order, epk, addr = load_a2l(a2l_text)
    image = parse_firmware(firmware_lines)
    verify_identity(image, epk, addr)
    return build_mixed_windows(image, refs, axes, layouts, order, seed)
