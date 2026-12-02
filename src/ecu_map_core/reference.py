"""Local-only reference ingestion: strict Intel HEX and a bounded A2L subset."""
from bisect import bisect_right
from dataclasses import dataclass
import re
import struct
import math


@dataclass(frozen=True)
class HexImage:
    segments: tuple[tuple[int, bytes], ...]

    def read(self, address, size):
        if address < 0 or size < 0:
            raise ValueError('invalid address range')
        i = bisect_right(self.segments, address, key=lambda s: s[0]) - 1
        if i < 0:
            raise ValueError('unmapped address')
        start, data = self.segments[i]
        off = address - start
        if off + size > len(data):
            raise ValueError('unmapped address range')
        return data[off:off + size]


def parse_hex(lines):
    chunks = []
    base = 0
    eof = False
    for line in lines:
        line = line.strip()
        if not line:
            continue
        if eof or not line.startswith(':') or not re.fullmatch(r':[0-9a-fA-F]+', line):
            raise ValueError('invalid HEX record')
        raw = bytes.fromhex(line[1:])
        if len(raw) < 5 or len(raw) != raw[0] + 5 or sum(raw) % 256:
            raise ValueError('invalid HEX length/checksum')
        n, offset, kind = raw[0], int.from_bytes(raw[1:3], 'big'), raw[3]
        payload = raw[4:-1]
        if kind == 0:
            if offset + n > 65536:
                raise ValueError('HEX record crosses address boundary')
            if n:
                chunks.append((base + offset, payload))
        elif kind in (2, 4) and n == 2 and offset == 0:
            base = int.from_bytes(payload, 'big') << (4 if kind == 2 else 16)
        elif kind == 1 and n == 0 and offset == 0:
            eof = True
        elif kind in (3, 5) and n == 4 and offset == 0:
            pass
        else:
            raise ValueError('unsupported HEX record')
    if not eof:
        raise ValueError('missing HEX EOF')
    if not chunks:
        raise ValueError('HEX image has no mapped payload bytes')
    segments = []
    for addr, data in sorted(chunks):
        if segments and addr < segments[-1][0] + len(segments[-1][1]):
            raise ValueError('overlapping HEX records')
        if segments and addr == segments[-1][0] + len(segments[-1][1]):
            segments[-1][1].extend(data)
        else:
            segments.append((addr, bytearray(data)))
    return HexImage(tuple((a, bytes(b)) for a, b in segments))


# Strings: a quote inside a string is written \" or "" in A2L files; both stay inside the one token (a doubled quote
# used to split the long identifier into several tokens and shift every fixed parameter after it).
_TOKEN = re.compile(r'"(?:\\.|""|[^"\\])*"|/\*.*?\*/|//[^\r\n]*|[^\s"]+', re.S)


def tokens(text):
    for m in _TOKEN.finditer(text):
        v = m.group()
        if not v.startswith(('/*', '//')):
            yield v


def blocks(ts):
    """Yield relevant blocks with nested content retained; reject bad nesting."""
    stack = []
    selected = {'MOD_COMMON', 'MOD_PAR', 'CHARACTERISTIC', 'AXIS_PTS', 'RECORD_LAYOUT'}
    it = iter(ts)
    for v in it:
        if v == '/begin':
            kind = next(it, None)
            if kind is None:
                raise ValueError('missing block type')
            for _, buf in stack:
                if buf is not None:
                    buf.extend((v, kind))
            stack.append((kind, [] if kind in selected else None))
        elif v == '/end':
            kind = next(it, None)
            if not stack or stack[-1][0] != kind:
                raise ValueError('invalid A2L block nesting')
            _, buf = stack.pop()
            if buf is not None:
                yield kind, buf
            for _, parent in stack:
                if parent is not None:
                    parent.extend((v, kind))
        else:
            for _, buf in stack:
                if buf is not None:
                    buf.append(v)
    if stack:
        raise ValueError('unclosed A2L block')


def option(t, key):
    if key not in t:
        return None
    i = t.index(key)
    if i + 1 >= len(t):
        raise ValueError(f'A2L keyword {key} without value')
    return t[i + 1]


# Fixed parameters of a block before its optional keywords (ASAM MCD-2 MC), as kinds per position:
# n = name/identifier, s = quoted long identifier, i = integer, f = number. The token list of a block also holds
# its optional keywords and nested blocks, so a truncated block is recognised by what stands at a fixed position,
# not only by its length (a short CHARACTERISTIC would otherwise read 'IF_DATA' as its conversion).
#   AXIS_PTS:       Name LongIdentifier Address InputQuantity Deposit MaxDiff Conversion MaxAxisPoints Lower Upper
#   CHARACTERISTIC: Name LongIdentifier Type Address Deposit MaxDiff Conversion Lower Upper
#   AXIS_DESCR:     Attribute InputQuantity Conversion MaxAxisPoints Lower Upper
_FIXED = {'RECORD_LAYOUT': 'n', 'AXIS_PTS': 'nsinnfniff', 'CHARACTERISTIC': 'nsninfnff', 'AXIS_DESCR': 'nnniff'}


def _is_number(v, integer):
    for parse in ((lambda s: int(s, 0), int) if integer else (float, lambda s: int(s, 0))):
        try:
            parse(v)
            return True
        except ValueError:
            pass
    return False


def _fixed(kind, t):
    spec = _FIXED[kind]
    if len(t) < len(spec):
        raise ValueError(f'truncated A2L {kind} block')
    for v, k in zip(t, spec):
        if (v in ('/begin', '/end') or (k == 's' and not v.startswith('"'))
                or (k in 'if' and not _is_number(v, k == 'i'))):
            raise ValueError(f'truncated or malformed A2L {kind} block')
    return t


def nested(t, kind):
    for i in range(len(t) - 1):
        if t[i:i+2] == ['/begin', kind]:
            j = i + 2
            while j < len(t) - 1 and t[j:j+2] != ['/end', kind]:
                j += 1
            yield t[i+2:j]


_TYPES = {'UBYTE':'B','SBYTE':'b','UWORD':'H','SWORD':'h','ULONG':'I','SLONG':'i','FLOAT32_IEEE':'f'}


@dataclass(frozen=True)
class Reference:
    address: int
    kind: str
    layout: str
    axes: tuple
    conversion: str
    name: str
    blob_size: int | None


def load_a2l(text):
    refs, axes, layouts = [], {}, {}
    common, par = [], []
    for kind, t in blocks(tokens(text)):
        if kind in _FIXED:
            _fixed(kind, t)
        if kind == 'MOD_COMMON':
            common.append(t)
        elif kind == 'MOD_PAR':
            par.append(t)
        elif kind == 'RECORD_LAYOUT':
            if t[0] in layouts:
                raise ValueError('duplicate layout')
            layouts[t[0]] = t[1:]
        elif kind == 'AXIS_PTS':
            if t[0] in axes:
                raise ValueError('duplicate axis')
            # Reject axis-specific addressing/byte order overrides.
            if any(k in t for k in ('BYTE_ORDER','ECU_ADDRESS_EXTENSION')) or option(t, 'DEPOSIT') not in (None, 'ABSOLUTE'):
                continue
            axes[t[0]] = (int(t[2], 0), t[4], int(t[7]))
        elif kind == 'CHARACTERISTIC' and t[2] in ('CURVE', 'MAP'):
            if any(k in t for k in ('BYTE_ORDER','ECU_ADDRESS_EXTENSION')) or option(t, 'DEPOSIT') not in (None, 'ABSOLUTE'):
                continue
            a = tuple((s[0], int(s[3]), option(s, 'AXIS_PTS_REF'))
                      for s in (_fixed('AXIS_DESCR', s) for s in nested(t, 'AXIS_DESCR')))
            size = None
            if 'DP_BLOB' in t:
                i = t.index('DP_BLOB')
                if i + 3 >= len(t):
                    raise ValueError('truncated A2L DP_BLOB')
                if int(t[i+2], 0) == int(t[3], 0):
                    size = int(t[i+3], 0)
            refs.append(Reference(int(t[3], 0), t[2], t[4], a, t[6], t[0], size))
    if len(common) != 1 or len(par) != 1:
        raise ValueError('single A2L module required')
    order = option(common[0], 'BYTE_ORDER')
    epk, epk_addr = option(par[0], 'EPK'), option(par[0], 'ADDR_EPK')
    if order not in ('MSB_LAST', 'MSB_FIRST') or not epk or not epk_addr:
        raise ValueError('explicit byte order and EPK required')
    return refs, axes, layouts, order, epk[1:-1], int(epk_addr, 0)


def verify_identity(image, epk, address):
    expected = epk.encode('latin1')
    if not expected or image.read(address, len(expected)) != expected:
        raise ValueError('firmware/A2L EPK mismatch')


def _decode(image, address, count, kind, order):
    fmt = ('<' if order == 'MSB_LAST' else '>') + str(count) + _TYPES[kind]
    values = struct.unpack(fmt, image.read(address, struct.calcsize(fmt)))
    if not all(math.isfinite(v) for v in values):
        raise ValueError('non-finite values')
    return values


def extract_external(image, ref, axes, layouts, order):
    """Strict subset: direct, headerless payload and separate fixed-length axes."""
    if len(ref.axes) != (1 if ref.kind == 'CURVE' else 2):
        raise ValueError('axis count mismatch')
    layout = layouts[ref.layout]
    if len(layout) != 5 or layout[0:2] != ['FNC_VALUES','1'] or layout[3] not in ('ROW_DIR','COLUMN_DIR') or layout[4] != 'DIRECT':
        raise ValueError('unsupported payload layout')
    vectors = []
    for mode, count, name in ref.axes:
        if mode != 'COM_AXIS' or name is None or not 2 <= count <= 1024:
            raise ValueError('unsupported axis type')
        addr, axis_layout, length = axes[name]
        spec = layouts[axis_layout]
        if count != length or len(spec) != 5 or spec[:2] != ['AXIS_PTS_X','1'] or spec[3:] != ['INDEX_INCR','DIRECT']:
            raise ValueError('unsupported external axis layout')
        vectors.append(_decode(image, addr, count, spec[2], order))
    count = math.prod(len(v) for v in vectors)
    if count > 65536:
        raise ValueError('table too large')
    size = count * struct.calcsize(_TYPES[layout[2]])
    if ref.blob_size is None or ref.blob_size != size:
        raise ValueError('payload size not independently corroborated')
    values = _decode(image, ref.address, count, layout[2], order)
    return {'address': ref.address, 'axes': tuple(vectors), 'values': values,
            'datatype': layout[2], 'storage_order': layout[3], 'byte_order': order,
            'conversion': ref.conversion, 'name': ref.name}


_RESERVED = {'BYTE': 1, 'WORD': 2, 'LONG': 4}


def _fields(layout):
    i = 0
    pos = 0
    while i < len(layout):
        key = layout[i]
        length = 3 if key.startswith('NO_AXIS_PTS_') or key == 'RESERVED' else 5
        field = layout[i:i+length]
        if len(field) != length or int(field[1]) != pos + 1:
            raise ValueError('unsupported layout positions')
        if key not in ('NO_AXIS_PTS_X','NO_AXIS_PTS_Y','AXIS_PTS_X','AXIS_PTS_Y','FNC_VALUES','RESERVED'):
            raise ValueError('unsupported field')
        yield field
        pos += 1
        i += length


def extract_inline(image, ref, layouts, order):
    """Direct inline layouts with full declared axes, no implicit padding.

    An independently declared total byte size is mandatory. Raw counts and
    dimensions must agree. No interpretation of physical scaling is made.
    """
    if len(ref.axes) != (1 if ref.kind == 'CURVE' else 2) or any(a[0] != 'STD_AXIS' or not 2 <= a[1] <= 1024 for a in ref.axes):
        raise ValueError('unsupported inline axes')
    dims = dict(zip('XY', (a[1] for a in ref.axes)))
    n = math.prod(dims.values())
    if n > 65536:
        raise ValueError('table too large')
    ptr = ref.address
    counts, vectors = {}, {}
    payload = None
    for field in _fields(layouts[ref.layout]):
        key, _, typ = field[:3]
        if key == 'RESERVED':
            ptr += _RESERVED[typ]
            continue
        size = struct.calcsize(_TYPES[typ])
        if key.startswith('NO_AXIS_PTS_'):
            axis = key[-1]
            if axis not in dims or axis in counts or typ == 'FLOAT32_IEEE':
                raise ValueError('invalid axis count field')
            count = _decode(image, ptr, 1, typ, order)[0]
            if count != dims[axis]:
                raise ValueError('actual count differs from declared maximum')
            counts[axis] = count
            ptr += size
        elif key.startswith('AXIS_PTS_'):
            axis = key[-1]
            if axis not in counts or axis in vectors or field[3:] != ['INDEX_INCR','DIRECT']:
                raise ValueError('unsupported inline axis layout')
            vectors[axis] = _decode(image, ptr, counts[axis], typ, order)
            ptr += size * counts[axis]
        elif key == 'FNC_VALUES':
            if payload is not None or set(vectors) != set(dims) or field[3] not in ('ROW_DIR','COLUMN_DIR') or field[4] != 'DIRECT':
                raise ValueError('unsupported inline payload layout')
            payload = _decode(image, ptr, n, typ, order)
            dtype, storage = typ, field[3]
            ptr += size * n
    if payload is None or ref.blob_size is None or ptr - ref.address != ref.blob_size:
        raise ValueError('payload size not independently corroborated')
    return {'address': ref.address, 'axes': tuple(vectors[a] for a in dims), 'values': payload,
            'datatype': dtype, 'storage_order': storage, 'byte_order': order,
            'conversion': ref.conversion, 'name': ref.name}


def parse_firmware(lines):
    """Detect Intel HEX or Motorola S-record from the first nonblank line."""
    from itertools import chain
    from .srecord import parse_srecord
    it = iter(lines)
    first = next((line for line in it if line.strip()), None)
    if first is None:
        raise ValueError('empty firmware')
    records = chain((first,), it)
    if first.strip().startswith(':'):
        return parse_hex(records)
    if first.strip().startswith('S'):
        return parse_srecord(records)
    raise ValueError('unsupported firmware format')


def ingest_references(a2l_text, hex_lines):
    """Return reference-backed raw examples and counts of unsupported records.

    No implicit file writes, networking, unit inference or semantic verification.
    The EPK gate runs before any examples are returned.
    """
    from collections import Counter
    refs, axes, layouts, order, epk, address = load_a2l(a2l_text)
    image = parse_firmware(hex_lines)
    verify_identity(image, epk, address)
    examples, skipped = [], Counter()
    for ref in refs:
        try:
            if all(a[0] == 'COM_AXIS' for a in ref.axes):
                example = extract_external(image, ref, axes, layouts, order)
            else:
                example = extract_inline(image, ref, layouts, order)
            example['kind'] = ref.kind
            example['evidence'] = 'matched_epk_and_reference_layout'
            examples.append(example)
        except ValueError as exc:
            skipped[str(exc)] += 1
        except (KeyError, IndexError):
            skipped['unsupported or missing reference field'] += 1
    return examples, dict(skipped)
