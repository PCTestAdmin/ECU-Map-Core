"""Strict Motorola S-record reader, returning sparse address segments."""
from dataclasses import dataclass
from bisect import bisect_right
import re

@dataclass(frozen=True)
class SRecordImage:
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
        return data[off:off+size]

_WIDTH = {'0':2,'1':2,'2':3,'3':4,'5':2,'6':3,'7':4,'8':3,'9':2}

def parse_srecord(lines):
    """Check record sizes, checksums, optional counts and termination.

    Reject overlaps rather than guessing which record is authoritative.
    No file output or implicit address relocation.
    """
    chunks = []
    ended = False
    declared = None
    data_records = 0
    data_types = set()
    for line in lines:
        line = line.strip()
        if not line:
            continue
        if ended or not re.fullmatch(r'S[0-9][0-9A-Fa-f]+', line):
            raise ValueError('invalid S-record')
        kind = line[1]
        if kind not in _WIDTH:
            raise ValueError('unsupported S-record type')
        raw = bytes.fromhex(line[2:])
        width = _WIDTH[kind]
        if len(raw) < width+2 or raw[0] != len(raw)-1 or sum(raw)%256 != 255:
            raise ValueError('invalid S-record length/checksum')
        address = int.from_bytes(raw[1:1+width], 'big')
        payload = raw[1+width:-1]
        if kind in ('1','2','3'):
            if declared is not None or address+len(payload)>1<<(8*width):
                raise ValueError('invalid data record order/range')
            data_records += 1
            data_types.add(kind)
            if payload:
                chunks.append((address,payload))
        elif kind in ('5','6'):
            if payload or declared is not None:
                raise ValueError('invalid record count')
            declared = address
        elif kind in ('7','8','9'):
            if payload or (data_types and max(data_types) != {'7':'3','8':'2','9':'1'}[kind]):
                raise ValueError('invalid termination record')
            ended = True
        elif kind == '0' and (data_records or declared is not None):
            raise ValueError('late header record')
    if not ended or not data_records or (declared is not None and declared != data_records):
        raise ValueError('missing termination/data or inconsistent record count')
    if not chunks:
        raise ValueError('S-record image has no mapped payload bytes')
    segments = []
    for address,payload in sorted(chunks):
        if segments and address < segments[-1][0]+len(segments[-1][1]):
            raise ValueError('overlapping S-records')
        if segments and address == segments[-1][0]+len(segments[-1][1]):
            segments[-1][1].extend(payload)
        else:
            segments.append((address,bytearray(payload)))
    return SRecordImage(tuple((a,bytes(b)) for a,b in segments))
