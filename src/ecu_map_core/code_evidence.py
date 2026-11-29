"""Import static code evidence with explicit address mapping and image binding.

A disassembler reference is evidence, not proof of runtime execution or
a map's meaning. No proprietary reference exports are distributed.
"""
from bisect import bisect_left
from dataclasses import dataclass
from hashlib import sha256
import struct

_TYPES = {"uint8":1,"int8":1,"uint16":2,"int16":2,"uint32":4,"int32":4,"float32":4}
_KINDS = {"read", "write", "read_write", "data"}
_MAX_REFS = 500_000


def _uint(value):
    if type(value) is not int or not 0 <= value < 2**64:
        raise ValueError("expected unsigned integer address")
    return value


@dataclass(frozen=True)
class Segment:
    file_offset: int
    address: int
    size: int


@dataclass(frozen=True)
class XRef:
    source: int
    target: int
    kind: str
    function: int | None


class CodeEvidence:
    """Normalized static references for one exactly matching raw image."""

    def __init__(self, data, document):
        if not isinstance(data, bytes):
            raise TypeError("immutable bytes required")
        if document.get("schema_version") != 1 or document.get("firmware_sha256") != sha256(data).hexdigest():
            raise ValueError("code evidence schema or firmware digest mismatch")
        self._digest = document["firmware_sha256"]
        self.architecture = document.get("architecture")
        if not isinstance(self.architecture, str) or not self.architecture.strip():
            raise ValueError("explicit architecture required")
        segments = document["segments"]
        if not 1 <= len(segments) <= 4096:
            raise ValueError("invalid segment count")
        self.segments = tuple(sorted((Segment(_uint(s["file_offset"]), _uint(s["address"]), _uint(s["size"])) for s in segments), key=lambda s:s.file_offset))
        for s in self.segments:
            if not s.size or s.file_offset+s.size > len(data) or s.address+s.size > 2**64:
                raise ValueError("invalid mapping range")
        for attr in ("file_offset","address"):
            ordered = sorted(self.segments,key=lambda s:getattr(s,attr))
            if any(getattr(a,attr)+a.size > getattr(b,attr) for a,b in zip(ordered,ordered[1:])):
                raise ValueError("overlapping address mappings")
        self._file_starts = tuple(s.file_offset for s in self.segments)
        self._address_segments = tuple(sorted(self.segments,key=lambda s:s.address))
        self._address_starts = tuple(s.address for s in self._address_segments)
        refs = document["references"]
        if len(refs) > _MAX_REFS:
            raise ValueError("reference limit exceeded")
        unique = set()
        for r in refs:
            source,target = _uint(r["source"]),_uint(r["target"])
            function = r.get("function")
            if function is not None:
                function = _uint(function)
            kind = r["kind"]
            if kind not in _KINDS:
                raise ValueError("unsupported reference kind")
            if self.to_offset(source) is None or self.to_offset(target) is None or (function is not None and self.to_offset(function) is None):
                raise ValueError("unmapped reference address")
            unique.add(XRef(source,target,kind,function))
        self.references = tuple(sorted(unique,key=lambda r:(r.target,r.source,r.kind,-1 if r.function is None else r.function)))
        self._targets = tuple(r.target for r in self.references)
        self.complete = document.get("complete") is True

    def verify_image(self, data):
        if not isinstance(data,bytes) or sha256(data).hexdigest()!=self._digest:
            raise ValueError("code evidence belongs to a different image")

    def to_address(self, offset, size=1):
        from bisect import bisect_right
        if type(offset) is not int or type(size) is not int or offset < 0 or size <= 0:
            return None
        i = bisect_right(self._file_starts,offset)-1
        if i < 0:
            return None
        s = self.segments[i]
        return s.address+offset-s.file_offset if offset+size<=s.file_offset+s.size else None

    def to_offset(self,address):
        from bisect import bisect_right
        i=bisect_right(self._address_starts,address)-1
        if i<0:
            return None
        s=self._address_segments[i]
        return s.file_offset+address-s.address if address<s.address+s.size else None

    def describe(self, candidate, *, max_references=64):
        """Classify code targets by exact structural field or interior offset."""
        if not 1 <= max_references <= 4096:
            raise ValueError("invalid reference display limit")
        start,end=candidate.header_offset,candidate.end_offset
        addr=self.to_address(start,end-start)
        if addr is None:
            return {"status":"unmapped_candidate","references":[],"verified_function":False}
        anchors={candidate.header_offset:"header_start",candidate.x_offset:"x_axis_start",
                 candidate.data_offset:"payload_start"}
        if candidate.y_offset is not None:
            anchors[candidate.y_offset]="y_axis_start"
        left=bisect_left(self._targets,addr)
        right=bisect_left(self._targets,addr+end-start)
        hits=[]
        for i in range(left,min(right,left+max_references)):
            r=self.references[i]
            offset=self.to_offset(r.target)
            hits.append({"source_address":r.source,"target_address":r.target,
                         "function_address":r.function,"kind":r.kind,
                         "target_field":anchors.get(offset,"interior"),
                         "target_file_offset":offset})
        return {"status":"static_references" if right>left else "no_imported_reference",
                "candidate_address":addr,"reference_count":right-left,
                "references":hits,"references_truncated":right-left>len(hits),
                "export_complete":self.complete,"architecture":self.architecture,
                "verified_function":False}


def link_shared_functions(rows):
    """Summarize candidate starts referenced by the same static function.

    Co-reference is not proof of dependency or shared semantics. Omitted
    references (including per-candidate truncation) cannot establish absence.
    """
    groups={}
    for row in rows:
        for ref in row.get("code",{}).get("references",()):
            function=ref["function_address"]
            if function is not None and ref["target_field"]!="interior":
                groups.setdefault(function,set()).add(row["header_offset"])
    return [{"function_address":f,"candidate_header_offsets":sorted(offsets),
             "status":"static_co_reference"} for f,offsets in sorted(groups.items()) if len(offsets)>1]
