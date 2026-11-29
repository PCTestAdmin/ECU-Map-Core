"""Byte-region evidence for read-only candidate review.

Regions are hints, not verified executable/calibration partitions. The
implementation never suppresses structural or code-supported candidates.
"""
import bisect
from hashlib import sha256
import re
import struct

_PADDING=re.compile(rb"\x00{32,}|\xff{32,}")
_STRING=re.compile(rb"[\x20-\x7e]{8,128}\x00")
_MAX_IMAGE=128*1024*1024


def _merge(spans):
    out=[]
    for a,b in sorted(spans):
        if out and a<=out[-1][1]:
            out[-1][1]=max(out[-1][1],b)
        else:
            out.append([a,b])
    return out


def _text_spans(data):
    """Only adjacent terminated printable strings; reject numeric ramps."""
    out=[]
    group=[]
    for m in _STRING.finditer(data):
        a,b=m.span()
        if a and 32<=data[a-1]<=126:
            continue
        s=m.group()[:-1]
        if sum(65<=v<=90 or 97<=v<=122 for v in s)<4:
            continue
        if sum(abs(x-y)<=3 for x,y in zip(s,s[1:]))>.45*(len(s)-1):
            continue
        if group and (a-group[-1][1]>8 or any(data[group[-1][1]:a])):
            if len(group)>=2:
                out.append((group[0][0],group[-1][1]))
            group=[]
        group.append((a,b))
    if len(group)>=2:
        out.append((group[0][0],group[-1][1]))
    return _merge(out)


def inspect_regions(data, *, block_size=512):
    """Partition the image into data-like / mixed / uniform block hints.

    Adjacent numeric variation is computed in byte and both word readings.
    No CPU or calibration window is inferred from smoothness alone.
    Exact text/padding spans are separately reported. A text-like byte
    sequence may still occur in calibration data, so review is required.
    """
    if not isinstance(data,bytes):
        raise TypeError("immutable bytes required")
    if len(data)>_MAX_IMAGE or type(block_size) is not int or not 128<=block_size<=4096 or block_size%2:
        raise ValueError("invalid region inspection bounds")
    spans=[]
    for start in range(0,len(data),block_size):
        end=min(start+block_size,len(data))
        b=data[start:end]
        if len(b)<16:
            kind="mixed"
        elif min(b)==max(b):
            kind="uniform"
        else:
            # Fixed magnitude thresholds, plus a minimum variation check.
            close=sum(abs(a-c)<=4 for a,c in zip(b,b[1:]))/(len(b)-1)
            scores=[close]
            for order in ("<",">"):
                n=len(b)//2
                w=struct.unpack_from(order+str(n)+"H",b)
                scores.append(sum(abs(a-c)<=32 for a,c in zip(w,w[1:]))/(n-1))
            kind="data_like" if max(scores)>=.45 else "mixed"
        if spans and spans[-1]["kind"]==kind:
            spans[-1]["end"]=end
        else:
            spans.append({"start":start,"end":end,"kind":kind})
    return {"schema_version":1,"firmware_sha256":sha256(data).hexdigest(),
            "address_kind":"file_offset_bytes","image_bytes":len(data),
            "block_size":block_size,"regions":spans,
            "text_spans":_text_spans(data),
            "padding_spans":_merge(m.span() for m in _PADDING.finditer(data)),
            "status":"region_hypotheses_only"}


class _Coverage:
    def __init__(self,spans):
        self.spans=spans
        self.ends=[b for a,b in spans]

    def fraction(self,start,end):
        if end<=start:
            return 0.
        i=bisect.bisect_right(self.ends,start)
        total=0
        while i<len(self.spans) and self.spans[i][0]<end:
            a,b=self.spans[i]
            total+=max(0,min(end,b)-max(start,a))
            i+=1
        return total/(end-start)


def annotate_candidates(data,result,regions,*,suppress_pattern_only=False):
    """Return a new analysis, leaving the input and firmware unchanged.

    Only surface-only hypotheses can be optionally suppressed, and only
    for near-total overlap with a text/padding span union. Suppression
    does not establish non-calibration identity; full evidence stays in
    an auditable suppressed_candidates array. Never suppress inline or
    anchored observations on region heuristics.
    """
    digest=sha256(data).hexdigest()
    if any(d.get("firmware_sha256")!=digest or d.get("address_kind")!="file_offset_bytes" for d in (result,regions)):
        raise ValueError("image or address mismatch")
    if regions.get("image_bytes")!=len(data) or result.get("backend")!="independent_core":
        raise ValueError("unsupported region or candidate schema")
    from .benchmark import candidate_key
    widths={"uint8":1,"int8":1,"uint16":2,"int16":2,"uint32":4,"int32":4,"float32":4}
    text=_Coverage(regions["text_spans"])
    padding=_Coverage(regions["padding_spans"])
    union=_Coverage(_merge(regions["text_spans"]+regions["padding_spans"]))
    smooth=_Coverage([[r["start"],r["end"]] for r in regions["regions"] if r["kind"]=="data_like"])
    out=[]
    suppressed=[]
    for row in result["candidates"]:
        k=candidate_key(row)
        start=k.data_offset
        end=start+k.shape[0]*k.shape[1]*widths[k.datatype]
        if end>len(data):
            raise ValueError("candidate outside image")
        note={"text_fraction":text.fraction(start,end),
              "padding_fraction":padding.fraction(start,end),
              "data_like_fraction":smooth.fraction(start,end),
              "text_or_padding_fraction":union.fraction(start,end)}
        candidate=dict(row,region_evidence=note)
        if suppress_pattern_only and row.get("sources")==["surface"] and note["text_or_padding_fraction"]>=.95:
            suppressed.append(dict(candidate,suppression_reason="pattern_only_text_or_padding_hint"))
        else:
            out.append(candidate)
    # This is a new result view; stage reports remain pre-filter counts.
    return dict(result,candidates=out,suppressed_candidates=suppressed,
                region_filter={"enabled":bool(suppress_pattern_only),
                               "suppressed":len(suppressed),
                               "status":"heuristic_not_verified"})
