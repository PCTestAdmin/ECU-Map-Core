"""Bounded geometry hypotheses at static data-reference targets.

No address or dimension is inferred from semantic names. A code reference
is a start hypothesis, and the next reference is not a proven boundary.
"""
from dataclasses import dataclass
from hashlib import sha256
import math
import struct

_FORMAT = {"uint8":"B","int8":"b","uint16":"H","int16":"h",
           "uint32":"I","int32":"i","float32":"f"}


@dataclass(frozen=True)
class GeometryConfig:
    min_rows: int = 3
    max_rows: int = 32
    min_cols: int = 3
    max_cols: int = 32
    datatypes: tuple = ("uint16","int16","uint8","int8")
    byte_orders: tuple = ("little","big")
    max_attempts: int = 100000
    max_cells: int = 5_000_000
    per_anchor: int = 5
    max_anchors: int = 10000
    min_score: float = 0.55

    def __post_init__(self):
        if not (2 <= self.min_rows <= self.max_rows <= 64 and 2 <= self.min_cols <= self.max_cols <= 64):
            raise ValueError("invalid geometry bounds")
        if not self.datatypes or set(self.datatypes)-set(_FORMAT):
            raise ValueError("invalid datatypes")
        if not self.byte_orders or set(self.byte_orders)-{"little","big"}:
            raise ValueError("invalid byte orders")
        if not (1 <= self.max_attempts <= 1000000 and 1 <= self.max_cells <= 100_000_000 and 1 <= self.per_anchor <= 64 and 1 <= self.max_anchors <= 100000 and 0 <= self.min_score <= 1):
            raise ValueError("invalid search limits")


def _surface_score(values, rows, cols):
    """A geometry-only score; smoothness is neither existence nor identity."""
    lo,hi=min(values),max(values)
    if not all(math.isfinite(v) for v in values) or hi==lo:
        return None
    span=hi-lo
    z=[(v-lo)/span for v in values]
    if len(set(values))<min(4,len(values)):
        return None
    across=[abs(z[r*cols+c+1]-z[r*cols+c]) for r in range(rows) for c in range(cols-1)]
    down=[abs(z[(r+1)*cols+c]-z[r*cols+c]) for r in range(rows-1) for c in range(cols)]
    ah=sum(across)/len(across)
    av=sum(down)/len(down)
    # Do not promote a repeated row or a repeated column into a 2-D map.
    if ah==0 or av==0:
        return None
    seams=[abs(z[r*cols]-z[r*cols-1]) for r in range(1,rows)]
    seam=sum(seams)/len(seams)
    # A recurring row boundary is weak evidence, not a mandatory predicate.
    periodic=max(0.,min(1.,seam-ah))
    smooth=max(0.,1.-(ah+av)/2.)
    return {"score":.85*smooth+.15*periodic,
            "horizontal_step":ah,"vertical_step":av,"row_boundary_contrast":periodic}


def search_anchored_geometry(data, code_evidence, config=None):
    """Enumerate rectangular payload hypotheses from resolved reference targets.

    Never guesses axes, physical units or function names. Result limits are
    explicit. No assumption that a reference marks the beginning of a table.
    """
    from .code_evidence import CodeEvidence
    if not isinstance(code_evidence,CodeEvidence):
        raise TypeError("CodeEvidence required")
    code_evidence.verify_image(data)
    cfg=config or GeometryConfig()
    targets={}
    for ref in code_evidence.references:
        if ref.kind not in ("read","read_write","data"):
            continue
        offset=code_evidence.to_offset(ref.target)
        if offset is not None:
            targets.setdefault(offset,set()).add(ref.source)
    anchors=sorted(targets)
    candidates=[]
    attempts=0
    processed=0
    cells_examined=0
    omitted=0
    stop_reason=None
    for offset in anchors[:cfg.max_anchors]:
        local=[]
        for kind in dict.fromkeys(cfg.datatypes):
            width=struct.calcsize(_FORMAT[kind])
            orders=("not_applicable",) if width==1 else tuple(dict.fromkeys(cfg.byte_orders))
            for order in orders:
                prefix=">" if order=="big" else "<"
                for rows in range(cfg.min_rows,cfg.max_rows+1):
                    for cols in range(cfg.min_cols,cfg.max_cols+1):
                        size=rows*cols*width
                        if code_evidence.to_address(offset,size) is None:
                            continue
                        if attempts>=cfg.max_attempts:
                            stop_reason="attempt_limit"
                            break
                        if cells_examined+rows*cols>cfg.max_cells:
                            stop_reason="cell_limit"
                            break
                        attempts+=1
                        cells_examined+=rows*cols
                        values=struct.unpack_from(prefix+str(rows*cols)+_FORMAT[kind],data,offset)
                        diagnostics=_surface_score(values,rows,cols)
                        if diagnostics is None or diagnostics["score"]<cfg.min_score:
                            continue
                        local.append({"data_offset":offset,"end_offset":offset+size,
                            "shape":[rows,cols],"datatype":kind,"byte_order":order,
                            "structural_score":diagnostics["score"],"geometry":diagnostics,
                            "reference_count":len(targets[offset]),"x_offset":None,"y_offset":None,
                            "unit":None,"factor":None,"offset":None,"label":None,
                            "status":"unverified_anchored_geometry","verified_function":False})
                    if stop_reason: break
                if stop_reason: break
            if stop_reason: break
        local.sort(key=lambda r:(-r["structural_score"],r["end_offset"],r["datatype"],r["byte_order"],r["shape"]))
        omitted+=max(0,len(local)-cfg.per_anchor)
        candidates.extend(local[:cfg.per_anchor])
        if stop_reason:
            break
        processed+=1
    if stop_reason is None and len(anchors)>cfg.max_anchors:
        stop_reason="anchor_limit"
    return {"schema_version":1,"firmware_sha256":sha256(data).hexdigest(),"address_kind":"file_offset_bytes",
            "candidate_kind":"anchored_payload_geometry",
            "attempts":attempts,"cells_examined":cells_examined,"omitted_by_rank_limit":omitted,"anchors_total":len(anchors),"anchors_processed":processed,
            "per_anchor_limit":cfg.per_anchor,"truncated":stop_reason is not None,
            "stop_reason":stop_reason,"candidates":candidates}
