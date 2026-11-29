"""Independent rectangular surface discovery without headers or code anchors."""
from dataclasses import dataclass
from hashlib import sha256
import heapq
import math

_TYPES={"uint8":"u1","int8":"i1","uint16":"u2","int16":"i2",
        "uint32":"u4","int32":"i4","float32":"f4"}


@dataclass(frozen=True)
class SurfaceConfig:
    rows: tuple=(4,6,8,12,16)
    cols: tuple=(4,6,8,12,16)
    datatypes: tuple=("uint16","int16","uint8")
    byte_orders: tuple=("little","big")
    stride: int=2
    start: int=0
    stop: int|None=None
    max_cells: int=10_000_000
    top_k: int=200
    min_score: float=.68

    def __post_init__(self):
        if any(not 1<=len(s)<=32 or any(type(n) is not int or not 2<=n<=64 for n in s) for s in (self.rows,self.cols)):
            raise ValueError("invalid shape ranges")
        if not self.datatypes or set(self.datatypes)-set(_TYPES) or not self.byte_orders or set(self.byte_orders)-{"little","big"}:
            raise ValueError("invalid types or byte orders")
        if not 1<=self.stride<=64 or not 1<=self.max_cells<=100_000_000 or not 1<=self.top_k<=10000 or not 0<=self.min_score<=1:
            raise ValueError("invalid limits")


def search_surfaces(data,config=None):
    """Rank unanchored raw surface hypotheses using both matrix directions.

    Explicit grid/stride and compute budget; no inferred axis or semantics.
    NumPy is optional. A high score is not a map probability. Input offsets
    are file offsets. Rank omissions and incomplete scanning are explicit.
    """
    import numpy as np
    if not isinstance(data,bytes):
        raise TypeError("immutable bytes required")
    cfg=config or SurfaceConfig()
    end=len(data) if cfg.stop is None else cfg.stop
    if not 0<=cfg.start<=end<=len(data):
        raise ValueError("invalid scan range")
    profiles=[]
    for kind in dict.fromkeys(cfg.datatypes):
        width=np.dtype(_TYPES[kind]).itemsize
        orders=("not_applicable",) if width==1 else tuple(dict.fromkeys(cfg.byte_orders))
        for order in orders:
            dtype=np.dtype((">" if order=="big" else "<")+_TYPES[kind])
            for ny in dict.fromkeys(cfg.rows):
                for nx in dict.fromkeys(cfg.cols):
                    profiles.append((kind,order,dtype,ny,nx))
    heap=[]
    attempts=cells=qualified=0
    stop_reason=None
    # Traverse blocks first, rather than exhaust the whole file for one shape.
    for block in range(cfg.start,end,256*cfg.stride):
        for kind,order,dtype,ny,nx in profiles:
            n=ny*nx
            width=dtype.itemsize
            count=max(0,min(256,(end-block-n*width)//cfg.stride+1))
            remaining=(cfg.max_cells-cells)//n
            take=min(count,remaining)
            if not count:
                continue
            if take:
                pos=block+np.arange(take,dtype=np.int64)*cfg.stride
                # Strided byte views avoid expanding the whole input file.
                values=np.ndarray((take,n),dtype=dtype,buffer=data,offset=block,
                                  strides=(cfg.stride,width)).astype(np.float64)
                attempts+=take
                cells+=take*n
                valid=np.isfinite(values).all(axis=1)
                p=np.flatnonzero(valid)
                if p.size:
                    mat=values[p].reshape(-1,ny,nx)
                    lo=mat.min(axis=(1,2))
                    span=mat.max(axis=(1,2))-lo
                    z=(mat-lo[:,None,None])/np.maximum(span,1e-30)[:,None,None]
                    h=np.abs(np.diff(z,axis=2)).mean(axis=(1,2))
                    v=np.abs(np.diff(z,axis=1)).mean(axis=(1,2))
                    seams=np.abs(z[:,1:,0]-z[:,:-1,-1]).mean(axis=1)
                    score=.85*(1-(h+v)/2)+.15*np.clip(seams-h,0,1)
                    # Both directions must vary. Suppress repeated rows/columns
                    # and constant, sparse or two-valued windows.
                    ok=np.flatnonzero((span>0)&(h>0)&(v>0)&(score>=cfg.min_score))
                    for j in ok:
                        if np.unique(mat[j]).size<4:
                            continue
                        qualified+=1
                        at=int(pos[p[j]])
                        row={"data_offset":at,"end_offset":at+n*width,
                             "shape":[ny,nx],"datatype":kind,"byte_order":order,
                             "structural_score":float(score[j]),"status":"data_pattern_hypothesis",
                             "x_offset":None,"y_offset":None,"label":None,
                             "unit":None,"factor":None,"offset":None,"verified_function":False}
                        entry=(float(score[j]),-qualified,row)
                        if len(heap)<cfg.top_k:
                            heapq.heappush(heap,entry)
                        elif entry[:2]>heap[0][:2]:
                            heapq.heapreplace(heap,entry)
            if take<count:
                stop_reason="cell_limit"
                break
        if stop_reason:
            break
    return {"schema_version":1,"candidate_kind":"unanchored_surface_geometry",
            "firmware_sha256":sha256(data).hexdigest(),"address_kind":"file_offset_bytes",
            "requested_range":[cfg.start,end],"attempts":attempts,"cells_examined":cells,
            "omitted_by_rank_limit":qualified-len(heap),"truncated":stop_reason is not None,
            "stop_reason":stop_reason,"candidates":[e[2] for e in sorted(heap,reverse=True)]}
