"""Recover typed lookup geometry from explicitly reviewed routine contracts."""
from dataclasses import dataclass
from hashlib import sha256
import math
import struct

from .axis_links import AxisProfile, _read_axis
from .code_evidence import CodeEvidence

_FORMAT={"uint8":"B","int8":"b","uint16":"H","int16":"h",
         "uint32":"I","int32":"i","float32":"f"}
_ADDRESS_REGS={f"a{i}" for i in range(16)}


@dataclass(frozen=True)
class LookupContract:
    """Caller-reviewed routine register convention, not an inferred ABI."""
    callee: int
    payload_register: str
    x_register: str
    x_profile: AxisProfile
    payload_type: str
    payload_order: str
    y_register: str|None=None
    y_profile: AxisProfile|None=None

    def __post_init__(self):
        regs=[self.payload_register,self.x_register]
        if self.y_register is not None: regs.append(self.y_register)
        if (type(self.callee) is not int or not 0<=self.callee<=0xffffffff or self.callee%2 or
                not set(regs)<=_ADDRESS_REGS or len(set(regs))!=len(regs) or
                not isinstance(self.x_profile,AxisProfile) or
                (self.y_register is None)!=(self.y_profile is None) or
                (self.y_profile is not None and not isinstance(self.y_profile,AxisProfile)) or
                self.payload_type not in _FORMAT or self.payload_order not in ("little","big")):
            raise ValueError("invalid reviewed lookup contract")


def _address(call,register):
    v=call["registers"].get(register)
    return v.get("value") if v is not None and v.get("kind")=="constant" else None


def _axis(data,evidence,address,profile,max_points):
    if type(address) is not int: return None
    at=evidence.to_offset(address)
    if at is None: return None
    fmt=struct.Struct((">" if profile.byte_order=="big" else "<")+_FORMAT[profile.count_type])
    if evidence.to_address(at,fmt.size)!=address: return None
    n=fmt.unpack_from(data,at)[0]
    if not 2<=n<=max_points: return None
    return _read_axis(data,evidence,at,profile,n)


def recover_lookup_maps(data,evidence,flow,contracts,*,max_calls=20000,max_points=64,max_cells=2000000):
    """Suggest maps only when reviewed call roles and bounded storage agree.

    A contract is not learned or verified by this module. No automatic routine
    naming, interpolation identification, physical unit or scale inference.
    The payload is assumed packed row-major by the supplied contract.
    """
    if not isinstance(evidence,CodeEvidence): raise TypeError("CodeEvidence required")
    evidence.verify_image(data)
    digest=sha256(data).hexdigest()
    if (flow.get("schema_version")!=1 or flow.get("firmware_sha256")!=digest or
            flow.get("status")!="bounded_flow_hypotheses" or flow.get("address_kind")!="cpu_addresses"):
        raise ValueError("flow image or schema mismatch")
    if not 1<=max_calls<=200000 or not 2<=max_points<=128 or not 1<=max_cells<=10000000:
        raise ValueError("invalid lookup budgets")
    roles={}
    for contract in contracts:
        if not isinstance(contract,LookupContract) or contract.callee in roles or evidence.to_offset(contract.callee) is None:
            raise ValueError("invalid, duplicate or unmapped lookup contract")
        roles[contract.callee]=contract
    if len(roles)>4096: raise ValueError("too many contracts")
    rows=[]
    cells=examined=0
    stop=None
    rejected={}
    def reject(reason):
        rejected[reason]=rejected.get(reason,0)+1
    for i,call in enumerate(flow["calls"]):
        if i>=max_calls:
            stop='call_limit'
            break
        examined+=1
        c=roles.get(call["callee"])
        if c is None:
            reject("no_reviewed_contract")
            continue
        if evidence.to_offset(call["site"]) is None:
            reject("unmapped_call")
            continue
        ptr=_address(call,c.payload_register)
        at=evidence.to_offset(ptr) if type(ptr) is int else None
        x=_axis(data,evidence,_address(call,c.x_register),c.x_profile,max_points)
        y=_axis(data,evidence,_address(call,c.y_register),c.y_profile,max_points) if c.y_register is not None else None
        if at is None or x is None or (c.y_register is not None and y is None):
            reject("unresolved_pointer_or_axis")
            continue
        ny,nx=y["count"] if y else 1,x["count"]
        fmt=struct.Struct((">" if c.payload_order=="big" else "<")+str(ny*nx)+_FORMAT[c.payload_type])
        end=at+fmt.size
        if evidence.to_address(at,fmt.size)!=ptr:
            reject("payload_outside_mapping")
            continue
        spans=[(at,end),(x["header_offset"],x["end_offset"])]
        if y: spans.append((y["header_offset"],y["end_offset"]))
        # Reusing the exact same X/Y object is valid; partial overlap is not.
        spans=sorted(set(spans))
        if (at,end)==(x["header_offset"],x["end_offset"]) or (y and (at,end)==(y["header_offset"],y["end_offset"])) or any(b>c0 for (_,b),(c0,_) in zip(spans,spans[1:])):
            reject("overlapping_storage")
            continue
        if cells+nx*ny>max_cells:
            stop="cell_limit"
            break
        cells+=nx*ny
        vals=fmt.unpack_from(data,at)
        if not all(math.isfinite(v) for v in vals):
            reject("nonfinite_payload")
            continue
        rows.append({"data_offset":at,"end_offset":end,"shape":[ny,nx],
                     "datatype":c.payload_type,"byte_order":"not_applicable" if struct.calcsize(_FORMAT[c.payload_type])==1 else c.payload_order,
                     "x_offset":x["values_offset"],"y_offset":y["values_offset"] if y else None,
                     "axes":{"x":x,"y":y},"call_site":call["site"],"callee":c.callee,
                     "function_address":call.get("function_address"),"status":"reviewed_contract_lookup_hypothesis",
                     "label":None,"unit":None,"factor":None,"offset":None,"verified_function":False})
    return {"schema_version":1,"candidate_kind":"lookup_contract_geometry",
            "firmware_sha256":digest,"address_kind":"file_offset_bytes",
            "candidates":rows,"rejected":rejected,"calls_examined":examined,"cells_examined":cells,"stop_reason":stop,
            "truncated":bool(flow.get("truncated") or stop),
            "status":"unverified_lookup_hypotheses"}
