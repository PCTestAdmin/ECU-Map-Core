"""Optional in-process TriCore disassembly and conservative address evidence.

Only adjacent MOVH.A/LEA pairs are interpreted. No global register state,
indirect flow, branch join, or interpolation-role inference is attempted.
The caller explicitly supplies processor version, mappings and code ranges.
"""
from dataclasses import dataclass
from hashlib import sha256
import re

from .code_evidence import CodeEvidence

_MODES = ("110","120","130","131","160","161","162")
_REG = r"%?(a(?:1[0-5]|[0-9]))"
_IMM = r"([+-]?(?:0x[0-9a-f]+|[0-9]+))"
_HIGH = re.compile(r"^"+_REG+r"\s*,\s*#?"+_IMM+r"$",re.I)
_LEA = re.compile(r"^"+_REG+r"\s*,\s*\[\s*"+_REG+r"\s*\]\s*#?"+_IMM+r"$",re.I)


@dataclass(frozen=True)
class Instruction:
    address: int
    size: int
    mnemonic: str
    operands: str


def _number(s):
    sign=-1 if s.startswith("-") else 1
    t=s.lstrip("+-")
    return sign*int(t,16 if t.lower().startswith("0x") else 10)


def address_pairs(instructions):
    """Yield (LEA address, constructed address) from exact adjacent pairs.

    Syntactic matches do not establish reachability or a memory access.
    Unknown instructions or noncontiguous addresses break a pair.
    """
    previous=None
    for i in instructions:
        if previous is not None and i.address==previous.address+previous.size:
            high=_HIGH.fullmatch(previous.operands.strip()) if previous.mnemonic.lower()=="movh.a" else None
            low=_LEA.fullmatch(i.operands.strip()) if i.mnemonic.lower()=="lea" else None
            if high and low and high[1].lower()==low[2].lower():
                upper,delta=_number(high[2]),_number(low[3])
                if 0<=upper<=65535 and -32768<=delta<=65535:
                    if delta>=32768:
                        delta-=65536
                    yield i.address, ((upper<<16)+delta)&0xffffffff
        previous=i


def _decode(data, address, version):
    try:
        import capstone as cs
    except ImportError as exc:
        raise RuntimeError("Install ecu-map-core[code] to enable TriCore disassembly") from exc
    if not hasattr(cs,"CS_ARCH_TRICORE"):
        raise RuntimeError("Installed Capstone has no TriCore support")
    mode=getattr(cs,"CS_MODE_TRICORE_"+version,None)
    if mode is None:
        raise RuntimeError("Unsupported Capstone TriCore mode")
    engine=cs.Cs(cs.CS_ARCH_TRICORE,mode)
    engine.skipdata=False
    for addr,size,mnemonic,operands in engine.disasm_lite(data,address):
        yield Instruction(addr,size,mnemonic,operands)


def scan_tricore(data, *, segments, code_ranges, version="162",
                 max_code_bytes=1024*1024, max_instructions=200000):
    """Disassemble explicitly mapped code ranges in process.

    code_ranges are (file_start,file_end) half-open intervals, not CPU
    addresses. Stop at undecodable gaps rather than resynchronizing in data.
    Return firmware-bound CodeEvidence and diagnostics. References have
    kind=data (address formation), never read/write or inferred function.
    """
    if not isinstance(data,bytes):
        raise TypeError("immutable bytes required")
    if version not in _MODES or not 1<=max_code_bytes<=16*1024*1024 or not 1<=max_instructions<=500000:
        raise ValueError("invalid TriCore scan configuration")
    segments=list(segments)
    ranges=sorted(code_ranges)
    if not ranges or len(ranges)>4096:
        raise ValueError("explicit code ranges required")
    doc={"schema_version":1,"firmware_sha256":sha256(data).hexdigest(),
         "architecture":"TriCore "+version+" (address-pair hypotheses)",
         "segments":segments,"references":[],"complete":False}
    mapping=CodeEvidence(data,doc)
    prior_end=0
    for start,end in ranges:
        if type(start) is not int or type(end) is not int or not prior_end<=start<end<=len(data) or start%2 or end%2:
            raise ValueError("invalid or overlapping code ranges")
        if mapping.to_address(start,end-start) is None or mapping.to_address(start)%2:
            raise ValueError("code range must fit one aligned mapping segment")
        prior_end=end
    refs=[]
    instructions=decoded_bytes=offered_bytes=0
    gaps=[]
    reason=None
    for start,end in ranges:
        if instructions>=max_instructions:
            reason="instruction_limit"
            break
        remaining=(max_code_bytes-offered_bytes)//2*2
        if remaining<=0:
            reason="byte_limit"
            break
        size=min(end-start,remaining)
        offered_bytes+=size
        address=mapping.to_address(start,size)
        expected=address

        def stream():
            nonlocal instructions,decoded_bytes,expected,reason
            for i in _decode(data[start:start+size],address,version):
                if instructions>=max_instructions:
                    reason="instruction_limit"
                    return
                if i.address!=expected or i.size not in (2,4) or i.address+i.size>address+size:
                    return
                instructions+=1
                decoded_bytes+=i.size
                expected+=i.size
                yield i

        for source,target in address_pairs(stream()):
            if mapping.to_offset(target) is not None:
                refs.append({"source":source,"target":target,"kind":"data","function":None})
        if expected<address+size:
            gaps.append({"file_offset":start+expected-address,"unprocessed_bytes":address+size-expected})
        if reason:
            break
        if size<end-start:
            reason="byte_limit"
            break
    # A completed sweep is still not a complete cross-reference analysis.
    doc["references"]=refs
    return CodeEvidence(data,doc),{"instructions":instructions,"decoded_bytes":decoded_bytes,
        "offered_bytes":offered_bytes,"unprocessed_ranges":gaps,"stop_reason":reason,
        "truncated":reason is not None or bool(gaps),"reference_count":len(refs),
        "status":"address_formation_hypotheses_only"}
