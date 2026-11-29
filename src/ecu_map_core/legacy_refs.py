"""Explicitly scoped immediate-address patterns for legacy ECU architectures.

These are byte-pattern hypotheses, not full disassembly. No automatic CPU
recognition, executable-region discovery or verification of accesses.
"""
from hashlib import sha256
from .code_evidence import CodeEvidence


def scan_legacy_refs(data, *, architecture, segments, code_ranges,
                     max_code_bytes=1024*1024, max_references=10000):
    """Read-only C16x/ST10, 8051 and HC11 immediate address patterns.

    Caller supplies architecture, code regions and address mapping. C16x
    uses consecutive MOV Rw,#imm16 page/offset construction with R4/R5.
    8051 recognizes MOV DPTR,#imm16. HC11 recognizes immediate LDX/LDY.
    Reference kind is 'data', not a proven memory read or call.
    """
    if not isinstance(data,bytes):
        raise TypeError("immutable bytes required")
    if architecture not in ("c16x","8051","hc11") or not 1<=max_code_bytes<=16*1024*1024 or not 1<=max_references<=500000:
        raise ValueError("invalid legacy scan configuration")
    ranges=sorted(code_ranges)
    if not ranges or len(ranges)>4096:
        raise ValueError("explicit code ranges required")
    doc={"schema_version":1,"firmware_sha256":sha256(data).hexdigest(),
         "architecture":architecture+" (immediate patterns only)",
         "segments":list(segments),"references":[],"complete":False}
    mapping=CodeEvidence(data,doc)
    end_before=0
    for start,end in ranges:
        if type(start) is not int or type(end) is not int or not end_before<=start<end<=len(data):
            raise ValueError("invalid or overlapping code ranges")
        if mapping.to_address(start,end-start) is None or (architecture=="c16x" and mapping.to_address(start)%2):
            raise ValueError("invalid code mapping")
        end_before=end
    scanned=0
    reason=None
    refs=[]
    for start,end in ranges:
        stop=min(end,start+max_code_bytes-scanned)
        step=2 if architecture=="c16x" else 1
        size=8 if architecture=="c16x" else 3
        for p in range(start,stop,step):
            # Count every possible position, including trailing incomplete patterns.
            if len(refs)>=max_references:
                reason="reference_limit"
                break
            if p+size>stop:
                continue
            address=None
            if architecture=="c16x":
                if data[p:p+2]==b"\xe6\xf4" and data[p+4:p+6]==b"\xe6\xf5":
                    page=int.from_bytes(data[p+2:p+4],"little")
                    low=int.from_bytes(data[p+6:p+8],"little")
                    if page<1024:
                        address=page*16384+(low%16384)
            elif architecture=="8051" and data[p]==0x90:
                address=int.from_bytes(data[p+1:p+3],"big")
            elif architecture=="hc11":
                if data[p]==0xce:
                    address=int.from_bytes(data[p+1:p+3],"big")
                elif p+4<=stop and data[p:p+2]==b"\x18\xce":
                    address=int.from_bytes(data[p+2:p+4],"big")
                # Do not emit the interior LDX form of a recognized LDY.
                if p>start and data[p-1]==0x18 and data[p]==0xce:
                    address=None
            if address is not None and mapping.to_offset(address) is not None:
                refs.append({"source":mapping.to_address(p),"target":address,"kind":"data","function":None})
        scanned+=stop-start
        if reason:
            break
        if stop<end:
            reason="byte_limit"
            break
    doc["references"]=refs
    return CodeEvidence(data,doc),{"status":"immediate_address_hypotheses_only",
            "architecture":architecture,"reference_count":len(refs),
            "offered_bytes":scanned,"truncated":reason is not None,"stop_reason":reason}
