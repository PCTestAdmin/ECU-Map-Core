"""Bounded straight-line TriCore register and call evidence.

Explicitly supplied, reviewed straight-line regions are required. Unknown
instructions and control transfers stop the region. No branch joins, stack
slot reconstruction, automatic function discovery or runtime execution.
"""
from hashlib import sha256
import re

from .code_evidence import CodeEvidence
from .tricore import _decode, _MODES, _number

_R=r"%?([ad](?:1[0-5]|[0-9]))"
_N=r"#?([+-]?(?:0x[0-9a-f]+|[0-9]+))"
_MEM=r"\[\s*"+_R+r"\s*\]\s*(?:"+_N+r")?"
_RI=re.compile(_R+r"\s*,\s*"+_N,re.I)
_RR=re.compile(_R+r"\s*,\s*"+_R,re.I)
_RM=re.compile(_R+r"\s*,\s*"+_MEM,re.I)
_MR=re.compile(_MEM+r"\s*,\s*"+_R,re.I)
_TARGET=re.compile(_N,re.I)
_LOADS={"ld.b":1,"ld.bu":1,"ld.h":2,"ld.hu":2,"ld.w":4,"ld.a":4}
_STORES={"st.b":1,"st.h":2,"st.w":4,"st.a":4}


def _signed(n,bits):
    if not -(1<<(bits-1))<=n<(1<<bits):
        raise ValueError("immediate outside supported width")
    return n-(1<<bits) if n>=(1<<(bits-1)) else n


def _constant(v,at):
    return {"kind":"constant","value":v&0xffffffff,"instruction":at}


def _effective(state,reg,disp):
    v=state.get(reg)
    if v is None or v["kind"]!="constant" or not reg.startswith("a"):
        return None
    return (v["value"]+_signed(_number(disp or "0"),16))&0xffffffff


def trace_block(instructions, *, max_instructions=256):
    """Trace a single caller-attested straight-line region from unknown state.

    Return only local provenance. CALL/CALLA immediate operands are interpreted
    as Capstone's printed absolute target. Memory loads are symbolic addresses,
    not actual loaded values. D2 after a call is a possible ABI result.
    """
    if type(max_instructions) is not int or not 1<=max_instructions<=4096:
        raise ValueError("invalid block budget")
    state={}
    calls=[]
    accesses=[]
    used=0
    expected=None
    stop="region_end"
    for ins in instructions:
        if used>=max_instructions:
            stop="instruction_limit"
            break
        if ins.size not in (2,4) or (expected is not None and ins.address!=expected):
            stop="decode_gap"
            break
        expected=ins.address+ins.size
        used+=1
        op=ins.mnemonic.lower()
        operands=ins.operands.strip().lower()
        ri=_RI.fullmatch(operands)
        rr=_RR.fullmatch(operands)
        rm=_RM.fullmatch(operands)
        mr=_MR.fullmatch(operands)
        try:
            if op=="nop" and not operands:
                continue
            if op in ("movh.a","movh") and ri:
                dst,imm=ri.groups()
                if dst[0]!=("a" if op=="movh.a" else "d"):
                    raise ValueError("register class mismatch")
                value=_number(imm)
                if not 0<=value<=65535: raise ValueError("invalid high immediate")
                state[dst]=_constant(value<<16,ins.address)
            elif op=="lea" and rm:
                dst,base,disp=rm.groups()
                if not dst.startswith("a"): raise ValueError("invalid destination")
                address=_effective(state,base,disp)
                state.pop(dst,None)
                if address is not None: state[dst]=_constant(address,ins.address)
            elif op=="mov" and ri and ri[1].startswith("d"):
                state[ri[1]]=_constant(_signed(_number(ri[2]),16),ins.address)
            elif op in ("mov","mov.aa","mov.a","mov.d") and rr:
                dst,src=rr.groups()
                allowed={"mov":"dd","mov.aa":"aa","mov.a":"ad","mov.d":"da"}
                if dst[0]+src[0]!=allowed[op]: raise ValueError("invalid copy")
                value=state.get(src)
                state.pop(dst,None)
                if value is not None: state[dst]=dict(value)
            elif op in _LOADS and rm:
                dst,base,disp=rm.groups()
                if dst[0]!=("a" if op=="ld.a" else "d"): raise ValueError("invalid load")
                address=_effective(state,base,disp)
                state.pop(dst,None)
                if address is not None:
                    item={"kind":"memory_load","address":address,"width":_LOADS[op],
                          "instruction":ins.address}
                    state[dst]=item
                    accesses.append(dict(item,access="read"))
            elif op in _STORES and mr:
                base,disp,src=mr.groups()
                if src[0]!=("a" if op=="st.a" else "d"): raise ValueError("invalid store")
                address=_effective(state,base,disp)
                if address is not None:
                    accesses.append({"kind":"memory_store","access":"write","address":address,
                                     "width":_STORES[op],"instruction":ins.address,
                                     "origin":state.get(src)})
            elif op in ("call","calla") and _TARGET.fullmatch(operands):
                target=_number(_TARGET.fullmatch(operands)[1])
                if not 0<=target<=0xffffffff or target%2:
                    raise ValueError("invalid call target")
                calls.append({"site":ins.address,"callee":target,
                              "registers":{r:dict(v) for r,v in state.items()},
                              "status":"straight_line_call_hypothesis"})
                # Deliberately forget all prior registers across calls.
                state.clear()
                state["d2"]={"kind":"possible_call_result","call_site":ins.address}
            else:
                stop="control_or_unsupported_instruction"
                break
        except ValueError:
            stop="unsupported_operand"
            break
    return {"calls":calls,"accesses":accesses,"instructions":used,"stop_reason":stop}


def scan_tricore_flow(data, *, segments, blocks, version="162",
                      max_code_bytes=1024*1024,max_instructions=100000,
                      max_block_instructions=256):
    """Decode explicit file-offset blocks with supplied function identities.

    Each block is a dict with start,end,function_address (CPU address).
    Caller is responsible for block entry and no internal branch targets.
    A function address is external metadata, not inferred by this scanner.
    """
    if not isinstance(data,bytes):
        raise TypeError("immutable bytes required")
    if version not in _MODES or not 1<=max_code_bytes<=16*1024*1024 or not 1<=max_instructions<=200000 or not 1<=max_block_instructions<=4096:
        raise ValueError("invalid scan limits")
    blocks=sorted(blocks,key=lambda b:b["start"])
    if not 1<=len(blocks)<=4096:
        raise ValueError("explicit basic blocks required")
    digest=sha256(data).hexdigest()
    doc={"schema_version":1,"firmware_sha256":digest,"architecture":"TriCore "+version+" local flow",
         "segments":list(segments),"references":[],"complete":False}
    mapping=CodeEvidence(data,doc)
    prior=0
    for b in blocks:
        start,end,fn=b["start"],b["end"],b.get("function_address")
        if type(start) is not int or type(end) is not int or not prior<=start<end<=len(data) or start%2 or end%2:
            raise ValueError("invalid block ranges")
        address=mapping.to_address(start,end-start)
        if address is None or address%2 or (fn is not None and (type(fn) is not int or fn%2 or mapping.to_offset(fn) is None)):
            raise ValueError("invalid block mapping")
        prior=end
    calls,accesses,reports,refs=[],[],[],[]
    offered=used=0
    reason=None
    for b in blocks:
        start,end,fn=b["start"],b["end"],b.get("function_address")
        if offered+end-start>max_code_bytes or used>=max_instructions:
            reason="global_budget"
            break
        address=mapping.to_address(start,end-start)
        offered+=end-start
        last=[address]
        def decoded():
            for ins in _decode(data[start:end],address,version):
                if ins.address!=last[0] or ins.size not in (2,4) or ins.address+ins.size>address+end-start:
                    break
                last[0]+=ins.size
                yield ins
        local=trace_block(decoded(),max_instructions=min(max_block_instructions,max_instructions-used))
        used+=local["instructions"]
        stop=local["stop_reason"]
        if stop=="region_end" and last[0]!=address+end-start: stop="decode_gap"
        reports.append({"start":start,"end":end,"function_address":fn,
                        "instructions":local["instructions"],"stop_reason":stop})
        for call in local["calls"]:
            calls.append(dict(call,function_address=fn,
                              callee_mapped=mapping.to_offset(call["callee"]) is not None))
        for a in local["accesses"]:
            accesses.append(dict(a,function_address=fn))
            at=mapping.to_offset(a["address"])
            if at is not None and mapping.to_address(at,a["width"])==a["address"]:
                refs.append({"source":a["instruction"],"target":a["address"],
                             "kind":a["access"],"function":fn})
    doc["references"]=refs
    evidence=CodeEvidence(data,doc)
    return evidence,{"schema_version":1,"firmware_sha256":digest,"address_kind":"cpu_addresses",
                     "status":"bounded_flow_hypotheses","version":version,"calls":calls,
                     "accesses":accesses,"blocks":reports,"offered_bytes":offered,
                     "instructions":used,"stop_reason":reason,
                     "truncated":bool(reason or any(r["stop_reason"]!="region_end" for r in reports)),
                     "verified_function":False}
