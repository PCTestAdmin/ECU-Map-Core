"""Conservative image architecture hypotheses, not a decoder or ECU identity."""
import struct


def detect_architecture(data):
    """Report corroborating signatures, abstaining on missing/conflicting signs.

    Counts are experimental engineering thresholds, not calibrated CPU
    probabilities. Only full, zero-origin images are suitable for vector
    checks. Calibration-only reads may legitimately remain unknown.
    """
    if not isinstance(data, bytes):
        raise TypeError("immutable bytes required")
    if len(data)>128*1024*1024:
        raise ValueError("image exceeds inspection limit")
    result={"status":"unknown","architecture":None,"alternatives":[],
            "evidence":{},"verified_architecture":False}
    if len(data)<4096:
        return result
    # Even-address instruction candidates; count exact two-byte returns
    # separately from address-load or vector-table evidence.
    # A chunked sweep avoids materializing a Python object per halfword.
    n=len(data)//2*2
    counts={k:0 for k in ("arm_return","arm_push","avr_return","c16x_return","c16x_load","tricore_return","tricore_pair")}
    for at in range(0,n,65536):
        # Include lookahead so pairs across chunk boundaries are counted once.
        end=min(n,at+65536)
        for p in range(at,end,2):
            a,b=data[p],data[p+1]
            if (a,b)==(0x70,0x47): counts["arm_return"]+=1
            if b==0xb5: counts["arm_push"]+=1
            if (a,b)==(0x08,0x95): counts["avr_return"]+=1
            if (a,b)==(0xdb,0x00): counts["c16x_return"]+=1
            if a==0xe6 and b>=0xf0: counts["c16x_load"]+=1
            if (a,b)==(0x00,0x90): counts["tricore_return"]+=1
            if a==0x91 and p+8<=n and data[p+4]==0xd9:
                counts["tricore_pair"]+=1
    scale=65536/len(data)
    rates={k:v*scale for k,v in counts.items()}
    result["evidence"]["counts"]=counts
    result["evidence"]["per_64k"]=rates
    # Cortex-M vector-table plausibility, without assigning a flash base.
    words=struct.unpack_from("<16I",data)
    sp,reset=words[:2]
    near=sum(v&1==1 and abs(v-reset)<min(len(data)*2,0x200000) for v in words[1:])
    arm_vector=(sp%4==0 and 0x20000000<sp<=0x20400000 and reset>=0x101 and reset&1==1 and near>=8)
    # Consecutive leading AVR vectors, or C16x aligned far jumps.
    avr2=avr4=0
    for p in range(0,128,2):
        if data[p+1]>>4!=0xc: break
        avr2+=1
    for p in range(0,256,4):
        if data[p]&0xfe!=0x0c or data[p+1]!=0x94: break
        avr4+=1
    c16x_vectors=sum(data[p]==0xfa and data[p+2]%2==0 for p in range(0,512,4))
    result["evidence"]["vectors"]={"arm_plausible":bool(arm_vector),"avr_leading":max(avr2,avr4),"c16x_slots":c16x_vectors}
    found=[]
    if arm_vector and counts["arm_return"]>=8 and rates["arm_return"]>=32 and rates["arm_push"]>=48:
        found.append("arm_cortex_m")
    if max(avr2,avr4)>=12 and counts["avr_return"]>=8 and rates["avr_return"]>=40:
        found.append("avr")
    if c16x_vectors>=20 and counts["c16x_return"]>=8 and rates["c16x_return"]>=32 and rates["c16x_load"]>=100:
        found.append("c16x")
    # Require adjacent address formation patterns, not just low opcode bytes.
    if counts["tricore_return"]>=8 and counts["tricore_pair"]>=12 and rates["tricore_return"]>=24 and rates["tricore_pair"]>=24:
        found.append("tricore")
    result["alternatives"]=found
    if len(found)==1:
        result["architecture"]=found[0]
        result["status"]="signature_hypothesis"
    elif len(found)>1:
        result["status"]="conflicting_signatures"
    return result
