"""Local sister-version transfer using unique, matching flanking contexts."""
from hashlib import sha256
import math
import struct
from .benchmark import candidate_key

_FMT={"uint8":"B","int8":"b","uint16":"H","int16":"h",
      "uint32":"I","int32":"i","float32":"f"}


def _unique(data, needle):
    at=data.find(needle)
    if at<0 or data.find(needle,at+1)>=0:
        return None
    return at


def _similar(a,b,key):
    fmt=struct.Struct((">" if key.byte_order=="big" else "<")+str(math.prod(key.shape))+_FMT[key.datatype])
    x,y=fmt.unpack(a),fmt.unpack(b)
    if not all(math.isfinite(v) for v in x+y):
        return False
    lo,hi=min(x),max(x)
    span=hi-lo
    if span==0 or max(y)==min(y):
        return False
    # Require absolute agreement relative to source span AND shape agreement.
    # Correlation alone accepts arbitrarily rescaled data.
    if sum(abs(u-v) for u,v in zip(x,y))/len(x)>.1*span:
        return False
    mx,my=sum(x)/len(x),sum(y)/len(y)
    dx,dy=[v-mx for v in x],[v-my for v in y]
    den=math.sqrt(sum(v*v for v in dx)*sum(v*v for v in dy))
    return den>0 and sum(u*v for u,v in zip(dx,dy))/den>=.95


def transfer_names(source,target,definitions,*,same_lineage=False,
                   target_analysis=None,context_bytes=32,max_maps=2000,
                   max_search_bytes=512*1024*1024):
    """Suggest names for reviewed definitions, never transfer scale or units.

    Both sides of a payload need unique nontrivial byte contexts in both
    images, at an identical displacement. Changed payloads also require a
    matching typed target detection and numeric similarity. Caller attests
    lineage and reviewed source definitions; hashes bind input documents
    but do not authenticate their provenance. No file output.
    """
    if not isinstance(source,bytes) or not isinstance(target,bytes):
        raise TypeError("immutable bytes required")
    if not 16<=context_bytes<=128 or not 1<=max_maps<=10000 or not 1<=max_search_bytes<=2**31:
        raise ValueError("invalid transfer budgets")
    if definitions.get("address_kind")!="file_offset_bytes" or definitions.get("firmware_sha256")!=sha256(source).hexdigest():
        raise ValueError("source definition digest or address kind mismatch")
    digest=sha256(target).hexdigest()
    found=set()
    if target_analysis is not None:
        if target_analysis.get("firmware_sha256")!=digest or target_analysis.get("address_kind")!="file_offset_bytes":
            raise ValueError("target analysis digest mismatch")
        found={candidate_key(r) for r in target_analysis["candidates"]}
    result={"schema_version":1,"firmware_sha256":digest,"status":"transfer_hypotheses",
            "address_kind":"file_offset_bytes","proposals":[],"rejected":{},
            "truncated":False,"search_bytes_budgeted":0}
    if same_lineage is not True:
        result["status"]="lineage_not_attested"
        return result
    def reject(reason):
        result["rejected"][reason]=result["rejected"].get(reason,0)+1
    for i,row in enumerate(definitions["candidates"]):
        if i>=max_maps:
            result["truncated"]=True
            result["stop_reason"]="map_limit"
            break
        if row.get("reviewed") is not True or not isinstance(row.get("name"),str) or not row["name"].strip():
            reject("unreviewed_source")
            continue
        k=candidate_key(row)
        width=struct.calcsize(_FMT[k.datatype])
        if (width==1 and k.byte_order!="not_applicable") or (width>1 and k.byte_order=="not_applicable"):
            reject("invalid_byte_order")
            continue
        if math.prod(k.shape)>65536 or row.get("storage_order")!="ROW_DIR" or row.get("packed") is not True:
            reject("unsupported_layout")
            continue
        n=width*math.prod(k.shape)
        start,end=k.data_offset,k.data_offset+n
        if start<context_bytes or end+context_bytes>len(source):
            reject("missing_context")
            continue
        left,right=source[start-context_bytes:start],source[end:end+context_bytes]
        if min(len(set(left)),len(set(right)))<6:
            reject("uninformative_context")
            continue
        cost=4*(len(source)+len(target))
        if result["search_bytes_budgeted"]+cost>max_search_bytes:
            result["truncated"]=True
            result["stop_reason"]="search_budget"
            break
        result["search_bytes_budgeted"]+=cost
        if _unique(source,left)!=start-context_bytes or _unique(source,right)!=end:
            reject("nonunique_source_context")
            continue
        a,b=_unique(target,left),_unique(target,right)
        if a is None or b is None or b-a!=context_bytes+n:
            reject("unresolved_target_context")
            continue
        moved=a+context_bytes
        target_key=type(k)(moved,k.shape,k.datatype,k.byte_order)
        before,after=source[start:end],target[moved:b]
        detected=target_key in found
        if before==after:
            basis="unchanged_payload_unique_context"
        elif detected and _similar(before,after,k):
            basis="changed_payload_context_and_target_detection"
        else:
            reject("changed_payload_unconfirmed")
            continue
        result["proposals"].append({"source_offset":start,"data_offset":moved,
            "shape":list(k.shape),"datatype":k.datatype,"byte_order":k.byte_order,
            "name":row["name"],"evidence":basis,"target_detection_match":detected,
            "unit":None,"factor":None,"offset":None,"x_offset":None,"y_offset":None,
            "verified_function":False})
    # Conflicting source names for the same target key must remain ambiguous.
    groups={}
    for p in result["proposals"]:
        groups.setdefault(candidate_key(p),set()).add(p["name"])
    for p in result["proposals"]:
        names=groups[candidate_key(p)]
        if len(names)>1:
            p["name"]=None
            p["alternatives"]=sorted(names)
            p["evidence"]="conflicting_reference_names"
    return result
