"""Consolidate exact typed hypotheses without silently settling conflicts."""
from collections import defaultdict
import re
from .benchmark import candidate_key


def fuse_candidates(inline, anchored):
    """Join exact payload keys. Keep differing same-start interpretations.

    Input scans must carry matching firmware SHA-256 digests. This helper
    does not infer independent corroboration: both scans may use the same
    code references. Cross-offset overlaps are not resolved here.
    """
    if inline.get("schema_version")!=3 or anchored.get("candidate_kind")!="anchored_payload_geometry" or any(r.get("address_kind")!="file_offset_bytes" for r in (inline,anchored)):
        raise ValueError("incompatible scan results")
    digest=inline.get("firmware_sha256")
    if not isinstance(digest,str) or not re.fullmatch(r"[0-9a-f]{64}",digest) or digest!=anchored.get("firmware_sha256"):
        raise ValueError("scan firmware digest mismatch or missing")
    groups={}
    starts=defaultdict(list)
    for source,result in (("inline",inline),("anchored",anchored)):
        for row in result["candidates"]:
            key=candidate_key(row)
            if key not in groups:
                groups[key]={"data_offset":key.data_offset,"shape":list(key.shape),
                    "datatype":key.datatype,"byte_order":key.byte_order,
                    "observations":[],"status":"unverified_hypothesis",
                    "verified_function":False}
                starts[key.data_offset].append(key)
            groups[key]["observations"].append({"source":source,"candidate":row})
    out=[]
    for key,g in sorted(groups.items(),key=lambda item:(item[0].data_offset,item[0].shape,item[0].datatype,item[0].byte_order)):
        g["sources"]=sorted({v["source"] for v in g["observations"]})
        g["same_start_alternatives"]=len(starts[key.data_offset])-1
        if g["same_start_alternatives"]:
            g["status"]="competing_hypothesis"
        out.append(g)
    return {"schema_version":1,"firmware_sha256":digest,"address_kind":"file_offset_bytes",
            "status":"hypotheses_only","truncated":bool(inline.get("truncated") or anchored.get("truncated")),
            "rank_omissions":anchored.get("omitted_by_rank_limit"),
            "same_start_conflict_count":sum(len(v)>1 for v in starts.values()),
            "candidates":out}
