"""Sparse TriCore lookup recovery and local call-result provenance."""
from bisect import bisect_right
from collections import defaultdict
from .context_transfer import _segments,mapped_digest,_WIDTH as W
from .tricore_flow import scan_tricore_flow
from .lookup import recover_lookup_maps


def recover_mapped_lookups(segments,code_blocks,contracts,*,flow_options=None,lookup_options=None,
                           max_edges=100000):
    """Trace caller-reviewed mapped straight-line regions and lookup roles.

    Compact file offsets are internal only. Each block and decoded record
    remains within a real segment. Call-result edges and memory inputs are
    local symbolic provenance, not runtime dependencies. No branch joins,
    inferred ABI, arbitrary pointer dereferences or function verification.
    """
    if type(max_edges) is not int or not 1<=max_edges<=1000000:
        raise ValueError("invalid dependency budget")
    src=_segments(segments);digest=mapped_digest(src)
    if (code_blocks.get("schema_version")!=1 or code_blocks.get("address_kind")!="mapped_addresses"
            or code_blocks.get("image_sha256")!=digest):
        raise ValueError("code block image mismatch")
    blocks=code_blocks.get("blocks")
    if not isinstance(blocks,list) or not 1<=len(blocks)<=4096:raise ValueError("invalid code blocks")
    bases=[base for base,_ in src];mapping=[];chunks=[];pos=0
    for base,data in src:
        # Preserve CPU parity even after an odd-sized preceding segment.
        # A transport pad byte is unmapped and cannot be decoded/read.
        if (pos-base)%2:chunks.append(b'\x00');pos+=1
        mapping.append(dict(file_offset=pos,address=base,size=len(data)));pos+=len(data);chunks.append(data)
    converted=[]
    for row in blocks:
        start,end=row["start"],row["end"]
        if type(start) is not int or type(end) is not int or not start<end:
            raise ValueError("invalid mapped block")
        j=bisect_right(bases,start)-1
        if j<0 or end>bases[j]+len(src[j][1]):raise ValueError("block crosses mapped segment")
        off=mapping[j]["file_offset"]+start-bases[j]
        converted.append(dict(start=off,end=off+end-start,function_address=row.get("function_address")))
    data=b"".join(chunks)
    evidence,flow=scan_tricore_flow(data,segments=mapping,blocks=converted,**dict(flow_options or {}))
    lookup=recover_lookup_maps(data,evidence,flow,contracts,**dict(lookup_options or {}))
    rows=[]
    for r in lookup["candidates"]:
        at=evidence.to_address(r["data_offset"],r["end_offset"]-r["data_offset"])
        axes=[]
        for role in ("x","y"):
            axis=r["axes"][role]
            if axis is None:continue
            axes.append(dict(address=evidence.to_address(axis["values_offset"]),count=axis["count"],
                             datatype=axis["datatype"],byte_order="not_applicable" if W[axis["datatype"]]==1 else axis["byte_order"],
                             record_start=evidence.to_address(axis["header_offset"])))
        rows.append(dict(address=at,shape=r["shape"],datatype=r["datatype"],byte_order=r["byte_order"],
                         axes=axes,storage_order="ROW_DIR",call_site=r["call_site"],callee=r["callee"],
                         function_address=r["function_address"],name=None,verified_function=False,verified_axes=False))
    # Only unique recovered lookup geometries at a callsite can identify a
    # producer or consumer. Other calls retain their call-site identity.
    by_site=defaultdict(list)
    for r in rows:by_site[r["call_site"]].append(r)
    edges=set()
    def edge(item):
        edges.add(item)
        if len(edges)>max_edges:raise ValueError("lookup dependency budget exceeded")
    for call in flow["calls"]:
        site=call["site"]
        for reg,origin in call["registers"].items():
            if origin["kind"]=="possible_call_result":
                edge(("call_result",origin["call_site"],site,reg,0))
            elif origin["kind"]=="memory_load":
                # Symbolic memory origin, never dereference as a pointer.
                if evidence.to_offset(origin["address"]) is not None:
                    p=evidence.to_offset(origin["address"])
                    if evidence.to_address(p,origin["width"])==origin["address"]:
                        edge(("memory_input",origin["address"],site,reg,origin["width"]))
    for access in flow["accesses"]:
        origin=access.get("origin") or {}
        if access["access"]=="write" and origin.get("kind")=="possible_call_result":
            at=access["address"];p=evidence.to_offset(at)
            if p is not None and evidence.to_address(p,access["width"])==at:
                edge(("result_store",origin["call_site"],at,"",access["width"]))
    def key(site):
        r=by_site.get(site,[])
        if len(r)!=1:return None
        a=r[0];return dict(address=a["address"],shape=a["shape"],datatype=a["datatype"],byte_order=a["byte_order"])
    dependencies=[]
    for kind,a,b,reg,w in sorted(edges):
        dependencies.append(dict(kind=kind,source=a,target=b,register=reg or None,width=w or None,
                                 source_lookup=key(a) if kind!="memory_input" else None,
                                 target_lookup=key(b) if kind!="result_store" else None,
                                 verified_dependency=False))
    return dict(schema_version=1,backend="mapped_lookup_recovery",address_kind="mapped_addresses",
                image_sha256=digest,candidates=rows,dependencies=dependencies,
                diagnostics=dict(calls=len(flow["calls"]),instructions=flow["instructions"],rejected=lookup["rejected"],
                                 flow_truncated=flow["truncated"],lookup_truncated=lookup["truncated"]),
                truncated=lookup["truncated"],reference_assisted=False,reviewed_contracts_required=True,
                verified_function=False,verified_axes=False)
