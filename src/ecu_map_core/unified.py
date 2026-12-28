"""One mapped-image entry point for independent and assisted discovery.

Selection is explicit and capability-driven. No reference result is called
blind evidence, and no agreement count is interpreted as a probability.
"""
from collections import defaultdict
from .context_transfer import _segments,mapped_digest
from .staged_selection import _population


def _key(row):
    return row["address"],tuple(row["shape"]),row["datatype"],row["byte_order"]


def _layout_conflict(observations):
    """Compare explicit storage evidence, not guessed axes or order."""
    starts=set();orders=set();roles=defaultdict(set);conflict=False
    for obs in observations:
        if obs["bucket"] not in ("candidates","ambiguous"):continue
        row=obs["observation"]
        conflict|=row.get("axis_conflict") is True
        if row.get("storage_order") is not None:orders.add(row["storage_order"])
        for layout in [row]+row.get("layout_alternatives",[]):
            if layout.get("record_start") is not None:starts.add(layout["record_start"])
            for i,axis in enumerate(layout.get("axes",[])):
                # Partial locations may corroborate a complete layout, but
                # unknown locations are never treated as another address.
                if axis.get("address") is not None:
                    roles[i].add((axis["address"],axis["count"],axis["datatype"],axis["byte_order"]))
    return conflict or len(starts)>1 or len(orders)>1 or any(len(v)>1 for v in roles.values())


def recognize_unified(segments,*,engine="independent",scan_options=None,
                      hybrid_options=None,catalog=None,layout_models=None,
                      layout_options=None,boundaries=None,payload_anchors=None,
                      partial_chain_options=None,
                      code_document=None,axis_options=None,code_blocks=None,lookup_contracts=None,
                      lookup_options=None,reference_sources=(),
                      min_reference_sources=1,intelligence_options=None,max_candidates=200000,max_observations=400000):
    """Run only the stages whose prerequisites are available.

    Default is a compact independent inline scan, without Studio or references.
    Use engine="studio" for the existing precision-first hybrid backend.
    Reference-assisted discovery is optional; raw and ambiguous alternatives
    remain explicit. Pass partial_chain_options={} to opt into bounded
    missing-anchor recovery (requires boundaries, catalog and anchors).
    No physical units, function verification or scores
    are manufactured. Errors and budget exhaustion are not hidden.
    """
    if engine not in ("independent","studio"):raise ValueError("invalid discovery engine")
    for n,cap in ((max_candidates,1000000),(max_observations,2000000)):
        if type(n) is not int or not 1<=n<=cap:raise ValueError("invalid unified budget")
    if layout_models is not None and (catalog is None or not isinstance(layout_models,(list,tuple)) or len(layout_models)!=2):
        raise ValueError("two layout models and catalog required")
    if boundaries is not None and catalog is None or payload_anchors is not None and boundaries is None:
        raise ValueError("headerless recovery requires catalog and boundaries")
    if partial_chain_options is not None and (payload_anchors is None or not isinstance(partial_chain_options,dict)):
        raise ValueError("partial chain options require digest-bound payload anchors")
    if axis_options is not None and code_document is None:raise ValueError("axis options require code evidence")
    if hybrid_options is not None and engine!="studio":raise ValueError("hybrid options require Studio")
    if layout_options is not None and catalog is None:raise ValueError("layout options require catalog")
    if (code_blocks is None)!=(lookup_contracts is None) or lookup_options is not None and code_blocks is None:
        raise ValueError("lookup recovery requires reviewed blocks and contracts")
    src=_segments(segments);digest=mapped_digest(src)
    reports={};groups={};by_start=defaultdict(set);omitted_layout_keys=set();count=0;incomplete=False
    # Avoid hashing a large firmware for every individual candidate.
    def add(stage,doc,*,assisted,complete):
        nonlocal count,incomplete
        if doc.get("address_kind")!="mapped_addresses" or doc.get("image_sha256")!=digest:
            raise ValueError("stage image mismatch")
        incomplete|=not complete
        report=dict(status="completed" if complete else "incomplete",reference_assisted=assisted,counts={},
                    diagnostics=doc.get("diagnostics",{}))
        for bucket in ("candidates","ambiguous","rejected","unscored"):
            rows=doc.get(bucket,[])
            if isinstance(rows,dict):
                report["counts"][bucket]=sum(rows.values());continue
            if not isinstance(rows,list):raise ValueError("invalid stage population")
            report["counts"][bucket]=len(rows);count+=len(rows)
            if count>max_observations:raise ValueError("unified observation budget exceeded")
            # Headerless alternatives can share a typed key. Validate each
            # distinct key once, preserving all original observations.
            distinct={}
            for r in rows:
                key=(r["address"],tuple(r["shape"]),r["datatype"],r["byte_order"])
                distinct.setdefault(key,{k:r[k] for k in ("address","shape","datatype","byte_order")})
            _population(src,dict(address_kind="mapped_addresses",image_sha256=digest,
                                 candidates=list(distinct.values())),max_candidates)
            for i,r in enumerate(rows):
                key=(r["address"],tuple(r["shape"]),r["datatype"],r["byte_order"])
                if key not in groups:
                    if len(groups)>=max_candidates:raise ValueError("unified candidate budget exceeded")
                    groups[key]=[]
                groups[key].append(dict(stage=stage,bucket=bucket,reference_assisted=assisted,
                                        stage_complete=complete,source_index=i,observation=r))
                by_start[key[0]].add(key)
        reports[stage]=report
    if engine=="independent":
        from .fast_scan import scan_inline_keys
        options=dict(scan_options or {});options.setdefault("max_candidates",max_candidates)
        rows=[];diag=[]
        for base,data in src:
            keys,d=scan_inline_keys(data,**options)
            if len(rows)+len(keys)>max_candidates:raise ValueError("inline population budget exceeded")
            rows.extend(dict(address=base+at,shape=[ny,nx],datatype=t,byte_order=b)
                        for at,ny,nx,t,b in sorted(keys))
            diag.append(dict(base_address=base,**d))
        add("inline",dict(address_kind="mapped_addresses",image_sha256=digest,candidates=rows,
                          diagnostics=dict(segments=diag)),assisted=False,complete=not any(d["truncated"] for d in diag))
    else:
        from .hybrid import recognize_hybrid
        opts=dict(hybrid_options or {})
        if scan_options is not None:opts["scan_options"]=scan_options
        doc=recognize_hybrid(src,**opts)
        add("hybrid",doc,assisted=False,complete=doc["inline_truncated"] is not True)
        reports["hybrid"]["selection_mode"]=doc["selection_mode"]
        reports["hybrid"]["inline_scan_performed"]=doc["inline_scan_performed"]
        reports["hybrid"]["studio_exhaustive"]=None
    if catalog is not None:
        from .layout_catalog import scan_layout_catalog
        from .layout_ranker import recognize_ranked_layouts
        opts=dict(layout_options or {})
        if layout_models is None:
            doc=scan_layout_catalog(src,catalog,**opts)
        else:
            doc=recognize_ranked_layouts(src,catalog,*layout_models,**opts)
            # Restore actual layout evidence from the complete expanded
            # population. Queue rows alone only carry typed keys and scores.
            broad={_key(r):r for r in doc["expanded_population"]["candidates"]}
            selected={_key(r) for r in doc["candidates"]}
            omitted_layout_keys=set(broad)-selected
            doc=dict(doc,candidates=[dict(broad[_key(r)],selection=r) for r in doc["candidates"]])
        add("layout",doc,assisted=True,complete=True)
        if layout_models is not None:
            reports["layout"]["review_queue"]=True
            reports["layout"]["narrow_population_count"]=len(doc["narrow_population"]["candidates"])
            reports["layout"]["expanded_population_count"]=len(doc["expanded_population"]["candidates"])
            reports["layout"]["omitted_by_rank_limit"]=len(omitted_layout_keys)
    else:reports["layout"]=dict(status="skipped",reason="no_reviewed_catalog")
    if boundaries is not None:
        if payload_anchors is None:
            from .headerless_gaps import recover_headerless_gaps
            doc=recover_headerless_gaps(src,boundaries,catalog)
        elif partial_chain_options is not None:
            from .partial_chains import recover_partial_headerless_chains
            doc=recover_partial_headerless_chains(src,boundaries,catalog,payload_anchors,**partial_chain_options)
        else:
            from .headerless_chains import recover_headerless_chains
            doc=recover_headerless_chains(src,boundaries,catalog,payload_anchors)
        add("headerless",doc,assisted=True,complete=True)
        if partial_chain_options is not None:
            reports["headerless"]["mode"]="partial_chains"
            reports["headerless"]["inferred_candidates"]=sum(r["inferred_anchor"] for r in doc["candidates"])
            reports["headerless"]["inferred_ambiguous"]=sum(r["inferred_anchor"] for r in doc["ambiguous"])
    else:reports["headerless"]=dict(status="skipped",reason="no_boundaries")
    lookup=None
    if code_blocks is not None:
        from .mapped_lookup import recover_mapped_lookups
        lookup=recover_mapped_lookups(src,code_blocks,lookup_contracts,**dict(lookup_options or {}))
        add("lookup",lookup,assisted=False,complete=not lookup["truncated"])
        reports["lookup"]["reviewed_contracts_required"]=True
    else:reports["lookup"]=dict(status="skipped",reason="no_reviewed_lookup_contracts")
    refs=[]
    from .neighborhood_transfer import transfer_neighborhood_records
    from .reference_consensus import fuse_neighborhood_transfers
    for i,source in enumerate(reference_sources):
        if i>=16:raise ValueError("unified source limit")
        refs.append(transfer_neighborhood_records(source["segments"],src,source["definitions"],
                    same_lineage=source.get("same_lineage",False),**source.get("options",{})))
    if refs:
        doc=fuse_neighborhood_transfers(src,refs,min_sources=min_reference_sources)
        add("reference",doc,assisted=True,complete=True)
    else:reports["reference"]=dict(status="skipped",reason="no_reference_sources")
    candidates=[];review=[];omitted_by_start=defaultdict(set)
    for key in omitted_layout_keys:omitted_by_start[key[0]].add(key)
    for k,obs in sorted(groups.items()):
        accepted=[o for o in obs if o["bucket"]=="candidates"]
        layout_conflict=_layout_conflict(obs)
        conflict=layout_conflict or len(by_start[k[0]])>1 or any(o["bucket"]=="ambiguous" for o in obs)
        omitted_competitors=len(omitted_by_start[k[0]]-by_start[k[0]])
        names={n for o in obs for n in o["observation"].get("name_alternatives",[])}
        proposed={o["observation"].get("name") for o in accepted if o["stage"]=="reference"}-{None}
        conflict|=len(names)>1
        # A reference name is never promoted through a conflicting key or
        # an incomplete/ambiguous observation. Preserve all alternatives.
        row=dict(address=k[0],shape=list(k[1]),datatype=k[2],byte_order=k[3],
                 observations=obs,methods=sorted({o["stage"] for o in obs}),
                 blind_detected=any(o["stage"] in ("inline","hybrid") for o in accepted),
                 code_supported=any(o["stage"]=="lookup" for o in accepted),
                 reference_assisted=any(o["reference_assisted"] for o in accepted),
                 same_start_alternatives=len(by_start[k[0]])-1,
                 layout_conflict=layout_conflict,same_start_rank_omissions=omitted_competitors,
                 name=next(iter(proposed)) if len(proposed)==1 and not conflict and not incomplete and not omitted_competitors else None,
                 name_alternatives=sorted(names),status="competing_hypothesis" if conflict else "unverified_hypothesis",
                 verified_function=False,verified_axes=False)
        (candidates if accepted and not conflict else review).append(row)
    result=dict(schema_version=1,backend="unified_mapped_recognition",address_kind="mapped_addresses",
                image_sha256=digest,candidates=candidates,review=review,stages=reports,
                truncated=incomplete,rank_omissions=len((omitted_layout_keys|{_key(r) for r in review})-{_key(r) for r in candidates}),
                verified_function=False,verified_axes=False)
    if lookup is not None:result["lookup_dependencies"]=lookup["dependencies"]
    if code_document is not None:
        from .external_axis_recovery import recover_mapped_external_axes
        # No ambiguous or rejected payload hypotheses become axis seeds.
        result["external_axes"]=recover_mapped_external_axes(src,result,code_document,**dict(axis_options or {}))
        reports["external_axes"]=dict(status="completed" if result["external_axes"]["diagnostics"]["input_complete"] else "incomplete",
                                      reference_assisted=False,diagnostics=result["external_axes"]["diagnostics"])
    else:reports["external_axes"]=dict(status="skipped",reason="no_static_code_document")
    if intelligence_options is not None:
        if not isinstance(intelligence_options,dict):raise ValueError("invalid intelligence options")
        from .intelligent_recognition import review_intelligent_candidates
        opts=dict(intelligence_options)
        if scan_options and "profiles" in scan_options:
            opts.setdefault("inline_profiles",scan_options["profiles"])
        result["intelligence"]=review_intelligent_candidates(src,result,**opts)
        reports["intelligence"]=dict(status="completed",diagnostics=result["intelligence"]["diagnostics"])
    return result
