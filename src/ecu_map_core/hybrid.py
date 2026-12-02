"""Combine actual upstream recognition with independent inline hypotheses.

Packed typed payload keys are the comparison grain, not verified function
identity. Preserve native observations and unsupported records for review.
"""
from hashlib import sha256
from bisect import bisect_right
import math
from time import perf_counter
import numpy as np
from .fast_scan import scan_inline_keys,broad_profiles
from .ranking import candidate_features,context_features,score_features,_DT
from .context_transfer import mapped_digest,_segments


def hybrid_population(data,inline_keys,studio_keys,*,extract_features=True):
    """48 features: 46 local population features + two source indicators.

    Inputs are complete sorted-or-unsorted sets of file-offset typed keys
    belonging to one actual contiguous segment. Studio keys outside the
    ranker's supported domain remain separate; they are not scored.
    """
    if not isinstance(data,bytes):raise TypeError("immutable bytes required")
    inline=set(inline_keys);studio=set(studio_keys);valid=set();unsupported=set()
    for k in studio:
        at,ny,nx,kind,bo=k
        if kind not in _DT or bo not in ("little","big","not_applicable"):
            raise ValueError("unknown typed key")
        w=np.dtype(_DT[kind]).itemsize
        if any(type(v) is not int for v in (at,ny,nx)) or min(ny,nx)<1 or not 0<=at<=len(data)-ny*nx*w or (w==1)!=(bo=="not_applicable"):
            raise ValueError("invalid Studio payload bounds")
        if not (1<=ny<=64 and 2<=nx<=64):
            unsupported.add(k);continue
        if kind=="float32" and not np.isfinite(np.frombuffer(data,dtype=(">" if bo=="big" else "<")+"f4",count=ny*nx,offset=at)).all():
            unsupported.add(k);continue
        valid.add(k)
    if not extract_features:
        keys=sorted(inline|valid)
        if len(keys)>1000000:raise ValueError('candidate limit exceeded')
        # Inline scanner already validates storage; retain checks for direct API callers.
        for at,ny,nx,kind,bo in inline:
            if kind not in _DT or bo not in ('little','big','not_applicable') or any(type(v) is not int for v in (at,ny,nx)) or not 1<=ny<=64 or not 2<=nx<=64:
                raise ValueError('invalid candidate key')
            w=np.dtype(_DT[kind]).itemsize
            if (w==1)!=(bo=='not_applicable') or not 0<=at<=len(data)-ny*nx*w:
                raise ValueError('invalid candidate storage')
            if kind=='float32' and not np.isfinite(np.frombuffer(data,dtype=('>' if bo=='big' else '<')+'f4',count=ny*nx,offset=at)).all():
                raise ValueError('nonfinite candidate')
        return keys,None,sorted(unsupported)
    keys,x=candidate_features(data,inline|valid)
    x=context_features(keys,x)
    flags=np.asarray([(k in inline,k in valid) for k in keys],dtype=np.float32).reshape(-1,2)
    return keys,np.column_stack((x,flags)).astype(np.float32),sorted(unsupported)


def recognize_hybrid(segments,model=None,*,threshold=.5,preserve_address_gaps=False,
                     scan_options=None,include_view_scores=False,selection=None,precision_policy=None,verify_studio_source=False):
    """Precision-first default without a model; raw union is explicit.

    Use selection="raw" for candidate exploration, selection="ranked" for
    training/scoring, or a separately calibrated precision_policy for
    bounded additions to the supported Studio baseline.

    Segments are explicit (base_address, immutable bytes). Both recognizers
    run without definitions. An optional diagnostic Studio-only dense image
    fills unmapped gaps with FF, capped at 32 MiB. The independent search
    and features always use original segments. All emitted typed keys are
    mapped back to supplied bytes; gap and strided records are audited.
    No private data or model is written or sent anywhere. No automatic
    fallback. The caller controls the trusted local engine installation.
    """
    from .studio_backend import recognize
    from .hybrid_precision import _digest,validate_policy,select_precision
    started=perf_counter();studio_time=inline_time=ranking_time=0.
    # Model callers keep the explicit legacy ranking path. With no model,
    # the default no longer emits every raw inline hypothesis.
    if selection is None:selection='precision' if model is None or precision_policy is not None else 'ranked'
    if selection not in ('raw','ranked','precision') or (selection=='raw' and model is not None) or (selection=='ranked' and model is None) or (precision_policy is not None and (selection!='precision' or model is None)) or (selection=='precision' and model is not None and precision_policy is None):
        raise ValueError('invalid hybrid selection mode or missing precision policy')
    if not math.isfinite(threshold) or not 0<=threshold<=1:
        raise ValueError("invalid rank threshold")
    if type(verify_studio_source) is not bool or type(preserve_address_gaps) is not bool:
        raise ValueError('invalid Studio verification or gap flag')
    if type(include_view_scores) is not bool:raise ValueError('invalid view-score flag')
    if model is not None and model.get("schema_version") not in (3,5,8,9):
        raise ValueError("schema-3, schema-5, schema-8 or schema-9 hybrid model required")
    if include_view_scores and (model is None or model.get('schema_version')!=8):raise ValueError('view scores require ensemble model')
    opts={"profiles":broad_profiles(),"allow_constant":True,"allow_repeated":True,"allow_descending":True}
    opts.update(scan_options or {})
    from .studio_backend import BASELINE_COMMIT
    signature=_digest(dict(scan_options=opts,preserve_address_gaps=preserve_address_gaps,
                           studio_commit=BASELINE_COMMIT,verify_studio_source=verify_studio_source))
    cut=validate_policy(precision_policy,model,signature) if precision_policy is not None else None
    scan_inline=selection!="precision" or cut is not None
    score_model=model if scan_inline else None
    original=_segments(segments)
    bases=[b for b,_ in original]
    studio_segments=original;filled=0
    if preserve_address_gaps:
        start=original[0][0];end=original[-1][0]+len(original[-1][1])
        if end-start>32*1024*1024:raise ValueError("diagnostic reconstruction exceeds limit")
        raw=bytearray(b"\xff"*(end-start))
        for base,data in original:raw[base-start:base-start+len(data)]=data
        filled=len(raw)-sum(len(data) for _,data in original)
        studio_segments=((start,bytes(raw)),)
    studio_by_segment=[{} for _ in original]
    audit=[];studio_reports=[]
    studio_started=perf_counter()
    for base,data in studio_segments:
        out=recognize(data,use_definitions=False,require_verified_source=verify_studio_source)
        if out.get("firmware_sha256")!=sha256(data).hexdigest():
            raise ValueError("Studio image mismatch")
        studio_reports.append({"base_address":base,"diagnostics":out["diagnostics"],"candidate_count":len(out["candidates"]),
                               "installed_version":out.get("installed_version"),"comparison_target_commit":out.get("comparison_target_commit")})
        for r in out["candidates"]:
            native={"scan_base_address":base,"scan_image_bytes":len(data),"record":r["upstream"]}
            kind=r["datatype"];w=np.dtype(_DT[kind]).itemsize
            at=base+r["data_offset"];ny,nx=r["shape"]
            if min(ny,nx)<1 or not 0<=r["data_offset"]<=len(data)-ny*nx*w:
                audit.append({"reason":"invalid_studio_payload_bounds","address":at,"upstream":native});continue
            if r["major_stride_bits"] not in (0,w*8) or r["minor_stride_bits"]!=0:
                audit.append({"reason":"nonpacked_studio_record","address":at,"upstream":native});continue
            j=bisect_right(bases,at)-1
            if j<0 or at+ny*nx*w>bases[j]+len(original[j][1]):
                audit.append({"reason":"outside_original_segments","address":at,"upstream":native});continue
            k=(at-bases[j],ny,nx,kind,r["byte_order"])
            studio_by_segment[j].setdefault(k,[]).append(native)
    studio_time=perf_counter()-studio_started
    accepted=[];rejected=[];unscored=[];reports=[]
    for (base,raw),studio in zip(original,studio_by_segment):
        scan_started=perf_counter()
        inline,diag=scan_inline_keys(raw,**opts) if scan_inline else (set(),{"truncated":None,"stop_reason":"precision_without_enabled_policy","header_checks":0})
        inline_time+=perf_counter()-scan_started
        if diag["truncated"] and score_model is not None:
            raise ValueError("hybrid ranker requires complete inline population")
        rank_started=perf_counter()
        keys,x,unsupported=hybrid_population(raw,inline,studio,extract_features=score_model is not None)
        views=spread=None
        if score_model is not None and model.get('schema_version')==8:
            from .hybrid_ensemble import ensemble_features,score_hybrid_ensemble
            x=ensemble_features(raw,keys,x)
            scores,views,spread=score_hybrid_ensemble(x,model)
        else:
            if score_model is not None and model.get('schema_version') in (5,9):
                from .axis_context import axis_context_features
                x=np.column_stack((x,axis_context_features(raw,keys)))
                if model.get('schema_version')==9:
                    from .hybrid_precision import precision_features
                    x=precision_features(raw,keys,x)
            scores=score_features(x,model) if score_model is not None else [None]*len(keys)
        ranking_time+=perf_counter()-rank_started
        def row(k,score):
            at,ny,nx,kind,bo=k
            return {"address":base+at,"shape":[ny,nx],"datatype":kind,"byte_order":bo,
                    "sources":(["inline"] if k in inline else [])+(["studio"] if k in studio else []),
                    "rank_score":None if score is None else float(score),"studio_observations":studio.get(k,[]),
                    "verified_function":False}
        for i,(k,s) in enumerate(zip(keys,scores)):
            item=row(k,s)
            if include_view_scores and views is not None:
                item.update(view_scores=views[i].tolist(),rank_disagreement=float(spread[i]))
            (accepted if selection=='precision' or s is None or s>=threshold else rejected).append(item)
        unscored.extend(row(k,None) for k in unsupported)
        reports.append({"base_address":base,"inline_candidates":len(inline),"studio_packed_candidates":len(studio),
                        "union_candidates":len(keys)+len(unsupported),"scan":diag})
    result={"schema_version":1,"backend":"studio_and_independent_hybrid","independent_core":False,
            "address_kind":"mapped_addresses","image_sha256":mapped_digest(original),
            "filled_gap_bytes":filled,"bundled_definitions_enabled":False,
            "candidates":accepted,"rejected":rejected,"unscored":unscored,"excluded_studio_observations":audit,
            "threshold":threshold if selection=="ranked" else cut,"ranker_used":score_model is not None,
            "selection_mode":selection,"inline_scan_performed":scan_inline,"scan_signature":signature,
            "model_sha256":_digest(model) if model is not None else None,
            "ranking_schema":model.get("schema_version") if model is not None else None,
            "studio_reports":studio_reports,"segment_reports":reports,
            "raw_union_count":len(accepted)+len(rejected)+len(unscored) if scan_inline else None,
            "inline_truncated":any(r["scan"]["truncated"] for r in reports) if scan_inline else None,
            "studio_exhaustive":None,"verified_function":False}
    selecting=perf_counter()
    if selection=="precision":
        if cut is not None:
            accepted,rejected,nbase,nnovel,shift=select_precision(original,result,precision_policy)
            result.update(candidates=accepted,rejected=rejected,studio_baseline_count=nbase,novel_accepted_count=nnovel,population_shift=shift)
        else:
            result.update(studio_baseline_count=len(accepted),novel_accepted_count=0,population_shift=[])
        result["precision_policy_enabled"]=cut is not None
    result["timings_seconds"]=dict(studio=studio_time,inline=inline_time,ranking=ranking_time,
                                    selection=perf_counter()-selecting,total=perf_counter()-started)
    return result
