"""Combine actual upstream recognition with independent inline hypotheses.

Packed typed payload keys are the comparison grain, not verified function
identity. Preserve native observations and unsupported records for review.
"""
from hashlib import sha256
from bisect import bisect_right
import math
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
                     scan_options=None,include_view_scores=False):
    """Run Studio + broad independent scan, with optional local schema-3, schema-5 or ensemble filter.

    Segments are explicit (base_address, immutable bytes). Both recognizers
    run without definitions. An optional diagnostic Studio-only dense image
    fills unmapped gaps with FF, capped at 32 MiB. The independent search
    and features always use original segments. All emitted typed keys are
    mapped back to supplied bytes; gap and strided records are audited.
    No private data or model is written or sent anywhere. No automatic
    fallback. The caller controls the trusted local engine installation.
    """
    from .studio_backend import recognize
    if not math.isfinite(threshold) or not 0<=threshold<=1:
        raise ValueError("invalid rank threshold")
    if type(include_view_scores) is not bool:raise ValueError('invalid view-score flag')
    if model is not None and model.get("schema_version") not in (3,5,8):
        raise ValueError("schema-3, schema-5 or schema-8 hybrid model required")
    if include_view_scores and (model is None or model.get('schema_version')!=8):raise ValueError('view scores require ensemble model')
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
    for base,data in studio_segments:
        out=recognize(data,use_definitions=False)
        if out.get("firmware_sha256")!=sha256(data).hexdigest():
            raise ValueError("Studio image mismatch")
        studio_reports.append({"base_address":base,"diagnostics":out["diagnostics"],"candidate_count":len(out["candidates"])})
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
    accepted=[];rejected=[];unscored=[];reports=[]
    opts={"profiles":broad_profiles(),"allow_constant":True,"allow_repeated":True,"allow_descending":True}
    opts.update(scan_options or {})
    for (base,raw),studio in zip(original,studio_by_segment):
        inline,diag=scan_inline_keys(raw,**opts)
        if diag["truncated"] and model is not None:
            raise ValueError("hybrid ranker requires complete inline population")
        keys,x,unsupported=hybrid_population(raw,inline,studio,extract_features=model is not None)
        views=spread=None
        if model is not None and model.get('schema_version')==8:
            from .hybrid_ensemble import ensemble_features,score_hybrid_ensemble
            x=ensemble_features(raw,keys,x)
            scores,views,spread=score_hybrid_ensemble(x,model)
        else:
            if model is not None and model.get('schema_version')==5:
                from .axis_context import axis_context_features
                x=np.column_stack((x,axis_context_features(raw,keys)))
            scores=score_features(x,model) if model is not None else [None]*len(keys)
        def row(k,score):
            at,ny,nx,kind,bo=k
            return {"address":base+at,"shape":[ny,nx],"datatype":kind,"byte_order":bo,
                    "sources":(["inline"] if k in inline else [])+(["studio"] if k in studio else []),
                    "rank_score":None if score is None else float(score),"studio_observations":studio.get(k,[]),
                    "verified_function":False}
        for i,(k,s) in enumerate(zip(keys,scores)):
            item=row(k,s)
            if include_view_scores:
                item.update(view_scores=views[i].tolist(),rank_disagreement=float(spread[i]))
            (accepted if s is None or s>=threshold else rejected).append(item)
        unscored.extend(row(k,None) for k in unsupported)
        reports.append({"base_address":base,"inline_candidates":len(inline),"studio_packed_candidates":len(studio),
                        "union_candidates":len(keys)+len(unsupported),"scan":diag})
    return {"schema_version":1,"backend":"studio_and_independent_hybrid","independent_core":False,
            "address_kind":"mapped_addresses","image_sha256":mapped_digest(original),
            "filled_gap_bytes":filled,"bundled_definitions_enabled":False,
            "candidates":accepted,"rejected":rejected,"unscored":unscored,"excluded_studio_observations":audit,
            "threshold":threshold if model is not None else None,"ranker_used":model is not None,
            "ranking_schema":model.get("schema_version") if model is not None else None,
            "studio_reports":studio_reports,"segment_reports":reports,
            "raw_union_count":len(accepted)+len(rejected)+len(unscored),
            "inline_truncated":any(r["scan"]["truncated"] for r in reports),
            "studio_exhaustive":None,"verified_function":False}
