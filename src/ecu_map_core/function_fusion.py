"""Auditable naming fusion; reference evidence never changes blind detection."""
from collections import defaultdict,Counter
from bisect import bisect_right
import math
from .context_transfer import _segments,mapped_digest,_WIDTH
from .context_namer import build_naming_context,_key,_axis_key,_arrays,_vector,_margin
from .context_namer import _predict as predict_graph
from .function_namer import _model_arrays,function_features
from .function_namer import _predict as predict_surface

_REFERENCE_BACKENDS={"combined_reference_library","landmark_reference_alignment",
                     "similar_reference_records","adaptive_reference_records","knowledge_axis_anchors","neighborhood_reference_transfer","multi_source_reference_consensus"}


def _reference_index(documents,digest,src,max_rows):
    """Keep ambiguous rows too; never turn reference alternatives into votes."""
    index=defaultdict(list);count=0;bases=[a for a,_ in src]
    for i,doc in enumerate(documents):
        if i>=32:raise ValueError("reference document limit")
        if doc.get("backend") not in _REFERENCE_BACKENDS or doc.get("address_kind")!="mapped_addresses" or doc.get("image_sha256")!=digest or doc.get("truncated") is not False:
            raise ValueError("incompatible or incomplete reference result")
        for bucket in ("candidates","ambiguous"):
            rows=doc.get(bucket,[])
            if not isinstance(rows,list):raise ValueError("invalid reference rows")
            for j,r in enumerate(rows):
                count+=1
                if count>max_rows:raise ValueError("reference row budget")
                key=_key(r);at,shape,kind,bo=key
                if type(at) is not int or len(shape)!=2 or any(type(n) is not int or not 1<=n<=1024 for n in shape) or kind not in _WIDTH or bo not in ("little","big","not_applicable") or (bo=="not_applicable")!=(_WIDTH[kind]==1):
                    raise ValueError("invalid reference key")
                seg=bisect_right(bases,at)-1
                if seg<0 or at+math.prod(shape)*_WIDTH[kind]>bases[seg]+len(src[seg][1]):
                    raise ValueError("reference payload outside image")
                names=r.get("name_alternatives")
                name=r.get("name")
                if not isinstance(names,list) or not 1<=len(names)<=256 or any(not isinstance(n,str) or not n.strip() or len(n)>256 for n in names) or (name is not None and (not isinstance(name,str) or set(names)!={name})):
                    raise ValueError("invalid reference name evidence")
                axes=r.get("axes",[])
                if not isinstance(axes,list) or len(axes)>2:raise ValueError("invalid reference axes")
                # Only exact, located, typed axis identities can corroborate
                # a name. Unknown/partial layouts stay in the audit.
                axis_keys=[]
                for axis in axes:
                    try:ak=_axis_key(axis)
                    except (KeyError,TypeError):raise ValueError("invalid reference axis")
                    axis_keys.append(ak)
                index[key].append(dict(document_index=i,row_index=j,backend=doc["backend"],
                                       bucket=bucket,name=name,name_alternatives=sorted(set(names)),
                                       axes=axis_keys,axis_conflict=bool(r.get("axis_conflict"))))
    return index


def _blind(surface,context):
    s=surface.get("name_hypothesis");c=context.get("name_hypothesis")
    if context.get("status")=="conflicting_views" or (s is not None and c is not None and s!=c):
        return None,"conflicting_learned_views"
    if c is not None:return c,"learned_agreement" if s==c else "context_supported"
    if s is not None:return None,"surface_only_unconfirmed"
    return None,"unknown_or_ambiguous"


def _decide(surface,context,references,axes):
    blind,blind_status=_blind(surface,context)
    s=surface.get("name_hypothesis");c=context.get("name_hypothesis")
    final=blind;status=blind_status
    named=set();alternatives=set();axis_conflict=False;ambiguous=False
    actual=tuple(_axis_key(a) for a in axes)
    evidence=[]
    for r in references:
        alternative=set(r["name_alternatives"]);alternatives.update(alternative)
        exact=tuple(r["axes"])==actual and bool(actual)
        located_mismatch=bool(r["axes"]) and len(r["axes"])==len(actual) and any(
            a[0] is not None and a!=b for a,b in zip(r["axes"],actual))
        axis_conflict|=r["axis_conflict"] or located_mismatch
        ambiguous|=r["bucket"]=="ambiguous"
        eligible=exact and not r["axis_conflict"] and r["bucket"]=="candidates" and r["name"] is not None
        if eligible:named.add(r["name"])
        evidence.append(dict(r,axis_match=exact,eligible_support=eligible))
    learned=s or c
    conflict=len(alternatives)>1 or (learned is not None and bool(alternatives-{learned}))
    if blind_status=="conflicting_learned_views":
        status=blind_status;final=None
    elif axis_conflict or conflict or ambiguous:
        status="conflicting_reference_evidence" if conflict or axis_conflict else "ambiguous_reference_location"
        final=None
    elif blind is not None and named=={blind}:
        status="reference_corroborated"
    elif blind is None and blind_status=="surface_only_unconfirmed" and named=={s}:
        final=s;status="surface_reference_agreement"
    # No standalone reference-only rescue. An unfamiliar shape/context is
    # not promoted solely because a related record matches its bytes.
    return dict(name_hypothesis=final,blind_name_hypothesis=blind,blind_status=blind_status,
                status=status,reference_assisted=status in ("reference_corroborated","surface_reference_agreement",
                           "conflicting_reference_evidence","ambiguous_reference_location"),
                reference_evidence=evidence,verified_function=False,verified_axes=False)


def recognize_function_names(segments,result,surface_model,context_model,*,code=None,references=(),
                             min_margin=.15,max_candidates=10000,max_cells=10000000,max_reference_rows=100000):
    """Combine two learned views and optional reviewed reference outputs.

    Both models must use the same label vocabulary. Build the graph once
    from the existing discovery population. No accepted/rejected discovery
    status, original name, or candidate layout is rewritten. Reference-only
    records outside that population are reported, not silently added.
    """
    _margin(min_margin)
    if type(max_reference_rows) is not int or not 1<=max_reference_rows<=100000:
        raise ValueError("reference row budget")
    sa=_model_arrays(surface_model);ca=_arrays(context_model)
    if set(sa[0])!=set(ca[0]):raise ValueError("naming model vocabulary mismatch")
    src=_segments(segments);graph=build_naming_context(src,result,code=code,max_candidates=max_candidates,max_cells=max_cells)
    digest=graph["image_sha256"];index=_reference_index(references,digest,src,max_reference_rows)
    rows=[];seen=set()
    for r in graph["rows"]:
        key=_key(r);seen.add(key);ref=index.get(key,[])
        if r["context"] is None:
            decision=dict(name_hypothesis=None,blind_name_hypothesis=None,blind_status="unscored_layout",
                          status="unscored_layout",reference_assisted=False,reference_evidence=ref,
                          verified_function=False,verified_axes=False)
            surface=context=dict(name_hypothesis=None,status="unscored_layout",verified_function=False)
        else:
            surface=predict_surface(function_features(r["example"]),sa,min_margin)
            context=predict_graph(_vector(r),ca,min_margin)
            decision=_decide(surface,context,ref,r["axes"])
        rows.append(dict({k:v for k,v in r.items() if k not in ("example","axes")},
                         surface=surface,context_prediction=context,**decision))
    return dict(schema_version=1,backend="fused_function_names",address_kind="mapped_addresses",
                image_sha256=digest,annotations=rows,status_counts=dict(Counter(r["status"] for r in rows)),
                blind_named_count=sum(r["blind_name_hypothesis"] is not None for r in rows),
                named_count=sum(r["name_hypothesis"] is not None for r in rows),
                reference_only_keys=len(set(index)-seen),verified_function=False,verified_axes=False)


def evaluate_fused_inventory(result,definitions,*,complete_reference=False,max_rows=100000):
    """Compare all naming views to reviewed exact typed reference keys.

    This evaluates agreement, not function verification. A partial reference
    must never be treated as an exhaustive list of nonmatches. Caller attests
    completeness only for the measured typed-key population.
    """
    if result.get("backend")!="fused_function_names" or result.get("address_kind")!="mapped_addresses" or definitions.get("address_kind")!="mapped_addresses" or not result.get("image_sha256") or result["image_sha256"]!=definitions.get("image_sha256"):
        raise ValueError("evaluation image mismatch")
    if type(complete_reference) is not bool or type(max_rows) is not int or not 1<=max_rows<=100000:
        raise ValueError("invalid evaluation limits")
    refs=definitions.get("candidates");annotations=result.get("annotations")
    if not isinstance(refs,list) or not isinstance(annotations,list) or len(refs)>max_rows or len(annotations)>max_rows:
        raise ValueError("evaluation row budget")
    def key(r):
        at,shape,kind,bo=_key(r)
        if type(at) is not int or at<0 or len(shape)!=2 or any(type(n) is not int or not 1<=n<=1024 for n in shape) or kind not in _WIDTH or bo not in ("little","big","not_applicable") or (_WIDTH[kind]==1)!=(bo=="not_applicable"):
            raise ValueError("invalid evaluation key")
        return at,shape,kind,bo
    names=defaultdict(set);unreviewed=set()
    for r in refs:
        k=key(r);name=r.get("name")
        if r.get("reviewed") is not True or r.get("packed") is not True or not isinstance(name,str) or not name.strip() or len(name)>256:
            unreviewed.add(k);continue
        names[k].add(name)
    conflicts={k for k,v in names.items() if len(v)!=1}
    excluded=conflicts|unreviewed
    if complete_reference and excluded:
        raise ValueError("complete reference contains unreviewed or conflicting records")
    truth={k:next(iter(v)) for k,v in names.items() if k not in excluded}
    predictions={}
    for r in annotations:
        k=key(r)
        if k in predictions:raise ValueError("duplicate evaluated key")
        preds={"surface":r["surface"].get("name_hypothesis"),
               "context":r["context_prediction"].get("name_hypothesis"),
               "blind_fusion":r.get("blind_name_hypothesis"),
               "final_fusion":r.get("name_hypothesis")}
        if any(n is not None and (not isinstance(n,str) or not n.strip() or len(n)>256) for n in preds.values()):
            raise ValueError("invalid predicted name")
        predictions[k]=preds
    matched=set(truth)&predictions.keys()
    metrics={}
    for method in ("surface","context","blind_fusion","final_fusion"):
        correct=sum(predictions[k][method]==truth[k] for k in matched)
        accepted=sum(predictions[k][method] is not None for k in matched)
        other=sum(p[method] is not None for k,p in predictions.items() if k not in truth)
        metrics[method]=dict(correct=correct,wrong=accepted-correct,abstained=len(matched)-accepted,
                             named_reviewed=accepted,named_unreviewed=other,
                             named_outside_complete_reference=other if complete_reference else None,
                             name_agreement=correct/accepted if accepted else None,
                             reviewed_name_recall=correct/len(truth) if truth else None)
    return dict(schema_version=1,backend="function_naming_evaluation",
                image_sha256=result["image_sha256"],complete_reference=complete_reference,
                reviewed_keys=len(truth),matched_keys=len(matched),missing_reviewed_keys=len(truth)-len(matched),
                candidate_keys=len(predictions),conflicting_reference_keys=len(conflicts),
                unreviewed_reference_keys=len(unreviewed),metrics=metrics,verified_function=False)
