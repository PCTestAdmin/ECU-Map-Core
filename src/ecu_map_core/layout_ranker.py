"""Local ranking for reviewed-layout discovery populations.

Separate narrow and expanded populations require separate training views.
No source catalog, model, reference labels or firmware are shipped.
"""
from collections import defaultdict
import numpy as np
from .context_transfer import _segments,mapped_digest
from .staged_selection import _population,layout_population_features,rank_staged_candidates
from .ranking import candidate_features,score_features
from .hybrid_precision import _truth

FEATURE_COUNT=52
SCHEMA=10


def _population_view(segments,result,max_rows):
    if type(max_rows) is not int or not 1<=max_rows<=1000000:
        raise ValueError("invalid layout feature row limit")
    if (result.get("backend")!="reviewed_layout_discovery" or
            result.get("reference_assisted") is not True or
            result.get("diagnostics",{}).get("truncated") is not False):
        raise ValueError("complete layout discovery population required")
    src=_segments(segments);pop=_population(src,result,max_rows)
    by=defaultdict(list);x=np.empty((len(pop),FEATURE_COUNT),np.float32)
    for i,(k,j,_,_,_) in enumerate(pop):
        at,shape,t,b=k
        local=(at-src[j][0],*shape,t,b)
        by[j].append((i,local))
    for j,items in by.items():
        local_index={k:i for i,k in items}
        keys,features=candidate_features(src[j][1],list(local_index))
        x[[local_index[k] for k in keys],:38]=features
    context=layout_population_features(src,result,max_rows=max_rows)
    x[:,38:]=context["features"]
    return src,[r[0] for r in pop],x


def layout_rank_features(segments,result,*,max_rows=200000):
    """52 numeric features, aligned with the complete original candidate list.

    Payload statistics and layout competition context are computed separately
    per mapped segment. No absolute address, name or reference label is
    included. Do not mix with other feature schemas or filtered populations.
    """
    src,keys,x=_population_view(segments,result,max_rows)
    return dict(schema_version=SCHEMA,backend="layout_rank_features",
                image_sha256=mapped_digest(src),keys=keys,features=x,
                verified_function=False)


def prepare_layout_training(segments,result,definitions,*,max_rows=200000):
    """Match exact typed keys against reviewed, digest-bound source records."""
    src,keys,x=_population_view(segments,result,max_rows)
    truth=_truth(src,definitions)
    y=np.asarray([k in truth for k in keys],dtype=bool)
    return dict(schema_version=SCHEMA,features=x,labels=y,keys=keys,
                matches=int(y.sum()),unconfirmed=int((~y).sum()),
                reference_keys=len(truth),verified_function=False)


def fit_layout_ranker(folds,*,stage,max_rows=500000,initial_nonmatches=100000,stratum_limit=80000):
    """Train one portable numeric model on reviewed local source populations.

    Folds contain segments, result, definitions and caller-attested group.
    Caller selects narrow/expanded stage and retains disjoint evaluation
    groups. The group label is not a feature and is not stored in the model.
    Nonmatches are not proven nonmaps. No serialization or I/O is performed.
    """
    if stage not in ("narrow","expanded") or type(max_rows) is not int or not 1<=max_rows<=1000000:
        raise ValueError("invalid layout training options")
    folds=list(folds)
    if not 1<=len(folds)<=16:raise ValueError("invalid layout fold count")
    seen=set();groups=set();xx=[];yy=[];used=0;reports=[]
    for f in folds:
        src=_segments(f["segments"]);digest=mapped_digest(src);g=f["group"]
        if not isinstance(g,str) or not g.strip() or digest in seen:
            raise ValueError("invalid or duplicate training image")
        seen.add(digest);groups.add(g)
        if used>=max_rows:raise ValueError("layout training row budget exceeded")
        p=prepare_layout_training(src,f["result"],f["definitions"],max_rows=max_rows-used)
        used+=len(p["labels"]);xx.append(p["features"]);yy.append(p["labels"])
        reports.append(dict(rows=len(p["labels"]),matches=p["matches"],unconfirmed=p["unconfirmed"]))
    from .axis_ranker import _fit_view
    model=_fit_view(np.concatenate(xx),np.concatenate(yy),feature_count=FEATURE_COUNT,schema=SCHEMA,
                    initial_nonmatches=initial_nonmatches,stratum_limit=stratum_limit)
    return dict(model,backend="local_layout_ranker",stage=stage,
                training_summary=dict(rows=used,groups=len(groups),folds=reports),
                verified_function=False)


def score_layout_candidates(segments,result,model,*,stage,max_rows=200000):
    """Portable NumPy-only inference with explicit stage and schema checks."""
    if (not isinstance(model,dict) or model.get("backend")!="local_layout_ranker" or
            model.get("schema_version")!=SCHEMA or model.get("feature_count")!=FEATURE_COUNT or
            stage not in ("narrow","expanded") or model.get("stage")!=stage):
        raise ValueError("layout ranker schema/stage mismatch")
    _,keys,x=_population_view(segments,result,max_rows)
    return dict(schema_version=SCHEMA,keys=keys,scores=score_features(x,model),
                verified_function=False)


def recognize_ranked_layouts(segments,catalog,narrow_model,expanded_model,*,
                             axis_sizes=None,structural_variants=False,
                             scan_options=None,expansion_options=None,selection_options=None):
    """Scan both layout populations, score locally and select a bounded queue.

    Models must be trained on corresponding full populations and independent
    reviewed source groups. This is reference-assisted ranking, not verified
    recognition. The original population documents remain available for audit.
    """
    from .layout_catalog import scan_layout_catalog,expand_layout_catalog
    src=_segments(segments)
    if not isinstance(narrow_model,dict) or narrow_model.get("stage")!="narrow" or not isinstance(expanded_model,dict) or expanded_model.get("stage")!="expanded":
        raise ValueError("separate narrow/expanded models required")
    scan=dict(scan_options or {});expand=dict(expansion_options or {})
    select=dict(selection_options or {})
    max_rows=select.get("max_rows",200000)
    if type(max_rows) is not int or not 1<=max_rows<=1000000:raise ValueError("invalid selection row limit")
    # Keep scanner and ranking row limits consistent.
    scan.setdefault("max_candidates",max_rows)
    broad_catalog=expand_layout_catalog(catalog,axis_sizes=axis_sizes,
                                        structural_variants=structural_variants,**expand)
    narrow=scan_layout_catalog(src,catalog,**scan)
    broad=scan_layout_catalog(src,broad_catalog,**scan)
    ns=score_layout_candidates(src,narrow,narrow_model,stage="narrow",max_rows=max_rows)
    bs=score_layout_candidates(src,broad,expanded_model,stage="expanded",max_rows=max_rows)
    if not set(ns["keys"])<=set(bs["keys"]):
        raise ValueError("expanded population does not contain original keys")
    result=rank_staged_candidates(src,narrow,broad,ns["scores"],bs["scores"],**select)
    return dict(result,backend="ranked_layout_discovery",reference_assisted=True,
                narrow_population=narrow,expanded_population=broad,
                narrow_scores=ns["scores"].tolist(),expanded_scores=bs["scores"].tolist(),
                verified_function=False)
