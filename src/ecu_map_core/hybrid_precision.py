"""Precision-first hybrid selection and local, group-separated calibration.

Reference agreement is not a calibrated probability or verified non-map label.
No firmware, definition, trained model or fitted policy is bundled.
"""
import hashlib
import json
import math
import numpy as np
from .context_transfer import _segments,mapped_digest,_WIDTH as W
from .staged_selection import _Coverage
from .ranking import _DT,_matrix
from .precision_competition import conflict_options,competing_layouts,strongest_rivals

FEATURE_COUNT=70


def _digest(obj):
    return hashlib.sha256(json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False).encode()).hexdigest()


def precision_features(data,keys,base):
    """60 hybrid/axis features + ten ramp, counter and boundary features.

    A real calibration can be constant, affine or monotone: these are
    numeric evidence, never unconditional rejection criteria.
    """
    base=_matrix(base,60)
    if len(keys)!=len(base):raise ValueError("unaligned precision features")
    out=np.zeros((len(keys),10),dtype=np.float32);groups={}
    for i,(at,ny,nx,t,b) in enumerate(keys):
        groups.setdefault((ny,nx,t,b),[]).append((i,at))
    for (ny,nx,t,b),items in groups.items():
        w=W[t];n=ny*nx;dt=np.dtype((">" if b=="big" else "<")+_DT[t])
        v=np.ndarray((len(data)-w+1,),dtype=dt,buffer=data,strides=(1,))
        for start in range(0,len(items),max(1,65536//n)):
            ix,at=np.asarray(items[start:start+max(1,65536//n)],dtype=np.int64).T
            x=v[at[:,None]+np.arange(n)*w].astype(np.float64)
            if not np.isfinite(x).all():raise ValueError("nonfinite precision values")
            d=np.diff(x,axis=1);span=np.ptp(x,axis=1);scale=np.maximum(span,1e-30)
            mean=d.mean(1)
            affine=np.max(np.abs(d-mean[:,None]),axis=1)/scale
            # Integer counters can wrap, or repeat a regular stride.
            if t!="float32":
                mod=float(2**(8*w));dm=np.mod(d,mod)
                counter=(dm==dm[:,:1]).mean(1)
            else:counter=np.zeros(len(ix))
            regular=(d==d[:,:1]).mean(1)
            flat=span==0
            periodic=np.zeros(len(ix))
            for lag in (2,3,4,8):
                if n>lag:periodic=np.maximum(periodic,(x[:,lag:]==x[:,:-lag]).mean(1))
            pre=np.zeros(len(ix));post=np.zeros(len(ix))
            ip=np.flatnonzero(at>=w);ia=np.flatnonzero(at+n*w<=len(data)-w)
            with np.errstate(invalid="ignore",over="ignore"):
                pre[ip]=(np.isfinite(v[at[ip]-w]) & ((x[ip,0]-v[at[ip]-w])==d[ip,0]))
                post[ia]=(np.isfinite(v[at[ia]+n*w]) & ((v[at[ia]+n*w]-x[ia,-1])==d[ia,-1]))
            curv=np.abs(np.diff(d,axis=1)).mean(1)/scale if n>2 else np.zeros(len(ix))
            mat=x.reshape(-1,ny,nx)
            row_repeat=(mat[:,1:,:]==mat[:,:-1,:]).mean((1,2)) if ny>1 else np.zeros(len(ix))
            out[ix]=np.column_stack((affine,regular,counter,flat,periodic,pre,post,
                                     curv,row_repeat,(d==0).mean(1)))
    return np.column_stack((base,out)).astype(np.float32)


def precision_population(data,inline_keys,studio_keys):
    """Build the exact schema-9 feature matrix used by hybrid inference."""
    from .hybrid import hybrid_population
    from .axis_context import axis_context_features
    keys,x,unsupported=hybrid_population(data,inline_keys,studio_keys)
    base=np.column_stack((x,axis_context_features(data,keys)))
    return keys,precision_features(data,keys,base),unsupported


def fit_precision_ranker(x,y,**options):
    """Local schema-9 model with training-only hard-nonmatch stratification."""
    from .axis_ranker import _fit_view
    return _fit_view(x,y,feature_count=FEATURE_COUNT,schema=9,**options)


def _key(r):
    return r["address"],tuple(r["shape"]),r["datatype"],r["byte_order"]


def _validated(segments,result):
    src=_segments(segments)
    if result.get("backend")!="studio_and_independent_hybrid" or result.get("address_kind")!="mapped_addresses" or result.get("image_sha256")!=mapped_digest(src):
        raise ValueError("hybrid image mismatch")
    from .staged_selection import _population
    rows=result.get("candidates")
    if not isinstance(rows,list):raise ValueError("invalid candidate population")
    allrows=rows+result.get("rejected",[])
    if len(allrows)>1000000:raise ValueError("precision population limit")
    population=_population(src,dict(result,candidates=allrows),1000000)
    return src,allrows,population


def _limits(ratio,overlap):
    if any(type(v) not in (float,int) or not math.isfinite(v) for v in (ratio,overlap)) or not 0<=ratio<=1 or not 0<=overlap<=1:
        raise ValueError("invalid precision limits")


def _choose(segments,result,cut,ratio,overlap,*,prepared=None,competition=None):
    """Retain baseline and abstain on ambiguous novel interpretations."""
    from collections import defaultdict
    _limits(ratio,overlap)
    src,rows,pop=_validated(segments,result) if prepared is None else prepared
    covered=defaultdict(_Coverage);baseline=[];novel=[]
    for i,(r,(_,seg,_,end,_)) in enumerate(zip(rows,pop)):
        sources=r.get("sources")
        if not isinstance(sources,list) or not sources or len(set(sources))!=len(sources) or set(sources)-{"studio","inline"}:
            raise ValueError("invalid candidate sources")
        s=r.get("rank_score")
        if s is not None and (type(s) not in (int,float) or not math.isfinite(s) or not 0<=s<=1):
            raise ValueError("invalid rank score")
        if "studio" in sources:
            baseline.append(i);covered[seg].add(r["address"],end)
        elif s is not None:novel.append(i)
    viable=[i for i in novel if covered[pop[i][1]].fraction(rows[i]["address"],pop[i][3])<=overlap]
    veto=set();checks=0;exhausted=False
    if competition is not None and cut is not None:
        cut=max(cut,competition["minimum_score"])
        veto,checks,exhausted=competing_layouts(rows,pop,viable,competition)
    cap=int(len(baseline)*ratio);chosen=[]
    if cut is not None and not exhausted:
        for i in sorted((i for i in viable if i not in veto and rows[i]["rank_score"]>=cut),
                        key=lambda i:(-rows[i]["rank_score"],_key(rows[i]))):
            if len(chosen)>=cap:break
            _,seg,_,end,_=pop[i];at=rows[i]["address"]
            if covered[seg].fraction(at,end)>overlap:continue
            chosen.append(i);covered[seg].add(at,end)
    return rows,baseline,chosen,dict(veto=veto,checks=checks,exhausted=exhausted)


def _population_signature(src,rows):
    """Label-free diagnostics; not a test of statistical independence."""
    mib=sum(len(raw) for _,raw in src)/1048576
    novel=[r["rank_score"] for r in rows if "studio" not in r["sources"] and r.get("rank_score") is not None]
    baseline=sum("studio" in r["sources"] for r in rows)
    return dict(novel_per_mib=len(novel)/mib,studio_per_mib=baseline/mib,
                novel_score_q50=float(np.quantile(novel,.5)) if novel else 0.,
                novel_score_q90=float(np.quantile(novel,.9)) if novel else 0.,
                novel_score_q99=float(np.quantile(novel,.99)) if novel else 0.)


def _shift_ranges(signatures,tolerance):
    out={}
    for k in signatures[0]:
        lo=min(s[k] for s in signatures);hi=max(s[k] for s in signatures)
        if k.endswith("_per_mib"):
            out[k]=[max(0.,lo*(1-tolerance)),hi*(1+tolerance)]
        else:
            out[k]=[max(0.,lo-tolerance),min(1.,hi+tolerance)]
    return out


def _shift(signature,ranges):
    return [k for k,(lo,hi) in ranges.items() if not lo<=signature[k]<=hi]


def _truth(segments,definitions):
    src=_segments(segments)
    if definitions.get("address_kind")!="mapped_addresses" or definitions.get("image_sha256")!=mapped_digest(src):
        raise ValueError("reference image mismatch")
    rows=definitions.get("candidates")
    if not isinstance(rows,list) or len(rows)>100000:raise ValueError("reference row limit")
    from .staged_selection import _population
    # Distinct exact keys; unreviewed and nonpacked records are excluded.
    reviewed={}
    for r in rows:
        if r.get("reviewed") is True and r.get("packed") is True:reviewed[_key(r)]=r
    if not reviewed:raise ValueError("no reviewed packed reference keys")
    _population(src,dict(definitions,candidates=list(reviewed.values())),100000)
    return set(reviewed)


def calibrate_hybrid_precision(folds,model,*,training_groups,target_agreement=.80,
                               min_additions=10,max_novel_ratio=.25,max_overlap=.25,shift_tolerance=.25,
                               minimum_score=.5,min_score_margin=.05,competing_overlap=.5,
                               max_conflict_checks=2000000):
    """Fit a conservative addition rule on distinct caller-attested groups.

    Folds contain segments, ranked (selection='ranked', threshold=0),
    definitions (reviewed), and group. The same selection rule is used
    during calibration and inference. Each fold must meet the requested
    *novel* reference-agreement target and minimum support. Otherwise no
    additional candidates are enabled. Training lineage is caller-attested.
    """
    _limits(max_novel_ratio,max_overlap)
    competition=conflict_options(minimum_score,min_score_margin,competing_overlap,max_conflict_checks)
    if type(target_agreement) not in (int,float) or not math.isfinite(target_agreement) or not 0<target_agreement<=1 or type(min_additions) is not int or not 1<=min_additions<=100000:
        raise ValueError("invalid calibration targets")
    if type(shift_tolerance) not in (int,float) or not math.isfinite(shift_tolerance) or not 0<=shift_tolerance<=.5:
        raise ValueError('invalid population shift tolerance')
    if isinstance(training_groups,str):raise ValueError("training groups must be a collection")
    train=set(training_groups)
    if not train or any(not isinstance(g,str) or not g.strip() for g in train):raise ValueError("training groups required")
    model_sha=_digest(model);groups=set();images=set();signature=None;prepared=[];signatures=[];targets=[];competition_reports=[]
    for f in folds:
        if len(prepared)>=16:raise ValueError("calibration fold limit")
        g=f["group"];segments=f["segments"];r=f["ranked"];truth=_truth(segments,f["definitions"])
        if not isinstance(g,str) or not g.strip() or g in train or g in groups or r["image_sha256"] in images:
            raise ValueError("calibration groups/images must be distinct from training and each other")
        if r.get("selection_mode")!="ranked" or r.get("threshold")!=0 or r.get("inline_scan_performed") is not True or r.get("inline_truncated") is not False or r.get("model_sha256")!=model_sha or not isinstance(r.get("scan_signature"),str):
            raise ValueError("complete scored calibration population required")
        if signature is None:signature=r["scan_signature"]
        if signature!=r["scan_signature"]:raise ValueError("inconsistent scan configuration")
        groups.add(g);images.add(r["image_sha256"])
        population=_validated(segments,r)
        if r.get("rejected") or any(v.get("rank_score") is None for v in population[1]):
            raise ValueError("complete scored calibration population required")
        rows,base,novel,diag=_choose(segments,r,minimum_score,max_novel_ratio,max_overlap,
                                    prepared=population,competition=competition)
        signatures.append(_population_signature(population[0],rows))
        prepared.append([(rows[i]["rank_score"],_key(rows[i]) in truth) for i in novel])
        baseline_agreement=sum(_key(rows[i]) in truth for i in base)/len(base) if base else 1.
        targets.append(max(target_agreement,baseline_agreement))
        competition_reports.append(dict(vetoed=len(diag["veto"]),checks=diag["checks"],exhausted=diag["exhausted"]))
    if len(prepared)<2:raise ValueError("at least two calibration groups required")
    best=None
    for cut in np.linspace(minimum_score,1,101):
        measures=[]
        for items in prepared:
            chosen=[match for score,match in items if score>=cut]
            measures.append((sum(chosen),len(chosen)))
        if all(n>=min_additions and p/n>=goal for (p,n),goal in zip(measures,targets)):
            score=(sum(p for p,n in measures),-sum(n for p,n in measures),float(cut))
            if best is None or score>best[0]:best=(score,measures)
    return dict(schema_version=2,backend="calibrated_hybrid_precision",model_sha256=model_sha,
                scan_signature=signature,threshold=best[0][2] if best else None,
                max_novel_ratio=max_novel_ratio,max_overlap=max_overlap,
                target_agreement=target_agreement,min_additions=min_additions,
                calibration_groups=len(prepared),calibration_counts=best[1] if best else [],
                calibration_targets=targets,competition=competition,competition_reports=competition_reports,
                population_ranges=_shift_ranges(signatures,shift_tolerance),shift_tolerance=shift_tolerance,
                enabled=best is not None,verified_function=False)


def validate_policy(policy,model,signature):
    if not isinstance(policy,dict) or policy.get("schema_version")!=2 or policy.get("backend")!="calibrated_hybrid_precision" or policy.get("model_sha256")!=_digest(model) or policy.get("scan_signature")!=signature or type(policy.get("enabled")) is not bool:
        raise ValueError("incompatible precision policy")
    _limits(policy.get("max_novel_ratio"),policy.get("max_overlap"))
    opts=policy.get("competition")
    if not isinstance(opts,dict) or set(opts)!={"minimum_score","min_score_margin","competing_overlap","max_conflict_checks"}:
        raise ValueError("missing competition options; recalibrate policy")
    conflict_options(opts["minimum_score"],opts["min_score_margin"],opts["competing_overlap"],opts["max_conflict_checks"])
    cut=policy.get("threshold")
    if policy["enabled"]!=(cut is not None) or (cut is not None and (type(cut) not in (int,float) or not math.isfinite(cut) or not 0<=cut<=1)):
        raise ValueError("invalid precision policy threshold")
    ranges=policy.get("population_ranges")
    expected={"novel_per_mib","studio_per_mib","novel_score_q50","novel_score_q90","novel_score_q99"}
    if not isinstance(ranges,dict) or set(ranges)!=expected or any(
        not isinstance(v,list) or len(v)!=2 or any(type(x) not in (int,float) or not math.isfinite(x) or x<0 for x in v) or v[0]>v[1] for v in ranges.values()):
        raise ValueError("invalid calibration population ranges")
    return cut


def select_precision(segments,result,policy):
    population=_validated(segments,result)
    signature=_population_signature(population[0],population[1])
    shift=_shift(signature,policy["population_ranges"])
    cut=None if shift else policy["threshold"]
    rows,base,novel,diag=_choose(segments,result,cut,policy["max_novel_ratio"],policy["max_overlap"],
                                prepared=population,competition=policy["competition"])
    if diag["exhausted"]:shift.append("competition_budget")
    baseline=set(base);chosen=baseline|set(novel)
    accepted=[dict(rows[i],selection_reason="studio_baseline" if i in baseline else "calibrated_novel") for i in sorted(chosen)]
    rejected=[dict(r,selection_reason="population_shift" if shift else "competing_layout" if i in diag["veto"] else "not_promoted") for i,r in enumerate(rows) if i not in chosen]
    return accepted,rejected,len(base),len(novel),shift


def evaluate_hybrid_precision(segments,result,definitions,*,complete_reference=False):
    """Compare supported Studio baseline, observed union and selected exact keys.

    Unknown/unreviewed records are not automatically false positives. A
    caller asserting completeness accepts responsibility for that assertion.
    """
    if type(complete_reference) is not bool:raise ValueError("invalid completeness flag")
    _,rows,_=_validated(segments,result);truth=_truth(segments,definitions)
    if complete_reference and any(r.get("reviewed") is not True or r.get("packed") is not True for r in definitions["candidates"]):
        raise ValueError("complete reference contains unreviewed or unsupported rows")
    def metrics(keys):
        p=len(keys&truth);n=len(keys)
        return dict(matches=p,candidates=n,reference_agreement=p/n if n else None,
                    reference_recall=p/len(truth),unconfirmed=n-p,
                    precision=p/n if complete_reference and n else None)
    baseline={_key(r) for r in rows if "studio" in r["sources"]}
    selected={_key(r) for r in result["candidates"]}
    return dict(reference_keys=len(truth),complete_reference=complete_reference,
                studio_packed_supported=metrics(baseline),novel_selected=metrics(selected-baseline),
                baseline_removed=len(baseline-selected),
                net_reference_gain=len(selected&truth)-len(baseline&truth),
                observed_union=metrics({_key(r) for r in rows}) if result.get("inline_scan_performed") is True and result.get("inline_truncated") is False else None,
                selected=metrics({_key(r) for r in result["candidates"]}),
                unsupported_studio_count=len(result.get("unscored",[])),
                timings=result.get("timings_seconds"),verified_function=False)


def prepare_precision_training(segments,raw,definitions,*,max_rows=200000,novel_only=False):
    """Build schema-9 labeled features from complete, digest-bound source data.

    Labels indicate exact reviewed reference agreement, not verified negative
    maps. Returns local data only; callers must retain their lineage split.
    """
    if type(max_rows) is not int or not 1<=max_rows<=1000000 or type(novel_only) is not bool:
        raise ValueError("invalid training row limit or novel_only flag")
    if raw.get("selection_mode")!="raw" or raw.get("inline_scan_performed") is not True or raw.get("inline_truncated") is not False or raw.get("ranker_used") is not False or raw.get("rejected"):
        raise ValueError("complete unranked raw hybrid population required")
    src,rows,pop=_validated(segments,raw);truth=_truth(src,definitions)
    if len(rows)>max_rows:raise ValueError("training row budget exceeded")
    by=[([],[]) for _ in src]
    for r,(k,j,_,_,_) in zip(rows,pop):
        local=(k[0]-src[j][0],*k[1],k[2],k[3])
        if "inline" in r["sources"]:by[j][0].append(local)
        if "studio" in r["sources"]:by[j][1].append(local)
        if not set(r["sources"]) or set(r["sources"])-{"inline","studio"}:raise ValueError("invalid candidate sources")
    matrices=[];labels=[];keys=[]
    for (base,data),(inline,studio) in zip(src,by):
        kk,x,unsupported=precision_population(data,inline,studio)
        if unsupported:raise ValueError("unexpected unsupported training population")
        mapped=[(base+at,(ny,nx),t,b) for at,ny,nx,t,b in kk]
        matrices.append(x);labels.extend(k in truth for k in mapped);keys.extend(mapped)
    if set(keys)!={_key(r) for r in rows}:raise ValueError("training population mismatch")
    y=np.asarray(labels,dtype=bool);x=np.concatenate(matrices,axis=0)
    if novel_only:
        # Context was computed on the complete population, as at inference.
        baseline={_key(r) for r in rows if "studio" in r["sources"]}
        keep=np.asarray([k not in baseline for k in keys],dtype=bool)
        x,y=x[keep],y[keep];keys=[k for k,ok in zip(keys,keep) if ok]
    return dict(feature_names_schema=9,features=x,labels=y,novel_only=novel_only,population_rows=len(rows),
                keys=keys,reference_keys=len(truth),matches=int(y.sum()),
                unconfirmed=int((~y).sum()),verified_function=False)


def fit_hybrid_precision_from_references(training,calibration,*,scan_options=None,
                                         verify_studio_source=True,preserve_address_gaps=False,
                                         max_training_rows=500000,ranker_options=None,policy_options=None):
    """Train and calibrate a private model with explicit disjoint group roles.

    Each entry contains segments, definitions and caller-attested group.
    At least two calibration groups are required. No file writes or network
    requests are performed. The caller must independently verify lineage.
    """
    from .hybrid import recognize_hybrid
    if type(max_training_rows) is not int or not 1<=max_training_rows<=1000000:
        raise ValueError("invalid total training budget")
    tr=list(training);ca=list(calibration)
    if not 1<=len(tr)<=16 or not 2<=len(ca)<=16:raise ValueError("invalid fold count")
    groups=set();seen=set()
    # Check all roles and image identities before training or scoring.
    for f in tr+ca:
        g=f["group"];src=_segments(f["segments"]);digest=mapped_digest(src)
        if not isinstance(g,str) or not g.strip() or digest in seen:raise ValueError("invalid or duplicate training/calibration image")
        seen.add(digest);_truth(src,f["definitions"])
    groups={f["group"] for f in tr}
    cgroups=[f["group"] for f in ca]
    if groups.intersection(cgroups) or len(set(cgroups))!=len(cgroups):raise ValueError("overlapping or duplicate calibration groups")
    opts=dict(scan_options=scan_options,verify_studio_source=verify_studio_source,preserve_address_gaps=preserve_address_gaps)
    x=[];y=[];used=0;reports=[]
    for f in tr:
        if used>=max_training_rows:raise ValueError("training row budget exceeded")
        raw=recognize_hybrid(f["segments"],selection="raw",**opts)
        m=prepare_precision_training(f["segments"],raw,f["definitions"],max_rows=max_training_rows-used,novel_only=True)
        used+=m["population_rows"];x.append(m["features"]);y.append(m["labels"])
        reports.append(dict(rows=len(m["labels"]),population_rows=m["population_rows"],novel_only=True,matches=m["matches"],unconfirmed=m["unconfirmed"]))
    model=fit_precision_ranker(np.concatenate(x),np.concatenate(y),**(ranker_options or {}))
    folds=[]
    for f in ca:
        r=recognize_hybrid(f["segments"],model,selection="ranked",threshold=0,**opts)
        folds.append(dict(f,ranked=r))
    policy=calibrate_hybrid_precision(folds,model,training_groups=groups,**(policy_options or {}))
    return dict(schema_version=1,backend="local_hybrid_precision_training",model=model,policy=policy,
                training_reports=reports,verified_function=False)


def benchmark_hybrid_precision(segments,definitions,*,model=None,policy=None,repeats=3,
                               complete_reference=False,scan_options=None,
                               verify_studio_source=True,preserve_address_gaps=False):
    """Matched same-image wall-time benchmark. No filenames or keys returned."""
    import statistics
    from .hybrid import recognize_hybrid
    if type(repeats) is not int or not 1<=repeats<=10 or (model is None)!=(policy is None):
        raise ValueError("invalid benchmark configuration")
    src=_segments(segments);_truth(src,definitions)
    modes=[("raw",None,None),("studio_baseline",None,None)]
    if model is not None:modes.append(("calibrated_precision",model,policy))
    metrics={};baseline=None;baseline_keys=None
    for name,m,p in modes:
        times=[];signature=None;measurement=None
        for _ in range(repeats):
            r=recognize_hybrid(src,m,selection="raw" if name=="raw" else "precision",
                               precision_policy=p,scan_options=scan_options,
                               verify_studio_source=verify_studio_source,
                               preserve_address_gaps=preserve_address_gaps)
            keys={_key(v) for v in r["candidates"]}
            if signature is None:signature=keys
            if keys!=signature:raise ValueError("nondeterministic benchmark candidate population")
            e=evaluate_hybrid_precision(src,r,definitions,complete_reference=complete_reference)
            observed_baseline={_key(v) for v in r["candidates"]+r["rejected"] if "studio" in v["sources"]}
            if baseline is None:baseline=e["studio_packed_supported"];baseline_keys=observed_baseline
            if e["studio_packed_supported"]!=baseline or observed_baseline!=baseline_keys:
                raise ValueError("Studio baseline changed across benchmark modes")
            times.append(r["timings_seconds"])
            measurement=e
        measurement.pop("timings",None)
        measurement["median_seconds"]={k:statistics.median(t[k] for t in times) for k in times[0]}
        metrics[name]=measurement
    return dict(schema_version=1,scope="supported_packed_typed_keys",repeats=repeats,
                modes=metrics,verified_function=False)


def rank_precision_review(segments,result,*,budget=2000,penalty=4.,minimum_score=.5,
                          min_score_margin=.05,competing_overlap=.5,max_conflict_checks=2000000):
    """Rank unresolved typed hypotheses without changing the selected result.

    For a precision result, review only rejected novel keys; for a ranked
    result, review all novel keys. The strongest rival is computed on the
    full scored novel population, including accepted alternatives. The
    review score is raw minus penalty * max(0, rival - raw + margin).
    It is not a probability, a promotion rule, or verified function.
    """
    import heapq
    if type(budget) is not int or not 1<=budget<=100000 or type(penalty) not in (int,float) or not math.isfinite(penalty) or not 0<=penalty<=8:
        raise ValueError("invalid review budget or penalty")
    options=conflict_options(minimum_score,min_score_margin,competing_overlap,max_conflict_checks)
    mode=result.get("selection_mode")
    if mode not in ("ranked","precision") or result.get("inline_scan_performed") is not True or result.get("inline_truncated") is not False:
        raise ValueError("complete scored hybrid population required")
    _,rows,pop=_validated(segments,result);novel=[]
    for i,r in enumerate(rows):
        sources=r.get("sources");s=r.get("rank_score")
        if not isinstance(sources,list) or not sources or len(set(sources))!=len(sources) or set(sources)-{"studio","inline"}:
            raise ValueError("invalid candidate sources")
        if type(s) not in (float,int) or not math.isfinite(s) or not 0<=s<=1:raise ValueError("invalid review score")
        if "studio" not in sources:novel.append(i)
    rivals,checks,exhausted=strongest_rivals(rows,pop,novel,options)
    if exhausted:raise ValueError("review competition work budget exceeded")
    boundary=len(result["candidates"])
    eligible=[i for i in novel if mode=="ranked" or i>=boundary]
    def adjusted(i):
        s=rows[i]["rank_score"];rival=rivals.get(i)
        return s-penalty*max(0.,rival-s+min_score_margin) if rival is not None else s
    ix=heapq.nsmallest(budget,eligible,key=lambda i:(-adjusted(i),_key(rows[i])))
    out=[]
    for i in ix:
        at,shape,t,b=_key(rows[i]);s=rows[i]["rank_score"]
        out.append(dict(address=at,shape=list(shape),datatype=t,byte_order=b,
                        raw_score=s,strongest_rival_score=rivals.get(i),review_score=adjusted(i),
                        source_bucket="candidates" if i<boundary else "rejected",
                        source_index=i if i<boundary else i-boundary,
                        verified_function=False,promoted=False))
    return dict(schema_version=1,backend="precision_review_ranking",address_kind="mapped_addresses",
                image_sha256=result["image_sha256"],candidates=out,
                diagnostics=dict(eligible=len(eligible),returned=len(out),conflict_checks=checks,
                                 penalty=penalty,competition=options),verified_function=False)
