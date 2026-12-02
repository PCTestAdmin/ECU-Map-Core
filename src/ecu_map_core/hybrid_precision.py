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


def _choose(segments,result,cut,ratio,overlap,*,prepared=None):
    """Retain supported Studio baseline; select only noncompeting additions."""
    from collections import defaultdict
    _limits(ratio,overlap)
    src,rows,pop=_validated(segments,result) if prepared is None else prepared
    covered=defaultdict(_Coverage);baseline=[];novel=[]
    for i,(r,(_,seg,_,end,_)) in enumerate(zip(rows,pop)):
        if "studio" in r["sources"]:
            baseline.append(i);covered[seg].add(r["address"],end)
        elif r.get("rank_score") is not None:
            s=r["rank_score"]
            if type(s) not in (int,float) or not math.isfinite(s) or not 0<=s<=1:raise ValueError("invalid rank score")
            if cut is not None and s>=cut:novel.append(i)
    cap=int(len(baseline)*ratio);chosen=[]
    for i in sorted(novel,key=lambda i:(-rows[i]["rank_score"],_key(rows[i]))):
        if len(chosen)>=cap:break
        _,seg,_,end,_=pop[i];at=rows[i]["address"]
        if covered[seg].fraction(at,end)>overlap:continue
        chosen.append(i);covered[seg].add(at,end)
    return rows,baseline,chosen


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
                               min_additions=10,max_novel_ratio=.25,max_overlap=.25,shift_tolerance=.25):
    """Fit a conservative addition rule on distinct caller-attested groups.

    Folds contain segments, ranked (selection='ranked', threshold=0),
    definitions (reviewed), and group. The same selection rule is used
    during calibration and inference. Each fold must meet the requested
    *novel* reference-agreement target and minimum support. Otherwise no
    additional candidates are enabled. Training lineage is caller-attested.
    """
    _limits(max_novel_ratio,max_overlap)
    if type(target_agreement) not in (int,float) or not math.isfinite(target_agreement) or not 0<target_agreement<=1 or type(min_additions) is not int or not 1<=min_additions<=100000:
        raise ValueError("invalid calibration targets")
    if type(shift_tolerance) not in (int,float) or not math.isfinite(shift_tolerance) or not 0<=shift_tolerance<=.5:
        raise ValueError('invalid population shift tolerance')
    if isinstance(training_groups,str):raise ValueError("training groups must be a collection")
    train=set(training_groups)
    if not train or any(not isinstance(g,str) or not g.strip() for g in train):raise ValueError("training groups required")
    model_sha=_digest(model);groups=set();images=set();signature=None;prepared=[];signatures=[]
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
        rows,_,novel=_choose(segments,r,0,max_novel_ratio,max_overlap,prepared=population)
        signatures.append(_population_signature(population[0],rows))
        prepared.append([(rows[i]["rank_score"],_key(rows[i]) in truth) for i in novel])
    if len(prepared)<2:raise ValueError("at least two calibration groups required")
    best=None
    for cut in np.linspace(0,1,101):
        measures=[]
        for items in prepared:
            chosen=[match for score,match in items if score>=cut]
            measures.append((sum(chosen),len(chosen)))
        if all(n>=min_additions and p/n>=target_agreement for p,n in measures):
            score=(sum(p for p,n in measures),-sum(n for p,n in measures),float(cut))
            if best is None or score>best[0]:best=(score,measures)
    return dict(schema_version=1,backend="calibrated_hybrid_precision",model_sha256=model_sha,
                scan_signature=signature,threshold=best[0][2] if best else None,
                max_novel_ratio=max_novel_ratio,max_overlap=max_overlap,
                target_agreement=target_agreement,min_additions=min_additions,
                calibration_groups=len(prepared),calibration_counts=best[1] if best else [],
                population_ranges=_shift_ranges(signatures,shift_tolerance),shift_tolerance=shift_tolerance,
                enabled=best is not None,verified_function=False)


def validate_policy(policy,model,signature):
    if not isinstance(policy,dict) or policy.get("schema_version")!=1 or policy.get("backend")!="calibrated_hybrid_precision" or policy.get("model_sha256")!=_digest(model) or policy.get("scan_signature")!=signature or type(policy.get("enabled")) is not bool:
        raise ValueError("incompatible precision policy")
    _limits(policy.get("max_novel_ratio"),policy.get("max_overlap"))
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
    rows,base,novel=_choose(segments,result,cut,policy["max_novel_ratio"],policy["max_overlap"],prepared=population)
    baseline=set(base);chosen=baseline|set(novel)
    accepted=[dict(rows[i],selection_reason="studio_baseline" if i in baseline else "calibrated_novel") for i in sorted(chosen)]
    rejected=[dict(r,selection_reason="population_shift" if shift else "not_promoted") for i,r in enumerate(rows) if i not in chosen]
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
    return dict(reference_keys=len(truth),complete_reference=complete_reference,
                studio_packed_supported=metrics({_key(r) for r in rows if "studio" in r["sources"]}),
                observed_union=metrics({_key(r) for r in rows}) if result.get("inline_scan_performed") is True and result.get("inline_truncated") is False else None,
                selected=metrics({_key(r) for r in result["candidates"]}),
                unsupported_studio_count=len(result.get("unscored",[])),
                timings=result.get("timings_seconds"),verified_function=False)
