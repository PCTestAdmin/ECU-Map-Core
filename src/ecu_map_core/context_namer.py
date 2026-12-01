"""Experimental graph-context naming; no inferred labels enter graph features."""
from bisect import bisect_right,bisect_left
from collections import Counter,defaultdict
import math
import numpy as np
from .context_transfer import _segments,mapped_digest,_WIDTH
from .function_namer import function_features,_decode_mapped_candidates
from .semantic import fingerprint

CONTEXT_COUNT=10
FEATURE_COUNT=66


def _key(r):
    return r["address"],tuple(r["shape"]),r["datatype"],r["byte_order"]


def _axis_key(a):
    return a["address"],a["count"],a["datatype"],a["byte_order"]


def build_naming_context(segments,result,*,code=None,max_candidates=10000,max_cells=10000000):
    """Decode bounded layouts and compute local graph degree features.

    Use only unambiguous nonoverlapping payloads. Graph edges mean shared
    typed axis storage, nearby mapped payloads, or a segment-qualified
    code routine; never propagate existing names. Missing code is explicit.
    """
    src=_segments(segments);bases=[p for p,_ in src]
    digest,rows=_decode_mapped_candidates(src,result,max_candidates=max_candidates,max_cells=max_cells)
    def segment(at,n=1):
        j=bisect_right(bases,at)-1
        return j if j>=0 and at+n<=bases[j]+len(src[j][1]) else None
    keys=set()
    for r in rows:
        k=_key(r)
        if k in keys:raise ValueError("duplicate candidate key")
        keys.add(k)
    # Reject all overlapping layouts, including alternative signedness.
    spans=sorted((r["address"],r["address"]+math.prod(r["shape"])*_WIDTH[r["datatype"]],i)
                 for i,r in enumerate(rows) if r["example"] is not None)
    blocked=set();furthest=-1;owner=None
    for start,end,i in spans:
        if start<furthest:blocked.update((owner,i))
        if end>furthest:furthest=end;owner=i
    # An unscorable typed alternative at the same address also makes the
    # decoded layout ambiguous.
    counts=Counter(r["address"] for r in rows)
    valid={_key(r):r for i,r in enumerate(rows) if r["example"] is not None and i not in blocked and counts[r["address"]]==1}
    axis_users=defaultdict(set);nearby=defaultdict(list)
    for k,r in valid.items():
        for a in r["axes"]:axis_users[_axis_key(a)].add(k)
        nearby[segment(k[0])].append(k[0])
    for addresses in nearby.values():addresses.sort()
    routine_users=defaultdict(set);code_matches={};code_conflicts=set()
    if code is not None:
        if code.get("backend") not in ("studio_code_descriptors","ranked_code_descriptors") or code.get("address_kind")!="mapped_addresses" or code.get("image_sha256")!=digest:
            raise ValueError("code image mismatch")
        if not isinstance(code.get("candidates"),list) or len(code["candidates"])>100000:
            raise ValueError("code candidate budget")
        for r in code["candidates"]:
            k=_key(r)
            if k not in valid or r.get("type_ambiguous") or r.get("pointer_descriptor") is not False:continue
            base=r.get("scan_base_address");routine=r.get("routine_group_id");sites=r.get("call_sites")
            if type(base) is not int or base<0 or type(routine) is not int or routine<0 or segment(base+routine) is None or not isinstance(sites,list) or len(sites)>4096 or any(type(v) is not int or v<0 or segment(base+v) is None for v in sites):continue
            if r.get("routine_offset")!=routine:continue
            item=((base,routine),len(set(sites)),bool(r.get("prelookup")),bool(r.get("record")))
            if k in code_matches and code_matches[k]!=item:code_conflicts.add(k)
            code_matches[k]=item
        for k in code_conflicts:code_matches.pop(k,None)
        for k,(routine,*_) in code_matches.items():routine_users[routine].add(k)
    out=[]
    for r in rows:
        k=_key(r);context=None
        if k in valid:
            ax=r["axes"];x=len(axis_users[_axis_key(ax[0])])-1
            y=len(axis_users[_axis_key(ax[1])])-1 if len(ax)==2 else 0
            addresses=nearby[segment(k[0])]
            count=lambda radius:bisect_right(addresses,k[0]+radius)-bisect_left(addresses,k[0]-radius)-1
            evidence=code_matches.get(k)
            reuse=len(routine_users[evidence[0]])-1 if evidence else 0
            calls=evidence[1] if evidence else 0
            # Counts only; no absolute address or routine identifier as a feature.
            context=[math.log1p(x),math.log1p(y),math.log1p(count(128)),math.log1p(count(1024)),
                     math.log1p(reuse),math.log1p(calls),float(evidence is not None),
                     float(evidence[2]) if evidence else 0.,float(evidence[3]) if evidence else 0.,
                     float(len(ax)==2)]
        out.append(dict(r,context=context))
    return dict(schema_version=1,backend="naming_context_graph",address_kind="mapped_addresses",
                image_sha256=digest,rows=out,code_supplied=code is not None,verified_function=False)


def _vector(row):
    x=function_features(row["example"])
    c=np.asarray(row["context"],dtype=float)
    if c.shape!=(CONTEXT_COUNT,) or not np.isfinite(c).all() or np.any(c<0) or np.any(c[:6]>math.log1p(100000)) or not np.isin(c[6:],[0,1]).all():
        raise ValueError("invalid context features")
    if c[6]==0 and np.any(c[[4,5,7,8]]!=0):
        raise ValueError("missing code cannot supply evidence")
    return np.r_[x,c]


def _samples(rows):
    by=defaultdict(list)
    for i,r in enumerate(rows):
        if i>=100000:raise ValueError("training row budget")
        if r.get("reviewed") is not True:continue
        name,group=r.get("name"),r.get("group")
        if not isinstance(name,str) or not name.strip() or len(name)>256 or not isinstance(group,str) or not group.strip() or len(group)>256:
            raise ValueError("reviewed name and group required")
        x=_vector(r)
        by[np.round(x,10).tobytes()].append((x,name,group,fingerprint(r["example"])))
    return [rr[0] for rr in by.values() if len({r[1] for r in rr})==1]


def fit_context_namer(rows,*,min_groups=2,min_examples=4):
    """Fit portable, group-balanced two-view prototypes on reviewed rows."""
    if type(min_groups) is not int or not 2<=min_groups<=100 or type(min_examples) is not int or not 4<=min_examples<=1000:
        raise ValueError("invalid support limits")
    groups=defaultdict(list)
    for x,name,group,_ in _samples(rows):groups[name].append((x,group))
    groups={n:v for n,v in groups.items() if len(v)>=min_examples and len({g for _,g in v})>=min_groups}
    if not 2<=len(groups)<=256:raise ValueError("insufficient supported names")
    all_x=np.stack([x for rr in groups.values() for x,_ in rr])
    mean=all_x.mean(0);scale=np.maximum(all_x.std(0),.05)
    centers=[];radii=[];names=sorted(groups)
    for n in names:
        by=defaultdict(list);z=[]
        for x,g in groups[n]:
            v=(x-mean)/scale;by[g].append(v);z.append(v)
        center=np.stack([np.mean(v,axis=0) for v in by.values()]).mean(0)
        diff=(np.stack(z)-center)**2
        centers.append(center.tolist())
        radii.append([float(np.sqrt(diff[:,:56].mean(1)).max()+.35),float(np.sqrt(diff[:,56:].mean(1)).max()+.25)])
    return dict(schema_version=1,backend="graph_context_namer",feature_count=FEATURE_COUNT,
                names=names,mean=mean.tolist(),scale=scale.tolist(),centers=centers,radii=radii,
                training_count=sum(map(len,groups.values())))


def _arrays(model):
    if model.get("schema_version")!=1 or model.get("backend")!="graph_context_namer" or model.get("feature_count")!=FEATURE_COUNT:
        raise ValueError("invalid context model")
    names=model["names"]
    if not isinstance(names,list) or not 2<=len(names)<=256 or any(not isinstance(n,str) or not n.strip() or len(n)>256 for n in names) or len(set(names))!=len(names):
        raise ValueError("invalid model names")
    mean,scale,centers,radii=[np.asarray(model[k],dtype=float) for k in ("mean","scale","centers","radii")]
    if mean.shape!=(FEATURE_COUNT,) or scale.shape!=mean.shape or centers.shape!=(len(names),FEATURE_COUNT) or radii.shape!=(len(names),2) or not all(np.isfinite(v).all() for v in (mean,scale,centers,radii)) or np.any(scale<=0) or np.any(radii<=0):
        raise ValueError("invalid model arrays")
    return names,mean,scale,centers,radii


def _predict(x,arrays,margin):
    names,mean,scale,centers,radii=arrays
    d=((x-mean)/scale-centers)**2
    shape=np.sqrt(d[:,:56].mean(1));context=np.sqrt(d[:,56:].mean(1))
    score=(shape+context)/2
    best,second=np.argsort(score)[:2]
    sb,ss=np.argsort(shape)[:2];cb,cs=np.argsort(context)[:2]
    # A decisive contradiction in either view prevents a fused name.
    conflict=(sb!=best and shape[ss]-shape[sb]>=margin) or (cb!=best and context[cs]-context[cb]>=margin)
    accepted=not conflict and shape[best]<=radii[best,0] and context[best]<=radii[best,1] and score[second]-score[best]>=margin
    return dict(name_hypothesis=names[best] if accepted else None,
                status="context_name_hypothesis" if accepted else "conflicting_views" if conflict else "unknown_or_ambiguous",
                alternatives=[dict(name=names[i],shape_distance=float(shape[i]),context_distance=float(context[i]),joint_distance=float(score[i])) for i in np.argsort(score)[:3]],
                verified_function=False)


def _margin(v):
    if type(v) not in (int,float) or not math.isfinite(v) or not 0<v<=10:raise ValueError("invalid margin")


def predict_context_name(row,model,*,min_margin=.15):
    _margin(min_margin);return _predict(_vector(row),_arrays(model),min_margin)


def name_context_candidates(segments,result,model,*,code=None,min_margin=.15,max_candidates=10000,max_cells=10000000):
    _margin(min_margin);arrays=_arrays(model)
    graph=build_naming_context(segments,result,code=code,max_candidates=max_candidates,max_cells=max_cells)
    out=[]
    for r in graph["rows"]:
        p=_predict(_vector(r),arrays,min_margin) if r["context"] is not None else dict(name_hypothesis=None,status="unscored_context",verified_function=False)
        out.append(dict({k:v for k,v in r.items() if k not in ("example","axes")},**p))
    return dict(schema_version=1,backend="contextual_function_names",address_kind="mapped_addresses",
                image_sha256=graph["image_sha256"],annotations=out,verified_function=False)


def evaluate_context_namer(train,test,*,min_margin=.15):
    """Group holdout and payload/feature duplicate exclusion."""
    _margin(min_margin);train,test=list(train),list(test)
    if {r["group"] for r in train if r.get("reviewed") is True}&{r["group"] for r in test if r.get("reviewed") is True}:
        raise ValueError("training/test lineage overlap")
    model=fit_context_namer(train);arrays=_arrays(model)
    seen={fingerprint(r["example"]) for r in train if r.get("reviewed") is True}
    seen_x={np.round(_vector(r),10).tobytes() for r in train if r.get("reviewed") is True}
    total=correct=accepted=excluded=0
    for x,name,_,key in _samples(test):
        if key in seen or np.round(x,10).tobytes() in seen_x:excluded+=1;continue
        total+=1;p=_predict(x,arrays,min_margin)["name_hypothesis"]
        accepted+=int(p is not None);correct+=int(p==name)
    return dict(test_count=total,accepted=accepted,correct=correct,wrong=accepted-correct,
                unknown=total-accepted,duplicate_excluded=excluded),model


def prepare_context_training(graph,definitions,*,group):
    """Join reviewed, digest-bound reference labels to actual graph rows.

    Require exact typed key, axes and storage order. Labels never change
    graph degrees or select the discovery population. Conflicts abstain.
    """
    if graph.get("backend")!="naming_context_graph" or graph.get("address_kind")!="mapped_addresses" or definitions.get("address_kind")!="mapped_addresses" or graph.get("image_sha256")!=definitions.get("image_sha256"):
        raise ValueError("training image mismatch")
    if not isinstance(group,str) or not group.strip() or len(group)>256:
        raise ValueError("valid lineage group required")
    truth=defaultdict(set)
    for i,r in enumerate(definitions["candidates"]):
        if i>=100000:raise ValueError("reference budget")
        if r.get("reviewed") is not True or r.get("packed") is not True:continue
        name=r.get("name")
        if not isinstance(name,str) or not name.strip() or len(name)>256:continue
        try:layout=(tuple(_axis_key(a) for a in r["axes"]),r["storage_order"],name)
        except (KeyError,TypeError):continue
        truth[_key(r)].add(layout)
    rows=[];skipped=Counter()
    for i,r in enumerate(graph["rows"]):
        if i>=100000:raise ValueError("graph budget")
        if r["context"] is None:skipped["unscored_context"]+=1;continue
        matches=truth.get(_key(r),set())
        if len(matches)!=1:skipped["missing_or_conflicting_reference"]+=1;continue
        axes,order,name=next(iter(matches))
        if axes!=tuple(_axis_key(a) for a in r["axes"]) or order!=r["example"]["storage_order"]:
            skipped["layout_mismatch"]+=1;continue
        item=dict(example=r["example"],context=r["context"],group=group,name=name,reviewed=True)
        _vector(item);rows.append(item)
    return dict(rows=rows,matched=len(rows),skipped=dict(skipped),image_sha256=graph["image_sha256"])
