"""Private, contrastive structural profiles and conservative ensemble review."""
from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass
import math
import numpy as np
from .context_transfer import _segments, mapped_digest, _WIDTH as W
from .staged_selection import _population
from .similar_records import _values
from .structural_evidence import axis_fingerprint, surface_evidence, fit_affine_scaling


def _budget(n, cap):
    if type(n) is not int or not 1<=n<=cap:raise ValueError("invalid intelligence budget")


def _text(x):
    if not isinstance(x,str) or not x.strip() or len(x)>256:
        raise ValueError("invalid profile identity")
    return x


def _key(r):
    return r["address"],tuple(r["shape"]),r["datatype"],r["byte_order"]


class _Reader:
    def __init__(self,src,limit):
        self.src=src;self.bases=[a for a,_ in src];self.cells=0;self.limit=limit

    def read(self,at,n,t,b):
        if (type(at) is not int or type(n) is not int or not 1<=n<=65536 or t not in W or
            b not in ("little","big","not_applicable") or (W[t]==1)!=(b=="not_applicable")):
            raise ValueError("invalid typed span")
        j=bisect_right(self.bases,at)-1
        if j<0:raise ValueError("unmapped span")
        base,data=self.src[j];p=at-base;end=p+n*W[t]
        if end>len(data):raise ValueError("span crosses mapped boundary")
        self.cells+=n
        if self.cells>self.limit:raise RuntimeError("intelligence cell budget exceeded")
        return _values(data[p:end],t,b)


def _axis_layout(row):
    """Only unanimous explicit typed axis layouts; no fabricated addresses."""
    layouts=set();orders=set()
    obs=[row]+[o["observation"] for o in row.get("observations",[])
               if o["bucket"]=="candidates"]
    for r in obs:
        if r.get("storage_order") is not None:orders.add(r["storage_order"])
        for layout in [r]+r.get("layout_alternatives",[]):
            if layout.get("storage_order") is not None:orders.add(layout["storage_order"])
            axes=layout.get("axes",[])
            if axes and all(a.get("address") is not None for a in axes):
                layouts.add(tuple((a["address"],a["count"],a["datatype"],a["byte_order"]) for a in axes))
    return (next(iter(layouts)) if len(layouts)==1 else (),
            next(iter(orders)) if len(orders)==1 else None,
            len(layouts)>1 or len(orders)>1 or row.get("layout_conflict",False))


def _describe(reader,row):
    at,shape,t,b=_key(row);values=reader.read(at,math.prod(shape),t,b)
    layout,order,conflict=_axis_layout(row)
    expected=(shape[1],) if shape[0]==1 else (shape[1],shape[0])
    axes=[];locations=[]
    if not conflict and tuple(a[1] for a in layout)==expected:
        for a in layout:
            # Payload bytes cannot serve as their own axis evidence.
            if a[2] not in W or type(a[0]) is not int:break
            if a[0]<at+math.prod(shape)*W[t] and a[0]+a[1]*W[a[2]]>at:break
            if any(a[0]<q[0]+q[1]*W[q[2]] and q[0]<a[0]+a[1]*W[a[2]] for q in locations):break
            try:fp=axis_fingerprint(reader.read(*a))
            except ValueError:break
            if fp is None:break
            axes.append(fp);locations.append(a)
        if len(axes)!=len(expected):axes=[];locations=[]
    # Unknown order uses the raw row-major view, never asserts storage order.
    surface=surface_evidence(values,shape,storage_order=order or "ROW_DIR")
    return dict(shape=shape,datatype=t,byte_order=b,order=order,axis=axes,
                locations=locations,surface=surface,conflict=conflict,
                raw_range=(min(values),max(values))),values


@dataclass(frozen=True)
class RecognitionProfiles:
    """Process-local reviewed descriptors, not a serialized executable model."""
    entries: tuple
    source_count: int
    cells_examined: int


def fit_recognition_profiles(sources, *, max_records=10000, max_cells=10000000):
    """Learn positive and explicitly disproved profiles from mapped images.

    Sources specify family, version, segments and digest-bound definitions.
    Rows require reviewed=True and verdict='positive' or 'negative'.
    Positive rows also require a stable caller-reviewed identity. Optional
    physical_values and unit are paired in raw storage order. No unlabeled
    candidate is treated as a negative. Keep resulting profiles private.
    """
    _budget(max_records,100000);_budget(max_cells,100000000)
    entries=[];digests=set();cells=0
    for i,source in enumerate(sources):
        if i>=256:raise ValueError("profile source budget exceeded")
        src=_segments(source["segments"]);digest=mapped_digest(src)
        if digest in digests:raise ValueError("duplicate training image")
        digests.add(digest);family=_text(source["family"]);version=_text(source["version"])
        doc=source["definitions"];pop=_population(src,doc,max_records-len(entries))
        reader=_Reader(src,max_cells-cells)
        for row,_ in zip(doc["candidates"],pop):
            if row.get("reviewed") is not True or row.get("verdict") not in ("positive","negative"):
                raise ValueError("explicit reviewed verdict required")
            positive=row["verdict"]=="positive"
            identity=_text(row["identity"]) if positive else None
            desc,values=_describe(reader,row)
            if desc["conflict"]:raise ValueError("conflicting training layout")
            scale=None
            if positive and "physical_values" in row:
                unit=_text(row["unit"])
                fit=fit_affine_scaling(values,row["physical_values"])
                if fit is not None:scale=dict(fit,unit=unit)
            entries.append(dict(family=family,version=version,digest=digest,identity=identity,
                                positive=positive,descriptor=desc,scale=scale))
        cells+=reader.cells
    return RecognitionProfiles(tuple(entries),len(digests),cells)


def _distance(a,b):
    if a["shape"]!=b["shape"] or (a["order"] or "ROW_DIR")!=(b["order"] or "ROW_DIR"):
        return None
    x,y=a["surface"],b["surface"]
    if x["constant"] or y["constant"]:return None
    d=np.asarray(x["profile"])-np.asarray(y["profile"])
    dist=max(float(np.sqrt(np.mean(d*d))),float(np.max(abs(d)))/3,
             abs(x["curvature"]-y["curvature"])/2)
    for axis in (0,1):
        if d.shape[axis]>1:
            grad=np.diff(d,axis=axis)
            dist=max(dist,float(np.sqrt(np.mean(grad*grad))))

    if a["axis"] and b["axis"]:
        for p,q in zip(a["axis"],b["axis"]):
            if p["direction"]!=q["direction"]:return None
            dist=max(dist,float(np.max(abs(np.asarray(p["knots"])-q["knots"]))))
    return dist


def _consensus(matches):
    # Multiple records from one software version cannot manufacture votes.
    per_version={}
    for distance,entry in matches:
        v=entry["version"]
        if v not in per_version or distance<per_version[v][0]:per_version[v]=(distance,entry)
    return sorted(per_version.values(),key=lambda x:(x[0],x[1]["version"]))


def _scale(matches,desc):
    # Same raw encoding required; no extrapolation beyond reviewed union
    # intersection, no transfer through unknown 2D order or missing axes.
    if not desc["axis"] or (desc["shape"][0]>1 and desc["order"] is None):return None
    versions={e["version"] for _,e in matches}
    if len(versions)<2 or any(e["scale"] is None or
            not e["descriptor"]["axis"] or e["descriptor"]["order"]!=desc["order"] or
            any(e["descriptor"][k]!=desc[k] for k in ("datatype","byte_order"))
            for _,e in matches):return None
    scales=[e["scale"] for _,e in matches];first=scales[0]
    for s in scales:
        if (s["unit"]!=first["unit"] or not math.isclose(s["factor"],first["factor"],rel_tol=1e-6) or
            not math.isclose(s["offset"],first["offset"],rel_tol=1e-6,abs_tol=1e-6) or
            not s["raw_range"][0]<=desc["raw_range"][0]<=desc["raw_range"][1]<=s["raw_range"][1]):
            return None
    return dict(factor=first["factor"],offset=first["offset"],unit=first["unit"],
                support_versions=len(versions),status="review_only_scale_hypothesis")


def review_intelligent_candidates(segments,result,*,profiles=None,family=None,target_version=None,
                                  alternative_layouts=(),min_versions=2,max_distance=.08,
                                  min_margin=.12,max_candidates=20000,max_cells=10000000,
                                  max_comparisons=1000000, recover_inline=True, inline_profiles=None,
                                  learned_alternatives=False):
    """Rank existing typed keys and optional same-start alternatives.

    Returns a separate review population and preferred hypotheses, never
    changes verified flags or the original discovery population. Explicit
    layout conflicts, incomplete scans and omitted rivals prevent preference.
    """
    for n,cap in ((max_candidates,200000),(max_cells,100000000),(max_comparisons,10000000)):
        _budget(n,cap)
    if type(min_versions) is not int or not 2<=min_versions<=32:raise ValueError("invalid version minimum")
    for x in (max_distance,min_margin):
        if type(x) not in (int,float) or not math.isfinite(x) or not 0<x<=1:
            raise ValueError("invalid intelligence threshold")
    src=_segments(segments);digest=mapped_digest(src)
    if profiles is not None:
        if not isinstance(profiles,RecognitionProfiles):raise ValueError("invalid profile model")
        _text(family);_text(target_version)
    rows=list(result["candidates"])+list(result.get("review",[]))
    _population(src,dict(result,candidates=rows),max_candidates)
    rows={_key(r):dict(r) for r in rows};original=set(rows)
    if type(recover_inline) is not bool:raise ValueError("invalid inline recovery option")
    if recover_inline:
        from .inline_layouts import recover_inline_layouts
        seeds=[dict(address=k[0],shape=list(k[1]),datatype=k[2],byte_order=k[3],sources=["inline"])
               for k,r in rows.items() if not any(_axis_layout(r)) and
               any(o["stage"]=="inline" and o["bucket"]=="candidates" for o in r.get("observations",[]))]
        if seeds:
            recovered=recover_inline_layouts(src,dict(result,candidates=seeds),profiles=inline_profiles,
                                             max_candidates=min(max_candidates,100000),
                                             max_cells=max_cells)
            for audit in recovered["inline_layout_audit"]:
                k=_key(audit);opts=audit["alternatives"]
                if len(opts)==1:rows[k]["axes"]=opts[0]["axes"]
                elif len(opts)>1:rows[k]["layout_conflict"]=True
        else:recovered={}
    else:recovered={}
    if type(learned_alternatives) is not bool:raise ValueError("invalid learned alternative option")
    alternatives=list(alternative_layouts)
    if learned_alternatives:
        if profiles is None:raise ValueError("learned alternatives require profiles")
        learned=defaultdict(set)
        for e in profiles.entries:
            if e["positive"] and e["family"]==family and e["digest"]!=digest and e["version"]!=target_version:
                d=e["descriptor"];learned[d["shape"],d["datatype"],d["byte_order"]].add(e["version"])
        alternatives.extend(k for k,versions in sorted(learned.items()) if len(versions)>=min_versions)
    # Bound total search, even if caller supplies repeated layouts.
    alternatives=tuple(alternatives)
    if len(alternatives)>128:raise ValueError("alternative layout budget exceeded")
    starts=sorted({k[0] for k in rows})
    if len(starts)*len(alternatives)>max_candidates:raise ValueError("alternative expansion budget exceeded")
    reader=_Reader(src,max_cells-recovered.get("inline_layout_cells",0));same_start=defaultdict(list);descs={};unreadable=[]
    for shape,t,b in alternatives:
        if (not isinstance(shape,(list,tuple)) or len(shape)!=2 or
            any(type(n) is not int or not 1<=n<=1024 for n in shape) or math.prod(shape)>65536 or
            t not in W or b not in ("little","big","not_applicable") or (W[t]==1)!=(b=="not_applicable")):
            raise ValueError("invalid alternative layout")
        for at in starts:
            j=bisect_right(reader.bases,at)-1
            if at+math.prod(shape)*W[t]>reader.bases[j]+len(src[j][1]):continue
            k=(at,tuple(shape),t,b)
            rows.setdefault(k,dict(address=at,shape=list(shape),datatype=t,byte_order=b))
            if len(rows)>max_candidates:raise ValueError("candidate expansion budget exceeded")
    # Index exact affine axis fingerprints across distinct payload addresses.
    axis_index=defaultdict(set)
    def signature(fp):return fp["direction"],tuple(round(v,6) for v in fp["knots"])
    for k,r in sorted(rows.items()):
        try:d,_=_describe(reader,r)
        except ValueError:unreadable.append(k);continue
        descs[k]=d
        for fp in d["axis"]:axis_index[signature(fp)].add(k[0])
    index=defaultdict(list)
    if profiles is not None:
        for e in profiles.entries:
            if e["family"]==family and e["digest"]!=digest and e["version"]!=target_version:
                index[e["descriptor"]["shape"]].append(e)
    comparisons=0;out=[]
    for k,d in descs.items():
        row=rows[k];positive=defaultdict(list);negative=[]
        for e in index[k[1]]:
            comparisons+=1
            if comparisons>max_comparisons:raise RuntimeError("intelligence comparison budget exceeded")
            dist=_distance(d,e["descriptor"])
            if dist is None or dist>max_distance:continue
            if e["positive"]:positive[e["identity"]].append((dist,e))
            # Negative patterns are encoding-specific; no blanket veto on
            # geometrically similar maps with another datatype or byte order.
            elif all(d[v]==e["descriptor"][v] for v in ("datatype","byte_order")):
                negative.append((dist,e))
        groups={name:_consensus(ms) for name,ms in positive.items()}
        support=sorted(((len(ms),sum(x[0] for x in ms)/len(ms),name) for name,ms in groups.items()),
                       key=lambda x:(-x[0],x[1],x[2]))
        winner=support[0] if support else None
        # A conflicting identity at comparable distance remains ambiguous.
        unique=bool(winner and winner[0]>=min_versions and
                    not any(s[1]<=winner[1]+max_distance/4 for s in support[1:]))
        neg=_consensus(negative);negative_veto=len(neg)>=min_versions
        reuse=max((len(axis_index[signature(fp)])-1 for fp in d["axis"]),default=0)
        methods={o["stage"] for o in row.get("observations",[]) if o["bucket"]=="candidates" and o["stage_complete"]}
        # Correlated scanners share one structural vote, not one vote each.
        structural=bool(methods&{"inline","hybrid","layout","headerless"})
        code="lookup" in methods
        reference="reference" in methods
        surface=d["surface"]["score"]
        contributions=dict(surface=.20*(surface or 0.),axes=.12*bool(d["axis"]),
                           axis_reuse=.08*bool(reuse),structural=.10*structural,
                           code=.15*code,reference=.10*reference,positive=.25*unique,
                           negative=-.25*min(1.,len(neg)/min_versions))
        score=max(0.,sum(contributions.values()))
        ambiguous=any(o["bucket"]=="ambiguous" for o in row.get("observations",[]))
        axis_supported=bool(unique and d["axis"] and all(e["descriptor"]["axis"] for _,e in groups[winner[2]]))
        eligible=(k in original and not d["conflict"] and not ambiguous and
                  not row.get("same_start_rank_omissions") and not negative_veto and
                  not result.get("truncated",False) and
                  (axis_supported and structural or code and structural and bool(d["axis"])))
        item=dict(address=k[0],shape=list(k[1]),datatype=k[2],byte_order=k[3],rank_score=score,
                  score_components=contributions,
                  surface={a:v for a,v in d["surface"].items() if a!="profile"},
                  axis_fingerprints=d["axis"],reused_axis_payloads=reuse,
                  positive_versions=winner[0] if winner else 0,negative_versions=len(neg),
                  profile_identity=winner[2] if unique and not negative else None,
                  identity_alternatives=[dict(identity=s[2],versions=s[0],distance=s[1]) for s in support],
                  reference_assisted=bool(support or neg or reference or row.get("reference_assisted")),
                  negative_veto=negative_veto,negative_distance=neg[0][0] if neg else None,
                  generated_alternative=k not in original,
                  eligible=bool(eligible),verified_function=False,verified_axes=False,
                  scale_hypothesis=_scale(positive[winner[2]],d) if unique and not negative else None)
        out.append(item);same_start[k[0]].append(item)
    preferred=[];unreadable_starts={k[0] for k in unreadable}
    for at,group in same_start.items():
        group.sort(key=lambda r:(-r["rank_score"],_key(r)))
        best=group[0];margin=best["rank_score"]-group[1]["rank_score"] if len(group)>1 else None
        omitted=any(rows[_key(g)].get("same_start_rank_omissions") for g in group)
        for r in group:
            r["same_start_margin"]=margin if r is best else best["rank_score"]-r["rank_score"]
            r["status"]="review_hypothesis"
            blockers=[]
            if not r["eligible"]:blockers.append("insufficient_or_conflicting_evidence")
            if at in unreadable_starts:blockers.append("unreadable_rival")
            if omitted:
                blockers.append("omitted_rival")
            if r is not best:blockers.append("higher_ranked_rival")
            elif margin is not None and margin<min_margin:blockers.append("near_tie")
            r["preference_blockers"]=blockers
            if r["negative_veto"]:r["status"]="negative_pattern_review"
            elif not blockers:
                r["status"]="preferred_review_hypothesis";preferred.append(r)
            else:r["scale_hypothesis"]=None
    return dict(schema_version=1,backend="intelligent_candidate_review",address_kind="mapped_addresses",
                image_sha256=digest,candidates=sorted(out,key=lambda r:(-r["rank_score"],_key(r))),
                preferred=preferred,unreadable=[dict(address=k[0],shape=list(k[1]),datatype=k[2],byte_order=k[3]) for k in unreadable],
                diagnostics=dict(cells_examined=reader.cells+recovered.get("inline_layout_cells",0),comparisons=comparisons,
                                 original_candidates=len(original),generated_candidates=len(rows)-len(original)),
                verified_function=False,verified_axes=False)
