"""Local multi-resolution numeric retrieval and human-review prioritization."""
from collections import defaultdict,Counter
from hashlib import sha256
import math
import numpy as np
from .knowledge import _canonical,_json,_text
from .context_namer import build_naming_context,_key,_vector
from .semantic import fingerprint

_GRID=16


def _signature(example):
    e=_canonical(example)
    axes=[np.asarray(a,dtype=float) for a in e["axes"]]
    nx=len(axes[0]);ny=len(axes[1]) if len(axes)==2 else 1
    z=np.asarray(e["values"],dtype=float).reshape(ny,nx)
    # Interpolate in normalized actual axis coordinates, preserving direction.
    # Magnitudes and endpoints are compared separately; no arbitrary unit
    # conversions, axis flips, sign changes or value normalization alone.
    positions=[(a-a[0])/(a[-1]-a[0]) for a in axes]
    grid=np.linspace(0,1,_GRID)
    hx=np.stack([np.interp(grid,positions[0],r) for r in z])
    surface=np.stack([np.interp(grid,positions[1],r) for r in hx.T],axis=1) if ny>1 else hx
    axis_profiles=[np.interp(grid,np.linspace(0,1,len(a)),a) for a in axes]
    return e,axes,surface,axis_profiles


def _distance(a,b,*,allow_resize):
    ea,aa,za,pa=a;eb,ab,zb,pb=b
    if ea["datatype"]!=eb["datatype"] or len(aa)!=len(ab):return None
    if not allow_resize and [len(x) for x in aa]!=[len(x) for x in ab]:return None
    if any((x[-1]>x[0])!=(y[-1]>y[0]) for x,y in zip(aa,ab)):return None
    # A bounded axis length ratio prevents extreme extrapolation claims.
    if any(max(len(x),len(y))>2*min(len(x),len(y)) for x,y in zip(aa,ab)):return None
    axes=[]
    for x,y in zip(pa,pb):
        scale=max(abs(x[-1]-x[0]),abs(y[-1]-y[0]),1e-12)
        err=np.abs(x-y)/scale
        axes.append(max(float(np.sqrt(np.mean(err**2))),float(err.max())/2))
    # Symmetric magnitude-aware metric, including local shape/gradient.
    scale=max(float(np.ptp(za)),float(np.ptp(zb)),1e-12)
    if float(np.ptp(za))==0 or float(np.ptp(zb))==0:return None
    err=np.abs(za-zb)/scale
    gradient=[]
    for axis in (0,1):
        if za.shape[axis]>1:
            d=(np.diff(za,axis=axis)-np.diff(zb,axis=axis))/scale
            gradient.append(float(np.sqrt(np.mean(d*d))))
    return max(axes),max(float(np.sqrt(np.mean(err**2))),float(err.max())/3,*gradient)


def _bucket(signature):
    e,axes,_,_=signature
    return e["datatype"],tuple(bool(x[-1]>x[0]) for x in axes)


def _native_peak(a,b):
    """Bidirectional residual at original knots, not just a coarse raster."""
    def native(s):
        e,axes,_,_=s
        pos=[(x-x[0])/(x[-1]-x[0]) for x in axes]
        return pos,np.asarray(e["values"],dtype=float).reshape(
            len(axes[1]) if len(axes)==2 else 1,len(axes[0]))
    ax,az=native(a);bx,bz=native(b)
    def interpolate(z,src,dst):
        h=np.stack([np.interp(dst[0],src[0],r) for r in z])
        return np.stack([np.interp(dst[1],src[1],r) for r in h.T],axis=1) if len(src)==2 else h
    scale=max(float(np.ptp(az)),float(np.ptp(bz)),1e-12)
    return max(float(np.max(np.abs(az-interpolate(bz,bx,ax)))),
               float(np.max(np.abs(bz-interpolate(az,ax,bx)))))/scale


def _pack_blocks(items):
    groups=defaultdict(list)
    for i,(*_,s) in enumerate(items):groups[_bucket(s)].append(i)
    out={}
    for key,ids in groups.items():
        blocks=[]
        for start in range(0,len(ids),256):
            ix=ids[start:start+256];ss=[items[i][-1] for i in ix]
            p=np.asarray([s[3] for s in ss],dtype=float)
            z=np.stack([s[2] for s in ss])
            lengths=np.asarray([[len(x) for x in s[1]] for s in ss])
            blocks.append((ix,lengths,p,z,np.ptp(z,axis=(1,2))))
        out[key]=blocks
    return out


def _batch_distances(query,blocks,items,query_fp,allow_resize):
    """Exact coarse metric in bounded batches; no ANN recall trade-off."""
    _,axes,z,profiles=query
    qlen=np.asarray([len(x) for x in axes]);p=np.asarray(profiles)
    qspan=np.abs(p[:,-1]-p[:,0]);qrange=float(np.ptp(z))
    for ids,lengths,ps,zs,ranges in blocks:
        exact=np.asarray([items[i][4]==query_fp for i in ids],dtype=bool)
        compatible=np.all(np.maximum(lengths,qlen)<=2*np.minimum(lengths,qlen),axis=1)
        if not allow_resize:compatible &= np.all(lengths==qlen,axis=1)
        mask=exact|(compatible&(ranges>0)&(qrange>0))
        take=np.flatnonzero(mask)
        if not len(take):continue
        pp=ps[take];zz=zs[take]
        spans=np.maximum(np.maximum(np.abs(pp[:,:,-1]-pp[:,:,0]),qspan),1e-12)
        ae=np.abs(pp-p)/spans[:,:,None]
        ad=np.maximum(np.sqrt(np.mean(ae**2,axis=2)),ae.max(axis=2)/2).max(axis=1)
        scale=np.maximum(np.maximum(ranges[take],qrange),1e-12)
        err=np.abs(zz-z)/scale[:,None,None]
        vd=np.maximum(np.sqrt(np.mean(err**2,axis=(1,2))),err.max(axis=(1,2))/3)
        for axis in (0,1):
            if z.shape[axis]>1:
                d=(np.diff(zz,axis=axis+1)-np.diff(z,axis=axis))/scale[:,None,None]
                vd=np.maximum(vd,np.sqrt(np.mean(d*d,axis=(1,2))))
        for j,k in enumerate(take):
            yield ids[k],(0.,0.) if exact[k] else (float(ad[j]),float(vd[j]))


def _thresholds(max_distance,min_margin,allow_resize,limit):
    if any(type(x) not in (int,float) or not math.isfinite(x) for x in (max_distance,min_margin)) or not 0<max_distance<=.25 or not 0<min_margin<=max_distance:
        raise ValueError("invalid similarity thresholds")
    if type(allow_resize) is not bool or type(limit) is not int or not 1<=limit<=100:
        raise ValueError("invalid similarity options")


class SimilarityIndex:
    """Snapshot of reviewed rows. Rebuild after ingest/revoke; no auto-learning."""
    def __init__(self,rows,*,profile):
        self.profile=_text(profile,"profile")
        self._items=[]
        self._layouts=[]
        for r in rows:
            e=_signature(r["example"])
            self._items.append((r["id"],r["image_sha256"],r["group"],r["name"],r["fingerprint"],e))
            self._layouts.append((r.get("typed_key"),r.get("axes")))
        self._blocks=_pack_blocks(self._items)
        self.snapshot_sha256=sha256(_json([(i,d,g,n,f) for i,d,g,n,f,_ in self._items]).encode()).hexdigest()

    def search(self,example,*,group=None,allow_resize=True,max_distance=.08,min_margin=.02,limit=5,engine="vectorized",native_guard=True):
        """Exhaustive bounded nearest-neighbor retrieval within this snapshot.

        Compare all eligible names before truncating display. Repeated copies
        of one label never vote away a competing label. Cross-lineage hits
        are suggestions only, and the name hypothesis requires attestation.
        """
        _thresholds(max_distance,min_margin,allow_resize,limit)
        if group is not None:_text(group,"lineage")
        if engine not in ("vectorized","scalar") or type(native_guard) is not bool:
            raise ValueError("invalid retrieval engine or guard")
        query=_signature(example);query_fp=fingerprint(query[0])
        ranked=[];compared=0;by_id={}
        def scalar():
            for i,(*_,f,s) in enumerate(self._items):
                d=(0.,0.) if f==query_fp else _distance(query,s,allow_resize=allow_resize)
                if d is not None:yield i,d
        distances=scalar() if engine=="scalar" else _batch_distances(
            query,self._blocks.get(_bucket(query),[]),self._items,query_fp,allow_resize)
        for i,dist in distances:
            id,d,g,n,f,s=self._items[i];by_id[id]=s
            compared+=1
            ad,vd=dist;score=max(ad,vd)
            ranked.append(dict(observation_id=id,image_sha256=d,group=g,name=n,fingerprint=f,
                               axis_distance=ad,payload_distance=vd,distance=score,
                               exact=f==query_fp,shape=[len(s[1][1]) if len(s[1])==2 else 1,len(s[1][0])]))
        ranked.sort(key=lambda r:(r["distance"],r["name"],r["observation_id"]))
        best_by_name={}
        for r in ranked:best_by_name.setdefault(r["name"],r)
        best=list(best_by_name.values())
        winner=best[0] if best else None
        plausible=winner is not None and winner["distance"]<=max_distance
        competing=best[1]["distance"]-winner["distance"] if len(best)>1 else None
        separated=competing is None or competing>=min_margin
        lineage=plausible and group is not None and any(r["name"]==winner["name"] and r["group"]==group and r["distance"]<=max_distance and r["distance"]-winner["distance"]<min_margin for r in ranked)
        accepted=plausible and separated and lineage
        native_peak=None
        if accepted and native_guard:
            same=next(r for r in ranked if r["name"]==winner["name"] and r["group"]==group and
                      r["distance"]<=max_distance and r["distance"]-winner["distance"]<min_margin)
            native_peak=max(_native_peak(query,by_id[r["observation_id"]]) if not r["exact"] else 0.
                            for r in (winner,same))
            if native_peak>3*max_distance:accepted=False
        status=("same_lineage_similarity_hypothesis" if accepted else "unknown" if not plausible else
                "ambiguous_similarity" if not separated else "native_detail_conflict" if native_peak is not None and native_peak>3*max_distance else "unattested_lineage")
        return dict(name_hypothesis=winner["name"] if accepted else None,status=status,
                    alternatives=best[:limit],compared=compared,margin=competing,native_peak=native_peak,
                    snapshot_sha256=self.snapshot_sha256,verified_function=False)

    def search_shape(self,example,**options):
        """Scale-independent structural review; never assigns a name."""
        from .map_dna import search_shape_index
        return search_shape_index(self,example,**options)

    def scan(self,segments,result,*,group=None,code=None,max_candidates=1000,
             max_cells=10000000,max_comparisons=1000000,**options):
        """Search decoded candidates; leave discovery and existing names intact."""
        if type(max_comparisons) is not int or not 1<=max_comparisons<=10000000:
            raise ValueError("invalid comparison budget")
        graph=build_naming_context(segments,result,code=code,max_candidates=max_candidates,max_cells=max_cells)
        valid=sum(r["context"] is not None for r in graph["rows"])
        if valid*len(self._items)>max_comparisons:
            raise ValueError("similarity comparison budget exceeded")
        rows=[]
        for r in graph["rows"]:
            p=self.search(r["example"],group=group,**options) if r["context"] is not None else dict(
                name_hypothesis=None,status="unscored_layout",alternatives=[],verified_function=False)
            rows.append(dict({k:v for k,v in r.items() if k not in ("example","axes","context")},**p))
        return dict(schema_version=1,backend="knowledge_similarity",address_kind="mapped_addresses",
                    image_sha256=graph["image_sha256"],snapshot_sha256=self.snapshot_sha256,
                    annotations=rows,status_counts=dict(Counter(r["status"] for r in rows)),verified_function=False)

    def discover_axis_anchors(self,segments,*,group=None,storage_order=None,**limits):
        """Independent reference-assisted recovery from exact contiguous axes."""
        from .knowledge_anchors import discover_axis_anchors
        return discover_axis_anchors(self,segments,group=group,storage_order=storage_order,**limits)

    def rank_images(self,segments,result,*,code=None,max_candidates=1000,max_cells=10000000,
                    max_comparisons=1000000,max_distance=.08,min_margin=.02,limit=10):
        """Rank related stored images by distinct mutually unambiguous matches.

        This is a retrieval hint, not automatic lineage attestation. One
        repeated table cannot inflate image similarity. Compare against
        every stored image, without selecting names in advance.
        """
        _thresholds(max_distance,min_margin,True,limit)
        if type(max_comparisons) is not int or not 1<=max_comparisons<=10000000:raise ValueError("invalid comparison budget")
        graph=build_naming_context(segments,result,code=code,max_candidates=max_candidates,max_cells=max_cells)
        queries={}
        for r in graph["rows"]:
            if r["context"] is not None:
                s=_signature(r["example"]);queries.setdefault(fingerprint(s[0]),s)
        if len(queries)*len(self._items)>max_comparisons:raise ValueError("image comparison budget exceeded")
        by_image=defaultdict(dict)
        for id,d,g,n,f,s in self._items:
            if d!=graph["image_sha256"]:by_image[d].setdefault(f,(g,s))
        ranked=[]
        for digest,items in by_image.items():
            edges=defaultdict(list);reverse=defaultdict(list)
            for q,qs in queries.items():
                for f,(g,s) in items.items():
                    dist=(0.,0.) if q==f else _distance(qs,s,allow_resize=True)
                    if dist is not None:
                        score=max(dist);edges[q].append((score,f));reverse[f].append((score,q))
            def unique(opts):
                opts=sorted(opts)
                if opts and opts[0][0]<=max_distance and (len(opts)==1 or opts[1][0]-opts[0][0]>=min_margin):
                    return opts[0]
                return None
            matched=[]
            for q,opts in edges.items():
                best=unique(opts)
                if best is not None:
                    back=unique(reverse[best[1]])
                    if back is not None and back[1]==q and (q==best[1] or _native_peak(queries[q],items[best[1]][1])<=3*max_distance):
                        matched.append(best[0])
            if matched:
                ranked.append(dict(image_sha256=digest,group=next(iter(items.values()))[0],matched=len(matched),
                                   query_unique=len(queries),reference_unique=len(items),
                                   overlap=len(matched)/max(len(queries),len(items)),mean_distance=sum(matched)/len(matched)))
        ranked.sort(key=lambda r:(-r["matched"],-r["overlap"],r["mean_distance"],r["image_sha256"]))
        return dict(backend="knowledge_image_retrieval",image_sha256=graph["image_sha256"],ranked=ranked[:limit],
                    lineage_verified=False,snapshot_sha256=self.snapshot_sha256)


def prioritize_review(similarity,fused=None,*,limit=100,max_rows=100000):
    """Build a bounded review queue; no changes to source or training data."""
    if type(limit) is not int or not 1<=limit<=10000 or type(max_rows) is not int or not 1<=max_rows<=100000:
        raise ValueError("invalid review budget")
    if similarity.get("backend")!="knowledge_similarity" or similarity.get("address_kind")!="mapped_addresses":
        raise ValueError("invalid similarity result")
    rows=similarity.get("annotations")
    if not isinstance(rows,list) or len(rows)>max_rows:raise ValueError("review row budget")
    by={}
    if fused is not None:
        if fused.get("backend")!="fused_function_names" or fused.get("address_kind")!="mapped_addresses" or fused.get("image_sha256")!=similarity.get("image_sha256"):
            raise ValueError("review image mismatch")
        if not isinstance(fused.get("annotations"),list) or len(fused["annotations"])>max_rows:raise ValueError("review row budget")
        for r in fused["annotations"]:
            k=_key(r)
            if k in by:raise ValueError("duplicate fusion key")
            by[k]=r
    queue=[];seen=set()
    for r in rows:
        k=_key(r)
        if k in seen:raise ValueError("duplicate similarity key")
        seen.add(k);other=by.get(k,{})
        name=r.get("name_hypothesis");learned=other.get("name_hypothesis")
        if name is not None and learned is not None and name!=learned:priority,reason=0,"knowledge_model_disagreement"
        elif "conflict" in other.get("status","") or r["status"] in ("ambiguous_similarity","native_detail_conflict"):priority,reason=1,"conflicting_or_ambiguous_evidence"
        elif r["status"]=="unscored_layout":priority,reason=4,"layout_review_required"
        elif name is None and learned is None:priority,reason=2,"unknown_function"
        elif name is None or (fused is not None and learned is None):priority,reason=3,"single_view_or_unattested_lineage"
        else:continue
        queue.append(dict(address=k[0],shape=list(k[1]),datatype=k[2],byte_order=k[3],priority=priority,
                          reason=reason,knowledge_name=name,learned_name=learned,
                          alternatives=r.get("alternatives",[])[:5],reviewed=False,verified_function=False))
    if fused is not None and set(by)!=seen:raise ValueError("review population mismatch")
    queue.sort(key=lambda r:(r["priority"],r["address"],r["shape"],r["datatype"],r["byte_order"]))
    return dict(backend="knowledge_review_queue",image_sha256=similarity["image_sha256"],items=queue[:limit],
                pending=len(queue),truncated=len(queue)>limit,verified_function=False)
