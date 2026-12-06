"""Anchor-constrained reconstruction of adjacent headerless calibration records."""
from bisect import bisect_left,bisect_right
from collections import Counter,defaultdict
from .context_transfer import _segments,mapped_digest,_WIDTH as W
from .headerless_gaps import _templates,_seed_gaps
from .layout_catalog import _direction
from .similar_records import _values


def _dimensions(prefix,axes,lo,hi,charge):
    xw=W[axes[0][0]]
    if len(axes)==1:
        charge()
        nx,rem=divmod(prefix,xw)
        if not rem and lo<=nx<=hi:yield 1,nx
    else:
        yw=W[axes[1][0]]
        for nx in range(lo,hi+1):
            charge()
            rest=prefix-nx*xw
            if rest<=0:break
            ny,rem=divmod(rest,yw)
            if not rem and lo<=ny<=hi:yield ny,nx


def recover_headerless_chains(segments,boundaries,catalog,payload_anchors,*,
                              min_axis=2,max_axis=64,max_gap=65536,
                              max_records_per_gap=64,use_direction=True,
                              allow_flat_axes=False,max_seeds=100000,
                              max_checks=2000000,max_cells=10000000,
                              max_edges=100000,max_states=100000):
    """Find complete X[/Y]/Z tilings between occupied spans.

    Each payload anchor must come from a separate digest-bound observation
    (for example a static code target). Every anchor inside a gap is used
    exactly once, in increasing order. No target labels or axis values
    enter the search. No guessed padding or unknown extra records.
    Competing complete paths are retained as a compact graph rather than
    selecting a preferred segmentation. No partial path is promoted.
    Records shared by every complete path of an ambiguous chain are also
    exposed separately in consensus_candidates (not verified records).
    """
    for n,lo,hi in ((min_axis,2,64),(max_axis,2,64),(max_gap,4,65536),
                    (max_records_per_gap,2,256),(max_seeds,1,100000),
                    (max_checks,1,10000000),(max_cells,1,100000000),
                    (max_edges,1,200000),(max_states,1,200000)):
        if type(n) is not int or not lo<=n<=hi:raise ValueError("invalid chain recovery limit")
    if min_axis>max_axis or type(use_direction) is not bool or type(allow_flat_axes) is not bool:
        raise ValueError("invalid chain recovery options")
    src=_segments(segments);digest=mapped_digest(src);patterns=_templates(catalog)
    if (not isinstance(payload_anchors,dict) or payload_anchors.get("address_kind")!="mapped_addresses"
            or payload_anchors.get("image_sha256")!=digest):
        raise ValueError("payload anchor image mismatch")
    anchors=payload_anchors.get("addresses")
    if not isinstance(anchors,list) or len(anchors)>100000:
        raise ValueError("invalid payload anchors")
    bases=[a for a,_ in src]
    for at in anchors:
        if type(at) is not int:raise ValueError("invalid payload anchor")
        i=bisect_right(bases,at)-1
        if i<0 or at>=bases[i]+len(src[i][1]):raise ValueError("unmapped payload anchor")
    if len(set(anchors))!=len(anchors):raise ValueError("duplicate payload anchor")
    anchors=sorted(anchors)
    checks=cells=edges=states=gaps=0
    candidates=[];ambiguous=[];consensus=[];reports=[];rejected=Counter()
    def charge():
        nonlocal checks
        checks+=1
        if checks>max_checks:raise ValueError("chain geometry budget exceeded")
    def decode(raw,p,n,t,b):
        nonlocal cells
        cells+=n
        if cells>max_cells:raise RuntimeError("chain cell budget exceeded")
        return _values(raw[p:p+n*W[t]],t,b)
    for i,left,right in _seed_gaps(src,boundaries,max_gap,max_seeds):
        gaps+=1
        aa=anchors[bisect_left(anchors,left):bisect_left(anchors,right)]
        if not aa:
            rejected["no_payload_anchors"]+=1;continue
        if len(aa)>max_records_per_gap:raise ValueError("chain record budget exceeded")
        base,data=src[i];raw=data[left-base:right-base]
        # Node = record index and next record start. Since each layer uses
        # exactly one anchor, cycles are impossible.
        layers=[];front={left};states+=1
        if states>max_states:raise ValueError("chain state budget exceeded")
        for j,at in enumerate(aa):
            nxt=aa[j+1] if j+1<len(aa) else right
            layer=defaultdict(list);next_front=set()
            for start in sorted(front):
                seen={}
                if start>=at:continue
                for (kind,bo,ax),observed in sorted(patterns.items()):
                    for ny,nx in _dimensions(at-start,ax,min_axis,max_axis,charge):
                        end=at+ny*nx*W[kind]
                        if (j+1==len(aa) and end!=right) or (j+1<len(aa) and end>=nxt):
                            continue
                        dims=[nx] if len(ax)==1 else [nx,ny]
                        cursor=start;axes=[];valid=True
                        try:
                            for n,(t,b,d) in zip(dims,ax):
                                v=decode(raw,cursor-left,n,t,b);direction=_direction(v)
                                if (not allow_flat_axes and direction=="flat") or (use_direction and direction!=d):
                                    valid=False;break
                                axes.append(dict(address=cursor,count=n,datatype=t,byte_order=b,direction=direction))
                                cursor+=n*W[t]
                            if not valid:continue
                            if cursor!=at:raise ValueError("axis extent mismatch")
                            decode(raw,at-left,nx*ny,kind,bo)
                        except RuntimeError as exc:
                            raise ValueError(str(exc)) from exc
                        except ValueError:
                            continue
                        key=(end,ny,nx,kind,bo,tuple((a["address"],a["count"],a["datatype"],a["byte_order"]) for a in axes))
                        if key in seen:
                            seen[key]["observed_shape"]|=(ny,nx) in observed
                            continue
                        edges+=1
                        if edges>max_edges:raise ValueError("chain edge budget exceeded")
                        seen[key]=dict(address=at,shape=[ny,nx],datatype=kind,byte_order=bo,
                                       axes=axes,record_start=start,record_end=end,
                                       observed_shape=(ny,nx) in observed,payload_anchor_matched=True,
                                       gap=[left,right],chain_index=j,name=None,
                                       verified_axes=False,verified_function=False)
                for row in seen.values():
                    end=row["record_end"];layer[start].append(row)
                    if end not in next_front:
                        states+=1
                        if states>max_states:raise ValueError("chain state budget exceeded")
                        next_front.add(end)
            layers.append(layer);front=next_front
            if not front:break
        if len(layers)!=len(aa) or right not in front:
            rejected["no_complete_chain"]+=1;continue
        # Count paths in reverse, saturating at two. Keep only edges on a
        # full left-to-right path. No exponential enumeration of chains.
        counts={right:1};viable=[]
        for layer in reversed(layers):
            prev={};kept=[]
            for start,rows in layer.items():
                for row in rows:
                    n=counts.get(row["record_end"],0)
                    if n:
                        prev[start]=min(2,prev.get(start,0)+n);kept.append(row)
            viable.extend(kept);counts=prev
        n=counts.get(left,0)
        if not n:
            rejected["no_complete_chain"]+=1;continue
        viable.sort(key=lambda r:(r["chain_index"],r["record_start"],r["record_end"],
                                  r["shape"],r["datatype"],r["byte_order"],
                                  tuple((a["address"],a["datatype"],a["byte_order"]) for a in r["axes"])))
        # Each complete path uses exactly one edge per anchor layer.
        # After reverse pruning, every retained edge belongs to a complete
        # path. A singleton layer therefore occurs in every complete path,
        # independently of the saturated path count or other layers.
        layer_sizes=Counter(row["chain_index"] for row in viable)
        shared=[]
        for row in viable:
            row["chain_unique"]=n==1
            row["record_consensus"]=layer_sizes[row["chain_index"]]==1
            if row["record_consensus"]:shared.append(row)
        (candidates if n==1 else ambiguous).extend(viable)
        if n>1:consensus.extend(shared)
        reports.append(dict(gap=[left,right],anchor_count=len(aa),complete_paths_capped=n,
                            viable_edges=len(viable),unique=n==1,
                            consensus_records=len(shared)))
    return dict(schema_version=1,backend="headerless_chain_recovery",
                address_kind="mapped_addresses",image_sha256=digest,
                candidates=candidates,ambiguous=ambiguous,chains=reports,
                consensus_candidates=consensus,
                diagnostics=dict(gaps_examined=gaps,templates=len(patterns),
                                 geometry_checks=checks,compared_cells=cells,
                                 graph_edges=edges,graph_states=states,
                                 rejected=dict(rejected),truncated=False),
                reference_assisted=True,verified_function=False)
