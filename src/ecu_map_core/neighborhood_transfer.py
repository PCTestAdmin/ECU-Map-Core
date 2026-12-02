"""Reference transfer via unique contexts and independent ordered neighborhoods.

No target definitions, learned weights, addresses or calibration values are
bundled. Source metadata must be reviewed and bound to its mapped image.
"""
from bisect import bisect_left,bisect_right
from collections import Counter,defaultdict
import math
from .context_transfer import _segments,mapped_digest,_WIDTH as W
from .landmark_alignment import _records,_key
from .similar_records import _values


class _Image:
    def __init__(self,segments):
        self.segments=segments;self.bases=[a for a,_ in segments]
    def segment(self,at,n):
        j=bisect_right(self.bases,at)-1
        return j if j>=0 and n>0 and at+n<=self.bases[j]+len(self.segments[j][1]) else None
    def read(self,at,n):
        j=self.segment(at,n)
        if j is None:return None
        a,raw=self.segments[j];return raw[at-a:at-a+n]


class _Matcher:
    def __init__(self,src,dst,max_search_bytes,max_cells,max_checks):
        self.src=src;self.dst=dst;self.max_search_bytes=max_search_bytes
        self.max_cells=max_cells;self.max_checks=max_checks
        self.search_bytes=self.cells=self.checks=0;self.cache={}
    def unique(self,image,needle):
        if needle is None or len(needle)<8 or len(set(needle))<4:return None
        key=image,needle
        if key in self.cache:return self.cache[key]
        self.checks+=1
        if self.checks>self.max_checks:raise ValueError("context check budget exceeded")
        result=None
        for base,raw in image.segments:
            self.search_bytes+=len(raw)
            if self.search_bytes>self.max_search_bytes:raise ValueError("context search byte budget exceeded")
            p=raw.find(needle)
            if p<0:continue
            if result is not None or raw.find(needle,p+1)>=0:
                result=None;break
            result=base+p
        self.cache[key]=result
        return result
    def exact(self,at,n):
        out=set()
        for c in (0,16,32,64):
            raw=self.src.read(at-c,n+2*c)
            if self.unique(self.src,raw)!=at-c:continue
            p=self.unique(self.dst,raw)
            if p is not None:out.add(p+c)
        return out
    def paired(self,at,n):
        out=set()
        for c in (16,32,64):
            left=self.src.read(at-c,c);right=self.src.read(at+n,c)
            if self.unique(self.src,left)!=at-c or self.unique(self.src,right)!=at+n:continue
            l=self.unique(self.dst,left);r=self.unique(self.dst,right)
            if l is not None and r==l+c+n and self.dst.segment(l,2*c+n) is not None:
                out.add(l+c)
        return out
    def compare(self,at,p,n,t,b,threshold,axis=False):
        old=self.src.read(at,n*W[t]);new=self.dst.read(p,n*W[t])
        if old is None or new is None:return False
        self.cells+=2*n
        if self.cells>self.max_cells:raise ValueError("numeric comparison budget exceeded")
        try:x=_values(old,t,b);y=_values(new,t,b)
        except ValueError:return False
        if old==new:return True
        if axis:
            def direction(v):
                if all(a==b for a,b in zip(v,v[1:])):return 0
                if all(a<=b for a,b in zip(v,v[1:])):return 1
                if all(a>=b for a,b in zip(v,v[1:])):return -1
                return None
            d=direction(x)
            if d is None or d!=direction(y):return False
        scale=max(max(x)-min(x),.1*max(map(abs,x)),1.)
        e=[abs(a-b)/scale for a,b in zip(x,y)]
        return max(e)<=3*threshold and math.sqrt(sum(v*v for v in e)/len(e))<=threshold


class _Neighborhood:
    """Only unambiguous exact spans can seed this non-recursive index."""
    def __init__(self,matcher,anchors):
        self.m=matcher;by=defaultdict(set)
        for at,n,p in anchors:by[at].add((n,p))
        self.rows=sorted((at,*next(iter(v))) for at,v in by.items() if len(v)==1)
        self.starts=[r[0] for r in self.rows]
    def locate(self,at,n,max_gap):
        j=bisect_left(self.starts,at);k=bisect_left(self.starts,at+n)
        if not j or k==len(self.rows):return None
        left,ln,lp=self.rows[j-1];right,rn,rp=self.rows[k]
        if left+ln>at or at-left-ln>max_gap or right-at-n>max_gap or lp-left!=rp-right:
            return None
        p=at+lp-left
        if self.m.src.segment(left,right+rn-left) is None or self.m.dst.segment(lp,rp+rn-lp) is None:
            return None
        return p


def transfer_neighborhood_records(source_segments,target_segments,definitions,*,same_lineage=False,
                                  max_gap=1024,max_distance=.08,max_search_bytes=2**34,
                                  max_cells=10000000,max_checks=200000,max_records=10000):
    """Transfer records and external axes through independent exact landmarks.

    Search exact full records and paired unique flanks first, then try a
    common displacement between exact neighboring records. Inferred hits
    never seed more inferred hits. Changed payloads must pass typed numeric
    checks; inline non-axis prefix bytes must remain identical. External
    axes are located separately; unresolved axes remain unresolved.
    """
    src,dst=_segments(source_segments),_segments(target_segments)
    sd,td=mapped_digest(src),mapped_digest(dst)
    if sd==td or definitions.get("address_kind")!="mapped_addresses" or definitions.get("image_sha256")!=sd:
        raise ValueError("source image mismatch")
    if type(same_lineage) is not bool or type(max_gap) is not int or not 1<=max_gap<=131072 or type(max_distance) not in (int,float) or not math.isfinite(max_distance) or not 0<max_distance<=.25:
        raise ValueError("invalid transfer options")
    for v,cap in ((max_search_bytes,2**40),(max_cells,100000000),(max_checks,1000000),(max_records,10000)):
        if type(v) is not int or not 1<=v<=cap:raise ValueError("invalid transfer budget")
    m=_Matcher(_Image(src),_Image(dst),max_search_bytes,max_cells,max_checks)
    rows=[];rejected=Counter();axes=set()
    for i,r in enumerate(_records(definitions)):
        if i>=max_records:raise ValueError("record budget exceeded")
        at=r["address"];start=r["record_start"];n=math.prod(r["shape"]);t=r["datatype"];b=r["byte_order"]
        if len(r["name"])>256 or r.get("storage_order") not in ("ROW_DIR","COLUMN_DIR") or m.src.read(start,at-start+n*W[t]) is None:
            rejected["unsupported_layout"]+=1;continue
        aa=[(a["address"],a["count"],a["datatype"],a["byte_order"]) for a in r["axes"]]
        if any(m.src.read(p,c*W[k]) is None for p,c,k,o in aa):
            rejected["unmapped_source_axis"]+=1;continue
        if start<at:
            spans=sorted((p,p+c*W[k]) for p,c,k,o in aa)
            if any(x[1]>y[0] for x,y in zip(spans,spans[1:])):
                rejected["overlapping_inline_axes"]+=1;continue
        else:axes.update(aa)
        rows.append((r,at,start,n,t,b,aa))
    def valid(row,p):
        r,at,start,n,t,b,aa=row;shift=p-start
        if m.dst.read(p,at-start+n*W[t]) is None or not m.compare(at,at+shift,n,t,b,max_distance):return False
        if start<at:
            cursor=start
            for a,c,k,o in sorted(aa):
                if a>cursor and m.src.read(cursor,a-cursor)!=m.dst.read(cursor+shift,a-cursor):return False
                if not m.compare(a,a+shift,c,k,o,max_distance,axis=True):return False
                cursor=a+c*W[k]
            if cursor<at and m.src.read(cursor,at-cursor)!=m.dst.read(cursor+shift,at-cursor):return False
        return True
    exact={};direct={};anchors=[]
    for i,row in enumerate(rows):
        r,at,start,n,t,b,aa=row;size=at-start+n*W[t]
        ex={p for p in m.exact(start,size) if valid(row,p)}
        pair={p for p in m.paired(start,size) if valid(row,p)}
        exact[i]=ex;direct[i]=ex|pair
        if len(ex)==1 and len(direct[i])==1:anchors.append((start,size,next(iter(ex))))
    neighborhood=_Neighborhood(m,anchors)
    axis_exact={};axis_direct={};axis_anchors=[]
    for a,c,t,b in sorted(axes):
        key=(a,c,t,b);size=c*W[t]
        ex={p for p in m.exact(a,size) if m.compare(a,p,c,t,b,max_distance,axis=True)}
        pair={p for p in m.paired(a,size) if m.compare(a,p,c,t,b,max_distance,axis=True)}
        axis_exact[key]=ex;axis_direct[key]=ex|pair
        if len(ex)==1 and len(axis_direct[key])==1:axis_anchors.append((a,size,next(iter(ex))))
    axis_neighborhood=_Neighborhood(m,axis_anchors);mapped_axes={}
    for key,locations in axis_direct.items():
        a,c,t,b=key
        if len(locations)==1:
            p=next(iter(locations));mapped_axes[key]=(p,"exact_context" if p in axis_exact[key] else "paired_context")
        elif not locations:
            p=axis_neighborhood.locate(a,c*W[t],max_gap)
            if p is not None and m.compare(a,p,c,t,b,max_distance,axis=True):mapped_axes[key]=(p,"exact_neighbors")
    grouped=defaultdict(list)
    for i,row in enumerate(rows):
        r,at,start,n,t,b,aa=row;locations=direct[i];method=None
        if not locations:
            p=neighborhood.locate(start,at-start+n*W[t],max_gap)
            if p is not None and valid(row,p):locations={p};method="exact_neighbors"
        if not locations:rejected["no_location"]+=1;continue
        for p in sorted(locations):
            shift=p-start;ax=[]
            for key in aa:
                a,c,k,o=key
                ap,am=(a+shift,"inline") if start<at else mapped_axes.get(key,(None,"unresolved"))
                ax.append(dict(address=ap,count=c,datatype=k,byte_order=o,method=am))
            item=dict(address=at+shift,shape=list(r["shape"]),datatype=t,byte_order=b,
                      name=r["name"] if same_lineage and len(locations)==1 else None,
                      name_alternatives=[r["name"]],axes=ax,storage_order=r["storage_order"],
                      method=method or ("exact_context" if p in exact[i] else "paired_context"),
                      location_ambiguous=len(locations)>1,verified_function=False,verified_axes=False)
            grouped[_key(item)].append(item)
    candidates=[];ambiguous=[]
    for k,items in sorted(grouped.items()):
        names=sorted({n for r in items for n in r["name_alternatives"]})
        layouts={_layout(r) for r in items};bad=len(names)>1 or len(layouts)>1 or any(r["location_ambiguous"] for r in items)
        out=dict(items[0],name_alternatives=names,observations=items,axis_conflict=len(layouts)>1)
        if bad:out.update(name=None,axes=[] if len(layouts)>1 else out["axes"])
        out["all_axes_located"]=bool(out["axes"]) and not out["axis_conflict"] and all(a["address"] is not None for a in out["axes"])
        (ambiguous if bad else candidates).append(out)
    return dict(schema_version=1,backend="neighborhood_reference_transfer",address_kind="mapped_addresses",
                image_sha256=td,source_image_sha256=sd,same_lineage=same_lineage,candidates=candidates,
                ambiguous=ambiguous,rejected=dict(rejected),exact_record_anchors=len(anchors),
                exact_axis_anchors=len(axis_anchors),search_bytes_budgeted=m.search_bytes,
                compared_cells=m.cells,context_checks=m.checks,truncated=False,reference_assisted=True,
                verified_function=False)


def _layout(r):
    return tuple((a["address"],a["count"],a["datatype"],a["byte_order"]) for a in r["axes"]),r["storage_order"]
