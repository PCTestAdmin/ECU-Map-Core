"""Reference-assisted map and axis relocation using unique contextual templates."""
from collections import defaultdict
from bisect import bisect_left,bisect_right
import math
import struct
import numpy as np
from .context_transfer import _segments,mapped_digest,_WIDTH as WIDTH


def _locate(segments,patterns,limit):
    groups=defaultdict(list)
    for p in patterns:groups[p[:8]].append(p)
    if not groups:return {},0
    prefixes=np.sort(np.frombuffer(b''.join(groups),dtype='<u8'))
    hits={};ambiguous=set();work=0
    for base,data in segments:
        if len(data)<8:continue
        view=np.ndarray((len(data)-7,),dtype='<u8',buffer=data,strides=(1,))
        for start in range(0,len(view),262144):
            v=view[start:start+262144];idx=np.searchsorted(prefixes,v)
            ok=idx<len(prefixes);ok[ok]&=prefixes[idx[ok]]==v[ok]
            for i in np.flatnonzero(ok):
                at=start+int(i)
                for p in groups[data[at:at+8]]:
                    work+=1
                    if work>limit:raise ValueError('context comparison budget exceeded')
                    if p in ambiguous or not data.startswith(p,at):continue
                    if p in hits:del hits[p];ambiguous.add(p)
                    else:hits[p]=base+at
    return hits,work


def _anchor_locations(segments,tokens,limit):
    if not tokens:return {},0
    prefixes=np.unique(np.frombuffer(b''.join(p[:8] for p in tokens),dtype='<u8'))
    hits={};ambiguous=set();work=0
    for base,data in segments:
        if len(data)<32:continue
        view=np.ndarray((len(data)-31,),dtype='<u8',buffer=data,strides=(1,))
        for start in range(0,len(view),262144):
            v=view[start:start+262144];idx=np.searchsorted(prefixes,v)
            ok=idx<len(prefixes);ok[ok]&=prefixes[idx[ok]]==v[ok]
            ids=np.flatnonzero(ok);work+=len(ids)
            if work>limit:raise ValueError('anchor comparison budget exceeded')
            for i in ids:
                at=start+int(i);p=data[at:at+32]
                if p not in tokens or p in ambiguous:continue
                if p in hits:del hits[p];ambiguous.add(p)
                else:hits[p]=base+at
    return hits,work


def _read(segments,bases,at,n):
    j=bisect_right(bases,at)-1
    if j<0:raise ValueError('unmapped span')
    base,data=segments[j];p=at-base
    if n<0 or p+n>len(data):raise ValueError('unmapped span')
    return data[p:p+n]


def _typed(at,n,kind,bo):
    return (type(at) is int and 0<=at<2**64 and type(n) is int and 1<=n<=65536 and
            kind in WIDTH and bo in ('little','big','not_applicable') and (WIDTH[kind]==1)==(bo=='not_applicable'))


def transfer_linked_records(source_segments,target_segments,definitions,*,same_lineage=False,
                            contexts=(16,32,64,128),max_records=10000,max_comparisons=10000000,max_anchor_gap=4096):
    """Find maps and exact axis storage independently, with abstention.

    Source definitions must include reviewed axis storage metadata. Changed
    payloads need two unique flanks with matching spacing and all axis links.
    No target definitions or known target addresses are supplied.
    """
    src=_segments(source_segments);dst=_segments(target_segments)
    if definitions.get('address_kind')!='mapped_addresses' or definitions.get('image_sha256')!=mapped_digest(src):raise ValueError('source image mismatch')
    if type(same_lineage) is not bool or not 1<=len(contexts)<=6 or any(type(c) is not int or not 16<=c<=256 for c in contexts) or type(max_records) is not int or not 1<=max_records<=10000 or type(max_comparisons) is not int or not 1<=max_comparisons<=20000000:raise ValueError('invalid limits')
    out={'schema_version':1,'backend':'linked_reference_transfer','address_kind':'mapped_addresses','image_sha256':mapped_digest(dst),'candidates':[],'rejected':{},'truncated':False,'verified_function':False}
    if type(max_anchor_gap) is not int or not 0<=max_anchor_gap<=16384:raise ValueError('invalid anchor gap')
    if not same_lineage:out['status']='lineage_not_attested';return out
    if mapped_digest(src)==out['image_sha256']:raise ValueError('source is identical to target')
    sb=[a for a,_ in src];db=[a for a,_ in dst];patterns=set();records=[];axes_cache={};bytes_budget=0
    def reject(k):out['rejected'][k]=out['rejected'].get(k,0)+1
    def read(at,n):return _read(src,sb,at,n)
    def add(at,n):
        nonlocal bytes_budget
        if not 16<=n<=262144:return None
        try:p=read(at,n)
        except ValueError:return None
        if len(set(p))<8 or len(set(p[:8]))<3:return None
        if p not in patterns:
            bytes_budget+=len(p)
            if bytes_budget>128*1024*1024:raise ValueError('template memory budget exceeded')
            patterns.add(p)
        return p,at
    def exact(at,n):
        return [(p,at-p[1]) for c in (0,*sorted(set(contexts))) if (p:=add(at-c,n+2*c)) is not None]
    for i,r in enumerate(definitions['candidates']):
        if i>=max_records:out['truncated']=True;break
        at=r.get('address');start=r.get('record_start');shape=r.get('shape');kind=r.get('datatype');bo=r.get('byte_order');name=r.get('name');axes=r.get('axes')
        if r.get('reviewed') is not True or r.get('packed') is not True or not isinstance(name,str) or not name.strip() or len(name)>1024 or not isinstance(shape,(list,tuple)) or len(shape)!=2 or any(type(n) is not int or not 1<=n<=1024 for n in shape) or not _typed(at,math.prod(shape),kind,bo) or type(start) is not int or not 0<=start<=at or at-start>16384 or not isinstance(axes,(list,tuple)) or len(axes)!=(1 if shape[0]==1 else 2):reject('invalid_record');continue
        size=math.prod(shape)*WIDTH[kind];end=at+size;axis_keys=[]
        try:
            read(start,end-start)
            for j,a in enumerate(axes):
                k=(a['address'],a['count'],a['datatype'],a['byte_order'])
                if not _typed(*k) or k[1]!=(shape[1] if j==0 else shape[0]):raise ValueError('invalid axis')
                n=k[1]*WIDTH[k[2]];read(k[0],n)
                if start<at and not start<=k[0]<=at-n:raise ValueError('axis outside inline prefix')
                axis_keys.append(k)
        except (ValueError,KeyError,TypeError):reject('invalid_axis_or_source_span');continue
        for k in axis_keys:
            if k not in axes_cache:axes_cache[k]=exact(k[0],k[1]*WIDTH[k[2]])
        full=exact(start,end-start);flanks=[]
        for c in sorted(set(contexts)):
            l=add(start-c,at-start+c);rr=add(end,c)
            if l is not None and rr is not None:flanks.append((l,rr,c))
        records.append((r,at,start,size,axis_keys,full,flanks))
    a,w1=_locate(src,patterns,max_comparisons);b,w2=_locate(dst,patterns,max_comparisons-w1)
    work=w1+w2
    # Independent globally unique sparse anchors; no reuse of target metadata.
    if sum(max(0,(len(raw)-32)//32+1) for _,raw in src)>250000:raise ValueError('anchor sample budget exceeded')
    tokens={raw[p:p+32] for _,raw in src for p in range(0,len(raw)-31,32) if len(set(raw[p:p+32]))>=8}
    aa,wa=_anchor_locations(src,tokens,max_comparisons-work);work+=wa
    bb,wb=_anchor_locations(dst,tokens,max_comparisons-work);work+=wb
    anchors=sorted((p,bb[t]-p) for t,p in aa.items() if t in bb);starts=[p for p,d in anchors]
    out.update(comparisons=work,template_count=len(patterns),anchor_count=len(anchors))
    def bracket(at,n,allow_change=False):
        l=bisect_right(starts,at-32)-1;r=bisect_left(starts,at+n)
        if l<0 or r==len(starts):return None
        left,d=anchors[l];right,e=anchors[r]
        if d!=e or at-left-32>max_anchor_gap or right-at-n>max_anchor_gap:return None
        try:
            old=_read(src,sb,left,right+32-left);new=_read(dst,db,left+d,right+32-left)
        except ValueError:return None
        p=at-left
        unchanged=old[p:p+n]==new[p:p+n]
        if unchanged:return at+d,True
        if allow_change and old[:p]==new[:p] and old[p+n:]==new[p+n:]:return at+d,False
        return None
    def hit(p):return b[p[0]] if a.get(p[0])==p[1] and p[0] in b else None
    def possible(items):return {h+d for p,d in items if (h:=hit(p)) is not None}
    axes_mapped={k:possible(items) for k,items in axes_cache.items()}
    for k in axes_mapped:
        h=bracket(k[0],k[1]*WIDTH[k[2]])
        if h is not None:axes_mapped[k].add(h[0])
    for r,at,start,size,axis_keys,full,flanks in records:
        exact_hits={p+at-start for p in possible(full)};paired=set()
        for l,rr,c in flanks:
            x,y=hit(l),hit(rr)
            if x is not None and y==x+(at-start+c)+size:
                try:
                    read(start-c,at-start+size+2*c)
                    _read(dst,db,x,at-start+size+2*c)
                except ValueError:continue
                paired.add(x+at-start+c)
        h=bracket(start,at-start+size,allow_change=True)
        if h is not None:
            (exact_hits if h[1] else paired).add(h[0]+at-start)
        proposals=exact_hits|paired
        if len(proposals)!=1:reject('no_unique_record_location');continue
        dest=next(iter(proposals));changed=dest not in exact_hits
        try:
            raw=_read(dst,db,dest,size)
            if r['datatype']=='float32' and not all(math.isfinite(v) for v in struct.unpack(('>' if r['byte_order']=='big' else '<')+str(math.prod(r['shape']))+'f',raw)):raise ValueError('nonfinite payload')
            if start<at and _read(dst,db,dest-(at-start),at-start)!=read(start,at-start):raise ValueError('changed inline prefix')
        except ValueError:reject('invalid_target_payload');continue
        mapped=[]
        for k in axis_keys:
            pos=dest+(k[0]-at) if start<at else (next(iter(axes_mapped[k])) if len(axes_mapped[k])==1 else None)
            if pos is not None:
                n=k[1]*WIDTH[k[2]]
                try:
                    if _read(dst,db,pos,n)!=read(k[0],n):pos=None
                except ValueError:pos=None
            mapped.append({'address':pos,'count':k[1],'datatype':k[2],'byte_order':k[3],'source_address':k[0]})
        complete=all(x['address'] is not None for x in mapped)
        if changed and not complete:reject('changed_payload_without_axes');continue
        out['candidates'].append({'address':dest,'shape':list(r['shape']),'datatype':r['datatype'],'byte_order':r['byte_order'],'name':None if out['truncated'] else r['name'],'name_alternatives':[r['name']],'source_address':at,'axes':mapped,'all_axes_located':complete,'payload_changed':raw!=read(at,size),'evidence':'exact_record_or_anchor_context' if not changed else 'paired_context_and_axes','verified_function':False,'verified_axes':False})
    groups=defaultdict(list)
    for r in out['candidates']:groups[(r['address'],tuple(r['shape']),r['datatype'],r['byte_order'])].append(r)
    for rows in groups.values():
        names=sorted({n for r in rows for n in r['name_alternatives']});axis_sets={tuple((a['address'],a['count'],a['datatype'],a['byte_order']) for a in r['axes']) for r in rows}
        if len(names)>1 or len(axis_sets)>1:
            for r in rows:r.update(name=None,name_alternatives=names,all_axes_located=False,axis_conflict=True)
    return out
