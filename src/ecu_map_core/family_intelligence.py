"""Local content-defined firmware routing and source-trained inline axis templates."""
from collections import defaultdict
from bisect import bisect_right
import math
import numpy as np
from .context_transfer import _segments,mapped_digest,_WIDTH as WIDTH

_DT={'uint8':'u1','int8':'i1','uint16':'u2','int16':'i2','uint32':'u4','int32':'i4','float32':'f4'}


def firmware_sketch(segments,*,sample_bits=9,max_tokens=262144):
    """Private relocation-tolerant sampled set of informative 32-byte shingles."""
    if type(sample_bits) is not int or not 8<=sample_bits<=16 or type(max_tokens) is not int or not 1<=max_tokens<=262144:
        raise ValueError('invalid sketch limits')
    segments=_segments(segments);tokens=set();mask=(1<<sample_bits)-1
    for _,raw in segments:
        if len(raw)<32:continue
        n=len(raw)-31
        views=[np.ndarray((n,),dtype='<u8',buffer=raw,offset=q,strides=(1,)) for q in (0,8,16,24)]
        for start in range(0,n,262144):
            a,b,c,d=[v[start:start+262144] for v in views]
            h=(a*np.uint64(0x9E3779B185EBCA87))^(b*np.uint64(0xC2B2AE3D27D4EB4F))^(c*np.uint64(0x165667B19E3779F9))^(d*np.uint64(0x85EBCA77C2B2AE63))
            h^=h>>np.uint64(33);h*=np.uint64(0xff51afd7ed558ccd);h^=h>>np.uint64(33)
            for i in np.flatnonzero((h&np.uint64(mask))==0):
                p=start+int(i)
                if len(set(raw[p:p+32]))<8:continue
                tokens.add(int(h[i]))
                if len(tokens)>max_tokens:raise ValueError('sketch token budget exceeded')
    return {'schema_version':1,'sample_bits':sample_bits,'image_sha256':mapped_digest(segments),'tokens':sorted(tokens),'mapped_bytes':sum(len(b) for _,b in segments)}


def rank_reference_sources(target_segments,sources,*,min_similarity=.05,min_shared=16,max_sources=16):
    """Rank private source images without target metadata; resemblance is not lineage proof."""
    if not math.isfinite(min_similarity) or not 0<=min_similarity<=1 or type(min_shared) is not int or not 1<=min_shared<=100000 or type(max_sources) is not int or not 1<=max_sources<=16:raise ValueError('invalid routing options')
    target=firmware_sketch(target_segments);a=set(target['tokens']);rows=[];seen=set()
    for i,source in enumerate(sources):
        if i>=max_sources:raise ValueError('source limit exceeded')
        sk=firmware_sketch(source['segments']);sd=sk['image_sha256']
        if sd in seen or sd==target['image_sha256']:raise ValueError('identical or duplicate source')
        seen.add(sd);b=set(sk['tokens']);shared=len(a&b);union=len(a|b);score=shared/union if union else 0.
        rows.append({'source_index':i,'similarity':score,'shared_tokens':shared,'eligible':score>=min_similarity and shared>=min_shared,'source_token_count':len(b)})
    rows.sort(key=lambda r:(-r['similarity'],-r['shared_tokens'],r['source_index']))
    return {'schema_version':1,'backend':'content_defined_reference_routing','image_sha256':target['image_sha256'],'sources':rows,'selected_source_index':next((r['source_index'] for r in rows if r['eligible']),None),'target_token_count':len(a),'verified_lineage':False}


def _read(segments,bases,at,n):
    j=bisect_right(bases,at)-1
    if j<0 or at+n>bases[j]+len(segments[j][1]):raise ValueError('unmapped span')
    p=at-bases[j];return segments[j][1][p:p+n]


def _occurrences(segments,patterns,*,max_comparisons=5000000,max_occurrences=100000):
    groups=defaultdict(list)
    for p in patterns:groups[p[:8]].append(p)
    out=defaultdict(list);work=hits=0
    if not groups:return out,work
    prefixes=np.sort(np.frombuffer(b''.join(groups),dtype='<u8'))
    for base,data in segments:
        if len(data)<8:continue
        view=np.ndarray((len(data)-7,),dtype='<u8',buffer=data,strides=(1,))
        for start in range(0,len(view),262144):
            v=view[start:start+262144];idx=np.searchsorted(prefixes,v);ok=idx<len(prefixes);ok[ok]&=prefixes[idx[ok]]==v[ok]
            for i in np.flatnonzero(ok):
                p=start+int(i)
                for pattern in groups[data[p:p+8]]:
                    work+=1
                    if work>max_comparisons:raise ValueError('template comparison budget exceeded')
                    if data.startswith(pattern,p):
                        hits+=1
                        if hits>max_occurrences:raise ValueError('template occurrence budget exceeded')
                        out[pattern].append(base+p)
    return out,work


def _numeric(raw,kind,bo):
    a=np.frombuffer(raw,dtype=('>' if bo=='big' else '<')+_DT[kind]).astype(np.float64)
    return a if np.isfinite(a).all() else None


def discover_family_templates(source_segments,target_segments,definitions,*,same_lineage=False,
                              min_prefix=12,max_records=10000,
                              max_comparisons=5000000,max_occurrences=100000,max_candidates=100000):
    """Find all informative reviewed inline count/axis prefixes, independent of payload.

    Repeated exact full records provide geometry evidence, not unique names.
    Only a globally unique full match with attested lineage can assign a name
    hypothesis. Prefix-only matches never assign a name.
    """
    src=_segments(source_segments);dst=_segments(target_segments);sb=[p for p,_ in src];db=[p for p,_ in dst]
    if definitions.get('address_kind')!='mapped_addresses' or definitions.get('image_sha256')!=mapped_digest(src):raise ValueError('source image mismatch')
    digest=mapped_digest(dst)
    if digest==mapped_digest(src):raise ValueError('identical source and target')
    if type(same_lineage) is not bool or type(min_prefix) is not int or not 8<=min_prefix<=128:raise ValueError('invalid template settings')
    for x,cap in ((max_records,10000),(max_comparisons,10000000),(max_occurrences,250000),(max_candidates,100000)):
        if type(x) is not int or not 1<=x<=cap:raise ValueError('invalid template limits')
    patterns=defaultdict(list);skipped=defaultdict(int);template_bytes=0
    for i,r in enumerate(definitions['candidates']):
        if i>=max_records:raise ValueError('record limit exceeded')
        at=r.get('address');start=r.get('record_start');shape=r.get('shape');kind=r.get('datatype');bo=r.get('byte_order');name=r.get('name');axes=r.get('axes')
        if (r.get('reviewed') is not True or r.get('packed') is not True or type(at) is not int or type(start) is not int or not 0<=start<at or not min_prefix<=at-start<=16384 or not isinstance(shape,(list,tuple)) or len(shape)!=2 or any(type(n) is not int or not 1<=n<=1024 for n in shape) or math.prod(shape)>65536 or kind not in WIDTH or bo not in ('little','big','not_applicable') or (WIDTH[kind]==1)!=(bo=='not_applicable') or not isinstance(name,str) or not name.strip() or len(name)>1024 or not isinstance(axes,(list,tuple)) or len(axes) not in (1,2) or (len(axes)==1 and shape[0]!=1)):
            skipped['unsupported_record']+=1;continue
        valid=True
        for j,a in enumerate(axes):
            aa=a.get('address');n=a.get('count');t=a.get('datatype');b=a.get('byte_order')
            if type(aa) is not int or type(n) is not int or n!=(shape[1] if j==0 else shape[0]) or t not in WIDTH or b not in ('little','big','not_applicable') or (WIDTH[t]==1)!=(b=='not_applicable') or not start<=aa<=at-n*WIDTH[t]:valid=False;break
        if not valid:skipped['unsupported_axis']+=1;continue
        size=math.prod(shape)*WIDTH[kind]
        try:full=_read(src,sb,start,at-start+size)
        except ValueError:skipped['unmapped_source']+=1;continue
        prefix=full[:at-start];z=full[at-start:]
        if len(set(prefix))<6 or len(set(prefix[:8]))<3 or _numeric(z,kind,bo) is None:skipped['uninformative_prefix']+=1;continue
        template_bytes+=len(full)
        if template_bytes>128*1024*1024:raise ValueError('template memory limit exceeded')
        patterns[prefix].append((r,z))
    aa,w1=_occurrences(src,patterns,max_comparisons=max_comparisons,max_occurrences=max_occurrences)
    bb,w2=_occurrences(dst,patterns,max_comparisons=max_comparisons-w1,max_occurrences=max_occurrences)
    full_patterns={p+z for p,items in patterns.items() for _,z in items}
    fa,w3=_occurrences(src,full_patterns,max_comparisons=max_comparisons-w1-w2,max_occurrences=max_occurrences)
    fb,w4=_occurrences(dst,full_patterns,max_comparisons=max_comparisons-w1-w2-w3,max_occurrences=max_occurrences)
    rows={};checks=0
    for p,items in patterns.items():
        for loc in bb.get(p,()):
            at=loc+len(p)
            for r,z in items:
                checks+=1
                if checks>max_comparisons:raise ValueError('candidate comparison budget exceeded')
                kind=r['datatype'];bo=r['byte_order'];shape=tuple(r['shape']);key=(at,shape,kind,bo)
                try:raw=_read(dst,db,at,len(z))
                except ValueError:continue
                if _numeric(raw,kind,bo) is None:continue
                full=p+z;exact=raw==z
                strong=exact and fa.get(full)==[r['record_start']] and fb.get(full)==[loc]
                if key not in rows:
                    if len(rows)>=max_candidates:raise ValueError('candidate limit exceeded')
                    rows[key]={'address':at,'shape':list(shape),'datatype':kind,'byte_order':bo,'observations':[],'name_alternatives':set(),'supported_names':set(),'axis_sets':set(),'full_record_exact':False,'record_bytes_equal':False,'matching_names':set(),'verified_function':False,'verified_axes':False}
                q=rows[key];q['full_record_exact']|=strong;q['record_bytes_equal']|=exact
                if exact:q['matching_names'].add(r['name'])
                q['axis_sets'].add(tuple((loc+a['address']-r['record_start'],a['count'],a['datatype'],a['byte_order']) for a in r['axes']))
                q['name_alternatives'].add(r['name'])
                if strong:q['supported_names'].add(r['name'])
                q['observations'].append({'source_record_start':r['record_start'],'prefix_bytes':len(p),'exact_unique_record':strong,'record_bytes_equal':exact})
    out=[]
    for q in rows.values():
        names=sorted(q.pop('supported_names'));alternatives=sorted(q.pop('name_alternatives'));axis_sets=q.pop('axis_sets');q['matching_name_alternatives']=sorted(q.pop('matching_names'))
        q['name_alternatives']=alternatives
        q['name']=names[0] if same_lineage and len(names)==1 and q['matching_name_alternatives']==names and len(axis_sets)==1 else None
        q['supported_name_alternatives']=names
        q['axes']=[{'address':a,'count':n,'datatype':t,'byte_order':b} for a,n,t,b in next(iter(axis_sets))] if len(axis_sets)==1 else []
        q['axis_conflict']=len(axis_sets)!=1;q['reference_assisted']=True;out.append(q)
    return {'schema_version':1,'backend':'family_template_discovery','address_kind':'mapped_addresses','image_sha256':digest,'candidates':out,'diagnostics':{'eligible_prefixes':len(patterns),'comparisons':w1+w2+w3+w4,'candidate_comparisons':checks,'skipped':dict(skipped)},'verified_function':False,'truncated':False}
