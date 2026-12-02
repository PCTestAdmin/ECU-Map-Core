"""Local reference-template retrieval with full source record uniqueness."""
from collections import defaultdict
import numpy as np
from .context_transfer import _segments,mapped_digest,_WIDTH as WIDTH


def _read(segments,at,n):
    for base,data in segments:
        if base<=at and at+n<=base+len(data):
            return data[at-base:at-base+n]
    raise ValueError('unmapped record')


def _locate(segments,patterns,max_hits):
    # Index eight-byte prefixes and verify complete templates, at every
    # alignment phase. Count occurrences across all real segments.
    prefixes=defaultdict(list)
    for p in patterns:prefixes[p[:8]].append(p)
    if not prefixes:return {},0
    values=np.sort(np.frombuffer(b''.join(prefixes),dtype='<u8'))
    hits={};ambiguous=set();work=0
    for base,data in segments:
        if len(data)<8:continue
        view=np.ndarray((len(data)-7,),dtype='<u8',buffer=data,strides=(1,))
        for start in range(0,len(view),262144):
            v=view[start:start+262144];idx=np.searchsorted(values,v)
            ok=idx<len(values);ok[ok]&=values[idx[ok]]==v[ok]
            for i in np.flatnonzero(ok):
                at=start+int(i)
                for p in prefixes[data[at:at+8]]:
                    work+=1
                    if work>max_hits:raise ValueError('template comparison budget exceeded')
                    if p in ambiguous or not data.startswith(p,at):continue
                    if p in hits:del hits[p];ambiguous.add(p)
                    else:hits[p]=base+at
    return hits,work


def discover_named_templates(source_segments,target_segments,definitions,*,same_lineage=False,
                             max_records=10000,max_comparisons=5000000):
    """Find unique complete inline templates or distinctive headerless payloads.

    Source metadata is caller-reviewed and bound to a mapped image. No target
    addresses, dimensions or definitions are supplied. A cross-lineage match
    offers alternatives, never an assigned name. No verified axes, function,
    storage order, scaling or units are inferred.
    """
    src=_segments(source_segments);dst=_segments(target_segments)
    if definitions.get('address_kind')!='mapped_addresses' or definitions.get('image_sha256')!=mapped_digest(src):
        raise ValueError('source image mismatch')
    if any(type(x) is not int for x in (max_records,max_comparisons)) or not 1<=max_records<=10000 or not 1<=max_comparisons<=10000000:
        raise ValueError('invalid limits')
    if type(same_lineage) is not bool:raise ValueError('invalid lineage attestation')
    out={'schema_version':1,'backend':'reference_template_discovery','address_kind':'mapped_addresses',
         'image_sha256':mapped_digest(dst),'same_lineage':same_lineage,'candidates':[],
         'rejected':{},'truncated':False,'verified_function':False}
    def reject(s):out['rejected'][s]=out['rejected'].get(s,0)+1
    pats=defaultdict(list)
    for i,r in enumerate(definitions['candidates']):
        if i>=max_records:out['truncated']=True;break
        name=r.get('name');at=r.get('address');start=r.get('record_start')
        shape=r.get('shape');kind=r.get('datatype');bo=r.get('byte_order')
        if r.get('reviewed') is not True or r.get('packed') is not True or not isinstance(name,str) or not name.strip() or len(name)>1024:
            reject('unreviewed');continue
        if type(at) is not int or type(start) is not int or not 0<=start<=at or at-start>16384 or not isinstance(shape,(list,tuple)) or len(shape)!=2 or any(type(n) is not int or not 1<=n<=1024 for n in shape) or shape[0]*shape[1]>65536 or kind not in WIDTH or bo not in ('little','big','not_applicable') or (WIDTH[kind]==1)!=(bo=='not_applicable'):
            reject('invalid_record');continue
        size=shape[0]*shape[1]*WIDTH[kind];n=at-start+size
        if not 16<=n<=65536:reject('template_length');continue
        try:p=_read(src,start,n)
        except ValueError:reject('unmapped_source');continue
        # Reject repetitive patterns, including constant external payloads.
        if len(set(p))<8 or len(set(p[:8]))<3:reject('uninformative_template');continue
        pats[p].append((start,at-start,tuple(shape),kind,bo,name))
    a,w1=_locate(src,pats,max_comparisons)
    b,w2=_locate(dst,pats,max_comparisons-w1)
    out.update(comparisons=w1+w2,eligible_templates=len(pats))
    grouped=defaultdict(list)
    for p,rows in pats.items():
        if p not in a or p not in b:reject('missing_or_nonunique_template');continue
        for start,delta,shape,kind,bo,name in rows:
            if a[p]!=start:reject('source_template_conflict');continue
            grouped[(b[p]+delta,shape,kind,bo)].append((name,start,delta,len(p)))
    for (at,shape,kind,bo),obs in sorted(grouped.items()):
        names=sorted({x[0] for x in obs});inline=any(x[2]>0 for x in obs)
        out['candidates'].append({'address':at,'shape':list(shape),'datatype':kind,'byte_order':bo,
            'name':names[0] if len(names)==1 and same_lineage and not out['truncated'] else None,
            'name_alternatives':names,'evidence':'unique_full_inline_template' if inline else 'unique_payload_template',
            'observations':[{'source_record_start':s,'payload_delta':d,'template_bytes':n} for _,s,d,n in obs],
            'verified_function':False})
    return out


def search_reference_bank(target_segments,sources,*,hybrid=None,max_records=10000,max_comparisons=10000000):
    """Search up to 16 distinct source images, preserve conflicts and provenance.

    Each source supplies segments, definitions, and optional same_lineage
    attestation. Distinct image counts are not independent lineage counts.
    Existing hybrid results are never modified or silently relabelled.
    """
    dst=_segments(target_segments);digest=mapped_digest(dst)
    if type(max_comparisons) is not int or not 1<=max_comparisons<=10000000:raise ValueError('invalid bank budget')
    known={}
    def key(r):return r['address'],tuple(r['shape']),r['datatype'],r['byte_order']
    if hybrid is not None:
        if hybrid.get('backend')!='studio_and_independent_hybrid' or hybrid.get('address_kind')!='mapped_addresses' or hybrid.get('image_sha256')!=digest:
            raise ValueError('hybrid image mismatch')
        for bucket in ('candidates','rejected','unscored'):
            for r in hybrid[bucket]:
                k=key(r)
                if k in known and known[k]!=bucket:raise ValueError('conflicting hybrid status')
                known[k]=bucket
    grouped=defaultdict(list);seen=set();reports=[];work=0;truncated=False
    for i,s in enumerate(sources):
        if i>=16:raise ValueError('reference bank source limit')
        src=_segments(s['segments']);source_digest=mapped_digest(src)
        if source_digest==digest:raise ValueError('source is identical to target')
        if source_digest in seen:raise ValueError('duplicate source image')
        seen.add(source_digest)
        if work>=max_comparisons:raise ValueError('reference bank comparison budget exceeded')
        r=discover_named_templates(src,dst,s['definitions'],same_lineage=s.get('same_lineage',False),
                                   max_records=max_records,max_comparisons=max_comparisons-work)
        work+=r['comparisons'];truncated|=r['truncated']
        reports.append({'source_index':i,'candidate_count':len(r['candidates']),'truncated':r['truncated'],
                        'comparisons':r['comparisons'],'rejected':r['rejected']})
        for row in r['candidates']:grouped[key(row)].append((i,row))
    if not seen:raise ValueError('empty reference bank')
    rows=[]
    for (at,shape,kind,bo),items in sorted(grouped.items()):
        names=sorted({n for _,r in items for n in r['name_alternatives']})
        proposed=names[0] if len(names)==1 and not truncated and any(r['name']==names[0] for _,r in items) else None
        rows.append({'address':at,'shape':list(shape),'datatype':kind,'byte_order':bo,'name':proposed,
                     'name_alternatives':names,'source_image_count':len(items),
                     'source_observations':[{'source_index':i,'evidence':r['evidence'],'observations':r['observations'],
                                             'name_alternatives':r['name_alternatives']} for i,r in items],
                     'blind_status':known.get((at,shape,kind,bo),'not_detected') if hybrid is not None else 'not_compared',
                     'reference_assisted':True,'verified_function':False})
    return {'schema_version':1,'backend':'reference_template_bank','address_kind':'mapped_addresses',
            'image_sha256':digest,'candidates':rows,'source_reports':reports,'comparisons':work,
            'truncated':truncated,'verified_function':False}
