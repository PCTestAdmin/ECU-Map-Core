"""Reference-assisted, relocation-aware hypotheses from unique local anchors."""
from bisect import bisect_left,bisect_right
import numpy as np
from .context_transfer import _segments,mapped_digest,_WIDTH


def _collect(segments,wanted,prefixes,width,hit_limit):
    found={};ambiguous=set();checks=0
    for base,raw in segments:
        if len(raw)<width:continue
        view=np.ndarray((len(raw)-width+1,),dtype='<u8',buffer=raw,strides=(1,))
        for start in range(0,len(view),262144):
            chunk=view[start:start+262144]
            ix=np.searchsorted(prefixes,chunk)
            mask=ix<len(prefixes)
            mask[mask]&=prefixes[ix[mask]]==chunk[mask]
            hits=np.flatnonzero(mask)
            checks+=len(hits)
            if checks>hit_limit:raise ValueError('anchor prefix hit budget exceeded')
            for i in hits:
                p=start+int(i);token=raw[p:p+width]
                if token not in wanted or token in ambiguous:continue
                if token in found:
                    del found[token];ambiguous.add(token)
                else:found[token]=base+p
    return found,checks


def transfer_anchored_records(source_segments,target_segments,definitions,*,same_lineage=False,
                              stride=32,anchor_bytes=32,max_gap=4096,max_anchors=250000,
                              max_prefix_hits=5000000,max_records=10000):
    """Transfer unchanged packed payloads between explicitly related images.

    Two globally unique exact anchors bracket the payload at equal displacement.
    The bracket must fit within one original mapped segment in each image.
    Payload bytes must also match exactly. No axis, scale or function proof.
    """
    src=_segments(source_segments);dst=_segments(target_segments)
    if definitions.get('address_kind')!='mapped_addresses' or definitions.get('image_sha256')!=mapped_digest(src):
        raise ValueError('source mapping/digest mismatch')
    if any(type(v) is not int for v in (stride,anchor_bytes,max_gap,max_anchors,max_prefix_hits,max_records)) or not (16<=stride<=1024 and 16<=anchor_bytes<=64 and 0<=max_gap<=16384 and 1<=max_anchors<=250000 and 1<=max_prefix_hits<=10000000 and 1<=max_records<=10000):
        raise ValueError('invalid anchor limits')
    out={'schema_version':1,'address_kind':'mapped_addresses','image_sha256':mapped_digest(dst),
         'status':'anchored_reference_hypotheses','candidates':[],'rejected':{},'truncated':False,
         'anchor_count':0,'verified_function':False}
    if same_lineage is not True:
        out['status']='lineage_not_attested';return out
    sampled=sum(max(0,(len(raw)-anchor_bytes)//stride+1) for _,raw in src)
    if sampled>max_anchors:raise ValueError('source anchor budget exceeded')
    wanted={raw[p:p+anchor_bytes] for _,raw in src for p in range(0,len(raw)-anchor_bytes+1,stride)
            if len(set(raw[p:p+anchor_bytes]))>=8}
    if not wanted:
        out['status']='no_eligible_anchors';return out
    prefixes=np.unique(np.frombuffer(b''.join(t[:8] for t in wanted),dtype='<u8'))
    a,ac=_collect(src,wanted,prefixes,anchor_bytes,max_prefix_hits)
    b,bc=_collect(dst,wanted,prefixes,anchor_bytes,max_prefix_hits)
    pairs=sorted((at,b[t]-at) for t,at in a.items() if t in b)
    starts=[p[0] for p in pairs]
    out.update(anchor_count=len(pairs),prefix_hits=ac+bc)
    sb=[p[0] for p in src];db=[p[0] for p in dst]
    def span(segments,bases,at,end):
        j=bisect_right(bases,at)-1
        if j<0 or end>segments[j][0]+len(segments[j][1]):return None
        return segments[j][0],segments[j][1]
    def reject(reason):out['rejected'][reason]=out['rejected'].get(reason,0)+1
    for i,row in enumerate(definitions['candidates']):
        if i>=max_records:
            out.update(truncated=True,stop_reason='record_limit');break
        name=row.get('name');at=row.get('address');shape=row.get('shape');kind=row.get('datatype');bo=row.get('byte_order')
        if row.get('reviewed') is not True or row.get('packed') is not True or not isinstance(name,str) or not name.strip():
            reject('unreviewed_record');continue
        if type(at) is not int or at<0 or not isinstance(shape,(list,tuple)) or len(shape)!=2 or any(type(v) is not int or not 1<=v<=1024 for v in shape) or shape[0]*shape[1]>65536 or kind not in _WIDTH or bo not in ('little','big','not_applicable') or (_WIDTH[kind]==1)!=(bo=='not_applicable'):
            reject('invalid_key');continue
        size=shape[0]*shape[1]*_WIDTH[kind]
        l=bisect_right(starts,at-anchor_bytes)-1;r=bisect_left(starts,at+size)
        if l<0 or r==len(starts):reject('no_bracket');continue
        left,ld=pairs[l];right,rd=pairs[r]
        if ld!=rd or at-left-anchor_bytes>max_gap or right-at-size>max_gap:
            reject('discordant_or_distant_anchors');continue
        old=span(src,sb,left,right+anchor_bytes);new=span(dst,db,left+ld,right+ld+anchor_bytes)
        if old is None or new is None:reject('unmapped_bracket');continue
        dest=at+ld
        if old[1][at-old[0]:at-old[0]+size]!=new[1][dest-new[0]:dest-new[0]+size]:
            reject('changed_payload');continue
        out['candidates'].append({'address':dest,'source_address':at,'shape':list(shape),'datatype':kind,'byte_order':bo,
              'name':name,'left_gap':at-left-anchor_bytes,'right_gap':right-at-size,
              'status':'anchored_unchanged_payload_hypothesis','verified_function':False,
              'unit':None,'factor':None,'offset':None})
    names={}
    for row in out['candidates']:
        key=(row['address'],tuple(row['shape']),row['datatype'],row['byte_order'])
        names.setdefault(key,set()).add(row['name'])
    for row in out['candidates']:
        key=(row['address'],tuple(row['shape']),row['datatype'],row['byte_order'])
        if len(names[key])>1:row.update(name=None,alternatives=sorted(names[key]),status='conflicting_reference_names')
    return out


def compare_anchor_hypotheses(hybrid,transfer):
    """Return separate reference proposals annotated by prior blind-search status.

    Never modify or relabel the blind result, nor count reference hits as
    autonomous discoveries. A matching typed key does not establish its name.
    """
    if (hybrid.get('backend')!='studio_and_independent_hybrid' or
            hybrid.get('address_kind')!='mapped_addresses' or
            transfer.get('address_kind')!='mapped_addresses' or
            hybrid.get('image_sha256')!=transfer.get('image_sha256') or
            not hybrid.get('image_sha256')):
        raise ValueError('hybrid and transfer image mismatch')
    def key(row):
        return (row['address'],tuple(row['shape']),row['datatype'],row['byte_order'])
    seen={}
    for bucket in ('candidates','rejected','unscored'):
        for row in hybrid[bucket]:
            k=key(row)
            if k in seen and seen[k]!=bucket:raise ValueError('conflicting hybrid selection status')
            seen[k]=bucket
    rows=[]
    for row in transfer['candidates']:
        rows.append(dict(row,blind_status=seen.get(key(row),'not_detected'),
                         reference_assisted=True,verified_function=False))
    return {'schema_version':1,'status':'separate_reference_hypotheses',
            'address_kind':'mapped_addresses','image_sha256':transfer['image_sha256'],
            'candidates':rows,'blind_inline_truncated':hybrid.get('inline_truncated'),
            'reference_truncated':transfer.get('truncated'),
            'verified_function':False}
