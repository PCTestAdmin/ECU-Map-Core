"""Exact reference-assisted transfer of packed payloads between related images."""
from hashlib import sha256
import struct
from bisect import bisect_right

_WIDTH={'uint8':1,'int8':1,'uint16':2,'int16':2,'uint32':4,'int32':4,'float32':4}


def _segments(items):
    items=tuple(sorted(items,key=lambda s:s[0]))
    if not 1<=len(items)<=4096:raise ValueError('invalid segment count')
    end=total=0
    for base,data in items:
        if type(base) is not int or not isinstance(data,bytes) or not data or not end<=base<2**64 or base+len(data)>2**64:
            raise ValueError('invalid or overlapping segments')
        end=base+len(data);total+=len(data)
    if total>128*1024*1024:raise ValueError('image exceeds limit')
    return items


def mapped_digest(segments):
    h=sha256(b'ecu-map-core:mapped-image:v1\0')
    for base,data in _segments(segments):
        h.update(struct.pack('<QQ',base,len(data)));h.update(data)
    return h.hexdigest()


def _unique(segments,needle):
    hit=None
    for base,data in segments:
        pos=data.find(needle)
        if pos<0:continue
        if hit is not None or data.find(needle,pos+1)>=0:return None
        hit=base+pos
    return hit


def transfer_exact_records(source_segments,target_segments,definitions,*,same_lineage=False,
                           contexts=(16,32,64,128,256,512),max_records=10000,max_search_bytes=2**40):
    """Reuse unchanged payload + unique flanking context, including relocations.

    Source definitions and lineage are caller-reviewed, not inferred. Search
    only within mapped segments; never concatenate holes. No scale, axes or
    function verification is transferred. Results are private hypotheses.
    """
    src=_segments(source_segments);dst=_segments(target_segments)
    if definitions.get('address_kind')!='mapped_addresses' or definitions.get('image_sha256')!=mapped_digest(src):
        raise ValueError('source definition mapping/digest mismatch')
    if not 1<=len(contexts)<=8 or any(type(c) is not int or not 16<=c<=512 for c in contexts) or not 1<=max_records<=10000 or not 1<=max_search_bytes<=2**44:
        raise ValueError('invalid transfer limits')
    result={'schema_version':1,'address_kind':'mapped_addresses','image_sha256':mapped_digest(dst),
            'status':'reference_assisted_hypotheses','candidates':[],'rejected':{},'truncated':False,
            'search_bytes_budgeted':0,'verified_function':False}
    if same_lineage is not True:
        result['status']='lineage_not_attested';return result
    bases=[base for base,_ in src];cost=2*sum(len(b) for _,b in src+dst)
    def reject(reason):result['rejected'][reason]=result['rejected'].get(reason,0)+1
    for i,row in enumerate(definitions['candidates']):
        if i>=max_records:
            result.update(truncated=True,stop_reason='record_limit');break
        name=row.get('name')
        if row.get('reviewed') is not True or not isinstance(name,str) or not name.strip() or row.get('packed') is not True or row.get('storage_order') not in ('ROW_DIR','COLUMN_DIR'):
            reject('unreviewed_or_unsupported_record');continue
        at=row['address'];ny,nx=row['shape'];kind=row['datatype'];bo=row['byte_order']
        if any(type(v) is not int for v in (at,ny,nx)) or not 0<=at<2**64 or not 1<=ny<=1024 or not 1<=nx<=1024 or ny*nx>65536 or kind not in _WIDTH or bo not in ('little','big','not_applicable') or (_WIDTH[kind]==1)!=(bo=='not_applicable'):
            reject('invalid_typed_key');continue
        n=ny*nx*_WIDTH[kind];j=bisect_right(bases,at)-1
        if j<0:reject('unmapped_source');continue
        base,b=src[j];offset=at-base;p=None
        for c in sorted(set(contexts)):
            if offset<c or offset+n+c>len(b):continue
            needle=b[offset-c:offset+n+c]
            if min(len(set(needle[:c])),len(set(needle[-c:])))<4:continue
            if result['search_bytes_budgeted']+cost>max_search_bytes:
                result.update(truncated=True,stop_reason='search_budget');break
            result['search_bytes_budgeted']+=cost
            if _unique(src,needle)!=at-c:continue
            p=_unique(dst,needle)
            if p is not None:break
        if result['truncated']:break
        if p is None:reject('no_unique_unchanged_context');continue
        result['candidates'].append({'address':p+c,'source_address':at,'shape':[ny,nx],'datatype':kind,'byte_order':bo,
              'storage_order_hint':row['storage_order'],'name':name,'context_bytes':c,'status':'exact_context_transfer_hypothesis',
              'unit':None,'factor':None,'offset':None,'verified_function':False})
    names={}
    for row in result['candidates']:
        k=(row['address'],tuple(row['shape']),row['datatype'],row['byte_order'])
        names.setdefault(k,set()).add(row['name'])
    for row in result['candidates']:
        k=(row['address'],tuple(row['shape']),row['datatype'],row['byte_order'])
        if len(names[k])>1:row.update(name=None,alternatives=sorted(names[k]),status='conflicting_reference_names')
    return result
