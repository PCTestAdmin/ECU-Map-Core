"""Expanded reference inventory. Keep independent size evidence separate."""
import math
import struct
from collections import Counter
from .reference import (_fields, _TYPES, _RESERVED, _decode, load_a2l,
                        parse_firmware, verify_identity)
from .context_transfer import _segments, mapped_digest

TYPE_NAMES = {'UBYTE':'uint8','SBYTE':'int8','UWORD':'uint16','SWORD':'int16',
              'ULONG':'uint32','SLONG':'int32','FLOAT32_IEEE':'float32'}


def _width(kind):
    if kind not in _TYPES:
        raise ValueError('unsupported datatype')
    return struct.calcsize(_TYPES[kind])


def _bo(kind, order):
    return 'not_applicable' if _width(kind)==1 else ('little' if order=='MSB_LAST' else 'big')


def _axis(image, at, count, typ, order):
    _decode(image,at,count,typ,order)
    return {'address':at,'count':count,'datatype':TYPE_NAMES[typ],
            'byte_order':_bo(typ,order)}


def packed_reference(image, ref, axes, layouts, order):
    """Explicit direct packed layouts only; no implicit alignment inference."""
    if order not in ('MSB_FIRST','MSB_LAST'):
        raise ValueError('invalid byte order')
    dim=1 if ref.kind=='CURVE' else 2 if ref.kind=='MAP' else 0
    if not dim or len(ref.axes)!=dim:
        raise ValueError('axis count mismatch')
    dims=dict(zip('XY',(a[1] for a in ref.axes)))
    if any(type(n) is not int or not 1<=n<=1024 for n in dims.values()) or math.prod(dims.values())>65536:
        raise ValueError('invalid dimensions')
    mode={a[0] for a in ref.axes}
    axis_rows={};counts={};ptr=ref.address;payload=None;counted=0;count_fields=[]
    if mode=={'COM_AXIS'}:
        fields=list(_fields(layouts[ref.layout]))
        if len(fields)!=1 or fields[0][0]!='FNC_VALUES':
            raise ValueError('unsupported external payload layout')
        for axis,(_,count,name) in zip(dims,ref.axes):
            at,layout,maximum=axes[name];f=list(_fields(layouts[layout]))
            if count!=maximum:
                raise ValueError('external declared length mismatch')
            origin=at;count_seen=False;vector=None
            for key,_,typ,*params in f:
                if key=='RESERVED':
                    if typ not in _RESERVED:raise ValueError('unsupported reserved')
                    at+=_RESERVED[typ]
                elif key=='NO_AXIS_PTS_X' and not count_seen and vector is None:
                    if typ=='FLOAT32_IEEE' or _decode(image,at,1,typ,order)[0]!=count:
                        raise ValueError('external count mismatch')
                    at+=_width(typ);counted+=1;count_seen=True
                elif key=='AXIS_PTS_X' and vector is None and params==['INDEX_INCR','DIRECT']:
                    vector=_axis(image,at,count,typ,order);at+=count*_width(typ)
                else:
                    raise ValueError('unsupported external axis layout')
            if vector is None or f[-1][0]!='AXIS_PTS_X':
                raise ValueError('unsupported external axis layout')
            image.read(origin,at-origin)
            axis_rows[axis]=vector
    elif mode=={'STD_AXIS'}:
        fields=list(_fields(layouts[ref.layout]))
    else:
        raise ValueError('mixed or fixed axes unsupported')
    for f in fields:
        key,_,typ=f[:3]
        if key=='RESERVED':
            if typ not in _RESERVED:
                raise ValueError('unsupported reserved')
            ptr+=_RESERVED[typ];continue
        w=_width(typ)
        if key.startswith('NO_AXIS_PTS_'):
            axis=key[-1]
            if axis not in dims or axis in counts or typ=='FLOAT32_IEEE' or _decode(image,ptr,1,typ,order)[0]!=dims[axis]:
                raise ValueError('inline count mismatch')
            counts[axis]=dims[axis];counted+=1
            count_fields.append([ptr-ref.address,TYPE_NAMES[typ],_bo(typ,order),dims[axis]])
            ptr+=w
        elif key.startswith('AXIS_PTS_'):
            axis=key[-1]
            if axis not in counts or axis in axis_rows or f[3:]!=['INDEX_INCR','DIRECT']:
                raise ValueError('unsupported inline axis')
            axis_rows[axis]=_axis(image,ptr,dims[axis],typ,order);ptr+=dims[axis]*w
        elif key=='FNC_VALUES':
            if payload is not None or set(axis_rows)!=set(dims) or f[3] not in ('ROW_DIR','COLUMN_DIR') or f[4]!='DIRECT':
                raise ValueError('unsupported payload')
            n=math.prod(dims.values());_decode(image,ptr,n,typ,order)
            payload={'address':ptr,'datatype':TYPE_NAMES[typ],
                     'byte_order':_bo(typ,order),'storage_order':f[3]}
            ptr+=n*w
    if payload is None or fields[-1][0]!='FNC_VALUES':
        raise ValueError('payload must be final')
    if ref.blob_size is not None and ref.blob_size!=ptr-ref.address:
        raise ValueError('declared size mismatch')
    if ref.blob_size is None and counted!=dim:
        raise ValueError('missing size without all raw counts')
    image.read(ref.address,ptr-ref.address)
    payload.update(shape=[dims.get('Y',1),dims['X']],name=ref.name,
                   kind=ref.kind,record_start=ref.address,record_end=ptr,
                   axes=[axis_rows[a] for a in dims],external=mode=={'COM_AXIS'},
                   packed=True,reviewed=False,
                   evidence_grade='size_corroborated' if ref.blob_size is not None else 'count_corroborated_no_blob',
                   raw_counts=counted,count_fields=count_fields)
    return payload


def inventory(image, refs, axes, layouts, order):
    """Inventory technical layout hypotheses; never certify functional labels."""
    rows=[];rejected=Counter()
    for ref in refs:
        try:
            rows.append(packed_reference(image,ref,axes,layouts,order))
        except (ValueError,KeyError,IndexError,struct.error) as exc:
            rejected[str(exc)]+=1
    return rows,dict(rejected)


def ingest_reference_inventory(a2l_text, firmware_lines, *, include_count_only=False):
    """Return original mapped segments and a private, digest-bound document.

    The EPK must match. Count-only records require explicit opt-in.
    A caller must review source records before passing them to a naming bank.
    Existing strict ingestion APIs retain their original semantics.
    """
    if type(include_count_only) is not bool:
        raise ValueError('invalid evidence option')
    refs,axes,layouts,order,epk,at=load_a2l(a2l_text)
    image=parse_firmware(firmware_lines);verify_identity(image,epk,at)
    segments=_segments(image.segments)
    rows,rejected=inventory(image,refs,axes,layouts,order)
    sizes=Counter(r['evidence_grade'] for r in rows)
    if not include_count_only:
        rows=[r for r in rows if r['evidence_grade']=='size_corroborated']
    return segments,{'schema_version':1,'address_kind':'mapped_addresses',
                     'image_sha256':mapped_digest(segments),'candidates':rows,
                     'evidence_counts':dict(sizes),'rejected':rejected,
                     'include_count_only':include_count_only,
                     'identity_check':'matched_epk','verified_function':False}
