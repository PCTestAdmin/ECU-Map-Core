"""Expose pre-fusion code-backed descriptors from the pinned Studio core."""
from bisect import bisect_right
import math
from .context_transfer import _segments,mapped_digest
from .studio_backend import _installed_version


def _axis_summary(axis):
    values=tuple(float(v) for v in axis.values)
    if not values or not all(math.isfinite(v) for v in values):
        raise ValueError('invalid axis values')
    diff=[b-a for a,b in zip(values,values[1:])]
    mean=sum(abs(v) for v in diff)/len(diff) if diff else 0.0
    variance=sum((abs(v)-mean)**2 for v in diff)/len(diff) if diff else 0.0
    return {'first':values[0],'last':values[-1],'span':max(values)-min(values),
            'zero_step_fraction':sum(v==0 for v in diff)/len(diff) if diff else 0.0,
            'nondecreasing_fraction':sum(v>=0 for v in diff)/len(diff) if diff else 0.0,
            'step_regularity':1/(1+math.sqrt(variance)/max(mean,1e-30)) if diff else 0.0}


def descriptor_rows(data,calls):
    """Preserve code-supported shapes, retain unresolved type alternatives."""
    from ecu_studio.core.tricore_refs import cell_widths
    bounds=sorted(set(calls)|set(getattr(calls,'named',()))|{a.header for c in calls.values() for a in (c.x_axis,c.y_axis) if a}|{len(data)})
    widths=cell_widths(calls,bounds);rows=[];unresolved=[]
    for at,c in sorted(calls.items()):
        nx=c.x_axis.count;ny=c.y_axis.count if c.y_axis else 1
        if not 1<=nx<=1024 or not 1<=ny<=1024 or nx*ny>65536:continue
        axes=[{'offset':a.offset,'count':a.count,'width':a.width,'header_offset':a.header,'datatype_hypotheses':(['float32'] if a.dtype=='f32' else ['uint'+str(a.width*8),'int'+str(a.width*8)]),'byte_order':'not_applicable' if a.width==1 else 'little','numeric_summary':_axis_summary(a)} for a in (c.x_axis,c.y_axis) if a]
        if any(not 0<=a['offset']<=len(data)-a['count']*a['width'] for a in axes):continue
        width=widths.get(at)
        nxt=bounds[bisect_right(bounds,at)] if bisect_right(bounds,at)<len(bounds) else len(data)
        base={'data_offset':at,'shape':[ny,nx],'axes':axes,'routine_offset':None if c.pointer else c.callee,'call_sites':list(c.sites),'pointer_descriptor':c.pointer,'record':c.record,'prelookup':c.prelookup,'pre_scope':c.pre_scope,'axis_state':c.axis_state,'verified_function':False,'verified_axes':False,'width_source':'routine_load' if c.cell_width is not None and width==c.cell_width else 'upstream_boundary_or_routine_vote','routine_group_id':None if c.pointer or type(c.callee) is not int or c.callee<0 else c.callee,'routine_cell_width_known':c.cell_width is not None,'routine_cell_signed_known':c.cell_signed is not None,'curve_mode':c.curve}
        if width not in (1,2,4) or not 0<=at<=min(nxt,len(data))-nx*ny*width:
            unresolved.append(dict(base,reason='unresolved_cell_width'));continue
        types=(['int'+str(width*8)] if c.cell_signed is True else ['uint'+str(width*8)] if c.cell_signed is False else ['uint'+str(width*8),'int'+str(width*8)])
        for kind in types:
            rows.append(dict(base,datatype=kind,byte_order='not_applicable' if width==1 else 'little',end_offset=at+nx*ny*width,type_ambiguous=len(types)>1))
    return rows,unresolved


def recognize_code_descriptors(segments,*,preserve_address_gaps=False,max_candidates=100000):
    """Directly reuse actual upstream descriptor extraction, before fusion.

    This is a separate architecture-gated evidence path, not verified maps.
    No inferred name or scaling. Unknown signedness and axes remain alternatives.
    """
    _installed_version()
    from ecu_studio.core.architecture import detect_architecture,TRICORE
    from ecu_studio.core.tricore_refs import call_descriptors
    original=_segments(segments);inputs=original
    if type(preserve_address_gaps) is not bool or type(max_candidates) is not int or not 1<=max_candidates<=100000:raise ValueError('invalid descriptor limits')
    if preserve_address_gaps:
        start=original[0][0];end=original[-1][0]+len(original[-1][1])
        if end-start>32*1024*1024:raise ValueError('diagnostic image exceeds limit')
        raw=bytearray(b'\xff'*(end-start))
        for base,data in original:raw[base-start:base-start+len(data)]=data
        inputs=((start,bytes(raw)),)
    rows=[];unresolved=[];reports=[]
    def contains(at,n):return any(base<=at and at+n<=base+len(raw) for base,raw in original)
    for base,data in inputs:
        arch=detect_architecture(data)
        if arch.name!=TRICORE:
            reports.append({'base_address':base,'architecture':arch.name,'status':'not_supported_by_this_descriptor_path'});continue
        calls=call_descriptors(data,0,len(data));rr,uu=descriptor_rows(data,calls)
        def mapped(r):
            at=base+r['data_offset'];end=base+r.get('end_offset',r['data_offset']+1)
            if not contains(at,end-at) or any(not contains(base+a['offset'],a['count']*a['width']) for a in r['axes']):return None
            return dict(r,address=at,axes=[dict(a,address=base+a['offset'],header_address=base+a['header_offset']) for a in r['axes']],scan_base_address=base)
        for r in rr:
            q=mapped(r)
            if q is not None:rows.append(q)
        for r in uu:
            q=mapped(r)
            if q is not None:unresolved.append(q)
        if len(rows)+len(unresolved)>max_candidates:raise ValueError('descriptor budget exceeded')
        reports.append({'base_address':base,'architecture':arch.name,'descriptor_count':len(calls),'typed_hypotheses':len(rr),'unresolved':len(uu)})
    return {'schema_version':1,'backend':'studio_code_descriptors','address_kind':'mapped_addresses','image_sha256':mapped_digest(original),'candidates':rows,'unresolved':unresolved,'segment_reports':reports,'verified_function':False,'truncated':None}
