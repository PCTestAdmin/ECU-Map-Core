"""Optional recovery of rare records; not part of the trained hybrid population."""
from hashlib import sha256
from .fast_scan import broad_profiles,scan_inline_keys
from .chain_discovery import recover_record_gaps

FLOAT_CURVES=tuple((1,c,'float32',None,'float32',p) for c in ('uint8','uint16') for p in ((0,1) if c=='uint8' else (0,)))


def scan_special_records(data,seeds=(),*,max_candidates=1000000,max_checks=2000000000):
    """Search one original segment; return hypotheses and independent diagnostics."""
    if not isinstance(data,bytes):raise TypeError('immutable bytes required')
    rows={};reports={}
    for name,profiles,opts in [('bounded_flat',broad_profiles(),{'bounded_flat_axes':True}),('float_curves',FLOAT_CURVES,{'float_sanity':True})]:
        keys,diag=scan_inline_keys(data,profiles=profiles,allow_constant=True,allow_repeated=True,allow_descending=True,max_candidates=max_candidates,max_checks=max_checks,**opts)
        reports[name]=dict(diag,candidate_count=len(keys))
        for k in keys:rows.setdefault(k,[]).append(name)
    gap=recover_record_gaps(data,seeds,allow_flat_axes=True)
    reports['gap']=dict(gap['diagnostics'],candidate_count=len(gap['candidates']))
    gap_obs={}
    for r in gap['candidates']:
        k=(r['data_offset'],*r['shape'],r['datatype'],r['byte_order'])
        rows.setdefault(k,[]).append('gap');gap_obs[k]=r['observations']
    candidates=[{'data_offset':k[0],'shape':[k[1],k[2]],'datatype':k[3],'byte_order':k[4],
                 'sources':sources,'gap_observations':gap_obs.get(k,[]),'verified_axes':False,'verified_function':False}
                for k,sources in sorted(rows.items())]
    return {'schema_version':1,'backend':'special_record_hypotheses','address_kind':'file_offset_bytes','firmware_sha256':sha256(data).hexdigest(),
            'candidates':candidates,'stages':reports,'truncated':any(r['truncated'] for r in reports.values()),'verified_function':False}


def special_record_evidence(segments,hybrid,**options):
    """Derive bracket seeds from Studio native packed records; do not modify hybrid."""
    from .context_transfer import _segments,mapped_digest,_WIDTH
    original=_segments(segments)
    if hybrid.get('backend')!='studio_and_independent_hybrid' or hybrid.get('address_kind')!='mapped_addresses' or hybrid.get('image_sha256')!=mapped_digest(original):
        raise ValueError('hybrid image mismatch')
    known=set();spans=set()
    for bucket in ('candidates','rejected','unscored'):
        for r in hybrid[bucket]:
            k=(r['address'],*r['shape'],r['datatype'],r['byte_order']);known.add(k)
            end=k[0]+k[1]*k[2]*_WIDTH[k[3]]
            for o in r.get('studio_observations',[]):
                native=o['record'];h=native.get('candidate_region_start')
                if native.get('record_layout') in ('candidate:nx,ny,x,y,z','candidate:curve-record') and type(h) is int and 0<=h<native['offset'] and o['scan_base_address']+native['offset']==k[0]:
                    spans.add((o['scan_base_address']+h,end))
    added=[];reports=[]
    for base,data in original:
        seeds=[(a-base,b-base) for a,b in spans if base<=a<b<=base+len(data)]
        out=scan_special_records(data,seeds,**options)
        reports.append({'base_address':base,'stages':out['stages'],'truncated':out['truncated']})
        for r in out['candidates']:
            k=(base+r['data_offset'],*r['shape'],r['datatype'],r['byte_order'])
            if k not in known:added.append(dict(r,address=k[0],segment_base=base))
    return {'schema_version':1,'backend':'special_record_evidence','address_kind':'mapped_addresses','image_sha256':hybrid['image_sha256'],
            'candidates':added,'segment_reports':reports,'truncated':any(r['truncated'] for r in reports),'verified_function':False}
