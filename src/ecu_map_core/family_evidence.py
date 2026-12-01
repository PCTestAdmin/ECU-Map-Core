"""Optional family and direct code evidence alongside the original hybrid output."""
from .context_transfer import _segments,mapped_digest
from .family_intelligence import rank_reference_sources,discover_family_templates
from .family_profiles import fit_family_profiles,scan_family_profiles
from .code_descriptors import recognize_code_descriptors


def _key(r):
    return r['address'],tuple(r['shape']),r['datatype'],r['byte_order']


def recognize_family_evidence(segments,sources=(),*,hybrid=None,include_code=True,
                             preserve_address_gaps=False,min_similarity=.05,min_shared=16,
                             include_prefix_only=False):
    """Route to one source, scan learned profiles and combine distinct evidence.

    The caller must attest same_lineage separately; fingerprint similarity
    alone never grants that status. The original hybrid is not overwritten
    and its ranker is not used to score new candidates.
    """
    original=_segments(segments);digest=mapped_digest(original);known={}
    if any(type(x) is not bool for x in (include_code,preserve_address_gaps,include_prefix_only)):
        raise ValueError('invalid evidence flags')
    if hybrid is not None:
        if hybrid.get('backend')!='studio_and_independent_hybrid' or hybrid.get('address_kind')!='mapped_addresses' or hybrid.get('image_sha256')!=digest:
            raise ValueError('hybrid image mismatch')
        for bucket in ('candidates','rejected','unscored'):
            for r in hybrid[bucket]:
                key=_key(r)
                if key in known and known[key]!=bucket:raise ValueError('conflicting hybrid status')
                known[key]=bucket
    srcs=[]
    for i,s in enumerate(sources):
        if i>=16:raise ValueError('source limit exceeded')
        s=dict(s,segments=_segments(s['segments']))
        srcs.append(s)
    routing=rank_reference_sources(original,srcs,min_similarity=min_similarity,min_shared=min_shared)
    merged={};reports={};unresolved=[]
    def add(rows,method):
        for r in rows:
            k=_key(r)
            if k not in merged:
                if len(merged)>=400000:raise ValueError('combined evidence candidate limit exceeded')
                merged[k]={'address':k[0],'shape':list(k[1]),'datatype':k[2],'byte_order':k[3],
                           'methods':[],'observations':{},'blind_status':known.get(k,'not_detected') if hybrid is not None else 'not_compared',
                           'verified_function':False,'verified_axes':False}
            q=merged[k]
            if method not in q['methods']:q['methods'].append(method)
            q['observations'].setdefault(method,[]).append(r)
    index=routing['selected_source_index']
    if index is not None:
        s=srcs[index];model=fit_family_profiles(s['segments'],s['definitions'])
        p=scan_family_profiles(original,model);reports['family_profiles']=p['diagnostics']
        add(p['candidates'],'family_profiles')
        t=discover_family_templates(s['segments'],original,s['definitions'],same_lineage=s.get('same_lineage',False))
        reports['family_templates']=t['diagnostics']
        add([r for r in t['candidates'] if r['record_bytes_equal'] or include_prefix_only],'family_templates')
    if include_code:
        c=recognize_code_descriptors(original,preserve_address_gaps=preserve_address_gaps)
        reports['code_descriptors']=c['segment_reports'];unresolved=c['unresolved']
        add(c['candidates'],'code_descriptors')
    for r in merged.values():
        r['reference_assisted']=any(m.startswith('family_') for m in r['methods'])
        r['has_independent_code_evidence']='code_descriptors' in r['methods']
        t=r['observations'].get('family_templates',[])
        names=sorted({n for q in t for n in q['matching_name_alternatives']})
        assigned={q['name'] for q in t if q['name'] is not None}
        r['name']=names[0] if len(names)==1 and assigned==set(names) else None
        r['name_alternatives']=names
    return {'schema_version':1,'backend':'family_and_code_evidence','address_kind':'mapped_addresses',
            'image_sha256':digest,'routing':routing,'candidates':list(merged.values()),
            'reports':reports,'unresolved_code_descriptors':unresolved,'verified_function':False}
