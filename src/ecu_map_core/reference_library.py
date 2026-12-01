"""Combined reference naming proposals from complete records and local landmarks."""
from .context_transfer import _segments,mapped_digest
from .landmark_alignment import align_linked_records,_records,_merge,_key
from .template_bank import discover_named_templates


def recognize_reference_library(target_segments,sources,*,hybrid=None,mode='union',
                                max_comparisons=10000000,max_work=20000000,
                                max_search_bytes=2**36):
    """Combine source observations without altering independent recognition.

    Modes: templates (globally unique records), landmarks (ordered local
    brackets), union (both), agreement (both methods support a typed key).
    Agreement is not independent proof; both methods examine related bytes.
    A nonconflicting name hypothesis requires caller-attested same lineage.
    """
    if mode not in ('templates','landmarks','union','agreement'):
        raise ValueError('invalid library mode')
    for value,limit in ((max_comparisons,10000000),(max_work,20000000),(max_search_bytes,2**40)):
        if type(value) is not int or not 1<=value<=limit:raise ValueError('invalid library budget')
    dst=_segments(target_segments);digest=mapped_digest(dst)
    known={}
    if hybrid is not None:
        if hybrid.get('backend')!='studio_and_independent_hybrid' or hybrid.get('address_kind')!='mapped_addresses' or hybrid.get('image_sha256')!=digest:
            raise ValueError('hybrid image mismatch')
        for bucket in ('candidates','rejected','unscored'):
            for r in hybrid[bucket]:
                key=_key(r)
                if key in known and known[key]!=bucket:raise ValueError('conflicting hybrid status')
                known[key]=bucket
    seen=set();rows=[];reports=[];work=search_bytes=comparisons=0
    for i,source in enumerate(sources):
        if i>=16:raise ValueError('source library limit exceeded')
        src=_segments(source['segments']);sd=mapped_digest(src)
        if sd==digest or sd in seen:raise ValueError('identical or duplicate source image')
        seen.add(sd)
        doc=source['definitions'];lineage=source.get('same_lineage',False)
        if type(lineage) is not bool:raise ValueError('invalid lineage attestation')
        if doc.get('address_kind')!='mapped_addresses' or doc.get('image_sha256')!=sd:
            raise ValueError('source image mismatch')
        records=list(_records(doc))
        reviewed=dict(doc,candidates=records)
        report={'source_index':i,'reviewed_records':len(records)}
        if mode!='landmarks':
            if comparisons>=max_comparisons:raise ValueError('template budget exceeded')
            t=discover_named_templates(src,dst,reviewed,same_lineage=lineage,
                                       max_comparisons=max_comparisons-comparisons)
            comparisons+=t['comparisons']
            if t['truncated']:raise ValueError('incomplete template library')
            # Recover inline axis locations only from reviewed source record metadata.
            index={}
            for r in records:
                k=(r['record_start'],r['address']-r['record_start'],tuple(r['shape']),r['datatype'],r['byte_order'])
                index.setdefault(k,[]).append(r)
            for r in t['candidates']:
                for obs in r['observations']:
                    k=(obs['source_record_start'],obs['payload_delta'],tuple(r['shape']),r['datatype'],r['byte_order'])
                    for ref in index.get(k,[]):
                        if ref['name'] not in r['name_alternatives']:continue
                        ax=[dict(a,address=r['address']+a['address']-ref['address'] if obs['payload_delta'] else None)
                            for a in ref['axes']]
                        rows.append({'address':r['address'],'shape':r['shape'],'datatype':r['datatype'],
                                     'byte_order':r['byte_order'],'name':r['name'],
                                     'name_alternatives':[ref['name']],'axes':ax,
                                     'methods':['templates'],'source_index':i,
                                     'evidence_grade':ref.get('evidence_grade'),'verified_function':False})
            report['template_candidates']=len(t['candidates'])
        if mode!='templates':
            if work>=max_work or search_bytes>=max_search_bytes:raise ValueError('landmark budget exceeded')
            a=align_linked_records(src,dst,reviewed,same_lineage=lineage,
                                   max_work=max_work-work,max_search_bytes=max_search_bytes-search_bytes)
            work+=a['alignment_checks'];search_bytes+=a['search_bytes_budgeted']
            for r in a['candidates']:rows.append(dict(r,source_index=i))
            report['landmark_candidates']=len(a['candidates'])
        reports.append(report)
    if not seen:raise ValueError('empty source library')
    merged=_merge(rows,mode=mode)
    for r in merged:r['blind_status']=known.get(_key(r),'not_detected') if hybrid is not None else 'not_compared'
    return {'schema_version':1,'backend':'combined_reference_library','address_kind':'mapped_addresses',
            'image_sha256':digest,'mode':mode,'candidates':merged,'source_reports':reports,
            'template_comparisons':comparisons,'alignment_checks':work,
            'search_bytes_budgeted':search_bytes,'truncated':False,'verified_function':False}
