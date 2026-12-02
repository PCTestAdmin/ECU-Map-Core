import random
import unittest
from ecu_map_core.context_transfer import mapped_digest
from ecu_map_core.family_intelligence import firmware_sketch,rank_reference_sources,discover_family_templates
from ecu_map_core.family_profiles import fit_family_profiles,scan_family_profiles
from ecu_map_core.family_evidence import recognize_family_evidence


class FamilyTests(unittest.TestCase):
    def setUp(self):
        self.prefix=bytes([12,3,7,11,15,19,23,27,31,35,39,43,47])
        self.payload=bytes(range(60,72))
        self.raw=random.Random(301).randbytes(65536)
        self.source=[(100,self.raw[:200]+self.prefix+self.payload+self.raw[200:])]
        self.target=[(10000,b'inserted'+self.raw[:200]+self.prefix+self.payload+self.raw[200:])]
        self.row={'address':313,'record_start':300,'shape':[1,12],'datatype':'uint8','byte_order':'not_applicable',
                  'name':'synthetic_curve','reviewed':True,'packed':True,
                  'axes':[{'address':301,'count':12,'datatype':'uint8','byte_order':'not_applicable'}],
                  'count_fields':[[0,'uint8','not_applicable',12]]}
        self.doc={'address_kind':'mapped_addresses','image_sha256':mapped_digest(self.source),'candidates':[self.row]}
    def test_routing_shift_and_abstention(self):
        other=[(0,random.Random(405).randbytes(65536))]
        sources=[{'segments':other},{'segments':self.source}]
        r=rank_reference_sources(self.target,sources)
        self.assertEqual(r['selected_source_index'],1)
        self.assertGreater(r['sources'][0]['similarity'],.8)
        self.assertFalse(r['verified_lineage'])
        self.assertIsNone(rank_reference_sources(self.target,sources[:1])['selected_source_index'])
        with self.assertRaises(ValueError):rank_reference_sources(self.target,[sources[1],sources[1]])
    def test_prefix_and_unique_name(self):
        row=next(r for r in discover_family_templates(self.source,self.target,self.doc,same_lineage=True)['candidates'] if r['address']==10221)
        self.assertTrue(row['full_record_exact'])
        self.assertEqual(row['name'],'synthetic_curve')
        self.assertFalse(row['verified_function'])
        row=next(r for r in discover_family_templates(self.source,self.target,self.doc)['candidates'] if r['address']==10221)
        self.assertIsNone(row['name'])
        self.assertEqual(row['matching_name_alternatives'],['synthetic_curve'])
    def test_repeated_full_records_never_assign_name(self):
        target=[(1000,self.prefix+self.payload+self.prefix+self.payload)]
        rows=discover_family_templates(self.source,target,self.doc,same_lineage=True)['candidates']
        self.assertEqual(len(rows),2)
        self.assertTrue(all(r['record_bytes_equal'] and not r['full_record_exact'] and r['name'] is None for r in rows))
    def test_profile_changed_axis_and_payload(self):
        model=fit_family_profiles(self.source,self.doc)
        self.assertEqual(len(model['profiles']),1)
        self.assertNotIn('synthetic_curve',str(model))
        raw=bytearray(self.prefix+self.payload);raw[4]+=1;raw[14]+=7
        rows=scan_family_profiles([(2000,bytes(raw))],model)['candidates']
        self.assertTrue(any(r['address']==2013 and r['shape']==[1,12] for r in rows))
        self.assertFalse(discover_family_templates(self.source,[(2000,bytes(raw))],self.doc)['candidates'])
        with self.assertRaises(ValueError):scan_family_profiles([(2000,bytes(raw))],model,max_checks=1,max_scan_bytes=1)
    def test_evidence_keeps_blind_status(self):
        src={'segments':self.source,'definitions':self.doc,'same_lineage':True}
        hybrid={'backend':'studio_and_independent_hybrid','address_kind':'mapped_addresses',
                'image_sha256':mapped_digest(self.target),'candidates':[],'unscored':[],
                'rejected':[{'address':10221,'shape':[1,12],'datatype':'uint8','byte_order':'not_applicable'}]}
        out=recognize_family_evidence(self.target,[src],hybrid=hybrid,include_code=False)
        row=next(r for r in out['candidates'] if r['address']==10221)
        self.assertEqual(row['blind_status'],'rejected')
        self.assertEqual(set(row['methods']),{'family_profiles','family_templates'})
        self.assertTrue(row['reference_assisted'])
        self.assertEqual(row['name'],'synthetic_curve')
        self.assertFalse(hybrid['candidates'])
        with self.assertRaises(ValueError):recognize_family_evidence(self.target,[src],hybrid=dict(hybrid,image_sha256='wrong'),include_code=False)
    def test_unreviewed_and_gaps(self):
        doc=dict(self.doc,candidates=[dict(self.row,reviewed=False)])
        self.assertFalse(fit_family_profiles(self.source,doc)['profiles'])
        self.assertFalse(discover_family_templates(self.source,self.target,doc)['candidates'])
        split=[(1000,self.prefix[:8]),(2000,self.prefix[8:]+self.payload)]
        self.assertFalse(discover_family_templates(self.source,split,self.doc)['candidates'])


if __name__=='__main__':unittest.main()
