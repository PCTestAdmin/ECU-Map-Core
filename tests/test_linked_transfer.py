import random
import unittest
from ecu_map_core.linked_transfer import transfer_linked_records
from ecu_map_core.context_transfer import mapped_digest


class LinkedTransferTests(unittest.TestCase):
    def setUp(self):
        rng=random.Random(44)
        self.raw=rng.randbytes(640)
        self.source=[(1000,self.raw)]
        self.record={'address':1200,'record_start':1200,'shape':[3,4],
            'datatype':'uint16','byte_order':'little','name':'synthetic_map','reviewed':True,'packed':True,
            'axes':[{'address':1400,'count':4,'datatype':'uint16','byte_order':'little'},
                    {'address':1500,'count':3,'datatype':'uint16','byte_order':'little'}]}
        self.doc={'address_kind':'mapped_addresses','image_sha256':mapped_digest(self.source),'candidates':[self.record]}

    def run_transfer(self,target,doc=None,**kw):
        return transfer_linked_records(self.source,target,self.doc if doc is None else doc,same_lineage=True,**kw)

    def test_external_axis_independent_relocation(self):
        target=[(3000,self.raw[:320]),(6000,self.raw[320:])]
        row=self.run_transfer(target)['candidates'][0]
        self.assertEqual(row['address'],3200)
        self.assertEqual([x['address'] for x in row['axes']],[6080,6180])
        self.assertTrue(row['all_axes_located'])
        self.assertFalse(row['verified_axes'])
        self.assertFalse(row['verified_function'])
        self.assertEqual(row['name'],'synthetic_map')

    def test_changed_payload_requires_axes_and_flanks(self):
        raw=bytearray(self.raw);raw[200:224]=bytes([23])*24
        row=self.run_transfer([(3000,bytes(raw))])['candidates'][0]
        self.assertTrue(row['payload_changed'])
        self.assertTrue(row['all_axes_located'])
        raw[400:408]=bytes([9])*8
        self.assertFalse(self.run_transfer([(3000,bytes(raw))])['candidates'])

    def test_inline_unchanged_prefix(self):
        row=dict(self.record,record_start=1180,axes=[dict(self.record['axes'][0],address=1184),dict(self.record['axes'][1],address=1192)])
        doc=dict(self.doc,candidates=[row]);raw=bytearray(self.raw);raw[200]^=1
        result=self.run_transfer([(3000,bytes(raw))],doc)['candidates'][0]
        self.assertTrue(result['payload_changed'])
        self.assertEqual([a['address'] for a in result['axes']],[3184,3192])
        self.assertTrue(result['all_axes_located'])

    def test_ambiguity_and_conflict(self):
        self.assertFalse(self.run_transfer([(3000,self.raw),(6000,self.raw)])['candidates'])
        doc=dict(self.doc,candidates=[self.record,dict(self.record,name='conflicting_name')])
        rows=self.run_transfer([(3000,self.raw)],doc)['candidates']
        self.assertEqual(len(rows),2)
        self.assertTrue(all(r['name'] is None for r in rows))
        self.assertTrue(all(not r['all_axes_located'] for r in rows))

    def test_attestation_digest_and_budget(self):
        self.assertFalse(transfer_linked_records(self.source,[(3000,self.raw)],self.doc)['candidates'])
        with self.assertRaises(ValueError):self.run_transfer(self.source)
        with self.assertRaises(ValueError):self.run_transfer([(3000,self.raw)],dict(self.doc,image_sha256='wrong'))
        with self.assertRaises(ValueError):self.run_transfer([(3000,self.raw)],max_comparisons=1)
        bad=dict(self.record,axes=[dict(self.record['axes'][0],count=2),self.record['axes'][1]])
        self.assertFalse(self.run_transfer([(3000,self.raw)],dict(self.doc,candidates=[bad]))['candidates'])

if __name__=='__main__':unittest.main()
