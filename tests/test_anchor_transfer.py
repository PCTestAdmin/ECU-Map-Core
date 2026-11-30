import random
import unittest
from ecu_map_core.anchor_transfer import transfer_anchored_records,compare_anchor_hypotheses,mapped_digest


class AnchorTests(unittest.TestCase):
    def setUp(self):
        self.raw=random.Random(73).randbytes(512)
        self.src=[(1024,self.raw)]
        self.target=[(4096,b'inserted'+self.raw)]
        self.doc={'address_kind':'mapped_addresses','image_sha256':mapped_digest(self.src),
                  'candidates':[{'address':1184,'shape':[4,4],'datatype':'uint8','byte_order':'not_applicable',
                                 'name':'synthetic','reviewed':True,'packed':True}]}

    def test_relocation(self):
        out=transfer_anchored_records(self.src,self.target,self.doc,same_lineage=True)
        self.assertEqual(len(out['candidates']),1)
        self.assertEqual(out['candidates'][0]['address'],4264)
        self.assertFalse(out['candidates'][0]['verified_function'])
        self.assertIsNone(out['candidates'][0]['unit'])

    def test_changed_payload(self):
        raw=bytearray(self.raw);raw[160]^=255
        out=transfer_anchored_records(self.src,[(4096,bytes(raw))],self.doc,same_lineage=True)
        self.assertFalse(out['candidates'])
        self.assertEqual(out['rejected']['changed_payload'],1)

    def test_duplicate_and_lineage(self):
        self.assertFalse(transfer_anchored_records(self.src,self.target,self.doc)['candidates'])
        out=transfer_anchored_records(self.src,[(4096,self.raw),(8192,self.raw)],self.doc,same_lineage=True)
        self.assertFalse(out['candidates'])
        with self.assertRaises(ValueError):
            transfer_anchored_records([(2048,self.raw)],self.target,self.doc,same_lineage=True)
        with self.assertRaises(ValueError):
            transfer_anchored_records(self.src,self.target,self.doc,same_lineage=True,max_anchors=1)

    def test_gap(self):
        out=transfer_anchored_records(self.src,[(4096,self.raw[:176]),(4272,self.raw[176:])],self.doc,same_lineage=True)
        self.assertFalse(out['candidates'])
        self.assertEqual(out['rejected']['unmapped_bracket'],1)

    def test_separate_proposals(self):
        out=transfer_anchored_records(self.src,self.target,self.doc,same_lineage=True)
        row=out['candidates'][0]
        hybrid={'backend':'studio_and_independent_hybrid','address_kind':'mapped_addresses',
                'image_sha256':out['image_sha256'],'candidates':[],'rejected':[row],'unscored':[]}
        r=compare_anchor_hypotheses(hybrid,out)
        self.assertEqual(r['candidates'][0]['blind_status'],'rejected')
        self.assertTrue(r['candidates'][0]['reference_assisted'])
        self.assertNotIn('blind_status',row)
        with self.assertRaises(ValueError):
            compare_anchor_hypotheses(dict(hybrid,image_sha256='wrong'),out)
