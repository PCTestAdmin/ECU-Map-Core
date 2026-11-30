import unittest
import numpy as np
from ecu_map_core.constant_blocks import scan_constant_blocks,recognize_constant_blocks,shape_options,constant_block_evidence
from ecu_map_core.context_transfer import mapped_digest
from ecu_map_core.ranking import fit_ranker,score_features


class ConstantTests(unittest.TestCase):
    def test_storage(self):
        raw=bytes([1,2,3,4])+bytes([18,52])*12+bytes([5,6,7,8])
        keys,x,d=scan_constant_blocks(raw)
        self.assertIn((4,12,2),keys)
        self.assertEqual(x.shape,(len(keys),32))
        self.assertTrue(np.isfinite(x).all())
        out=recognize_constant_blocks(raw)
        row=next(r for r in out['candidates'] if r['data_offset']==4 and r['cell_width']==2)
        self.assertIn([3,4],row['shape_hypotheses'])
        self.assertIn([4,3],row['shape_hypotheses'])
        self.assertFalse(row['verified_shape'])

    def test_edge_and_fill(self):
        self.assertFalse(scan_constant_blocks(bytes([255])*32)[0])
        self.assertFalse(scan_constant_blocks(b'')[0])
        self.assertIn((1,12,1),scan_constant_blocks(bytes([1])+bytes(12)+bytes([2]))[0])
        self.assertNotIn((0,12,1),scan_constant_blocks(bytes(12)+bytes([2]))[0])

    def test_limits(self):
        raw=(bytes([1])*8+bytes([2])*8)*4
        self.assertTrue(scan_constant_blocks(raw,max_candidates=1)[2]['truncated'])
        with self.assertRaises(ValueError):
            recognize_constant_blocks(raw,{'schema_version':4,'feature_count':32},max_candidates=1)
        with self.assertRaises(ValueError):
            recognize_constant_blocks(raw,{'schema_version':3})
        with self.assertRaises(ValueError):
            shape_options(1025)

    def test_training(self):
        x=np.zeros((100,32),np.float32);x[:,0]=np.linspace(0,1,100)
        model=fit_ranker(x,x[:,0]>.6,constant_blocks=True,max_nonmatches=40)
        self.assertEqual((model['schema_version'],model['feature_count']),(4,32))
        scores=score_features(x,model)
        self.assertGreater(scores[-1],scores[0])

    def test_hybrid_interval_evidence(self):
        segments=[(1000,bytes([1,2,3,4])+bytes([18,52])*12+bytes([5,6,7,8]))]
        row={'address':1004,'shape':[3,4],'datatype':'uint16'}
        hybrid={'backend':'studio_and_independent_hybrid','address_kind':'mapped_addresses',
                'image_sha256':mapped_digest(segments),'candidates':[row],'rejected':[],'unscored':[]}
        out=constant_block_evidence(segments,hybrid)
        match=next(r for r in out['candidates'] if r['address']==1004 and r['cell_width']==2)
        self.assertEqual(match['hybrid_interval_counts']['candidates'],1)
        self.assertFalse(match['new_storage_hypothesis'])
        self.assertEqual(hybrid['candidates'],[row])
        with self.assertRaises(ValueError):
            constant_block_evidence(segments,dict(hybrid,image_sha256='wrong'))
