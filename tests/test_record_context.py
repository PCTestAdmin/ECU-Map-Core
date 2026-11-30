import unittest
import numpy as np
from ecu_map_core.record_features import record_features
from ecu_map_core.conflicts import select_nonoverlapping,review_hybrid
from ecu_map_core.ranking import fit_ranker,score_features

P=(1,'uint8','uint8',None,'uint8')
K=lambda at,n:(at,1,n,'uint8','not_applicable')


class RecordContextTests(unittest.TestCase):
    def test_record_chain(self):
        data=bytes([4,1,2,3,4,10,20,30,40,4,1,2,3,4,30,40,50,60])
        keys=[K(5,4),K(14,4)]
        base=np.zeros((2,48),np.float32)
        f=record_features(data,keys,base,profiles=[P]);self.assertEqual(f.shape,(2,60))
        np.testing.assert_array_equal(f[:,:48],base)
        np.testing.assert_allclose(f[:,48],np.log(2))
        self.assertAlmostEqual(float(f[0,59]),np.log(2),places=6)
        self.assertAlmostEqual(float(f[1,58]),np.log(2),places=6)
        self.assertEqual(f[0,49],1)

    def test_repeated_axes_and_wrong_counts(self):
        data=bytes([4,10,10,20,30,1,2,3,4,0])
        f=record_features(data,[K(5,4),K(6,4)],np.zeros((2,48)),profiles=[P])
        self.assertGreater(f[0,48],0);self.assertEqual(f[0,49],0)
        self.assertAlmostEqual(float(f[0,53]),1/3,places=6)
        self.assertEqual(f[1,48],0)
        with self.assertRaises(ValueError):
            record_features(data,[K(6,4),K(5,4)],np.zeros((2,48)),profiles=[P])

    def test_conflict_methods(self):
        keys=[K(0,8),K(0,4),K(4,4),K(8,4)];scores=[.9,.8,.8,.6]
        self.assertEqual(select_nonoverlapping(keys,scores,method='greedy'),[0,3])
        self.assertEqual(select_nonoverlapping(keys,scores,method='weighted'),[1,2,3])
        with self.assertRaises(ValueError):select_nonoverlapping([keys[0]]*2,[.6,.7])
        self.assertFalse(select_nonoverlapping([],[]))

    def test_review_preserves_alternatives(self):
        def row(at,n,s):return {'address':at,'shape':[1,n],'datatype':'uint8','byte_order':'not_applicable','rank_score':s}
        a,b,c=row(0,8,.9),row(0,4,.8),row(8,4,.1)
        inp={'backend':'studio_and_independent_hybrid','address_kind':'mapped_addresses','ranker_used':True,'inline_truncated':False,'image_sha256':'test','candidates':[a,b],'rejected':[c],'unscored':[]}
        r=review_hybrid(inp,method='greedy')
        self.assertEqual(r['candidates'],[a]);self.assertEqual(r['competing'],[b]);self.assertEqual(r['below_threshold'],[c]);self.assertEqual(inp['candidates'],[a,b])
        with self.assertRaises(ValueError):review_hybrid(dict(inp,inline_truncated=True))

    def test_model_roundtrip(self):
        x=np.zeros((100,60),np.float32);x[:,59]=np.linspace(0,1,100)
        m=fit_ranker(x,x[:,59]>.5,record_context=True,max_nonmatches=30)
        self.assertEqual((m['schema_version'],m['feature_count']),(5,60))
        self.assertGreater(score_features(x,m)[-1],score_features(x,m)[0])

    def test_schema5_hybrid_integration(self):
        from unittest.mock import patch
        from hashlib import sha256
        from ecu_map_core.hybrid import recognize_hybrid
        data=bytes([4,1,2,3,4,10,20,30,40])
        model={'schema_version':5,'feature_count':60,'base':0.,
               'trees':[[[48,.1,1,2,0.,False],[0,0.,0,0,-2.,True],[0,0.,0,0,2.,True]]]}
        fake={'firmware_sha256':sha256(data).hexdigest(),'diagnostics':{},'candidates':[]}
        with patch('ecu_map_core.studio_backend.recognize',return_value=fake):
            r=recognize_hybrid([(100,data)],model,scan_options={'profiles':[P]})
        self.assertEqual(r['ranker_schema'],5)
        self.assertTrue(any(c['address']==105 and c['shape']==[1,4] for c in r['candidates']))
