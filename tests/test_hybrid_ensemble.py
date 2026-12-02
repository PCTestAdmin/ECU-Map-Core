import unittest
from unittest.mock import patch
from hashlib import sha256
import numpy as np
from ecu_map_core.recurrence_context import recurrence_features,native_graph_features
from ecu_map_core.hybrid_ensemble import (ensemble_features,fit_hybrid_ensemble,
                                          score_hybrid_ensemble)
from ecu_map_core.hybrid import recognize_hybrid


def constant_model():
    members=[{'schema_version':s,'feature_count':n,'base':v,
              'trees':[[[0,0.,0,0,0.,True]]]} for s,n,v in ((5,60,0.),(6,76,1.),(7,88,-1.))]
    return {'schema_version':8,'backend':'hybrid_multi_view','feature_count':88,
            'weights':[.6,.2,.2],'members':members}


class MultiViewTests(unittest.TestCase):
    def test_repeated_nonoverlapping_records(self):
        raw=bytearray(range(128))
        for p in (16,32,48):raw[p:p+4]=bytes([5,10,15,20])
        keys=[(p,1,4,'uint8','not_applicable') for p in (16,32,48)]
        f=recurrence_features(bytes(raw),keys)
        self.assertEqual(f.shape,(3,16))
        self.assertAlmostEqual(float(f[1,5]),1.)
        self.assertAlmostEqual(float(f[1,8]),float(np.log1p(2)),places=6)
        self.assertTrue(np.isfinite(f).all())
        with self.assertRaises(ValueError):recurrence_features(bytes(raw),keys[::-1])
        with self.assertRaises(ValueError):recurrence_features(bytes(raw),[(126,1,4,'uint8','not_applicable')])

    def test_native_neighborhood(self):
        keys=[(p,1,4,'uint8','not_applicable') for p in (16,32,48)]
        f=native_graph_features(keys,[True,False,True])
        self.assertEqual(f.shape,(3,12))
        self.assertAlmostEqual(float(f[1,0]),float(np.log1p(16)),places=6)
        self.assertAlmostEqual(float(f[1,1]),float(np.log1p(16)),places=6)
        self.assertAlmostEqual(float(f[1,11]),float(np.log1p(2)),places=6)
        self.assertFalse(native_graph_features(keys,[False]*3).any())
        with self.assertRaises(ValueError):native_graph_features(keys,[True])

    def test_portable_scores_and_disagreement(self):
        model=constant_model()
        score,views,spread=score_hybrid_ensemble(np.zeros((2,88),np.float32),model)
        expected=1/(1+np.exp(-np.array([0.,1.,-1.])))
        self.assertTrue(np.allclose(views[0],expected))
        self.assertTrue(np.allclose(score,.6*expected[0]+.2*expected[1]+.2*expected[2]))
        self.assertTrue(np.allclose(spread,np.ptp(expected)))
        with self.assertRaises(ValueError):
            score_hybrid_ensemble(np.zeros((2,88)),dict(model,weights=[1.,0.,0.]))
        with self.assertRaises(ValueError):
            score_hybrid_ensemble(np.zeros((2,60)),model)

    def test_training_schema(self):
        x=np.zeros((100,88),np.float32);x[:,0]=np.linspace(0,1,100)
        model=fit_hybrid_ensemble(x,x[:,0]>.5,initial_nonmatches=30,stratum_limit=30)
        self.assertEqual([m['feature_count'] for m in model['members']],[60,76,88])
        score,views,spread=score_hybrid_ensemble(x,model)
        self.assertGreater(score[-1],score[0])
        self.assertEqual(views.shape,(100,3))

    def test_hybrid_api_preserves_keys(self):
        raw=bytes([4,10,20,30,40,1,3,5,7,9,11,13,15])
        profiles=[(1,'uint8','uint8',None,'uint8')]
        def studio(data,**kwargs):
            return {'firmware_sha256':sha256(data).hexdigest(),'diagnostics':{},'candidates':[]}
        with patch('ecu_map_core.studio_backend.recognize',side_effect=studio):
            base=recognize_hybrid([(0,raw)],selection='raw',scan_options={'profiles':profiles})
            ranked=recognize_hybrid([(0,raw)],constant_model(),threshold=.5,
                                     scan_options={'profiles':profiles},include_view_scores=True)
        self.assertEqual(base['raw_union_count'],ranked['raw_union_count'])
        self.assertTrue(base['candidates'])
        all_ranked=ranked['candidates']+ranked['rejected']
        self.assertEqual(len(all_ranked),len(base['candidates']))
        self.assertTrue(all(len(r['view_scores'])==3 for r in all_ranked))
        self.assertTrue(all(not r['verified_function'] for r in all_ranked))
        self.assertEqual(ranked['ranking_schema'],8)


if __name__=='__main__':unittest.main()
