import unittest
import numpy as np
from ecu_map_core.ranking import candidate_features,unique_training_rows,score_features,fit_ranker,rank_candidates,discover_ranked


def model():
    return {"schema_version":1,"feature_count":38,"base":0.,
            "trees":[[[0,1.4,1,2,0.,False],[0,0.,0,0,-2.,True],[0,0.,0,0,2.,True]]]}


class RankingTests(unittest.TestCase):
    def test_features(self):
        k=(0,2,4,"uint8","not_applicable")
        keys,x=candidate_features(bytes(range(64)),[k,k])
        self.assertEqual(keys,[k])
        self.assertEqual(x.shape,(1,38))
        self.assertTrue(np.isfinite(x).all())
        with self.assertRaises(ValueError):
            candidate_features(bytes(64),[(63,2,4,"uint8","not_applicable")])

    def test_threshold(self):
        keys=[(0,1,3,"uint8","not_applicable"),(0,1,4,"uint8","not_applicable")]
        r=rank_candidates(bytes(range(32)),keys,model())
        self.assertEqual(r["candidates"][0][0],keys[1])
        self.assertEqual(r["rejected"][0][0],keys[0])

    def test_invalid_tree(self):
        m=model()
        m["trees"][0][0][2]=0
        with self.assertRaises(ValueError):
            score_features(np.zeros((1,38)),m)

    def test_dedup(self):
        x=np.zeros((4,38))
        x[2:,0]=1
        a,b=unique_training_rows(x,[0,1,1,1])
        self.assertEqual(a.shape,(1,38))
        self.assertTrue(b[0])

    def test_training(self):
        x=np.zeros((80,38))
        x[:,0]=np.linspace(0,1,80)
        m=fit_ranker(x,x[:,0]>.5)
        scores=score_features(x,m)
        self.assertGreater(scores[-1],scores[0])

    def test_discovery(self):
        raw=bytes([4,10,20,30,40,1,3,5,7])
        result=discover_ranked(raw,model(),profiles=[(1,"uint8","uint8",None,"uint8")])
        self.assertEqual(result["raw_candidate_count"],len(result["candidates"])+len(result["rejected"]))
        self.assertTrue(any(r["data_offset"]==5 for r in result["candidates"]))
        self.assertFalse(result["truncated"])
