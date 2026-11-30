import unittest
from unittest.mock import patch
import numpy as np
from hashlib import sha256
from ecu_map_core.axis_context import axis_context_features
from ecu_map_core.axis_ranker import fit_axis_ranker
from ecu_map_core.ranking import score_features
from ecu_map_core.hybrid import recognize_hybrid
from ecu_map_core.conflict_selection import select_intervals


class AxisRankingTests(unittest.TestCase):
    def test_header_and_axis_evidence(self):
        raw=bytes([4,4,10,20,30,40,1,2,3,4])+bytes(range(16))
        key=(10,4,4,"uint8","not_applicable")
        f=axis_context_features(raw,[key])
        self.assertEqual(f.shape,(1,12))
        self.assertGreater(f[0,0],0)
        self.assertEqual(f[0,1],1)
        self.assertEqual(f[0,2],1)
        bad=bytearray(raw);bad[0]=255;bad[1]=255
        self.assertEqual(axis_context_features(bytes(bad),[key])[0,0],0)
        self.assertEqual(axis_context_features(raw,[]).shape,(0,12))
        with self.assertRaises(ValueError):
            axis_context_features(raw,[(25,4,4,"uint8","not_applicable")])

    def test_portable_training(self):
        x=np.zeros((100,60),np.float32);x[:,48]=np.linspace(0,1,100)
        model=fit_axis_ranker(x,x[:,48]>.5,initial_nonmatches=30,stratum_limit=30)
        self.assertEqual((model["schema_version"],model["feature_count"]),(5,60))
        self.assertEqual(len(model["trees"]),180)
        s=score_features(x,model)
        self.assertGreater(s[-1],s[0])

    def test_hybrid_schema5(self):
        raw=bytes([4,10,20,30,40,1,3,5,7])
        model={"schema_version":5,"feature_count":60,"base":0.,
               "trees":[[[48,.1,1,2,0.,False],[0,0.,0,0,-2.,True],[0,0.,0,0,2.,True]]]}
        def studio(data,**kwargs):
            return {"firmware_sha256":sha256(data).hexdigest(),"diagnostics":{},"candidates":[]}
        with patch("ecu_map_core.studio_backend.recognize",side_effect=studio):
            r=recognize_hybrid([(0,raw)],model,scan_options={"profiles":[(1,"uint8","uint8",None,"uint8")]})
        self.assertTrue(any(x["address"]==5 and x["shape"]==[1,4] for x in r["candidates"]))

    def test_interval_competition(self):
        a=(0,1,8,"uint8","not_applicable")
        b=(0,1,4,"uint8","not_applicable")
        c=(4,1,4,"uint8","not_applicable")
        d=(20,1,4,"uint8","not_applicable")
        rows=[(a,.9),(b,.8),(c,.8),(d,.1)]
        out=select_intervals(rows,threshold=.5)
        self.assertEqual({k for k,s in out["selected"]},{b,c})
        self.assertEqual(out["competing"],[(a,.9)])
        self.assertEqual(out["below_threshold"],[(d,.1)])
        self.assertEqual({k for k,s in select_intervals(rows,mode="same_start")["selected"]},{a,c})
        with self.assertRaises(ValueError):
            select_intervals([rows[0],rows[0]])
