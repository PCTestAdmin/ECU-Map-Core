"""Synthetic-only repeated-axis and constant-payload regressions."""
import unittest
import numpy as np
from ecu_map_core.fast_scan import scan_inline_keys
from ecu_map_core.ranking import discover_ranked,fit_ranker,score_features

P=(1,"uint8","uint8",None,"uint8")
KEY=(5,1,4,"uint8","not_applicable")


class ExpandedCoverageTests(unittest.TestCase):
    def test_repeated_axis_and_constant_payload(self):
        raw=bytes([4,10,10,20,30,7,7,7,7])
        self.assertNotIn(KEY,scan_inline_keys(raw,profiles=[P])[0])
        self.assertNotIn(KEY,scan_inline_keys(raw,profiles=[P],allow_constant=True)[0])
        self.assertNotIn(KEY,scan_inline_keys(raw,profiles=[P],allow_repeated=True)[0])
        keys,d=scan_inline_keys(raw,profiles=[P],allow_constant=True,allow_repeated=True)
        self.assertIn(KEY,keys)
        self.assertFalse(d["truncated"])

    def test_descending_and_nonmonotone(self):
        for points in ([30,20,20,10],[10,10,20,15],[10,10,10,10]):
            raw=bytes([4,*points,1,3,5,7])
            keys,_=scan_inline_keys(raw,profiles=[P],allow_repeated=True,allow_descending=True)
            self.assertEqual(KEY in keys,points==[30,20,20,10])

    def test_expanded_training_and_discovery(self):
        x=np.zeros((100,38),dtype=np.float32)
        x[:,0]=np.linspace(0,1,100)
        m=fit_ranker(x,x[:,0]>.7,expanded=True,max_nonmatches=30)
        self.assertEqual(len(m["trees"]),180)
        s=score_features(x,m)
        self.assertGreater(s[-1],s[0])
        raw=bytes([4,10,10,20,30,7,7,7,7])
        r=discover_ranked(raw,m,profiles=[P],expanded=True,threshold=0)
        self.assertTrue(any(q["data_offset"]==5 and q["shape"]==[1,4] for q in r["candidates"]))
        self.assertFalse(r["truncated"])
