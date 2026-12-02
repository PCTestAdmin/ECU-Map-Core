import unittest
from unittest.mock import patch
from hashlib import sha256
import numpy as np
from ecu_map_core.hybrid import hybrid_population,recognize_hybrid
from ecu_map_core.ranking import fit_ranker,score_features,rank_candidates

P=(1,"uint8","uint8",None,"uint8")
KEY=(5,1,4,"uint8","not_applicable")


def fake_studio(data,**opts):
    return {"firmware_sha256":sha256(data).hexdigest(),"diagnostics":{},
            "candidates":[{"data_offset":5,"shape":[1,4],"datatype":"uint8","byte_order":"not_applicable","major_stride_bits":0,"minor_stride_bits":0,"upstream":{"name":"synthetic"}},
                          {"data_offset":9,"shape":[1,2],"datatype":"uint8","byte_order":"not_applicable","major_stride_bits":0,"minor_stride_bits":0,"upstream":{"name":"extra"}}]}


class HybridTests(unittest.TestCase):
    def test_population(self):
        raw=bytes(range(32))
        keys,x,unsupported=hybrid_population(raw,[KEY],[KEY,(9,1,2,"uint8","not_applicable"),(20,1,1,"uint8","not_applicable")])
        self.assertEqual(x.shape,(2,48))
        np.testing.assert_array_equal(x[:,46:],[[1,1],[0,1]])
        self.assertEqual(len(unsupported),1)

    def test_model_roundtrip(self):
        x=np.zeros((100,48),dtype=np.float32)
        x[:,47]=np.linspace(0,1,100)
        m=fit_ranker(x,x[:,47]>.5,hybrid=True,max_nonmatches=30)
        self.assertEqual(m["schema_version"],3)
        self.assertEqual(len(m["trees"]),120)
        self.assertGreater(score_features(x,m)[-1],score_features(x,m)[0])
        with self.assertRaises(ValueError):
            rank_candidates(bytes(range(32)),[KEY],m)

    def test_union_and_filter(self):
        raw=bytes([4,10,20,30,40,1,3,5,7,9,11,13,15])
        model={"schema_version":3,"feature_count":48,"base":0.,
               "trees":[[[46,.5,1,2,0.,False],[0,0.,0,0,-2.,True],[0,0.,0,0,2.,True]]]}
        with patch("ecu_map_core.studio_backend.recognize",side_effect=fake_studio):
            result=recognize_hybrid([(1000,raw)],model,threshold=.5,scan_options={"profiles":[P]})
        row=next(r for r in result["candidates"] if r["address"]==1005 and r["shape"]==[1,4])
        self.assertEqual(row["sources"],["inline","studio"])
        self.assertEqual(row["studio_observations"][0]["scan_base_address"],1000)
        self.assertTrue(any(r["address"]==1009 and r["shape"]==[1,2] for r in result["rejected"]))
        self.assertEqual(result["raw_union_count"],len(result["candidates"])+len(result["rejected"])+len(result["unscored"]))

    def test_gap_bounds(self):
        raw=bytes(range(32))
        def studio(data,**opts):
            return {"firmware_sha256":sha256(data).hexdigest(),"diagnostics":{},
                    "candidates":[{"data_offset":40,"shape":[1,4],"datatype":"uint8","byte_order":"not_applicable","major_stride_bits":0,"minor_stride_bits":0,"upstream":{}}]}
        with patch("ecu_map_core.studio_backend.recognize",side_effect=studio):
            out=recognize_hybrid([(0,raw),(64,raw)],preserve_address_gaps=True,scan_options={"profiles":[P]})
        self.assertEqual(out["filled_gap_bytes"],32)
        self.assertEqual(out["excluded_studio_observations"][0]["reason"],"outside_original_segments")

    def test_unranked_does_not_extract_features(self):
        raw=bytes(range(32))
        with patch("ecu_map_core.studio_backend.recognize",side_effect=fake_studio), patch("ecu_map_core.hybrid.candidate_features",side_effect=AssertionError("feature extraction called")), patch("ecu_map_core.hybrid.context_features",side_effect=AssertionError("context called")):
            out=recognize_hybrid([(1000,raw)],scan_options={"profiles":[P]},selection="raw")
        self.assertFalse(out["ranker_used"])
        keys,x,unsupported=hybrid_population(raw,[KEY],[KEY],extract_features=False)
        self.assertIsNone(x)
        self.assertEqual(keys,[KEY])
