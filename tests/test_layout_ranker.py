"""Generated records and reference labels only."""
import struct
import unittest
import numpy as np
from ecu_map_core import (fit_layout_catalog,expand_layout_catalog,scan_layout_catalog,
                          layout_rank_features,prepare_layout_training,fit_layout_ranker,
                          score_layout_candidates,recognize_ranked_layouts)
from ecu_map_core.context_transfer import mapped_digest
from test_layout_catalog import fixture


def population(seed,base=10000):
    rng=np.random.default_rng(seed);raw=bytearray();truth=[]
    # Valid layouts with diverse values; half are reviewed positives.
    # Hard nonmatches have valid axes and geometry too, but noisy payloads.
    for i in range(64):
        if len(raw)%2:raw.append(255)
        start=base+len(raw)
        x=[100+i,200+i,350+i,500+i];y=[3,9,15]
        pos=(i%2==0)
        values=[100+i+j*(i%7+1) for j in range(12)] if pos else rng.integers(-30000,30000,12).tolist()
        raw.extend(struct.pack("<BB4H3B12h",4,3,*x,*y,*values))
        raw.extend(b"\xff"*15)
        if pos:truth.append(dict(address=start+13,shape=[3,4],datatype="int16",byte_order="little",reviewed=True,packed=True))
    seg=[(base,bytes(raw))]
    return seg,dict(address_kind="mapped_addresses",image_sha256=mapped_digest(seg),candidates=truth)


class LayoutRankerTests(unittest.TestCase):
    def setUp(self):
        src,ref=fixture();self.catalog=fit_layout_catalog(src,ref)
        self.expanded=expand_layout_catalog(self.catalog,axis_sizes=[5])

    def test_features_alignment_and_local_labels(self):
        seg,truth=population(7);scan=scan_layout_catalog(seg,self.catalog)
        p=prepare_layout_training(seg,scan,truth)
        self.assertEqual(p["matches"],32)
        self.assertEqual(p["features"].shape,(len(scan["candidates"]),52))
        self.assertGreaterEqual(p["unconfirmed"],32)
        rev=dict(scan,candidates=list(reversed(scan["candidates"])))
        np.testing.assert_array_equal(layout_rank_features(seg,rev)["features"],p["features"][::-1])
        with self.assertRaises(ValueError):prepare_layout_training(seg,scan,dict(truth,image_sha256="wrong"))
        with self.assertRaises(ValueError):layout_rank_features(seg,dict(scan,diagnostics={"truncated":True}))
        with self.assertRaises(ValueError):layout_rank_features(seg,scan,max_rows=1)

    def test_fit_and_rank_separate_target(self):
        seg,truth=population(8)
        fold=lambda c:dict(segments=seg,result=scan_layout_catalog(seg,c),definitions=truth,group="generated-train")
        narrow=fit_layout_ranker([fold(self.catalog)],stage="narrow")
        broad=fit_layout_ranker([fold(self.expanded)],stage="expanded")
        target,ref=population(9,base=30000)
        result=recognize_ranked_layouts(target,self.catalog,narrow,broad,axis_sizes=[5],
                                       selection_options=dict(budget=32,novel_fraction=0))
        keys={(r["address"],tuple(r["shape"]),r["datatype"],r["byte_order"]) for r in ref["candidates"]}
        def key(r):return r["address"],tuple(r["shape"]),r["datatype"],r["byte_order"]
        hits=sum(key(r) in keys for r in result["candidates"])
        baseline=sum(key(r) in keys for r in result["narrow_population"]["candidates"][:32])
        self.assertGreater(hits,baseline)
        self.assertGreaterEqual(hits,28)
        self.assertEqual(len(result["candidates"]),32)
        self.assertTrue(all(not r["verified_function"] for r in result["candidates"]))
        self.assertNotIn("generated-train",str(narrow))
        with self.assertRaises(ValueError):score_layout_candidates(target,result["narrow_population"],broad,stage="narrow")
        with self.assertRaises(ValueError):fit_layout_ranker([fold(self.catalog),fold(self.catalog)],stage="narrow")
        print("LAYOUT_RANKER_GENERATED",dict(top32_baseline=baseline,top32_ranked=hits,population=len(result["narrow_population"]["candidates"])))


if __name__=="__main__":unittest.main()
