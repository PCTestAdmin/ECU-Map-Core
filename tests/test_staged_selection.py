"""Synthetic stage and context tests; no private data."""
import unittest
import numpy as np
from ecu_map_core import rank_staged_candidates,layout_population_features
from ecu_map_core.context_transfer import mapped_digest


def doc(seg,rows):
    return dict(address_kind="mapped_addresses",image_sha256=mapped_digest(seg),candidates=rows)


def row(at,n=4,typ="uint16",bo="little",**kw):
    return dict(address=at,shape=[1,n],datatype=typ,byte_order=bo,**kw)


class StagedTests(unittest.TestCase):
    def test_overlap_penalty_and_novel_quota(self):
        seg=[(100,bytes(100))]
        a=doc(seg,[row(100),row(101),row(130)])
        b=doc(seg,[row(100),row(102),row(160)])
        def run(penalty):
            return rank_staged_candidates(seg,a,b,[.99,.98,.85],[1,.99,.8],
                                          budget=3,novel_fraction=.34,overlap_penalty=penalty)
        self.assertEqual([x["address"] for x in run(0)["candidates"]],[100,101,102])
        out=run(.5)
        self.assertEqual([x["address"] for x in out["candidates"]],[100,130,160])
        self.assertEqual(out["diagnostics"]["novel_selected"],1)
        self.assertEqual(out["diagnostics"]["broad_duplicate_keys"],1)
        self.assertTrue(all(not r["verified_function"] for r in out["candidates"]))
        all_rows=rank_staged_candidates(seg,a,b,[.99,.98,.85],[1,.99,.8],budget=10)
        self.assertEqual(len(all_rows["candidates"]),5)

    def test_invalid_and_empty(self):
        seg=[(100,bytes(20))];a=doc(seg,[row(100)]);b=doc(seg,[])
        self.assertEqual(rank_staged_candidates(seg,a,b,[.5],[],budget=0)["candidates"],[])
        for bad in ([float("nan")],[-1],[1.1],[]):
            with self.assertRaises(ValueError):rank_staged_candidates(seg,a,b,bad,[])
        with self.assertRaises(ValueError):rank_staged_candidates(seg,a,dict(b,image_sha256="wrong"),[.5],[])
        with self.assertRaises(ValueError):rank_staged_candidates(seg,doc(seg,[row(116)]),b,[.5],[])
        with self.assertRaises(ValueError):rank_staged_candidates(seg,doc(seg,[row(100),row(100)]),b,[.5,.5],[])
        # Typed alternatives at the same address are not identical.
        other=doc(seg,[row(100,typ="int16")])
        self.assertEqual(len(rank_staged_candidates(seg,a,other,[.5],[.5],budget=2)["candidates"]),2)

    def test_context_segment_invariance_and_ambiguity(self):
        seg=[(100,bytes(30)),(131,bytes(30))]
        r=[row(104,record_start=102),row(135,record_start=133)]
        x=layout_population_features(seg,doc(seg,r))
        self.assertEqual(x["features"].shape,(2,14))
        np.testing.assert_array_equal(x["features"][0],x["features"][1])
        delta=2**63
        moved=[(a+delta,raw) for a,raw in seg]
        rr=[dict(v,address=v["address"]+delta,record_start=v["record_start"]+delta) for v in r]
        np.testing.assert_array_equal(x["features"],layout_population_features(moved,doc(moved,rr))["features"])
        conflict=doc(seg,[row(104,layout_alternatives=[dict(record_start=101),dict(record_start=102)])])
        self.assertGreater(layout_population_features(seg,conflict)["features"][0,-1],0)
        with self.assertRaises(ValueError):layout_population_features(seg,doc(seg,[row(135,record_start=129)]))
        self.assertEqual(layout_population_features(seg,doc(seg,[]))["features"].shape,(0,14))


if __name__=="__main__":unittest.main()
