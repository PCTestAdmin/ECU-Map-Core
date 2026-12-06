"""Generated unified discovery, no private firmware."""
import unittest
from unittest.mock import patch
from ecu_map_core import recognize_unified,fit_layout_catalog
from ecu_map_core.context_transfer import mapped_digest
from test_layout_catalog import fixture
from test_headerless_chains import generated


class UnifiedTests(unittest.TestCase):
    def test_independent_and_assisted_stages(self):
        src,ref=fixture();catalog=fit_layout_catalog(src,ref)
        seg,truth=fixture(base=2000,variant=15)
        opts=dict(profiles=[(2,"uint8","uint16","uint8","int16")],min_axis=2,max_axis=8)
        out=recognize_unified(seg,catalog=catalog,scan_options=opts)
        at=truth["candidates"][0]["address"]
        r=next(r for r in out["candidates"] if r["address"]==at)
        self.assertTrue(r["blind_detected"] and r["reference_assisted"])
        self.assertEqual(r["methods"],["inline","layout"])
        self.assertIsNone(r["name"])
        self.assertFalse(r["verified_function"])
        self.assertEqual(out["stages"]["external_axes"]["status"],"skipped")

    def test_chain_stage_and_sparse_mapping(self):
        src,ref=fixture();catalog=fit_layout_catalog(src,ref)
        seg,bounds,anchors,truth=generated()
        out=recognize_unified(seg,catalog=catalog,boundaries=bounds,payload_anchors=anchors,
                              scan_options=dict(profiles=[(1,"uint16","uint16",None,"uint16")]))
        rows=out["candidates"]+out["review"]
        for at,shape,_,_ in truth:
            self.assertTrue(any(r["address"]==at and r["shape"]==shape and "headerless" in r["methods"] for r in rows))
        with self.assertRaises(ValueError):recognize_unified(seg,payload_anchors=anchors)

    def test_conflict_and_incomplete(self):
        seg=[(100,bytes(64))]
        keys={(8,1,4,"uint16","little"),(8,1,4,"int16","little")}
        with patch("ecu_map_core.fast_scan.scan_inline_keys",return_value=(keys,dict(truncated=True))):
            out=recognize_unified(seg)
        self.assertEqual(out["candidates"],[])
        self.assertEqual(len(out["review"]),2)
        self.assertTrue(out["truncated"])
        self.assertTrue(all(r["same_start_alternatives"]==1 for r in out["review"]))
        with self.assertRaises(ValueError):
            with patch("ecu_map_core.fast_scan.scan_inline_keys",return_value=(keys,dict(truncated=False))):
                recognize_unified(seg,max_candidates=1)

    def test_same_typed_key_competing_axes(self):
        src,ref=fixture();catalog=fit_layout_catalog(src,ref)
        seg,truth=fixture(base=2000);at=truth["candidates"][0]["address"]
        axis=dict(address=2009,count=4,datatype="uint16",byte_order="little")
        row=dict(address=at,shape=[3,4],datatype="int16",byte_order="little",
                 layout_alternatives=[dict(record_start=2008,axes=[axis]),
                                      dict(record_start=2008,axes=[dict(axis,address=2010)])])
        doc=dict(address_kind="mapped_addresses",image_sha256=mapped_digest(seg),candidates=[row])
        with patch("ecu_map_core.layout_catalog.scan_layout_catalog",return_value=doc):
            out=recognize_unified(seg,catalog=catalog)
        hit=next(r for r in out["review"] if r["address"]==at and r["datatype"]=="int16")
        self.assertTrue(hit["layout_conflict"])
        self.assertIsNone(hit["name"])
        self.assertGreaterEqual(out["rank_omissions"],1)

    def test_ranked_layout_observations_and_omissions(self):
        src,ref=fixture();catalog=fit_layout_catalog(src,ref);seg,truth=fixture(base=2000)
        at=truth["candidates"][0]["address"]
        row=dict(address=at,shape=[3,4],datatype="int16",byte_order="little",
                 layout_alternatives=[dict(record_start=2008,axes=truth["candidates"][0]["axes"])])
        other=dict(row,address=at+1)
        doc=dict(address_kind="mapped_addresses",image_sha256=mapped_digest(seg),
                 candidates=[dict(address=at,shape=[3,4],datatype="int16",byte_order="little",raw_score=.9)],
                 narrow_population=dict(candidates=[row]),expanded_population=dict(candidates=[row,other]))
        with patch("ecu_map_core.layout_ranker.recognize_ranked_layouts",return_value=doc),patch("ecu_map_core.fast_scan.scan_inline_keys",return_value=(set(),dict(truncated=False))):
            out=recognize_unified(seg,catalog=catalog,layout_models=[{},{}])
        r=out["candidates"][0]["observations"][0]["observation"]
        self.assertEqual(r["layout_alternatives"],row["layout_alternatives"])
        self.assertEqual(r["selection"]["raw_score"],.9)
        self.assertEqual(out["rank_omissions"],1)
        self.assertEqual(out["stages"]["layout"]["omitted_by_rank_limit"],1)


if __name__=="__main__":unittest.main()
