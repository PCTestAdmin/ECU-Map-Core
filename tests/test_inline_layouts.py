import copy
import struct
import unittest
from ecu_map_core import recover_inline_layouts, build_naming_context, prepare_context_training
from ecu_map_core.context_transfer import mapped_digest
from ecu_map_core.fast_scan import scan_inline_keys


class InlineLayoutTests(unittest.TestCase):
    def fixture(self):
        x=[100,300,550,900,1300,1800,2300,3000]
        y=[50,150,300,600]
        values=[200+i*7 for i in range(32)]
        raw=b"\x99"*17+struct.pack("<HH8H4H32H",8,4,*x,*y,*values)+b"\x99"*20
        segments=[(1000,raw)]
        profiles=[(2,"uint16","uint16","uint16","uint16")]
        keys,_=scan_inline_keys(raw,profiles=profiles)
        wanted=(45,4,8,"uint16","little")
        self.assertIn(wanted,keys)
        row=dict(address=1045,shape=[4,8],datatype="uint16",byte_order="little",sources=["inline"],studio_observations=[])
        result=dict(address_kind="mapped_addresses",image_sha256=mapped_digest(segments),candidates=[row])
        return segments,result,profiles

    def test_recover_and_prepare_reviewed_training(self):
        segments,result,profiles=self.fixture();original=copy.deepcopy(result)
        missing=recover_inline_layouts(segments,result,profiles=profiles)
        self.assertEqual(missing["inline_layout_audit"][0]["status"],"storage_order_unknown")
        recovered=recover_inline_layouts(segments,result,profiles=profiles,storage_order="ROW_DIR")
        self.assertEqual(recovered["inline_layout_audit"][0]["status"],"unique_inline_layout_hypothesis")
        self.assertEqual([a["address"] for a in recovered["candidates"][0]["axes"]],[1021,1037])
        self.assertEqual(result,original)
        graph=build_naming_context(segments,recovered)
        self.assertIsNotNone(graph["rows"][0]["example"])
        ref=dict(recovered["candidates"][0],reviewed=True,name="reviewed_synthetic")
        truth=dict(address_kind="mapped_addresses",image_sha256=mapped_digest(segments),candidates=[ref])
        training=prepare_context_training(graph,truth,group="synthetic_1")
        self.assertEqual(training["matched"],1)
        self.assertEqual(training["rows"][0]["name"],"reviewed_synthetic")
        self.assertEqual(training["rows"][0]["context"],graph["rows"][0]["context"])
        ref["reviewed"]=False
        self.assertEqual(prepare_context_training(graph,truth,group="synthetic_1")["rows"],[])
        ref["reviewed"]=True;ref["axes"]=[dict(ref["axes"][0],address=1022),ref["axes"][1]]
        self.assertEqual(prepare_context_training(graph,truth,group="synthetic_1")["rows"],[])

    def test_ambiguity_and_work_limits(self):
        segments,result,profiles=self.fixture()
        profiles=profiles+[(2,"uint16","int16","uint16","uint16")]
        out=recover_inline_layouts(segments,result,profiles=profiles,storage_order="ROW_DIR")
        self.assertEqual(out["inline_layout_audit"][0]["status"],"ambiguous_inline_layout")
        self.assertNotIn("axes",out["candidates"][0])
        with self.assertRaises(ValueError):recover_inline_layouts(segments,result,profiles=profiles,max_checks=1)
        with self.assertRaises(ValueError):recover_inline_layouts(segments,result,profiles=profiles,max_cells=1)

    def test_native_preserved_and_gap_rejected(self):
        segments,result,profiles=self.fixture()
        row=dict(result["candidates"][0],studio_observations=[{"unknown":"preserve"}])
        native=dict(result,candidates=[row])
        self.assertEqual(recover_inline_layouts(segments,native,profiles=profiles)["candidates"],[row])
        base,raw=segments[0];split=[(base,raw[:45]),(base+45,raw[45:])]
        out=recover_inline_layouts(split,dict(result,image_sha256=mapped_digest(split)),profiles=profiles,storage_order="ROW_DIR")
        self.assertEqual(out["inline_layout_audit"][0]["status"],"no_inline_layout")


if __name__=="__main__":unittest.main()
