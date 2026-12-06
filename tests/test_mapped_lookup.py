"""Synthetic code and calibration split across sparse mapped segments."""
import struct
import unittest
from unittest.mock import patch
from ecu_map_core import recover_mapped_lookups,recognize_unified
from ecu_map_core.context_transfer import mapped_digest
from ecu_map_core.lookup import LookupContract
from ecu_map_core.axis_links import AxisProfile
from test_lookup_flow import seq


def fixture():
    # Two distinct calibration records; a local symbolic call result feeds
    # the next call's data register. No real ECU bytes are used.
    ops=[("movh.a","a4, 2"),("lea","a4, [a4]32"),
         ("movh.a","a5, 2"),("lea","a5, [a5]8"),("call","0x10080"),
         ("mov","d4, d2"),("movh.a","a4, 2"),("lea","a4, [a4]64"),
         ("movh.a","a5, 2"),("lea","a5, [a5]48"),("call","0x10080"),
         ("movh.a","a7, 2"),("st.w","[a7]96, d2")]
    ins=seq(ops)
    raw=bytearray(128)
    struct.pack_into("<5H",raw,8,4,10,20,30,40)
    struct.pack_into("<4H",raw,32,1,2,3,4)
    struct.pack_into("<5H",raw,48,4,100,200,300,400)
    struct.pack_into("<4H",raw,64,5,6,7,8)
    seg=[(0x10000,bytes(256)),(0x20000,bytes(raw))]
    blocks=dict(schema_version=1,address_kind="mapped_addresses",image_sha256=mapped_digest(seg),
                blocks=[dict(start=0x10000,end=0x10000+4*len(ops),function_address=0x10000)])
    contract=LookupContract(0x10080,"a4","a5",AxisProfile("uint16","uint16","little"),"uint16","little")
    return seg,blocks,[contract],ins


class MappedLookupTests(unittest.TestCase):
    def test_sparse_calls_and_dependencies(self):
        seg,blocks,contracts,ins=fixture()
        with patch("ecu_map_core.tricore_flow._decode",return_value=iter(ins)):
            out=recover_mapped_lookups(seg,blocks,contracts)
        self.assertEqual([r["address"] for r in out["candidates"]],[0x20020,0x20040])
        self.assertEqual([r["axes"][0]["address"] for r in out["candidates"]],[0x2000a,0x20032])
        dep=next(r for r in out["dependencies"] if r["kind"]=="call_result")
        self.assertEqual(dep["source_lookup"]["address"],0x20020)
        self.assertEqual(dep["target_lookup"]["address"],0x20040)
        store=next(r for r in out["dependencies"] if r["kind"]=="result_store")
        self.assertEqual(store["target"],0x20060)
        self.assertFalse(dep["verified_dependency"])
        with patch("ecu_map_core.tricore_flow._decode",return_value=iter(ins)):
            unified=recognize_unified(seg,code_blocks=blocks,lookup_contracts=contracts)
        self.assertTrue(all(any(r["address"]==at and "lookup" in r["methods"] for r in unified["candidates"]+unified["review"]) for at in (0x20020,0x20040)))

    def test_limits_and_cross_gap(self):
        seg,blocks,contracts,ins=fixture()
        with self.assertRaises(ValueError):
            recover_mapped_lookups(seg,dict(blocks,blocks=[dict(start=0x10000,end=0x20002)]),contracts)
        with self.assertRaises(ValueError):
            recover_mapped_lookups(seg,dict(blocks,image_sha256="wrong"),contracts)
        with patch("ecu_map_core.tricore_flow._decode",return_value=iter(ins)):
            with self.assertRaises(ValueError):recover_mapped_lookups(seg,blocks,contracts,max_edges=1)

    def test_odd_sized_prior_segment(self):
        seg,blocks,contracts,ins=fixture()
        seg=[(0x8000,b"x")]+seg
        blocks=dict(blocks,image_sha256=mapped_digest(seg))
        with patch("ecu_map_core.tricore_flow._decode",return_value=iter(ins)):
            out=recover_mapped_lookups(seg,blocks,contracts)
        self.assertEqual([r["address"] for r in out["candidates"]],[0x20020,0x20040])


if __name__=="__main__":unittest.main()
