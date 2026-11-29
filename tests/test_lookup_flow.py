"""Synthetic instructions, routines and calibration records only."""
import struct
import unittest
from unittest.mock import patch
from hashlib import sha256
from ecu_map_core.tricore import Instruction
from ecu_map_core.tricore_flow import trace_block,scan_tricore_flow
from ecu_map_core.lookup import LookupContract,recover_lookup_maps
from ecu_map_core.axis_links import AxisProfile
from ecu_map_core.pipeline import analyze_full


def seq(operations,base=0x10000):
    return [Instruction(base+i*4,4,op,args) for i,(op,args) in enumerate(operations)]


def fixture():
    raw=bytearray(256)
    struct.pack_into("<4H",raw,80,3,10,20,30)
    struct.pack_into("<5H",raw,100,4,100,200,300,400)
    struct.pack_into("<12H",raw,120,*range(12))
    ins=seq([("movh.a","a4, 1"),("lea","a4, [a4]120"),
             ("movh.a","a5, 1"),("lea","a5, [a5]80"),
             ("movh.a","a6, 1"),("lea","a6, [a6]100"),
             ("call","0x10040")])
    raw=bytes(raw)
    with patch("ecu_map_core.tricore_flow._decode",return_value=iter(ins)):
        evidence,flow=scan_tricore_flow(raw,segments=[{"file_offset":0,"address":0x10000,"size":256}],
             blocks=[{"start":0,"end":28,"function_address":0x10000}])
    p=AxisProfile("uint16","uint16","little")
    contract=LookupContract(0x10040,"a4","a5",p,"uint16","little","a6",p)
    return raw,evidence,flow,contract


class FlowTests(unittest.TestCase):
    def test_copies_loads_and_result_store(self):
        ins=seq([("movh.a","a1, 1"),("lea","a1, [a1]-16"),
                 ("ld.h","d4, [a1]4"),("mov","d5, d4"),
                 ("call","0x20000"),("mov","d3, d2"),
                 ("movh.a","a7, 2"),("st.w","[a7]8, d3")])
        r=trace_block(ins)
        self.assertEqual(r["calls"][0]["registers"]["d5"]["address"],0xfff4)
        self.assertEqual(r["accesses"][0]["access"],"read")
        self.assertEqual(r["accesses"][1]["address"],0x20008)
        self.assertEqual(r["accesses"][1]["origin"]["call_site"],ins[4].address)
        self.assertEqual(r["stop_reason"],"region_end")

    def test_unknown_branch_gap_and_call_clobber(self):
        r=trace_block(seq([("movh.a","a4, 1"),("j","0x20000"),("call","0x20000")]))
        self.assertEqual(r["calls"],[])
        self.assertEqual(r["stop_reason"],"control_or_unsupported_instruction")
        r=trace_block(seq([("movh.a","a4, 1"),("call","0x20000"),("call","0x20004")]))
        self.assertNotIn("a4",r["calls"][1]["registers"])
        self.assertEqual(trace_block([Instruction(0,4,"nop",""),Instruction(8,4,"nop","")])["stop_reason"],"decode_gap")

    def test_budget(self):
        self.assertEqual(trace_block(seq([("nop",""),("nop","")]),max_instructions=1)["stop_reason"],"instruction_limit")

    def test_real_capstone_address_and_call(self):
        try:
            import capstone
        except ImportError:
            self.skipTest("optional decoder")
        # Public instruction encoding: movh.a a15,0x8000; lea a15,[a15]0x2c88.
        # 16-bit CALL displacement 0 encodes a call to its own address.
        raw=bytes.fromhex("910000f8 d9ffc822 5c00")
        ev,flow=scan_tricore_flow(raw,segments=[{"file_offset":0,"address":0x1000,"size":len(raw)}],
            blocks=[{"start":0,"end":len(raw),"function_address":0x1000}])
        self.assertEqual(flow["calls"][0]["callee"],0x1008)
        self.assertEqual(flow["calls"][0]["registers"]["a15"]["value"],0x80002c88)


class LookupTests(unittest.TestCase):
    def test_reconstruct_axes_and_payload(self):
        raw,ev,flow,contract=fixture()
        r=recover_lookup_maps(raw,ev,flow,[contract])
        row=r["candidates"][0]
        self.assertEqual(row["shape"],[4,3])
        self.assertEqual((row["data_offset"],row["x_offset"],row["y_offset"]),(120,82,102))
        self.assertFalse(row["verified_function"])
        self.assertIsNone(row["unit"])
        self.assertFalse(r["truncated"])

    def test_no_contract_no_guess(self):
        raw,ev,flow,contract=fixture()
        r=recover_lookup_maps(raw,ev,flow,[])
        self.assertEqual(r["rejected"],{"no_reviewed_contract":1})
        self.assertFalse(r["candidates"])
        with self.assertRaises(ValueError):
            recover_lookup_maps(raw+b"x",ev,flow,[contract])

    def test_unresolved_axis_and_budget(self):
        raw,ev,flow,contract=fixture()
        r=recover_lookup_maps(raw,ev,flow,[contract],max_cells=1)
        self.assertTrue(r["truncated"])
        self.assertEqual(r["stop_reason"],"cell_limit")
        flow["calls"][0]["registers"].pop("a5")
        self.assertEqual(recover_lookup_maps(raw,ev,flow,[contract])["rejected"],{"unresolved_pointer_or_axis":1})

    def test_pipeline_integration(self):
        raw,ev,flow,contract=fixture()
        r=analyze_full(raw,code_evidence=ev,flow=flow,lookup_contracts=[contract],
                        include_surface=False,include_axis_hypotheses=False)
        self.assertIn("lookup",r["stages"])
        self.assertTrue(any("lookup" in row["sources"] and row["shape"]==[4,3] and row["data_offset"]==120 for row in r["candidates"]))
