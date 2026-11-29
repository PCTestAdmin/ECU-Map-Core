"""Synthetic instructions and image mappings only."""
import unittest
from unittest.mock import patch
from ecu_map_core.tricore import Instruction, address_pairs, scan_tricore


class TriCoreTests(unittest.TestCase):
    def test_signed_offset_and_registers(self):
        ins=[Instruction(0x1000,4,"movh.a","%a4, #0x8001"),
             Instruction(0x1004,4,"lea","a5, [a4]#-0x10")]
        self.assertEqual(list(address_pairs(ins)),[(0x1004,0x8000fff0)])
        ins[1]=Instruction(0x1004,4,"lea","a5, [a3]0x10")
        self.assertEqual(list(address_pairs(ins)),[])

    def test_gap_and_intervening_instruction(self):
        hi=Instruction(0,4,"movh.a","a4, 1")
        lea=Instruction(8,4,"lea","a4, [a4]12")
        self.assertEqual(list(address_pairs([hi,lea])),[])
        self.assertEqual(list(address_pairs([hi,Instruction(4,4,"nop",""),lea])),[])

    def test_native_adapter_mock(self):
        data=bytes(32)
        segments=[{"file_offset":0,"address":0x10000,"size":32}]
        ins=[Instruction(0x10000,4,"movh.a","a4, 1"),
             Instruction(0x10004,4,"lea","a4, [a4]16")]
        with patch("ecu_map_core.tricore._decode",return_value=iter(ins)):
            evidence,d=scan_tricore(data,segments=segments,code_ranges=[(0,8)])
        self.assertEqual(d["reference_count"],1)
        self.assertEqual(evidence.references[0].target,0x10010)
        self.assertEqual(evidence.references[0].kind,"data")
        self.assertFalse(evidence.complete)

    def test_budget_and_gap(self):
        data=bytes(32)
        segments=[{"file_offset":0,"address":0x10000,"size":32}]
        with patch("ecu_map_core.tricore._decode",return_value=iter([])):
            _,d=scan_tricore(data,segments=segments,code_ranges=[(0,16)],max_code_bytes=8)
        self.assertEqual(d["stop_reason"],"byte_limit")
        self.assertTrue(d["truncated"])
        self.assertEqual(d["unprocessed_ranges"][0]["unprocessed_bytes"],8)

    def test_real_capstone_decoder(self):
        try:
            import capstone
        except ImportError:
            self.skipTest("optional code dependency")
        # Synthetic MOVH.A a15,0x8000; LEA a15,[a15]0x2c88.
        # Encoding verified against Capstone public instruction test examples.
        data=bytes.fromhex("910000f8 d9ffc822")+bytes(2)
        segments=[{"file_offset":0,"address":0x1000,"size":8},
                  {"file_offset":8,"address":0x80002c88,"size":2}]
        evidence,d=scan_tricore(data,segments=segments,code_ranges=[(0,8)])
        self.assertEqual(d["decoded_bytes"],8)
        self.assertEqual([r.target for r in evidence.references],[0x80002c88])
