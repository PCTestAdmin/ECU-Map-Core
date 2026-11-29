"""Artificial images only; processor and region evidence must abstain safely."""
import random
import struct
import unittest
from hashlib import sha256
from ecu_map_core.architecture import detect_architecture
from ecu_map_core.regions import inspect_regions, annotate_candidates
from ecu_map_core.pipeline import analyze_full


def c16x_image():
    raw=bytearray(65536)
    for i in range(24):
        raw[i*4:i*4+4]=bytes([0xfa,1,2,3])
    raw[1024:1024+400]=bytes.fromhex("e6f40100")*100
    raw[2048:2048+80]=bytes.fromhex("db00")*40
    return raw


class ContextTests(unittest.TestCase):
    def test_unknown_and_conflicts(self):
        for raw in (bytes(65536),b"\xff"*65536,random.Random(17).randbytes(65536)):
            self.assertIsNone(detect_architecture(raw)["architecture"])
        raw=c16x_image()
        self.assertEqual(detect_architecture(bytes(raw))["architecture"],"c16x")
        raw[4096:4096+192]=bytes.fromhex("910000f8d9ffc822")*24
        raw[8192:8192+48]=bytes.fromhex("0090")*24
        r=detect_architecture(bytes(raw))
        self.assertEqual(r["status"],"conflicting_signatures")
        self.assertIsNone(r["architecture"])

    def test_tricore_and_single_sign(self):
        raw=bytearray(65536)
        raw[4096:4096+192]=bytes.fromhex("910000f8d9ffc822")*24
        self.assertIsNone(detect_architecture(bytes(raw))["architecture"])
        raw[8192:8192+48]=bytes.fromhex("0090")*24
        self.assertEqual(detect_architecture(bytes(raw))["architecture"],"tricore")

    def test_arm_and_avr(self):
        raw=bytearray(65536)
        struct.pack_into("<16I",raw,0,0x20001000,*[0x08000101+i*4 for i in range(15)])
        raw[1024:1024+64]=bytes.fromhex("7047")*32
        raw[2048:2048+96]=bytes.fromhex("10b5")*48
        self.assertEqual(detect_architecture(bytes(raw))["architecture"],"arm_cortex_m")
        raw=bytearray(65536)
        raw[:48]=bytes.fromhex("0c940000")*12
        raw[1024:1104]=bytes.fromhex("0895")*40
        self.assertEqual(detect_architecture(bytes(raw))["architecture"],"avr")

    def test_regions_and_safe_suppression(self):
        text=b"Engine status ready\x00Sensor input voltage\x00"
        raw=text+bytes(128)+bytes(range(1,65))
        r=inspect_regions(raw,block_size=128)
        self.assertEqual(r["text_spans"],[[0,len(text)]])
        self.assertIn([len(text)-1,len(text)+128],r["padding_spans"])
        def row(at,sources):
            return {"data_offset":at,"shape":[4,4],"datatype":"uint8",
                    "byte_order":"not_applicable","sources":sources}
        doc={"backend":"independent_core","firmware_sha256":sha256(raw).hexdigest(),
             "address_kind":"file_offset_bytes",
             "candidates":[row(0,["surface"]),row(0,["inline","surface"]),row(len(text),["surface"])]}
        keep=annotate_candidates(raw,doc,r)
        self.assertEqual(len(keep["candidates"]),3)
        out=annotate_candidates(raw,doc,r,suppress_pattern_only=True)
        self.assertEqual(len(out["suppressed_candidates"]),2)
        self.assertEqual(out["candidates"][0]["sources"],["inline","surface"])
        self.assertNotIn("region_evidence",doc["candidates"][0])

    def test_numeric_ramp_is_not_text(self):
        raw=b"ABCDEFGHIJKL\x00MNOPQRSTUVWX\x00"
        self.assertEqual(inspect_regions(raw)["text_spans"],[])

    def test_pipeline_context(self):
        raw=bytes(256)
        r=analyze_full(raw,include_surface=False,include_context=True)
        self.assertEqual(r["image_context"]["architecture"]["status"],"unknown")
        self.assertFalse(r["region_filter"]["enabled"])
        self.assertEqual(r["image_context"]["regions"]["image_bytes"],256)

    def test_mismatch(self):
        raw=bytes(128)
        regions=inspect_regions(raw)
        with self.assertRaises(ValueError):
            annotate_candidates(raw,{"firmware_sha256":"0"*64},regions)
