"""Synthetic SDK and conversion tests; no private data."""
import json
import struct
import unittest
from ecu_map_core.physical import parse_conversion, ingest_physical
from ecu_map_core.sdk import analyze
from test_reference import fixture


class IntegratedTests(unittest.TestCase):
    def test_conversions(self):
        linear = parse_conversion('M "" LINEAR "%8.2" "demo" COEFFS_LINEAR 2 -1'.split())
        self.assertEqual(linear.convert([0,1,2]),(-1,1,3))
        rational = parse_conversion('M "" RAT_FUNC "%8.2" "demo" COEFFS 0 2 4 0 0 10'.split())
        self.assertEqual(rational.convert([0,2]),(-2,8))
        for coeffs in ('1 2 0 0 0 1','0 2 0 1 0 1','0 0 0 0 0 1','0 2 0 0 0 0'):
            self.assertIsNone(parse_conversion(('M "" RAT_FUNC "%8.2" "demo" COEFFS '+coeffs).split()))
        self.assertIsNone(parse_conversion('M "" TAB_VERB "%8.2" "" COMPU_TAB_REF T'.split()))

    def test_reference_physical(self):
        a2l, lines = fixture()
        a2l = a2l.replace("NO_COMPU_METHOD", "DEMO_C")
        a2l = a2l.replace('/end MODULE', '/begin COMPU_METHOD DEMO_C "" LINEAR "%8.2" "demo" COEFFS_LINEAR 2 1 /end COMPU_METHOD /end MODULE')
        examples, skipped = ingest_physical(a2l, lines)
        self.assertEqual(len(examples), 2)
        self.assertEqual(skipped, {})
        for e in examples:
            self.assertEqual(e["physical_payload"]["values"],(-1,1,3))
            self.assertEqual(e["physical_axes"][0]["values"],(21,41,61))
            self.assertEqual(e["physical_payload"]["unit"],"demo")
        with self.assertRaises(ValueError):
            ingest_physical(a2l.replace("DEMO-ID","WRONG-ID"),lines)

    def test_unknown_physical(self):
        a2l, lines = fixture()
        examples, _ = ingest_physical(a2l, lines)
        self.assertTrue(examples)
        self.assertIsNone(examples[0]["physical_payload"]["factor"])

    def test_analyze_without_models(self):
        data = struct.pack("<26H",4,4,10,20,30,40,1,2,3,4,*range(16))
        result = analyze(data)
        c = next(c for c in result["candidates"] if c["header_offset"]==0)
        self.assertEqual(c["shape"],[4,4])
        self.assertFalse(c["verified_function"])
        self.assertIsNone(c["physical"]["factor"])
        self.assertEqual(c["semantic"]["status"],"not_requested")
        json.dumps(result,allow_nan=False)

    def test_analyze_reference_match_never_verifies_function(self):
        try:
            from ecu_map_core.semantic import ReferenceIndex
        except ImportError:
            self.skipTest("optional learning dependencies")
        data = struct.pack("<26H",4,4,10,20,30,40,1,2,3,4,*range(16))
        index = ReferenceIndex()
        index.add({"axes":((10,20,30,40),(1,2,3,4)), "values":tuple(range(16)),
                   "datatype":"UWORD","storage_order":"ROW_DIR"},"synthetic demo")
        row=next(c for c in analyze(data,reference_index=index)["candidates"] if c["header_offset"]==0)
        self.assertEqual(row["reference"]["name"],"synthetic demo")
        self.assertFalse(row["verified_function"])
        self.assertIsNone(row["physical"]["unit"])

    def test_truncated(self):
        r=analyze(bytes(64),max_attempts=1)
        self.assertTrue(r["truncated"])
        self.assertEqual(r["stop_reason"],"attempt_limit")
