"""Synthetic-only tests for candidate enumeration and mixed training windows."""
import struct
import unittest
try:
    import numpy
    from ecu_map_core.search import search_windows
    from ecu_map_core.windows import collect_payloads, build_mixed_windows
except ImportError:
    numpy = None
from ecu_map_core.reference import HexImage, Reference


@unittest.skipIf(numpy is None, "optional learning dependencies not installed")
class MixedTests(unittest.TestCase):
    def test_inline_payload(self):
        raw = struct.pack("<9H", 4, 10, 20, 30, 40, 5, 6, 7, 8)
        image = HexImage(((0, raw),))
        ref = Reference(0, "CURVE", "L", (("STD_AXIS", 4, None),), "N", "demo", 18)
        layouts = {"L": "NO_AXIS_PTS_X 1 UWORD AXIS_PTS_X 2 UWORD INDEX_INCR DIRECT FNC_VALUES 3 UWORD ROW_DIR DIRECT".split()}
        self.assertEqual(collect_payloads(image, [ref], {}, layouts, "MSB_LAST"), [(10, "UWORD", 4)])
        rows = build_mixed_windows(image, [ref], {}, layouts, "MSB_LAST")
        self.assertEqual(sum(y for _, _, y in rows), 1)

    def test_search_budget(self):
        model = {"schema_version":1,"mean":[0]*19,"scale":[1]*19,
                 "weights":[[[0]*32 for _ in range(19)],[[0]*16 for _ in range(32)],[[0] for _ in range(16)]],
                 "bias":[[0]*32,[0]*16,[0]]}
        r = search_windows(bytes(range(20)), model, lengths=(4,), types=("UBYTE",), stride=1, max_attempts=3, top_k=2)
        self.assertEqual((r.attempts,r.scored,r.next_offset),(3,3,3))
        self.assertTrue(r.truncated)
        self.assertEqual(len(r.hits),2)
        self.assertEqual(r.hits[0].byte_order,"not_applicable")
        self.assertEqual(r.hits[0].score,0.5)
        r = search_windows(b"1234",model,lengths=(4,),types=("UBYTE",))
        self.assertFalse(r.truncated)
        self.assertEqual(r.attempts,1)

    def test_invalid(self):
        with self.assertRaises(ValueError):
            search_windows(b"1234",{},lengths=(0,))


if __name__ == "__main__":
    unittest.main()
