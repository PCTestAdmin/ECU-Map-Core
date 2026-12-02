import json
import math
import struct
import unittest

from ecu_map_core import ScanConfig, scan
from ecu_map_core.layouts import LayoutSpec, PROFILES, scan_layouts


def profile(name):
    return PROFILES[name]


def exact(data, name, **kwargs):
    result = scan_layouts(data, [profile(name)], **kwargs)
    return next(c for c in result.candidates if c.header_offset == 0)


class LayoutTests(unittest.TestCase):
    def test_legacy_layout_offsets(self):
        data = struct.pack("<26H", 4, 4, 800, 1200, 2000, 3000,
                           10, 20, 40, 60, *range(16))
        old = scan(data).candidates[0]
        new = exact(data, "u16_counts_inline_xy_u16")
        self.assertEqual(new.shape, old.shape)
        self.assertEqual(new.values, old.values)
        self.assertEqual(new.data_offset, old.data_offset)
        self.assertEqual(new.end_offset, len(data))

    def test_byte_table(self):
        data = bytes([4, 4, 10, 20, 30, 40, 1, 2, 3, 4, *range(16)])
        c = exact(data, "u8_counts_inline_xy_u8")
        self.assertEqual(c.data_offset, 10)
        self.assertEqual(c.shape, (4, 4))
        self.assertEqual(c.layout.value_type, "uint8")
        self.assertEqual(c.byte_order, "not_applicable")
        self.assertEqual(len([c for c in scan_layouts(data, [profile(c.layout.name)]).candidates
                              if c.header_offset == 0]), 1)

    def test_signed_big_endian(self):
        data = struct.pack(">10H16h", 4, 4, 10, 20, 30, 40,
                           1, 2, 3, 4, *range(-8, 8))
        c = exact(data, "u16_counts_inline_xy_s16")
        self.assertEqual(c.byte_order, "big")
        self.assertEqual(c.values[0], -8)

    def test_signed_axes_and_int32(self):
        data = struct.pack("<2H8h16i", 4, 4, -20, -10, 0, 10,
                           -4, -3, -2, -1, *range(-100000, -99984))
        c = exact(data, "u16_counts_inline_sxy_s32")
        self.assertEqual(c.x[0], -20)
        self.assertEqual(c.values[0], -100000)

    def test_float_and_nonfinite_rejection(self):
        header = struct.pack("<10H", 4, 4, 10, 20, 30, 40, 1, 2, 3, 4)
        p = profile("u16_counts_inline_xy_f32")
        c = exact(header + struct.pack("<16f", *[i / 2 for i in range(16)]), p.name)
        self.assertAlmostEqual(c.values[-1], 7.5)
        bad = header + struct.pack("<16f", math.nan, *range(15))
        self.assertFalse(any(c.header_offset == 0 for c in scan_layouts(bad, [p]).candidates))
        json.dumps(c.to_dict(), allow_nan=False)

    def test_curve_and_descending(self):
        p = profile("u16_count_inline_x_s16")
        data = struct.pack("<5H4h", 4, 40, 30, 20, 10, -10, -5, 0, 5)
        self.assertFalse(any(c.header_offset == 0 for c in scan_layouts(data, [p]).candidates))
        c = exact(data, p.name, allow_descending=True)
        self.assertEqual(c.shape, (1, 4))
        self.assertIsNone(c.y_offset)
        self.assertIn("x_descending", c.evidence)

    def test_constant_opt_in(self):
        p = profile("u16_count_inline_x_u16")
        data = struct.pack("<9H", 4, 10, 20, 30, 40, 8, 8, 8, 8)
        self.assertFalse(any(c.header_offset == 0 for c in scan_layouts(data, [p]).candidates))
        c = exact(data, p.name, allow_constant=True)
        self.assertEqual(c.structural_score, 0)
        self.assertIn("constant_payload", c.evidence)

    def test_overlapping_interpretations(self):
        data = struct.pack("<26H", 4, 4, 10, 20, 30, 40,
                           1, 2, 3, 4, *range(16))
        result = scan_layouts(data, [profile("u16_counts_inline_xy_u16"),
                                     profile("u16_counts_inline_xy_s16")])
        self.assertEqual(len([c for c in result.candidates if c.header_offset == 0]), 2)
        limited = scan_layouts(data, [profile("u16_counts_inline_xy_u16"),
                                      profile("u16_counts_inline_xy_s16")],
                               ScanConfig(max_candidates=1))
        self.assertEqual(limited.stop_reason, "candidate_limit")

    def test_attempt_budget_and_truncation(self):
        p = profile("u16_counts_inline_xy_u16")
        r = scan_layouts(bytes(100), [p], max_attempts=3)
        self.assertTrue(r.truncated)
        self.assertEqual(r.attempts, 3)
        self.assertEqual(r.stop_reason, "attempt_limit")
        self.assertEqual(r.stopped_at, 2)
        self.assertEqual(r.to_dict()["schema_version"], 2)

    def test_bounds_and_invalid_profile(self):
        p = profile("u16_counts_inline_xy_u16")
        data = struct.pack("<26H", 4, 4, 10, 20, 30, 40, 1, 2, 3, 4, *range(16))
        self.assertFalse(any(c.header_offset == 0 for c in scan_layouts(data[:-1], [p]).candidates))
        with self.assertRaises(ValueError):
            scan_layouts(data, [p, p])
        with self.assertRaises(ValueError):
            LayoutSpec("invalid", 1, "int16", "uint16", None, "uint16")
        with self.assertRaises(ValueError):
            scan_layouts(data, [p], ScanConfig(stop=len(data) + 1))


if __name__ == "__main__":
    unittest.main()
