import json
import random
import struct
import unittest

from ecu_map_core import FeatureModel, ScanConfig, scan


def record(order="little", mode="x", delta=0):
    fmt = "<" if order == "little" else ">"
    x, y = [800, 1200, 2000, 3000], [10, 20, 40, 60]
    z = [100 + delta + 50 * (c if mode == "x" else r)
         for r in range(4) for c in range(4)]
    return struct.pack(fmt + "26H", 4, 4, *x, *y, *z)


def candidate(order="little", mode="x", delta=0):
    return next(c for c in scan(record(order, mode, delta)).candidates
                if c.header_offset == 0)


class CoreTests(unittest.TestCase):
    def test_offsets_and_endianness(self):
        for order in ("little", "big"):
            data = b"\xff" * 10 + record(order) + b"\xff" * 8
            original = bytes(data)
            matches = [c for c in scan(data).candidates if c.header_offset == 10]
            self.assertEqual(len(matches), 1)
            c = matches[0]
            self.assertEqual(c.byte_order, order)
            self.assertEqual(c.shape, (4, 4))
            self.assertEqual((c.x_offset, c.y_offset, c.data_offset, c.end_offset),
                             (14, 22, 30, 62))
            self.assertEqual(data, original)
            self.assertIsNone(c.label)
            self.assertIsNone(c.to_dict()["unit"])

    def test_truncated_record(self):
        self.assertFalse(scan(record()[:-1]).candidates)

    def test_random_and_empty(self):
        rng = random.Random(14)
        self.assertFalse(scan(bytes(rng.randrange(256) for _ in range(4096))).candidates)
        self.assertFalse(scan(b"").candidates)

    def test_scan_bounds(self):
        with self.assertRaises(ValueError):
            scan(record(), ScanConfig(stop=10000))
        with self.assertRaises(ValueError):
            scan(record(), ScanConfig(max_bytes=4))
        self.assertEqual(scan(record(), ScanConfig(start=2)).scanned_start, 2)

    def test_model_roundtrip_and_abstention(self):
        model = FeatureModel.fit([(candidate(mode=m, delta=d), m)
                                  for m in ("x", "y") for d in (0, 1)])
        copy = FeatureModel.from_dict(json.loads(json.dumps(model.to_dict())))
        self.assertEqual(copy.predict(candidate(mode="x", delta=2))[0], "x")
        self.assertEqual(copy.predict(candidate(mode="y", delta=2))[0], "y")
        self.assertIsNone(copy.predict(candidate(mode="x", delta=40000))[0])
        result = scan(record(), model=copy).to_dict()
        self.assertEqual(result["candidates"][0]["label"], "x")
        self.assertEqual(result["address_kind"], "file_offset_bytes")
        self.assertEqual(result["candidates"][0]["status"], "unverified_candidate")

    def test_training_requires_multiple_examples(self):
        with self.assertRaises(ValueError):
            FeatureModel.fit([(candidate(), "x")])


if __name__ == "__main__":
    unittest.main()
