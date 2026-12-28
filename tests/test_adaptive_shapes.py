"""Withhold payload starts and shapes from synthetic headerless chains."""
import unittest

from ecu_map_core import fit_layout_catalog, recover_partial_headerless_chains as solve
from ecu_map_core.partial_chains import _bounded_shapes
from test_headerless_chains import generated
from test_layout_catalog import fixture
from test_partial_chains import catalog, generated as curves, key


class AdaptiveShapeTests(unittest.TestCase):
    def test_withheld_shapes(self):
        model = fit_layout_catalog(*fixture())
        for shape in ((3,5), (2,7), (5,9), (4,6), (4,4), (2,3), (3,7)):
            for missing in range(3):
                with self.subTest(shape=shape, missing=missing):
                    shapes = [(3,4)]*3
                    shapes[missing] = shape
                    seg, bounds, anchors, truth = generated(shapes)
                    anchors["addresses"].pop(missing)
                    args = seg, bounds, model, anchors
                    self.assertFalse(any(key(r) == truth[missing] for r in solve(*args)["candidates"]))
                    out = solve(*args, adaptive_shapes=True)
                    if shape == (4,4):
                        self.assertEqual(out["candidates"], [])
                        rows = out["ambiguous"]
                        self.assertEqual({tuple(r["shape"]) for r in rows if r["inferred_anchor"]},
                                         {(4,4), (2,7)})
                    else:
                        rows = out["candidates"]
                        self.assertEqual([key(r) for r in rows], truth)
                        self.assertFalse(out["ambiguous"])
                    hit = next(r for r in rows if key(r) == truth[missing])
                    self.assertTrue(hit["inferred_anchor"])
                    self.assertFalse(hit["observed_shape"] or hit["payload_anchor_matched"])
                    self.assertEqual((hit["datatype"], hit["byte_order"]), ("int16", "little"))
                    self.assertEqual([a["count"] for a in hit["axes"]], list(reversed(shape)))

    def test_curve_and_limits(self):
        seg, bounds, anchors, truth = curves((1,), width=5)
        args = seg, bounds, catalog(), anchors
        out = solve(*args, adaptive_shapes=True)
        self.assertEqual([key(r) for r in out["candidates"]], truth)
        for opts in (dict(adaptive_shapes=1), dict(adaptive_shapes=True, max_missing_anchors=2),
                     dict(adaptive_shapes=True, max_checks=2), dict(adaptive_shapes=True, max_cells=1)):
            with self.assertRaises(ValueError):
                solve(*args, **opts)

    def test_dimension_bounds_match_exhaustive_search(self):
        for limit in range(-1, 150):
            for specs in ([("uint16",)], [("uint16",), ("uint8",)]):
                actual = set(_bounded_shapes(limit, "int16", specs, 2, 8, lambda: None))
                expected = {(y,x) for x in range(2,9)
                            for y in ([1] if len(specs)==1 else range(2,9))
                            if 2*x + (y if len(specs)==2 else 0) + 2*x*y <= limit}
                self.assertEqual(actual, expected)
