"""Synthetic only: no OEM calibration data or derived weights."""
import unittest
try:
    import numpy as np
    from ecu_map_core.learning import features, unique_rows, score_window, evaluate_split
except ImportError:
    np = None


@unittest.skipIf(np is None, "optional learning dependencies not installed")
class LearningTests(unittest.TestCase):
    def test_features(self):
        f = features([1,2,3,4], "UWORD")
        self.assertEqual(f.shape, (19,))
        self.assertTrue(np.isfinite(f).all())
        with self.assertRaises(ValueError):
            features([1,2,3,float("nan")], "UWORD")

    def test_deduplication_conflict(self):
        f = features([1,2,3,4], "UWORD")
        self.assertEqual(len(unique_rows([(b"a",f,1),(b"a",f,1)])), 1)
        self.assertEqual(unique_rows([(b"a",f,1),(b"a",f,0)]), {})

    def test_inference(self):
        model = {"schema_version":1, "mean":[0]*19, "scale":[1]*19,
                 "weights":[np.zeros((19,32)).tolist(), np.zeros((32,16)).tolist(),
                            np.zeros((16,1)).tolist()],
                 "bias":[[0]*32,[0]*16,[0]]}
        self.assertEqual(score_window([1,2,3,4],"UWORD",model),0.5)
        model["scale"][0] = 0
        with self.assertRaises(ValueError):
            score_window([1,2,3,4],"UWORD",model)

    def test_split_removes_seen_and_flags_single_class(self):
        f = features([1,2,3,4], "UWORD")
        g = features([1,4,2,3], "UWORD")
        train = [(b"a",f,1),(b"b",g,0)]
        test = [(b"a",f,1),(b"c",g,0)]
        result, _ = evaluate_split(train,test)
        self.assertEqual(result["test"],1)
        self.assertEqual(result["test_positive"],0)
        self.assertIsNone(result["auc"])
        self.assertIsNone(result["recall"])
        self.assertEqual(result["status"],"insufficient_test_classes")
