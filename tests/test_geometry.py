"""Synthetic code anchors and rectangular surfaces; no real firmware."""
import hashlib
import struct
import unittest
from ecu_map_core.code_evidence import CodeEvidence
from ecu_map_core.geometry import GeometryConfig, search_anchored_geometry


def fixture(values):
    data=bytes(16)+struct.pack("<"+str(len(values))+"H",*values)
    doc={"schema_version":1,"firmware_sha256":hashlib.sha256(data).hexdigest(),
         "architecture":"synthetic","segments":[{"file_offset":0,"address":4096,"size":len(data)}],
         "references":[{"source":4096,"target":4112,"kind":"read","function":4096}]}
    return data,doc


class GeometryTests(unittest.TestCase):
    def test_variable_rectangles(self):
        data,doc=fixture([r*30+c*8 for r in range(3) for c in range(5)])
        cfg=GeometryConfig(min_rows=3,max_rows=4,min_cols=3,max_cols=5,
            datatypes=("uint16",),byte_orders=("little",),per_anchor=20)
        r=search_anchored_geometry(data,CodeEvidence(data,doc),cfg)
        hit=next(c for c in r["candidates"] if c["shape"]==[3,5])
        self.assertEqual(hit["data_offset"],16)
        self.assertEqual(hit["end_offset"],len(data))
        self.assertIsNone(hit["label"])
        self.assertIsNone(hit["x_offset"])
        self.assertFalse(hit["verified_function"])
        self.assertFalse(r["truncated"])

    def test_constant_and_repeated_rows(self):
        for values in ([7]*12,[1,2,3,4]*3):
            data,doc=fixture(values)
            cfg=GeometryConfig(min_rows=3,max_rows=3,min_cols=4,max_cols=4,
                datatypes=("uint16",),byte_orders=("little",))
            self.assertFalse(search_anchored_geometry(data,CodeEvidence(data,doc),cfg)["candidates"])

    def test_attempt_budget(self):
        data,doc=fixture(list(range(20)))
        cfg=GeometryConfig(min_rows=3,max_rows=4,min_cols=3,max_cols=5,
            datatypes=("uint16",),byte_orders=("little",),max_attempts=1)
        r=search_anchored_geometry(data,CodeEvidence(data,doc),cfg)
        self.assertEqual(r["attempts"],1)
        self.assertTrue(r["truncated"])
        self.assertEqual(r["stop_reason"],"attempt_limit")
        self.assertEqual(r["anchors_processed"],0)

    def test_cell_budget(self):
        data,doc=fixture(list(range(20)))
        cfg=GeometryConfig(min_rows=3,max_rows=4,min_cols=3,max_cols=5,
            datatypes=("uint16",),byte_orders=("little",),max_cells=9)
        r=search_anchored_geometry(data,CodeEvidence(data,doc),cfg)
        self.assertEqual(r["cells_examined"],9)
        self.assertEqual(r["stop_reason"],"cell_limit")

    def test_wrong_image(self):
        data,doc=fixture(list(range(20)))
        with self.assertRaises(ValueError):
            search_anchored_geometry(data+b"x",CodeEvidence(data,doc))

    def test_write_only_is_not_anchor(self):
        data,doc=fixture(list(range(20)))
        doc["references"][0]["kind"]="write"
        self.assertEqual(search_anchored_geometry(data,CodeEvidence(data,doc))["anchors_total"],0)

    def test_config(self):
        with self.assertRaises(ValueError):
            GeometryConfig(max_cols=65)
