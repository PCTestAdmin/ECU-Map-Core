"""Synthetic tests for independent transfer and surface search."""
import random
import struct
import unittest
from hashlib import sha256
from ecu_map_core.transfer import transfer_names
from ecu_map_core.surfaces import SurfaceConfig, search_surfaces


def example():
    rng=random.Random(893)
    src=bytearray(rng.randrange(256) for _ in range(512))
    src[128:144]=bytes(range(20,36))
    dst=bytes(src[:80])+b"inserted"+bytes(src[80:])
    src=bytes(src)
    row={"data_offset":128,"shape":[4,4],"datatype":"uint8",
         "byte_order":"not_applicable","name":"synthetic map","reviewed":True,
         "packed":True,"storage_order":"ROW_DIR"}
    doc={"firmware_sha256":sha256(src).hexdigest(),"address_kind":"file_offset_bytes","candidates":[row]}
    return src,dst,doc


class TransferTests(unittest.TestCase):
    def test_relocated(self):
        src,dst,doc=example()
        result=transfer_names(src,dst,doc,same_lineage=True)
        row=result["proposals"][0]
        self.assertEqual(row["data_offset"],136)
        self.assertEqual(row["name"],"synthetic map")
        self.assertFalse(row["verified_function"])
        self.assertIsNone(row["factor"])
        self.assertIsNone(row["x_offset"])

    def test_lineage_and_duplicates(self):
        src,dst,doc=example()
        self.assertEqual(transfer_names(src,dst,doc)["status"],"lineage_not_attested")
        dst+=dst[104:136]
        self.assertEqual(transfer_names(src,dst,doc,same_lineage=True)["proposals"],[])
        with self.assertRaises(ValueError):
            transfer_names(src+b"x",dst,doc,same_lineage=True)

    def test_changed_payload_needs_target_detection(self):
        src,dst,doc=example()
        dst=dst[:136]+bytes(range(21,37))+dst[152:]
        self.assertFalse(transfer_names(src,dst,doc,same_lineage=True)["proposals"])
        row=dict(doc["candidates"][0],data_offset=136)
        scan={"firmware_sha256":sha256(dst).hexdigest(),"address_kind":"file_offset_bytes","candidates":[row]}
        out=transfer_names(src,dst,doc,same_lineage=True,target_analysis=scan)
        self.assertEqual(out["proposals"][0]["evidence"],"changed_payload_context_and_target_detection")

    def test_conflicting_names(self):
        src,dst,doc=example()
        doc["candidates"].append(dict(doc["candidates"][0],name="another name"))
        out=transfer_names(src,dst,doc,same_lineage=True)
        self.assertEqual(len(out["proposals"]),2)
        self.assertTrue(all(p["name"] is None for p in out["proposals"]))

    def test_budget_and_unreviewed(self):
        src,dst,doc=example()
        self.assertTrue(transfer_names(src,dst,doc,same_lineage=True,max_search_bytes=1)["truncated"])
        doc["candidates"][0]["reviewed"]=False
        self.assertFalse(transfer_names(src,dst,doc,same_lineage=True)["proposals"])


class SurfaceTests(unittest.TestCase):
    def setUp(self):
        try:
            import numpy
        except ImportError:
            self.skipTest("optional learning dependencies")

    def test_unanchored_rectangle(self):
        values=[100+r*20+c*3 for r in range(4) for c in range(5)]
        data=bytes(6)+struct.pack("<20H",*values)+bytes(5)
        cfg=SurfaceConfig(rows=(4,),cols=(5,),datatypes=("uint16",),byte_orders=("little",),stride=1,top_k=100)
        result=search_surfaces(data,cfg)
        hit=next(c for c in result["candidates"] if c["data_offset"]==6)
        self.assertEqual(hit["shape"],[4,5])
        self.assertIsNone(hit["label"])
        self.assertFalse(result["truncated"])

    def test_constant_and_budget(self):
        cfg=SurfaceConfig(rows=(4,),cols=(4,),datatypes=("uint8",),max_cells=32)
        r=search_surfaces(bytes(128),cfg)
        self.assertFalse(r["candidates"])
        self.assertEqual(r["cells_examined"],32)
        self.assertTrue(r["truncated"])
