import unittest
from ecu_map_core.fusion import fuse_candidates


class FusionTests(unittest.TestCase):
    def test_exact_and_conflicting_shapes(self):
        row={"data_offset":8,"shape":[4,4],"datatype":"uint16","byte_order":"little"}
        inline={"schema_version":3,"firmware_sha256":"a"*64,"address_kind":"file_offset_bytes","candidates":[row],"truncated":False}
        anchored={"firmware_sha256":"a"*64,"candidate_kind":"anchored_payload_geometry","address_kind":"file_offset_bytes",
                  "candidates":[row,dict(row,shape=[8,2])],"truncated":True,"omitted_by_rank_limit":3}
        r=fuse_candidates(inline,anchored)
        self.assertEqual(len(r["candidates"]),2)
        self.assertEqual(r["candidates"][0]["sources"],["anchored","inline"])
        self.assertEqual(r["same_start_conflict_count"],1)
        self.assertTrue(r["truncated"])
        self.assertFalse(r["candidates"][0]["verified_function"])
        self.assertEqual(r["rank_omissions"],3)
        with self.assertRaises(ValueError):
            fuse_candidates(inline,dict(anchored,firmware_sha256="b"*64))

    def test_schema(self):
        with self.assertRaises(ValueError):
            fuse_candidates({}, {})
