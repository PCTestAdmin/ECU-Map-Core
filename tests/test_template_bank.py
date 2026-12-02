import unittest
from ecu_map_core.context_transfer import mapped_digest
from ecu_map_core.template_bank import discover_named_templates,search_reference_bank


class TemplateBankTests(unittest.TestCase):
    def setUp(self):
        self.record=bytes(range(10,50))
        self.src=[(100,b"prefix!!"+self.record+b"end")]
        self.dst=[(1000,b"moved"+self.record+b"suffix")]
        self.doc={"address_kind":"mapped_addresses","image_sha256":mapped_digest(self.src),
                  "candidates":[{"record_start":108,"address":116,"shape":[4,8],
                  "datatype":"uint8","byte_order":"not_applicable","name":"synthetic_map",
                  "reviewed":True,"packed":True}]}
    def test_relocation_and_lineage(self):
        r=discover_named_templates(self.src,self.dst,self.doc)
        self.assertEqual(len(r["candidates"]),1)
        p=r["candidates"][0]
        self.assertEqual(p["address"],1013)
        self.assertEqual(p["shape"],[4,8])
        self.assertIsNone(p["name"])
        self.assertEqual(p["name_alternatives"],["synthetic_map"])
        p=discover_named_templates(self.src,self.dst,self.doc,same_lineage=True)["candidates"][0]
        self.assertEqual(p["name"],"synthetic_map")
        self.assertFalse(p["verified_function"])
    def test_duplicate_and_segment_boundary(self):
        self.assertFalse(discover_named_templates(self.src,[(200,self.record*2)],self.doc)["candidates"])
        split=[(200,self.record[:20]),(300,self.record[20:])]
        self.assertFalse(discover_named_templates(self.src,split,self.doc)["candidates"])
    def test_provenance_and_budget(self):
        bad=dict(self.doc,image_sha256="wrong")
        with self.assertRaises(ValueError):discover_named_templates(self.src,self.dst,bad)
        with self.assertRaises(ValueError):discover_named_templates(self.src,self.dst,self.doc,max_comparisons=1)
        unreviewed=dict(self.doc,candidates=[dict(self.doc["candidates"][0],reviewed=False)])
        self.assertFalse(discover_named_templates(self.src,self.dst,unreviewed)["candidates"])
    def test_bank_conflict_and_hybrid_status(self):
        alt=[(500,b"prefix!!"+self.record+b"different")]
        doc2=dict(self.doc,image_sha256=mapped_digest(alt),
                  candidates=[dict(self.doc["candidates"][0],record_start=508,address=516,name="another_map")])
        hybrid={"backend":"studio_and_independent_hybrid","address_kind":"mapped_addresses",
                "image_sha256":mapped_digest(self.dst),"candidates":[],"unscored":[],
                "rejected":[{"address":1013,"shape":[4,8],"datatype":"uint8","byte_order":"not_applicable"}]}
        a={"segments":self.src,"definitions":self.doc,"same_lineage":True}
        b={"segments":alt,"definitions":doc2}
        r=search_reference_bank(self.dst,[a,b],hybrid=hybrid)["candidates"][0]
        self.assertEqual(r["source_image_count"],2)
        self.assertIsNone(r["name"])
        self.assertEqual(r["name_alternatives"],["another_map","synthetic_map"])
        self.assertEqual(r["blind_status"],"rejected")
        self.assertFalse(hybrid["candidates"])
        with self.assertRaises(ValueError):search_reference_bank(self.dst,[a,a])
    def test_truncated_source_cannot_assign_name(self):
        doc=dict(self.doc,candidates=self.doc["candidates"]*2)
        r=discover_named_templates(self.src,self.dst,doc,same_lineage=True,max_records=1)
        self.assertTrue(r["truncated"])
        self.assertIsNone(r["candidates"][0]["name"])
