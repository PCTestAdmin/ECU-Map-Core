"""Synthetic changed-record comparison and abstention regressions."""
import random
import struct
import unittest
from ecu_map_core import discover_similar_records, discover_named_templates, transfer_linked_records, recognize_reference_library
from ecu_map_core.context_transfer import mapped_digest


def fixture():
    rng = random.Random(331)
    prefix = struct.pack("<HH8H3H",8,3,101,237,489,620,915,1203,1691,2087,33,145,389)
    old = [200+i*17+(i%5)*11 for i in range(24)]
    changed = [v+(-1 if i%2 else 1)*(5+i%3) for i,v in enumerate(old)]
    different = list(reversed(old))
    pack = lambda values: struct.pack("<24H",*values)
    source = [(1000,rng.randbytes(71)+prefix+pack(old)+rng.randbytes(91))]
    start = 1071
    row = dict(record_start=start,address=start+len(prefix),shape=[3,8],
               datatype="uint16",byte_order="little",name="synthetic_function_A",
               packed=True,reviewed=True,axes=[
                   dict(address=start+4,count=8,datatype="uint16",byte_order="little"),
                   dict(address=start+20,count=3,datatype="uint16",byte_order="little")])
    definitions = dict(address_kind="mapped_addresses",image_sha256=mapped_digest(source),candidates=[row])
    target = [(9000,rng.randbytes(37)+prefix+pack(changed)+rng.randbytes(43)+prefix+pack(different)+rng.randbytes(83))]
    return source, target, definitions, prefix, pack(changed), 9037+len(prefix)


class SimilarReferenceTests(unittest.TestCase):
    def test_changed_record_vs_existing_methods(self):
        src,dst,doc,_,_,expected = fixture()
        exact = discover_named_templates(src,dst,doc,same_lineage=True)
        linked = transfer_linked_records(src,dst,doc,same_lineage=True)
        library = recognize_reference_library(dst,[dict(segments=src,definitions=doc,same_lineage=True)])
        self.assertEqual([len(x["candidates"]) for x in (exact,linked,library)],[0,0,0])
        result = discover_similar_records(src,dst,doc,same_lineage=True)
        self.assertEqual(len(result["candidates"]),1)
        row = result["candidates"][0]
        self.assertEqual((row["address"],row["name"]),(expected,"synthetic_function_A"))
        self.assertEqual(row["shape"],[3,8])
        self.assertTrue(row["observations"][0]["payload_changed"])
        self.assertFalse(row["verified_function"])

    def test_duplicate_target_abstains(self):
        src,dst,doc,prefix,changed,_ = fixture()
        dst.append((20000,prefix+changed))
        result = discover_similar_records(src,dst,doc,same_lineage=True)
        self.assertEqual(result["candidates"],[])
        self.assertEqual(len(result["ambiguous"]),2)
        self.assertTrue(all(x["name"] is None for x in result["ambiguous"]))

    def test_cross_lineage_never_assigns_name(self):
        src,dst,doc,*_ = fixture()
        row = discover_similar_records(src,dst,doc)["candidates"][0]
        self.assertIsNone(row["name"])
        self.assertEqual(row["name_alternatives"],["synthetic_function_A"])

    def test_conflicting_names_abstain(self):
        src,dst,doc,*_ = fixture()
        doc["candidates"].append(dict(doc["candidates"][0],name="synthetic_other"))
        result = discover_similar_records(src,dst,doc,same_lineage=True)
        self.assertEqual(result["candidates"],[])
        self.assertEqual(len(result["ambiguous"][0]["name_alternatives"]),2)

    def test_no_join_across_unmapped_gap(self):
        src,_,doc,prefix,changed,_ = fixture()
        result = discover_similar_records(src,[(9000,prefix),(10000,changed)],doc,same_lineage=True)
        self.assertEqual(result["candidates"],[])

    def test_identity_budget_and_review_gates(self):
        src,dst,doc,*_ = fixture()
        with self.assertRaises(ValueError):
            discover_similar_records(src,dst,dict(doc,image_sha256="wrong"))
        with self.assertRaises(ValueError):
            discover_similar_records(src,dst,doc,max_search_bytes=1)
        with self.assertRaises(ValueError):
            discover_similar_records(src,dst,doc,max_cells=1)
        doc["candidates"][0]["reviewed"]=False
        self.assertEqual(discover_similar_records(src,dst,doc)["candidates"],[])

    def test_hybrid_annotation_does_not_change_population(self):
        src,dst,doc,_,_,address = fixture()
        hybrid = dict(backend="studio_and_independent_hybrid",address_kind="mapped_addresses",
                      image_sha256=mapped_digest(dst),candidates=[],unscored=[],
                      rejected=[dict(address=address,shape=[3,8],datatype="uint16",byte_order="little")])
        import copy
        before=copy.deepcopy(hybrid)
        row=discover_similar_records(src,dst,doc,hybrid=hybrid)["candidates"][0]
        self.assertEqual(row["blind_status"],"rejected")
        self.assertEqual(hybrid,before)


if __name__ == "__main__":
    unittest.main()
