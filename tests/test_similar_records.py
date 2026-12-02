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



    def test_comparison_matrix(self):
        # Four data encodings x four conditions. Deterministic generated
        # records, not real ECU firmware or a calibrated validation set.
        totals = {m: [0,0,0] for m in ("exact","linked","library","similar")}
        for index,(kind,order,fmt) in enumerate((
            ("uint16","little","H"),("int16","big","h"),
            ("uint32","big","I"),("float32","little","f"),
        )):
            rng=random.Random(550+index)
            endian="<" if order=="little" else ">"
            nx,ny=8+index,3+index%2
            x=[101+79*i+3*i*i for i in range(nx)]
            y=[35+127*i for i in range(ny)]
            prefix=struct.pack(endian+"H"*(2+nx+ny),nx,ny,*x,*y)
            n=nx*ny
            old=[100+i*19+(i%5)*7 for i in range(n)]
            if kind=="int16": old=[v-300 for v in old]
            if kind=="float32": old=[v/8 for v in old]
            changed=[v+(-1 if i%2 else 1)*(1+i%3) for i,v in enumerate(old)]
            pack=lambda v:struct.pack(endian+str(n)+fmt,*v)
            source=[(10000,rng.randbytes(67)+prefix+pack(old)+rng.randbytes(79))]
            start=10067
            address=start+len(prefix)
            name="synthetic_"+kind
            row=dict(record_start=start,address=address,shape=[ny,nx],datatype=kind,byte_order=order,
                     name=name,packed=True,reviewed=True,axes=[
                         dict(address=start+4,count=nx,datatype="uint16",byte_order=order),
                         dict(address=start+4+nx*2,count=ny,datatype="uint16",byte_order=order)])
            definitions=dict(address_kind="mapped_addresses",image_sha256=mapped_digest(source),candidates=[row])
            for case in ("exact","changed","different","duplicate"):
                with self.subTest(kind=kind,case=case):
                    values=old if case=="exact" else list(reversed(old)) if case=="different" else changed
                    target=[(50000,rng.randbytes(29)+prefix+pack(values)+rng.randbytes(89))]
                    wanted=50029+len(prefix)
                    if case=="duplicate":
                        target.append((70000,prefix+pack(changed)))
                    results={
                        "exact": discover_named_templates(source,target,definitions,same_lineage=True),
                        "linked": transfer_linked_records(source,target,definitions,same_lineage=True),
                        "library": recognize_reference_library(target,[dict(segments=source,definitions=definitions,same_lineage=True)]),
                        "similar": discover_similar_records(source,target,definitions,same_lineage=True),
                    }
                    positive=case in ("exact","changed")
                    for method,result in results.items():
                        records=result["candidates"]
                        correct=[r for r in records if positive and
                                 (r["address"],r["shape"],r["datatype"],r["byte_order"])==
                                 (wanted,[ny,nx],kind,order)]
                        totals[method][0]+=len(correct)
                        totals[method][1]+=sum(r.get("name")==name for r in correct)
                        totals[method][2]+=len(records)-len(correct)
                        if method=="similar" and case=="duplicate":
                            self.assertEqual(len(result["ambiguous"]),2)
        print("SIMILAR_RECORD_MATRIX exact/changed positives=8, negative/ambiguous=8:",totals,flush=True)
        self.assertEqual(totals,{"exact":[4,4,0],"linked":[4,4,0],
                                 "library":[4,4,0],"similar":[8,8,0]})


if __name__ == "__main__":
    unittest.main()
