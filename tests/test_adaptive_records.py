"""Deterministic adaptive-reference evaluation, with explicit count metadata."""
import random
import struct
import unittest
from ecu_map_core import discover_similar_records, discover_adaptive_records, fit_family_profiles, scan_family_profiles
from ecu_map_core.context_transfer import mapped_digest


def fixture(index=0, case="changed"):
    rng=random.Random(4340+index)
    kind,order,fmt=(("uint16","little","H"),("int16","big","h"),
                    ("uint32","big","I"),("float32","little","f"))[index]
    e="<" if order=="little" else ">"
    nx,ny=8+index,3+index%2
    x=[100+70*i+4*i*i for i in range(nx)]
    y=[60+130*i for i in range(ny)]
    if index%2: x.reverse()
    old=[200+19*i+7*(i%5) for i in range(nx*ny)]
    if kind=="int16": old=[v-300 for v in old]
    if kind=="float32": old=[v/8 for v in old]
    changed=[v+(-1 if i%2 else 1)*(1+i%3) for i,v in enumerate(old)]
    # Change every point, including both endpoints of both axes.
    ax=[v+4+i%3 for i,v in enumerate(x)]
    ay=[v+5+i%2 for i,v in enumerate(y)]
    def packed(a,b,values,counts=(nx,ny)):
        return struct.pack(e+"H"*(2+nx+ny),*counts,*a,*b)+struct.pack(e+str(nx*ny)+fmt,*values)
    source=[(10000,rng.randbytes(67)+packed(x,y,old)+rng.randbytes(97))]
    start=10067
    prefix_len=4+2*(nx+ny)
    row=dict(record_start=start,address=start+prefix_len,shape=[ny,nx],
             datatype=kind,byte_order=order,name="synthetic_"+kind,
             packed=True,reviewed=True,count_fields=[[0,"uint16",order,nx],[2,"uint16",order,ny]],
             axes=[dict(address=start+4,count=nx,datatype="uint16",byte_order=order),
                   dict(address=start+4+2*nx,count=ny,datatype="uint16",byte_order=order)])
    doc=dict(address_kind="mapped_addresses",image_sha256=mapped_digest(source),candidates=[row])
    rec=packed(ax,ay,changed)
    if case=="exact": rec=packed(x,y,old)
    if case=="values_only": rec=packed(x,y,changed)
    if case=="wrong_axis": rec=packed([v+1000 for v in ax],ay,changed)
    if case=="wrong_direction": rec=packed(list(reversed(ax)),ay,changed)
    if case=="wrong_payload": rec=packed(ax,ay,list(reversed(old)))
    if case=="wrong_count": rec=packed(ax,ay,changed,counts=(nx+1,ny))
    target=[(50000,rng.randbytes(31)+rec+rng.randbytes(83))]
    if case=="duplicate": target.append((70000,rec))
    return source,target,doc,50031+prefix_len


class AdaptiveReferenceTests(unittest.TestCase):
    def test_comparison_matrix(self):
        totals={method:[0,0,0] for method in ("family_edges","exact_axes","adaptive")}
        positives={"exact","values_only","changed"}
        cases=("exact","values_only","changed","wrong_axis","wrong_direction","wrong_payload","wrong_count","duplicate")
        for index in range(4):
            for case in cases:
                with self.subTest(encoding=index,case=case):
                    src,dst,doc,address=fixture(index,case)
                    family=scan_family_profiles(dst,fit_family_profiles(src,doc))
                    prior=discover_similar_records(src,dst,doc,same_lineage=True)
                    adaptive=discover_adaptive_records(src,dst,doc,same_lineage=True)
                    ref=doc["candidates"][0]
                    for method,res in (("family_edges",family),("exact_axes",prior),("adaptive",adaptive)):
                        matches=[r for r in res["candidates"] if case in positives and
                                 (r["address"],r["shape"],r["datatype"],r["byte_order"])==
                                 (address,ref["shape"],ref["datatype"],ref["byte_order"])]
                        totals[method][0]+=len(matches)
                        totals[method][1]+=sum(r.get("name")==ref["name"] for r in matches)
                        totals[method][2]+=len(res["candidates"])-len(matches)
                    if case=="changed":
                        self.assertTrue(adaptive["candidates"][0]["observations"][0]["axes_changed"])
                    if case=="duplicate":
                        self.assertEqual(len(adaptive["ambiguous"]),2)
                        self.assertTrue(all(r["name"] is None for r in adaptive["ambiguous"]))
        print("ADAPTIVE_MATRIX positives=12 negative_or_ambiguous=20 (keys,names,unexpected):",totals,flush=True)
        self.assertEqual(totals["exact_axes"],[8,8,0])
        self.assertEqual(totals["adaptive"],[12,12,0])
        self.assertEqual(totals["family_edges"][:2],[8,0])

    def test_count_evidence_required_and_validated(self):
        src,dst,doc,_=fixture()
        r=doc["candidates"][0]
        saved=r.pop("count_fields")
        self.assertEqual(discover_adaptive_records(src,dst,doc)["candidates"],[])
        r["count_fields"]=[[0,"uint16","little",999],saved[1]]
        self.assertEqual(discover_adaptive_records(src,dst,doc)["candidates"],[])
        r["count_fields"]=[[4,"uint16","little",8],saved[1]]
        self.assertEqual(discover_adaptive_records(src,dst,doc)["candidates"],[])

    def test_no_name_without_lineage_and_conflicts(self):
        src,dst,doc,_=fixture()
        result=discover_adaptive_records(src,dst,doc)
        self.assertIsNone(result["candidates"][0]["name"])
        doc["candidates"].append(dict(doc["candidates"][0],name="other_function"))
        result=discover_adaptive_records(src,dst,doc,same_lineage=True)
        self.assertEqual(result["candidates"],[])
        self.assertEqual(len(result["ambiguous"][0]["name_alternatives"]),2)

    def test_work_budget_and_gap(self):
        src,dst,doc,_=fixture()
        for opts in (dict(max_hits=1),dict(max_search_bytes=1),dict(max_cells=1)):
            # Use two separated copies to ensure hit budget is exercised.
            with self.assertRaises(ValueError):
                discover_adaptive_records(src,dst+[(90000,dst[0][1])],doc,**opts)
        raw=dst[0][1]
        cut=31+4+2*(8+3)
        result=discover_adaptive_records(src,[(50000,raw[:cut]),(90000,raw[cut:])],doc)
        self.assertEqual(result["candidates"],[])


if __name__=="__main__":
    unittest.main()
