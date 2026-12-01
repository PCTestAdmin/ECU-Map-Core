"""Synthetic model fusion and adversarial reference evidence."""
import copy
import unittest
from ecu_map_core import (fit_function_namer,fit_context_namer,recognize_function_names,
                          build_naming_context,discover_adaptive_records,evaluate_fused_inventory)
from ecu_map_core.function_fusion import _decide
from ecu_map_core.context_transfer import mapped_digest
from test_context_namer import fixture
from test_adaptive_records import fixture as adaptive_fixture


def reference(segments,row,name,*,ambiguous=False,alternatives=None):
    item=dict(row,name=None if ambiguous else name,name_alternatives=alternatives or [name])
    return dict(backend="adaptive_reference_records",address_kind="mapped_addresses",
                image_sha256=mapped_digest(segments),truncated=False,
                candidates=[] if ambiguous else [item],ambiguous=[item] if ambiguous else [])


class FusionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        train=[fixture(g,v,c)[0] for g in range(4) for v in range(4) for c in range(2)]
        cls.surface=fit_function_namer(train);cls.context=fit_context_namer(train)

    def test_reference_conflict_matrix(self):
        totals={m:[0,0,0] for m in ("blind","agreement","wrong_reference","ambiguous_reference","unknown")}
        for g in (4,5,6):
            for v in range(4):
                for c in (0,1):
                    truth,segments,result,code=fixture(g,v,c);name=truth["name"];row=result["candidates"][0]
                    other="synthetic_isolated" if c else "synthetic_shared"
                    before=copy.deepcopy(result)
                    for method,refs in (("blind",()),("agreement",(reference(segments,row,name),)),
                        ("wrong_reference",(reference(segments,row,other),)),
                        ("ambiguous_reference",(reference(segments,row,name,ambiguous=True),))):
                        out=recognize_function_names(segments,result,self.surface,self.context,code=code,references=refs)
                        p=out["annotations"][0]
                        self.assertEqual(p["blind_name_hypothesis"],name)
                        totals[method][0]+=int(p["name_hypothesis"]==name)
                        totals[method][1]+=int(p["name_hypothesis"] is not None and p["name_hypothesis"]!=name)
                        totals[method][2]+=int(p["name_hypothesis"] is None)
                        if method=="agreement":self.assertEqual(p["status"],"reference_corroborated")
                    self.assertEqual(result,before)
                    # Unknown surface: all payload values far outside local training.
                    import struct
                    base,raw=segments[0];b=bytearray(raw)
                    for r in result["candidates"]:
                        at=r["address"]-base
                        vals=struct.unpack_from("<32H",raw,at)
                        struct.pack_into("<32H",b,at,*[x+30000 for x in vals])
                    unknown=[(base,bytes(b))];d=mapped_digest(unknown)
                    out=recognize_function_names(unknown,dict(result,image_sha256=d),self.surface,self.context,
                        code=dict(code,image_sha256=d),references=[reference(unknown,row,name)])
                    p=out["annotations"][0]["name_hypothesis"]
                    totals["unknown"][1]+=int(p is not None)
                    totals["unknown"][2]+=int(p is None)
        print("FUSION_MATRIX (correct,wrong,abstain):",totals,flush=True)
        self.assertEqual(totals,{"blind":[24,0,0],"agreement":[24,0,0],
                         "wrong_reference":[0,0,24],"ambiguous_reference":[0,0,24],"unknown":[0,0,24]})

    def test_conflict_and_no_reference_only_promotion(self):
        axes=[dict(address=8,count=4,datatype="uint16",byte_order="little")]
        ref=dict(axes=[(8,4,"uint16","little")],name="a",name_alternatives=["a"],
                 bucket="candidates",axis_conflict=False)
        a=dict(name_hypothesis="a",status="learned_name_hypothesis")
        b=dict(name_hypothesis="b",status="context_name_hypothesis")
        unknown=dict(name_hypothesis=None,status="unknown_or_ambiguous")
        self.assertEqual(_decide(a,b,[ref],axes)["status"],"conflicting_learned_views")
        self.assertEqual(_decide(a,unknown,[ref],axes)["name_hypothesis"],"a")
        self.assertIsNone(_decide(unknown,unknown,[ref],axes)["name_hypothesis"])
        self.assertIsNone(_decide(a,unknown,[dict(ref,axes=[(9,4,"uint16","little")])],axes)["name_hypothesis"])
        self.assertIsNone(_decide(a,unknown,[dict(ref,name=None)],axes)["name_hypothesis"])
        self.assertIsNone(_decide(a,dict(unknown,status="conflicting_views"),[ref],axes)["name_hypothesis"])

    def test_image_and_population_guards(self):
        truth,segments,result,code=fixture(4,0,1);row=result["candidates"][0]
        ref=reference(segments,row,truth["name"])
        for bad in (dict(ref,image_sha256="wrong"),dict(ref,truncated=True),dict(ref,backend="unknown")):
            with self.assertRaises(ValueError):recognize_function_names(segments,result,self.surface,self.context,code=code,references=[bad])
        alternative=dict(row,datatype="int16")
        out=recognize_function_names(segments,dict(result,candidates=result["candidates"]+[alternative]),self.surface,self.context,code=code,references=[ref])
        self.assertIsNone(out["annotations"][0]["name_hypothesis"])
        self.assertIsNone(out["annotations"][-1]["name_hypothesis"])
        outside=reference(segments,result["candidates"][1],truth["name"])
        only=recognize_function_names(segments,dict(result,candidates=[row]),self.surface,self.context,references=[outside])
        self.assertEqual(only["reference_only_keys"],1)
        self.assertEqual(len(only["annotations"]),1)

    def test_inventory_evaluation_partial_and_complete(self):
        target,segments,result,code=fixture(4,0,1)
        fused=recognize_function_names(segments,result,self.surface,self.context,code=code)
        row=dict(result["candidates"][0],reviewed=True,name=target["name"])
        # One reviewed candidate not found, and other existing candidates
        # are not covered by this partial reference.
        missing=dict(row,address=segments[0][0]+900,name="missing_synthetic")
        definitions=dict(address_kind="mapped_addresses",image_sha256=mapped_digest(segments),candidates=[row,missing])
        scores=evaluate_fused_inventory(fused,definitions)
        self.assertEqual((scores["reviewed_keys"],scores["matched_keys"],scores["missing_reviewed_keys"]),(2,1,1))
        m=scores["metrics"]["blind_fusion"]
        self.assertEqual((m["correct"],m["wrong"],m["abstained"]),(1,0,0))
        self.assertEqual(m["reviewed_name_recall"],.5)
        self.assertIsNone(m["named_outside_complete_reference"])
        complete=evaluate_fused_inventory(fused,definitions,complete_reference=True)
        self.assertEqual(complete["metrics"]["blind_fusion"]["named_outside_complete_reference"],m["named_unreviewed"])
        conflict=dict(definitions,candidates=[row,dict(row,name="conflict")])
        self.assertEqual(evaluate_fused_inventory(fused,conflict)["conflicting_reference_keys"],1)
        with self.assertRaises(ValueError):evaluate_fused_inventory(fused,conflict,complete_reference=True)
        with self.assertRaises(ValueError):evaluate_fused_inventory(fused,dict(definitions,image_sha256="wrong"))
        wrong=reference(segments,row,"synthetic_isolated")
        rejected=recognize_function_names(segments,result,self.surface,self.context,code=code,references=[wrong])
        metrics=evaluate_fused_inventory(rejected,definitions)["metrics"]
        self.assertEqual(metrics["blind_fusion"]["correct"],1)
        self.assertEqual(metrics["final_fusion"]["abstained"],1)

    def test_actual_adaptive_reference_integration(self):
        src,dst,doc,address=adaptive_fixture(0,"changed")
        ref=discover_adaptive_records(src,dst,doc,same_lineage=True)
        self.assertEqual(len(ref["candidates"]),1)
        r=dict(ref["candidates"][0],packed=True,storage_order="ROW_DIR")
        result=dict(address_kind="mapped_addresses",image_sha256=mapped_digest(dst),candidates=[r])
        row=build_naming_context(dst,result)["rows"][0]
        # Fit disjoint artificial variations of two named surface classes.
        train=[]
        for group in range(4):
            for v in range(4):
                for cls in (0,1):
                    e=copy.deepcopy(row["example"])
                    vals=list(e["values"]);vals=vals if cls==0 else vals[::-1]
                    e["values"]=[x+group+v+1 for x in vals]
                    train.append(dict(example=e,context=row["context"],group=str(group),
                                      name=r["name"] if cls==0 else "reverse_synthetic",reviewed=True))
        sm=fit_function_namer(train);cm=fit_context_namer(train)
        out=recognize_function_names(dst,result,sm,cm,references=[ref])
        self.assertEqual(out["annotations"][0]["name_hypothesis"],r["name"])
        self.assertEqual(out["annotations"][0]["status"],"reference_corroborated")
        self.assertFalse(out["annotations"][0]["verified_function"])
        # A context model trained with code evidence can reject a target
        # whose code metadata is absent. A real adaptive reference can
        # corroborate the still-supported surface hypothesis without
        # reclassifying the result as blind recognition.
        code_train=[dict(t,context=list(t["context"])) for t in train]
        for t in code_train:t["context"][6]=1.
        cm_code=fit_context_namer(code_train)
        without=recognize_function_names(dst,result,sm,cm_code)
        with_ref=recognize_function_names(dst,result,sm,cm_code,references=[ref])
        self.assertIsNone(without["annotations"][0]["name_hypothesis"])
        self.assertEqual(with_ref["annotations"][0]["name_hypothesis"],r["name"])
        self.assertIsNone(with_ref["annotations"][0]["blind_name_hypothesis"])
        self.assertEqual(with_ref["annotations"][0]["status"],"surface_reference_agreement")
        print("FUSION_ADAPTIVE_RESCUE blind=0/1 reference_assisted=1/1",flush=True)


if __name__=="__main__":unittest.main()
