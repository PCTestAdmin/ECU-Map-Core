import copy
import math
import struct
import unittest
from ecu_map_core import (build_naming_context,fit_context_namer,predict_context_name,
                          evaluate_context_namer,name_context_candidates,fit_function_namer,predict_function_name)
from ecu_map_core.context_transfer import mapped_digest


def fixture(group,variant,cls):
    # Same numeric target form for both classes; context differs by actual
    # shared-axis users and routine use. Addresses relocate for every group.
    base=100000+group*10000+variant*2000
    x=[100+group*3+i*40 for i in range(8)]
    y=[20+variant+i*17 for i in range(4)]
    values=[200+group*2+variant*3+i*5 for i in range(32)]
    # Training target examples are distinct but class offset alternates,
    # preventing a stable surface-only class distinction.
    if group<4:values=[v+(cls if (group+variant)%2 else 1-cls) for v in values]
    raw=bytearray(1800)
    def write(at,vals):raw[at:at+2*len(vals)]=struct.pack("<"+"H"*len(vals),*vals)
    write(0,x);write(32,y)
    rows=[];code=[]
    for i in range(3 if cls else 1):
        at=128+i*128
        write(at,[v+i*11 for v in values])
        row=dict(address=base+at,shape=[4,8],datatype="uint16",byte_order="little",
                 storage_order="ROW_DIR",packed=True,axes=[
                     dict(address=base,count=8,datatype="uint16",byte_order="little"),
                     dict(address=base+32,count=4,datatype="uint16",byte_order="little")])
        rows.append(row)
        code.append(dict(row,scan_base_address=base,routine_group_id=1200,routine_offset=1200,
                         pointer_descriptor=False,type_ambiguous=False,call_sites=[1400+i*4],
                         prelookup=bool(cls),record=True))
    segments=[(base,bytes(raw))];digest=mapped_digest(segments)
    result=dict(address_kind="mapped_addresses",image_sha256=digest,candidates=rows)
    evidence=dict(address_kind="mapped_addresses",image_sha256=digest,backend="studio_code_descriptors",candidates=code)
    graph=build_naming_context(segments,result,code=evidence)
    target=dict(graph["rows"][0],name="synthetic_shared" if cls else "synthetic_isolated",
                group="group_"+str(group),reviewed=True)
    return target,segments,result,evidence


class ContextNamingTests(unittest.TestCase):
    def datasets(self):
        return ([fixture(g,v,c)[0] for g in range(4) for v in range(4) for c in range(2)],
                [fixture(g,v,c)[0] for g in range(4,7) for v in range(4) for c in range(2)])

    def test_graph_holdout(self):
        train,test=self.datasets()
        old=fit_function_namer(train)
        old_names=[predict_function_name(r["example"],old)["name_hypothesis"] for r in test]
        baseline=dict(accepted=sum(n is not None for n in old_names),correct=sum(n==r["name"] for n,r in zip(old_names,test)))
        stats,_=evaluate_context_namer(train,test)
        print("CONTEXT_HOLDOUT baseline=",baseline,"graph=",stats,flush=True)
        self.assertEqual(stats["test_count"],24)
        self.assertEqual(stats["correct"],24)
        self.assertEqual(stats["wrong"],0)
        self.assertGreater(stats["correct"],baseline["correct"])
        with self.assertRaises(ValueError):evaluate_context_namer(train,test+[train[0]])

    def test_shared_axes_and_routine(self):
        row,segments,result,evidence=fixture(4,0,1)
        self.assertAlmostEqual(row["context"][0],math.log(3))
        self.assertAlmostEqual(row["context"][1],math.log(3))
        self.assertAlmostEqual(row["context"][4],math.log(3))
        self.assertEqual(row["context"][6],1.)
        before=copy.deepcopy(result)
        model=fit_context_namer(self.datasets()[0])
        out=name_context_candidates(segments,result,model,code=evidence)
        self.assertEqual(out["annotations"][0]["name_hypothesis"],row["name"])
        self.assertEqual(result,before)
        no_code=build_naming_context(segments,result)["rows"][0]
        self.assertEqual(no_code["context"][4:9],[0.]*5)
        with self.assertRaises(ValueError):build_naming_context(segments,result,code=dict(evidence,image_sha256="wrong"))

    def test_overlap_and_unknown_code_abstain(self):
        row,segments,result,evidence=fixture(4,0,1)
        alternative=dict(result["candidates"][0],datatype="int16")
        graph=build_naming_context(segments,dict(result,candidates=result["candidates"]+[alternative]),code=evidence)
        self.assertIsNone(graph["rows"][0]["context"])
        self.assertIsNone(graph["rows"][-1]["context"])
        model=fit_context_namer(self.datasets()[0])
        bad=dict(row,context=[100.]*10)
        with self.assertRaises(ValueError):predict_context_name(bad,model)
        code=copy.deepcopy(evidence);code["candidates"][0]["routine_group_id"]=None
        self.assertEqual(build_naming_context(segments,result,code=code)["rows"][0]["context"][6],0.)

    def test_segment_qualified_routine(self):
        _,s,r,c=fixture(4,0,0)
        _,s2,r2,c2=fixture(5,0,0)
        segments=s+s2;digest=mapped_digest(segments)
        result=dict(r,image_sha256=digest,candidates=r["candidates"]+r2["candidates"])
        code=dict(c,image_sha256=digest,candidates=c["candidates"]+c2["candidates"])
        graph=build_naming_context(segments,result,code=code)
        self.assertEqual([x["context"][4] for x in graph["rows"]],[0.,0.])


if __name__=="__main__":unittest.main()
