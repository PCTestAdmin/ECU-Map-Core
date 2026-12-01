"""Generated surface classes; no actual ECU function truth or firmware."""
import copy
import random
import struct
import unittest
import numpy as np
from ecu_map_core import fit_function_namer,predict_function_name,evaluate_function_namer,name_mapped_candidates
from ecu_map_core.context_transfer import mapped_digest
from ecu_map_core.semantic import semantic_features,fingerprint,fit_topics,predict_topic
from ecu_map_core.function_namer import function_features


LABELS=["boost_pressure","rail_pressure","driver_demand","torque_limit"]
PERMS=[list(range(8)),list(reversed(range(8))),[0,7,1,6,2,5,3,4],[7,5,3,1,0,2,4,6]]


def sample(group,variant,label):
    # Same row multiset and identical row boundaries: order-blind
    # flattened statistics cannot recover the spatial arrangement.
    rng=random.Random(900+group*100+variant)
    scale=10+rng.randrange(5);offset=50+rng.randrange(20)
    rows=[[offset+scale*(i+1)*v for v in (0,1,2,3,3,2,1,0)] for i in range(8)]
    values=[v for i in PERMS[label] for v in rows[i]]
    x=[100+40*i+group for i in range(8)]
    y=[20+15*i+variant for i in range(8)]
    return dict(example=dict(axes=[x,y],values=values,datatype="UWORD",storage_order="ROW_DIR"),
                name=LABELS[label],group="synthetic_lineage_"+str(group),reviewed=True)


class FunctionNamingTests(unittest.TestCase):
    def datasets(self):
        return ([sample(g,v,l) for g in range(4) for v in range(5) for l in range(4)],
                [sample(g,v,l) for g in (4,5) for v in range(5) for l in range(4)])

    def test_held_out_topology_comparison(self):
        train,test=self.datasets()
        baseline=fit_topics([(fingerprint(r["example"]),semantic_features(r["example"]),r["name"],"") for r in train])
        old=[predict_topic(r["example"],baseline)["topic"] for r in test]
        old_count=sum(n is not None for n in old)
        old_correct=sum(n==r["name"] for n,r in zip(old,test))
        stats,_=evaluate_function_namer(train,test)
        print("NAMING_GROUP_HOLDOUT legacy=",dict(accepted=old_count,correct=old_correct),"topology=",stats,flush=True)
        self.assertEqual(stats["test_count"],40)
        self.assertGreaterEqual(stats["correct"],36)
        self.assertEqual(stats["wrong"],0)
        self.assertGreater(stats["correct"],old_correct)
        with self.assertRaises(ValueError):evaluate_function_namer(train,test+[train[0]])

    def test_shape_and_storage(self):
        e=sample(0,0,0)["example"]
        matrix=np.asarray(e["values"]).reshape(8,8)
        col=dict(e,values=matrix.ravel(order="F").tolist(),storage_order="COLUMN_DIR")
        self.assertEqual(function_features(e).shape,(56,))
        np.testing.assert_allclose(function_features(e),function_features(col),atol=1e-12)
        with self.assertRaises(ValueError):function_features(dict(e,storage_order="unknown"))

    def test_mapped_naming_and_abstention(self):
        train,test=self.datasets();model=fit_function_namer(train)
        e=test[0]["example"]
        raw=struct.pack("<80H",*e["axes"][0],*e["axes"][1],*e["values"])
        segments=[(1000,raw)]
        row=dict(address=1032,shape=[8,8],datatype="uint16",byte_order="little",storage_order="ROW_DIR",packed=True,name="existing",
                 axes=[dict(address=1000,count=8,datatype="uint16",byte_order="little"),dict(address=1016,count=8,datatype="uint16",byte_order="little")])
        result=dict(address_kind="mapped_addresses",image_sha256=mapped_digest(segments),candidates=[row,dict(row,storage_order=None)])
        before=copy.deepcopy(result)
        output=name_mapped_candidates(segments,result,model)
        self.assertEqual(output["annotations"][0]["name_hypothesis"],test[0]["name"])
        self.assertEqual(output["annotations"][1]["status"],"unscored_layout")
        self.assertEqual(result,before)
        self.assertIsNone(predict_function_name(dict(e,values=[v+30000 for v in e["values"]]),model)["name_hypothesis"])
        with self.assertRaises(ValueError):name_mapped_candidates(segments,dict(result,image_sha256="bad"),model)
        with self.assertRaises(ValueError):predict_function_name(e,dict(model,scale=[0]*56))


    def test_native_hybrid_layout_adapter(self):
        train,test=self.datasets();model=fit_function_namer(train)
        e=test[0]["example"]
        raw=struct.pack("<80H",*e["axes"][0],*e["axes"][1],*e["values"])
        segments=[(1000,raw)]
        native=dict(offset=32,rows=8,cols=8,dtype="u16",endian="little",
                    storage_order="row-major",major_stride_bits=0,minor_stride_bits=0,
                    dtype_alternatives=[],axis_x_offset=0,axis_y_offset=16,
                    axis_x_dtype="u16",axis_y_dtype="u16",axis_x_step=0,axis_y_step=0,
                    axis_x_type_source="synthetic",axis_y_type_source="synthetic",
                    axes_x=e["axes"][0],axes_y=e["axes"][1])
        observation=dict(scan_base_address=1000,scan_image_bytes=len(raw),record=native)
        row=dict(address=1032,shape=[8,8],datatype="uint16",byte_order="little",studio_observations=[observation])
        bad=dict(observation,record=dict(native,axis_x_dtype=""))
        result=dict(address_kind="mapped_addresses",image_sha256=mapped_digest(segments),
                    candidates=[row,dict(row,studio_observations=[bad]),dict(row,studio_observations=[observation,bad])])
        output=name_mapped_candidates(segments,result,model)["annotations"]
        self.assertEqual(output[0]["name_hypothesis"],test[0]["name"])
        self.assertEqual([x["status"] for x in output[1:]],["unscored_layout"]*2)


if __name__=="__main__":unittest.main()
