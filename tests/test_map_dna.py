"""All structural shape comparisons use generated numeric examples."""
import unittest
from ecu_map_core import map_dna,compare_map_dna
from ecu_map_core.knowledge_similarity import SimilarityIndex
from ecu_map_core.semantic import fingerprint


def example(n=8,scale=1,offset=0,kind="UWORD",invert=False):
    x=[100+100*i for i in range(n)]
    y=[20,40,60,80]
    z=[offset+scale*(100+(n-1-i if invert else i)*700/(n-1)+j*70)
       for j in range(4) for i in range(n)]
    # Float examples permit exact affine resampling without integer rounding.
    return dict(datatype=kind,storage_order="ROW_DIR",
                axes=[[float(v) for v in x],y],values=z)


def index(examples):
    return SimilarityIndex([dict(id=i+1,image_sha256=str(i)*64,group="generated",
                    name=name,fingerprint=fingerprint(e),example=e)
                    for i,(name,e) in enumerate(examples)],profile="generated")


class DNA(unittest.TestCase):
    def test_scale_and_datatype_transfer(self):
        a=example();b=example(8,scale=2,offset=500,kind="FLOAT32_IEEE")
        c=example(15,scale=3,offset=700,kind="FLOAT32_IEEE")
        idx=index([("generated_a",a),("generated_b",example(invert=True))])
        for q in (b,c):
            self.assertLess(compare_map_dna(a,q)["metrics"]["distance"],1e-8)
            old=idx.search(q,group="generated")
            self.assertIsNone(old["name_hypothesis"])
            new=idx.search_shape(q)
            self.assertEqual(new["status"],"shape_review_suggestion")
            self.assertEqual(new["alternatives"][0]["name"],"generated_a")
            self.assertIsNone(new["name_hypothesis"])
        self.assertEqual(map_dna(a)["status"],"shape_descriptor")
        self.assertIsNone(compare_map_dna(a,c,allow_resize=False)["metrics"])

    def test_competing_names_and_native_spike(self):
        a=example();b=example(8,scale=2,offset=500,kind="FLOAT32_IEEE")
        idx=index([("generated_a",a),("different",b)])
        self.assertEqual(idx.search_shape(b,limit=1)["status"],"ambiguous_shape")
        bad=dict(example(64,kind="FLOAT32_IEEE"))
        good=dict(bad,values=list(bad["values"]))
        bad["values"][2]+=5000
        self.assertGreater(compare_map_dna(good,bad)["metrics"]["native_peak"],.5)
        flat=dict(a,values=[4]*len(a["values"]))
        self.assertEqual(map_dna(flat)["status"],"constant_surface")
        self.assertIsNone(compare_map_dna(a,flat)["metrics"])
        with self.assertRaises(ValueError):idx.search_shape(b,max_comparisons=1)
        with self.assertRaises(ValueError):idx.search_shape(b,max_cells=1)


if __name__=="__main__":unittest.main()
