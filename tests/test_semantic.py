"""Synthetic fixtures only; no user references or model weights."""
import unittest
try:
    import numpy as np
    from ecu_map_core.semantic import (ReferenceIndex, fingerprint, suggest_topic,
        semantic_features, fit_topics, predict_features, evaluate_topics, unique_rows)
except ImportError:
    np = None


def sample(values=(1,2,3,4), axes=((10,20,30,40),)):
    return {"axes": axes, "values": values, "datatype":"UWORD",
            "storage_order":"ROW_DIR"}


@unittest.skipIf(np is None,"optional learning dependencies not installed")
class SemanticTests(unittest.TestCase):
    def test_topic_is_not_function(self):
        self.assertEqual(suggest_topic("boost pressure correction"),"boost_pressure")
        self.assertIsNone(suggest_topic("boost pressure and lambda"))
        self.assertIsNone(suggest_topic("generic factor"))

    def test_reference_conflict_and_unknown(self):
        index=ReferenceIndex()
        e=sample()
        self.assertEqual(index.identify(e)["status"],"unknown")
        index.add(e,"demo A")
        result=index.identify(e)
        self.assertEqual(result["name"],"demo A")
        self.assertFalse(result["verified_function"])
        index.add(e,"demo B")
        self.assertIsNone(index.identify(e)["name"])
        self.assertEqual(index.identify(e)["status"],"ambiguous")
        self.assertEqual(index.identify(sample(axes=((11,21,31,41),)))["status"],"unknown")

    def test_numeric_features_and_shape(self):
        e=sample()
        self.assertEqual(semantic_features(e).shape,(30,))
        self.assertEqual(fingerprint(e),fingerprint(dict(e,name="unrelated",address=123)))
        with self.assertRaises(ValueError):
            semantic_features(sample(values=(1,2)))
        with self.assertRaises(ValueError):
            semantic_features(sample(values=(1,2,float("nan"),4)))

    def test_model_and_rejection(self):
        rows=[]
        for i in range(6):
            for label,v in [("lambda",1.),("rail_pressure",20.)]:
                x=np.full(30,v+i*.01)
                rows.append((label+str(i),x,label,"synthetic"))
        model=fit_topics(rows)
        self.assertEqual(predict_features(np.full(30,20.02),model)["topic"],"rail_pressure")
        self.assertIsNone(predict_features(np.full(30,10000.),model)["topic"])
        m=dict(model,scale=[0.]*30)
        with self.assertRaises(ValueError):
            predict_features(np.full(30,20.),m)
        stats,_=evaluate_topics(rows,[rows[0],("new",rows[0][1],"lambda","different")])
        self.assertEqual(stats["test_count"],0)

    def test_conflicting_labels(self):
        x=np.zeros(30)
        self.assertFalse(unique_rows([("k",x,"lambda","a"),("k",x,"rail_pressure","b")]))


if __name__=="__main__":
    unittest.main()
