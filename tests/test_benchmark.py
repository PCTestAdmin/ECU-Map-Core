import unittest
from ecu_map_core.benchmark import MapKey, evaluate_analysis


class BenchmarkTests(unittest.TestCase):
    def test_exact_hypotheses(self):
        row={"data_offset":10,"shape":[4,4],"datatype":"uint16","byte_order":"little"}
        result={"schema_version":3,"address_kind":"file_offset_bytes","truncated":False,
                "requested_range":[0,1024],"candidates":[row,row,dict(row,datatype="int16")]}
        truth=[MapKey(10,(4,4),"uint16","little"),MapKey(100,(4,4),"uint16","little")]
        metrics=evaluate_analysis(result,truth,image_bytes=1024)
        self.assertEqual((metrics["true_positive"],metrics["false_positive"],metrics["false_negative"]),(1,1,1))
        self.assertEqual(metrics["precision"],.5)
        self.assertEqual(metrics["recall"],.5)
        self.assertEqual(metrics["duplicate_predictions"],1)
        result["truncated"]=True
        self.assertIsNone(evaluate_analysis(result,truth,image_bytes=1024)["false_positives_per_mib"])

    def test_empty(self):
        result={"schema_version":3,"address_kind":"file_offset_bytes","truncated":False,
                "requested_range":[0,128],"candidates":[]}
        m=evaluate_analysis(result,[],image_bytes=128)
        self.assertIsNone(m["precision"])
        self.assertIsNone(m["recall"])
