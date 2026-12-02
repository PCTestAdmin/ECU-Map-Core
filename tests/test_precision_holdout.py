"""End-to-end synthetic holdout with a controlled incomplete Studio baseline.

Actual inline scanner, local model fitting, calibration, selection and
benchmark. The mocked baseline is not a measurement of MapNet.
"""
import random
import unittest
from hashlib import sha256
from unittest.mock import patch
from ecu_map_core import fit_hybrid_precision_from_references,recognize_hybrid,evaluate_hybrid_precision
from ecu_map_core.context_transfer import mapped_digest
from test_hybrid import P


def example(seed):
    rng=random.Random(seed);raw=bytearray(b"\xff"*(80*32))
    truth=[]
    for i in range(80):
        p=i*32+4
        # The only count bytes are at the generated record starts.
        if i<48:
            axis=[10+rng.randrange(4),30+rng.randrange(4),50+rng.randrange(4),70+rng.randrange(4)]
            values=[120+rng.randrange(15),160+rng.randrange(15),110+rng.randrange(15),190+rng.randrange(15)]
            truth.append(dict(address=p+5,shape=[1,4],datatype="uint8",byte_order="not_applicable",reviewed=True,packed=True))
        else:
            q=rng.randrange(10,20)
            axis=[q,q+10,q+20,q+30]
            values=[q+40,q+50,q+60,q+70]
            raw[p+9]=q+80
        raw[p:p+9]=bytes([4]+axis+values)
    seg=[(0,bytes(raw))]
    return dict(group="generated-"+str(seed),segments=seg,
                definitions=dict(address_kind="mapped_addresses",image_sha256=mapped_digest(seg),candidates=truth))


def baseline(data,**kwargs):
    rows=[dict(data_offset=i*32+9,shape=[1,4],datatype="uint8",byte_order="not_applicable",
               major_stride_bits=0,minor_stride_bits=0,upstream={}) for i in range(32)]
    return dict(firmware_sha256=sha256(data).hexdigest(),diagnostics={},candidates=rows)


class PrecisionHoldout(unittest.TestCase):
    def test_local_fit_and_unseen_synthetic_group(self):
        opts=dict(scan_options={"profiles":[P],"min_axis":4,"max_axis":4},verify_studio_source=False)
        tr=[example(17),example(31)];ca=[example(47),example(61)];target=example(83)
        with patch("ecu_map_core.studio_backend.recognize",side_effect=baseline):
            trained=fit_hybrid_precision_from_references(tr,ca,**opts,
                ranker_options={"initial_nonmatches":30,"stratum_limit":30},
                policy_options={"max_novel_ratio":.5,"min_additions":8})
            self.assertTrue(trained["policy"]["enabled"],trained["policy"]["competition_reports"])
            out=recognize_hybrid(target["segments"],trained["model"],selection="precision",
                                 precision_policy=trained["policy"],**opts)
            metrics=evaluate_hybrid_precision(target["segments"],out,target["definitions"],complete_reference=True)
        self.assertEqual(metrics["studio_packed_supported"]["matches"],32)
        self.assertGreaterEqual(metrics["novel_selected"]["matches"],8)
        self.assertEqual(metrics["novel_selected"]["unconfirmed"],0)
        self.assertEqual(metrics["baseline_removed"],0)
        self.assertEqual(metrics["selected"]["precision"],1)
        print("SYNTHETIC_NOVEL_HOLDOUT",metrics["studio_packed_supported"],metrics["selected"],flush=True)


if __name__=="__main__":unittest.main()
