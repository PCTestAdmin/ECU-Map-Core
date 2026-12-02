import random
import unittest
import numpy as np
from ecu_map_core.fast_scan import broad_profiles,scan_inline_keys
from ecu_map_core.ranking import candidate_features,context_features,fit_ranker,score_features,discover_ranked
from ecu_map_core.context_transfer import mapped_digest,transfer_exact_records


class ContextTests(unittest.TestCase):
    def test_asymmetric_axes(self):
        import struct
        raw=bytes([4,4,1,3,5,7])+struct.pack("<4H",100,200,300,400)+bytes(range(16))
        self.assertEqual(len(broad_profiles()),66)
        keys,d=scan_inline_keys(raw,profiles=broad_profiles())
        self.assertIn((14,4,4,"uint8","not_applicable"),keys)
        self.assertFalse(d["truncated"])

    def test_competition_features(self):
        keys,x=candidate_features(bytes(range(64)),[(4,1,4,"uint8","not_applicable"),(4,1,5,"uint8","not_applicable"),(12,1,4,"uint8","not_applicable")])
        f=context_features(keys,x)
        self.assertEqual(f.shape,(3,46))
        np.testing.assert_array_equal(f[:,:38],x)
        np.testing.assert_allclose(f[:,38],np.log1p([2,2,1]))
        self.assertTrue(np.isfinite(f).all())

    def test_context_model(self):
        x=np.zeros((100,46),dtype=np.float32)
        x[:,38]=np.linspace(0,1,100)
        m=fit_ranker(x,x[:,38]>.5,context=True,max_nonmatches=40)
        self.assertEqual(m["schema_version"],2)
        self.assertEqual(m["feature_count"],46)
        self.assertGreater(score_features(x,m)[-1],score_features(x,m)[0])
        with self.assertRaises(ValueError):
            discover_ranked(bytes(64),m,max_checks=1)

    def test_exact_context_transfer_sparse(self):
        rng=random.Random(9)
        raw=rng.randbytes(256)
        source=[(1000,raw)]
        target=[(9000,b"added"+raw)]
        row={"address":1080,"shape":[4,4],"datatype":"uint8","byte_order":"not_applicable","name":"synthetic","reviewed":True,"packed":True,"storage_order":"COLUMN_DIR"}
        doc={"address_kind":"mapped_addresses","image_sha256":mapped_digest(source),"candidates":[row]}
        result=transfer_exact_records(source,target,doc,same_lineage=True)
        self.assertEqual(result["candidates"][0]["address"],9085)
        self.assertFalse(result["candidates"][0]["verified_function"])
        self.assertEqual(transfer_exact_records(source,target,doc)["candidates"],[])
        self.assertEqual(transfer_exact_records(source,[(9000,raw),(10000,raw)],doc,same_lineage=True)["candidates"],[])
        with self.assertRaises(ValueError):
            transfer_exact_records([(2000,raw)],target,doc,same_lineage=True)
