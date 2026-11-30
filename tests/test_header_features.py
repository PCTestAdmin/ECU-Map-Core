import struct,unittest
import numpy as np
from ecu_map_core.header_features import inline_header_features
from ecu_map_core.fast_scan import scan_inline_keys,broad_profiles
from ecu_map_core.ranking import fit_ranker,score_features

class HeaderEvidenceTests(unittest.TestCase):
    def test_exact_record(self):
        raw=bytes([4,4,10,20,30,40])+struct.pack('<4H',100,200,300,400)+bytes(range(16))
        k=(14,4,4,'uint8','not_applicable')
        x=inline_header_features(raw,[k,(15,1,4,'uint8','not_applicable')])
        self.assertEqual(x.shape,(2,20));self.assertGreater(x[0,0],0);self.assertEqual(x[0,4],1)
        self.assertEqual(x[1,0],0);self.assertTrue(np.isfinite(x).all())

    def test_membership(self):
        raw=bytes([4,10,10,20,30,7,7,7,7])+bytes([4,4,10,20,30,40,1,2,3,4])+bytes(range(16))
        keys,d=scan_inline_keys(raw,profiles=broad_profiles(),allow_constant=True,allow_repeated=True,allow_descending=True)
        self.assertFalse(d['truncated']);self.assertTrue(keys)
        f=inline_header_features(raw,sorted(keys));self.assertTrue((f[:,0]>0).all())

    def test_bad_key(self):
        with self.assertRaises(ValueError):inline_header_features(bytes(20),[(19,4,4,'uint8','not_applicable')])
        self.assertEqual(inline_header_features(b'',[]).shape,(0,20))

    def test_train(self):
        x=np.zeros((100,68),np.float32);x[:,48]=np.linspace(0,1,100)
        m=fit_ranker(x,x[:,48]>.5,header=True,max_nonmatches=40)
        self.assertEqual((m['schema_version'],m['feature_count']),(5,68))
        self.assertGreater(score_features(x,m)[-1],score_features(x,m)[0])
