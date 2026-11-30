import struct,unittest
from ecu_map_core.fast_scan import scan_inline_keys
from ecu_map_core.chain_discovery import recover_record_gaps
from ecu_map_core.special_discovery import scan_special_records,special_record_evidence
from ecu_map_core.context_transfer import mapped_digest
class SpecialTests(unittest.TestCase):
    def test_bounded_flat_curve(self):
        p=(1,'uint8','uint8',None,'uint8')
        raw=bytes([4,10,10,10,10,1,2,3,4]);k=(5,1,4,'uint8','not_applicable')
        self.assertNotIn(k,scan_inline_keys(raw,profiles=[p],allow_repeated=True)[0])
        self.assertIn(k,scan_inline_keys(raw,profiles=[p],allow_repeated=True,bounded_flat_axes=True)[0])
        bad=bytes([4,10,10,10,10,10,2,3,4])
        self.assertNotIn(k,scan_inline_keys(bad,profiles=[p],allow_repeated=True,bounded_flat_axes=True)[0])
    def test_float(self):
        raw=bytes([4,0])+struct.pack('<8f',1,2,3,4,0.1,0.2,0.3,0.4)
        r=scan_special_records(raw)
        self.assertTrue(any(x['data_offset']==18 and x['shape']==[1,4] and x['datatype']=='float32' and 'float_curves' in x['sources'] for x in r['candidates']))
        p=(1,'uint8','float32',None,'float32',1)
        bad=bytes([4,0])+struct.pack('<8f',1,2,3,4,1e30,2,3,4)
        self.assertNotIn((18,1,4,'float32','little'),scan_inline_keys(bad,profiles=[p],allow_repeated=True,float_sanity=True)[0])
    def test_gap(self):
        raw=b'\x11'*4+bytes([3,5,10,20,2,4,6])+b'\x22'*4
        r=recover_record_gaps(raw,[(0,4),(11,15)],max_padding=0)
        self.assertTrue(any(x['data_offset']==8 and x['shape']==[1,3] and x['datatype']=='uint8' for x in r['candidates']))
        self.assertFalse(r['diagnostics']['truncated'])
        self.assertEqual(recover_record_gaps(raw,[(0,4)])['candidates'],[])
        with self.assertRaises(ValueError):recover_record_gaps(raw,[(0,99)])
    def test_mapped(self):
        raw=bytes([4,10,10,10,10,1,2,3,4]);segments=[(100,raw)]
        hybrid={'backend':'studio_and_independent_hybrid','address_kind':'mapped_addresses','image_sha256':mapped_digest(segments),'candidates':[],'rejected':[],'unscored':[]}
        r=special_record_evidence(segments,hybrid)
        self.assertTrue(any(x['address']==105 and x['datatype']=='uint8' for x in r['candidates']))
        self.assertEqual(hybrid['candidates'],[])
        with self.assertRaises(ValueError):special_record_evidence(segments,dict(hybrid,image_sha256='wrong'))
