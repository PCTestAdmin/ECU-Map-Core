import struct
import unittest
from ecu_map_core.fast_scan import scan_inline_keys,PROFILES,EXTENDED_PROFILES


class FastScanTests(unittest.TestCase):
    def test_mixed_padded_curve_at_odd_offset(self):
        profile=(1,"uint8","int16",None,"int16",1)
        raw=b"\xff"+bytes([4,0])+struct.pack("<8h",-200,-100,0,100,3,7,11,15)
        result,diag=scan_inline_keys(raw,profiles=[profile])
        self.assertIn((11,1,4,"int16","little"),result)
        self.assertFalse(diag["truncated"])

    def test_mixed_table_big_endian(self):
        p=(2,"uint8","int16","int16","uint8",0)
        raw=bytes([4,5])+struct.pack(">9h",-20,-10,0,10,100,200,300,400,500)+bytes(range(20))
        result,_=scan_inline_keys(raw,profiles=[p])
        self.assertIn((20,5,4,"uint8","not_applicable"),result)

    def test_empty_and_truncation(self):
        p=(2,"uint32","uint16","uint16","uint16")
        for raw in (b"",b"\xff"*3,b"\xff"*64):
            self.assertFalse(scan_inline_keys(raw,profiles=[p])[0])
        _,diag=scan_inline_keys(bytes(64),max_checks=1)
        self.assertTrue(diag["truncated"])
        self.assertEqual(diag["stop_reason"],"check_limit")

    def test_constant_and_descending(self):
        p=(1,"uint8","uint8",None,"uint8")
        raw=bytes([4,20,15,10,5,7,7,7,7])
        target=(5,1,4,"uint8","not_applicable")
        self.assertNotIn(target,scan_inline_keys(raw,profiles=[p])[0])
        self.assertIn(target,scan_inline_keys(raw,profiles=[p],allow_descending=True,allow_constant=True)[0])

    def test_catalog(self):
        self.assertEqual(len(PROFILES),7)
        self.assertEqual(len(EXTENDED_PROFILES),31)
        self.assertEqual(len(set(EXTENDED_PROFILES)),31)

    def test_parity_unpadded_against_scalar(self):
        from ecu_map_core.layouts import scan_layouts,PROFILES as SCALAR
        from ecu_map_core.core import ScanConfig
        raw=struct.pack("<26H",4,4,10,20,30,40,1,2,3,4,*range(16))
        old=scan_layouts(raw,tuple(SCALAR.values()),ScanConfig(stride=1,max_candidates=10000))
        expected={(c.data_offset,*c.shape,c.layout.value_type,
                   "not_applicable" if c.layout.value_type in ("uint8","int8") else c.byte_order) for c in old.candidates}
        self.assertEqual(scan_inline_keys(raw)[0],expected)
