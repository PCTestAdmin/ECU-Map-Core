import struct
import unittest
from ecu_map_core.layouts import extended_record_profiles,scan_layouts
from ecu_map_core import ScanConfig


class MixedProfilesTests(unittest.TestCase):
    def test_unique_bounded_catalog(self):
        profiles=extended_record_profiles()
        self.assertEqual(len(profiles),30)
        self.assertEqual(len({p.name for p in profiles}),30)

    def test_odd_offset_asymmetric_axes(self):
        # 8-bit counts, 8-bit X, 16-bit Y, signed 16-bit values.
        record=bytes([5,7,10,20,35,60,90])+struct.pack("<7H",100,200,350,550,800,1100,1450)
        record+=struct.pack("<35h",*[r*5+c-50 for r in range(7) for c in range(5)])
        raw=b"\xff"+record+b"\xff"
        profiles=[p for p in extended_record_profiles() if (p.dimensions,p.count_type,p.x_type,p.y_type,p.value_type)==(2,"uint8","uint8","uint16","int16")]
        result=scan_layouts(raw,profiles,ScanConfig(stride=1))
        hit=next(c for c in result.candidates if c.header_offset==1 and c.byte_order=="little")
        self.assertEqual(hit.shape,(7,5))
        self.assertEqual(hit.data_offset,22)
        self.assertEqual(hit.values[0],-50)

    def test_byte_curve(self):
        raw=bytes([5,10,20,35,60,90,1,3,4,8,9])
        profiles=[p for p in extended_record_profiles() if (p.dimensions,p.count_type,p.x_type,p.value_type)==(1,"uint8","uint8","uint8")]
        r=scan_layouts(raw,profiles,ScanConfig(stride=1))
        hit=next(c for c in r.candidates if c.header_offset==0)
        self.assertEqual(hit.shape,(1,5))
        self.assertEqual(hit.data_offset,6)
