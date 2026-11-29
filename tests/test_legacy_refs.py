import unittest
from ecu_map_core.legacy_refs import scan_legacy_refs


class LegacyTests(unittest.TestCase):
    def scan(self,code,arch,**kwargs):
        raw=code+bytes(128-len(code))
        return scan_legacy_refs(raw,architecture=arch,
            segments=[{"file_offset":0,"address":0x4000,"size":128}],
            code_ranges=[(0,len(code))],**kwargs)

    def test_c16x_page_offset(self):
        ev,d=self.scan(bytes.fromhex("e6f40100 e6f54000"),"c16x")
        self.assertEqual([r.target for r in ev.references],[0x4040])
        self.assertEqual(ev.references[0].kind,"data")
        self.assertFalse(ev.complete)

    def test_8051_and_hc11(self):
        for arch,code in (("8051","904040"),("hc11","ce4040"),("hc11","18ce4040")):
            ev,d=self.scan(bytes.fromhex(code),arch)
            self.assertEqual([r.target for r in ev.references],[0x4040])

    def test_unmapped_and_budget(self):
        ev,d=self.scan(bytes.fromhex("900001"),"8051")
        self.assertEqual(d["reference_count"],0)
        ev,d=self.scan(bytes.fromhex("904040904041"),"8051",max_code_bytes=3)
        self.assertEqual(d["reference_count"],1)
        self.assertTrue(d["truncated"])
        self.assertEqual(d["stop_reason"],"byte_limit")

    def test_unknown_cpu(self):
        with self.assertRaises(ValueError):
            self.scan(bytes(8),"unknown")
