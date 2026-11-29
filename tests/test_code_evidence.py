"""Artificial firmware and references only."""
import hashlib
import struct
import unittest

from ecu_map_core import analyze, ScanConfig
from ecu_map_core.code_evidence import CodeEvidence
from ecu_map_core.layouts import PROFILES, scan_layouts


def fixture():
    table = struct.pack("<26H",4,4,10,20,30,40,1,2,3,4,*range(16))
    data = bytes(32)+table+bytes(12)+table
    base = 0x1000
    doc = {"schema_version":1,"firmware_sha256":hashlib.sha256(data).hexdigest(),
           "architecture":"synthetic", "complete":True,
           "segments":[{"file_offset":0,"address":base,"size":len(data)}],
           "references":[{"source":base+4,"target":base+32,"kind":"data","function":base},
                         {"source":base+8,"target":base+52,"kind":"read","function":base},
                         {"source":base+12,"target":base+53,"kind":"read","function":base},
                         {"source":base+16,"target":base+96,"kind":"data","function":base}]}
    return data,doc


class CodeEvidenceTests(unittest.TestCase):
    def test_identity_and_mapping(self):
        data,doc=fixture()
        evidence=CodeEvidence(data,doc)
        self.assertEqual(evidence.to_address(32,52),0x1020)
        self.assertEqual(evidence.to_offset(0x1034),52)
        self.assertIsNone(evidence.to_address(len(data)))
        with self.assertRaises(ValueError):
            CodeEvidence(data+b"x",doc)

    def test_integrated_fields(self):
        data,doc=fixture()
        result=analyze(data,code_evidence=CodeEvidence(data,doc))
        row=next(r for r in result["candidates"] if r["header_offset"]==32)
        self.assertEqual(row["code"]["reference_count"],3)
        self.assertEqual([r["target_field"] for r in row["code"]["references"]],
                         ["header_start","payload_start","interior"])
        self.assertFalse(row["verified_function"])
        self.assertIsNone(row["physical"]["unit"])
        self.assertIn({"function_address":0x1000,"candidate_header_offsets":[32,96],
                       "status":"static_co_reference"},result["code_groups"])

    def test_wrong_image_in_sdk(self):
        data,doc=fixture()
        with self.assertRaises(ValueError):
            analyze(data+b"x",code_evidence=CodeEvidence(data,doc))

    def test_invalid_mapping(self):
        data,doc=fixture()
        doc["segments"].append({"file_offset":0,"address":0x2000,"size":2})
        with self.assertRaises(ValueError):
            CodeEvidence(data,doc)

    def test_unmapped_reference(self):
        data,doc=fixture()
        doc["references"][0]["target"]=0x5000
        with self.assertRaises(ValueError):
            CodeEvidence(data,doc)

    def test_reference_limit_and_absence(self):
        data,doc=fixture()
        c=next(c for c in scan_layouts(data,[PROFILES["u16_counts_inline_xy_u16"]]).candidates
               if c.header_offset==32)
        evidence=CodeEvidence(data,doc)
        hit=evidence.describe(c,max_references=1)
        self.assertTrue(hit["references_truncated"])
        self.assertEqual(hit["reference_count"],3)
        doc["references"]=[]
        doc["complete"]=False
        self.assertEqual(CodeEvidence(data,doc).describe(c)["status"],"no_imported_reference")

    def test_unmapped_candidate(self):
        data,doc=fixture()
        doc["segments"]=[{"file_offset":0,"address":0x1000,"size":16}]
        doc["references"]=[]
        evidence=CodeEvidence(data,doc)
        c=next(c for c in scan_layouts(data,[PROFILES["u16_counts_inline_xy_u16"]]).candidates
               if c.header_offset==32)
        self.assertEqual(evidence.describe(c)["status"],"unmapped_candidate")
