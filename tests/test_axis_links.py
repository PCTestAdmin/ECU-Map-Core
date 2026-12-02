"""Synthetic-only shared-axis and ambiguity fixtures."""
from hashlib import sha256
import struct
import unittest

from ecu_map_core.code_evidence import CodeEvidence
from ecu_map_core.axis_links import AxisProfile, link_axes


def fixture(square=False):
    data=bytearray(192)
    struct.pack_into("<4H",data,16,3,10,20,30)
    struct.pack_into("<5H",data,32,4,100,200,300,400)
    struct.pack_into("<4H",data,48,3,10,20,30)
    raw=bytes(data)
    base=0x1000
    refs=[]
    for f,offsets in ((0,(16,32,48,64)),(4,(16,96))):
        for t in offsets:
            refs.append({"source":base+f,"target":base+t,"kind":"read","function":base+f})
    doc={"schema_version":1,"firmware_sha256":sha256(raw).hexdigest(),
         "architecture":"synthetic","segments":[{"file_offset":0,"address":base,"size":len(raw)}],
         "references":refs}
    fused={"schema_version":1,"status":"hypotheses_only","address_kind":"file_offset_bytes",
           "firmware_sha256":doc["firmware_sha256"],"truncated":False,
           "candidates":[{"data_offset":64,"shape":[3,3] if square else [4,3],"datatype":"uint16","byte_order":"little"},
                         {"data_offset":96,"shape":[1,3],"datatype":"uint16","byte_order":"little"}]}
    return raw,doc,fused


PROFILE=(AxisProfile("uint16","uint16","little"),)


class AxisLinksTests(unittest.TestCase):
    def test_shared_storage_and_distinct_copies(self):
        data,doc,fused=fixture()
        r=link_axes(data,CodeEvidence(data,doc),fused,profiles=PROFILE)
        self.assertEqual([a["header_offset"] for a in r["maps"][0]["axes"]["x"]],[16,48])
        self.assertEqual([a["header_offset"] for a in r["maps"][0]["axes"]["y"]],[32])
        self.assertEqual([a["header_offset"] for a in r["maps"][1]["axes"]["x"]],[16])
        self.assertEqual(len(r["axis_objects"]),3)
        self.assertEqual(len(r["axis_objects"][0]["interpretations"][0]["users"]),2)
        self.assertFalse(r["maps"][0]["verified_axes"])

    def test_square_orientation_unknown(self):
        data,doc,fused=fixture(True)
        r=link_axes(data,CodeEvidence(data,doc),fused,profiles=PROFILE)
        self.assertEqual(r["maps"][0]["status"],"orientation_unresolved")
        self.assertEqual(r["maps"][0]["axes"]["x"],r["maps"][0]["axes"]["y"])

    def test_no_function_no_axis_guess(self):
        data,doc,fused=fixture()
        for ref in doc["references"]:
            ref["function"]=None
        r=link_axes(data,CodeEvidence(data,doc),fused,profiles=PROFILE)
        self.assertEqual(r["maps"][0]["status"],"no_axis_evidence")
        self.assertEqual(r["axis_objects"],[])

    def test_limits_and_omissions(self):
        data,doc,fused=fixture()
        evidence=CodeEvidence(data,doc)
        r=link_axes(data,evidence,fused,profiles=PROFILE,max_attempts=1)
        self.assertEqual(r["attempts"],1)
        self.assertTrue(r["truncated"])
        self.assertEqual(r["stop_reason"],"attempt_limit")
        self.assertEqual(r["maps"][0]["status"],"incomplete_search")
        r=link_axes(data,evidence,fused,profiles=PROFILE,max_options=1)
        self.assertEqual(r["maps"][0]["omitted_options"],1)
        r=link_axes(data,evidence,fused,profiles=PROFILE,max_maps=1)
        self.assertEqual(r["stop_reason"],"map_limit")

    def test_mismatched_image(self):
        data,doc,fused=fixture()
        evidence=CodeEvidence(data,doc)
        with self.assertRaises(ValueError):
            link_axes(data,evidence,dict(fused,firmware_sha256="0"*64))

    def test_unmapped_candidate(self):
        data,doc,fused=fixture()
        doc["segments"][0]["size"]=80
        doc["references"]=[r for r in doc["references"] if r["target"]<0x1000+80]
        r=link_axes(data,CodeEvidence(data,doc),fused,profiles=PROFILE)
        self.assertEqual(r["maps"][0]["status"],"unmapped_payload")
        self.assertEqual(r["maps"][1]["status"],"unmapped_payload")

    def test_descending_and_repeated_points(self):
        data,doc,fused=fixture()
        raw=bytearray(data)
        struct.pack_into("<4H",raw,16,3,30,30,10)
        data=bytes(raw)
        doc["firmware_sha256"]=fused["firmware_sha256"]=sha256(data).hexdigest()
        r=link_axes(data,CodeEvidence(data,doc),fused,profiles=PROFILE)
        self.assertEqual(r["maps"][0]["axes"]["x"][0]["direction"],"descending")
        self.assertEqual(r["maps"][0]["axes"]["x"][0]["values"],[30,30,10])
