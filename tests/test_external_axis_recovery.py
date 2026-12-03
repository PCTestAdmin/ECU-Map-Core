"""Generated axis-pointer cases; no real firmware or imported private exports."""
from hashlib import sha256
import struct
import unittest
from ecu_map_core import recover_external_axes,ExternalAxisProfile
from ecu_map_core.code_evidence import CodeEvidence
from ecu_map_core.axis_links import link_axes,AxisProfile


def fixture(square=False,complete=True,split=False):
    data=bytearray(b"\xff"*256)
    # Two axes; pointer to the X values, not the header. Y has no count.
    struct.pack_into("<B",data,16,4)
    struct.pack_into("<4H",data,18,101,207,311,409)
    struct.pack_into("<3H" if not square else "<4H",data,48,*([23,37,59] if not square else [23,37,59,71]))
    n=4 if square else 3
    boundary=48+2*n
    struct.pack_into("<"+str(4*n)+"h",data,96,*range(4*n))
    struct.pack_into("<4h",data,160,1,2,3,4)
    base=4096;raw=bytes(data);digest=sha256(raw).hexdigest()
    refs=[]
    for f,ts in ((0,(18,48,boundary,96)),(4,(18,160))):
        for t in ts:
            refs.append(dict(source=base+f,target=base+t,function=base+f,kind="read"))
    segments=[dict(file_offset=0,address=base,size=len(raw))]
    if split:segments=[dict(file_offset=0,address=base,size=50),dict(file_offset=51,address=base+51,size=len(raw)-51)]
    doc=dict(schema_version=1,firmware_sha256=digest,architecture="synthetic",segments=segments,
             references=refs,complete=complete)
    fused=dict(schema_version=1,status="hypotheses_only",address_kind="file_offset_bytes",
               firmware_sha256=digest,truncated=False,candidates=[
                   dict(data_offset=96,shape=[n,4],datatype="int16",byte_order="little"),
                   dict(data_offset=160,shape=[1,4],datatype="int16",byte_order="little")])
    profiles=(ExternalAxisProfile("uint16","little","uint8","not_applicable",1),
              ExternalAxisProfile("uint16","little"))
    return raw,doc,fused,profiles,boundary


class ExternalRecoveryTests(unittest.TestCase):
    def test_direct_and_headerless_with_shared_storage(self):
        raw,doc,fused,profiles,boundary=fixture()
        evidence=CodeEvidence(raw,doc)
        old=link_axes(raw,evidence,fused,profiles=[AxisProfile("uint8","uint16","little")])
        self.assertEqual(old["maps"][0]["axes"]["x"],[])
        self.assertEqual(old["maps"][0]["axes"]["y"],[])
        out=recover_external_axes(raw,evidence,fused,profiles=profiles)
        m=out["maps"][0]
        self.assertEqual(m["status"],"weak_extent_hypothesis")
        self.assertEqual(len(m["assignments"]),1)
        self.assertEqual(m["axes"]["x"][0]["values_offset"],18)
        self.assertEqual(m["axes"]["x"][0]["pointer_modes"],["values"])
        self.assertEqual(m["axes"]["y"][0]["values_offset"],48)
        self.assertEqual(out["maps"][1]["status"],"unique_layout_hypothesis")
        shared=next(r for r in out["axis_objects"] if r["values_offset"]==18)
        self.assertEqual(shared["distinct_map_count"],2)
        extent=dict(firmware_sha256=fused["firmware_sha256"],address_kind="file_offset_bytes",spans=[(48,boundary)])
        self.assertEqual(recover_external_axes(raw,evidence,fused,profiles=profiles,axis_extents=extent)["maps"][0]["status"],"unique_layout_hypothesis")

    def test_square_and_incomplete(self):
        raw,doc,fused,profiles,_=fixture(square=True)
        out=recover_external_axes(raw,CodeEvidence(raw,doc),fused,profiles=profiles)
        self.assertEqual(out["maps"][0]["status"],"ambiguous")
        self.assertEqual(len(out["maps"][0]["assignments"]),2)
        doc["complete"]=False
        self.assertEqual(recover_external_axes(raw,CodeEvidence(raw,doc),fused,profiles=profiles)["maps"][0]["status"],"incomplete_input")

    def test_gap_and_limits(self):
        raw,doc,fused,profiles,_=fixture(split=True)
        out=recover_external_axes(raw,CodeEvidence(raw,doc),fused,profiles=profiles)
        self.assertEqual(out["maps"][0]["assignments"],[])
        raw,doc,fused,profiles,_=fixture();ev=CodeEvidence(raw,doc)
        for kwargs in (dict(max_checks=1),dict(max_cells=1),dict(max_pairs=1),dict(max_maps=1)):
            with self.assertRaises(ValueError):recover_external_axes(raw,ev,fused,profiles=profiles,**kwargs)
        with self.assertRaises(ValueError):recover_external_axes(raw,ev,dict(fused,firmware_sha256="wrong"),profiles=profiles)

    def test_no_shared_function_no_guess(self):
        raw,doc,fused,profiles,_=fixture()
        for ref in doc["references"]:ref["function"]=None
        out=recover_external_axes(raw,CodeEvidence(raw,doc),fused,profiles=profiles)
        self.assertEqual(out["axis_objects"],[])
        self.assertTrue(all(m["status"]=="unresolved" for m in out["maps"]))


if __name__=="__main__":unittest.main()
