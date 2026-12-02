"""Run only in the dedicated public-source CI job, with generated test bytes."""
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest

from ecu_studio.core.model import BinaryImage
from ecu_studio.core.scoped_scan import scan_calibration_candidates
from ecu_studio.core import parallel


ROOT=Path(__file__).resolve().parents[1]


class ReferenceBackendTests(unittest.TestCase):
    def test_verified_package_and_patch_guard(self):
        from ecu_map_core import recognize
        from ecu_map_core.studio_backend import verify_installed_source
        from unittest.mock import patch
        verified=verify_installed_source()
        self.assertEqual(verified["status"],"package_tree_matches",verified)
        self.assertEqual(verified["checked_files"],230)
        raw=bytes(random.Random(194).randbytes(8192))
        result=recognize(raw,use_definitions=False,require_verified_source=True)
        self.assertEqual(result["installed_source_provenance"]["package_verification"]["status"],"package_tree_matches")
        def patch_image(image,**kwargs):
            image.commit([(0,raw[0],raw[0]^1)])
            return []
        with patch("ecu_studio.core.scoped_scan.scan_calibration_candidates",side_effect=patch_image):
            with self.assertRaisesRegex(RuntimeError,"image changed"):
                recognize(raw,use_definitions=False)

    def test_empty_descriptor_real_backend(self):
        from ecu_map_core import recognize_code_ranked
        from unittest.mock import patch
        from types import SimpleNamespace
        from ecu_studio.core.architecture import TRICORE
        model={"schema_version":2,"backend":"code_extra_trees","feature_count":74,
               "trees":[[[0,0.,0,0,.8,True]]]}
        for arch in ("unsupported",TRICORE):
            with patch("ecu_studio.core.architecture.detect_architecture",return_value=SimpleNamespace(name=arch)), patch("ecu_studio.core.tricore_refs.call_descriptors",return_value={}):
                result=recognize_code_ranked([(0,bytes(8192))],model)
            self.assertEqual(result["candidates"],[])
            self.assertEqual(result["raw_candidate_count"],0)
            self.assertEqual(len(result["segment_reports"]),1)

    def test_actual_scanner_output_preserved(self):
        parallel.enable(False)
        rng=random.Random(208)
        raw=bytearray(rng.randbytes(8192))
        # Artificial counted 5x7 byte map, not an OEM image.
        start=111
        record=bytes([5,7,10,20,35,60,90,2,5,9,14,20,27,35]+
                     [40+4*r+2*c for r in range(7) for c in range(5)])
        raw[start:start+len(record)]=record
        direct=scan_calibration_candidates(BinaryImage(bytes(raw)),use_definitions=False)
        self.assertTrue(direct,"upstream returned no candidates")
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"synthetic.bin"
            path.write_bytes(raw)
            result=subprocess.run([sys.executable,str(ROOT/"tools/studio_reference.py"),"scan",str(path)],
                                  check=True,capture_output=True,text=True,timeout=120)
        output=json.loads(result.stdout)
        self.assertEqual(output["backend"],"external_ecu_studio_reference")
        self.assertFalse(output["independent_core"])
        self.assertFalse(output["bundled_definitions"])
        self.assertEqual([(m.offset,m.rows,m.cols,m.dtype,m.endian,m.record_layout)
                          for m in direct],
                         [(m["offset"],m["rows"],m["cols"],m["dtype"],m["endian"],m["record_layout"])
                          for m in output["candidates"]])
        self.assertFalse(any(m["verified"] for m in output["candidates"]))
        # Check a known artificial map in the independent engine as well.
        # A synthetic hit is not a real-firmware parity assertion.
        from ecu_map_core import analyze_full, PROFILES
        core=analyze_full(bytes(raw),profiles=[PROFILES["u8_counts_inline_xy_u8"]],
                          include_surface=False)
        exact=[r for r in core["candidates"] if r["data_offset"]==start+14
               and r["shape"]==[7,5] and r["datatype"]=="uint8"]
        self.assertTrue(exact,"independent scanner missed artificial record")
        self.assertTrue(core["independent_core"])

    def test_public_recognition_api_matches_actual_engine(self):
        from ecu_map_core import recognize
        from ecu_map_core.studio_backend import _jsonable
        parallel.enable(False)
        raw=bytearray(random.Random(742).randbytes(8192))
        record=bytes([5,7,10,20,35,60,90,2,5,9,14,20,27,35]+
                     [40+4*r+2*c for r in range(7) for c in range(5)])
        raw[111:111+len(record)]=record
        raw=bytes(raw)
        for use_definitions in (False,True):
            direct=scan_calibration_candidates(BinaryImage(raw),use_definitions=use_definitions)
            self.assertTrue(direct)
            result=recognize(raw,use_definitions=use_definitions)
            self.assertEqual(result["backend"],"ecu_studio_recognition")
            self.assertFalse(result["independent_core"])
            self.assertEqual(result["bundled_definitions_enabled"],use_definitions)
            self.assertEqual(len(result["candidates"]),len(direct))
            for row,m in zip(result["candidates"],direct):
                self.assertEqual(row["upstream"],_jsonable(m))
                self.assertEqual((row["data_offset"],row["shape"]),(m.offset,[m.rows,m.cols]))
                self.assertFalse(row["verified_function"])

    def test_hybrid_retains_actual_upstream_packed_keys(self):
        from ecu_map_core import recognize, recognize_hybrid
        from ecu_map_core.fast_scan import scan_inline_keys
        parallel.enable(False)
        raw=bytearray(random.Random(183).randbytes(8192))
        raw[111:111+49]=bytes([5,7,10,20,35,60,90,2,5,9,14,20,27,35]+
                               [40+4*r+2*c for r in range(7) for c in range(5)])
        raw=bytes(raw)
        profiles=[(2,"uint8","uint8","uint8","uint8")]
        direct=recognize(raw,use_definitions=False)
        merged=recognize_hybrid([(0,raw)],scan_options={"profiles":profiles},selection="raw")
        rows=merged["candidates"]+merged["unscored"]
        keys=lambda r:(r["address"],*r["shape"],r["datatype"],r["byte_order"])
        expected={(r["data_offset"],*r["shape"],r["datatype"],r["byte_order"])
                  for r in direct["candidates"]
                  if r["major_stride_bits"] in (0,{"uint8":8,"int8":8,"uint16":16,"int16":16,"uint32":32,"int32":32,"float32":32}[r["datatype"]])
                  and r["minor_stride_bits"]==0}
        independent,_=scan_inline_keys(raw,profiles=profiles,allow_constant=True,
                                       allow_repeated=True,allow_descending=True)
        self.assertTrue(expected)
        self.assertEqual({keys(r) for r in rows},expected|independent)
        self.assertEqual({keys(r) for r in rows if "studio" in r["sources"]},expected)

    def test_precision_default_matches_supported_studio_baseline(self):
        from ecu_map_core import recognize_hybrid,evaluate_hybrid_precision
        from ecu_map_core.context_transfer import mapped_digest
        import statistics
        parallel.enable(False)
        rng=random.Random(826)
        raw=bytearray(rng.randbytes(32768));truth=[]
        for i in range(24):
            p=256+i*512
            # Deliberately include genuine constant and affine maps.
            record=bytes([5,7,10,20,35,60,90,2,5,9,14,20,27,35]+
                         [55 if i%3==0 else 40+4*r+2*c if i%3==1 else 40+r*r+2*c for r in range(7) for c in range(5)])
            raw[p:p+len(record)]=record
            truth.append(dict(address=p+14,shape=[7,5],datatype="uint8",byte_order="not_applicable",reviewed=True,packed=True))
            # Generated unrelated counters and periodic blocks.
            raw[p+128:p+256]=bytes(range(128))
            raw[p+320:p+384]=bytes([4,10,20,30,40,5,8,11])*8
        seg=[(0,bytes(raw))]
        defs=dict(address_kind="mapped_addresses",image_sha256=mapped_digest(seg),candidates=truth)
        allruns={}
        for mode in ("raw","precision"):
            results=[recognize_hybrid(seg,selection=mode,verify_studio_source=True) for _ in range(3)]
            result=results[-1]
            m=evaluate_hybrid_precision(seg,result,defs)
            m["median_total_seconds"]=statistics.median(r["timings_seconds"]["total"] for r in results)
            allruns[mode]=m
        self.assertEqual(allruns["raw"]["studio_packed_supported"],allruns["precision"]["selected"])
        self.assertGreater(allruns["raw"]["selected"]["candidates"],allruns["precision"]["selected"]["candidates"])
        print("HYBRID_PRECISION_SYNTHETIC",json.dumps(allruns,sort_keys=True),flush=True)

    def test_pre_fusion_descriptor_evidence(self):
        from ecu_map_core.code_descriptors import descriptor_rows, recognize_code_descriptors
        from ecu_studio.core.axis_arrays import CountAxis
        from ecu_studio.core.tricore_refs import CallDescriptor
        raw=bytes(256)
        x=CountAxis(8,9,4,1,(1,2,3,4))
        y=CountAxis(16,17,3,1,(2,4,6))
        call=CallDescriptor(64,x,y,120,(200,),cell_width=2,cell_signed=None)
        rows,unresolved=descriptor_rows(raw,{64:call})
        self.assertEqual(len(rows),2)
        self.assertEqual({r['datatype'] for r in rows},{'uint16','int16'})
        self.assertEqual(rows[0]['shape'],[3,4])
        self.assertTrue(all(r['type_ambiguous'] and not r['verified_function'] for r in rows))
        self.assertTrue(all(r['routine_cell_width_known'] for r in rows))
        self.assertTrue(all(not r['routine_cell_signed_known'] for r in rows))
        self.assertEqual(rows[0]['axes'][0]['numeric_summary']['span'],3.0)
        self.assertEqual(rows[0]['axes'][1]['numeric_summary']['nondecreasing_fraction'],1.0)
        self.assertEqual(unresolved,[])
        empty=recognize_code_descriptors([(0,raw)])
        self.assertEqual(empty['candidates'],[])

    def test_csv_import_through_real_backend(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"synthetic.bin"
            path.write_bytes(bytes(512))
            defs=Path(tmp)/"synthetic.csv"
            defs.write_text("name,offset,rows,cols,dtype,endian\nDemo,16,4,4,u8,big\n",encoding="utf-8")
            proc=subprocess.run([sys.executable,str(ROOT/"tools/studio_reference.py"),"definitions",str(path),"--definition",str(defs)],
                                check=True,capture_output=True,text=True,timeout=60)
        out=json.loads(proc.stdout)
        self.assertEqual([(m["name"],m["offset"]) for m in out["candidates"]],[("Demo",16)])


if __name__=="__main__":
    unittest.main()
