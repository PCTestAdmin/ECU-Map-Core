import struct
import unittest
from hashlib import sha256
from ecu_map_core.pipeline import analyze_full
from ecu_map_core import ScanConfig,PROFILES
from ecu_map_core.surfaces import SurfaceConfig


class PipelineTests(unittest.TestCase):
    def test_inline_pipeline_without_optional_dependencies(self):
        raw=struct.pack("<26H",4,4,10,20,30,40,1,2,3,4,*range(16))
        result=analyze_full(raw,profiles=[PROFILES["u16_counts_inline_xy_u16"]],
                            include_surface=False)
        row=next(r for r in result["candidates"] if r["data_offset"]==20 and r["shape"]==[4,4])
        self.assertEqual(row["sources"],["inline"])
        self.assertEqual(result["firmware_sha256"],sha256(raw).hexdigest())
        self.assertTrue(result["independent_core"])
        self.assertFalse(row["verified_function"])

    def test_combines_exact_surface_key(self):
        try:
            import numpy
        except ImportError:
            self.skipTest("optional learning dependency")
        raw=struct.pack("<26H",4,4,10,20,30,40,1,2,3,4,
                        *[100+20*r+3*c for r in range(4) for c in range(4)])
        result=analyze_full(raw,profiles=[PROFILES["u16_counts_inline_xy_u16"]],
            surface_config=SurfaceConfig(rows=(4,),cols=(4,),datatypes=("uint16",),
                                         byte_orders=("little",),stride=2,top_k=100))
        row=next(r for r in result["candidates"] if r["data_offset"]==20 and r["shape"]==[4,4] and r["byte_order"]=="little")
        self.assertEqual(row["sources"],["inline","surface"])
        self.assertIn("surface",result["stages"])

    def test_budget_propagation(self):
        result=analyze_full(bytes(64),include_surface=False,max_inline_attempts=1)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["stages"]["inline"]["stop_reason"],"attempt_limit")
