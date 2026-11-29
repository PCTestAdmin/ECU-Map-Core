import unittest
from ecu_map_core.parity import compare_case,parity_gate,ParityPolicy


def case(digest,lineage,*,external=False,missing=False):
    row={"data_offset":12,"shape":[3,4],"datatype":"uint16","byte_order":"little"}
    base={"firmware_sha256":digest,"address_kind":"file_offset_bytes","truncated":False,
          "candidates":[row]}
    core=dict(base,independent_core=not external)
    if external: core["backend"]="external_ecu_studio_reference"
    if missing: core["candidates"]=[]
    return compare_case(core,base,base,lineage=lineage,reference_complete=True,independent=True)


class GateTests(unittest.TestCase):
    def test_equal_independent_geometry(self):
        result=parity_gate([case("a"*64,"A"),case("b"*64,"B")],ParityPolicy(min_lineages=2,min_truth_per_case=1))
        self.assertEqual(result["status"],"typed_geometry_parity_on_supplied_cases")
        self.assertFalse(result["full_capability_parity"])

    def test_missing_or_external(self):
        for bad in (case("b"*64,"B",missing=True),case("b"*64,"B",external=True)):
            result=parity_gate([case("a"*64,"A"),bad],ParityPolicy(min_lineages=2,min_truth_per_case=1))
            self.assertEqual(result["status"],"not_demonstrated")

    def test_duplicate_and_partial(self):
        a=case("a"*64,"A")
        b=dict(a,lineage="B",core_truncated=True)
        r=parity_gate([a,b],ParityPolicy(min_lineages=2,min_truth_per_case=1))
        self.assertIn("duplicate_images",r["failures"])
        self.assertEqual(r["status"],"not_demonstrated")
