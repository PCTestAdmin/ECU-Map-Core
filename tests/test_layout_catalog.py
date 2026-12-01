"""Generated counted layouts: no firmware samples or manufacturer names."""
import struct
import unittest
from ecu_map_core import fit_layout_catalog,scan_layout_catalog
from ecu_map_core.context_transfer import mapped_digest


def fixture(base=1000,variant=0,odd=False,wrong=False):
    pre=b'\xff'*(9 if odd else 8)
    x=[100+variant,200+variant,350+variant,500+variant]
    y=[2,5,9]
    if wrong:x[2]=0
    record=struct.pack('<BB4H3B12h',4,3,*x,*y,*[i+variant for i in range(12)])
    raw=pre+record+b'\xff'*9;start=base+len(pre)
    seg=[(base,raw)];row=dict(record_start=start,address=start+13,shape=[3,4],datatype="int16",
        byte_order="little",external=False,packed=True,reviewed=True,name="generated",
        count_fields=[[0,"uint8","not_applicable",4],[1,"uint8","not_applicable",3]],
        axes=[dict(address=start+2,count=4,datatype="uint16",byte_order="little"),
              dict(address=start+10,count=3,datatype="uint8",byte_order="not_applicable")])
    return seg,dict(address_kind="mapped_addresses",image_sha256=mapped_digest(seg),candidates=[row])


class CatalogTests(unittest.TestCase):
    def test_changed_values_geometry_and_alignment(self):
        src,doc=fixture();model=fit_layout_catalog(src,doc)
        self.assertEqual(len(model["profiles"]),1)
        self.assertNotIn("generated",str(model))
        for variant in (0,10,20):
            dst,truth=fixture(base=2000,variant=variant)
            out=scan_layout_catalog(dst,model)
            self.assertEqual(len(out["candidates"]),1)
            r=out["candidates"][0]
            self.assertEqual(r["address"],truth["candidates"][0]["address"])
            self.assertIsNone(r["name"])
            self.assertNotIn("storage_order",r)
            self.assertTrue(out["reference_assisted"])
            self.assertEqual(r["layout_alternatives"][0]["axes"],truth["candidates"][0]["axes"])
        dst,truth=fixture(base=2000,odd=True)
        self.assertEqual(scan_layout_catalog(dst,model)["candidates"],[])
        self.assertEqual(len(scan_layout_catalog(dst,model,use_alignment=False)["candidates"]),1)

    def test_direction_is_optional_and_constant_payloads(self):
        src,doc=fixture();model=fit_layout_catalog(src,doc)
        dst,truth=fixture(base=2000);base,raw=dst[0];raw=bytearray(raw)
        start=truth["candidates"][0]["record_start"]-base
        struct.pack_into("<4H",raw,start+2,500,350,200,100)
        struct.pack_into("<12h",raw,start+13,*([42]*12))
        target=[(base,bytes(raw))]
        self.assertEqual(scan_layout_catalog(target,model)["candidates"],[])
        rows=scan_layout_catalog(target,model,use_direction=False)["candidates"]
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["address"],truth["candidates"][0]["address"])
        with self.assertRaises(ValueError):scan_layout_catalog(target,model,use_direction="false")

    def test_invalid_source_and_target(self):
        src,doc=fixture();model=fit_layout_catalog(src,doc)
        dst,_=fixture(base=2000,wrong=True)
        self.assertEqual(scan_layout_catalog(dst,model)["candidates"],[])
        dst,_=fixture(base=2000);b,raw=dst[0]
        self.assertEqual(scan_layout_catalog([(b,raw[:21]),(b+25,raw[21:])],model)["candidates"],[])
        with self.assertRaises(ValueError):scan_layout_catalog(dst,model,max_search_bytes=1)
        with self.assertRaises(ValueError):scan_layout_catalog(dst,model,max_cells=1)
        with self.assertRaises(ValueError):fit_layout_catalog(src,dict(doc,image_sha256="wrong"))
        self.assertEqual(fit_layout_catalog(src,dict(doc,candidates=[dict(doc["candidates"][0],reviewed=False)]))["profiles"],[])
        self.assertEqual(fit_layout_catalog(src,dict(doc,candidates=[dict(doc["candidates"][0],count_fields=[[0,"uint8","not_applicable",3],[1,"uint8","not_applicable",4]])]))["profiles"],[])


if __name__=="__main__":unittest.main()
