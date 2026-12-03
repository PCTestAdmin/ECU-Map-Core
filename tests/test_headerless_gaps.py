"""All inputs are newly generated, no proprietary calibration data."""
import struct
import unittest
from ecu_map_core import fit_layout_catalog,recover_headerless_gaps
from ecu_map_core.context_transfer import mapped_digest
from ecu_map_core.chain_discovery import recover_record_gaps
from test_layout_catalog import fixture


def target(nx=5,ny=3,*,bad_axis=False,constant=False):
    x=[100+11*i for i in range(nx)]
    if bad_axis:x[2]=0
    y=[3+2*i for i in range(ny)]
    z=[-4]*(nx*ny) if constant else [i-7 for i in range(nx*ny)]
    raw=struct.pack("<"+str(nx)+"H"+str(ny)+"B"+str(nx*ny)+"h",*x,*y,*z)
    base=3000;left=base+8;right=left+len(raw)
    seg=[(base,b"\x81"*8+raw+b"\x97"*8)]
    boundaries=dict(address_kind="mapped_addresses",image_sha256=mapped_digest(seg),
                    spans=[(base,left),(right,right+8)])
    return seg,boundaries,left+nx*2+ny


class HeaderlessTests(unittest.TestCase):
    def setUp(self):
        src,doc=fixture();self.catalog=fit_layout_catalog(src,doc)

    def test_novel_shape_and_counted_baseline(self):
        seg,bounds,at=target()
        result=recover_headerless_gaps(seg,bounds,self.catalog,payload_starts=[at])
        self.assertEqual(len(result["candidates"]),1)
        row=result["candidates"][0]
        self.assertEqual((row["address"],row["shape"],row["datatype"]),(at,[3,5],"int16"))
        self.assertFalse(row["observed_shape"])
        self.assertEqual(row["axes"][0]["address"],3008)
        self.assertIsNone(row["name"])
        self.assertNotIn("storage_order",row)
        self.assertFalse(row["verified_axes"])
        base,raw=seg[0]
        old=recover_record_gaps(raw,[(a-base,b-base) for a,b in bounds["spans"]])
        self.assertFalse(any(r["data_offset"]==at-base and r["shape"]==[3,5] and r["datatype"]=="int16" and r["byte_order"]=="little" for r in old["candidates"]))

    def test_generated_geometry_matrix(self):
        # The target start is deliberately not given to the solver.
        # With one typed template, exact boundary lengths and monotonic axes
        # can retain more than one interpretation. Never discard the truth
        # just because it has a competitor.
        for nx in (3,5,7,9):
            for ny in (2,3,5):
                seg,bounds,at=target(nx,ny,constant=True)
                result=recover_headerless_gaps(seg,bounds,self.catalog)
                rows=result["candidates"]+result["ambiguous"]
                self.assertTrue(any(r["address"]==at and r["shape"]==[ny,nx] for r in rows))
                anchored=recover_headerless_gaps(seg,bounds,self.catalog,payload_starts=[at])
                self.assertEqual(len(anchored["candidates"]),1)
                self.assertEqual(anchored["candidates"][0]["shape"],[ny,nx])

    def test_conflicting_storage_interpretations(self):
        seg,bounds,at=target()
        profile=dict(self.catalog["profiles"][0],datatype="uint16")
        model=dict(self.catalog,profiles=[self.catalog["profiles"][0],profile])
        result=recover_headerless_gaps(seg,bounds,model,payload_starts=[at])
        self.assertEqual(result["candidates"],[])
        self.assertEqual({r["datatype"] for r in result["ambiguous"]},{"int16","uint16"})
        self.assertTrue(all(r["competing_interpretations"]==2 for r in result["ambiguous"]))

    def test_invalid_axes_sparse_segments_and_limits(self):
        seg,bounds,at=target(bad_axis=True)
        self.assertEqual(recover_headerless_gaps(seg,bounds,self.catalog,payload_starts=[at])["candidates"],[])
        seg,bounds,at=target()
        base,raw=seg[0];split=[(base,raw[:10]),(base+11,raw[11:])]
        doc=dict(bounds,image_sha256=mapped_digest(split))
        self.assertEqual(recover_headerless_gaps(split,doc,self.catalog)["diagnostics"]["gaps_examined"],0)
        for kwargs in (dict(max_checks=1),dict(max_cells=1),dict(payload_starts=[999])):
            with self.assertRaises(ValueError):recover_headerless_gaps(seg,bounds,self.catalog,**kwargs)
        with self.assertRaises(ValueError):recover_headerless_gaps(seg,dict(bounds,image_sha256="wrong"),self.catalog)
        self.assertEqual(recover_headerless_gaps(seg,bounds,self.catalog,payload_starts=[])["candidates"],[])


if __name__=="__main__":unittest.main()
