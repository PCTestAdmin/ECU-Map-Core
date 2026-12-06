"""Adjacent generated headerless records; no manufacturer data."""
import struct
import unittest
from ecu_map_core import fit_layout_catalog,recover_headerless_gaps,recover_headerless_chains
from ecu_map_core.context_transfer import mapped_digest
from test_layout_catalog import fixture


def generated(shapes=((3,5),(2,7)),bad=False):
    base=3000;raw=bytearray(b"\xf1"*8);anchors=[];truth=[]
    for j,(ny,nx) in enumerate(shapes):
        start=base+len(raw)
        x=[100+13*i for i in range(nx)]
        if bad and j==1:x[2]=0
        y=[3+2*i for i in range(ny)]
        raw.extend(struct.pack("<"+str(nx)+"H"+str(ny)+"B",*x,*y))
        at=base+len(raw);anchors.append(at)
        raw.extend(struct.pack("<"+str(nx*ny)+"h",*([-10-j]*(nx*ny))))
        truth.append((at,[ny,nx],start,base+len(raw)))
    end=base+len(raw);raw.extend(b"\xf2"*8)
    seg=[(base,bytes(raw))];digest=mapped_digest(seg)
    bounds=dict(address_kind="mapped_addresses",image_sha256=digest,spans=[[base,base+8],[end,end+8]])
    pointers=dict(address_kind="mapped_addresses",image_sha256=digest,addresses=anchors)
    return seg,bounds,pointers,truth


class ChainTests(unittest.TestCase):
    def setUp(self):
        src,doc=fixture();self.catalog=fit_layout_catalog(src,doc)

    def test_multiple_records_recovered(self):
        for shapes in (((3,5),(2,7)),((3,5),(2,7),(5,9)),((2,3),(3,5),(2,7),(5,9))):
            seg,bounds,pointers,truth=generated(shapes)
            old=recover_headerless_gaps(seg,bounds,self.catalog,payload_starts=pointers["addresses"])
            self.assertFalse(any((r["address"],r["shape"]) in [(a,s) for a,s,_,_ in truth] for r in old["candidates"]+old["ambiguous"]))
            result=recover_headerless_chains(seg,bounds,self.catalog,pointers)
            self.assertEqual([(r["address"],r["shape"],r["record_start"],r["record_end"]) for r in result["candidates"]],truth)
            self.assertEqual(result["ambiguous"],[])
            self.assertTrue(all(not r["verified_axes"] and r["name"] is None for r in result["candidates"]))

    def test_ambiguity_graph_not_exponential(self):
        seg,bounds,pointers,truth=generated()
        p=dict(self.catalog["profiles"][0],datatype="uint16")
        catalog=dict(self.catalog,profiles=[self.catalog["profiles"][0],p])
        out=recover_headerless_chains(seg,bounds,catalog,pointers)
        self.assertEqual(out["candidates"],[])
        self.assertEqual(out["chains"][0]["complete_paths_capped"],2)
        self.assertEqual(len(out["ambiguous"]),4)
        self.assertEqual({r["datatype"] for r in out["ambiguous"]},{"int16","uint16"})

    def test_invalid_missing_anchors_and_limits(self):
        seg,bounds,pointers,_=generated(bad=True)
        self.assertEqual(recover_headerless_chains(seg,bounds,self.catalog,pointers)["candidates"],[])
        seg,bounds,pointers,_=generated()
        self.assertEqual(recover_headerless_chains(seg,bounds,self.catalog,dict(pointers,addresses=[]))["chains"],[])
        missing=dict(pointers,addresses=pointers["addresses"][:1])
        self.assertEqual(recover_headerless_chains(seg,bounds,self.catalog,missing)["candidates"],[])
        base,raw=seg[0];split=[(base,raw[:20]),(base+21,raw[21:])]
        digest=mapped_digest(split)
        self.assertEqual(recover_headerless_chains(split,dict(bounds,image_sha256=digest),self.catalog,dict(pointers,image_sha256=digest))["chains"],[])
        for kwargs in (dict(max_edges=1),dict(max_states=1),dict(max_checks=1),dict(max_cells=1)):
            with self.assertRaises(ValueError):recover_headerless_chains(seg,bounds,self.catalog,pointers,**kwargs)
        for bad in (dict(pointers,image_sha256="wrong"),dict(pointers,addresses=[999]),dict(pointers,addresses=[pointers["addresses"][0]]*2)):
            with self.assertRaises(ValueError):recover_headerless_chains(seg,bounds,self.catalog,bad)


if __name__=="__main__":unittest.main()
