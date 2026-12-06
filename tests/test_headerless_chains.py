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
            self.assertEqual(result["consensus_candidates"],[])
            self.assertTrue(all(r["record_consensus"] for r in result["candidates"]))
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
        self.assertEqual(out["consensus_candidates"],[])
        self.assertEqual(out["chains"][0]["consensus_records"],0)
        self.assertTrue(all(not r["record_consensus"] for r in out["ambiguous"]))

    def test_consensus_in_partially_ambiguous_chain(self):
        # A three-point byte curve followed by a mixed-width map. Only the
        # map has signed/unsigned alternatives. All bytes are generated.
        base=4000;left=base+8
        curve=bytes((10,20,30,1,2,3))
        table=struct.pack("<5H3B15h",100,113,126,139,152,3,5,7,*([-10]*15))
        end=left+len(curve)+len(table)
        seg=[(base,b"\xf1"*8+curve+table+b"\xf2"*8)]
        digest=mapped_digest(seg)
        bounds=dict(address_kind="mapped_addresses",image_sha256=digest,
                    spans=[[base,left],[end,end+8]])
        pointers=dict(address_kind="mapped_addresses",image_sha256=digest,
                      addresses=[left+3,left+len(curve)+13])
        p=self.catalog["profiles"][0]
        curve_profile=dict(p,shape=[1,3],datatype="uint8",byte_order="not_applicable",
                           axes=[["uint8","not_applicable","rising"]])
        catalog=dict(self.catalog,profiles=[p,dict(p,datatype="uint16"),curve_profile])
        out=recover_headerless_chains(seg,bounds,catalog,pointers)
        self.assertEqual(out["candidates"],[])
        self.assertEqual(len(out["ambiguous"]),3)
        self.assertEqual(out["chains"][0]["complete_paths_capped"],2)
        self.assertEqual(out["chains"][0]["consensus_records"],1)
        self.assertEqual(len(out["consensus_candidates"]),1)
        row=out["consensus_candidates"][0]
        self.assertEqual((row["address"],row["shape"],row["datatype"]),(left+3,[1,3],"uint8"))
        self.assertFalse(row["chain_unique"])
        self.assertTrue(row["record_consensus"])
        self.assertFalse(row["verified_axes"])
        self.assertFalse(row["verified_function"])
        self.assertIn(row,out["ambiguous"])
        self.assertTrue(all(not r["record_consensus"] for r in out["ambiguous"] if r["chain_index"]==1))
        # An incomplete chain cannot yield consensus, even for its first record.
        no_path=recover_headerless_chains(seg,bounds,catalog,dict(pointers,addresses=[left+3]))
        self.assertEqual(no_path["consensus_candidates"],[])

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
