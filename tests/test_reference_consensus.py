"""Consensus tests with independently generated metadata and bytes."""
import copy
import unittest
from ecu_map_core import fuse_neighborhood_transfers,transfer_neighborhood_records
from ecu_map_core.context_transfer import mapped_digest
from test_neighborhood_transfer import fixture


def document(target,digest,rows,*,lineage=True):
    return dict(backend="neighborhood_reference_transfer",address_kind="mapped_addresses",
                image_sha256=mapped_digest(target),source_image_sha256=digest,same_lineage=lineage,
                candidates=rows,ambiguous=[],truncated=False)


class ConsensusTests(unittest.TestCase):
    def test_real_transfer_composition(self):
        old,new,defs=fixture()
        a=transfer_neighborhood_records(old,new,defs,same_lineage=True)
        shift=40000;other=[(p+shift,b) for p,b in old]
        meta=copy.deepcopy(defs);meta["image_sha256"]=mapped_digest(other)
        for r in meta["candidates"]:
            r["address"]+=shift;r["record_start"]+=shift
            for ax in r["axes"]:ax["address"]+=shift
        b=transfer_neighborhood_records(other,new,meta,same_lineage=True)
        result=fuse_neighborhood_transfers(new,[a,b],min_sources=2)
        self.assertEqual(len(result["candidates"]),3)
        self.assertTrue(all(r["named_source_count"]==2 and r["all_axes_located"] and r["name"] for r in result["candidates"]))
        with self.assertRaises(ValueError):fuse_neighborhood_transfers(new,[a,a])
        b["same_lineage"]=False
        result=fuse_neighborhood_transfers(new,[a,b],min_sources=2)
        self.assertTrue(all(r["name"] is None for r in result["candidates"]))

    def test_layout_and_location_conflicts(self):
        target=[(100,bytes(1000))]
        r=dict(address=400,shape=[3,4],datatype="uint16",byte_order="little",
               name="generated",name_alternatives=["generated"],storage_order="ROW_DIR",
               axes=[dict(address=120,count=4,datatype="uint16",byte_order="little"),
                     dict(address=200,count=3,datatype="uint16",byte_order="little")])
        a=copy.deepcopy(r);a["axes"][1]["address"]=None
        b=copy.deepcopy(r);b["axes"][0]["address"]=None
        da=document(target,"a"*64,[a]);db=document(target,"b"*64,[b])
        partial=fuse_neighborhood_transfers(target,[da,db])["candidates"][0]
        self.assertFalse(partial["all_axes_located"]);self.assertEqual(partial["axes"],[])
        dc=document(target,"c"*64,[r])
        full=fuse_neighborhood_transfers(target,[da,db,dc])["candidates"][0]
        self.assertTrue(full["all_axes_located"])
        changed=copy.deepcopy(r);changed["axes"][1]["address"]=204
        conflict=fuse_neighborhood_transfers(target,[dc,document(target,"d"*64,[changed])])
        self.assertIsNone(conflict["ambiguous"][0]["name"])
        self.assertTrue(conflict["ambiguous"][0]["axis_conflict"])
        other=copy.deepcopy(r);other["address"]=500
        conflict=fuse_neighborhood_transfers(target,[dc,document(target,"e"*64,[other])])
        self.assertEqual(len(conflict["ambiguous"]),2)
        self.assertTrue(all(x["name"] is None for x in conflict["ambiguous"]))
        with self.assertRaises(ValueError):fuse_neighborhood_transfers(target,[dc],max_rows=0)


if __name__=="__main__":unittest.main()
