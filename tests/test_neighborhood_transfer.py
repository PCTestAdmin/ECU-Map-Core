"""Generated relocation, independent axes and conflict fixtures."""
import random
import struct
import unittest
from ecu_map_core import transfer_neighborhood_records
from ecu_map_core.context_transfer import mapped_digest


def fixture():
    rng=random.Random(921)
    raw=bytearray(rng.randrange(256) for _ in range(1200))
    source=10000;target=20000;rows=[]
    for i,(p,a) in enumerate(((240,64),(544,384),(848,1080))):
        struct.pack_into("<4H",raw,a,100+i,200+i,300+i,400+i)
        struct.pack_into("<4H",raw,p,10+i,20+i,30+i,40+i)
        rows.append(dict(address=source+p,record_start=source+p,shape=[1,4],datatype="uint16",
                         byte_order="little",storage_order="ROW_DIR",name="generated_"+str(i),
                         axes=[dict(address=source+a,count=4,datatype="uint16",byte_order="little")],
                         reviewed=True,packed=True))
    old=[(source,bytes(raw))]
    changed=bytearray(raw)
    for p in (544,384):
        changed[p-64:p+72]=bytes([0xC7])*136
    struct.pack_into("<4H",changed,384,102,202,302,402)
    struct.pack_into("<4H",changed,544,12,22,32,42)
    new=[(target,bytes(changed))]
    return old,new,dict(address_kind="mapped_addresses",image_sha256=mapped_digest(old),candidates=rows)


class NeighborhoodTests(unittest.TestCase):
    def test_group_recovery_and_independent_external_axis(self):
        old,new,defs=fixture()
        out=transfer_neighborhood_records(old,new,defs,same_lineage=True)
        self.assertEqual(len(out["candidates"]),3)
        r=next(r for r in out["candidates"] if r["name"]=="generated_1")
        self.assertEqual(r["address"],20544)
        self.assertEqual(r["method"],"exact_neighbors")
        self.assertEqual(r["axes"][0]["address"],20384)
        self.assertEqual(r["axes"][0]["method"],"exact_neighbors")
        self.assertFalse(r["verified_function"])
        self.assertTrue(r["all_axes_located"])
        self.assertTrue(all(r["name"] is None for r in transfer_neighborhood_records(old,new,defs)["candidates"]))
        out=transfer_neighborhood_records(old,new,defs,same_lineage=True,max_gap=16)
        self.assertEqual(len(out["candidates"]),2)

    def test_ambiguity_gap_and_budgets(self):
        old,new,defs=fixture();base,raw=new[0]
        out=transfer_neighborhood_records(old,new+[(base+4000,raw)],defs,same_lineage=True)
        self.assertEqual(out["candidates"],[])
        gap=[(base,raw[:500]),(base+501,raw[501:])]
        out=transfer_neighborhood_records(old,gap,defs,same_lineage=True)
        self.assertFalse(any(r["name"]=="generated_1" for r in out["candidates"]))
        with self.assertRaises(ValueError):transfer_neighborhood_records(old,new,defs,max_search_bytes=1)
        with self.assertRaises(ValueError):transfer_neighborhood_records(old,new,defs,max_cells=1)
        with self.assertRaises(ValueError):transfer_neighborhood_records(old,new,dict(defs,image_sha256="wrong"))


if __name__=="__main__":unittest.main()
