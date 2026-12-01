"""All knowledge retrieval fixtures are synthetic."""
import tempfile
import copy
import numpy as np
from ecu_map_core.knowledge_similarity import SimilarityIndex
from ecu_map_core.semantic import fingerprint
import struct
import unittest
from pathlib import Path
from ecu_map_core import KnowledgeBase,prioritize_review
from ecu_map_core.context_transfer import mapped_digest
from ecu_map_core.context_namer import build_naming_context


def example(n=8,variant=0,kind=0):
    x=[100+round(i*700/(n-1)) for i in range(n)]
    y=[20,40,60,80]
    z=[int(round(300+v/2+w*3+variant)) if kind==0 else int(round(1500-v/2+w*2+variant)) for w in y for v in x]
    return dict(axes=[x,y],values=z,datatype="UWORD",storage_order="ROW_DIR")


def mapped(e,base=10000,name="synthetic_a",reviewed=True):
    nx=len(e["axes"][0]);ny=len(e["axes"][1])
    raw=struct.pack("<"+"H"*(nx+ny+nx*ny),*e["axes"][0],*e["axes"][1],*e["values"])
    segments=[(base,raw)]
    row=dict(address=base+2*(nx+ny),shape=[ny,nx],datatype="uint16",byte_order="little",
             packed=True,storage_order="ROW_DIR",axes=[
                 dict(address=base,count=nx,datatype="uint16",byte_order="little"),
                 dict(address=base+2*nx,count=ny,datatype="uint16",byte_order="little")])
    result=dict(address_kind="mapped_addresses",image_sha256=mapped_digest(segments),candidates=[row])
    definitions=dict(result,candidates=[dict(row,name=name,reviewed=reviewed)])
    return segments,result,definitions


class SimilarityTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.db=KnowledgeBase(Path(self.tmp.name)/"db.sqlite3",create=True);self.addCleanup(self.db.close)
        for kind,name in ((0,"synthetic_a"),(1,"synthetic_b")):
            s,r,d=mapped(example(kind=kind),10000+kind*10000,name)
            self.db.ingest_reviewed(s,r,d,group="family",profile="test",reviewer="local",reference_id="generated")

    def test_resize_drift_and_negative_matrix(self):
        idx=self.db.similarity_index(profile="test")
        correct=old=wrong=unknown=0
        for kind in (0,1):
            name="synthetic_a" if kind==0 else "synthetic_b"
            for n in (6,8,12):
                for v in (1,5,12):
                    e=example(n,v,kind)
                    old+=self.db.identify(e,profile="test",group="family")["name_hypothesis"]==name
                    p=idx.search(e,group="family")
                    correct+=p["name_hypothesis"]==name
                    wrong+=p["name_hypothesis"] not in (None,name)
            for e in (dict(example(kind=kind),values=[x+20000 for x in example(kind=kind)["values"]]),
                      dict(example(kind=kind),axes=[list(reversed(example()["axes"][0])),example()["axes"][1]]),
                      dict(example(kind=kind),axes=[[x+3000 for x in example()["axes"][0]],example()["axes"][1]])):
                unknown+=idx.search(e,group="family")["name_hypothesis"] is None
        print("KNOWLEDGE_SIMILARITY exact=",old,"adaptive=",correct,"wrong=",wrong,"negative_abstain=",unknown,flush=True)
        self.assertEqual((old,correct,wrong,unknown),(0,18,0,6))
        self.assertIsNone(idx.search(example(12),group="family",allow_resize=False)["name_hypothesis"])
        self.assertIsNone(idx.search(example(12),group="other")["name_hypothesis"])
        self.assertIsNone(idx.search(example(12))["name_hypothesis"])

    def test_conflict_revoke_and_snapshot(self):
        s,r,d=mapped(example(),50000,"different")
        self.db.ingest_reviewed(s,r,d,group="other",profile="test",reviewer="local",reference_id="generated")
        idx=self.db.similarity_index(profile="test")
        self.assertEqual(idx.search(example(),group="family",limit=1)["status"],"ambiguous_similarity")
        obs=self.db.observations(profile="test")["rows"][-1]
        self.db.revoke(obs["id"],reason="withdrawn")
        fresh=self.db.similarity_index(profile="test")
        self.assertNotEqual(idx.snapshot_sha256,fresh.snapshot_sha256)
        self.assertEqual(fresh.search(example(),group="family")["name_hypothesis"],"synthetic_a")
        self.assertEqual(idx.search(example(),group="family")["status"],"ambiguous_similarity")

    def test_scan_rank_and_review_queue(self):
        idx=self.db.similarity_index(profile="test")
        s,r,d=mapped(example(12,5),90000)
        out=idx.scan(s,r)
        self.assertEqual(out["annotations"][0]["status"],"unattested_lineage")
        queue=prioritize_review(out)
        self.assertEqual(queue["pending"],1)
        self.assertFalse(queue["items"][0]["reviewed"])
        ranked=idx.rank_images(s,r)
        self.assertEqual(ranked["ranked"][0]["matched"],1)
        self.assertFalse(ranked["lineage_verified"])
        self.assertEqual(len(ranked["ranked"]),1)
        with self.assertRaises(ValueError):idx.scan(s,r,max_comparisons=1)
        with self.assertRaises(ValueError):idx.rank_images(s,r,max_comparisons=1)
        same=idx.scan(s,r,group="family")
        fake=dict(backend="fused_function_names",address_kind="mapped_addresses",image_sha256=out["image_sha256"],
                  annotations=[dict(r["candidates"][0],name_hypothesis="synthetic_b",status="learned_agreement")])
        self.assertEqual(prioritize_review(same,fake)["items"][0]["reason"],"knowledge_model_disagreement")
        with self.assertRaises(ValueError):prioritize_review(same,dict(fake,image_sha256="wrong"))
        self.assertEqual(prioritize_review(same)["pending"],0)


    def test_vectorized_parity_and_native_guard(self):
        rows=[]
        for i in range(40):
            e=example(6+i%7,i%13,i%2)
            if i%3==0:
                e=dict(e,axes=[e["axes"][0]],values=e["values"][:len(e["axes"][0])])
            if i%4==0:e=dict(e,axes=[list(reversed(x)) for x in e["axes"]])
            if i%5==0:e=dict(e,values=[100]*len(e["values"]))
            rows.append(dict(id=i,image_sha256=str(i),group="family",name=str(i%4),fingerprint=fingerprint(e),example=e))
        idx=SimilarityIndex(rows,profile="test")
        for r in rows:
            for resize in (True,False):
                a=idx.search(r["example"],group="family",engine="scalar",allow_resize=resize)
                b=idx.search(r["example"],group="family",engine="vectorized",allow_resize=resize)
                self.assertEqual((a["status"],a["name_hypothesis"],a["compared"]),(b["status"],b["name_hypothesis"],b["compared"]))
                self.assertEqual([x["observation_id"] for x in a["alternatives"]],[x["observation_id"] for x in b["alternatives"]])
                for x,y in zip(a["alternatives"],b["alternatives"]):
                    self.assertAlmostEqual(x["distance"],y["distance"],places=12)
        e=dict(axes=[list(range(64))],values=[100+i for i in range(64)],datatype="UWORD",storage_order="ROW_DIR")
        r=dict(id=100,image_sha256="a",group="family",name="ramp",fingerprint=fingerprint(e),example=e)
        idx=SimilarityIndex([r],profile="test")
        q=copy.deepcopy(e);q["values"][2]+=500
        self.assertEqual(idx.search(q,group="family",native_guard=False)["name_hypothesis"],"ramp")
        self.assertEqual(idx.search(q,group="family")["status"],"native_detail_conflict")

    def test_headerless_axis_anchor_recovery(self):
        idx=self.db.similarity_index(profile="test")
        s,r,d=mapped(example(8,5),90000)
        raw=b"\xA5"*31+s[0][1]+b"\xAA"*17;target=[(90000,raw)]
        out=idx.discover_axis_anchors(target,group="family",storage_order="ROW_DIR")
        self.assertEqual(len(out["candidates"]),1)
        self.assertEqual(out["candidates"][0]["address"],90000+31+24)
        self.assertEqual(out["candidates"][0]["name"],"synthetic_a")
        self.assertFalse(out["candidates"][0]["verified_function"])
        self.assertIsNone(idx.discover_axis_anchors(target,storage_order="ROW_DIR")["candidates"][0]["name"])
        self.assertEqual(idx.discover_axis_anchors(target,group="family")["candidates"],[])
        duplicate=idx.discover_axis_anchors(target+[(120000,raw)],group="family",storage_order="ROW_DIR")
        self.assertEqual(len(duplicate["ambiguous"]),2)
        self.assertTrue(all(x["name"] is None for x in duplicate["ambiguous"]))
        cut=31+24
        gap=idx.discover_axis_anchors([(90000,raw[:cut]),(100000,raw[cut:])],group="family",storage_order="ROW_DIR")
        self.assertEqual(gap["candidates"],[])
        with self.assertRaises(ValueError):idx.discover_axis_anchors(target,storage_order="ROW_DIR",max_search_bytes=1)


if __name__=="__main__":unittest.main()
