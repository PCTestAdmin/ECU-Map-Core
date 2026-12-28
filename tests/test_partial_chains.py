"""Generated missing-anchor cases; no proprietary firmware or definitions."""
import struct
import unittest
from unittest.mock import patch

from ecu_map_core import (
    fit_layout_catalog, recover_headerless_chains,
    recover_partial_headerless_chains, recognize_unified,
)
from ecu_map_core.context_transfer import mapped_digest


def generated(missing=(), count=3, *, base=6000, width=4):
    # uint16 rising axis, int16 negative payload, exact records.
    raw = bytearray(b"\xf1"*8)
    anchors, truth = [], []
    for j in range(count):
        start = base + len(raw)
        raw.extend(struct.pack("<"+str(width)+"H", *(100+20*k+j for k in range(width))))
        at = base + len(raw)
        raw.extend(struct.pack("<"+str(width)+"h", *([-100-j]*width)))
        truth.append((at, [1,width], start, base+len(raw)))
        if j not in missing:
            anchors.append(at)
    end = base+len(raw)
    raw.extend(b"\xf2"*8)
    seg = [(base, bytes(raw))]
    digest = mapped_digest(seg)
    bounds = dict(address_kind="mapped_addresses", image_sha256=digest,
                  spans=[[base,base+8],[end,end+8]])
    pointers = dict(address_kind="mapped_addresses", image_sha256=digest, addresses=anchors)
    return seg, bounds, pointers, truth


def catalog():
    # Build a reviewed counted curve from a separate generated image.
    base = 1000
    data = struct.pack("<B4H4h",4,10,20,30,40,-1,-2,-3,-4)
    seg = [(base,data)]
    doc = dict(address_kind="mapped_addresses", image_sha256=mapped_digest(seg),
               candidates=[dict(reviewed=True,packed=True,external=False,
                                shape=[1,4],datatype="int16",byte_order="little",
                                record_start=base,address=base+9,
                                count_fields=[[0,"uint8","not_applicable",4]],
                                axes=[dict(address=base+1,count=4,datatype="uint16",byte_order="little")])])
    return fit_layout_catalog(seg,doc)


def key(row):
    return row["address"],row["shape"],row["record_start"],row["record_end"]


class PartialChainTests(unittest.TestCase):
    def setUp(self):
        self.catalog = catalog()

    def test_missing_begin_middle_end(self):
        for missing in ((0,), (1,), (2,)):
            with self.subTest(missing=missing):
                seg, bounds, pointers, truth = generated(missing)
                old = recover_headerless_chains(seg,bounds,self.catalog,pointers)
                self.assertEqual(old["candidates"],[])
                result = recover_partial_headerless_chains(seg,bounds,self.catalog,pointers)
                self.assertEqual([key(r) for r in result["candidates"]],truth)
                self.assertEqual(result["ambiguous"],[])
                inferred = [r for r in result["candidates"] if r["inferred_anchor"]]
                self.assertEqual([key(r) for r in inferred],[truth[missing[0]]])
                self.assertTrue(all(not r["payload_anchor_matched"] and r["observed_shape"] for r in inferred))
                self.assertTrue(all(not r["verified_function"] and not r["verified_axes"] and r["name"] is None
                                    for r in result["candidates"]))

    def test_mixed_width_map_matrix(self):
        from test_headerless_chains import generated as generated_maps
        from test_layout_catalog import fixture
        source,definitions=fixture()
        model=fit_layout_catalog(source,definitions)
        exact_old=exact_new=truth_count=inferred_count=0
        for shapes in (((3,4),(3,4),(3,4)),((3,5),(3,4),(2,7)),
                       ((3,4),(3,4),(5,9),(3,4))):
            for missing,shape in enumerate(shapes):
                if shape!=(3,4):
                    continue  # only reviewed shapes can be inferred
                with self.subTest(shapes=shapes,missing=missing):
                    seg,bounds,pointers,truth=generated_maps(shapes)
                    pointers=dict(pointers,addresses=[a for i,a in enumerate(pointers["addresses"]) if i!=missing])
                    strict=recover_headerless_chains(seg,bounds,model,pointers)
                    partial=recover_partial_headerless_chains(seg,bounds,model,pointers)
                    self.assertEqual([key(r) for r in partial["candidates"]],truth)
                    self.assertEqual(partial["ambiguous"],[])
                    self.assertEqual([key(r) for r in partial["candidates"] if r["inferred_anchor"]],[truth[missing]])
                    exact_old+=sum(key(r) in truth for r in strict["candidates"])
                    exact_new+=sum(key(r) in truth for r in partial["candidates"])
                    inferred_count+=sum(r["inferred_anchor"] for r in partial["candidates"])
                    truth_count+=len(truth)
        self.assertEqual((exact_old,exact_new,truth_count,inferred_count),(0,24,24,7))

    def test_two_missing_anchors_and_strict_parity(self):
        seg,bounds,pointers,truth=generated((0,2),count=4)
        one=recover_partial_headerless_chains(seg,bounds,self.catalog,pointers)
        self.assertEqual(one["chains"],[])
        two=recover_partial_headerless_chains(seg,bounds,self.catalog,pointers,max_missing_anchors=2)
        self.assertEqual([key(r) for r in two["candidates"]],truth)
        self.assertEqual(sum(r["inferred_anchor"] for r in two["candidates"]),2)
        seg,bounds,pointers,truth=generated()
        strict=recover_headerless_chains(seg,bounds,self.catalog,pointers)
        partial=recover_partial_headerless_chains(seg,bounds,self.catalog,pointers)
        self.assertEqual([key(r) for r in partial["candidates"]],[key(r) for r in strict["candidates"]])
        self.assertFalse(any(r["inferred_anchor"] for r in partial["candidates"]))

    def test_competing_datatypes_abstain(self):
        seg,bounds,pointers,truth=generated((1,))
        p=self.catalog["profiles"][0]
        model=dict(self.catalog,profiles=[p,dict(p,datatype="uint16")])
        out=recover_partial_headerless_chains(seg,bounds,model,pointers)
        self.assertEqual(out["candidates"],[])
        self.assertEqual(out["chains"][0]["complete_paths_capped"],2)
        self.assertEqual(len(out["ambiguous"]),6)
        self.assertEqual({r["datatype"] for r in out["ambiguous"]},{"int16","uint16"})
        self.assertEqual(sum(r["inferred_anchor"] for r in out["ambiguous"]),2)

    def test_alternate_record_counts_and_dead_end_pruning(self):
        # The same eight bytes can encode one four-point byte curve or two
        # two-point curves. A final observed anchor makes both full tilings
        # valid when the missing-anchor limit is two.
        base=7000;left=base+8
        data=bytes((1,2,3,4,5,6,7,8,20,30,1,1))
        seg=[(base,b"\xf1"*8+data+b"\xf2"*8)]
        digest=mapped_digest(seg);right=left+len(data)
        bounds=dict(address_kind="mapped_addresses",image_sha256=digest,spans=[[base,left],[right,right+8]])
        pointers=dict(address_kind="mapped_addresses",image_sha256=digest,addresses=[left+10])
        p=dict(self.catalog["profiles"][0],shape=[1,2],datatype="uint8",
               byte_order="not_applicable",axes=[["uint8","not_applicable","rising"]])
        model=dict(self.catalog,profiles=[p,dict(p,shape=[1,4])])
        one=recover_partial_headerless_chains(seg,bounds,model,pointers)
        # One missing anchor: two-short-curve paths exceed the limit.
        self.assertEqual(one["chains"][0]["complete_paths_capped"],1)
        self.assertEqual([r["shape"] for r in one["candidates"]],[[1,4],[1,2]])
        self.assertEqual(one["ambiguous"],[])
        two=recover_partial_headerless_chains(seg,bounds,model,pointers,max_missing_anchors=2)
        self.assertEqual(two["candidates"],[])
        self.assertEqual(two["chains"][0]["complete_paths_capped"],2)
        self.assertTrue(any(r["record_start"]==left and r["shape"]==[1,2] and r["inferred_anchor"]
                            for r in two["ambiguous"]))
        self.assertTrue(any(r["record_start"]==left and r["shape"]==[1,4] and r["inferred_anchor"]
                            for r in two["ambiguous"]))
        self.assertEqual(sum(r["address"]==left+10 for r in two["ambiguous"]),1)

    def test_no_anchor_wrong_anchor_and_unreviewed_shape(self):
        seg,bounds,pointers,truth=generated((0,1,2))
        out=recover_partial_headerless_chains(seg,bounds,self.catalog,pointers)
        self.assertEqual(out["diagnostics"]["rejected"],{"no_payload_anchors":1})
        seg,bounds,pointers,truth=generated((1,))
        wrong=dict(pointers,addresses=[truth[0][0],truth[1][0]+1,truth[2][0]])
        out=recover_partial_headerless_chains(seg,bounds,self.catalog,wrong)
        self.assertEqual(out["chains"],[])
        seg,bounds,pointers,truth=generated((1,),width=5)
        out=recover_partial_headerless_chains(seg,bounds,self.catalog,pointers)
        self.assertEqual(out["chains"],[])

    def test_unified_opt_in_and_evidence(self):
        seg,bounds,pointers,truth=generated((1,))
        # Isolate the headerless stage; unrelated scanners are independently
        # tested and may report extra overlapping calibration hypotheses.
        empty=dict(address_kind="mapped_addresses",image_sha256=mapped_digest(seg),candidates=[])
        with patch("ecu_map_core.fast_scan.scan_inline_keys",return_value=(set(),dict(truncated=False))), \
                patch("ecu_map_core.layout_catalog.scan_layout_catalog",return_value=empty):
            kwargs=dict(catalog=self.catalog,boundaries=bounds,payload_anchors=pointers)
            strict=recognize_unified(seg,**kwargs)
            self.assertEqual(strict["candidates"],[])
            result=recognize_unified(seg,**kwargs,partial_chain_options={})
            self.assertEqual(len(result["candidates"]),3)
            hit=next(r for r in result["candidates"] if r["address"]==truth[1][0])
            self.assertFalse(hit["blind_detected"])
            self.assertTrue(hit["reference_assisted"])
            self.assertTrue(hit["observations"][0]["observation"]["inferred_anchor"])
            self.assertEqual(result["stages"]["headerless"]["inferred_candidates"],1)
            self.assertEqual(result["stages"]["headerless"]["mode"],"partial_chains")
        with self.assertRaises(ValueError):
            recognize_unified(seg,partial_chain_options={})

    def test_sparse_identity_and_budgets(self):
        seg,bounds,pointers,truth=generated((1,))
        base,raw=seg[0]
        split=[(base,raw[:30]),(base+31,raw[31:])]
        digest=mapped_digest(split)
        out=recover_partial_headerless_chains(split,dict(bounds,image_sha256=digest),
              self.catalog,dict(pointers,image_sha256=digest))
        self.assertEqual(out["chains"],[])
        for kwargs in (dict(max_edges=1),dict(max_states=1),dict(max_checks=1),
                       dict(max_cells=1),dict(max_missing_anchors=0),dict(max_missing_anchors=True)):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                recover_partial_headerless_chains(seg,bounds,self.catalog,pointers,**kwargs)
        for doc in (dict(pointers,image_sha256="wrong"),dict(pointers,addresses=[-1]),
                    dict(pointers,addresses=[pointers["addresses"][0]]*2)):
            with self.assertRaises(ValueError):
                recover_partial_headerless_chains(seg,bounds,self.catalog,doc)


if __name__ == "__main__":
    unittest.main()
