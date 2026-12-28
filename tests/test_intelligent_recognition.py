"""Synthetic, independently generated images only."""
import json
import struct
import unittest
from ecu_map_core import (axis_fingerprint,compare_axis_fingerprints,surface_evidence,
                          fit_affine_scaling,fit_recognition_profiles,
                          review_intelligent_candidates,recognize_unified)
from ecu_map_core.context_transfer import mapped_digest
from test_layout_catalog import fixture


def distinct_fixture(base,variant):
    # Synthetic firmware identifier outside the calibration record, so
    # identical calibration payloads can occur in different software images.
    seg,doc=fixture(base=base,variant=variant)
    seg=[(base,seg[0][1]+struct.pack("<I",base))]
    doc["image_sha256"]=mapped_digest(seg)
    return seg,doc


def source(base,variant,version,*,negative=True,unit="synthetic",identity="table"):
    seg,doc=distinct_fixture(base,variant)
    r=doc["candidates"][0]
    r.update(verdict="positive",identity=identity,storage_order="ROW_DIR",
             physical_values=[v*.5-2 for v in range(variant,variant+12)],unit=unit)
    if negative:
        doc["candidates"].append(dict(address=r["address"],shape=[1,12],
                          datatype="int16",byte_order="little",reviewed=True,verdict="negative"))
    return dict(segments=seg,definitions=doc,family="generated",version=version)


def target(base=4000,variant=3):
    seg,doc=distinct_fixture(base,variant)
    row=doc["candidates"][0];row.update(storage_order="ROW_DIR")
    row["observations"]=[dict(stage="inline",bucket="candidates",stage_complete=True,observation={})]
    bad=dict(address=row["address"],shape=[1,12],datatype="int16",byte_order="little",
             observations=row["observations"])
    return seg,dict(doc,candidates=[],review=[row,bad])


class NumericalTests(unittest.TestCase):
    def test_axis_fingerprints(self):
        a=[10,20,45,80]
        self.assertEqual(axis_fingerprint(a),axis_fingerprint([v*3+100 for v in a]))
        self.assertIsNone(axis_fingerprint([1,1,3]))
        self.assertIsNone(compare_axis_fingerprints(a,a[::-1]))
        match=compare_axis_fingerprints(a,[0]+a+[100],allow_partial=True)
        self.assertEqual(match["window_start"],1)
        self.assertAlmostEqual(match["distance"],0)
        self.assertTrue(compare_axis_fingerprints([0,1,2,3],[0,2,4,6,8],allow_partial=True)["ambiguous"])

    def test_surface_profiles_and_spikes(self):
        smooth=[x+3*y for y in range(4) for x in range(5)]
        noisy=smooth[:];noisy[7]=100;noisy[12]=-100
        self.assertGreater(surface_evidence(smooth,[4,5])["score"],surface_evidence(noisy,[4,5])["score"])
        self.assertIsNone(surface_evidence([42]*20,[4,5])["score"])
        self.assertEqual(surface_evidence([x for col in zip(*[smooth[i:i+5] for i in range(0,20,5)]) for x in col],
                                         [4,5],storage_order="COLUMN_DIR")["profile"],
                         surface_evidence(smooth,[4,5])["profile"])

    def test_affine_scaling(self):
        x=list(range(10));y=[2.5*v-7 for v in x]
        fit=fit_affine_scaling(x,y)
        self.assertAlmostEqual(fit["factor"],2.5);self.assertAlmostEqual(fit["offset"],-7)
        self.assertIsNone(fit_affine_scaling(x,[v*v for v in x]))
        self.assertIsNone(fit_affine_scaling([1,1,2,3],[1,2,3,4]))
        self.assertIsNone(fit_affine_scaling([1,2,3],[1,2,3]))


class EnsembleTests(unittest.TestCase):
    def setUp(self):
        self.a=source(1000,0,"v1");self.b=source(2000,1,"v2")
        self.model=fit_recognition_profiles([self.a,self.b])
        self.options=dict(profiles=self.model,family="generated",target_version="v3")

    def test_competing_curve_rejected_and_table_preferred(self):
        seg,doc=target(4000,1)
        out=review_intelligent_candidates(seg,doc,**self.options)
        self.assertEqual([r["shape"] for r in out["preferred"]],[[3,4]])
        self.assertEqual(out["preferred"][0]["positive_versions"],2)
        self.assertTrue(next(r for r in out["candidates"] if r["shape"]==[1,12])["negative_veto"])
        # v1 range does not cover this shifted target: no scale extrapolation.
        self.assertIsNone(out["preferred"][0]["scale_hypothesis"])
        json.dumps(out,allow_nan=False)
        self.assertEqual(doc["candidates"],[])

    def test_scaling_consensus_and_unit_conflict(self):
        a=source(1000,0,"v1");b=source(2000,0,"v2")
        seg,doc=target(4000,0)
        opts=dict(self.options,profiles=fit_recognition_profiles([a,b]))
        out=review_intelligent_candidates(seg,doc,**opts)
        self.assertAlmostEqual(out["preferred"][0]["scale_hypothesis"]["factor"],.5)
        b["definitions"]["candidates"][0]["unit"]="other"
        opts["profiles"]=fit_recognition_profiles([a,b])
        self.assertIsNone(review_intelligent_candidates(seg,doc,**opts)["preferred"][0]["scale_hypothesis"])

    def test_version_and_digest_leakage_and_negative_abstention(self):
        seg,doc=target()
        for opts in (dict(self.options,target_version="v1"),dict(self.options,family="unknown"),
                     dict(self.options,profiles=fit_recognition_profiles([self.a]))):
            self.assertEqual(review_intelligent_candidates(seg,doc,**opts)["preferred"],[])
        seg,doc=target(1000,0)
        self.assertEqual(review_intelligent_candidates(seg,doc,**self.options)["preferred"],[])
        with self.assertRaises(ValueError):fit_recognition_profiles([self.a,self.a])
        with self.assertRaises(ValueError):fit_recognition_profiles([dict(self.a,definitions=dict(self.a["definitions"],image_sha256="bad"))])

    def test_competing_identity_conflict(self):
        c=source(3000,0,"v3",identity="other")
        d=source(5000,1,"v4",identity="other")
        model=fit_recognition_profiles([self.a,self.b,c,d])
        seg,doc=target()
        out=review_intelligent_candidates(seg,doc,**dict(self.options,profiles=model,target_version="v5"))
        self.assertEqual(out["preferred"],[])

    def test_layout_conflict_incomplete_and_budget(self):
        seg,doc=target()
        doc["truncated"]=True
        self.assertEqual(review_intelligent_candidates(seg,doc,**self.options)["preferred"],[])
        doc["truncated"]=False;doc["review"][0]["layout_conflict"]=True
        self.assertEqual(review_intelligent_candidates(seg,doc,**self.options)["preferred"],[])
        with self.assertRaises(RuntimeError):review_intelligent_candidates(seg,doc,**self.options,max_cells=4)
        with self.assertRaises(RuntimeError):review_intelligent_candidates(seg,doc,**self.options,max_comparisons=1)

    def test_unified_inline_and_generated_rival(self):
        seg,truth=fixture(base=4000,variant=1)
        opts=dict(profiles=[(2,"uint8","uint16","uint8","int16")],min_axis=3,max_axis=4)
        out=recognize_unified(seg,scan_options=opts,intelligence_options=dict(self.options,
                             alternative_layouts=[((1,12),"int16","little")]))
        at=truth["candidates"][0]["address"]
        rows=[r for r in out["intelligence"]["candidates"] if r["address"]==at]
        self.assertEqual(len(rows),2)
        self.assertTrue(any(r["status"]=="preferred_review_hypothesis" and len(r["axis_fingerprints"])==2 for r in rows))
        self.assertTrue(any(r["generated_alternative"] and r["negative_veto"] for r in rows))
        self.assertEqual(len(out["candidates"]),1)
        self.assertNotIn("intelligence",recognize_unified(seg,scan_options=opts))

    def test_axis_reuse_count_distinct_payload(self):
        a,doc=target(4000,1);b,other=target(5000,1)
        seg=a+b;rows=doc["review"]+other["review"]
        out=review_intelligent_candidates(seg,dict(doc,review=rows,image_sha256=mapped_digest(seg)),**self.options)
        self.assertEqual(len(out["preferred"]),2)
        self.assertTrue(all(r["reused_axis_payloads"]==1 for r in out["preferred"]))


    def test_equal_typed_competitors_abstain(self):
        seg,doc=target(4000,1)
        other=dict(doc["review"][0],datatype="uint16")
        doc["review"].append(other)
        out=review_intelligent_candidates(seg,doc,**self.options)
        self.assertEqual(out["preferred"],[])

    def test_learned_geometry_generated_and_no_synthetic_promotion(self):
        seg,doc=target(4000,1)
        doc["review"]=doc["review"][1:]
        out=review_intelligent_candidates(seg,doc,**self.options,learned_alternatives=True)
        self.assertEqual(out["diagnostics"]["generated_candidates"],1)
        self.assertEqual(out["preferred"],[])

    def test_same_version_does_not_inflate_evidence(self):
        other=source(3000,1,"v1")
        model=fit_recognition_profiles([self.a,other])
        seg,doc=target()
        out=review_intelligent_candidates(seg,doc,**dict(self.options,profiles=model))
        self.assertEqual(out["preferred"],[])
        self.assertEqual(max(r["positive_versions"] for r in out["candidates"]),1)


if __name__=="__main__":unittest.main()
