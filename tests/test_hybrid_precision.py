"""Generated precision-mode regression tests. No private firmware or model."""
import unittest
from unittest.mock import patch
import numpy as np
from ecu_map_core import recognize_hybrid,calibrate_hybrid_precision,evaluate_hybrid_precision
from ecu_map_core.hybrid_precision import precision_features,_digest
from ecu_map_core.context_transfer import mapped_digest
from test_hybrid import fake_studio,P

MODEL={"schema_version":3,"feature_count":48,"base":0.,
       "trees":[[[0,0.,0,0,2.,True]]]}


def row(at,score,studio=False):
    return dict(address=at,shape=[1,4],datatype="uint8",byte_order="not_applicable",
                sources=["studio"] if studio else ["inline"],rank_score=score)


def fold(base,group,good=True):
    seg=[(base,bytes(256))]
    rows=[row(base+10*i,.9,True) for i in range(4)]
    rows += [row(base+100,.95),row(base+120,.55),row(base+1,.99)]
    result=dict(backend="studio_and_independent_hybrid",address_kind="mapped_addresses",
                image_sha256=mapped_digest(seg),selection_mode="ranked",threshold=0,
                model_sha256=_digest(MODEL),scan_signature="synthetic",inline_scan_performed=True,
                inline_truncated=False,candidates=rows,rejected=[],unscored=[])
    defs=dict(result,candidates=[dict(r,reviewed=True,packed=True) for r in rows[:4]+([rows[4]] if good else [rows[5]])])
    return dict(group=group,segments=seg,ranked=result,definitions=defs)


class PrecisionTests(unittest.TestCase):
    def test_default_does_not_scan_unranked_inline(self):
        raw=bytes(range(32))
        with patch("ecu_map_core.studio_backend.recognize",side_effect=fake_studio),patch("ecu_map_core.hybrid.scan_inline_keys",side_effect=AssertionError("unexpected broad scan")):
            r=recognize_hybrid([(1000,raw)])
        self.assertEqual(r["selection_mode"],"precision")
        self.assertFalse(r["inline_scan_performed"])
        self.assertIsNone(r["raw_union_count"])
        self.assertTrue(all("studio" in x["sources"] for x in r["candidates"]))
        self.assertEqual(r["novel_accepted_count"],0)

    def test_raw_remains_available(self):
        raw=bytes([4,10,20,30,40,1,3,5,7,9,11,13,15,255,4,10,20,30,40,2,7,9,12])
        with patch("ecu_map_core.studio_backend.recognize",side_effect=fake_studio):
            r=recognize_hybrid([(1000,raw)],selection="raw",scan_options={"profiles":[P]})
        self.assertTrue(r["inline_scan_performed"])
        self.assertTrue(any(x["sources"]==["inline"] for x in r["candidates"]))

    def test_calibration_and_veto(self):
        folds=[fold(1000,"a"),fold(2000,"b")]
        p=calibrate_hybrid_precision(folds,MODEL,training_groups=["train"],min_additions=1)
        self.assertTrue(p["enabled"])
        from ecu_map_core.hybrid_precision import select_precision
        accepted,rejected,base,novel,shift=select_precision(folds[0]["segments"],folds[0]["ranked"],p)
        self.assertEqual((base,novel),(4,1))
        self.assertEqual(shift,[])
        self.assertIn(1100,[r["address"] for r in accepted])
        self.assertNotIn(1001,[r["address"] for r in accepted])
        r=dict(folds[0]["ranked"],candidates=accepted,rejected=rejected)
        m=evaluate_hybrid_precision(folds[0]["segments"],r,folds[0]["definitions"])
        self.assertEqual(m["selected"]["reference_agreement"],1)
        self.assertIsNone(m["selected"]["precision"])
        self.assertEqual(m["observed_union"]["candidates"],7)
        self.assertEqual(m["novel_selected"]["matches"],1)
        self.assertEqual(m["net_reference_gain"],1)
        self.assertEqual(m["baseline_removed"],0)
        changed=dict(folds[0]["ranked"],candidates=folds[0]["ranked"]["candidates"]+[row(1150,.99),row(1160,.99),row(1170,.99)])
        kept,_,base,novel,shift=select_precision(folds[0]["segments"],changed,p)
        self.assertEqual((base,novel),(4,0))
        self.assertIn("novel_per_mib",shift)
        disabled=calibrate_hybrid_precision([folds[0],fold(2000,"b",False)],MODEL,training_groups=["train"],min_additions=1)
        self.assertFalse(disabled["enabled"])
        with self.assertRaises(ValueError):calibrate_hybrid_precision(folds,MODEL,training_groups=["a"],min_additions=1)

    def test_competing_layout_veto_and_clear_winner(self):
        from ecu_map_core.hybrid_precision import select_precision,validate_policy
        def competing(base,group,score):
            f=fold(base,group)
            r=f["ranked"];r["candidates"].append(row(base+101,score))
            return f
        fs=[competing(1000,"a",.94),competing(2000,"b",.94)]
        bad=calibrate_hybrid_precision(fs,MODEL,training_groups=["train"],min_additions=1)
        self.assertFalse(bad["enabled"])
        self.assertEqual(bad["competition_reports"][0]["vetoed"],2)
        fs=[competing(1000,"a",.80),competing(2000,"b",.80)]
        good=calibrate_hybrid_precision(fs,MODEL,training_groups=["train"],min_additions=1)
        self.assertTrue(good["enabled"])
        validate_policy(good,MODEL,"synthetic")
        accepted,rejected,base,novel,shift=select_precision(fs[0]["segments"],fs[0]["ranked"],good)
        self.assertEqual((base,novel,shift),(4,1,[]))
        self.assertTrue(any(r["address"]==1101 and r["selection_reason"]=="competing_layout" for r in rejected))
        with self.assertRaises(ValueError):validate_policy(dict(good,schema_version=1),MODEL,"synthetic")
        # A dense competing population must fail closed, not truncate.
        for f in fs:f["ranked"]["candidates"].append(row(f["segments"][0][0]+102,.91))
        exhausted=calibrate_hybrid_precision(fs,MODEL,training_groups=["train"],min_additions=1,max_conflict_checks=1)
        self.assertFalse(exhausted["enabled"])
        self.assertTrue(exhausted["competition_reports"][0]["exhausted"])

    def test_calibration_preserves_baseline_agreement(self):
        fs=[fold(1000,"a"),fold(2000,"b")]
        for f in fs:
            # One correct and one incorrect novel key, and a perfect baseline.
            f["ranked"]["candidates"][-2]["rank_score"]=.95
        p=calibrate_hybrid_precision(fs,MODEL,training_groups=["train"],min_additions=2,max_novel_ratio=.5,target_agreement=.5)
        self.assertFalse(p["enabled"])
        self.assertEqual(p["calibration_targets"],[1.,1.])

    def test_soft_review_keeps_competing_alternatives_without_promotion(self):
        from ecu_map_core import rank_precision_review
        f=fold(1000,"a");r=f["ranked"]
        r["candidates"].append(row(1101,.94))
        r["candidates"].append(row(1140,.90))
        raw=rank_precision_review(f["segments"],r,budget=5,penalty=0)
        soft=rank_precision_review(f["segments"],r,budget=5)
        self.assertEqual(len(raw["candidates"]),5)
        self.assertEqual({v["address"] for v in raw["candidates"]},{v["address"] for v in soft["candidates"]})
        # The isolated .90 key outranks the nearly tied .95/.94 pair.
        self.assertLess([v["address"] for v in soft["candidates"]].index(1140),
                        [v["address"] for v in soft["candidates"]].index(1100))
        self.assertTrue(all(not v["promoted"] for v in soft["candidates"]))
        r=dict(r,selection_mode="precision",candidates=r["candidates"][:5],rejected=r["candidates"][5:])
        queue=rank_precision_review(f["segments"],r)
        self.assertNotIn(1100,[v["address"] for v in queue["candidates"]])
        self.assertTrue(all(v["source_bucket"]=="rejected" for v in queue["candidates"]))
        tied=next(v for v in queue["candidates"] if v["address"]==1101)
        self.assertEqual(tied["strongest_rival_score"],.95)
        with self.assertRaises(ValueError):rank_precision_review(f["segments"],dict(r,inline_truncated=True))
        with self.assertRaises(ValueError):rank_precision_review(f["segments"],r,penalty=-1)

    def test_training_population_and_benchmark(self):
        from ecu_map_core import prepare_precision_training,benchmark_hybrid_precision
        raw=bytes([4,10,20,30,40,1,3,5,7,9,11,13,15,255,4,10,20,30,40,2,7,9,12])
        seg=[(1000,raw)]
        defs=dict(address_kind="mapped_addresses",image_sha256=mapped_digest(seg),
                  candidates=[dict(row(1005,.9),reviewed=True,packed=True),
                              dict(row(1019,.9),reviewed=True,packed=True)])
        with patch("ecu_map_core.studio_backend.recognize",side_effect=fake_studio):
            r=recognize_hybrid(seg,selection="raw",scan_options={"profiles":[P]})
            train=prepare_precision_training(seg,r,defs)
            self.assertEqual(train["features"].shape,(len(r["candidates"]),70))
            self.assertEqual(train["matches"],2)
            novel=prepare_precision_training(seg,r,defs,novel_only=True)
            self.assertEqual(novel["matches"],1)
            self.assertTrue(novel["novel_only"])
            self.assertTrue(np.all(novel["features"][:,47]==0))
            benchmark=benchmark_hybrid_precision(seg,defs,repeats=1,scan_options={"profiles":[P]},verify_studio_source=False)
        self.assertEqual(benchmark["modes"]["raw"]["selected"]["matches"],2)
        self.assertEqual(benchmark["modes"]["studio_baseline"]["selected"]["matches"],1)
        self.assertGreater(benchmark["modes"]["raw"]["selected"]["candidates"],benchmark["modes"]["studio_baseline"]["selected"]["candidates"])
        with self.assertRaises(ValueError):prepare_precision_training(seg,dict(r,inline_truncated=True),defs)
        from ecu_map_core import fit_hybrid_precision_from_references
        f=dict(segments=seg,definitions=defs,group="source")
        with self.assertRaises(ValueError):fit_hybrid_precision_from_references([f],[f,f])

    def test_schema9_training_and_inference(self):
        from ecu_map_core import fit_precision_ranker
        from ecu_map_core.ranking import score_features
        x=np.zeros((100,70),np.float32);x[:,60]=np.linspace(0,1,100)
        model=fit_precision_ranker(x,x[:,60]>.5,initial_nonmatches=30,stratum_limit=30)
        self.assertEqual(model["schema_version"],9)
        self.assertGreater(score_features(x,model)[-1],score_features(x,model)[0])
        raw=bytes([4,10,20,30,40,1,3,5,7,9,11,13,15])
        with patch("ecu_map_core.studio_backend.recognize",side_effect=fake_studio):
            r=recognize_hybrid([(1000,raw)],model,selection="ranked",threshold=0,scan_options={"profiles":[P]})
        self.assertEqual(r["ranking_schema"],9)
        self.assertTrue(all(x["rank_score"] is not None for x in r["candidates"]))

    def test_affine_wrap_and_constant_are_evidence(self):
        raw=bytes([1,2,3,4,5,6,250,251,252,253,254,255,0,1,2,3,7,7,7,7])
        keys=[(1,1,4,"uint8","not_applicable"),(10,1,6,"uint8","not_applicable"),(16,1,4,"uint8","not_applicable")]
        x=precision_features(raw,keys,np.zeros((3,60),np.float32))
        self.assertEqual(x.shape,(3,70))
        self.assertEqual(x[0,60],0)
        self.assertEqual(x[0,65],1)
        self.assertEqual(x[0,66],1)
        self.assertEqual(x[1,62],1)
        self.assertEqual(x[2,63],1)
        self.assertTrue(np.isfinite(x).all())


if __name__=="__main__":unittest.main()
