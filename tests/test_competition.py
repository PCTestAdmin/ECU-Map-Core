import unittest,itertools
import numpy as np
from ecu_map_core.competition import select_indices,select_hybrid_competitors

class CompetitionTests(unittest.TestCase):
    def test_global_beats_greedy(self):
        # Two shorter intervals jointly beat the single highest score.
        self.assertEqual(list(select_indices([0,0,4],[8,4,8],[.99,.85,.85],threshold=.5)),[1,2])
        self.assertEqual(list(select_indices([0,0,4],[8,4,8],[.99,.85,.85],threshold=.5,mode='start')),[0,2])

    def test_brute_force(self):
        rng=np.random.default_rng(42)
        for _ in range(50):
            a=rng.integers(0,20,8);z=a+rng.integers(1,10,8);s=rng.random(8);t=.3
            chosen=select_indices(a,z,s,threshold=t)
            valid=lambda q:all(s[i]>=t for i in q) and all(z[i]<=a[j] or z[j]<=a[i] for i,j in itertools.combinations(q,2))
            u=lambda q:sum(s[i]-t+1e-12 for i in q)
            best=max(u(q) for n in range(9) for q in itertools.combinations(range(8),n) if valid(q))
            self.assertTrue(valid(chosen));self.assertAlmostEqual(u(chosen),best)

    def test_bad_inputs(self):
        for a,z,s in [([1],[1],[.9]),([0],[3],[float('nan')]),([-1],[3],[.9])]:
            with self.assertRaises(ValueError):select_indices(a,z,s)
        self.assertEqual(len(select_indices([],[],[])),0)

    def test_hybrid_audit(self):
        def row(at,shape,s):return {'address':at,'shape':shape,'datatype':'uint8','byte_order':'not_applicable','rank_score':s}
        rows=[row(10,[1,8],.99),row(10,[1,4],.85),row(14,[1,4],.85),row(22,[1,4],.1)]
        hybrid={'backend':'studio_and_independent_hybrid','address_kind':'mapped_addresses','ranker_used':True,'inline_truncated':False,'image_sha256':'test','candidates':rows[:1],'rejected':rows[1:],'unscored':[]}
        out=select_hybrid_competitors(hybrid)
        self.assertEqual(len(out['candidates']),2);self.assertEqual(len(out['competing_alternatives']),1);self.assertEqual(len(out['below_threshold']),1)
        self.assertEqual(len(hybrid['candidates']),1)
        with self.assertRaises(ValueError):select_hybrid_competitors(dict(hybrid,inline_truncated=True))
