import math
import random
import unittest
import numpy as np
from ecu_map_core.context_transfer import mapped_digest
from ecu_map_core.code_ranker import (code_candidate_features,fit_code_ranker,
                                      score_code_features,rank_code_descriptors)


def descriptor_result(raw):
    segments=[(1000,raw)]
    row={'address':1064,'data_offset':64,'shape':[2,4],'datatype':'uint16',
         'byte_order':'little','end_offset':80,
         'axes':[{'address':1040,'offset':40,'count':4,'width':2,'header_address':1038,
                  'header_offset':38,'datatype_hypotheses':['uint16','int16'],'byte_order':'little',
                  'numeric_summary':{'first':1.,'last':7.,'span':6.,
                    'zero_step_fraction':0.,'nondecreasing_fraction':1.,'step_regularity':1.}},
                 {'address':1050,'offset':50,'count':2,'width':2,'header_address':1048,
                  'header_offset':48,'datatype_hypotheses':['uint16','int16'],'byte_order':'little',
                  'numeric_summary':{'first':2.,'last':4.,'span':2.,
                    'zero_step_fraction':0.,'nondecreasing_fraction':1.,'step_regularity':1.}}],
         'routine_offset':120,'routine_group_id':120,'call_sites':[8,20],
         'pointer_descriptor':False,'record':True,'prelookup':False,'pre_scope':'',
         'axis_state':'','curve_mode':'','routine_cell_width_known':True,
         'routine_cell_signed_known':False,'width_source':'routine_load',
         'type_ambiguous':True,'verified_function':False,'verified_axes':False}
    return segments,{'schema_version':1,'backend':'studio_code_descriptors',
        'address_kind':'mapped_addresses','image_sha256':mapped_digest(segments),
        'candidates':[row],'unresolved':[],'segment_reports':[],'verified_function':False}


class CodeRankerTests(unittest.TestCase):
    def test_feature_contract(self):
        raw=random.Random(44).randbytes(256)
        segments,result=descriptor_result(raw)
        rows,x=code_candidate_features(segments,result)
        self.assertEqual(len(rows),1)
        self.assertEqual(x.shape,(1,74))
        self.assertTrue(np.isfinite(x).all())
        self.assertAlmostEqual(float(x[0,38+5]),math.log1p(2),places=6)
        self.assertEqual(x[0,38+6],1.)
        with self.assertRaises(ValueError):
            code_candidate_features(segments,dict(result,image_sha256='wrong'))
        bad=dict(result,candidates=[dict(result['candidates'][0],datatype='float32')])
        with self.assertRaises(ValueError):
            code_candidate_features(segments,bad)

    def test_portable_tree(self):
        model={'schema_version':2,'backend':'code_extra_trees','feature_count':74,
               'trees':[[[0,.5,1,2,0.,False],[0,0.,0,0,.1,True],[0,0.,0,0,.9,True]]]}
        x=np.zeros((2,74),np.float32);x[1,0]=1.
        self.assertTrue(np.allclose(score_code_features(x,model),[.1,.9]))
        with self.assertRaises(ValueError):
            score_code_features(np.zeros((1,73)),model)
        with self.assertRaises(ValueError):
            score_code_features(np.zeros((1,74)),dict(model,backend='wrong'))

    def test_training_parity(self):
        x=np.zeros((120,74),np.float32)
        x[:,0]=np.linspace(0,1,120)
        x[:,38]=np.sin(np.linspace(0,4,120))
        y=x[:,0]>.55
        model=fit_code_ranker(x,y,n_estimators=50)
        self.assertEqual(model['backend'],'code_extra_trees')
        self.assertEqual(len(model['trees']),50)
        s=score_code_features(x,model)
        self.assertGreater(float(s[-1]),float(s[0]))

    def test_rank_keeps_hybrid_separate(self):
        raw=random.Random(55).randbytes(256)
        segments,result=descriptor_result(raw)
        model={'schema_version':2,'backend':'code_extra_trees','feature_count':74,
               'trees':[[[0,0.,0,0,.8,True]]]}
        key={'address':1064,'shape':[2,4],'datatype':'uint16','byte_order':'little'}
        hybrid={'backend':'studio_and_independent_hybrid','address_kind':'mapped_addresses',
                'image_sha256':mapped_digest(segments),'candidates':[],
                'rejected':[key],'unscored':[]}
        ranked=rank_code_descriptors(segments,result,model,threshold=.5,hybrid=hybrid)
        self.assertEqual(len(ranked['candidates']),1)
        self.assertEqual(ranked['candidates'][0]['blind_status'],'rejected')
        self.assertEqual(ranked['new_candidates'],[])
        self.assertEqual(hybrid['candidates'],[])
        ranked=rank_code_descriptors(segments,result,model,threshold=.5)
        self.assertEqual(ranked['candidates'][0]['blind_status'],'not_compared')
        with self.assertRaises(ValueError):
            rank_code_descriptors(segments,result,model,hybrid=dict(hybrid,image_sha256='bad'))


    def test_empty_and_outside_geometry(self):
        raw=random.Random(44).randbytes(1024)
        segments,result=descriptor_result(raw)
        model={'schema_version':2,'backend':'code_extra_trees','feature_count':74,
               'trees':[[[0,0.,0,0,.8,True]]]}
        empty=dict(result,candidates=[],segment_reports=[{'status':'not_supported'}])
        self.assertEqual(code_candidate_features(segments,empty)[1].shape,(0,74))
        ranked=rank_code_descriptors(segments,empty,model)
        self.assertEqual(ranked['candidates'],[])
        self.assertEqual(ranked['segment_reports'],empty['segment_reports'])
        big=dict(result['candidates'][0],address=1200,shape=[1,65])
        one=dict(result['candidates'][0],address=1400,shape=[2,1])
        mixed=dict(result,candidates=result['candidates']+[big,one])
        ranked=rank_code_descriptors(segments,mixed,model)
        self.assertEqual(len(ranked['candidates']),1)
        self.assertEqual(len(ranked['unscored']),2)
        self.assertEqual(ranked['raw_candidate_count'],3)
        self.assertEqual(len(rank_code_descriptors(segments,dict(result,candidates=[big]),model)['unscored']),1)
        with self.assertRaises(ValueError):
            rank_code_descriptors(segments,empty,dict(model,schema_version=1))

    def test_segment_qualified_routines(self):
        raw=random.Random(44).randbytes(256)
        segments,result=descriptor_result(raw)
        first=dict(result['candidates'][0],scan_base_address=1000)
        second=dict(first,address=2064,scan_base_address=2000)
        third=dict(first,address=1080)
        unknown=dict(first,address=1096,routine_group_id=None)
        segments.append((2000,raw))
        result=dict(result,image_sha256=mapped_digest(segments),candidates=[first,second,third,unknown])
        rows,x=code_candidate_features(segments,result)
        values={r['address']:float(v[56]) for r,v in zip(rows,x)}
        for address,n in [(1064,2),(1080,2),(1096,0),(2064,1)]:
            self.assertAlmostEqual(values[address],math.log1p(n),places=6)


if __name__=='__main__':unittest.main()
