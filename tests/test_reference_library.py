import random
import unittest
from ecu_map_core.reference import HexImage, Reference
from ecu_map_core.reference_inventory import packed_reference, inventory
from ecu_map_core.landmark_alignment import align_linked_records
from ecu_map_core.context_transfer import mapped_digest
from ecu_map_core.reference_library import recognize_reference_library


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.layouts={
            'payload':['FNC_VALUES','1','UWORD','ROW_DIR','DIRECT'],
            'counted':['NO_AXIS_PTS_X','1','UBYTE','AXIS_PTS_X','2','UBYTE','INDEX_INCR','DIRECT'],
            'inline':['NO_AXIS_PTS_X','1','UBYTE','AXIS_PTS_X','2','UBYTE','INDEX_INCR','DIRECT',
                      'FNC_VALUES','3','UBYTE','COLUMN_DIR','DIRECT']}
        self.axes={'a':(200,'counted',4)}
        self.image=HexImage(((100,bytes(range(8))), (200,bytes([4,1,3,7,9])),
                             (300,bytes([4,2,4,6,8,1,3,5,7]))))

    def test_counted_external_axis(self):
        r=Reference(100,'CURVE','payload',(('COM_AXIS',4,'a'),),'IDENTICAL','synthetic',8)
        row=packed_reference(self.image,r,self.axes,self.layouts,'MSB_LAST')
        self.assertEqual(row['axes'][0]['address'],201)
        self.assertEqual(row['evidence_grade'],'size_corroborated')
        self.assertEqual(row['shape'],[1,4])
        self.assertFalse(row['reviewed'])

    def test_count_only_and_wrong_size(self):
        r=Reference(300,'CURVE','inline',(('STD_AXIS',4,None),),'IDENTICAL','synthetic',None)
        row=packed_reference(self.image,r,self.axes,self.layouts,'MSB_LAST')
        self.assertEqual((row['address'],row['record_end']),(305,309))
        self.assertEqual(row['evidence_grade'],'count_corroborated_no_blob')
        bad=Reference(300,'CURVE','inline',(('STD_AXIS',4,None),),'IDENTICAL','synthetic',10)
        self.assertEqual(inventory(self.image,[bad],self.axes,self.layouts,'MSB_LAST')[0],[])
        wrong=Reference(100,'CURVE','payload',(('COM_AXIS',3,'a'),),'IDENTICAL','synthetic',6)
        with self.assertRaises(ValueError):packed_reference(self.image,wrong,self.axes,self.layouts,'MSB_LAST')


class LandmarkTests(unittest.TestCase):
    def setUp(self):
        self.raw=random.Random(23).randbytes(1024)
        self.src=[(1000,self.raw)]
        self.row={'address':1208,'record_start':1200,'shape':[1,24],'datatype':'uint8',
                  'byte_order':'not_applicable','name':'synthetic','reviewed':True,'packed':True,
                  'axes':[{'address':1200,'count':24,'datatype':'uint8','byte_order':'not_applicable'}]}
        # A separate axis for a headerless record, with independent relocation.
        self.row.update(record_start=1208,axes=[{'address':1700,'count':24,'datatype':'uint8','byte_order':'not_applicable'}])
        self.doc={'address_kind':'mapped_addresses','image_sha256':mapped_digest(self.src),'candidates':[self.row]}
        self.dst=[(3000,self.raw[:180]+b'inserted'+self.raw[180:512]),(6000,self.raw[512:])]
    def test_independent_axis_and_variable_shift(self):
        out=align_linked_records(self.src,self.dst,self.doc,same_lineage=True)
        self.assertEqual(len(out['candidates']),1)
        r=out['candidates'][0]
        self.assertEqual(r['address'],3216)
        self.assertEqual(r['axes'][0]['address'],6188)
        self.assertTrue(r['all_axes_located'])
        self.assertFalse(r['verified_function'])
        self.assertEqual(r['name'],'synthetic')
    def test_unknown_lineage_never_assigns_name(self):
        r=align_linked_records(self.src,self.dst,self.doc)['candidates'][0]
        self.assertIsNone(r['name'])
        self.assertEqual(r['name_alternatives'],['synthetic'])
    def test_duplicate_and_limits(self):
        self.assertFalse(align_linked_records(self.src,[(3000,self.raw),(6000,self.raw)],self.doc)['candidates'])
        with self.assertRaises(ValueError):align_linked_records(self.src,self.dst,self.doc,max_search_bytes=1)
        with self.assertRaises(ValueError):align_linked_records(self.src,self.dst,dict(self.doc,image_sha256='wrong'))
    def test_library_modes(self):
        s={'segments':self.src,'definitions':self.doc}
        a=recognize_reference_library(self.dst,[s],mode='union')
        self.assertEqual(len(a['candidates']),1)
        r=a['candidates'][0]
        self.assertEqual(r['methods'],['landmarks','templates'])
        self.assertIsNone(r['name'])
        self.assertTrue(r['all_axes_located'])
        self.assertEqual(len(recognize_reference_library(self.dst,[s],mode='agreement')['candidates']),1)
        with self.assertRaises(ValueError):recognize_reference_library(self.dst,[s,s])
    def test_conflicting_names(self):
        doc=dict(self.doc,candidates=[self.row,dict(self.row,name='different')])
        r=recognize_reference_library(self.dst,[{'segments':self.src,'definitions':doc,'same_lineage':True}])['candidates'][0]
        self.assertIsNone(r['name'])
        self.assertEqual(r['name_alternatives'],['different','synthetic'])


if __name__=='__main__':unittest.main()
