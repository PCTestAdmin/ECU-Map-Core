"""Small deterministic multi-geometry holdout of synthetic software versions."""
import struct
import unittest
from ecu_map_core import fit_recognition_profiles, review_intelligent_candidates
from ecu_map_core.context_transfer import mapped_digest


def generated(shape, base, version, *, noise=False, rival=False):
    ny,nx=shape;shift=version*2
    x=[100+i*i*3+shift for i in range(nx)]
    y=[20+j*j*2+shift for j in range(ny)]
    vals=[200+3*i*i+7*j+2*i*j+shift for j in range(ny) for i in range(nx)]
    if noise:vals=[v if k%2 else 900-v for k,v in enumerate(vals)]
    axes=[dict(address=base,count=nx,datatype="uint16",byte_order="little"),
          dict(address=base+2*nx,count=ny,datatype="uint16",byte_order="little")]
    at=base+2*(nx+ny)
    seg=[(base,struct.pack("<"+"H"*(len(x)+len(y)+len(vals)),*x,*y,*vals))]
    row=dict(address=at,shape=list(shape),datatype="uint16",byte_order="little",axes=axes,
             storage_order="ROW_DIR")
    false=dict(address=at,shape=[1,nx*ny],datatype="uint16",byte_order="little")
    if rival:false=dict(row,datatype="int16")
    return seg,dict(address_kind="mapped_addresses",image_sha256=mapped_digest(seg),candidates=[row,false])


class SyntheticHoldout(unittest.TestCase):
    def test_multigeometry_competition(self):
        correct=wrong=abstained=0
        for g,shape in enumerate(((3,4),(4,6),(5,7),(8,4))):
            sources=[]
            for version in (1,2):
                seg,doc=generated(shape,1000*version,version)
                doc["candidates"][0].update(reviewed=True,verdict="positive",identity="synthetic")
                doc["candidates"][1].update(reviewed=True,verdict="negative")
                sources.append(dict(segments=seg,definitions=doc,family=str(g),version=str(version)))
            model=fit_recognition_profiles(sources)
            for version in range(3,8):
                seg,doc=generated(shape,1000*version,version,noise=version==6,rival=version==7)
                for r in doc["candidates"]:
                    r["observations"]=[dict(stage="inline",bucket="candidates",stage_complete=True,observation={})]
                out=review_intelligent_candidates(seg,doc,profiles=model,family=str(g),target_version=str(version))
                if not out["preferred"]:abstained+=1;self.assertIn(version,(6,7))
                elif version<=5 and out["preferred"][0]["shape"]==list(shape):correct+=1
                else:wrong+=1
        self.assertEqual((correct,wrong,abstained),(12,0,8))
