"""Synthetic regressions for resized grids, restored geometry and overlap."""
import struct
import unittest
from ecu_map_core import fit_recognition_profiles, review_intelligent_candidates
from ecu_map_core.context_transfer import mapped_digest
from test_intelligent_recognition import source, target


def grid(shape,base,version,*,column=False,spike=False,descending=False,unknown=False):
    ny,nx=shape
    # Nonuniform physical knot positions, deliberately different resolutions.
    x=[round(1000*(i/(nx-1))**1.4) for i in range(nx)]
    y=[round(1000*(j/(ny-1))**.8) for j in range(ny)]
    if descending:x=x[::-1]
    z=[[round(1000+2*a+3*b+a*b/1000)+version for a in x] for b in y]
    if spike:z[ny//2][nx//2]+=10000
    vals=[v for r in (list(zip(*z)) if column else z) for v in r]
    raw=struct.pack("<"+"H"*(nx+ny+nx*ny),*x,*y,*vals)
    seg=[(base,raw)];at=base+2*(nx+ny)
    row=dict(address=at,shape=list(shape),datatype="uint16",byte_order="little",
             axes=[dict(address=base,count=nx,datatype="uint16",byte_order="little"),
                   dict(address=base+2*nx,count=ny,datatype="uint16",byte_order="little")],
             observations=[dict(stage="inline",bucket="candidates",stage_complete=True,observation={})])
    if not unknown:row["storage_order"]="COLUMN_DIR" if column else "ROW_DIR"
    return seg,dict(address_kind="mapped_addresses",image_sha256=mapped_digest(seg),candidates=[row])


def train(shape,family="resized"):
    sources=[]
    for v in (1,2):
        seg,doc=grid(shape,v*1000,v,column=v==2)
        doc["candidates"][0].update(reviewed=True,verdict="positive",identity="surface")
        sources.append(dict(segments=seg,definitions=doc,family=family,version=str(v)))
    return fit_recognition_profiles(sources)


class GeometryTests(unittest.TestCase):
    def test_resize_holdout_and_legacy_comparison(self):
        old=new=wrong=abstain=0
        for shape,target_shape in (((3,4),(5,7)),((5,6),(3,4)),((4,5),(7,8)),
                                   ((6,4),(4,7)),((8,8),(5,6))):
            model=train(shape)
            for version in (3,4,5,6,7,8):
                seg,doc=grid(target_shape,version*1000,version,column=version%2==0,
                             spike=version==6,descending=version==7,unknown=version==8)
                opts=dict(profiles=model,family="resized",target_version=str(version))
                legacy=review_intelligent_candidates(seg,doc,**opts,allow_resized_profiles=False)
                out=review_intelligent_candidates(seg,doc,**opts)
                old+=len(legacy["preferred"])
                if version<=5:
                    if out["preferred"]:
                        new+=1
                        self.assertEqual(out["preferred"][0]["resized_versions"],2)
                        self.assertIsNone(out["preferred"][0]["scale_hypothesis"])
                elif out["preferred"]:wrong+=1
                else:abstain+=1
        self.assertEqual((old,new,wrong,abstain),(0,15,0,15))

    def test_resized_cells_budget(self):
        seg,doc=grid((5,7),3000,3)
        with self.assertRaises(RuntimeError):
            review_intelligent_candidates(seg,doc,profiles=train((3,4)),
                      family="resized",target_version="3",max_resized_cells=1)

    def test_relocated_copy_cannot_inflate_training_support(self):
        a=source(1000,0,"v1")
        b=dict(a,version="v2",segments=[(base+2000,data) for base,data in a["segments"]])
        # Training must reject copied content before looking at definition.
        with self.assertRaisesRegex(ValueError,"duplicate training image content"):
            fit_recognition_profiles([a,b])
        # Relocated target with identical bytes cannot match its own source.
        model=fit_recognition_profiles([a,source(2000,1,"v2")])
        seg,doc=target(1000,0)
        seg=[(base+5000,data) for base,data in seg]
        doc["image_sha256"]=mapped_digest(seg)
        for r in doc["review"]:
            r["address"]+=5000
            for ax in r.get("axes",[]):ax["address"]+=5000
            if "record_start" in r:r["record_start"]+=5000
        out=review_intelligent_candidates(seg,doc,profiles=model,family="generated",target_version="new")
        self.assertEqual(out["preferred"],[])
        self.assertEqual(max(r["positive_versions"] for r in out["candidates"]),1)

    def test_shifted_overlaps_abstain_and_budget(self):
        a=source(1000,0,"v1");b=source(2000,1,"v2")
        model=fit_recognition_profiles([a,b])
        seg,doc=target(4000,1);row=doc["review"][0]
        # Extend the same linear ramp by one cell, so both a correct start
        # and a two-byte-shifted start look equally plausible.
        base,data=seg[0];end=row["address"]-base+24
        seg=[(base,data[:end]+struct.pack("<h",13)+data[end:])]
        shifted=dict(row,address=row["address"]+2)
        doc.update(review=[row,shifted],image_sha256=mapped_digest(seg))
        opts=dict(profiles=model,family="generated",target_version="v3")
        out=review_intelligent_candidates(seg,doc,**opts)
        self.assertEqual(out["preferred"],[])
        self.assertTrue(all("overlapping_payload_rival" in r["preference_blockers"] for r in out["candidates"]))
        self.assertTrue(all(r["reused_axis_payloads"]==0 for r in out["candidates"]))
        # A third eligible overlapping start creates >1 pair check.
        base,data=seg[0];seg=[(base,data[:end+2]+struct.pack("<h",14)+data[end+2:])]
        doc.update(review=[row,shifted,dict(row,address=row["address"]+4)],image_sha256=mapped_digest(seg))
        with self.assertRaisesRegex(RuntimeError,"overlap budget"):
            review_intelligent_candidates(seg,doc,**opts,max_overlap_checks=1)

    def test_generated_geometry_needs_real_header_and_reviewed_profiles(self):
        seg,doc=target(4000,1);at=doc["review"][0]["address"]
        doc["review"]=doc["review"][1:]
        opts=dict(profiles=fit_recognition_profiles([source(1000,0,"v1"),source(2000,1,"v2")]),
                  family="generated",target_version="v3",learned_alternatives=True,
                  inline_profiles=[(2,"uint8","uint16","uint8","int16")])
        self.assertEqual(review_intelligent_candidates(seg,doc,**opts)["preferred"],[])
        out=review_intelligent_candidates(seg,doc,**opts,recover_generated_layouts=True)
        self.assertEqual([(r["address"],r["shape"]) for r in out["preferred"]],[(at,[3,4])])
        self.assertTrue(out["preferred"][0]["recovered_counted_layout"])
        self.assertTrue(out["preferred"][0]["generated_alternative"])
        self.assertEqual(doc["candidates"],[])
        # Corrupt the count field without changing the payload or the axes.
        base,raw=seg[0];raw=bytearray(raw);raw[at-base-13]=0
        seg=[(base,bytes(raw))];doc["image_sha256"]=mapped_digest(seg)
        self.assertEqual(review_intelligent_candidates(seg,doc,**opts,recover_generated_layouts=True)["preferred"],[])

    def test_explicit_storage_order_change(self):
        seg,doc=grid((3,4),3000,3,column=True)
        out=review_intelligent_candidates(seg,doc,profiles=train((3,4)),
                      family="resized",target_version="3")
        self.assertEqual(len(out["preferred"]),1)
        self.assertEqual(out["preferred"][0]["positive_versions"],2)

    def test_uniform_axis_not_reuse_evidence(self):
        seg,doc=grid((3,4),3000,3)
        base,data=seg[0]
        # Replace both axis sequences with generic uniform breakpoints.
        raw=struct.pack("<7H",0,10,20,30,0,10,20)+data[14:]
        seg=[(base,raw),(base+1000,raw)]
        r=doc["candidates"][0]
        other=dict(r,address=r["address"]+1000,axes=[dict(a,address=a["address"]+1000) for a in r["axes"]])
        doc.update(candidates=[r,other],image_sha256=mapped_digest(seg))
        out=review_intelligent_candidates(seg,doc)
        self.assertEqual([r["reused_axis_payloads"] for r in out["candidates"]],[0,0])

    def test_resized_identity_conflict_abstains(self):
        sources=[]
        for shape,identity,versions in (((3,4),"one",(1,2)),((4,5),"two",(3,4))):
            for v in versions:
                seg,doc=grid(shape,v*1000,v)
                doc["candidates"][0].update(reviewed=True,verdict="positive",identity=identity)
                sources.append(dict(segments=seg,definitions=doc,family="resized",version=str(v)))
        seg,doc=grid((5,7),5000,5)
        out=review_intelligent_candidates(seg,doc,profiles=fit_recognition_profiles(sources),
                                          family="resized",target_version="5")
        self.assertEqual(out["preferred"],[])
        self.assertEqual(len(out["candidates"][0]["identity_alternatives"]),2)

    def test_negative_prototypes_do_not_transfer_across_shape(self):
        sources=[]
        for v in (1,2):
            seg,doc=grid((3,4),v*1000,v)
            doc["candidates"][0].update(reviewed=True,verdict="negative")
            sources.append(dict(segments=seg,definitions=doc,family="resized",version=str(v)))
        seg,doc=grid((5,7),3000,3)
        out=review_intelligent_candidates(seg,doc,profiles=fit_recognition_profiles(sources),
                                          family="resized",target_version="3")
        self.assertEqual(out["candidates"][0]["negative_versions"],0)
        self.assertEqual(out["preferred"],[])
