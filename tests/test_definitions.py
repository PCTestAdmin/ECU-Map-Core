import unittest
import struct
from ecu_map_core.definitions import affine,import_csv,import_xdf,import_romraider,decode_definition


class DefinitionTests(unittest.TestCase):
    def test_affine_and_reject_code(self):
        self.assertEqual(affine("(X-4)/2+3"),(.5,1.))
        for bad in ("X*X","1/X","__import__('os')","X**2","1/0","1e999"):
            with self.assertRaises(ValueError):
                affine(bad)

    def test_csv_bounds_and_scaling(self):
        raw=bytes(8)+struct.pack("<4h",-2,0,2,4)+bytes(16)
        text="name,offset,rows,cols,dtype,endian,factor,bias,unit\nDemo,0x8,2,2,s16,little,0.5,1,unit\nInvalid,0x100,2,2,u8,big,1,0,\n"
        doc=import_csv(raw,text)
        self.assertEqual(len(doc["candidates"]),1)
        self.assertEqual(doc["rejected"],{"invalid_csv_record":1})
        row=doc["candidates"][0]
        self.assertFalse(row["verified_function"])
        self.assertEqual(doc["identity_status"],"not_verified")
        self.assertEqual(decode_definition(raw,doc,row)["physical"],[[0,1],[2,3]])
        with self.assertRaises(ValueError):
            decode_definition(raw+b"x",doc,row)

    def test_xdf_column_major_and_axis(self):
        raw=bytearray(128)
        struct.pack_into("<6h",raw,16,1,4,2,5,3,6)
        raw[48:51]=bytes([10,20,30])
        text="""<XDFFORMAT><XDFHEADER><BASEOFFSET offset="0x10" subtract="1"/></XDFHEADER>
        <XDFTABLE><title>Demo table</title>
        <XDFAXIS id="x"><EMBEDDEDDATA mmedaddress="0x40" mmedelementsizebits="8" mmedcolcount="3"/><indexcount>3</indexcount></XDFAXIS>
        <XDFAXIS id="y"><indexcount>2</indexcount></XDFAXIS>
        <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x20" mmedelementsizebits="16" mmedtypeflags="7" mmedrowcount="2" mmedcolcount="3"/><MATH equation="X*2+1"/><units>unit</units></XDFAXIS>
        </XDFTABLE></XDFFORMAT>"""
        raw=bytes(raw)
        doc=import_xdf(raw,text)
        r=doc["candidates"][0]
        self.assertEqual(r["data_offset"],16)
        self.assertEqual(r["axes"]["x"]["data_offset"],48)
        self.assertIsNone(r["axes"]["y"])
        self.assertEqual(decode_definition(raw,doc,r)["raw"],[[1,2,3],[4,5,6]])
        self.assertEqual(decode_definition(raw,doc,r)["physical"],[[3,5,7],[9,11,13]])
        self.assertFalse(import_xdf(raw,text.replace('mmedtypeflags="7"','mmedtypeflags="32"'))["candidates"])

    def test_xdf_unsafe_xml(self):
        from defusedxml.common import DefusedXmlException
        with self.assertRaises(DefusedXmlException):
            import_xdf(bytes(64),'<!DOCTYPE XDFFORMAT [<!ENTITY x "bad">]><XDFFORMAT>&x;</XDFFORMAT>')

    def test_romraider_exact_identity(self):
        raw=bytearray(128)
        raw[:4]=b"DEMO"
        raw[32:36]=bytes([2,4,6,8])
        text="""<roms><rom><romid><xmlid>demo</xmlid><internalidstring>DEMO</internalidstring><internalidaddress>0</internalidaddress><filesize>128</filesize></romid>
        <table name="Demo curve" type="2D" sizex="4" storagetype="uint8" endian="big" storageaddress="20">
        <scaling expression="x/2" units="unit"/>
        <table name="Axis" type="Static X Axis"><data>1</data><data>2</data><data>3</data><data>4</data></table>
        </table></rom></roms>"""
        raw=bytes(raw)
        doc=import_romraider(raw,text)
        row=doc["candidates"][0]
        self.assertEqual(doc["identity_status"],"internal_id_and_size_match")
        self.assertEqual(row["axes"]["x"]["values"],[1,2,3,4])
        self.assertEqual(decode_definition(raw,doc,row)["physical"],[[1,2,3,4]])
        with self.assertRaises(ValueError):
            import_romraider(raw,text.replace("DEMO","OTHER"))
        with self.assertRaises(ValueError):
            import_romraider(raw,text.replace("<rom>","<rom base='missing'>"))
        with self.assertRaises(ValueError):
            import_romraider(raw+b"z",text)
