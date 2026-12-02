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

    def test_malformed_xml_contract(self):
        from xml.etree.ElementTree import ParseError
        for parse,text in ((import_xdf,'<XDFFORMAT><XDFTABLE>'),
                           (import_xdf,'not xml at all'),
                           (import_romraider,'<roms>\n<rom>'),
                           (import_romraider,'<roms><rom></roms>')):
            with self.subTest(text=text):
                with self.assertRaisesRegex(ValueError,r'line \d+, column \d+') as ctx:
                    parse(bytes(16),text)
                self.assertIsInstance(ctx.exception.__cause__,ParseError)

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


    def test_xdf_explicit_dimension_conflicts(self):
        def table(x='',y='',z='mmedrowcount="2" mmedcolcount="4"',zextra=''):
            return ('<XDFFORMAT><XDFTABLE><title>demo</title>'
                    '<XDFAXIS id="x">'+x+'</XDFAXIS><XDFAXIS id="y">'+y+'</XDFAXIS>'
                    '<XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x20" '+z+'/>'
                    +zextra+'</XDFAXIS></XDFTABLE></XDFFORMAT>')
        raw=bytes(range(128))
        good=table('<indexcount>4</indexcount>','<indexcount>2</indexcount>')
        self.assertEqual(import_xdf(raw,good)["candidates"][0]["shape"],[2,4])
        self.assertEqual(import_xdf(raw,table())["candidates"][0]["shape"],[2,4])
        inferred=table('<indexcount>04</indexcount>','<indexcount>2</indexcount>',z='')
        self.assertEqual(import_xdf(raw,inferred)["candidates"][0]["shape"],[2,4])
        for bad in (table('<indexcount>3</indexcount>'),
                    table(y='<indexcount>3</indexcount>'),
                    table('<indexcount>4</indexcount><indexcount>4</indexcount>'),
                    table('<indexcount></indexcount>'),
                    table('<EMBEDDEDDATA mmedaddress="0" mmedcolcount="3"/>'),
                    table('<EMBEDDEDDATA mmedaddress="0" mmedrowcount="2" mmedcolcount="2"/>'),
                    table(zextra='<indexcount>7</indexcount>'),
                    table(z='mmedrowcount="0" mmedcolcount="4"')):
            with self.subTest(bad=bad):
                doc=import_xdf(raw,bad)
                self.assertEqual(doc["candidates"],[])
                self.assertEqual(doc["rejected"],{"inconsistent_or_invalid_xdf_dimensions":1})
        curve=table('<indexcount>4</indexcount><EMBEDDEDDATA mmedaddress="0" mmedrowcount="4"/>',
                    z='mmedrowcount="1" mmedcolcount="4"')
        self.assertEqual(import_xdf(raw,curve)["candidates"][0]["shape"],[1,4])
        self.assertEqual(import_xdf(raw,curve)["candidates"][0]["axes"]["x"]["count"],4)
        constant='<XDFFORMAT><XDFCONSTANT><title>c</title><EMBEDDEDDATA mmedaddress="0x20"/></XDFCONSTANT></XDFFORMAT>'
        self.assertEqual(import_xdf(raw,constant)["candidates"][0]["shape"],[1,1])
        self.assertFalse(import_xdf(raw,constant.replace('mmedaddress="0x20"','mmedaddress="0x20" mmedcolcount="2"'))["candidates"])
        self.assertFalse(import_xdf(raw,good.replace('mmedaddress="0x20"','mmedaddress="0x7f"'))["candidates"])

    def test_xdf_fixed_labels_never_use_stale_address(self):
        def table(labels,embedded='',linked=''):
            return ('<XDFFORMAT><XDFTABLE><title>demo</title><XDFAXIS id="x">'
                    '<indexcount>3</indexcount><units>rpm</units>'+labels+embedded+linked+
                    '</XDFAXIS><XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x20" mmedcolcount="3"/>'
                    '</XDFAXIS></XDFTABLE></XDFFORMAT>')
        raw=bytes(range(128))
        labels='<LABEL index="2" value="300"/><LABEL index="0" value="100.5"/><LABEL index="1" value="-20"/>'
        stale='<EMBEDDEDDATA mmedaddress="0x08" mmedcolcount="3"/><MATH equation="X*2"/>'
        for embedded in ('',stale,stale.replace('0x08','0xffff')):
            row=import_xdf(raw,table(labels,embedded))["candidates"][0]
            self.assertEqual(row["axes"]["x"]["values"],[100.5,-20.,300.])
            self.assertIsNone(row["axes"]["x"]["data_offset"])
            self.assertEqual(row["axis_diagnostics"]["x"],"fixed_labels")
            self.assertEqual(row["axes"]["x"]["unit"],"rpm")
        for bad in (labels.replace('index="2"','index="1"'),labels.replace('index="2"','index="3"'),
                    labels.replace('value="300"','value="nan"'),labels.replace('value="300"','value="RPM"'),
                    labels.replace('<LABEL index="2" value="300"/>',''),labels.replace('index="2"','')):
            row=import_xdf(raw,table(bad,stale))["candidates"][0]
            self.assertIsNone(row["axes"]["x"])
            self.assertEqual(row["axis_diagnostics"]["x"],"invalid_or_incomplete_fixed_labels")
        for label_set,reason in ((labels,"conflicting_fixed_and_linked_axis"),("","unsupported_linked_axis")):
            row=import_xdf(raw,table(label_set,stale,'<embedinfo type="3" linkobjid="0x10"/>'))["candidates"][0]
            self.assertIsNone(row["axes"]["x"])
            self.assertEqual(row["axis_diagnostics"]["x"],reason)
        self.assertEqual(import_xdf(raw,table('',stale))["candidates"][0]["axes"]["x"]["data_offset"],8)
