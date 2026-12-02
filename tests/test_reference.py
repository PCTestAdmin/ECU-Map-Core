"""All fixtures in this file are synthetic and independent of OEM data."""
import struct
import unittest
from ecu_map_core.reference import parse_hex, ingest_references,load_a2l,tokens
from ecu_map_core.reference_inventory import ingest_reference_inventory
import random


def line(offset, kind, payload=b''):
    record = bytes([len(payload)]) + offset.to_bytes(2, 'big') + bytes([kind]) + payload
    return ':' + (record + bytes([-sum(record) % 256])).hex()


def fixture():
    base = 0x10000
    image = bytearray(128)
    image[:7] = b'DEMO-ID'
    struct.pack_into('<3H', image, 16, 10, 20, 30)
    struct.pack_into('<3h', image, 32, -1, 0, 1)
    struct.pack_into('<BB3H3h', image, 48, 3, 0, 10, 20, 30, -1, 0, 1)
    hex_lines = [line(0, 4, b'\x00\x01')]
    hex_lines += [line(i, 0, image[i:i+16]) for i in range(0, len(image), 16)]
    hex_lines += [line(0, 1)]
    a2l = '''
    /begin MODULE DEMO ""
    /begin MOD_PAR ""
      EPK "DEMO-ID"
      ADDR_EPK 0x10000
    /end MOD_PAR
    /begin MOD_COMMON ""
      BYTE_ORDER MSB_LAST
    /end MOD_COMMON
    /begin RECORD_LAYOUT AX
      AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT EXT
      FNC_VALUES 1 SWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT INLINE
      NO_AXIS_PTS_X 1 UBYTE
      RESERVED 2 BYTE
      AXIS_PTS_X 3 UWORD INDEX_INCR DIRECT
      FNC_VALUES 4 SWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin AXIS_PTS AX1 "" 0x10010 INPUT AX 0 NO_COMPU_METHOD 3 0 100
      DEPOSIT ABSOLUTE
    /end AXIS_PTS
    /begin CHARACTERISTIC EXT1 "" CURVE 0x10020 EXT 0 NO_COMPU_METHOD -10 10
      /begin IF_DATA DEMO
        DP_BLOB 0 0x10020 6
      /end IF_DATA
      /begin AXIS_DESCR COM_AXIS INPUT NO_COMPU_METHOD 3 0 100
        AXIS_PTS_REF AX1
      /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC IN1 "" CURVE 0x10030 INLINE 0 NO_COMPU_METHOD -10 10
      /begin IF_DATA DEMO
        DP_BLOB 0 0x10030 14
      /end IF_DATA
      /begin AXIS_DESCR STD_AXIS INPUT NO_COMPU_METHOD 3 0 100
      /end AXIS_DESCR
    /end CHARACTERISTIC
    /end MODULE
    '''
    return a2l, hex_lines


class ReferenceTests(unittest.TestCase):
    def test_external_and_inline(self):
        a2l, lines = fixture()
        examples, skipped = ingest_references(a2l, lines)
        self.assertEqual(skipped, {})
        self.assertEqual(len(examples), 2)
        for item in examples:
            self.assertEqual(item['axes'], ((10, 20, 30),))
            self.assertEqual(item['values'], (-1, 0, 1))
            self.assertEqual(item['datatype'], 'SWORD')

    def test_doubled_and_escaped_quote_identifiers(self):
        text,lines=fixture()
        # A curve and a map with synthetically generated long identifiers.
        text=text.replace('EXT1 "" CURVE','EXT1 "A ""quoted"" description" CURVE')
        text=text.replace('IN1 "" CURVE','IN1 "An \\"escaped\\" description" MAP')
        refs,*_=load_a2l(text)
        self.assertEqual([(r.name,r.kind) for r in refs],[("EXT1","CURVE"),("IN1","MAP")])
        self.assertEqual(list(tokens('"A ""quoted"" description" MAP')),['"A ""quoted"" description"','MAP'])

    def test_two_value_dp_blob_is_not_size_evidence(self):
        a2l,lines=fixture()
        two=a2l.replace('DP_BLOB 0 0x10020 6','DP_BLOB 0x10020 6')
        refs,*_=load_a2l(two)
        self.assertIsNone(refs[0].blob_size)
        self.assertEqual(refs[1].blob_size,14)
        examples,skipped=ingest_references(two,lines)
        self.assertEqual(len(examples),1)
        self.assertEqual(sum(skipped.values()),1)
        _,doc=ingest_reference_inventory(two,lines,include_count_only=True)
        self.assertFalse(any(r["external"] for r in doc["candidates"]))
        # An inline record with corroborating raw count can still qualify
        # for the explicit count-only inventory, but not strict extraction.
        both=two.replace('DP_BLOB 0 0x10030 14','DP_BLOB 0x10030 14')
        _,doc=ingest_reference_inventory(both,lines,include_count_only=True)
        self.assertEqual(len(doc["candidates"]),1)
        self.assertEqual(doc["candidates"][0]["evidence_grade"],"count_corroborated_no_blob")
        _,strict=ingest_reference_inventory(both,lines)
        self.assertEqual(strict["candidates"],[])
        for bad in ('DP_BLOB','DP_BLOB 0','DP_BLOB 0 not_a_number'):
            with self.assertRaises(ValueError):
                load_a2l(a2l.replace('DP_BLOB 0 0x10020 6',bad))

    def test_quote_styles_in_both_characteristic_types(self):
        text,_=fixture()
        for description in ('"A ""quoted"" description"','"An \\"escaped\\" description"'):
            changed=text.replace('EXT1 "" CURVE',f'EXT1 {description} CURVE')
            changed=changed.replace('IN1 "" CURVE',f'IN1 {description} MAP')
            refs,*_=load_a2l(changed)
            self.assertEqual([(r.name,r.kind,r.address,r.blob_size) for r in refs],
                             [("EXT1","CURVE",0x10020,6),("IN1","MAP",0x10030,14)])

    def test_identity_mismatch(self):
        a2l, lines = fixture()
        with self.assertRaisesRegex(ValueError, 'EPK mismatch'):
            ingest_references(a2l.replace('DEMO-ID', 'WRONG-ID'), lines)

    def test_invalid_checksum_and_eof(self):
        _, lines = fixture()
        with self.assertRaises(ValueError):
            parse_hex(lines[:-1])
        with self.assertRaises(ValueError):
            parse_hex([lines[0][:-2] + '00', *lines[1:]])

    def test_sparse_address_and_overlap(self):
        lines = [line(0, 0, b'abc'), line(8, 0, b'def'), line(0, 1)]
        image = parse_hex(lines)
        self.assertEqual(image.read(8, 3), b'def')
        with self.assertRaises(ValueError):
            image.read(2, 7)
        with self.assertRaises(ValueError):
            parse_hex([line(0, 0, b'abc'), line(2, 0, b'def'), line(0, 1)])

    def test_wrong_blob_size(self):
        a2l, lines = fixture()
        examples, skipped = ingest_references(a2l.replace('0x10030 14', '0x10030 12'), lines)
        self.assertEqual(len(examples), 1)
        self.assertEqual(sum(skipped.values()), 1)

    def test_relative_axis_rejected(self):
        a2l, lines = fixture()
        examples, skipped = ingest_references(a2l.replace('DEPOSIT ABSOLUTE', 'DEPOSIT DIFFERENCE'), lines)
        self.assertEqual(len(examples), 1)
        self.assertEqual(sum(skipped.values()), 1)


    def test_empty_hex_payload_contract(self):
        eof=line(0,1)
        for lines in ([eof],[line(12,0),eof],[line(0,4,b'\x00\x01'),line(0,0),eof]):
            with self.assertRaisesRegex(ValueError,'no mapped payload'):
                parse_hex(lines)
        image=parse_hex([line(0,0),line(8,0,b'abc'),line(9,0),line(24,0,b'def'),eof])
        self.assertEqual(image.segments,((8,b'abc'),(24,b'def')))
        with self.assertRaises(ValueError):parse_hex([line(0,0,b'a')])
        with self.assertRaises(ValueError):parse_hex([eof,line(0,0,b'a')])

    def test_truncated_a2l_parameters(self):
        a2l,lines=fixture()
        cases=[
            ('BYTE_ORDER MSB_LAST','BYTE_ORDER','MOD_COMMON'),
            ('RECORD_LAYOUT AX\n      AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT','RECORD_LAYOUT','RECORD_LAYOUT'),
            ('AXIS_PTS AX1 "" 0x10010 INPUT AX 0 NO_COMPU_METHOD 3 0 100\n      DEPOSIT ABSOLUTE','AXIS_PTS AX1 "" 0x10010','AXIS_PTS'),
            ('CHARACTERISTIC EXT1 "" CURVE 0x10020 EXT 0 NO_COMPU_METHOD -10 10','CHARACTERISTIC EXT1 ""','CHARACTERISTIC'),
            ('AXIS_DESCR COM_AXIS INPUT NO_COMPU_METHOD 3 0 100','AXIS_DESCR COM_AXIS','AXIS_DESCR'),
            ('DP_BLOB 0 0x10020 6','DP_BLOB 0','DP_BLOB'),
            ('AXIS_PTS_REF AX1','AXIS_PTS_REF','AXIS_DESCR'),
            ('ADDR_EPK 0x10000','ADDR_EPK','MOD_PAR'),
        ]
        for old,new,block in cases:
            self.assertIn(old,a2l)
            bad=a2l.replace(old,new,1)
            for run in (load_a2l,lambda text:ingest_references(text,lines)):
                with self.subTest(block=block,old=old),self.assertRaisesRegex(ValueError,block):
                    run(bad)

    def test_a2l_token_mutation_contract(self):
        a2l,lines=fixture()
        ts=list(tokens(a2l));rng=random.Random(41)
        for _ in range(500):
            mutated=ts[:]
            for __ in range(rng.randint(1,4)):
                del mutated[rng.randrange(len(mutated))]
            s=" ".join(mutated)
            for run in (load_a2l,lambda text:ingest_references(text,lines)):
                try:run(s)
                except ValueError:pass

    def test_external_axis_explicit_reserved_layout(self):
        a2l,lines=fixture()
        # Independent generated image, count byte + reserved byte + axis.
        raw=bytearray(128);raw[:7]=b'DEMO-ID'
        struct.pack_into('<BB3H',raw,16,3,0xCC,10,20,30)
        struct.pack_into('<3h',raw,32,-1,0,1)
        struct.pack_into('<BB3H3h',raw,48,3,0,10,20,30,-1,0,1)
        lines=[line(0,4,b'\x00\x01')]+[line(i,0,raw[i:i+16]) for i in range(0,128,16)]+[line(0,1)]
        text=a2l.replace('AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT',
                         'NO_AXIS_PTS_X 1 UBYTE RESERVED 2 BYTE AXIS_PTS_X 3 UWORD INDEX_INCR DIRECT')
        _,doc=ingest_reference_inventory(text,lines)
        ext=next(r for r in doc["candidates"] if r["external"])
        self.assertEqual(ext["axes"][0]["address"],0x10012)
        self.assertEqual(ext["raw_counts"],1)
        self.assertEqual(ext["evidence_grade"],"size_corroborated")
        self.assertFalse(ext["reviewed"])
        for bad in (text.replace('RESERVED 2 BYTE AXIS_PTS_X','RESERVED 2 INVALID AXIS_PTS_X'),
                    text.replace('AXIS_PTS_X 3 UWORD INDEX_INCR DIRECT','AXIS_PTS_X 3 UWORD INDEX_INCR DIRECT RESERVED 4 BYTE')):
            _,doc=ingest_reference_inventory(bad,lines)
            self.assertFalse(any(r["external"] for r in doc["candidates"]))
        raw[16]=4
        wrong=[line(0,4,b'\x00\x01')]+[line(i,0,raw[i:i+16]) for i in range(0,128,16)]+[line(0,1)]
        _,doc=ingest_reference_inventory(text,wrong)
        self.assertFalse(any(r["external"] for r in doc["candidates"]))


if __name__ == '__main__':
    unittest.main()
