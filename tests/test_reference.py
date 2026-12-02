"""All fixtures in this file are synthetic and independent of OEM data."""
import struct
import unittest
from ecu_map_core.reference import parse_hex, ingest_references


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

    def test_truncated_a2l_blocks_are_value_errors(self):
        # Issue #41: short blocks and a keyword without value raised IndexError.
        a2l, lines = fixture()
        cases = {
            'keyword without value': a2l.replace('BYTE_ORDER MSB_LAST', 'BYTE_ORDER'),
            'empty record layout': a2l.replace('/begin RECORD_LAYOUT AX', '/begin RECORD_LAYOUT /end RECORD_LAYOUT /begin RECORD_LAYOUT AX'),
            'short AXIS_PTS': a2l.replace('AX1 "" 0x10010 INPUT AX 0 NO_COMPU_METHOD 3 0 100', 'AX1 "" 0x10010 INPUT AX 0 NO_COMPU_METHOD 3'),
            'short CHARACTERISTIC': a2l.replace('EXT1 "" CURVE 0x10020 EXT 0 NO_COMPU_METHOD -10 10', 'EXT1 "" CURVE 0x10020 EXT'),
            'short AXIS_DESCR': a2l.replace('COM_AXIS INPUT NO_COMPU_METHOD 3 0 100', 'COM_AXIS INPUT'),
            'truncated DP_BLOB': a2l.replace('DP_BLOB 0 0x10030 14', 'DP_BLOB 0'),
        }
        for name, text in cases.items():
            self.assertNotEqual(text, a2l, name)
            with self.subTest(name), self.assertRaises(ValueError):
                ingest_references(text, lines)
        self.assertEqual(len(ingest_references(a2l, lines)[0]), 2)

    def test_doubled_quotes_stay_inside_the_long_identifier(self):
        # Issue #43: "" inside a string split the token, shifted the fixed parameters and the CURVE was skipped.
        from ecu_map_core.reference import load_a2l, tokens
        self.assertEqual(list(tokens('A "x ""y"" z" B "\\"q\\"" ""')), ['A', '"x ""y"" z"', 'B', '"\\"q\\""', '""'])
        a2l, lines = fixture()
        quoted = a2l.replace('EXT1 "" CURVE', 'EXT1 "limit for ""boost"" control" CURVE').replace(
            'IN1 "" CURVE', 'IN1 "inline ""x"" curve" CURVE')
        expected = [(r.name, r.address, r.kind, r.layout, r.conversion) for r in load_a2l(a2l)[0]]
        self.assertEqual([(r.name, r.address, r.kind, r.layout, r.conversion) for r in load_a2l(quoted)[0]], expected)
        self.assertEqual(len(ingest_references(quoted, lines)[0]), 2)


if __name__ == '__main__':
    unittest.main()
