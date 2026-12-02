import unittest
from ecu_map_core.srecord import parse_srecord


def record(kind, address, width, payload=b''):
    body = address.to_bytes(width, 'big') + payload
    data = bytes([len(body)+1]) + body
    return 'S'+kind+(data+bytes([255-sum(data)%256])).hex()


class SRecordTests(unittest.TestCase):
    def test_widths(self):
        for kind, end, width in [('1','9',2),('2','8',3),('3','7',4)]:
            lines=[record(kind,16,width,b'abc'),record(end,0,width)]
            self.assertEqual(parse_srecord(lines).read(16,3),b'abc')

    def test_merge_sparse_and_bounds(self):
        lines=[record('3',20,4,b'de'),record('3',18,4,b'bc'),record('3',32,4,b'f'),record('7',0,4)]
        image=parse_srecord(lines)
        self.assertEqual(image.read(18,4),b'bcde')
        with self.assertRaises(ValueError): image.read(20,13)

    def test_checksum(self):
        line=record('1',0,2,b'abc')
        bad=line[:-2]+('00' if line[-2:]!='00' else 'ff')
        with self.assertRaises(ValueError): parse_srecord([bad,record('9',0,2)])

    def test_count(self):
        line=record('1',0,2,b'a')
        self.assertEqual(parse_srecord([line,record('5',1,2),record('9',0,2)]).read(0,1),b'a')
        with self.assertRaises(ValueError): parse_srecord([line,record('5',2,2),record('9',0,2)])

    def test_overlap(self):
        with self.assertRaises(ValueError): parse_srecord([record('1',0,2,b'ab'),record('1',1,2,b'c'),record('9',0,2)])

    def test_termination(self):
        line=record('1',0,2,b'a')
        for lines in ([line],[line,record('7',0,4)],[line,record('9',0,2),line]):
            with self.assertRaises(ValueError): parse_srecord(lines)

    def test_empty_payload_contract(self):
        empty=record('1',0,2)
        end=record('9',0,2)
        with self.assertRaisesRegex(ValueError,'no mapped payload'):
            parse_srecord([empty,record('5',1,2),end])
        image=parse_srecord([empty,record('1',8,2,b'abc'),record('5',2,2),end])
        self.assertEqual(image.segments,((8,b'abc'),))

if __name__=='__main__': unittest.main()
