"""Offline checks for the USB harness. No protocol simulation or serial access."""
import unittest
from unittest.mock import Mock
from five_app_matrix import UsbNode, request


class Transport(unittest.TestCase):
    def test_split_usb_lines(self):
        port = Mock()
        port.read_all.side_effect = [b'!TX a', b'a01\r\n!OK\n!APP 3e0100\n!APP 00\n']
        node = UsbNode('C', port)
        node.pump()
        self.assertEqual(node.tx, [])
        node.pump()
        self.assertEqual(node.tx, [b'\xaa\x01'])
        self.assertEqual(node.app, [b'>\x01\x00', b'\x00'])
        self.assertEqual(node.lines, ['!OK'])

    def test_short_write(self):
        port = Mock()
        port.write.return_value = 1
        with self.assertRaises(IOError):
            UsbNode('D', port).send('ping')

    def test_no_response_is_not_success(self):
        port = Mock()
        port.read_all.return_value = b''
        port.write.side_effect = len
        with self.assertRaises(TimeoutError):
            request(UsbNode('D', port), b'\x0a', timeout=0)
        port.write.assert_called_once_with(b'A 3c01000a\n')


class DriverCounters(unittest.TestCase):
    def test_partition_has_no_crossing(self):
        from five_app_matrix import verify_counts
        for path, sends, receives in [
            ('CABED', (1, 2, 2, 0, 0), (2, 3, 2, 0, 0)),
            ('CBED', (1, 2, 0, 0), (2, 1, 0, 0)),
        ]:
            before = {s: dict(tx=11, rx=19) for s in path}
            after = {s: dict(tx=11+t, rx=19+r) for s,t,r in zip(path, sends, receives)}
            counts = dict(zip(path, sends))
            self.assertTrue(verify_counts(path, True, counts, before, after))
            self.assertFalse(verify_counts(path, False, counts, before, after))
            after['E']['rx'] += 1
            self.assertFalse(verify_counts(path, True, counts, before, after))

    def test_reverse_path_detects_unlogged_transmission(self):
        from five_app_matrix import verify_counts
        path = 'DEBAC'
        counts = dict(zip(path, [1, 2, 3, 4, 0]))
        before = {s: dict(tx=0, rx=0) for s in path}
        after = {s: dict(tx=counts[s], rx=r) for s,r in zip(path, [2, 4, 6, 3, 4])}
        self.assertTrue(verify_counts(path, False, counts, before, after))
        after['A']['tx'] += 1
        self.assertFalse(verify_counts(path, False, counts, before, after))


class FiveBoardPlan(unittest.TestCase):
    def test_plan_and_utf8(self):
        from five_bench import SUITES, plan
        cases = plan(SUITES)
        self.assertEqual(len(cases), 33)
        self.assertEqual([c.name for c in cases[16:19]], ['Dgroup', 'Dflood', 'Ddirect'])
        self.assertEqual([c.points for c in cases[-6:]], [154,81,160,160,84,84])
        for case in cases:
            sample = case.sample()
            self.assertEqual((len(sample.encode()),len(sample)), (case.size,case.points))

    def test_missing_attempt(self):
        from five_bench import audit, plan
        with self.assertRaises(ValueError):
            audit([], plan(['normal']))

    def test_private_direct(self):
        from five_bench import plan
        case = plan(['secure'])[3]
        p = 'CABED'
        row = dict(case='Cdirect', route=p, kind='direct', cut=False, mode='secure',
                   text_bytes=10, codepoints=10, events=[[s,50,i] for i,s in enumerate(p)],
                   before={s:dict(tx=0,rx=0) for s in p}, counts=dict.fromkeys(p,1),
                   after={s:dict(tx=1,rx=n) for s,n in zip(p,[1,2,2,2,1])},
                   graph=dict(C=['A'],A=['C','B'],B=['A','E'],E=['B','D'],D=['E']),
                   send_code=6, ack=True, flood=False, deliveries=1)
        self.assertTrue(all(case.validate(row).values()))
        for change in (dict(ack=False), dict(flood=True), dict(deliveries=2),
                       dict(route=p[::-1]), dict(events=row['events'][::-1]),
                       dict(graph={}), dict(counts={})):
            self.assertFalse(all(case.validate(dict(row, **change)).values()))

    def test_host_dimensions(self):
        from five_matrix import generate
        rows = list(generate())
        self.assertEqual(len({r['case'] for r in rows}), 2122)
        pairs = [r for r in rows if r['suite']=='role' and r['modes']=='NNNNN' and r['message']=='p']
        self.assertEqual((len(pairs), sum(r['expected'] for r in pairs)), (160,98))
        self.assertEqual(sum(r['expected'] is None for r in rows), 840)
