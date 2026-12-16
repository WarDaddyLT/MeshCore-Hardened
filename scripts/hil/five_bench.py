"""Fixed-role application matrix. Offline unless 'run' is explicitly selected."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass
import json
from pathlib import Path
import re
import secrets
import time

from five_app_matrix import UsbNode, init, radio_counters, request, run_case, verify_counts

LINE = 'CABED'
SEQUENCE = 'Cgroup Dgroup Cflood Cdirect Dflood Ddirect Ccut Cgroup'.split()
SUITES = {
    'normal': ('normal', SEQUENCE),
    'protected': ('protected', SEQUENCE),
    'retry': ('protected', ['Dgroup', 'Dflood', 'Ddirect']),
    'secure': ('secure', SEQUENCE),
    'lengths': ('secure', SEQUENCE[:6]),
}


@dataclass(frozen=True)
class Case:
    suite: str
    index: int
    name: str

    @property
    def path(self):
        return LINE if self.name[0] == 'C' else LINE[::-1]

    @property
    def cut(self):
        return self.name == 'Ccut'

    @property
    def kind(self):
        return 'group' if self.cut else self.name[1:]

    @property
    def size(self):
        if self.suite != 'lengths':
            return 10
        return 154 if self.kind == 'group' else 160

    @property
    def points(self):
        return self.size if self.suite != 'lengths' or self.path[0] == 'C' else 8 + (self.size - 8)//2

    def sample(self):
        if self.suite != 'lengths':
            return secrets.token_hex(5)
        return secrets.token_hex(4) + ('x' if self.path[0] == 'C' else 'ė') * (self.points - 8)

    def validate(self, r):
        p = self.path
        links = [('C','A'), ('A','B'), ('E','D')] + ([] if self.cut else [('B','E')])
        graph = {s: sorted(b if s == a else a for a,b in links if s in (a,b)) for s in p}
        tx = Counter(s for s, _, _ in r['events'])
        order = ''.join(dict.fromkeys(s for s, _, _ in r['events']))
        expected = p[:3] if self.cut else p[:-1] if self.kind == 'group' else p
        return {
            'fixture': (r['case'], r['route'], r['kind'], r['cut'], r['mode']) ==
                       (self.name, p, self.kind, self.cut, SUITES[self.suite][0]),
            'size': (r['text_bytes'], r['codepoints']) == (self.size, self.points),
            'graph': graph == {s: sorted(v) for s,v in r['graph'].items()},
            'traffic': order == expected and len(r['events']) <= 100,
            'counters': dict(tx) == r['counts'] and verify_counts(p, self.cut, tx, r['before'], r['after']),
            'delivery': r['deliveries'] == int(not self.cut),
            'response': (r['send_code'] == 0 and not r['ack'] if self.kind == 'group' else
                         r['send_code'] == 6 and r['ack'] and r['flood'] == (self.kind == 'flood')),
        }


def plan(suites):
    return [Case(s, i, name) for s in suites for i,name in enumerate(SUITES[s][1], 1)]


def audit(rows, cases):
    if len(rows) != len(cases):
        raise ValueError(f'Expected {len(cases)} records, found {len(rows)}')
    failed = 0
    for case, r in zip(cases, rows):
        bad = [k for k,v in case.validate(r).items() if not v]
        if r['status'] != 'PASS':
            bad.append('recorded-' + r['status'])
        print(case.suite, case.index, case.name, r['id'], ','.join(bad) or 'PASS')
        failed += bool(bad)
    return failed


def cli(node, command):
    node.pump()
    node.lines.clear()
    node.send('A ' + (command + '\r').encode().hex())
    node.pump(.8)
    return ' '.join(node.lines).replace(command, '').replace('->','').replace('!OK','').strip()


def connect(stack, profile):
    import serial
    from serial.tools import list_ports
    ports = list(list_ports.comports())
    nodes = {}
    for s in LINE:
        pin = profile['usb'][s]
        if not (pin.get('serial_number') or pin.get('location')):
            raise ValueError('Missing USB pin for ' + s)
        matches = [p for p in ports if all(getattr(p,k) == v for k,v in pin.items())]
        if len(matches) != 1:
            raise RuntimeError('Missing or ambiguous USB pin for ' + s)
        port = serial.Serial(None, 115200, timeout=.05, write_timeout=1, exclusive=True)
        port.port = matches[0].device
        port.dtr, port.rts = s != 'D', False
        port.open()
        stack.callback(port.close)
        nodes[s] = UsbNode(s, port)
    time.sleep(1)
    for node in nodes.values():
        node.pump()
        if '!BOOT' in node.lines:
            node.send('START RUN')
    time.sleep(7)
    radio_counters(nodes, LINE)
    return nodes


def align(nodes):
    def set_clocks(slots, epoch):
        with ThreadPoolExecutor(5) as pool:
            list(pool.map(lambda s: nodes[s].send('clock ' + str(epoch)), slots))
    set_clocks(LINE, int(time.time()))
    prev = radio_counters(nodes, 'D')['D']['epoch']
    end = time.monotonic() + 3
    while time.monotonic() < end:
        tick = radio_counters(nodes, 'D')['D']['epoch']
        if tick > prev and abs(tick - int(time.time())) <= 1:
            set_clocks(LINE[:-1], tick)
            time.sleep(2.25)
            return
    raise TimeoutError('No valid RTC tick')


def execute(nodes, cfg, suite, output):
    mode = SUITES[suite][0]
    keys = {s: bytes.fromhex(cfg['keys'][s]) for s in LINE}
    if len(set(keys.values())) != 5 or any(len(k) != 32 for k in keys.values()):
        raise ValueError('Expected five different lab keys')
    for s in 'ABE':
        status = cli(nodes[s], 'auth status')
        marker = 'normal R on=0' if mode == 'normal' else 'hop=' + mode
        if (cli(nodes[s], 'auth key').lower() != keys[s].hex() or
                marker not in status or cfg['region'] not in status):
            raise RuntimeError('Repeater identity, scope or mode mismatch on ' + s)
        if mode != 'normal':
            for other in LINE.replace(s, ''):
                client = other in 'CD'
                allow = abs(LINE.index(s)-LINE.index(other)) == 1 and (client or mode == 'secure')
                role = 'client' if client else 'repeater'
                decision = cli(nodes[s], f'rules device {role} {keys[other].hex()}')
                if ('trust=allowed' if allow else 'trust=unknown') not in decision:
                    raise RuntimeError('Unexpected local trust on ' + s)
    for s, peer in [('C','D'), ('D','C')]:
        init(nodes[s], keys[s], keys[peer], cfg['region'], bytes.fromhex(cfg['channel']))
        if suite == 'lengths' and request(nodes[s], b'\x08Test', 10)[0] != 0:
            raise RuntimeError('Name change failed')
    align(nodes)
    failed = 0
    for case in plan([suite]):
        p = case.path
        if case.kind == 'flood' and request(nodes[p[0]], b'\x0d'+keys[p[-1]])[0] != 0:
            raise RuntimeError('Could not clear route')
        end = time.monotonic() + 5
        while len({v['epoch'] for v in radio_counters(nodes, LINE).values()}) != 1:
            if time.monotonic() >= end:
                raise TimeoutError('Clocks disagree')
            time.sleep(.04)
        r = run_case(nodes, p, keys[p[-1]], case.kind, case.cut, sample=case.sample())
        r.update(id=f'{suite}-{case.index:02}', layer='L3', mode=mode, case=case.name,
                 timestamp=time.time(), revision=cfg['revision'], builds=cfg['builds'])
        if 'after' in r:
            r['checks'] = case.validate(r)
            if not all(r['checks'].values()):
                r['status'] = 'FAIL'
        print(r['id'], case.name, r['status'], flush=True)
        failed += r['status'] != 'PASS'
        output.write(json.dumps(r)+'\n')
        output.flush()
    return failed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    sub.add_parser('plan')
    check = sub.add_parser('audit')
    check.add_argument('records', type=Path)
    check.add_argument('--suite', choices=SUITES)
    run = sub.add_parser('run', help='Prepared USB-only lab applications, one profile at a time')
    run.add_argument('suite', choices=SUITES)
    run.add_argument('profile', type=Path)
    run.add_argument('output', type=Path)
    args = parser.parse_args()
    if args.action == 'plan':
        for c in plan(SUITES):
            print(c.suite, c.index, c.name, c.path, c.size, c.points, 'partition' if c.cut else 'connected')
    elif args.action == 'audit':
        rows = [json.loads(x) for x in args.records.read_text().splitlines()]
        return int(bool(audit(rows, plan([args.suite] if args.suite else SUITES))))
    else:
        for path in (args.profile, args.output):
            if Path('.working').resolve() not in path.resolve().parents:
                parser.error('Keep profiles and results under .working/')
        cfg = json.loads(args.profile.read_text())
        if cfg['mode'] != SUITES[args.suite][0] or not all(
                re.fullmatch('[a-fA-F0-9]{64}', cfg['builds'][s]) for s in LINE):
            parser.error('Wrong prepared profile or missing build hashes')
        with ExitStack() as stack, args.output.open('x') as out:
            return int(bool(execute(connect(stack, cfg), cfg, args.suite, out)))


if __name__ == '__main__':
    raise SystemExit(main())
