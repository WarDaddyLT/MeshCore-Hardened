"""Reproduce the signed clock comparison on prepared RF-disabled applications."""
import argparse
from contextlib import ExitStack
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import time

from five_app_matrix import init, radio_counters, request, run_case
from five_bench import Case, LINE, align, cli, connect, plan

ROUNDS = (0, 1, 0, 1, 0)


def check(rows, legacy=False):
    if len(rows) != len(ROUNDS) * 3:
        raise ValueError('Incomplete timing comparison')
    mode = rows[0]['mode']
    if mode not in ('protected', 'secure') or (legacy and mode != 'protected'):
        raise ValueError('Unexpected mode')
    for index, row in enumerate(rows):
        offset = ROUNDS[index // 3]
        case = Case(mode, index+1, plan(['retry'])[index % 3].name)
        before = row['before']['E']
        after = row['after']['E']
        issue = row['issued_utc']
        received = after['rx'] - before['rx']
        if (row['kind'] != case.kind or row['mode'] != mode or row['route'] != 'DEBAC'
                or row['offset'] != offset or issue - before['epoch'] != offset
                or received != len(row['observed']) or not received or row['cut']):
            raise ValueError(f'Timing or fixture mismatch at attempt {index+1}')
        checks = case.validate(dict(row, case=case.name))
        if legacy and offset:
            frames = 1 if case.kind == 'group' else 2
            match = (row['status'] == 'FAIL' and row['deliveries'] == 0 and not row['ack']
                     and row['counts'] == {'D': frames} and row['observed'] == [issue-1]*frames
                     and checks['counters'] and checks['graph'] and checks['size']
                     and (row['send_code'] == 0 if frames == 1 else row['send_code'] == 6 and row['flood']))
        else:
            match = row['status'] == 'PASS' and all(checks.values())
        if not match:
            raise ValueError(f'Observed a different outcome at attempt {index+1}')
    print('Reproduced 9 aligned deliveries and 6 one-second-offset losses' if legacy else
          'Verified 9 aligned deliveries and 6 one-second-offset deliveries')


def run(nodes, cfg, out):
    keys = {s: bytes.fromhex(cfg['keys'][s]) for s in LINE}
    if cfg['mode'] not in ('protected', 'secure') or len(set(keys.values())) != 5 or any(len(k)!=32 for k in keys.values()):
        raise ValueError('Expected a prepared signed lab profile')
    for s in 'ABE':
        status = cli(nodes[s], 'auth status')
        if (cli(nodes[s], 'auth key').lower() != keys[s].hex()
                or ('hop=' + cfg['mode']) not in status or cfg['region'] not in status):
            raise RuntimeError('Unexpected device or profile on ' + s)
    for s,peer in [('C','D'),('D','C')]:
        init(nodes[s], keys[s], keys[peer], cfg['region'], bytes.fromhex(cfg['channel']))

    def epoch(slot):
        return radio_counters(nodes, slot)[slot]['epoch']

    def tick():
        prev = epoch('D')
        end = time.monotonic() + 3
        while time.monotonic() < end:
            now = epoch('D')
            if now > prev:
                return now
        raise TimeoutError('No RTC tick')

    original = nodes['E'].send
    observations = []

    def observe(command):
        original(command)
        if command.startswith('R '):
            time.sleep(.045)
            observations.append(epoch('E'))

    align(nodes)
    nodes['E'].send = observe
    rows = []
    try:
        for offset in ROUNDS:
            for case in plan(['retry']):
                if case.kind == 'flood' and request(nodes['D'], b'\x0d'+keys['C'])[0] != 0:
                    raise RuntimeError('Route reset failed')
                now = tick()
                with ThreadPoolExecutor(4) as pool:
                    list(pool.map(lambda s: nodes[s].send('clock '+str(now-(offset if s=='E' else 0))), 'CABE'))
                time.sleep(.07)
                observations.clear()
                row = run_case(nodes, 'DEBAC', keys['C'], case.kind)
                row.update(offset=offset, observed=observations.copy(), mode=cfg['mode'], timestamp=time.time(),
                           layer='L3', id=f'CLK-{len(rows)+1:02}', revision=cfg['revision'], builds=cfg['builds'])
                rows.append(row)
                out.write(json.dumps(row)+'\n')
                out.flush()
    finally:
        nodes['E'].send = original
        align(nodes)
    check(rows)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('records', type=Path)
    parser.add_argument('--run-profile', type=Path, help='Explicitly run on preconfigured USB fixtures')
    parser.add_argument('--legacy', action='store_true', help='Audit pre-fix losses offline only')
    args = parser.parse_args()
    if args.legacy and args.run_profile:
        parser.error('--legacy only applies to historical results')
    if args.run_profile:
        for path in (args.records, args.run_profile):
            if Path('.working').resolve() not in path.resolve().parents:
                parser.error('Keep profiles and results under .working/')
        profile = json.loads(args.run_profile.read_text())
        with ExitStack() as stack, args.records.open('x') as out:
            run(connect(stack, profile), profile, out)
    else:
        check([json.loads(line) for line in args.records.read_text().splitlines()], args.legacy)
