"""Generate expectations first, then exercise disconnected firmware components."""
import datetime
import hashlib
import itertools
import json
import os
from collections import Counter
from pathlib import Path
import subprocess
import time

D = Path(os.environ.get("FIVE_HOST_DIR", ".working/five-host"))
SLOTS = "ABCDE"
LINE = "ABBCCDDE"
GRAPHS = ["-", "AB", "ABBC", "ABBCCD", LINE, "ABBCDE", "ABACBDCDDE", "ABBCBDCDDE", LINE]


def stamp():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def generate():
    def case(suite, name, roles, modes, src, dst, kind, edges=LINE, trust="adjacent"):
        # Independent path oracle. No route through an intermediate client.
        graph = {i: set() for i in range(5)}
        for a,b in zip(edges[::2], edges[1::2]):
            i,j = SLOTS.index(a), SLOTS.index(b)
            graph[i].add(j)
            graph[j].add(i)
        todo = [(src, 0)] if src >= 0 else []
        reachable = set()
        while todo:
            i,n = todo.pop()
            if (i,n) in reachable:
                continue
            reachable.add((i,n))
            if n < 4 and (i == src or roles[i] == 'R'):
                todo.extend((j,n+1) for j in graph[i] if j != src)
        expected = any(i == dst for i,n in reachable)
        if modes != 'NNNNN' and kind == 'g':
            expected = expected and any(i == dst and n > 1 for i,n in reachable)
        if suite == "trust":
            expected = modes == 'PPPPP' and trust[-2] not in 'AE'
        if suite == "mixed":
            if 'N' in modes and modes != 'NNNNN':
                expected = None
            else:
                order = modes if src == 0 else modes[::-1]
                expected = "PS" not in order[1:]
        return dict(case=name, suite=suite, roles=roles, modes=modes, topology=edges,
                    source=src, target=dst, message=kind, trust=trust, expected=expected)

    for r in range(32):
        roles = format(r, "05b").translate(str.maketrans("01", "CR"))
        clients = [i for i in range(5) if roles[i] == 'C']
        for mode in 'NPS':
            if len(clients) < 2:
                yield case("role", f"R{r:02}-{mode}-idle", roles, mode*5, -1, -1, 'i')
            for i,j in itertools.permutations(clients, 2):
                for kind in "gp":
                    yield case("role", f"R{r:02}-{mode}-{i}{j}-{kind}", roles,mode*5,i,j,kind)
    for k,edges in enumerate(GRAPHS):
        end = [4,1,2,3,4,4,4,4,4][k]
        roles = "C"+"R"*(end-1)+"C"*(5-end)
        for mode,kind,(i,j) in itertools.product("NPS","gp",[(0,end),(end,0)]):
            yield case("graph",f"G{k}-{mode}-{i}{j}-{kind}",roles,mode*5,i,j,kind,edges,"rejoin" if k==8 else "adjacent")
    for middle in itertools.product("NPS",repeat=3):
        for a,e,kind,(i,j) in itertools.product("NPS","NPS","gp",[(0,4),(4,0)]):
            modes = a+"".join(middle)+e
            yield case("mixed",f"mix-{modes}-{i}{j}-{kind}","CRRRC",modes,i,j,kind)
    for m,t,direction,k in itertools.product("PS",["absent","removed"],["ABCDE","EDCBA"],"gp"):
        for a,b in zip(direction,direction[1:]):
            yield case("trust",f"T-{m}-{t}-{a}{b}-{k}","CRRRC",m*5,SLOTS.index(direction[0]),
                       SLOTS.index(direction[-1]),k,trust=t+a+b)


def dump(path, values):
    (D/path).write_text("".join(json.dumps(v,sort_keys=True)+"\n" for v in values))


def main():
    cases=list(generate())
    assert len({c["case"] for c in cases})==len(cases)
    base=[c for c in cases if c['suite']=='role' and c['modes']=='NNNNN' and c['message']=='p']
    assert len(base)==160 and sum(c['expected'] for c in base)==98
    import sys
    if "--rejoin" in sys.argv:
        cases=[c for c in cases if c["trust"]=="rejoin"]
    else:
        dump("matrix.jsonl",cases)
    subjects = {name:sha(D/name) for name in ['normal','hop','upstream']}
    upstream={}
    totals=Counter()
    with (D/("rejoin.jsonl" if "--rejoin" in sys.argv else "network.jsonl")).open("x") as records:
        for name in ['upstream','normal','hop']:
            subset = [c for c in cases if (name=='hop') == (c['modes']!='NNNNN')]
            active = [c for c in subset if c['expected'] is not None]
            lines = [' '.join(str(c[f]) for f in ('roles','modes','topology','source','target','message','trust'))
                     for c in active]
            started = stamp()
            result = subprocess.run([str(D/name)],input='\n'.join(lines)+'\n',text=True,
                                    stdout=subprocess.PIPE,timeout=300,check=True)
            out = iter(result.stdout.splitlines())
            for c in subset:
                rec=dict(c,layer="L2",board="host",slots=SLOTS,subject=name,build=subjects[name],
                         timestamp=started,revision=(D/"revision").read_text().strip(),
                         artifact="matrix.jsonl",fixture=c['case'],terminal="not run",observed=None)
                if c["expected"] is None:
                    rec.update(status="SPEC-UNRESOLVED",reason="No approved bridge contract across Normal and signed nodes")
                else:
                    line=next(out,"ERROR missing result")
                    if line.startswith("ERROR"):
                        rec.update(status="FAIL",reason=line,terminal="aborted")
                    else:
                        graph,frames,events,fw,whole,denied,verified,trace,*counts=line.split()
                        counts=list(map(int,counts))
                        obs=counts[c['target']] if c['target']>=0 else sum(counts)
                        rec.update(observed=obs,deliveries=counts,frames=int(frames),events=int(events),
                                   forwarded=int(fw),reassembled=int(whole),rejected=int(denied),
                                   verified=int(verified),trace=trace,terminal="quiescent")
                        ok=(graph==c['topology'] and len(counts)==5 and max(counts)<=1 and obs==int(c['expected']))
                        if c['message']=='p':
                            ok &= sum(counts)==obs
                        if c['message']=='i':
                            ok &= int(frames)==int(events)==int(fw)==0
                        else:
                            ok &= int(frames)>0 and (graph=='-' or int(events)>0)
                        if name=="hop" and obs:
                            ok &= int(verified)>0
                        if c['suite']=='trust' and not c['expected']:
                            ok &= int(denied)>0 and c['trust'][-2:] in trace[::1]
                        if c['trust']=='rejoin':
                            ok &= "|" in trace
                            parts=trace.split("|")
                            ok &= len(parts)==2 and all(parts)
                        if name=="upstream":
                            upstream[c['case']]=line
                        if name=="normal":
                            ok &= line==upstream.get(c['case'])
                        rec.update(status="PASS" if ok else "FAIL",
                                   reason="Observed counts and topology agree" if ok else "Unexpected counts, trace or baseline")
                totals[rec["status"]] += 1
                records.write(json.dumps(rec,sort_keys=True)+"\n")
            assert next(out,None) is None
            records.flush()
    print(dict(totals))
    if totals['FAIL']:
        raise SystemExit(1)


if __name__=="__main__":
    main()
