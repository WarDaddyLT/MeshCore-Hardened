"""Positive, in-memory USB transport for C (Lite) - A - B - E - D (M5).
Never opens or programs a device. Caller must pin every USB identity before use.
"""
import hashlib
import json
import secrets
from datetime import datetime, timezone
from wio_hop_bench import ask, check, frames, inject

VERSIONS = dict(C="ECHO-CLIENT-2", D="M5-CLIENT-2", A="WIO-RELAY-2", B="WIO-RELAY-2", E="WIO-RELAY-2")


def exercise(ports, builds, revision, output):
    check(set(ports) == set(VERSIONS), "expected five pinned ports")
    for slot, version in VERSIONS.items():
        ask(ports[slot], "version", version)
        if slot in "CD":
            ready,edges = map(int,ask(ports[slot],"screen"))
            print(slot, "display init", ready, "busy edges", edges, flush=True)
        ask(ports[slot],"newcase")
    ids = {s: bytes.fromhex(ask(p, "seed " + secrets.token_hex(32))[0].decode()) for s,p in ports.items()}
    check(all(len(x)==32 for x in ids.values()) and len({x[:2] for x in ids.values()})==5,
          "invalid or colliding fixture keys")
    for mode in ("secure","protected"):
        for route in ("CABED","DEBAC"):
            for kind in ("group","private","direct"):
                case = f"chain-{mode}-{route}-{kind}"
                record = dict(case=case, fixture=case, timestamp=datetime.now(timezone.utc).isoformat(),
                              suite="five-slot USB",layer="L3",build=builds,revision=revision,
                              board="C T-Echo Lite, D ThinkNode M5, A B E Wio Tracker L1 OLED",
                              slots="ABCDE",roles="RRCCR",topology=route,modes=mode,message=kind,
                              trust="ingress client plus incoming relay only" if mode=="secure" else "ingress client only",
                              fingerprints={s:hashlib.sha256(x).hexdigest()[:16] for s,x in ids.items()},
                              expected="3 forwards and one verified 32-byte inbox, no personal author pin",
                              forwarded=0, verified_inbox=0, processing_us={}, frames={}, trace=[],
                              artifact="five-chain.jsonl",unsupported="Application queues, persistent rules, ACKs and RF")
                try:
                    scope = secrets.token_bytes(64)
                    for i,s in enumerate(route):
                        client = ids[route[0]] if i==1 else bytes(32)
                        relay = ids[route[i-1]] if mode=="secure" and i>=2 else bytes(32)
                        ask(ports[s],"init "+(scope+client+relay).hex())
                        ask(ports[s],mode)
                    nonce=secrets.token_bytes(16)
                    src,dst=route[0],route[-1]
                    if kind=="group":
                        request="make 20"+nonce.hex()
                    else:
                        path = b"\xff" if kind=="private" else b"\x03"+b"".join(ids[x][:2] for x in route[1:-1])
                        request="peer "+(ids[dst]+nonce+path).hex()
                    total,elapsed=map(int,ask(ports[src],request))
                    record["processing_us"][src]=elapsed
                    path=[]
                    for index,s in enumerate(route[:-1]):
                        packets=frames(ports[s],total,path)
                        check(total>0, "missing frames")
                        record["frames"][s]=[len(x) for x in packets]
                        target=route[index+1]
                        record["trace"].append(s+target)
                        if target==dst:
                            length,elapsed,trust=map(int,inject(ports[dst],"inbox",packets))
                            check((length,trust)==(32,1),"unexpected plaintext length or author trust")
                            record.update(verified_inbox=1,observed=length)
                        else:
                            total,elapsed=map(int,inject(ports[target],"relay",packets))
                            path.append(ids[target])
                            record["forwarded"]+=1
                        record["processing_us"][target]=elapsed
                    check(record["forwarded"]==3 and record["verified_inbox"]==1,"incomplete chain")
                    record.update(status="PASS",terminal="inbox verified",reason="All path prefixes and decrypted content checked")
                except Exception:
                    record.update(status="FAIL",terminal="stopped",reason="USB fixture failed at last recorded stage")
                    raise
                finally:
                    output.write(json.dumps(record)+"\n")
                    output.flush()
                print(case,"PASS",flush=True)
