"""Positive USB component checks on three identified Wios. No flashing or RF."""
import hashlib
import json
import secrets
from datetime import datetime, timezone
from wio_hop_bench import ask, check, frames, inject


def exercise(ports):
    slots = "ABE"
    check(len(ports) == 3, "three Wios required")
    for p in ports:
        ask(p, "version", "HOP-USB-1")
    ids = [bytes.fromhex(ask(p, "seed " + secrets.token_hex(32))[0].decode()) for p in ports]
    check(len({x[:2] for x in ids}) == 3 and all(len(x)==32 for x in ids), "fixture key collision")
    for mode in ("protected","secure"):
        for i in range(3):
            order = [(i+j)%3 for j in range(3)]
            a,b,c = [ports[j] for j in order]
            src,relay,dst = [slots[j] for j in order]
            common = secrets.token_bytes(64)
            for p,client,peer in ((a,bytes(32),bytes(32)), (b,ids[i],bytes(32)),
                                  (c,bytes(32),ids[order[1]] if mode=="secure" else bytes(32))):
                ask(p,"init "+(common+client+peer).hex())
                ask(p,mode)
            count,sign = map(int,ask(a,"make 20"+secrets.token_hex(16)))
            original = frames(a,count,[])
            count,prepare = map(int,inject(b,"relay",original))
            copies = frames(b,count,[ids[order[1]]])
            length,verify,trust = map(int,inject(c,"inbox",copies))
            check((length,trust)==(32,1),"incorrect length or personal trust")
            print(json.dumps(dict(case=f"USB-{mode}-{src}{relay}{dst}",suite="Wio components",
                fixture=src+relay+dst,slots=slots,board="Wio Tracker L1 OLED",layer="L3",
                roles={src:"origin",relay:"relay",dst:"recipient"},modes=mode,
                timestamp=datetime.now(timezone.utc).isoformat(),topology=src+relay+" "+relay+dst,
                fingerprints={s:hashlib.sha256(k).hexdigest()[:16] for s,k in zip(slots,ids)},
                trust="local client grant, recipient pins relay only in Secure",message="group",
                expected="32 bytes, verified author without personal pin",observed=length,
                frames=[len(original),len(copies)],forwarded=1,verified_inbox=1,
                processing_us={src:sign,relay:prepare,dst:verify},terminal="USB reply complete",
                status="PASS",reason="Observed signed origin, handoff and verified decrypted content",
                unsupported="No production app, RF, persistent enrollment or OLED in diagnostic")),flush=True)
