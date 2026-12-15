"""Private three-Wio F1 Protected-mode diagnostic. Explicit RF opt-in only."""
import argparse
import hashlib
import json
import secrets
import struct
import time
from datetime import datetime, timezone
from pathlib import Path

import serial
from serial.tools import list_ports
from wio_f1_bench import ask, check, result

FIELDS = ("mounted owned started ready revision mode client actor peer denied replay proof checks jobs "
          "failed frames storage budget queued free tx client_high actor_high stack_min").split()


def state(dev):
    return dict(zip(FIELDS, struct.unpack("<24I", ask(dev, "state"))))


def connect(pin, location):
    for _ in range(60):
        for p in list_ports.comports():
            if (p.vid, p.pid, p.description, p.serial_number, p.location) == (
                    0x2886, 0x1667, "Seeed Wio Tracker L1", pin, location):
                d = serial.Serial(p.device, 115200, timeout=10, write_timeout=2, exclusive=True)
                d.reset_input_buffer()
                return d
        time.sleep(0.3)
    raise RuntimeError("Missing Wio at "+location)


def rule(dev, cmd, add=False):
    dev.write((cmd+"\n").encode())
    line=dev.readline().strip()
    if not line.startswith(b"OK "):
        if line.startswith((b"LFS ",b"QSPI ",b"ERR",b"Error",b"WARNING")):
            print("Storage diagnostic",line[:80],flush=True)
        else:
            print("Unexpected reply",len(line),line[:12],flush=True)
        time.sleep(0.5)
        dev.reset_input_buffer()
        raise RuntimeError("No policy reply")
    reply=bytes.fromhex(line[3:].decode()).decode()
    check(reply == "OK" if not add else reply.startswith("OK ") and len(reply)==35,
          "RuleStore command failed: "+cmd.split()[0]+" "+reply[:20])
    return reply[3:]


def exercise(devs, pins, locations, order, scope, row, save, rf):
    i,j,k = order
    a,b,c = (devs[x] for x in order)
    ids = [ask(d, "id") for d in (a,b,c)] + [ask(c, "peer")]
    check(len(set(ids)) == 4 and all(len(x)==32 for x in ids), "Identity collision")
    key = secrets.token_bytes(16)
    while hashlib.sha256(key).digest()[0] == 17:
        key = secrets.token_bytes(16)
    setup = "setup "+(scope+secrets.token_bytes(16)+key+b"".join(ids)).hex()
    def configure(dev):
        try:
            ask(dev,setup)
        finally:
            info=struct.unpack("<3I",ask(dev,"info"))
            print("volume, stage, remaining",info,flush=True)
            row.setdefault("mount",[]).append(list(info))
            save()

    for dev in (a,b,c):
        configure(dev)

    def record(label):
        s = state(b)
        check(s["storage"]==s["budget"]==0 and s["free"]+s["queued"]==12,
              "Storage, rate or packet pool error")
        row["observations"][label]=s
        print(row["order"],label,flush=True)
        save()
        return s

    def submit(pkt, kind):
        time.sleep(1.1)
        prev = state(b)
        check(prev["ready"] and not prev["queued"],"Unready before "+kind)
        ask(b,"input "+pkt.hex())
        s=state(b)
        check(s[kind]==prev[kind]+1 and s["queued"]==int(kind=="jobs") and
              s["tx"]==prev["tx"] and s["frames"]==prev["frames"], "Unexpected "+kind+" decision")
        if kind != "jobs":
            check(all(prev[x]==s[x] for x in ("jobs","client_high","actor_high","proof")),
                  "Rejected input changed accepted state")
        return s

    rule(b,"protected")
    allow=rule(b,"allowA",True)
    check(state(b)["ready"] and state(b)["client"]==1, "Protected activation failed")
    actor=ask(c,"make 1")
    check(submit(actor,"denied")["actor"]==0,"Unknown actor was enrolled")
    record("unknown_client")
    rule(b,"allowC",True)
    check(submit(actor,"jobs")["actor_high"]==1,"Positive actor control failed")
    check(len(ask(b,"drain"))==170,"Actor control did not reach queue")
    record("same_client_allowed_usb")
    rule(b,"denyC",True)
    blocked=ask(c,"make 2")
    check(submit(blocked,"denied")["actor"]==2,"Deny did not override allow")
    record("deny_over_allow")
    first=ask(a,"make 1")
    # An actor frame carrying the other synthetic client's short lookup hint
    # must fail full-key verification. This fixture is USB-only.
    wrong=bytearray(blocked)
    wrong[7:11]=first[7:11]
    prev=state(b)
    check(submit(wrong,"denied")["checks"]==prev["checks"], "Expected role mismatch before verification")
    record("false_client_reference")
    # Keep both references consistent and substitute a signature from a
    # different test identity to exercise the full-key check independently.
    prev=state(b)
    invalid=first[:-64]+actor[-64:]
    check(submit(invalid,"denied")["checks"]==prev["checks"]+1,"Expected failed full-key verification")
    record("wrong_client_signature")
    via_peer=ask(c,"input "+first.hex())
    check(submit(via_peer,"denied")["peer"]==0,"Unknown peer admitted")
    record("unauthorized_repeater")
    rule(b,"allowR",True)
    check(submit(via_peer,"jobs")["peer"]==1, "Allowed relay failed")
    forwarded=ask(b,"drain")
    check(len(forwarded)==172 and forwarded[6:10]==ids[3][:2]+ids[1][:2],"Two-hop path wrong")
    record("same_repeater_allowed_usb")
    submit(first,"replay")
    record("cross_path_replay")
    submit(ask(a,"make 2"),"jobs")
    rule(b,"delete "+allow)
    prev=state(b)
    ask(b,"drain","CANCEL")
    s=state(b)
    check(s["failed"]==prev["failed"]+1 and s["queued"]==0 and s["client"]==0 and
          s["tx"]==prev["tx"],"Queued revocation failed")
    record("queued_revocation")
    fresh=ask(a,"make 3")
    submit(fresh,"denied")
    record("revoked_client")
    rule(b,"allowA",True)
    submit(fresh,"jobs")
    check(len(ask(b,"drain"))==170,"Reauthorized client did not reach queue")
    before=record("restored_client_before_reboot")
    ask(b,"reset")
    b.close()
    time.sleep(3)
    b=devs[j]=connect(pins[j],locations[j])
    check(ask(b,"id")==ids[1],"Identity changed after reset")
    check(state(b)["started"]==0 and state(b)["owned"]==1,"No fresh boot")
    configure(b)
    after=state(b)
    for field in ("client","actor","peer","mode","ready","revision","client_high","actor_high"):
        check(after[field]==before[field],"Reboot lost "+field)
    check(after["jobs"]==after["checks"]==0,"RAM counters did not reset")
    record("reloaded_protected_policy")
    submit(blocked,"denied")
    record("blacklisted_after_reboot")
    submit(fresh,"replay")
    record("accepted_replay_after_reboot")
    if rf:
        time.sleep(1.2)
        origin=ask(a,"make 5")
        check(len(origin)==168 and origin[0]==0x54,"Unexpected origin")
        b.write(b"listen\n")
        time.sleep(0.45)
        check(ask(a,"send")==origin,"TX mismatch")
        result(b)
        s=record("authorized_radio_admission")
        check(s["queued"]==1 and s["proof"]==1 and s["actor"]==2,"Invalid RF admission")
        c.write(b"listen\n")
        time.sleep(0.45)
        forwarded=ask(b,"drain")
        observed=result(c)
        check(observed==forwarded and len(observed)==170 and observed[5:8]==bytes([0x41])+ids[1][:2]
              and observed[8:-68]==origin[6:-68] and observed[:5]==origin[:5],"Incorrect independent receipt")
        s=record("independent_rf_delivery")
        check(s["tx"]==s["frames"]==1 and not s["queued"] and s["client_high"]==5,
              "Unexpected relay TX counters")
        row["rf"]={"tx_bytes":[168,170],"observer_verified":True}
    else:
        submit(ask(a,"make 4"),"jobs")
        check(len(ask(b,"drain"))==170,"Reboot recovery failed")
        record("authorized_delivery_usb")
    rule(b,"normal")
    check(record("normal_restored")["mode"]==0,"Failed to restore Normal")
    row["status"]="PASS"
    save()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rf",action="store_true")
    parser.add_argument("--report",type=Path)
    parser.add_argument("--image",type=Path)
    parser.add_argument("pins",nargs=3)
    opts=parser.parse_args()
    locations={p.serial_number:p.location for p in list_ports.comports() if p.vid==0x2886 and p.pid==0x1667}
    check(len(set(opts.pins))==3,"Need three Wios")
    loc=[locations[p] for p in opts.pins]
    devs=[]
    active=False
    try:
        for i,pin in enumerate(opts.pins):
            devs.append(connect(pin,loc[i]))
        initial=[state(d) for d in devs]
        print("mounted, owned, started", [(s["mounted"],s["owned"],s["started"]) for s in initial],flush=True)
        if not opts.report:
            return
        check(not opts.report.exists() and opts.image is not None,"Need new report and known image")
        check(all(s["mounted"] and not s["owned"] and not s["started"] for s in initial),"Need clean test slots")
        region="#wio-"+secrets.token_hex(6)
        scope=hashlib.sha256(region.encode()).digest()[:16]
        info={"utc":datetime.now(timezone.utc).isoformat(),"region":region,"rf":opts.rf,
              "sha256":hashlib.sha256(opts.image.read_bytes()).hexdigest(),"status":"INCOMPLETE","runs":[]}
        def save():
            opts.report.write_text(json.dumps(info,indent=2)+"\n")
        active=True
        for i in range(3):
            if opts.rf and i:
                time.sleep(31)
            row={"order":("ABC","BCA","CAB")[i],"observations":{}}
            info["runs"].append(row)
            save()
            exercise(devs,opts.pins,loc,[(i+j)%3 for j in range(3)],scope,row,save,opts.rf)
        for d in devs:
            ask(d,"clean")
        active=False
        info["cleanup"]="PASS"
        info["status"]="PASS"
        save()
    finally:
        for d in devs:
            if active and d.is_open:
                try:
                    ask(d,"clean")
                    ask(d,"reset")
                except Exception:
                    print("Check cleanup on",d.port)
            d.close()


if __name__=="__main__":
    main()
