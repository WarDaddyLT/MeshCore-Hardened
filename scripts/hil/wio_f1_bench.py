"""Three Wio F1 hardware diagnostic. No production configuration or flash writes."""
import argparse
import hashlib
import json
import secrets
import struct
import time
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path

import serial
from serial.tools import list_ports


def check(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def result(port, expect="OK"):
    line = port.readline().strip()
    if expect != "OK":
        check(line == expect.encode(), f"{port.port} expected {expect}, received {len(line)} bytes")
        return
    check(line == b"OK" or line.startswith(b"OK "), f"{port.port} expected OK, received {len(line)} bytes")
    return bytes.fromhex(line[3:].decode())


def ask(port, command, expect="OK"):
    port.write((command+"\n").encode())
    return result(port, expect)


def stats(port):
    return dict(zip(("checks","verify_us","peak_us","proof","replay","denied","tx","stack_min"),
                    struct.unpack("<8I", ask(port,"stats"))))


def inspect_frame(packet, i, hops, ids, body, seq):
    path = b"".join(k[:2] for k in ids[1:hops+1])
    check(packet[0] == 0x54 and packet[3:6] == bytes([0,0,64+hops]) and
          packet[6:6+len(path)] == path, "unexpected scope or path")
    data = packet[6+len(path):]
    check(data[0] == 0xa0+i and int.from_bytes(data[5:9],"little") == seq and
          data[9] == (12 if seq==3 else 8) and data[10] == len(body), "unexpected header")
    check(data[11:-132] == body[i*len(body)//seq:(i+1)*len(body)//seq], "changed body slice")
    return data[-132:-68]


def exercise(nodes, scope, rf):
    ports, ids = zip(*nodes)
    key = secrets.token_bytes(16)
    while hashlib.sha256(key).digest()[0] == 17:
        key = secrets.token_bytes(16)
    setup = scope + secrets.token_bytes(16) + key + b"".join(ids)
    before = [stats(p) for p in ports] if rf else None
    for p in ports:
        ask(p, "setup "+setup.hex())
    for seq in ([1] if rf else [1,2,3]):
        if not rf:
            time.sleep(1.1)
        body = ask(ports[0], f"make {seq}")
        check(len(body)==(19 if seq==1 else 179) and body[0]!=17, "unexpected channel or length")
        proof = None
        frames = []
        for h, sender in enumerate(ports):
            receiver = ports[(h+1)%3]
            packets = [ask(sender, f"get {i}") for i in range(seq)]
            for i, packet in enumerate(packets):
                sig = inspect_frame(packet,i,h,ids,body,seq)
                if proof is None:
                    proof = sig
                check(sig==proof, "changed author proof")
            frames.append([len(pkt) for pkt in packets])
            if rf and h<2:
                receiver.write(b"listen\n")
                time.sleep(0.5)
                sent = ask(sender, "send")
                check(sent == packets[0], "TX differs from staged frame")
                check(result(receiver)==body, "RF receive mismatch")
            else:
                if seq==1 and not rf:
                    damaged = bytearray(packets[0])
                    damaged[-1] ^= 1
                    ask(receiver,"input "+damaged.hex(),"ERR")
                for i in reversed(range(seq)):
                    response = ask(receiver, "input "+packets[i].hex(), "PART" if i else "OK")
                    if not i:
                        check(response==body, "USB receive mismatch")
            ask(receiver, "input "+packets[0].hex(), "ERR")
        yield {"fragments":seq, "bytes_by_hop":frames, "authenticated_body":"PASS",
               "duplicate":"PASS", "return_to_origin":"USB"}
    if rf:
        for i,p in enumerate(ports):
            after=stats(p)
            check(after["tx"]-before[i]["tx"]==int(i<2) and after["proof"]-before[i]["proof"]==1,
                  "radio or proof count mismatch")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rf",action="store_true")
    parser.add_argument("--image",type=Path,required=True)
    parser.add_argument("--report",type=Path,required=True)
    parser.add_argument("serials",nargs=3)
    args=parser.parse_args()
    ports={p.serial_number:p.device for p in list_ports.comports()
           if p.vid==0x2886 and p.pid==0x1667 and p.description=="Seeed Wio Tracker L1"}
    check(len(set(args.serials))==3 and set(args.serials)<=ports.keys(),"Check Wio mapping")
    region="#wio-"+secrets.token_hex(6)
    scope=hashlib.sha256(region.encode()).digest()[:16]
    info={"utc":datetime.now(timezone.utc).isoformat(),"region":region,
          "image_sha256":hashlib.sha256(args.image.read_bytes()).hexdigest(),
          "rf_requested":args.rf,"rounds":[],"status":"INCOMPLETE"}
    def save():
        args.report.write_text(json.dumps(info,indent=2)+"\n")
    save()
    with ExitStack() as stack:
        devices=[stack.enter_context(serial.Serial(ports[s],115200,timeout=9,write_timeout=2,exclusive=True))
                 for s in args.serials]
        try:
            ids=[ask(p,"id") for p in devices]
            check(len(set(ids))==3 and all(len(k)==32 for k in ids),"Nonunique Wio identities")
            nodes=list(zip(devices,ids))
            for rf in ([False,True] if args.rf else [False]):
                for i in range(3):
                    if rf:
                        time.sleep(32 if i else 1.2)
                    row={"path":("ABC","BCA","CAB")[i],"medium":"RF" if rf else "USB","checks":[]}
                    info["rounds"].append(row)
                    print(row["medium"],row["path"],flush=True)
                    for evidence in exercise(nodes[i:]+nodes[:i],scope,rf):
                        row["checks"].append(evidence)
                        save()
                    row["status"]="PASS"
                    info["counters"]=[stats(d) for d in devices]
                    save()
            for counters in info["counters"]:
                check(counters["denied"]>=3 and counters["proof"]==(12 if args.rf else 9)
                      and counters["replay"]==(12 if args.rf else 9)
                      and counters["tx"]==(2 if args.rf else 0),"Unexpected device totals")
        finally:
            for d in devices:
                ask(d,"clear")
    info["status"]="PASS"
    save()
    print(json.dumps(info["counters"]),flush=True)


if __name__=="__main__":
    main()
