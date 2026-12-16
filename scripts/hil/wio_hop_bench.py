"""Three Wio USB-only local-trust test. No radio, firmware upload or persistent keys."""
import argparse
import json
import secrets
from contextlib import ExitStack
from statistics import median

import serial


def check(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def ask(port, request, expect="OK"):
    port.write(request.encode("ascii") + b"\n")
    reply = port.readline().strip().split()
    check(reply and reply[0] == expect.encode(), "unexpected " + request.split()[0] + " result, expected " + expect)
    return reply[1:]


def frames(port, count, path):
    result = []
    for i in range(count):
        raw = bytes.fromhex(ask(port, f"get {i}")[0].decode())
        check(len(raw) <= 255 and raw[0] == 0x94 and raw[3:5] == bytes(2), "bad frame")
        check(raw[5] == 64 + len(path) and raw[6:6+2*len(path)] == b"".join(k[:2] for k in path),
              "unexpected path")
        result.append(raw)
    return result


def inject(port, operation, packets, expected="OK"):
    for raw in packets[:0:-1]:
        ask(port, operation + " " + raw.hex(), "PART")
    return ask(port, operation + " " + packets[0].hex(), expected)


def exercise(ports):
    a, b, c = ports
    for p in ports:
        ask(p, "version", "HOP-USB-1")
    ids = [bytes.fromhex(ask(p, "seed " + secrets.token_hex(32))[0].decode()) for p in ports]
    check(all(len(k) == 32 for k in ids) and len({k[:2] for k in ids}) == 3, "invalid test identities")
    common = secrets.token_bytes(64)

    def configure(p, client=bytes(32), peer=bytes(32)):
        ask(p, "init " + (common + client + peer).hex())

    configure(a, peer=ids[2])
    configure(b)
    configure(c)
    results = []
    for case, length in enumerate([8, 24, 1, 117, 118, 154] + [32] * 10):
        count, signing = map(int, ask(a, "make " + bytes([length]).hex() + secrets.token_hex(16)))
        check(count == (1 if length <= 117 else 2 if length <= 149 else 3), "unexpected ingress count")
        original = frames(a, count, [])
        if case == 0:
            inject(b, "relay", original, "ERR")
            configure(b, client=ids[0])
            corrupt = bytearray(original[0])
            corrupt[-1] ^= 1
            inject(b, "relay", [corrupt], "ERR")
        count, elapsed = map(int, inject(b, "relay", original))
        copies = frames(b, count, [ids[1]])
        if case == 0:
            inject(b, "relay", original, "ERR")
            ask(c, "relay " + copies[0].hex(), "ERR")
            configure(c, peer=ids[1])
            second_count, _ = map(int, inject(c, "relay", copies))
            second = frames(c, second_count, [ids[1], ids[2]])
            received, verify, trust = map(int, inject(a, "inbox", second))
            check(received == length and trust == 1, "two relay proof mismatch")
            print("PASS unknown client, tamper, replay, unknown peer, two Secure relays", flush=True)
            continue
        if case == 1:
            configure(c)
            ask(c, "inbox " + copies[0].hex(), "ERR")
            ask(c, "protected")
        if case == 2:
            ask(c, "secure")
            configure(c, peer=ids[1])
        if case == 3:
            configure(c, client=ids[0], peer=ids[1])
        received, verify, trust = map(int, inject(c, "inbox", copies))
        check(received == length and trust == (1 if case < 3 else 2), "content or personal trust mismatch")
        if case == 1:
            inject(c, "inbox", copies, "ERR")
            print("PASS Protected unknown relay and duplicate delivery suppression", flush=True)
        results.append(dict(text=length, origin_bytes=list(map(len, original)), relay_bytes=list(map(len, copies)),
                            sign_us=signing, verify_us=verify, relay_final_fragment_us=elapsed))
    samples = [row for row in results if row["text"] == 32]
    summary = {}
    for key in ["sign_us", "verify_us", "relay_final_fragment_us"]:
        values = sorted(row[key] for row in samples)
        summary[key] = dict(n=len(values), median=median(values), p95=values[-1])
    print(json.dumps(dict(samples=results, timings=summary), sort_keys=True), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ports", nargs=3)
    args = parser.parse_args()
    with ExitStack() as stack:
        exercise([stack.enter_context(serial.Serial(path, 115200, timeout=4, exclusive=True)) for path in args.ports])
