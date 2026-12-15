"""Three Wio diagnostic. This does not qualify production firmware for release."""
import argparse
import hashlib
import json
import secrets
import time
from contextlib import ExitStack

import serial
from serial.tools import list_ports


def request(device, command, expected=True):
    device.write((command + "\n").encode())
    return reply(device, expected)


def reply(device, expected=True):
    line = device.readline().strip()
    if not expected and line == b"ERR":
        return
    if expected and line == b"OK":
        return b""
    if expected and line.startswith(b"OK "):
        return bytes.fromhex(line[3:].decode())
    raise RuntimeError(f"Unexpected result on {device.port}, received {len(line)} bytes")


def transfer(receiver, transmitter, receive_command, send_command):
    receiver.write((receive_command + "\n").encode())
    time.sleep(0.45)
    sent = request(transmitter, send_command)
    return sent, reply(receiver)


def run(boards, radio):
    identities = [request(board, "id") for board in boards]
    if len(set(identities)) != 3 or any(len(key) != 32 for key in identities):
        raise RuntimeError("Need three distinct bench identities")
    region = "#wio-" + secrets.token_hex(6)
    scope = hashlib.sha256(region.encode()).digest()[:16]
    print(json.dumps({"region": region, "boards": len(boards), "rf": radio}), flush=True)
    for index in range(3):
        sender, gateway, observer = boards
        generation = secrets.token_bytes(16)
        channel = secrets.token_bytes(16)
        while hashlib.sha256(channel).digest()[0] == 0x11:
            channel = secrets.token_bytes(16)
        config = scope + generation + channel + identities[0] + identities[1]
        for board in boards:
            request(board, "configure " + config.hex())
        signed = request(sender, "probe")
        request(observer, "export " + signed.hex(), False)
        altered = bytearray(signed)
        altered[-1] ^= 1
        request(gateway, "export " + altered.hex(), False)
        stock = request(gateway, "export " + signed.hex())
        request(gateway, "export " + signed.hex(), False)
        if request(observer, "check " + stock.hex()) != stock:
            raise RuntimeError("Observer did not confirm the USB sample")
        result = {"round": index + 1, "usb": "PASS", "rf": "SKIP"}
        if radio:
            signed, stock = transfer(gateway, sender, "listen", "send")
            _, receipt = transfer(observer, gateway, "observe", "forward")
            if receipt != stock:
                raise RuntimeError("Observer RF payload differs from gateway output")
            result["rf"] = "PASS"
        if (len(signed) != 94 or len(stock) != 27 or signed[:3] != bytes.fromhex("564081")
                or stock[0] != 0x14 or stock[5] != 0x41 or stock[6:8] != identities[1][:2]
                or signed[11:30] != stock[8:] or stock[8] == 0x11):
            raise RuntimeError("Frame format, non-Public selection or body mismatch")
        print(json.dumps(result), flush=True)
        boards = boards[1:] + boards[:1]
        identities = identities[1:] + identities[:1]
        if radio and index < 2:
            time.sleep(21)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rf", action="store_true", help="Run the authorized isolated RF test")
    parser.add_argument("serials", nargs=3)
    args = parser.parse_args()
    ports = {p.serial_number: p.device for p in list_ports.comports()
             if p.vid == 0x2886 and p.pid == 0x1667 and p.description == "Seeed Wio Tracker L1"}
    if len(set(args.serials)) != 3 or not set(args.serials).issubset(ports):
        parser.error("Connect three pinned Wio L1 bench boards")
    with ExitStack() as stack:
        devices = [stack.enter_context(serial.Serial(ports[s], 115200, timeout=8, write_timeout=1,
                                                     exclusive=True)) for s in args.serials]
        run(devices, args.rf)
