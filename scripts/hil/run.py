#!/usr/bin/env python3
"""Observe four stock MeshCore/Hardened devices on an isolated RF bench."""

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
from glob import glob
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import re
from secrets import token_hex
import struct
import sys
import time
import tempfile
import uuid
import xml.etree.ElementTree as ET

try:
    import serial
    from serial.tools import list_ports
except ImportError:
    sys.exit("Install pyserial in CLion's Python interpreter: python -m pip install pyserial")

try:
    import termios
except ImportError:
    INPUT_FLUSH_ERRORS = (OSError,)
else:
    INPUT_FLUSH_ERRORS = (OSError, termios.error)

ROLES = ("R1", "R2", "ADMIN", "ACTOR")
REPEATERS = ROLES[:2]
KEY = re.compile(r"[0-9a-fA-F]{64}")
RULE = re.compile(r"OK ([0-9a-fA-F]{32})")
CONFIG = Path(__file__).with_name("hil_config.local.json")
DEVICE_QUERY = 22
APP_START = 1
SEND_SELF_ADVERT = 7
SEND_CONTACT_TEXT = 2
SEND_CHANNEL_TEXT = 3
GET_CONTACTS = 4
REMOVE_CONTACT = 15
EXPORT_CONTACT = 17
IMPORT_CONTACT = 18
SET_OTHER_PARAMS = 38
NEXT_MESSAGE = 10
SEND_LOGIN = 26
GET_CONTACT = 30
GET_CHANNEL = 31
SET_SCOPE_OVERRIDE = 54
SET_PATH_HASH_MODE = 61
GET_DEFAULT_SCOPE = 64
CONTACT_INFO = 3
CONTACTS_BEGIN = 2
CONTACTS_END = 4
CONTACT_EXPORTED = 11
TEXT_SENT = 6
CONTACT_MESSAGE = 7
CHANNEL_MESSAGE = 8
NO_MORE_MESSAGES = 10
CONTACT_MESSAGE_V3 = 16
CHANNEL_MESSAGE_V3 = 17
CLI_REPLY = 1
CLI_COMMAND = 3
CHANNEL_INFO = 18
DEFAULT_SCOPE_INFO = 28
PUBLIC_KEY = bytes.fromhex("8b3387e9c5cdea6ac9e5edbaa115cd72")
DEVICE_INFO = 13
SELF_INFO = 5
RAW_RX = 0x88
PILOT_STATUS_CAPTURE = 0xf4
LOGIN_SUCCESS = 0x85
LOGIN_FAILURE = 0x86
CONTACT_NOT_FOUND = bytes((1, 2))
QUIET_TRIALS = 20
QUIET_INTERVAL_SECONDS = 60


class Skip(Exception):
    """Missing bench prerequisites."""


class Failure(Exception):
    """Observed failure or inconclusive RF evidence."""


def pairs(text):
    return dict(re.findall(r"([\w-]+)=([^\s]+)", text))


def fingerprint(key):
    return sha256(bytes.fromhex(key)).hexdigest()[:12]


def decode_flood(frame, payload_type, minimum):
    if not frame or frame[0] != RAW_RX or len(frame) < 5:
        return None
    raw = frame[3:]
    header = raw[0]
    route = header & 3
    if header >> 6 or ((header >> 2) & 15) != payload_type or route not in (0, 1):
        return None
    cursor = 5 if route == 0 else 1
    if len(raw) <= cursor:
        return None
    size = (raw[cursor] >> 6) + 1
    count = raw[cursor] & 63
    path_end = cursor + 1 + size * count
    if size > 3 or path_end + minimum > len(raw):
        return None
    path = [raw[i:i + size].hex() for i in range(cursor + 1, path_end, size)]
    return raw[path_end:], path


def decode_advert(frame, origin):
    """Extract signed-advert routing metadata from a stock raw RX event."""
    observation = decode_flood(frame, 4, 100)
    if not observation:
        return None
    payload, path = observation
    if payload[:32] != origin:
        return None
    stamp = int.from_bytes(payload[32:36], "little")
    # Group copies of an identical signed advert, independent of the path.
    advert = sha256(payload).hexdigest()[:16]
    return {"stamp": stamp, "advert": advert, "path": path}


def decode_public_text(frame):
    observation = decode_flood(frame, 5, 19)
    if not observation:
        return None
    payload, path = observation
    if payload[0] != 0x11 or (len(payload) - 3) % 16:
        return None
    return sha256(payload).hexdigest()[:16], path


def decode_quiet_receipt(frame, slot, text, timestamp):
    if not frame or frame[0] not in (CHANNEL_MESSAGE, CHANNEL_MESSAGE_V3):
        return None
    offset = 4 if frame[0] == CHANNEL_MESSAGE_V3 else 1
    if len(frame) <= offset + 7 or frame[offset] != slot or frame[offset + 2] != 0:
        return None
    path = frame[offset + 1]
    if path >> 6 != 1 or struct.unpack_from("<I", frame, offset + 3)[0] != timestamp:
        return None
    if not frame[offset + 7:].endswith(b": " + text):
        return None
    return path & 63


def decode_cli_reply(frame, repeater_key):
    if not frame or frame[0] not in (CONTACT_MESSAGE, CONTACT_MESSAGE_V3):
        return None
    offset = 4 if frame[0] == CONTACT_MESSAGE_V3 else 1
    if len(frame) <= offset + 12 or frame[offset:offset + 6] != repeater_key[:6]:
        return None
    if frame[offset + 7] != CLI_REPLY:
        return None
    return frame[offset + 12:].decode("ascii", errors="replace")


def ports():
    return list(list_ports.comports())


def select_ports(config):
    by_id = {str(Path(path).resolve()): path for path in glob("/dev/serial/by-id/*")}
    visible = ports()
    selected = {}
    roles = config.get("roles", {})
    if not isinstance(roles, dict) or set(roles) != set(ROLES):
        raise Skip("Configure exactly R1, R2, ADMIN and ACTOR.")
    for role in ROLES:
        settings = roles[role]
        if not isinstance(settings, dict):
            raise Skip(f"{role} configuration must be an object.")
        stable_path = settings.get("by_id")
        serial_number = settings.get("serial_number")
        location = settings.get("location")
        vid_pid = settings.get("vid_pid")
        if not (stable_path or serial_number or (location and vid_pid)):
            raise Skip(f"{role} needs by_id, serial_number, or location plus vid_pid.")
        if stable_path and stable_path not in by_id.values():
            raise Skip(f"{role} stable USB path is absent.")
        matches = []
        for port in visible:
            address = str(Path(port.device).resolve())
            if stable_path and by_id.get(address) != stable_path:
                continue
            if serial_number and port.serial_number != serial_number:
                continue
            if location and port.location != location:
                continue
            if vid_pid and (port.vid is None or port.pid is None
                            or f"{port.vid:04x}:{port.pid:04x}" != vid_pid.lower()):
                continue
            if port.device.startswith("/dev/tty.") and sys.platform == "darwin":
                continue
            matches.append(stable_path or by_id.get(address, port.device))
        if len(matches) != 1 or matches[0] in selected.values():
            raise Skip(f"{role} did not resolve to one unique USB device.")
        selected[role] = matches[0]
    return selected


class Device:
    def __init__(self, name, port):
        self.name = name
        self.usb = serial.Serial(port=None, baudrate=115200, timeout=0.1, write_timeout=1,
                                 exclusive=True)
        self.usb.port = port
        self.usb.dtr = True
        self.usb.rts = False
        self.usb.open()
        self.buffer = bytearray()

    def cli(self, command):
        try:
            self.usb.reset_input_buffer()
        except INPUT_FLUSH_ERRORS as error:
            raise serial.SerialException(f"{self.name} USB input became unavailable.") from error
        self.usb.write((command + "\r").encode("ascii"))
        end = time.monotonic() + 3
        while time.monotonic() < end:
            line = self.usb.readline().decode("ascii", errors="replace").strip()
            if line.startswith("->"):
                return line[2:].strip()
        raise Failure(f"{self.name} timed out on {command.split()[0]}.")

    def frame(self):
        self.buffer.extend(self.usb.read(min(self.usb.in_waiting or 1, 4096)))
        while self.buffer:
            start = self.buffer.find(b">")
            if start < 0:
                self.buffer.clear()
                return None
            del self.buffer[:start]
            if len(self.buffer) < 3:
                break
            size = int.from_bytes(self.buffer[1:3], "little")
            if not 1 <= size <= 512:
                del self.buffer[0]
                continue
            if len(self.buffer) < size + 3:
                break
            frame = bytes(self.buffer[3:3 + size])
            del self.buffer[:3 + size]
            return frame
        return None

    def request(self, payload, expected):
        accepted = (expected,) if isinstance(expected, int) else expected
        self.usb.write(b"<" + struct.pack("<H", len(payload)) + payload)
        end = time.monotonic() + 4
        while time.monotonic() < end:
            frame = self.frame()
            if frame and frame[0] in accepted:
                return frame
            if frame and frame[0] == 1:
                raise Failure(f"{self.name} rejected companion command {payload[0]}.")
        raise Failure(f"{self.name} did not answer companion command {payload[0]}.")

    def repeater_reply(self, repeater, command):
        key = bytes.fromhex(repeater.key)
        header = bytes((SEND_CONTACT_TEXT, CLI_COMMAND, 0)) + struct.pack("<I", 0)
        self.request(header + key[:6] + command, TEXT_SENT)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            frame = self.request(bytes((NEXT_MESSAGE,)),
                                 (NO_MORE_MESSAGES, CONTACT_MESSAGE, CONTACT_MESSAGE_V3, 8, 17))
            if frame[0] == NO_MORE_MESSAGES:
                time.sleep(0.5)
                continue
            reply = decode_cli_reply(frame, key)
            if reply is None:
                raise Failure(f"{self.name} returned a message unrelated to the test request.")
            return reply
        raise Failure(f"{self.name} did not receive a CLI reply from {repeater.name}.")

    def captured_repeater_status(self, repeater):
        key = bytes.fromhex(repeater.key)
        self.request(bytes((PILOT_STATUS_CAPTURE,)) + key, 0)
        try:
            header = bytes((SEND_CONTACT_TEXT, CLI_COMMAND, 0)) + bytes(4)
            self.request(header + key[:6] + b"rules status", TEXT_SENT)
            deadline = time.monotonic() + 25
            while time.monotonic() < deadline:
                reply = self.request(bytes((PILOT_STATUS_CAPTURE,)), PILOT_STATUS_CAPTURE)
                if len(reply) > 1:
                    return pairs(reply[1:].decode("ascii"))
                time.sleep(0.5)
            raise Failure(f"{self.name} did not receive a fresh status from {repeater.name}.")
        finally:
            self.request(bytes((PILOT_STATUS_CAPTURE, 0)), 0)

    def acl_permissions(self, key):
        self.usb.reset_input_buffer()
        self.usb.write(b"get acl\r")
        started = False
        deadline = time.monotonic() + 3
        idle = None
        result = 0
        while time.monotonic() < deadline:
            line = self.usb.readline().decode("ascii", errors="replace").strip()
            if line == "ACL:":
                started = True
                idle = time.monotonic() + 0.5
            elif started and line.startswith("ACL recovery"):
                raise Failure(f"{self.name} ACL needs recovery.")
            elif started and line:
                match = re.fullmatch(r"([0-9a-fA-F]{2}) ([0-9a-fA-F]{64})", line)
                if match and match[2].lower() == key.lower():
                    result = int(match[1], 16)
                idle = time.monotonic() + 0.5
            elif started and time.monotonic() >= idle:
                return result
        raise Failure(f"{self.name} did not return an ACL listing.")

    def identify(self, baseline=False):
        if self.name in REPEATERS:
            if self.cli("get role").lstrip("> ") != "repeater":
                raise Skip(f"{self.name} is not running repeater firmware.")
            key = self.cli("get public.key").lstrip("> ")
            radio = self.cli("get radio").lstrip("> ").split(",")
            self.details = {
                "board": self.cli("board"), "version": self.cli("ver"),
                "path_hash_bytes": int(self.cli("get path.hash.mode").lstrip("> ")) + 1,
                "radio": [round(float(radio[0]) * 1000), round(float(radio[1]) * 1000),
                          int(radio[2]), int(radio[3])],
            }
            status = self.cli("rules status")
            if baseline:
                if status != "Unknown command":
                    raise Skip(f"{self.name} did not report the SaveMeshcore baseline CLI.")
            else:
                policy = pairs(status)
                if not policy.get("rev"):
                    raise Skip(f"{self.name} does not expose the Hardened rule store.")
                self.details["policy"] = policy
            filters = re.fullmatch(r"1byte (on|off), data (on|off), public (on|off)",
                                   self.cli("filter").lstrip("> "))
            if not filters:
                raise Skip(f"{self.name} did not report the inherited packet filters.")
            self.details["filters"] = dict(zip(("1byte", "data", "public"), filters.groups()))
        else:
            info = self.request(bytes((DEVICE_QUERY, 3)), DEVICE_INFO)
            state = self.request(bytes((APP_START,)) + bytes(7) + b"Hardened HIL", SELF_INFO)
            if len(info) < 80 or len(state) < 58 or state[1] != 1:
                raise Skip(f"{self.name} did not report a supported companion identity.")
            key = state[4:36].hex()
            self.details = {
                "board": info[20:60].split(b"\0", 1)[0].decode("ascii", "replace"),
                "version": info[60:80].split(b"\0", 1)[0].decode("ascii", "replace"),
                "radio": list(struct.unpack_from("<IIBB", state, 48)),
                "channel_slots": info[3],
                "path_hash_bytes": info[81] + 1 if len(info) > 81 else None,
            }
            if len(info) > 80 and info[80]:
                raise Skip(f"{self.name} has companion repeating enabled.")
        if not KEY.fullmatch(key):
            raise Skip(f"{self.name} returned an invalid public key.")
        self.key = key.lower()
        self.details["key_fingerprint"] = fingerprint(self.key)

    def stats(self):
        counters = json.loads(self.cli("stats-packets"))
        drops = pairs(self.cli("rules drops"))
        return {key: int(value) for key, value in (
            ("flood_tx", counters["flood_tx"]), ("flood_rx", counters["flood_rx"]),
            ("identity", drops["identity"]), ("probation", drops.get("probation", 0)),
            ("locked", drops.get("locked", 0)), ("filter", drops.get("filter", 0)))}


def sample(devices, sender, observer, expect_forward, report, drop_reason="identity", held_repeater=None):
    before = {role: devices[role].stats() for role in REPEATERS}
    rx, tx = devices[observer], devices[sender]
    rx.usb.reset_input_buffer()
    rx.buffer.clear()
    tx.request(bytes((SEND_SELF_ADVERT, 1)), 0)
    end = time.monotonic() + 10
    adverts = {}
    while time.monotonic() < end:
        observation = decode_advert(rx.frame(), bytes.fromhex(tx.key))
        if observation:
            path = observation["path"]
            advert = adverts.setdefault(observation["advert"], {"direct": False, "paths": []})
            if path and path not in advert["paths"]:
                advert["paths"].append(path)
            elif not path:
                advert["direct"] = True
    after = {role: devices[role].stats() for role in REPEATERS}
    deltas = {role: {key: (after[role][key] - before[role][key]) & 0xffffffff
                     for key in before[role]} for role in REPEATERS}
    report["samples"].append({"sender": sender, "observer": observer,
                              "expect_forward": expect_forward, "adverts": adverts, "deltas": deltas})
    if held_repeater:
        report["samples"][-1]["held_repeater"] = held_repeater
    if len(adverts) != 1:
        raise Failure(f"{observer} did not capture exactly one signed advert from {sender}.")
    advert = next(iter(adverts.values()))
    for role in REPEATERS:
        hop = any(path[-1] == devices[role].key[:len(path[-1])] for path in advert["paths"])
        if role == held_repeater:
            if not advert["direct"] or hop or deltas[role]["flood_tx"] or not deltas[role]["flood_rx"]:
                raise Failure(f"Could not prove that {role} held the received {sender} advert.")
        elif expect_forward:
            if not hop or deltas[role]["flood_tx"] == 0:
                raise Failure(f"No matching path and TX count proved {role} forwarded {sender}.")
        elif (not advert["direct"] or hop or deltas[role]["flood_tx"]
              or not deltas[role]["flood_rx"] or not deltas[role][drop_reason]):
            raise Failure(f"Could not prove that {role} dropped the received {sender} advert.")


def find_unacknowledged_deny(device, key, revision):
    return find_unacknowledged_rule(device, "deny", key, revision)


def find_unacknowledged_rule(device, expected_kind, key, revision, expected_scope="local", expected_subject="client"):
    # Only recover a lost acknowledgment when exactly one policy change
    # occurred and the newly visible rule matches this isolated trial.
    status = pairs(device.cli("rules status"))
    if int(status["rev"]) == revision:
        return None
    if int(status["rev"]) != revision + 1:
        raise Failure(f"{device.name} policy changed unexpectedly.")
    cursor = 0
    matches = []
    while cursor < int(status["capacity"]):
        fields = device.cli(f"rules list {cursor}").split()
        if fields == ["End"]:
            break
        next_field, rule_id, kind, subject, value, scope = fields
        next_cursor = int(next_field.removeprefix("next="))
        if next_cursor <= cursor:
            raise Failure(f"{device.name} returned an invalid rule cursor.")
        if (kind, subject, value.lower(), scope) == (expected_kind, expected_subject, key, expected_scope):
            matches.append(rule_id)
        cursor = next_cursor
    if len(matches) != 1 or not re.fullmatch(r"[0-9a-fA-F]{32}", matches[0]):
        raise Failure(f"{device.name} could not confirm the temporary {expected_kind} ID.")
    return matches[0]


def test(devices, report):
    actor = devices["ACTOR"].key
    added = {}
    try:
        sample(devices, "ADMIN", "ACTOR", True, report)
        sample(devices, "ACTOR", "ADMIN", True, report)
        for role in REPEATERS:
            device = devices[role]
            revision = int(pairs(device.cli("rules status"))["rev"])
            report["cleanup"][role] = "deny write not yet confirmed; inspect rules list"
            try:
                reply = device.cli(f"rules add deny client {actor} local")
                rule = RULE.fullmatch(reply)
                rule_id = rule[1] if rule else find_unacknowledged_deny(device, actor, revision)
            except (Failure, OSError, serial.SerialException):
                try:
                    rule_id = find_unacknowledged_deny(device, actor, revision)
                except (Failure, KeyError, ValueError, OSError, serial.SerialException):
                    report["cleanup"][role] = "temporary deny state unknown; inspect rules list"
                    raise Failure(f"{role} did not confirm the deny write or its policy state.") from None
            if not rule_id:
                report["cleanup"].pop(role)
                raise Failure(f"{role} did not create a temporary deny rule.")
            added[role] = rule_id
            report["temporary_rules"][role] = rule_id
            decision = pairs(device.cli(f"rules device client {actor}"))
            if decision.get("trust") != "denied":
                raise Failure(f"{role} did not apply the ACTOR deny.")
        sample(devices, "ACTOR", "ADMIN", False, report)
        sample(devices, "ADMIN", "ACTOR", True, report)
    finally:
        for role, rule_id in added.items():
            try:
                if not devices[role].cli(f"rules delete {rule_id}").startswith("OK"):
                    raise Failure("deletion not acknowledged")
                decision = pairs(devices[role].cli(f"rules device client {actor}"))
                if decision.get("trust") == "denied":
                    raise Failure("deny still active")
                report["cleanup"][role] = "removed"
            except (Failure, OSError, serial.SerialException):
                report["cleanup"][role] = f"manual cleanup required: rules delete {rule_id}"
        if any(value != "removed" for value in report["cleanup"].values()):
            raise Failure("A temporary deny could not be confirmed removed. See report cleanup.")
    sample(devices, "ACTOR", "ADMIN", True, report)


def test_remote_acl(devices, report):
    admin, actor = devices["ADMIN"], devices["ACTOR"]
    if not admin.test_only_inbox or not actor.test_only_inbox:
        raise Skip("The ACL case needs companion inboxes reserved for test replies.")
    for role in REPEATERS:
        repeater = devices[role]
        key = bytes.fromhex(repeater.key)
        for companion in (admin, actor):
            try:
                contact = companion.request(bytes((GET_CONTACT,)) + key, CONTACT_INFO)
            except Failure:
                raise Skip(f"{companion.name} needs {role} imported as a stock repeater contact.") from None
            if contact[1:33] != key:
                raise Skip(f"{companion.name} did not return the pinned {role} contact.")
    for role in REPEATERS:
        repeater = devices[role]
        before = pairs(repeater.cli("rules status"))
        if before.get("mode") != "normal":
            raise Skip(f"{role} must start and remain in Normal for the ACL case.")
        if admin.repeater_reply(repeater, b"rules mode normal") != "OK":
            raise Failure(f"{role} did not acknowledge ADMIN's existing Normal setting.")
        readable = pairs(actor.repeater_reply(repeater, b"rules status"))
        if readable.get("rev") != before["rev"] or readable.get("mode") != "normal":
            raise Failure(f"{role} did not return its policy status to the provisioned read-only client.")
        denied = actor.repeater_reply(repeater, b"rules mode normal")
        after = pairs(repeater.cli("rules status"))
        if denied != "Err - write permission required":
            raise Failure(f"{role} did not explicitly deny the read-only client's admin command.")
        if after.get("rev") != before["rev"] or after.get("mode") != "normal":
            raise Failure(f"{role} changed the policy during the ACL case.")
        report["samples"].append({"type": "stock remote authorization", "repeater": role,
                                  "admin_acknowledged": True, "actor_denied": True,
                                  "revision_before": before["rev"], "revision_after": after["rev"]})


def run_admin_return(devices, report, config, check_unauthorized=False, enrollment=False, free_contact_slots=False):
    report["quiet_fixture"] = quiet_fixture(devices, config)
    admin = devices["ADMIN"]
    actor = devices["ACTOR"]
    if check_unauthorized and not actor.test_only_inbox:
        raise Skip("The unauthorized-read case requires the stock OLED's reserved test inbox.")
    repeaters = [devices[role] for role in REPEATERS]
    missing_contacts = []
    for repeater in repeaters:
        key = bytes.fromhex(repeater.key)
        contact = admin.request(bytes((GET_CONTACT,)) + key, (CONTACT_INFO, 1))
        if contact == CONTACT_NOT_FOUND:
            raise Skip(f"Import the pinned {repeater.name} contact on ADMIN.")
        if contact[0] != CONTACT_INFO or contact[1:33] != key:
            raise Failure(f"ADMIN returned the wrong contact for {repeater.name}.")
        if check_unauthorized:
            known = actor.request(bytes((GET_CONTACT,)) + key, (CONTACT_INFO, 1))
            if known == CONTACT_NOT_FOUND:
                if len(contact) != 148 or contact[33] != 2:
                    raise Failure(f"ADMIN returned an invalid repeater contact for {repeater.name}.")
                missing_contacts.append((repeater, key))
            elif known[0] != CONTACT_INFO or known[1:33] != key:
                raise Failure(f"ACTOR returned the wrong contact for {repeater.name}.")
    try:
        admin.request(bytes((PILOT_STATUS_CAPTURE, 0)), 0)
    except Failure:
        raise Skip("ADMIN needs the USB pilot status-capture build.") from None

    def read(repeater, command):
        return read_pinned_repeater(repeater, config, report, lambda entry: entry.cli(command))

    starting = {repeater.name: pairs(read(repeater, "rules subnet mode")) for repeater in repeaters}
    touched = []
    acl_changes = []
    password_changes = []
    imported_contacts = []
    advert_policy_changes = []
    original_contact_setting = None
    test_password = token_hex(6) if enrollment else None

    def permissions(repeater, key):
        return read_pinned_repeater(repeater, config, report, lambda entry: entry.acl_permissions(key))

    def set_permission(repeater, key, value, label):
        previous = permissions(repeater, key)
        acl_changes.append((repeater, key, previous, label))
        report["cleanup"][label] = "restore original permission byte"
        if previous != value and (repeater.cli(f"setperm {key} {value}") != "OK"
                                  or permissions(repeater, key) != value):
            raise Failure(f"{repeater.name} did not confirm the temporary permission change.")

    try:
        if missing_contacts:
            if free_contact_slots:
                protected = {bytes.fromhex(device.key) for device in devices.values()}
                report["actor_contact_slots_freed"] = reserve_stock_contact_slots(actor, len(missing_contacts), protected)

            def contact_setting():
                frame = actor.request(bytes((APP_START,)) + bytes(7) + b"Hardened HIL", SELF_INFO)
                if len(frame) < 58 or frame[4:36] != bytes.fromhex(actor.key):
                    raise Failure("ACTOR did not return its pinned companion settings.")
                return frame[47]

            flags = contact_setting()
            if flags & 1:
                original_contact_setting = flags
                report["cleanup"]["ACTOR contact-add setting"] = "restore original contact-add flag"
                actor.request(bytes((SET_OTHER_PARAMS, flags & ~1)), 0)
                if contact_setting() != flags & ~1:
                    raise Failure("ACTOR did not enable automatic creation of the pinned contacts.")
        for repeater, key in missing_contacts:
            role = repeater.name
            exported = admin.request(bytes((EXPORT_CONTACT,)) + key, (CONTACT_EXPORTED, 1))
            if exported[0] != CONTACT_EXPORTED:
                raise Skip(f"ADMIN has no exportable signed advert for {role}.")
            label = f"ACTOR {role} contact"
            imported_contacts.append((key, label))
            report["cleanup"][label] = "remove temporary bench contact"
            result = actor.request(bytes((IMPORT_CONTACT,)) + exported[1:], (0, 1))
            if result[0] != 0:
                error = result[1] if len(result) > 1 else "unknown"
                raise Failure(f"ACTOR rejected the signed {role} contact import (code {error}).")
            if not wait_for_stock_contact(actor, role, key, 5):
                if read(repeater, "get name").lstrip("> ") != f"Bench {role}":
                    raise Skip(f"{role} needs its anonymous bench name for the direct contact fallback.")
                location = read(repeater, "gps advert").lstrip("> ")
                if location not in ("none", "prefs", "share"):
                    raise Skip(f"{role} needs a readable advert-location policy for the direct contact fallback.")
                if location != "none":
                    advert_label = f"{role} advert location"
                    advert_policy_changes.append((repeater, location, advert_label))
                    report["cleanup"][advert_label] = "restore starting advert-location policy"
                    read(repeater, "gps advert none")
                    if read(repeater, "gps advert").lstrip("> ") != "none":
                        raise Failure(f"{role} could not confirm a location-free advert.")
                response = repeater.cli("advert.zerohop")
                if not response.startswith("OK"):
                    raise Failure(f"{role} did not queue the direct contact advert.")
                if not wait_for_stock_contact(actor, role, key, 15):
                    raise Failure(f"ACTOR did not store {role} after USB import and one direct advert.")
                report["samples"].append({"type": "signed bench contact discovered by direct advert", "repeater": role})
        for repeater in repeaters:
            previous = permissions(repeater, admin.key)
            if previous & 3 != 3:
                set_permission(repeater, admin.key, previous | 3, f"{repeater.name} ADMIN ACL")
            if enrollment or (check_unauthorized and permissions(repeater, actor.key)):
                set_permission(repeater, actor.key, 0, f"{repeater.name} ACTOR ACL")
            if enrollment:
                label = f"{repeater.name} enrollment password"
                password_changes.append((repeater, label))
                report["cleanup"][label] = "disable temporary enrollment password"
                if repeater.cli(f"password {test_password}") != "OK - password saved":
                    raise Failure(f"{repeater.name} did not confirm the temporary enrollment password.")
            touched.append(repeater)
            report["cleanup"][repeater.name] = "restore original local mode"
            for mode in ("normal", "protected", "locked"):
                if (repeater.cli(f"rules mode {mode}") != "OK"
                        or pairs(read(repeater, "rules subnet mode")).get("effective") != mode):
                    raise Failure(f"{repeater.name} did not enter {mode}.")
                expected = pairs(read(repeater, "rules status"))
                reply = admin.captured_repeater_status(repeater)
                if reply != expected or pairs(read(repeater, "rules status")) != expected:
                    raise Failure(f"{repeater.name} returned different policy status over RF and USB.")
                report["samples"].append({"type": "admin status reply over LoRa", "repeater": repeater.name,
                                          "mode": mode, "revision": reply["rev"]})
                if check_unauthorized:
                    check_unauthorized_status(actor, repeater, mode, report, read, permissions)
                if enrollment:
                    check_password_enrollment(actor, repeater, mode, test_password, report, read, permissions)
    finally:
        for repeater in touched:
            try:
                read(repeater, f'rules mode {starting[repeater.name]["local"]}')
                if pairs(read(repeater, "rules subnet mode")) == starting[repeater.name]:
                    report["cleanup"][repeater.name] = "restored"
            except (Failure, OSError, serial.SerialException):
                pass
        for repeater, key, previous, label in reversed(acl_changes):
            try:
                if permissions(repeater, key) != previous:
                    read(repeater, f"setperm {key} {previous}")
                if permissions(repeater, key) == previous:
                    report["cleanup"][label] = "restored"
            except (Failure, OSError, serial.SerialException):
                pass
        for repeater, label in reversed(password_changes):
            try:
                if read(repeater, "password") == "OK - password enrollment disabled":
                    report["cleanup"][label] = "disabled"
            except (Failure, OSError, serial.SerialException):
                pass
        for repeater, location, label in reversed(advert_policy_changes):
            try:
                read(repeater, f"gps advert {location}")
                if read(repeater, "gps advert").lstrip("> ") == location:
                    report["cleanup"][label] = "restored"
            except (Failure, OSError, serial.SerialException):
                pass
        for key, label in reversed(imported_contacts):
            try:
                existing = actor.request(bytes((GET_CONTACT,)) + key, (CONTACT_INFO, 1))
                if existing[0] == CONTACT_INFO:
                    actor.request(bytes((REMOVE_CONTACT,)) + key, 0)
                if actor.request(bytes((GET_CONTACT,)) + key, (CONTACT_INFO, 1)) == CONTACT_NOT_FOUND:
                    report["cleanup"][label] = "restored"
            except (Failure, OSError, serial.SerialException):
                pass
        if original_contact_setting is not None:
            try:
                actor.request(bytes((SET_OTHER_PARAMS, original_contact_setting)), 0)
                if contact_setting() == original_contact_setting:
                    report["cleanup"]["ACTOR contact-add setting"] = "restored"
            except (Failure, OSError, serial.SerialException):
                pass
        if any(result not in ("restored", "disabled") for result in report["cleanup"].values()):
            raise Failure("The admin-return case could not confirm mode restoration.")


def reserve_stock_contact_slots(actor, slots, protected):
    device_info = actor.request(bytes((DEVICE_QUERY, 3)), DEVICE_INFO)
    if len(device_info) < 4 or not device_info[2]:
        raise Failure("ACTOR did not report a stock contact capacity.")
    capacity = 2 * device_info[2]
    start = actor.request(bytes((GET_CONTACTS,)), CONTACTS_BEGIN)
    if len(start) != 5:
        raise Failure("ACTOR did not report a stock contact count.")
    count = struct.unpack_from("<I", start, 1)[0]
    if count > capacity:
        raise Failure("ACTOR contact count exceeds its reported capacity.")
    needed = max(0, count + slots - capacity)
    selectable = []
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        reply = actor.frame()
        if not reply:
            continue
        if reply[0] == CONTACTS_END:
            break
        if reply[0] == CONTACT_INFO:
            if len(reply) != 148:
                raise Failure("ACTOR returned an unsupported stock contact record.")
            key = reply[1:33]
            if key not in protected:
                selectable.append((struct.unpack_from("<I", reply, 144)[0], key))
    else:
        raise Failure("ACTOR did not finish listing its contact records.")
    if len(selectable) < needed:
        raise Failure("ACTOR has too few disposable contacts outside the pinned fixture.")
    for _, key in sorted(selectable)[:needed]:
        actor.request(bytes((REMOVE_CONTACT,)) + key, 0)
        if actor.request(bytes((GET_CONTACT,)) + key, (CONTACT_INFO, 1)) != CONTACT_NOT_FOUND:
            raise Failure("ACTOR did not confirm removal of a disposable contact.")
    return needed


def wait_for_stock_contact(actor, role, key, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        contact = actor.request(bytes((GET_CONTACT,)) + key, (CONTACT_INFO, 1))
        if contact[0] == CONTACT_INFO and contact[1:33] == key:
            return True
        if contact != CONTACT_NOT_FOUND:
            raise Failure(f"ACTOR returned an invalid readback for temporary {role}.")
        time.sleep(0.25)
    return False


def check_unauthorized_status(actor, repeater, mode, report, read, permissions):
    key = bytes.fromhex(repeater.key)
    before = json.loads(read(repeater, "stats-packets"))["recv"]
    header = bytes((SEND_CONTACT_TEXT, CLI_COMMAND, 0)) + bytes(4)
    actor.request(header + key[:6] + b"rules status", TEXT_SENT)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        reply = actor.request(bytes((NEXT_MESSAGE,)),
                              (NO_MORE_MESSAGES, CONTACT_MESSAGE, CONTACT_MESSAGE_V3, 8, 17))
        status = decode_cli_reply(reply, key)
        if status and status.startswith("rev="):
            raise Failure(f"{repeater.name} returned protected policy status to the unapproved actor.")
        if reply[0] == NO_MORE_MESSAGES:
            time.sleep(0.5)
    after = json.loads(read(repeater, "stats-packets"))["recv"]
    if after <= before or permissions(repeater, actor.key):
        raise Failure(f"{repeater.name} did not observe the RF probe or changed the actor's permission.")
    report["samples"].append({"type": "unauthorized policy read refused", "repeater": repeater.name,
                              "mode": mode, "received_packet_delta": after - before})


def check_password_enrollment(actor, repeater, mode, password, report, read, permissions):
    key = bytes.fromhex(repeater.key)
    before = json.loads(read(repeater, "stats-packets"))["recv"]
    actor.request(bytes((SEND_LOGIN,)) + key + password.encode("ascii"), TEXT_SENT)
    accepted = False
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        frame = actor.frame()
        if frame and frame[0] in (LOGIN_SUCCESS, LOGIN_FAILURE) and frame[2:8] == key[:6]:
            accepted = frame[0] == LOGIN_SUCCESS
            break
    actual = permissions(repeater, actor.key)
    after = json.loads(read(repeater, "stats-packets"))["recv"]
    if mode == "normal":
        if not accepted or actual & 3 != 3:
            raise Failure(f"{repeater.name} did not enroll the stock client in Normal with the configured password.")
        if read(repeater, f"setperm {actor.key} 0") != "OK" or permissions(repeater, actor.key):
            raise Failure(f"{repeater.name} could not remove its temporary Normal-mode enrollment.")
    elif accepted or actual or after <= before:
        raise Failure(f"{repeater.name} admitted the stock client's password enrollment in {mode} or the RF probe was unobserved.")
    report["samples"].append({"type": "stock password enrollment", "repeater": repeater.name,
                              "mode": mode, "accepted": accepted, "received_packet_delta": after - before})


def test_modes(devices, report):
    actor, admin = devices["ACTOR"].key, devices["ADMIN"].key
    for role in REPEATERS:
        info = pairs(devices[role].cli(f"rules device client {actor}"))
        if info.get("trust") != "unknown" or "probation-hours" in info:
            raise Skip(f"{role} needs ACTOR to be unknown with no existing probation.")
        if "probation" not in pairs(devices[role].cli("rules drops")):
            raise Skip(f"{role} does not expose the required mode diagnostics.")

    added = {}
    touched = []
    try:
        for role in REPEATERS:
            device = devices[role]
            if pairs(device.cli(f"rules device client {admin}")).get("trust") == "allowed":
                continue
            revision = int(pairs(device.cli("rules status"))["rev"])
            report["cleanup"][f"{role} admin allow"] = "unconfirmed; inspect rules list"
            try:
                reply = device.cli(f"rules add allow client {admin} local")
            except (Failure, OSError, serial.SerialException):
                reply = ""
            match = RULE.fullmatch(reply)
            rule_id = match[1] if match else find_unacknowledged_rule(device, "allow", admin, revision)
            if not rule_id:
                report["cleanup"].pop(f"{role} admin allow")
                raise Failure(f"{role} did not create an ADMIN allow rule.")
            added[role] = rule_id
            report["temporary_rules"][f"{role} admin allow"] = rule_id

        for mode, counter in (("protected", "probation"), ("locked", "locked")):
            for role in REPEATERS:
                device = devices[role]
                if role not in touched:
                    touched.append(role)
                report["cleanup"][f"{role} mode"] = "must restore Normal"
                if device.cli(f"rules mode {mode}") != "OK" or pairs(device.cli("rules mode"))["mode"] != mode:
                    raise Failure(f"{role} did not confirm {mode} mode.")
            sample(devices, "ACTOR", "ADMIN", False, report, drop_reason=counter)
            if mode == "protected":
                for role in REPEATERS:
                    info = pairs(devices[role].cli(f"rules device client {actor}"))
                    if info.get("probation-hours") != "72":
                        raise Failure(f"{role} did not record ACTOR's initial probation.")
            sample(devices, "ADMIN", "ACTOR", True, report)
    finally:
        for role in touched:
            try:
                device = devices[role]
                device.cli("rules mode normal")
                if pairs(device.cli("rules mode")).get("mode") != "normal":
                    raise Failure("mode restore not confirmed")
                report["cleanup"][f"{role} mode"] = "removed"
            except (Failure, OSError, serial.SerialException):
                report["cleanup"][f"{role} mode"] = "manual cleanup required: rules mode normal"
        for role, rule_id in added.items():
            try:
                device = devices[role]
                if not device.cli(f"rules delete {rule_id}").startswith("OK"):
                    raise Failure("deletion not acknowledged")
                if pairs(device.cli(f"rules device client {admin}")).get("trust") != "unknown":
                    raise Failure("allow still active")
                report["cleanup"][f"{role} admin allow"] = "removed"
            except (Failure, OSError, serial.SerialException):
                report["cleanup"][f"{role} admin allow"] = f"manual cleanup required: rules delete {rule_id}"
        if any(value != "removed" for value in report["cleanup"].values()):
            raise Failure("Temporary mode or allow cleanup failed. See report cleanup.")
    sample(devices, "ACTOR", "ADMIN", True, report)


def sample_public_text(devices, expect_forward, report):
    before = {role: devices[role].stats() for role in REPEATERS}
    observer, sender = devices["ADMIN"], devices["ACTOR"]
    observer.usb.reset_input_buffer()
    observer.buffer.clear()
    text = f"HIL filter {uuid.uuid4().hex[:12]}".encode("ascii")
    sender.request(bytes((SEND_CHANNEL_TEXT, 0, 0)) + struct.pack("<I", int(time.time())) + text, 0)
    frames = {}
    end = time.monotonic() + 10
    while time.monotonic() < end:
        observation = decode_public_text(observer.frame())
        if observation:
            digest, path = observation
            frames.setdefault(digest, []).append(path)
    after = {role: devices[role].stats() for role in REPEATERS}
    deltas = {role: {key: (after[role][key] - before[role][key]) & 0xffffffff
                     for key in before[role]} for role in REPEATERS}
    report["samples"].append({"sender": "ACTOR", "observer": "ADMIN", "type": "Public text",
                              "expect_forward": expect_forward, "frames": frames, "deltas": deltas})
    if len(frames) != 1:
        raise Failure("Did not capture one unambiguous Public text packet.")
    paths = next(iter(frames.values()))
    for role in REPEATERS:
        hop = any(path and path[-1] == devices[role].key[:len(path[-1])] for path in paths)
        counters = deltas[role]
        if expect_forward:
            if not hop or not counters["flood_tx"]:
                raise Failure(f"No path and TX evidence of {role} forwarding Public text.")
        elif [] not in paths or hop or counters["flood_tx"] or not counters["flood_rx"] or not counters["filter"]:
            raise Failure(f"No direct observation and filter-drop evidence from {role}.")


def quiet_summary(samples):
    latencies = sorted(sample["latency_s"] for sample in samples if sample["delivered"])
    return {"attempted": len(samples), "delivered": len(latencies),
            "delivery_rate": len(latencies) / len(samples),
            "p95_s": latencies[math.ceil(len(latencies) * .95) - 1] if latencies else None}


def quiet_criteria(current, baseline):
    if baseline["p95_s"] is None:
        raise Failure("The baseline did not record a routed delivery.")
    limit = baseline["p95_s"] + max(2, baseline["p95_s"] * .20)
    return {"p95_limit_s": limit, "delivery_pass": current["delivery_rate"] >= .95,
            "latency_pass": current["p95_s"] is not None and current["p95_s"] <= limit}


def validate_quiet_baseline(baseline, current):
    if (baseline.get("status") != "PASS" or baseline.get("operation") != "quiet"
            or baseline.get("repeater_profile") != "savemeshcore"
            or len(baseline.get("samples", ())) != QUIET_TRIALS):
        raise Skip("A complete SaveMeshcore quiet comparison report is required.")
    if baseline.get("quiet_fixture") != current["quiet_fixture"]:
        raise Skip("The baseline must use the same private channel and flood scope.")
    for role in ROLES:
        old, new = baseline["devices"][role], current["devices"][role]
        keys = ("board", "radio", "key_fingerprint", "path_hash_bytes")
        keys += ("filters",) if role in REPEATERS else ("version",)
        if any(old.get(key) != new.get(key) for key in keys):
            raise Skip(f"{role} identity, radio settings, or comparison profile differs from the baseline.")
    return quiet_summary(baseline["samples"])


def quiet_fixture(devices, config):
    if any(device.details.get("path_hash_bytes") != 2 for device in devices.values()):
        raise Skip("The quiet fixture requires 2-byte path hashes on all four devices.")
    scope = config.get("bench_scope", "")
    if not re.fullmatch(r"[a-z0-9_-]{1,15}", scope):
        raise Skip("Set up the private channel and flood scope with bench.sh setup.")
    scope_key = sha256(f"#{scope}".encode()).digest()[:16]
    slots = config.get("bench_channel_slots", {})
    keys = set()
    for role in ("ADMIN", "ACTOR"):
        device = devices[role]
        slot = slots.get(role)
        if type(slot) is not int or not 0 <= slot < device.details["channel_slots"]:
            raise Skip(f"{role} needs a saved private channel slot from bench.sh setup.")
        channel = device.request(bytes((GET_CHANNEL, slot)), CHANNEL_INFO)
        key = channel[34:50]
        if len(channel) < 50 or channel[1] != slot or not channel[2] or not any(key) or key == PUBLIC_KEY:
            raise Skip(f"{role} is missing the private test channel in its saved slot.")
        keys.add(key)
        status = device.request(bytes((GET_DEFAULT_SCOPE,)), DEFAULT_SCOPE_INFO)
        if status[1:32].split(b"\0", 1)[0] != scope.encode() or status[32:48] != scope_key:
            raise Skip(f"{role} does not have the configured bench flood scope.")
    if len(keys) != 1:
        raise Skip("Both companions must have the same private test channel.")
    for role in REPEATERS:
        device = devices[role]
        if (device.cli("region list allowed") != scope or device.cli("region get *") != "*"
                or device.cli("get repeat") != "> on"):
            raise Skip(f"{role} must repeat only the configured bench flood scope.")
        image = config["roles"][role]
        if (not re.fullmatch(r"[0-9a-fA-F]{64}", image.get("firmware_sha256", ""))
                or not re.fullmatch(r"[0-9a-fA-F]{40}", image.get("firmware_git_sha", ""))):
            raise Skip(f"Record the installed {role} image hash and source commit in the local config.")
    channel_id = sha256(b"meshcore-hil-quiet-private:" + keys.pop()).hexdigest()[:16]
    return {"scope": scope, "private_channel_fingerprint": channel_id}


def prepare_quiet(devices, report, config):
    if not devices["ACTOR"].test_only_inbox:
        raise Skip("Quiet comparison requires the ACTOR inbox to be reserved for the bench.")
    report["quiet_fixture"] = quiet_fixture(devices, config)
    return config["bench_channel_slots"]


def private_group_counters(device):
    group = pairs(device.cli("rules drops group-text"))
    return {**device.stats(), "group_text_admitted_ms": int(group["admitted-ms"])}


def read_pinned_repeater(device, config, report, read):
    try:
        return read(device)
    except serial.SerialException:
        device.usb.close()
        reopen_repeater(device, config)
        device.identify()
        if device.key != config["roles"][device.name]["public_key"].lower():
            raise Failure(f"{device.name} did not return with its pinned identity.")
        report.setdefault("usb_read_reconnects", []).append(device.name)
        return read(device)


def private_counter_reader(config, report):
    def collect(device):
        uptime = int(json.loads(device.cli("stats-core"))["uptime_secs"])
        return {**private_group_counters(device), "uptime_s": uptime}

    def read(device):
        return read_pinned_repeater(device, config, report, collect)

    return read


def sample_private_mode(devices, slot, mode, report, held_repeater=None, read_counters=None):
    read_counters = read_counters or private_group_counters
    before = {role: read_counters(devices[role]) for role in REPEATERS}
    text = f"HIL private {mode} {uuid.uuid4().hex[:8]}".encode("ascii")
    payload = bytes((SEND_CHANNEL_TEXT, 0, slot)) + struct.pack("<I", int(time.time())) + text
    devices["ACTOR"].request(payload, 0)
    time.sleep(8)
    after = {role: read_counters(devices[role]) for role in REPEATERS}
    for role in REPEATERS:
        if before[role].get("uptime_s", 0) > after[role].get("uptime_s", 0):
            raise Failure(f"{role} rebooted during the private message sample "
                          f"(uptime {before[role]['uptime_s']} s to {after[role]['uptime_s']} s).")
    deltas = {role: {field: (after[role][field] - value) & 0xffffffff
                     for field, value in before[role].items() if field != "uptime_s"} for role in REPEATERS}
    report["samples"].append({"type": "private group text", "sender": "ACTOR", "mode": mode,
                              "held_repeater": held_repeater, "deltas": deltas})
    for role, counters in deltas.items():
        if role == held_repeater:
            passed = counters["flood_rx"] >= 1 and counters["flood_tx"] == counters["group_text_admitted_ms"] == 0
        elif mode == "normal":
            passed = (counters["flood_rx"] >= 1 and counters["flood_tx"] == 1
                      and counters["group_text_admitted_ms"] > 0
                      and counters["identity"] == counters["locked"] == 0)
        else:
            drop = "identity" if mode == "protected" else "locked"
            # One queued message can appear in multiple received frames.
            passed = (1 <= counters[drop] <= counters["flood_rx"]
                      and counters["flood_tx"] == counters["group_text_admitted_ms"] == 0)
        if not passed:
            raise Failure(f"{role} did not record the expected private group forwarding outcome in {mode}.")


def run_private_modes(devices, report, config):
    report["quiet_fixture"] = quiet_fixture(devices, config)
    starting = {role: pairs(devices[role].cli("rules subnet mode")) for role in REPEATERS}
    for role, state in starting.items():
        device = devices[role]
        if state.get("local") != "normal" or state.get("effective") != "normal":
            raise Skip(f"{role} must start in local and effective Normal.")
        if any(device.cli(f"get {interval}").lstrip("> ") != "0"
               for interval in ("advert.interval", "flood.advert.interval")):
            raise Skip(f"{role} must have periodic adverts disabled.")
    report["private_modes_policy_before"] = starting
    slot = config["bench_channel_slots"]["ACTOR"]
    devices["ACTOR"].request(bytes((SET_SCOPE_OVERRIDE, 0)), 0)
    read_counters = private_counter_reader(config, report)

    def read_mode(device):
        return pairs(device.cli("rules subnet mode"))

    touched = set()
    try:
        sample_private_mode(devices, slot, "normal", report, read_counters=read_counters)
        for mode in ("protected", "locked"):
            for role in REPEATERS:
                device = devices[role]
                touched.add(role)
                report["cleanup"][role] = "restore local Normal mode"
                if (device.cli(f"rules mode {mode}") != "OK"
                        or pairs(device.cli("rules subnet mode")).get("effective") != mode):
                    raise Failure(f"{role} did not confirm effective {mode} mode.")
            sample_private_mode(devices, slot, mode, report, read_counters=read_counters)
    finally:
        observed = report["private_modes_policy_after"] = {}
        for role in REPEATERS:
            device = devices[role]
            try:
                observed[role] = read_pinned_repeater(device, config, report, read_mode)
                if role in touched and observed[role]["local"] != "normal":
                    try:
                        device.cli("rules mode normal")
                    except serial.SerialException:
                        # The write may have succeeded before the USB connection dropped.
                        pass
                    observed[role] = read_pinned_repeater(device, config, report, read_mode)
                if observed[role] != starting[role]:
                    raise Failure("policy differs from starting state")
                if role in touched:
                    report["cleanup"][role] = "restored"
            except (Skip, Failure, KeyError, ValueError, OSError, serial.SerialException):
                report["cleanup"][role] = "verify local Normal and original signed subnet revision"
    if any(value != "restored" for value in report["cleanup"].values()):
        raise Failure("Private mode test policy restore could not be verified.")
    sample_private_mode(devices, slot, "normal", report, read_counters=read_counters)


def run_quiet_probe(devices, report, config):
    slots = prepare_quiet(devices, report, config)
    devices["ADMIN"].request(bytes((SET_SCOPE_OVERRIDE, 0)), 0)
    sample = quiet_trial(devices, 1, slots["ADMIN"], slots["ACTOR"])
    report["samples"].append(sample)
    if sample["hops"] is None:
        raise Failure("Client B did not receive the private topology probe.")
    if not sample["delivered"]:
        raise Skip(f"Client B received the private probe with {sample['hops']} hops. "
                   "The comparison requires exactly two hops and both repeater transmissions.")


def run_quiet(devices, report, baseline_report, config):
    slots = prepare_quiet(devices, report, config)
    reference = validate_quiet_baseline(baseline_report, report) if baseline_report is not None else None
    devices["ADMIN"].request(bytes((SET_SCOPE_OVERRIDE, 0)), 0)

    for index in range(QUIET_TRIALS):
        sent_at = time.monotonic()
        report["samples"].append(quiet_trial(devices, index + 1, slots["ADMIN"], slots["ACTOR"]))
        if index + 1 < QUIET_TRIALS:
            time.sleep(max(0, QUIET_INTERVAL_SECONDS - (time.monotonic() - sent_at)))
    summary = quiet_summary(report["samples"])
    report["quiet"] = summary
    if reference:
        result = quiet_criteria(summary, reference)
        report["quiet_comparison"] = dict(result, baseline=reference)
        if not result["delivery_pass"] or not result["latency_pass"]:
            raise Failure("Hardened missed the quiet delivery or latency threshold.")
    elif summary["delivered"] == 0:
        raise Failure("SaveMeshcore recorded no routed companion deliveries.")


def quiet_trial(devices, sequence, sender_slot, receiver_slot):
    sender, receiver = devices["ADMIN"], devices["ACTOR"]
    before = {role: int(json.loads(devices[role].cli("stats-packets"))["flood_tx"]) for role in REPEATERS}
    text = f"HIL quiet {uuid.uuid4().hex[:8]}".encode("ascii")
    timestamp = int(time.time())
    started = time.monotonic()
    sender.request(bytes((SEND_CHANNEL_TEXT, 0, sender_slot)) + struct.pack("<I", timestamp) + text, 0)
    hops, latency = None, None
    while time.monotonic() - started < 15:
        frame = receiver.request(bytes((NEXT_MESSAGE,)),
                                 (NO_MORE_MESSAGES, CHANNEL_MESSAGE, CHANNEL_MESSAGE_V3,
                                  CONTACT_MESSAGE, CONTACT_MESSAGE_V3))
        hops = decode_quiet_receipt(frame, receiver_slot, text, timestamp)
        if hops is not None:
            latency = round(time.monotonic() - started, 3)
            break
        if frame[0] == NO_MORE_MESSAGES:
            time.sleep(.1)
    after = {role: int(json.loads(devices[role].cli("stats-packets"))["flood_tx"]) for role in REPEATERS}
    deltas = {role: (after[role] - before[role]) & 0xffffffff for role in REPEATERS}
    return {"trial": sequence, "sender": "ADMIN", "receiver": "ACTOR", "hops": hops,
            "flood_tx_delta": deltas, "latency_s": latency,
            "delivered": hops == len(REPEATERS) and all(n == 1 for n in deltas.values())}


def test_filtering(devices, report):
    for role in ("ADMIN", "ACTOR"):
        channel = devices[role].request(bytes((GET_CHANNEL, 0)), CHANNEL_INFO)
        if len(channel) < 50 or channel[34:50] != PUBLIC_KEY:
            raise Skip(f"{role} channel 0 needs the stock Public channel on the isolated bench.")
    for role in REPEATERS:
        if devices[role].cli("filter public").lstrip("> ") != "filter public off":
            raise Skip(f"{role} must start with the Public filter off.")
    touched = []
    try:
        sample_public_text(devices, True, report)
        for role in REPEATERS:
            device = devices[role]
            touched.append(role)
            report["cleanup"][f"{role} Public filter"] = "must restore off"
            device.cli("filter public on")
            if device.cli("filter public").lstrip("> ") != "filter public on":
                raise Failure(f"{role} did not confirm Public filtering.")
        sample_public_text(devices, False, report)
        sample(devices, "ADMIN", "ACTOR", True, report)
    finally:
        for role in touched:
            try:
                device = devices[role]
                device.cli("filter public off")
                if device.cli("filter public").lstrip("> ") != "filter public off":
                    raise Failure("filter restore not confirmed")
                report["cleanup"][f"{role} Public filter"] = "removed"
            except (Failure, OSError, serial.SerialException):
                report["cleanup"][f"{role} Public filter"] = "manual cleanup required: filter public off"
        if any(value != "removed" for value in report["cleanup"].values()):
            raise Failure("Temporary Public filter cleanup failed. See report cleanup.")
    sample_public_text(devices, True, report)


def saved_repeater_state(device):
    device.identify()
    state = {field: device.details[field] for field in ("version", "path_hash_bytes", "radio", "filters")}
    state["policy"] = pairs(device.cli("rules status"))
    state["subnet_mode"] = pairs(device.cli("rules subnet mode"))
    state["onboarding"] = pairs(device.cli("rules onboarding"))
    sync = pairs(device.cli("rules sync status"))
    state["sync"] = {field: sync.get(field, "") for field in ("domain", "region", "key")}
    for command in ("get advert.interval", "get flood.advert.interval", "get loop.detect",
                    "get repeat", "region default", "region list allowed"):
        state[command] = device.cli(command).lstrip("> ")
    return state


def run_storage_probe(devices, report):
    device = devices["R1"]
    initial = pairs(device.cli("rules status"))
    before = pairs(device.cli("rules storage"))
    if not before.get("stage") or not before.get("snapshot"):
        raise Skip("R1 needs firmware with the USB storage diagnostic.")
    report["storage_probe"] = evidence = {"before": before, "policy_before": initial}
    rate = int(initial["rate"])
    test_rate = 600 if rate != 600 else 599
    report["cleanup"]["R1 rate"] = "verify and restore starting rate over USB"
    try:
        evidence["reply"] = device.cli(f"rules rate {test_rate}")
        evidence["attempt"] = pairs(device.cli("rules storage"))
        evidence["policy_after_attempt"] = pairs(device.cli("rules status"))
        if (evidence["reply"] != "OK" or evidence["attempt"].get("stage") != "committed"
                or evidence["policy_after_attempt"].get("rate") != str(test_rate)):
            raise Failure("R1 did not commit the temporary USB rate setting.")
    finally:
        if pairs(device.cli("rules status")).get("rate") != str(rate):
            device.cli(f"rules rate {rate}")
        evidence["policy_final"] = pairs(device.cli("rules status"))
        if evidence["policy_final"].get("rate") != str(rate):
            raise Failure("R1 did not restore the starting USB rate setting.")
        report["cleanup"]["R1 rate"] = "restored"


def reopen_repeater(device, config):
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        try:
            device.usb.port = select_ports(config)[device.name]
            device.usb.open()
            elapsed = int(json.loads(device.cli("stats-core"))["uptime_secs"])
        except (Skip, Failure, KeyError, ValueError, OSError, serial.SerialException):
            device.usb.close()
            time.sleep(1)
        else:
            return elapsed
    raise Failure(f"{device.name} did not return on its configured USB selector after reboot.")


def repeater_state_after_reboot(device, config, before_uptime):
    expected = config["roles"][device.name]["public_key"].lower()
    deadline = time.monotonic() + 35
    elapsed = reopen_repeater(device, config)
    while time.monotonic() < deadline:
        try:
            state = saved_repeater_state(device)
        except serial.SerialException:
            device.usb.close()
            elapsed = reopen_repeater(device, config)
        except (Skip, Failure, ValueError):
            # A startup line can briefly precede the real CLI reply on UART.
            time.sleep(1)
        else:
            if elapsed >= before_uptime:
                raise Failure(f"{device.name} uptime did not reset after the reboot command.")
            if device.key != expected:
                raise Failure(f"{device.name} identity changed after reboot.")
            return elapsed, state
    raise Failure(f"{device.name} settings could not be read after reboot.")


def run_reboot(devices, report, config):
    if any(devices[role].details.get("path_hash_bytes") != 2 for role in ROLES):
        raise Skip("Configure 2-byte paths on all four bench devices first.")
    before = {role: saved_repeater_state(devices[role]) for role in REPEATERS}
    if any(state[interval] != "0" for state in before.values()
           for interval in ("get advert.interval", "get flood.advert.interval")):
        raise Skip("Disable periodic adverts on both repeaters before rebooting.")
    report["reboot"] = {}
    for role in REPEATERS:
        device = devices[role]
        key = device.key
        uptime = int(json.loads(device.cli("stats-core"))["uptime_secs"])
        if uptime < 12:
            time.sleep(12 - uptime)
            uptime = int(json.loads(device.cli("stats-core"))["uptime_secs"])
        result = report["reboot"][role] = {"before": before[role], "uptime_before_s": uptime}
        device.usb.write(b"reboot\r")
        device.usb.flush()
        device.usb.close()
        time.sleep(2)
        elapsed, after = repeater_state_after_reboot(device, config, uptime)
        result.update(after=after, uptime_after_s=elapsed, identity_unchanged=device.key == key)
        changed = [field for field in before[role] if before[role][field] != after[field]]
        if changed:
            raise Failure(f"{role} settings changed after reboot: {', '.join(changed)}.")


def wait_for_policy(device, command, expected, timeout=240):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        observed = pairs(device.cli(command))
        if all(observed.get(field) == value for field, value in expected.items()):
            return observed
        time.sleep(2)
    raise Failure(f"{device.name} did not report the expected policy state.")


def confirm_sync_command(device, command, description):
    if not device.cli(command).startswith("OK"):
        raise Failure(f"{device.name} did not confirm {description}.")


def test_sync_fresh(devices, report):
    origin, peer = devices["R1"], devices["R2"]
    links = ((origin, peer), (peer, origin))
    subnet = "bench-policy"
    if any(devices[role].details.get("path_hash_bytes") != 2 for role in ROLES):
        raise Skip("Configure 2-byte paths on all four bench devices first.")
    for device, _ in links:
        onboarding = pairs(device.cli("rules onboarding"))
        sync = pairs(device.cli("rules sync status"))
        mode = pairs(device.cli("rules subnet mode"))
        if (onboarding.get("onboarding") != "unmanaged" or onboarding.get("transit") != "available"
                or sync.get("key") != "off" or mode.get("effective") != "normal"):
            raise Skip(f"{device.name} needs an unmanaged Normal fixture with no existing sync key.")

    report["cleanup"]["sync fixture"] = "provisioning started; inspect both repeaters before retrying"
    sync_key = token_hex(16)
    for device, other in links:
        confirm_sync_command(device, f"rules subnet {subnet}", "bench subnet assignment")
        confirm_sync_command(device, f"rules sync.key {sync_key}", "private sync key installation")
        confirm_sync_command(device, f"rules trust {other.key}", "reciprocal repeater trust")
        confirm_sync_command(device, f"rules publisher grant subnet {origin.key}", "R1 publisher grant")
        review = pairs(device.cli("rules onboarding review"))
        token = review.get("review", "")
        if (review.get("subnet") != subnet or review.get("mode") != "normal"
                or review.get("repeat") != "on" or not re.fullmatch(r"[0-9a-f]{10}", token)):
            raise Failure(f"{device.name} did not report the expected Normal onboarding review.")
        confirm_sync_command(device, f"rules onboarding commit {token}", "Normal onboarding commit")
        wait_for_policy(device, "rules onboarding", {"onboarding": "active", "transit": "available"}, timeout=5)
    report["cleanup"]["sync fixture"] = "bench subnet, test key and peer grants intentionally retained"

    confirm_sync_command(origin, f"rules peer connect subnet {peer.key}", "direct peer authentication")
    for device, other in links:
        wait_for_policy(device, f"rules peer status subnet {other.key}", {"peer": "authenticated"})

    confirm_sync_command(origin, "rules subnet mode normal", "initial signed Normal publication")
    initial = pairs(origin.cli("rules subnet mode"))
    if not re.fullmatch(r"[0-9a-f]{16}", initial.get("rev", "")) or int(initial["rev"], 16) == 0:
        raise Failure("R1 did not commit the initial signed Normal revision.")
    wait_for_policy(peer, "rules subnet mode", {"rev": initial["rev"], "effective": "normal"})
    report["samples"].append({"type": "direct sync fixture", "subnet": subnet, "initial_revision": initial["rev"],
                              "authenticated": list(REPEATERS)})
    test_sync(devices, report)


def test_sync(devices, report):
    origin, peer = devices["R1"], devices["R2"]
    starting = [pairs(device.cli("rules subnet mode")) for device in (origin, peer)]
    if starting[0].get("subnet") in (None, "none") or starting[0].get("subnet") != starting[1].get("subnet"):
        raise Skip("R1 and R2 need the same preconfigured test subnet.")
    if any(state.get("mode") != "normal" or state.get("effective") != "normal" for state in starting):
        raise Skip("Both repeaters need committed Normal subnet policy before this case.")
    if starting[0].get("rev") != starting[1].get("rev"):
        raise Skip("Start from the same committed subnet revision on both repeaters.")
    for device, other in ((origin, peer), (peer, origin)):
        if pairs(device.cli("rules onboarding")).get("onboarding") != "active":
            raise Skip(f"{device.name} needs to complete onboarding before the sync case.")
        if pairs(device.cli(f"rules peer status subnet {other.key}")).get("peer") != "authenticated":
            raise Skip("Establish the authenticated subnet session before the sync case.")
        if pairs(device.cli(f"rules authority {origin.key}")).get("subnet") != "allowed":
            raise Skip(f"{device.name} needs R1's subnet publisher grant.")

    status_command = f"rules subnet peer {peer.key}"
    report["cleanup"]["subnet mode"] = "must restore Normal on both repeaters"
    try:
        started = time.monotonic()
        if origin.cli("rules subnet mode protected") != "OK":
            raise Failure("R1 did not acknowledge the signed mode update.")
        local = pairs(origin.cli("rules subnet mode"))
        if local.get("mode") != "protected" or local.get("rev") == starting[0]["rev"]:
            raise Failure("R1 did not commit a new Protected subnet revision.")
        applied = wait_for_policy(peer, "rules subnet mode", {"rev": local["rev"], "effective": "protected"})
        delay = round(time.monotonic() - started, 2)
        if not origin.cli(f"rules subnet peer query {peer.key}").startswith("OK"):
            raise Failure("R1 did not queue the applied-policy query.")
        confirmed = wait_for_policy(origin, status_command, {"confirmation": "confirmed", "rev": local["rev"]})
        report["samples"].append({"type": "signed subnet mode", "origin": local, "applied": applied,
                                  "confirmation": confirmed, "seconds_to_apply": delay})
    finally:
        try:
            if origin.cli("rules subnet mode normal") != "OK":
                raise Failure("Normal restore not acknowledged")
            restored = pairs(origin.cli("rules subnet mode"))
            wait_for_policy(peer, "rules subnet mode", {"rev": restored["rev"], "effective": "normal"})
            report["cleanup"]["subnet mode"] = "removed"
        except (Failure, KeyError, OSError, serial.SerialException):
            raise Failure("Restore signed Normal policy on R1 and confirm its application on R2.") from None


def onboarding_fixture(devices):
    origin, joining = devices["R1"], devices["R2"]
    ready = pairs(origin.cli("rules onboarding"))
    pending = pairs(joining.cli("rules onboarding"))
    subnet = pending.get("subnet")
    if not subnet or subnet == "none" or ready.get("subnet") != subnet:
        raise Skip("R1 and R2 need the same configured test subnet.")
    if ready.get("onboarding") != "active" or ready.get("transit") != "available":
        raise Skip("R1 must already have active transit as the forwarding control.")
    if pending != {"subnet": subnet, "onboarding": "pending", "source": "manual", "transit": "held"}:
        raise Skip("Use USB to set up R2 with pending onboarding and no staged snapshot.")
    return pending


def activate_onboarding(devices, report, pending):
    sample(devices, "ADMIN", "ACTOR", True, report, held_repeater="R2")
    commit_reviewed_onboarding(devices["R2"], report, pending)
    sample(devices, "ADMIN", "ACTOR", True, report)


def commit_reviewed_onboarding(joining, report, pending):
    subnet = pending["subnet"]
    source = pending["source"]
    before = pairs(joining.cli("rules status"))
    review = pairs(joining.cli("rules onboarding review"))
    token = review.get("review", "")
    if (review.get("subnet") != subnet or review.get("mode") != "normal" or review.get("repeat") != "on"
            or not re.fullmatch(r"[01]/[01]/[01]", review.get("filters", ""))
            or not re.fullmatch(r"[0-9a-f]{10}", token)
            or int(token[:8], 16) != int(before["rev"])):
        raise Failure("R2 did not return a complete Normal policy review for its current revision.")
    if pairs(joining.cli("rules onboarding")) != pending:
        raise Failure("R2 changed its forwarding hold before committing the review.")

    report["cleanup"]["R2 onboarding"] = "commit unconfirmed; inspect rules onboarding"
    reply = joining.cli(f"rules onboarding commit {token}")
    after = pairs(joining.cli("rules onboarding"))
    active = {"subnet": subnet, "onboarding": "active", "source": source, "transit": "available"}
    if after != active:
        raise Failure("R2 did not activate the reviewed policy and release its forwarding hold.")
    report["cleanup"]["R2 onboarding"] = "activated as intended"
    committed = pairs(reply)
    if not reply.startswith("OK - committed ") or committed.get("transit") != "available":
        raise Failure("R2 became active without acknowledging the reviewed commit.")
    expected_revision = str(int(before["rev"]) + 1)
    if committed.get("rev") != expected_revision or pairs(joining.cli("rules status")).get("rev") != expected_revision:
        raise Failure("R2 did not advance the acknowledged policy revision exactly once.")
    report["samples"].append({"type": f"{source} onboarding commit", "repeater": "R2",
                              "revision_before": before["rev"], "revision_after": committed["rev"],
                              "mode": review["mode"], "filters": review["filters"]})


def prepare_private_onboarding(devices, report, config):
    report["quiet_fixture"] = quiet_fixture(devices, config)
    active = {role: pairs(devices[role].cli("rules onboarding")) for role in REPEATERS}
    subnet = active["R2"].get("subnet")
    if (not subnet or subnet == "none" or active["R1"].get("subnet") != subnet
            or any(p.get("onboarding") != "active" or p.get("transit") != "available" for p in active.values())):
        raise Skip("Both repeaters need active transit in the same test subnet.")
    for role in REPEATERS:
        if any(devices[role].cli(f"get {interval}").lstrip("> ") != "0"
               for interval in ("advert.interval", "flood.advert.interval")):
            raise Skip("Disable periodic adverts on both repeaters before testing onboarding.")
    report["onboarding_initial"] = active
    slot = config["bench_channel_slots"]["ACTOR"]
    devices["ACTOR"].request(bytes((SET_SCOPE_OVERRIDE, 0)), 0)

    return active, slot, private_counter_reader(config, report)


def hold_private_onboarding(joining, report):
    report["cleanup"]["R2 onboarding"] = "if held, review bench policy and commit over USB"
    if not joining.cli("rules onboarding start").startswith("OK"):
        raise Failure("R2 did not acknowledge manual onboarding start.")


def run_private_onboarding(devices, report, config):
    active, slot, read_counters = prepare_private_onboarding(devices, report, config)
    if active["R2"].get("source") != "manual":
        raise Skip("The manual reboot case needs a manually onboarded starting policy on R2.")
    sample_private_mode(devices, slot, "normal", report, read_counters=read_counters)

    joining = devices["R2"]
    key = joining.key
    hold_private_onboarding(joining, report)
    pending = {**active["R2"], "onboarding": "pending", "transit": "held"}
    if pairs(joining.cli("rules onboarding")) != pending:
        raise Failure("R2 did not hold transit when manual onboarding started.")
    before = pairs(joining.cli("rules status"))["rev"]
    previous_review = pairs(joining.cli("rules onboarding review")).get("review", "")
    if not re.fullmatch(r"[0-9a-f]{10}", previous_review):
        raise Failure("R2 did not make a pending policy review available over USB.")
    uptime = int(json.loads(joining.cli("stats-core"))["uptime_secs"])
    joining.usb.write(b"reboot\r")
    joining.usb.flush()
    joining.usb.close()
    time.sleep(2)
    elapsed = reopen_repeater(joining, config)
    deadline = time.monotonic() + 25
    while json.loads(joining.cli("stats-core"))["queue_len"] and time.monotonic() < deadline:
        time.sleep(1)
    joining.identify()
    if (elapsed >= uptime or joining.key != key or pairs(joining.cli("rules onboarding")) != pending
            or joining.details["policy"].get("rev") != before):
        raise Failure("R2 did not reboot into the same pending policy and forwarding hold.")
    if (joining.cli(f"rules onboarding commit {previous_review}") != "Err - policy changed; run rules onboarding review"
            or pairs(joining.cli("rules onboarding")) != pending
            or pairs(joining.cli("rules status"))["rev"] != before):
        raise Failure("R2 did not reject the pre-reboot review without changing policy.")
    report["samples"].append({"type": "pending onboarding reboot", "repeater": "R2", "revision": before,
                              "uptime_before_s": uptime, "uptime_after_s": elapsed,
                              "transit": "held", "pre_reboot_review_rejected": True})
    sample_private_mode(devices, slot, "normal", report, held_repeater="R2", read_counters=read_counters)
    commit_reviewed_onboarding(joining, report, pending)
    sample_private_mode(devices, slot, "normal", report, read_counters=read_counters)
    if {role: pairs(devices[role].cli("rules onboarding")) for role in REPEATERS} != active:
        raise Failure("Bench onboarding did not return to active on both repeaters.")


def test_manual_onboarding(devices, report):
    activate_onboarding(devices, report, onboarding_fixture(devices))


def test_peer_onboarding(devices, report):
    activate_onboarding(devices, report, stage_peer_onboarding(devices, report))


def stage_peer_onboarding(devices, report):
    pending = onboarding_fixture(devices)
    provider, joining = devices["R1"], devices["R2"]
    if pairs(joining.cli("rules onboarding peer")).get("peer") != "idle":
        raise Skip("R2 needs an idle peer onboarding slot.")
    for end, peer in ((provider, joining), (joining, provider)):
        if pairs(end.cli(f"rules peer status subnet {peer.key}")).get("peer") != "authenticated":
            raise Skip("Provision a fresh authenticated subnet session between R1 and R2.")
    for device in (provider, joining):
        if pairs(device.cli(f"rules authority {provider.key}")).get("subnet") != "allowed":
            raise Skip(f"{device.name} needs R1's subnet publisher grant.")
    policy = pairs(provider.cli("rules subnet mode"))
    revision = policy.get("rev", "")
    if (policy.get("mode") != "normal" or not re.fullmatch(r"[0-9a-f]{16}", revision)
            or int(revision, 16) == 0):
        raise Skip("R1 needs a signed Normal mode in the test subnet.")

    report["cleanup"]["R2 snapshot"] = "request unconfirmed; inspect rules onboarding peer"
    try:
        if joining.cli(f"rules onboarding peer fetch {provider.key}") != "OK - policy snapshot request queued":
            raise Failure("R2 did not accept a snapshot request from the approved R1 provider.")
        staged = wait_for_peer_snapshot(joining)
    except (Failure, OSError, serial.SerialException):
        try:
            if (pairs(joining.cli("rules onboarding peer")).get("peer") == "pending"
                    and joining.cli("rules onboarding peer cancel") != "OK - peer transfer cleared"):
                raise Failure("R2 did not acknowledge snapshot cancellation.")
            report["cleanup"]["R2 snapshot"] = "no pending transfer; inspect held policy before retry"
        except (Failure, OSError, serial.SerialException):
            report["cleanup"]["R2 snapshot"] = "check and cancel any pending transfer over USB"
        raise

    pending = dict(pending, source="peer")
    report["cleanup"]["R2 snapshot"] = "staged as intended"
    if pairs(joining.cli("rules onboarding")) != pending or staged.get("transit") != "held":
        raise Failure("R2 did not report a staged peer policy with transit held.")
    mode = pairs(joining.cli("rules subnet mode"))
    if mode.get("rev") != revision or mode.get("effective") != "normal":
        raise Failure("The staged R2 policy did not match the provider's signed Normal revision.")
    if int(staged["received"]) <= 0:
        raise Failure("R2 reported an empty snapshot transfer.")
    report["samples"].append({"type": "peer snapshot staged", "repeater": "R2", "provider": "R1",
                              "subnet_revision": revision, "received": int(staged["received"])})
    return pending


def run_private_peer_onboarding(devices, report, config):
    active, slot, read_counters = prepare_private_onboarding(devices, report, config)
    provider, joining = devices["R1"], devices["R2"]
    policy = pairs(provider.cli("rules subnet mode"))
    if policy.get("mode") != "normal" or policy.get("effective") != "normal":
        raise Skip("R1 needs an effective signed Normal mode in the test subnet.")
    for device in (provider, joining):
        if pairs(device.cli(f"rules authority {provider.key}")).get("subnet") != "allowed":
            raise Skip(f"{device.name} needs the R1 subnet publisher grant.")
    if any(pairs(device.cli("rules onboarding peer")).get("peer") != "idle" for device in (provider, joining)):
        raise Skip("Both repeaters need idle peer onboarding slots.")

    links = ((provider, joining), (joining, provider))
    def peer_states():
        return {device.name: pairs(device.cli(f"rules peer status subnet {peer.key}")).get("peer")
                for device, peer in links}

    report["peer_session_before"] = peer_states()
    if any(state != "authenticated" for state in report["peer_session_before"].values()):
        for device, peer in links:
            confirm_sync_command(device, f"rules peer disconnect subnet {peer.key}", "bench subnet session reset")
        reply = provider.cli(f"rules peer connect subnet {joining.key}")
        report["peer_connect_reply"] = reply
        if not reply.startswith("OK"):
            raise Failure("R1 rejected direct subnet authentication before the snapshot request.")
    print("Waiting for both repeaters to authenticate the subnet link.", flush=True)
    try:
        for device, peer in links:
            wait_for_policy(device, f"rules peer status subnet {peer.key}", {"peer": "authenticated"})
    finally:
        report["peer_session_after"] = peer_states()

    sample_private_mode(devices, slot, "normal", report, read_counters=read_counters)
    hold_private_onboarding(joining, report)
    pending = stage_peer_onboarding(devices, report)
    sample_private_mode(devices, slot, "normal", report, held_repeater="R2", read_counters=read_counters)
    commit_reviewed_onboarding(joining, report, pending)
    sample_private_mode(devices, slot, "normal", report, read_counters=read_counters)
    expected = {**active, "R2": {**active["R2"], "source": "peer"}}
    observed = {role: pairs(devices[role].cli("rules onboarding")) for role in REPEATERS}
    report["onboarding_final"] = observed
    if observed != expected:
        raise Failure("R2 did not finish with active peer-sourced policy.")


def wait_for_peer_snapshot(joining):
    deadline = time.monotonic() + 51 * 60
    received = None
    while time.monotonic() < deadline:
        status = pairs(joining.cli("rules onboarding peer"))
        state = status.get("peer")
        if state == "staged":
            return status
        if state != "pending" or status.get("transit") != "held":
            raise Failure("R2 did not keep the snapshot transfer pending with transit held.")
        if status.get("received") != received:
            received = status.get("received")
            print(f"R2 received {received} snapshot bytes and is holding transit.", flush=True)
        time.sleep(10)
    raise Failure("R2 did not stage the snapshot within the transfer window.")


def test_shared_rule_recovery(devices, report):
    origin, peer = devices["R1"], devices["R2"]
    actor = devices["ACTOR"].key
    domain = pairs(origin.cli("rules sync status")).get("domain", "")
    if not re.fullmatch(r"[a-z0-9_-]{1,15}", domain):
        raise Skip("R1 needs a configured test policy domain.")
    peer_sync = pairs(peer.cli("rules sync status"))
    if peer_sync.get("domain") != domain:
        raise Skip("R1 and R2 need the same preconfigured test policy domain.")
    if pairs(peer.cli(f"rules authority {origin.key}")).get("global") != "allowed":
        raise Skip("R2 needs the R1 global publishing grant.")

    links = ((origin, peer), (peer, origin))
    for repeater, other in links:
        status = pairs(repeater.cli(f"rules peer status domain {other.key}"))
        if status.get("peer") != "authenticated":
            raise Skip("Establish the authenticated domain session on both repeaters before this case.")
    original = {device.name: pairs(device.cli(f"rules device client {actor}")).get("trust")
                for device, _ in links}
    if any(trust not in ("allowed", "unknown") for trust in original.values()):
        raise Skip("The shared-rule case needs ACTOR to start without a deny.")

    def reconnect():
        if not origin.cli(f"rules peer connect domain {peer.key}").startswith("OK"):
            raise Failure("R1 did not start re-establishing the domain session.")
        for device, other in links:
            wait_for_policy(device, f"rules peer status domain {other.key}", {"peer": "authenticated"})

    def check_deleted():
        for device, _ in links:
            wait_for_policy(device, f"rules device client {actor}", {"trust": original[device.name]})
            if device.cli(f"rules show {rule_id}") != "Err - no active rule":
                raise Failure(f"{device.name} still lists the temporary shared rule.")

    scope = f"global:{domain}"
    revision = int(pairs(origin.cli("rules status"))["rev"])
    rule_id = None
    report["cleanup"]["shared deny"] = "unconfirmed; inspect R1 global rules"
    try:
        try:
            reply = origin.cli(f"rules add deny client {actor} {scope}")
        except (Failure, OSError, serial.SerialException):
            reply = ""
        match = RULE.fullmatch(reply)
        rule_id = match[1] if match else find_unacknowledged_rule(origin, "deny", actor, revision, scope)
        if not rule_id:
            report["cleanup"].pop("shared deny")
            raise Failure("R1 did not create the temporary shared deny.")
        report["temporary_rules"]["shared deny"] = rule_id
        for device, _ in links:
            wait_for_policy(device, f"rules device client {actor}", {"trust": "denied"})
            if rule_id not in device.cli(f"rules show {rule_id}"):
                raise Failure(f"{device.name} did not commit the expected shared deny.")
        sample(devices, "ACTOR", "ADMIN", False, report)

        for device, other in links:
            if not device.cli(f"rules peer disconnect domain {other.key}").startswith("OK"):
                raise Failure(f"{device.name} did not disconnect the domain session.")
            if pairs(device.cli(f"rules peer status domain {other.key}")).get("peer") != "offline":
                raise Failure(f"{device.name} still reports the domain session active.")
        if not origin.cli(f"rules delete {rule_id}").startswith("OK"):
            raise Failure("R1 did not confirm deletion during the session outage.")
        if rule_id not in peer.cli(f"rules show {rule_id}"):
            raise Failure("R2 did not retain its last committed deny during the session outage.")
        reconnect()
        check_deleted()
        report["cleanup"]["shared deny"] = "removed"
        report["samples"].append({"type": "shared-rule session recovery", "rule_id": rule_id,
                                  "peer_retained_policy_offline": True, "both_deleted_after_reconnect": True})
    finally:
        if rule_id and report["cleanup"]["shared deny"] != "removed":
            report["cleanup"]["shared deny"] = f"inspect R1 and R2 after deleting {rule_id} on R1"
            try:
                if origin.cli(f"rules show {rule_id}") != "Err - no active rule":
                    if not origin.cli(f"rules delete {rule_id}").startswith("OK"):
                        raise Failure("temporary shared deny not removed on R1")
                for device, other in links:
                    device.cli(f"rules peer disconnect domain {other.key}")
                reconnect()
                check_deleted()
                report["cleanup"]["shared deny"] = "removed"
            except (Failure, KeyError, OSError, serial.SerialException):
                raise Failure("Temporary shared deny cleanup was not verified. See the report.") from None
    sample(devices, "ACTOR", "ADMIN", True, report)


def preflight(devices, config, baseline=False):
    keys = [devices[role].key for role in ROLES]
    if len(set(keys)) != 4 or keys[0][:2] == keys[1][:2]:
        raise Skip("Public keys must be unique, including both repeater path prefixes.")
    for role, device in devices.items():
        pinned = config["roles"][role].get("public_key", "")
        if pinned.lower() != device.key:
            raise Skip(f"{role} key is unpinned or changed. Run --identify and verify the mapping.")
        if device.details["radio"] != devices["R1"].details["radio"]:
            raise Skip(f"{role} radio settings differ from R1.")
    for role in REPEATERS:
        device = devices[role]
        if json.loads(device.cli("stats-core")).get("queue_len") != 0:
            raise Skip(f"{role} outbound queue is active. Wait for an isolated, quiet bench.")
        if baseline:
            continue
        policy = device.details["policy"]
        if policy.get("mode") not in ("normal", "open"):
            raise Skip(f"{role} must start in Normal.")
        available = int(policy["free"]) if "free" in policy else (
            int(policy["capacity"]) - int(policy["active"]) - int(policy["deleted"]))
        if available < 1:
            raise Skip(f"{role} needs one available rule slot.")
        for peer in ("ADMIN", "ACTOR"):
            decision = pairs(device.cli(f"rules device client {devices[peer].key}"))
            if decision.get("trust") not in ("allowed", "unknown"):
                raise Skip(f"{role} already denies {peer} or lacks rules device support.")


def pin_keys(path, devices, config):
    keys = [devices[role].key for role in ROLES]
    if len(set(keys)) != len(ROLES):
        raise Skip("The four USB application keys must be distinct.")
    for role in ROLES:
        settings = config["roles"][role]
        key = devices[role].key
        pinned = settings.get("public_key", "").lower()
        if pinned and pinned != key:
            raise Skip(f"{role} key changed. Verify the device before clearing the old pin.")
        settings["public_key"] = key
    temporary = None
    try:
        with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as output:
            temporary = Path(output.name)
            json.dump(config, output, indent=2)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def write_report(path, report):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.with_suffix(".json").write_text(json.dumps(report, indent=2) + "\n")
    cases = report.get("cases") or [{"name": report["operation"], "status": report["status"], "reason": report["reason"]}]
    suite = ET.Element("testsuite", name="MeshCore four-device bench", tests=str(len(cases)),
                       failures=str(sum(case["status"] == "FAIL" for case in cases)),
                       skipped=str(sum(case["status"] == "SKIP" for case in cases)))
    for result in cases:
        case = ET.SubElement(suite, "testcase", name=result["name"])
        if result["status"] != "PASS":
            ET.SubElement(case, "failure" if result["status"] == "FAIL" else "skipped", message=result["reason"])
    ET.ElementTree(suite).write(path.with_suffix(".xml"), encoding="utf-8", xml_declaration=True)
    rows = ["# MeshCore four-device bench", "", f"**{report['status']}** — {report['reason']}",
            "", f"Run: {report['run_id']}", f"Started: {report['started']}", "",
            f"Observed RF trials: {len(report['samples'])}"]
    rows.extend(f"- {role}: {device['board']} ({device['version']})"
                for role, device in report["devices"].items())
    if "quiet" in report:
        measured = report["quiet"]
        rows.extend(["", f"Routed deliveries: {measured['delivered']}/{measured['attempted']}",
                     f"Delivered-message p95 latency (seconds): {measured['p95_s']}"])
    for role, result in report.get("reboot", {}).items():
        if "uptime_after_s" in result:
            rows.append(f"- {role} reboot uptime: {result['uptime_before_s']} s → {result['uptime_after_s']} s")
    rows.extend(f"- Cleanup {role}: {message}" for role, message in report["cleanup"].items())
    rows.extend(f"- {case['name']}: {case['status']} — {case['reason']}" for case in report.get("cases", []))
    path.with_suffix(".md").write_text("\n".join(rows) + "\n")


SCENARIOS = {
    "actor": (test, "Temporary attributable deny, legitimate forwarding, and cleanup verified."),
    "acl": (test_remote_acl, "ADMIN commands and read-only client denial verified over stock MeshCore."),
    "filtering": (test_filtering, "Public filter forwarding, drops, unaffected adverts, and cleanup verified."),
    "security": (test_modes, "Protected and Locked admission, legitimate forwarding, and cleanup verified."),
    "sync": (test_sync, "Signed subnet propagation, peer confirmation, and Normal restore verified."),
    "shared": (test_shared_rule_recovery, "Signed shared rule, outage retention, and deletion convergence verified."),
}

PREPARED_SCENARIOS = {
    "sync-fresh": (test_sync_fresh, "Direct peer authentication, signed subnet propagation, and Normal restore verified."),
    "onboarding-manual": (test_manual_onboarding, "Manual policy review, commit, and forwarding verified."),
    "onboarding-peer": (test_peer_onboarding, "Peer snapshot staging, policy activation, and forwarding verified."),
}

REMAINING = ("remaining ACL cases", "complete filter regression", "physical partition",
             "manual and peer onboarding (separate setup)",
             "stock Android and room identity", "signed neighbour notices", "baseline comparison")


FLOOD_ADVERT_SUITES = {"actor", "filtering", "security", "shared", "onboarding-manual", "onboarding-peer"}
STOCK_CONTINUITY_DEADLINE_S = 45


def run_public_pilot(devices, report, config, reverse=False, mode="normal", peer_check=None, mixed=False,
                     stock_check=False, stock_deny=False, signed_deny=False, delivery=False,
                     prior_key=None, probation_hour=None):
    report["pilot_mode"] = mode
    report["pilot_peer_check"] = peer_check
    authorize_target = None
    deny_target = None

    def exercise():
        if peer_check == "restart":
            run_public_pilot_route(devices, report, config, reverse, None)
            run_reboot(devices, report, config)
            run_public_pilot_route(devices, report, config, reverse, None)
            report["samples"].append({"type": "fresh authenticated session after both repeaters rebooted"})
            return
        run_public_pilot_route(devices, report, config, reverse, peer_check, authorize_target,
                               stock_check=stock_check, stock_deny=stock_deny, deny_target=deny_target,
                               delivery=delivery, prior_key=prior_key, probation_hour=probation_hour)
        if peer_check:
            if peer_check in ("revoke", "reboot"):
                # Give the configured minute-based rate budgets a full window
                # before evaluating policy recovery on a freshly signed frame.
                time.sleep(60)
            run_public_pilot_route(devices, report, config, reverse, None)
            report["samples"].append({"type": "trusted handoff after restoring peer policy"})

    if mode == "normal" and not (stock_deny or signed_deny):
        exercise()
        return

    def read(node, command):
        return read_pinned_repeater(node, config, report, lambda entry: entry.cli(command))

    def mode_state(node):
        return pairs(read(node, "rules subnet mode"))

    repeaters = tuple(devices[role] for role in REPEATERS)
    origin, target = repeaters[::-1] if reverse else repeaters
    starting = {node.name: mode_state(node) for node in repeaters}
    touched = []
    added = []

    def grant(node, subject, key, kind="allow"):
        trust = pairs(read(node, f"rules device {subject} {key}")).get("trust")
        if kind == "allow" and trust == "allowed":
            return
        if trust != ("unknown" if kind == "allow" else "allowed"):
            raise Skip(f"{node.name} has incompatible {subject} policy for a temporary {kind}.")
        revision = int(pairs(read(node, "rules status"))["rev"])
        label = f"{node.name} pilot {subject} {kind} {fingerprint(key)}"
        report["cleanup"][label] = f"inspect rules list for temporary {kind}"
        try:
            reply = node.cli(f"rules add {kind} {subject} {key} local")
        except (Failure, OSError, serial.SerialException):
            reply = ""
        match = RULE.fullmatch(reply)
        rule_id = match[1] if match else read_pinned_repeater(
            node, config, report,
            lambda entry: find_unacknowledged_rule(entry, kind, key, revision, expected_subject=subject))
        if not rule_id:
            report["cleanup"].pop(label)
            raise Failure(f"{node.name} did not create the temporary {subject} {kind}.")
        added.append((node, rule_id, label))
        report["temporary_rules"][label] = rule_id

    author = devices["ADMIN"].key
    if mixed:
        if pairs(read(target, f"rules device client {author}")).get("trust") != "unknown":
            raise Skip(f"{target.name} needs an unlisted author for the mixed-mode comparison.")

        def authorize_target():
            grant(target, "client", author)

    if signed_deny:
        def deny_target():
            grant(target, "client", author, "deny")
            if pairs(read(target, f"rules device client {author}")).get("trust") != "denied":
                raise Failure(f"{target.name} did not prioritize the author deny over its allow.")

    try:
        if mixed:
            if mode == "locked":
                grant(target, "repeater", origin.key)
        else:
            for node, peer in (repeaters, repeaters[::-1]):
                grant(node, "client", author)
                if mode == "locked":
                    grant(node, "repeater", peer.key)
                if stock_deny:
                    actor = devices["ACTOR"].key
                    grant(node, "client", actor)
                    grant(node, "client", actor, "deny")
                    if pairs(read(node, f"rules device client {actor}")).get("trust") != "denied":
                        raise Failure(f"{node.name} did not prioritize the actor deny over its allow.")
            if delivery:
                grant(target, "client", devices["ACTOR"].key)
        for node in (() if mode == "normal" else (target,) if mixed else repeaters):
            touched.append(node)
            report["cleanup"][f"{node.name} pilot mode"] = "restore original mode"
            if node.cli(f"rules mode {mode}") != "OK" or mode_state(node).get("effective") != mode:
                raise Failure(f"{node.name} did not enter {mode}.")
        report["pilot_policy"] = {node.name: pairs(read(node, "rules status")) for node in repeaters}
        exercise()
    finally:
        for node in touched:
            label = f"{node.name} pilot mode"
            try:
                read(node, f'rules mode {starting[node.name]["local"]}')
                if mode_state(node) == starting[node.name]:
                    report["cleanup"][label] = "restored"
            except (Failure, OSError, serial.SerialException):
                pass
        for node, rule_id, label in reversed(added):
            try:
                read(node, f"rules delete {rule_id}")
                if read(node, f"rules show {rule_id}") == "Err - no active rule":
                    report["cleanup"][label] = "restored"
            except (Failure, OSError, serial.SerialException):
                pass
        if any(value not in ("restored", "pilot stopped") for value in report["cleanup"].values()):
            raise Failure("Temporary pilot policy cleanup failed. See report cleanup.")


def run_public_pilot_route(devices, report, config, reverse, peer_check, authorize_target=None,
                           stock_check=False, stock_deny=False, deny_target=None, delivery=False,
                           prior_key=None, probation_hour=None):
    report["quiet_fixture"] = quiet_fixture(devices, config)
    origin, target = (devices[role] for role in (("R2", "R1") if reverse else REPEATERS))
    admin = devices["ADMIN"]
    recipient = devices["ACTOR"] if delivery else None
    report["pilot_route"] = [admin.name, origin.name, target.name]
    if recipient:
        report["pilot_route"].append("RECIPIENT")
    active_scope = token_hex(16)
    reference = struct.pack("<I", 1)
    author = reference.hex() + admin.key + origin.key
    touched = []
    recipient_configured = False
    def stats(device):
        return read_pinned_repeater(device, config, report, lambda entry: pairs(entry.cli("pilot stats")))

    def wait_until(check, description, timeout=90):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if check():
                return
            time.sleep(2)
        raise Failure(f"Timed out waiting for {description}.")

    try:
        if recipient:
            slot = config["bench_channel_slots"]["ACTOR"]
            image = config["roles"]["ACTOR"]
            if not re.fullmatch(r"[0-9a-fA-F]{64}", image.get("firmware_sha256", "")):
                raise Skip("Record the installed pilot recipient image in the dedicated fixture.")
            try:
                recipient.request(b"\xf3", 0)
            except Failure:
                raise Skip("The second companion is running stock firmware. Use a dedicated pilot recipient fixture.") from None
            recipient_configured = True
            setup = (bytes((0xf1, slot)) + bytes.fromhex(active_scope + target.key + admin.key + origin.key)
                     + reference)
            recipient.request(setup, 0)
        for node, peer in ((origin, target), (target, origin)):
            if "session" not in stats(node):
                raise Skip(f"{node.name} does not expose the Public pilot firmware.")
            touched.append(node)
            commands = ["pilot stop", f"pilot scope {active_scope}", f"pilot author {author}"]
            if peer_check != "unknown" or node is origin:
                commands.append(f"pilot peer {peer.key}")
            for command in commands:
                if node.cli(command) != "OK":
                    raise Failure(f"{node.name} did not accept the local pilot configuration.")
        if probation_hour is not None:
            check_pilot_probation_window(origin, admin, probation_hour, config, report)
        if origin.cli("pilot connect") != "OK":
            raise Failure(f"{origin.name} did not queue pilot session setup.")
        if peer_check == "unknown":
            wait_until(lambda: int(stats(target)["peer-drop"]) > 0, f"{target.name} to refuse the unconfigured peer")
            received = stats(target)
            if any(received[field] != "0" for field in ("session", "ingress", "handoff", "queued")):
                raise Failure(f"{target.name} admitted traffic without a configured peer.")
            report["samples"].append({"type": "unconfigured pilot peer refused", target.name: received})
            return
        wait_until(lambda: all(stats(node)["session"] == "1" for node in (origin, target)), "both authenticated peers")
        report["samples"].append({"type": "directed peer setup", "R1": "authenticated", "R2": "authenticated"})
        if recipient:
            if target.cli(f"pilot delivery {recipient.key}") != "OK" or target.cli("pilot delivery-connect") != "OK":
                raise Failure(f"{target.name} did not start the recipient session.")
            wait_until(lambda: recipient.request(b"\xf2", 0xf2)[1] == 1 and stats(target)["egress"] == "1",
                       "both endpoints of the authenticated recipient link")

        def pin_sender():
            admin.usb.close()
            admin.buffer.clear()
            try:
                admin.usb.port = select_ports(config)["ADMIN"]
                admin.usb.open()
                admin.identify()
            except (Skip, Failure, OSError, serial.SerialException):
                return False
            if admin.key != config["roles"]["ADMIN"]["public_key"].lower():
                raise Failure("ADMIN returned with a different identity before sending.")
            return True

        def send(counter):
            wait_until(pin_sender, "the pinned ADMIN USB connection", timeout=18)
            payload = (bytes((0xf0, config["bench_channel_slots"]["ADMIN"]))
                       + bytes.fromhex(active_scope + origin.key) + reference
                       + struct.pack("<I", counter) + b"HIL authenticated pilot")
            try:
                admin.request(payload, 0)
            except serial.SerialException as error:
                raise Failure(f"ADMIN USB failed while submitting the pilot message: {error}") from error

        counter = int(time.time())
        ingress_count = 1
        if stock_deny:
            check_stock_client_deny(devices["ACTOR"], (origin, target), report, config, wait_until)
        if authorize_target:
            observe_author_refusal(origin, target, report, config, counter, send, wait_until, stats,
                                   "strict local mode refused an unlisted author")
            authorize_target()
            # Keep the existing session and let the normal forwarding budgets refresh.
            time.sleep(60)
            counter += 1
            ingress_count += 1
        started = time.monotonic()
        if stock_check:
            report["stock_continuity_threshold"] = {
                "stock_messages": 2, "pilot_deadline_s": STOCK_CONTINUITY_DEADLINE_S, "pilot_controls_required": 3}
        send(counter)
        try:
            timeout = STOCK_CONTINUITY_DEADLINE_S if stock_check else 90
            wait_until(lambda: stats(target)["last"] == str(counter), f"the {target.name} authenticated receipt",
                       timeout=max(1, timeout - (time.monotonic() - started)))
        except Failure:
            report["samples"].append({"type": "pilot receipt timeout", origin.name: stats(origin),
                                      target.name: stats(target)})
            raise
        sent, received = stats(origin), stats(target)
        if (sent["last"] != str(counter) or int(sent["ingress"]) != ingress_count
                or int(sent["queued"]) != ingress_count
                or sent["handoff"] != "0" or received["ingress"] != "0" or received["handoff"] != "1"):
            raise Failure("The repeaters did not confirm distinct client ingress and directed handoff.")
        report["samples"].append({"type": "authenticated client ingress and directed handoff",
                                  origin.name: sent, target.name: received})
        if recipient:
            def delivery_state():
                reply = recipient.request(b"\xf2", 0xf2)
                if len(reply) < 10:
                    raise Failure("Recipient returned an incomplete delivery record.")
                return (*struct.unpack_from("<II", reply, 2), reply[10:])

            wait_until(lambda: delivery_state()[1] == counter, "the authenticated application receipt")
            count, last, text = delivery_state()
            if count != 1 or text != b"Bench Client A: HIL authenticated pilot" or received["sent"] != "1":
                raise Failure("The receiving companion did not verify and deliver exactly one matching pilot message.")
            report["samples"].append({"type": "authenticated recipient application delivery",
                                      "count": count, "author_counter": last, "text_matches": True})
        if deny_target:
            deny_target()
            time.sleep(60)
            observe_author_refusal(origin, target, report, config, counter + 1, send, wait_until, stats,
                                   "local author deny stopped the signed handoff")
        if prior_key:
            start_pilot_probation(origin, target, admin, prior_key, config, report, counter, send, wait_until, stats)
        if probation_hour is not None:
            sample_pilot_probation(origin, target, admin, probation_hour, config, report, counter, send, wait_until, stats)
        if peer_check in ("revoke", "reboot"):
            restart_commands = (f"pilot scope {active_scope}", f"pilot author {author}",
                                f"pilot peer {origin.key}") if peer_check == "reboot" else ()
            check_pilot_peer_revocation(origin, target, report, config, sent, received, send, wait_until, stats,
                                        restart_commands)
        if stock_check:
            baseline_s = round(time.monotonic() - started, 2)
            if baseline_s > STOCK_CONTINUITY_DEADLINE_S:
                raise Failure("The signed baseline exceeded the continuity deadline.")
            check_pilot_stock_continuity(devices["ACTOR"], origin, target, report, config,
                                         counter, send, wait_until, stats, baseline_s)
    finally:
        if recipient_configured:
            try:
                recipient.request(b"\xf3", 0)
                report["cleanup"]["pilot recipient"] = "pilot stopped"
            except (Failure, OSError, serial.SerialException):
                report["cleanup"]["pilot recipient"] = "pilot stop unconfirmed"
        for node in touched:
            try:
                reply = read_pinned_repeater(node, config, report, lambda entry: entry.cli("pilot stop"))
                if reply != "OK":
                    raise Failure("pilot stop rejected")
                report["cleanup"][node.name] = "pilot stopped"
            except (Failure, OSError, serial.SerialException):
                report["cleanup"][node.name] = "pilot stop unconfirmed"
        if any(report["cleanup"][node.name] != "pilot stopped" for node in touched) or (
                recipient_configured and report["cleanup"]["pilot recipient"] != "pilot stopped"):
            raise Failure("The pilot cleanup could not be confirmed.")


def check_stock_client_deny(actor, repeaters, report, config, wait_until):
    name = actor.request(bytes((APP_START,)) + bytes(7) + b"Hardened HIL", SELF_INFO)
    if not name.endswith(b"Bench Client B"):
        raise Skip("Use the anonymous stock companion named Bench Client B for the direct advert.")
    counters = private_counter_reader(config, report)
    before = {node.name: counters(node) for node in repeaters}
    actor.request(bytes((SEND_SELF_ADVERT, 0)), 0)
    wait_until(lambda: all(counters(node)["identity"] > before[node.name]["identity"] for node in repeaters),
               "both repeaters to drop the denied stock identity", timeout=20)
    after = {node.name: counters(node) for node in repeaters}
    if any(after[node.name]["flood_tx"] != before[node.name]["flood_tx"] for node in repeaters):
        raise Failure("The zero-hop client-deny control observed unrelated flood forwarding.")
    report["samples"].append({"type": "denied stock client advert was refused while its allow remained",
                              "counters_before": before, "counters_after": after})


def observe_author_refusal(origin, target, report, config, counter, send, wait_until, stats, sample_type):
    def radio(node):
        return read_pinned_repeater(node, config, report, lambda entry: json.loads(entry.cli("stats-packets")))

    origin_before, target_before = radio(origin), radio(target)
    sent_before, received_before = stats(origin), stats(target)
    send(counter)
    wait_until(lambda: radio(origin)["direct_tx"] == origin_before["direct_tx"] + 1,
               f"{origin.name} to transmit the signed handoff")
    wait_until(lambda: radio(target)["direct_rx"] >= target_before["direct_rx"] + 2,
               f"{target.name} to observe the client frame and directed repeater handoff")
    sent, received = stats(origin), stats(target)
    if (int(sent["queued"]) != int(sent_before["queued"]) + 1 or sent["last"] != str(counter)
            or received["session"] != "1" or received["handoff"] != received_before["handoff"]
            or received["last"] != received_before["last"]):
        raise Failure("The target did not refuse the directed handoff under its independent local mode.")
    report["samples"].append({"type": sample_type, "mode": report["pilot_mode"],
                              "sender_direct_tx": radio(origin)["direct_tx"] - origin_before["direct_tx"],
                              "target_direct_rx": radio(target)["direct_rx"] - target_before["direct_rx"],
                              origin.name: sent, target.name: received})


def check_pilot_stock_continuity(actor, origin, target, report, config, counter, send, wait_until, stats, baseline_s):
    deadline_s = STOCK_CONTINUITY_DEADLINE_S
    stock_stats = private_counter_reader(config, report)
    repeaters = (origin, target)
    time.sleep(60)
    before = {node.name: stock_stats(node) for node in repeaters}
    slot = config["bench_channel_slots"]["ACTOR"]
    trial = uuid.uuid4().hex[:8]
    for index in range(2):
        stamp = int(time.time())
        actor.request(bytes((SEND_CHANNEL_TEXT, 0, slot)) + struct.pack("<I", stamp)
                      + f"HIL private stock {trial} {index}".encode("ascii"), 0)
        if index == 0:
            started = time.monotonic()
            send(counter + 1)
            time.sleep(2)
    remaining = max(1, deadline_s - (time.monotonic() - started))
    wait_until(lambda: stats(target)["last"] == str(counter + 1),
               "the signed control sent during stock traffic", timeout=remaining)
    during_s = round(time.monotonic() - started, 2)
    time.sleep(8)
    after = {node.name: stock_stats(node) for node in repeaters}
    for node in repeaters:
        was, now = before[node.name], after[node.name]
        if now["uptime_s"] < was["uptime_s"] or now["flood_rx"] - was["flood_rx"] < 2:
            raise Failure(f"{node.name} did not observe both stock messages.")
        stock_tx = now["flood_tx"] - was["flood_tx"]
        if (report["pilot_mode"] == "normal" and stock_tx < 1
                or report["pilot_mode"] != "normal" and stock_tx != 0):
            raise Failure(f"{node.name} stock forwarding did not match {report['pilot_mode']} policy.")
    time.sleep(60)
    started = time.monotonic()
    send(counter + 2)
    wait_until(lambda: stats(target)["last"] == str(counter + 2),
               "the signed control after stock traffic", timeout=deadline_s)
    after_s = round(time.monotonic() - started, 2)
    if during_s > deadline_s or after_s > deadline_s:
        raise Failure("A signed control exceeded the continuity deadline.")
    report["samples"].append({"type": "approved client during and after stock traffic",
                              "duration_before_s": baseline_s, "duration_during_s": during_s, "duration_after_s": after_s,
                              "stock_counters_before": before, "stock_counters_after": after})


def start_pilot_probation(origin, peer, admin, prior_key, config, report, counter, send, wait_until, stats):
    if prior_key == admin.key:
        raise Skip("C7 requires two distinct bench credentials.")

    def read(command):
        return read_pinned_repeater(origin, config, report, lambda node: node.cli(command))

    def trust(subject, key):
        return pairs(read(f"rules device {subject} {key}"))

    def change_mode(mode):
        if read(f"rules mode {mode}") != "OK" or pairs(read("rules subnet mode")).get("effective") != mode:
            raise Failure(f"{origin.name} did not enter {mode} for C7.")

    candidate = trust("client", admin.key)
    if candidate.get("trust") != "unknown" or "probation-hours" in candidate:
        raise Skip("C7 first observation requires an unlisted replacement key without an existing probation record.")
    status = pairs(read("pilot probation"))
    if status.get("remaining-seconds") != "-1" or status.get("approved") != "0":
        raise Skip("C7 requires the probation-capable firmware and a fresh local scope.")
    starting = pairs(read("rules subnet mode"))
    rules = []
    report["cleanup"][f"{origin.name} C7 mode"] = "restore starting mode"

    def add(kind, subject, key):
        rev = int(pairs(read("rules status"))["rev"])
        label = f"{origin.name} C7 {subject} {kind}"
        report["cleanup"][label] = "verify temporary rule cleanup"
        try:
            response = origin.cli(f"rules add {kind} {subject} {key} local")
        except (Failure, OSError, serial.SerialException):
            response = ""
        match = RULE.fullmatch(response)
        rule_id = match[1] if match else read_pinned_repeater(
            origin, config, report,
            lambda node: find_unacknowledged_rule(node, kind, key, rev, expected_subject=subject))
        if not rule_id:
            report["cleanup"].pop(label)
            raise Failure(f"{origin.name} did not create the temporary {subject} {kind}.")
        rules.append((label, rule_id))
        report["temporary_rules"][label] = rule_id

    def refused(next_counter, mode, approved):
        before = json.loads(read("stats-packets"))["recv"]
        pilot_before = stats(origin)
        send(next_counter)
        wait_until(lambda: json.loads(read("stats-packets"))["recv"] > before,
                   f"{origin.name} to receive the {mode} candidate frame")
        if approved and mode == "protected":
            wait_until(lambda: pairs(read("pilot probation")).get("observed") == str(next_counter),
                       "an authenticated probation observation")
        else:
            time.sleep(2)
        pilot_after = stats(origin)
        probation = pairs(read("pilot probation"))
        if (pilot_before["queued"] != pilot_after["queued"] or pilot_before["last"] != pilot_after["last"]
                or pilot_after["session"] != "1"):
            raise Failure(f"{origin.name} unexpectedly forwarded the {mode} candidate or lost the trusted peer.")
        report["samples"].append({"type": "replacement credential refused", "mode": mode,
                                  "approved": approved, "probation": probation})
        return int(probation["remaining-seconds"])

    try:
        if trust("client", prior_key).get("trust") != "denied":
            add("deny", "client", prior_key)
        if trust("client", prior_key).get("trust") != "denied":
            raise Failure("The replaced credential did not read back as denied.")
        if trust("repeater", peer.key).get("trust") == "unknown":
            add("allow", "repeater", peer.key)
        change_mode("protected")
        if refused(counter + 1, "protected", False) != -1:
            raise Failure("An unapproved author created a probation record.")
        change_mode("locked")
        if refused(counter + 2, "locked", False) != -1:
            raise Failure("Locked mode created a probation record for an unlisted author.")
        change_mode("protected")
        if read("pilot probation on") != "OK":
            raise Failure("The local probation approval was rejected.")
        seconds = refused(counter + 3, "protected", True)
        if not 259190 <= seconds <= 259200:
            raise Failure("The first authenticated observation did not start the 72-hour window at zero allowance.")
        report["probation_started_utc"] = datetime.now(timezone.utc).isoformat()
        time.sleep(65)
        uptime = int(json.loads(read("stats-core"))["uptime_secs"])
        origin.usb.write(b"reboot\r")
        origin.usb.flush()
        origin.usb.close()
        time.sleep(2)
        restarted, _ = repeater_state_after_reboot(origin, config, uptime)
        after = trust("client", admin.key)
        if after.get("trust") != "unknown" or after.get("probation-hours") != "72":
            raise Failure("The restarted repeater did not retain the fresh probation entry.")
        report["samples"].append({"type": "first probation observation survived reboot",
                                  "uptime_before_s": uptime, "uptime_after_s": restarted,
                                  "post_reboot_probation_hours": 72})
    finally:
        if pairs(read("rules subnet mode")) != starting:
            read(f'rules mode {starting["local"]}')
        if pairs(read("rules subnet mode")) == starting:
            report["cleanup"][f"{origin.name} C7 mode"] = "restored"
        for label, rule_id in reversed(rules):
            read(f"rules delete {rule_id}")
            if read(f"rules show {rule_id}") == "Err - no active rule":
                report["cleanup"][label] = "restored"
        if any(value != "restored" for label, value in report["cleanup"].items() if " C7 " in label):
            raise Failure("C7 could not confirm temporary policy cleanup.")


def check_pilot_probation_window(origin, admin, hour, config, report):
    def read(command):
        return read_pinned_repeater(origin, config, report, lambda node: node.cli(command))

    candidate = pairs(read(f"rules device client {admin.key}"))
    probation = pairs(read("pilot probation"))
    remaining = int(probation.get("remaining-seconds", -1))
    expected_remaining = (72 - hour) * 3600
    report["pilot_probation_window"] = {"hour": hour, "remaining_seconds": remaining}
    if candidate.get("trust") != "unknown" or remaining < 0:
        raise Skip(f"C7 hour {hour} requires a stored probation record for an unlisted replacement.")
    if remaining > expected_remaining:
        raise Skip(f"C7 hour {hour} is {remaining - expected_remaining} seconds away on the repeater clock.")
    if remaining < max(0, expected_remaining - 300):
        raise Skip(f"C7 hour {hour} is outside its five-minute physical checkpoint window.")
    return remaining


def sample_pilot_probation(origin, target, admin, hour, config, report, counter, send, wait_until, stats):
    def read(command):
        return read_pinned_repeater(origin, config, report, lambda node: node.cli(command))

    remaining = check_pilot_probation_window(origin, admin, hour, config, report)
    starting = pairs(read("rules subnet mode"))
    label = f"{origin.name} C7 checkpoint mode"
    report["cleanup"][label] = "restore starting mode"
    try:
        if read("rules mode protected") != "OK" or pairs(read("rules subnet mode")).get("effective") != "protected":
            raise Failure(f"{origin.name} did not enter Protected for the C7 checkpoint.")
        if read("pilot probation on") != "OK":
            raise Failure(f"{origin.name} refused the local probation approval.")
        before = stats(origin), stats(target)
        for index in range(1, 7):
            send(counter + index)
            wait_until(lambda: pairs(read("pilot probation")).get("observed") == str(counter + index),
                       f"authenticated probation sample {index}")
            if index < 6:
                time.sleep(6)
        expected = hour // 12
        wait_until(lambda: int(stats(target)["handoff"]) >= int(before[1]["handoff"]) + expected,
                   f"all {expected} permitted checkpoint handoffs to arrive")
        # The observation of the last authenticated frame proves no further
        # frames are pending admission. Confirm the final two counters agree.
        after = stats(origin), stats(target)
        queued = int(after[0]["queued"]) - int(before[0]["queued"])
        handoff = int(after[1]["handoff"]) - int(before[1]["handoff"])
        report["samples"].append({"type": "physical probation checkpoint", "hour": hour,
                                  "remaining_seconds_before": remaining, "offered": 6,
                                  "queued": queued, "handoff_received": handoff})
        if queued != expected or handoff != expected:
            raise Failure(f"C7 hour {hour} forwarded {handoff} of six candidates; expected {expected}.")
    finally:
        read(f'rules mode {starting["local"]}')
        if pairs(read("rules subnet mode")) != starting:
            raise Failure("C7 checkpoint could not restore the starting mode.")
        report["cleanup"][label] = "restored"


def check_pilot_peer_revocation(origin, target, report, config, sent, received, send, wait_until, stats,
                                restart_commands):
    def read(command):
        return read_pinned_repeater(target, config, report, lambda node: node.cli(command))

    policy = pairs(read("rules status"))
    label = f"{target.name} pilot peer deny"
    report["cleanup"][label] = "inspect rules list for temporary peer deny"
    try:
        reply = target.cli(f"rules add deny repeater {origin.key} local")
    except (Failure, OSError, serial.SerialException):
        reply = ""
    match = RULE.fullmatch(reply)
    rule_id = match[1] if match else read_pinned_repeater(
        target, config, report,
        lambda node: find_unacknowledged_rule(node, "deny", origin.key, int(policy["rev"]), expected_subject="repeater"))
    if not rule_id:
        report["cleanup"].pop(label)
        raise Failure(f"{target.name} could not create the temporary peer deny.")
    report["temporary_rules"][label] = rule_id
    try:
        if pairs(read(f"rules device repeater {origin.key}")).get("trust") != "denied":
            raise Failure(f"{target.name} did not read back the peer deny.")
        committed = pairs(read("rules status"))
        # Keep the established session while allowing the normal forwarding
        # budgets to replenish after the control transmission.
        time.sleep(60)
        send(int(sent["last"]) + 1)
        try:
            wait_until(lambda: int(stats(origin)["queued"]) > int(sent["queued"]),
                       f"{origin.name} to queue the post-deny handoff")
            wait_until(lambda: int(stats(target)["peer-drop"]) > int(received["peer-drop"]),
                       f"{target.name} to refuse the handoff after committing the deny")
        except Failure:
            report["samples"].append({"type": "post-deny handoff timeout",
                                      "revision_after": committed["rev"],
                                      origin.name: stats(origin), target.name: stats(target)})
            raise
        after_origin, after_target = stats(origin), stats(target)
        if (int(after_origin["queued"]) != int(sent["queued"]) + 1
                or after_target["last"] != received["last"]
                or after_target["handoff"] != received["handoff"] or after_target["session"] != "0"):
            raise Failure("The peer deny did not stop the next handoff.")
        report["samples"].append({"type": "committed peer deny stopped active handoff",
                                  "revision_before": policy["rev"], "revision_after": committed["rev"],
                                  origin.name: after_origin, target.name: after_target})
        if restart_commands:
            check_pilot_peer_deny_persistence(origin, target, report, config, rule_id, restart_commands,
                                              after_origin, send, wait_until, stats, read)
    finally:
        read(f"rules delete {rule_id}")
        if read(f"rules show {rule_id}") != "Err - no active rule":
            raise Failure("The temporary peer deny cleanup could not be confirmed.")
        report["cleanup"][label] = "restored"


def check_pilot_peer_deny_persistence(origin, target, report, config, rule_id, restart_commands,
                                    sent, send, wait_until, stats, read):
    starting = pairs(read("rules subnet mode"))
    uptime = int(json.loads(read("stats-core"))["uptime_secs"])
    if uptime < 12:
        time.sleep(12 - uptime)
        uptime = int(json.loads(read("stats-core"))["uptime_secs"])
    target.usb.write(b"reboot\r")
    target.usb.flush()
    target.usb.close()
    time.sleep(2)
    elapsed, _ = repeater_state_after_reboot(target, config, uptime)
    if rule_id not in read(f"rules show {rule_id}") or pairs(read("rules subnet mode")) != starting:
        raise Failure(f"{target.name} did not retain the deny and starting mode after reboot.")
    for command in restart_commands:
        if target.cli(command) != "OK":
            raise Failure(f"{target.name} could not restore volatile pilot settings.")
    label = f"{target.name} reboot case mode"
    report["cleanup"][label] = "restore original local mode after reboot"
    try:
        revisions = []
        counter, queued = int(sent["last"]), int(sent["queued"])
        for mode in ("normal", "protected", "locked"):
            if read(f"rules mode {mode}") != "OK" or pairs(read("rules subnet mode")).get("effective") != mode:
                raise Failure(f"{target.name} did not enter {mode} after reboot.")
            if pairs(read(f"rules device repeater {origin.key}")).get("trust") != "denied":
                raise Failure(f"{target.name} lost its peer deny in {mode}.")
            # The origin kept its session. Send a fresh frame after the
            # minute-based forwarding budget replenishes.
            time.sleep(60)
            previous = int(stats(target)["peer-drop"])
            counter += 1
            queued += 1
            send(counter)
            wait_until(lambda: int(stats(target)["peer-drop"]) > previous,
                       f"the rebooted repeater to refuse the {mode} handoff")
            received = stats(target)
            if (int(stats(origin)["queued"]) != queued
                    or any(received[field] != "0" for field in ("session", "ingress", "handoff", "last"))):
                raise Failure(f"The denied peer was admitted in {mode} after reboot.")
            revisions.append({"mode": mode, "revision": pairs(read("rules status"))["rev"],
                              origin.name: stats(origin), target.name: received})
        report["samples"].append({"type": "peer deny retained through reboot and all local modes",
                                  "uptime_before_s": uptime, "uptime_after_s": elapsed, "modes": revisions})
    finally:
        read(f'rules mode {starting["local"]}')
        if pairs(read("rules subnet mode")) == starting:
            report["cleanup"][label] = "restored"
        else:
            raise Failure(f"{target.name} could not restore its starting mode.")


def run_scenarios(devices, report, selected, direct_adverts_only=False, private_channel_only=False):
    for name in selected:
        result = {"name": name, "samples": [], "temporary_rules": {}, "cleanup": {}}
        callback, passed = (SCENARIOS | PREPARED_SCENARIOS)[name]
        try:
            if private_channel_only and name == "filtering":
                raise Skip("The fixture allows private channels only.")
            if direct_adverts_only and name in FLOOD_ADVERT_SUITES:
                raise Skip("This suite requires flood adverts. The fixture allows direct adverts only.")
            callback(devices, result)
            result.update(status="PASS", reason=passed)
        except Skip as err:
            result.update(status="SKIP", reason=str(err))
        except (Failure, KeyError, ValueError, OSError, serial.SerialException) as err:
            result.update(status="FAIL", reason=str(err))
        report["cases"].append(result)
        report["samples"].extend(result["samples"])
        for category in ("temporary_rules", "cleanup"):
            report[category].update({f"{name}/{key}": value for key, value in result[category].items()})
        if result["status"] == "FAIL":
            break


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_mutually_exclusive_group(required=True)
    actions.add_argument("--list", action="store_true", help="List USB devices without opening ports.")
    actions.add_argument("--identify", action="store_true", help="Display full public keys for local pinning.")
    actions.add_argument("--pin", action="store_true", help="Pin verified USB identities in the private config.")
    actions.add_argument("--preflight", action="store_true", help="Check bench prerequisites without transmitting.")
    actions.add_argument("--smoke", action="store_true", help="Run the five-advert deny and cleanup scenario.")
    actions.add_argument("--suite", choices=(*SCENARIOS, *PREPARED_SCENARIOS, "quiet", "quiet-probe", "reboot",
                                            "private-modes", "private-onboarding", "private-peer-onboarding",
                                            "storage-usb", "identity", "public-pilot", "admin-return",
                                            "unauthorized-read", "enrollment-policy"))
    actions.add_argument("--all", action="store_true", help="Run implemented live scenarios and record remaining coverage.")
    parser.add_argument("--check-quiet-config", action="store_true",
                        help="Check the private channel and scope during USB preflight.")
    parser.add_argument("--pilot-reverse", action="store_true",
                        help="Use ThinkNode ingress and RAK handoff receipt in the public pilot.")
    parser.add_argument("--pilot-recipient", action="store_true",
                        help="Require authenticated application receipt on a second pilot companion.")
    parser.add_argument("--pilot-mode", choices=("normal", "protected", "locked"), default="normal",
                        help="Run the public pilot with temporary local policy for this mode.")
    parser.add_argument("--pilot-peer-check", choices=("unknown", "revoke", "reboot", "restart"),
                        help="Check an unknown peer, active revocation, deny persistence, or clean restart recovery.")
    parser.add_argument("--pilot-mixed-mode", action="store_true",
                        help="Keep the origin Normal and apply the selected strict mode at the target.")
    parser.add_argument("--pilot-stock-check", action="store_true",
                        help="Measure authorized pilot delivery during bounded stock private text.")
    parser.add_argument("--pilot-prior-key-config", type=Path,
                        help="Start physical C7 using the previous bench ADMIN credential from this fixture.")
    parser.add_argument("--pilot-probation-hour", type=int, choices=(24, 48, 72),
                        help="Measure the named elapsed checkpoint on the physical probation record.")
    parser.add_argument("--pilot-stock-deny", action="store_true",
                        help="Verify deny precedence for a direct stock client advert and continue pilot delivery.")
    parser.add_argument("--pilot-signed-deny", action="store_true",
                        help="Verify signed group handoff refusal after a local author deny.")
    parser.add_argument("--enrollment-free-contact-slots", action="store_true",
                        help="Remove only enough unpinned OLED contacts for the isolated enrollment test.")
    parser.add_argument("--baseline", action="store_true",
                        help="Select the SaveMeshcore firmware profile for preflight or quiet measurement.")
    parser.add_argument("--baseline-report", type=Path, help="Use a prior SaveMeshcore quiet JSON report.")
    parser.add_argument("--config", type=Path, default=CONFIG)
    parser.add_argument("--report", type=Path, default=Path("out/hil/actor"))
    parser.add_argument("--isolated-rf", action="store_true",
                        help="Confirm legal settings and RF isolation and authorize temporary local bench settings.")
    args = parser.parse_args()
    if args.enrollment_free_contact_slots and args.suite != "enrollment-policy":
        parser.error("--enrollment-free-contact-slots requires --suite enrollment-policy")
    if (args.pilot_reverse or args.pilot_mode != "normal" or args.pilot_peer_check
            or args.pilot_mixed_mode or args.pilot_stock_check
            or args.pilot_stock_deny or args.pilot_signed_deny or args.pilot_recipient or args.pilot_prior_key_config
            or args.pilot_probation_hour) and args.suite != "public-pilot":
        parser.error("Pilot options require --suite public-pilot")
    if args.pilot_mixed_mode and (args.pilot_mode == "normal" or args.pilot_peer_check):
        parser.error("--pilot-mixed-mode requires Protected or Locked and a separate run from peer checks")
    if args.pilot_stock_check and (args.pilot_peer_check or args.pilot_mixed_mode):
        parser.error("Use a separate run for stock continuity")
    if (args.pilot_stock_deny or args.pilot_signed_deny) and (
            args.pilot_mixed_mode or args.pilot_peer_check or args.pilot_stock_check or args.pilot_recipient
            or (args.pilot_stock_deny and args.pilot_signed_deny)):
        parser.error("Use a separate run for each client deny case")
    if args.pilot_recipient and (args.pilot_peer_check or args.pilot_mixed_mode or args.pilot_stock_check):
        parser.error("Use a separate run for recipient delivery")
    if (args.pilot_prior_key_config or args.pilot_probation_hour) and (
            args.pilot_mode != "normal" or args.pilot_stock_check or args.pilot_peer_check
            or args.pilot_mixed_mode or args.pilot_stock_deny or args.pilot_signed_deny or args.pilot_recipient
            or (args.pilot_prior_key_config and args.pilot_probation_hour)):
        parser.error("Use a separate Normal-start run for probation initialization or each checkpoint")
    if args.check_quiet_config and not args.preflight:
        parser.error("--check-quiet-config requires --preflight")
    if args.baseline and not (args.preflight or args.suite in ("quiet", "quiet-probe")):
        parser.error("--baseline requires --preflight, --suite quiet, or --suite quiet-probe")
    if args.suite == "quiet" and args.baseline == bool(args.baseline_report):
        parser.error("Quiet measurement requires either --baseline or --baseline-report")
    if args.baseline_report and args.suite != "quiet":
        parser.error("--baseline-report requires --suite quiet")
    if args.list:
        for port in ports():
            if port.vid is not None and port.pid is not None:
                print(f"{port.device}  {port.product or port.description}  "
                      f"{port.vid:04x}:{port.pid:04x}  serial={port.serial_number}  location={port.location}")
        return 0

    report = {"run_id": uuid.uuid4().hex, "started": datetime.now(timezone.utc).isoformat(),
              "operation": args.suite or ("baseline-preflight" if args.baseline else "preflight" if args.preflight
                                          else "identify" if args.identify
                                          else "pin" if args.pin else "all" if args.all else "actor"),
              "repeater_profile": "savemeshcore" if args.baseline else "hardened",
              "isolated_rf": False,
              "devices": {}, "cases": [], "samples": [], "temporary_rules": {}, "cleanup": {}}
    stage = "preflight"
    try:
        if args.pin and args.config.name != "hil_config.local.json":
            raise Skip("Pinning requires a private file named hil_config.local.json.")
        if not args.config.is_file():
            raise Skip("Copy hil_config.example.json to your local config and fill in the USB selectors.")
        config = json.loads(args.config.read_text())
        with ExitStack() as stack:
            devices = {}
            for role, port in select_ports(config).items():
                device = Device(role, port)
                device.test_only_inbox = (config.get("test_only_inboxes") is True
                                          or config["roles"][role].get("test_only_inbox") is True)
                stack.callback(device.usb.close)
                devices[role] = device
            time.sleep(1)
            failed_identities = []
            for role, device in devices.items():
                try:
                    device.identify(baseline=args.baseline)
                except (Skip, Failure, ValueError, OSError, serial.SerialException) as err:
                    failed_identities.append(f"{role}: {err}")
                    continue
                commit = config["roles"][role].get("firmware_git_sha", "")
                if re.fullmatch(r"[0-9a-fA-F]{40}", commit):
                    device.details["configured_firmware_git_sha"] = commit
                image_hash = config["roles"][role].get("firmware_sha256", "")
                if re.fullmatch(r"[0-9a-fA-F]{64}", image_hash):
                    device.details["configured_firmware_sha256"] = image_hash
                report["devices"][role] = device.details
                if args.identify:
                    print(f"{role} {device.details['board']}: {device.key}")
            if failed_identities:
                raise Skip("; ".join(failed_identities))
            if args.identify:
                report.update(status="PASS", reason="Four USB application identities read. RF not run.")
            elif args.pin:
                pin_keys(args.config, devices, config)
                preflight(devices, config)
                report.update(status="PASS", reason="Four device keys pinned and preflight passed. RF not run.")
            else:
                preflight(devices, config, baseline=args.baseline)
                if args.preflight:
                    if args.check_quiet_config:
                        report["quiet_fixture"] = quiet_fixture(devices, config)
                    profile = "SaveMeshcore baseline" if args.baseline else "Hardened"
                    report.update(status="PASS", reason=f"Four-device {profile} preflight passed. RF not run.")
                elif args.suite == "storage-usb":
                    stage = "USB storage"
                    run_storage_probe(devices, report)
                    report.update(status="PASS", reason="R1 committed and restored a temporary USB rate setting.")
                elif args.suite == "reboot":
                    stage = "USB reboot"
                    run_reboot(devices, report, config)
                    report.update(status="PASS", reason="Both repeater identities and saved settings survived USB reboot.")
                elif args.suite in ("private-onboarding", "private-peer-onboarding"):
                    if not args.isolated_rf:
                        raise Skip("Private onboarding trials require the isolated RF fixture.")
                    stage = "RF"
                    report["isolated_rf"] = True
                    if args.suite == "private-peer-onboarding":
                        run_private_peer_onboarding(devices, report, config)
                        reason = "R2 staged the signed peer snapshot while held and forwarded after reviewed activation."
                    else:
                        run_private_onboarding(devices, report, config)
                        reason = "R2 held transit across reboot and forwarded after a reviewed commit."
                    report.update(status="PASS", reason=reason)
                elif args.suite in ("admin-return", "unauthorized-read", "enrollment-policy"):
                    if not args.isolated_rf:
                        raise Skip("Admin-return validation requires the isolated private bench.")
                    stage = "RF"
                    report["isolated_rf"] = True
                    unauthorized = args.suite != "admin-return"
                    enrollment = args.suite == "enrollment-policy"
                    run_admin_return(devices, report, config, check_unauthorized=unauthorized, enrollment=enrollment,
                                     free_contact_slots=args.enrollment_free_contact_slots)
                    if enrollment:
                        reason = "Unauthorized reads were refused and stock password enrollment was limited to Normal."
                    elif unauthorized:
                        reason = "Both repeaters refused unauthorized reads in all modes. Password enrollment untested."
                    else:
                        reason = "Both repeaters returned authorized status in all modes."
                    report.update(status="PASS", reason=reason)
                elif args.suite == "public-pilot":
                    if not args.isolated_rf:
                        raise Skip("The Public pilot requires the isolated private bench.")
                    stage = "RF"
                    report["isolated_rf"] = True
                    prior_key = None
                    if args.pilot_prior_key_config:
                        previous = json.loads(args.pilot_prior_key_config.read_text())
                        prior_key = previous["roles"]["ADMIN"]["public_key"].lower()
                        if not KEY.fullmatch(prior_key):
                            raise Skip("The earlier bench fixture must contain the pinned prior ADMIN key.")
                    run_public_pilot(devices, report, config, reverse=args.pilot_reverse, mode=args.pilot_mode,
                                     peer_check=args.pilot_peer_check, mixed=args.pilot_mixed_mode,
                                     stock_check=args.pilot_stock_check, stock_deny=args.pilot_stock_deny,
                                     signed_deny=args.pilot_signed_deny, delivery=args.pilot_recipient,
                                     prior_key=prior_key, probation_hour=args.pilot_probation_hour)
                    route = " → ".join(report["pilot_route"])
                    if args.pilot_signed_deny:
                        reason = f"The signed handoff was refused after the target committed the author deny on {route}."
                    elif args.pilot_stock_deny:
                        reason = f"The stock client deny held and authorized forwarding passed on {route}."
                    elif args.pilot_recipient:
                        reason = f"Confirmed authenticated recipient delivery on {route}."
                    elif prior_key:
                        reason = "Physical C7 first observation and reboot passed."
                    elif args.pilot_probation_hour:
                        reason = f"Physical C7 hour {args.pilot_probation_hour} forwarding allowance passed."
                    elif args.pilot_stock_check:
                        reason = f"Authenticated forwarding continued during bounded stock traffic on {route}."
                    elif args.pilot_peer_check:
                        reason = f"Peer policy check and restored authenticated handoff passed on {route}."
                    else:
                        reason = f"Signed client ingress and authenticated handoff passed on {route}."
                    report.update(status="PASS", reason=reason)
                elif args.suite == "private-modes":
                    if not args.isolated_rf:
                        raise Skip("Private mode trials require the isolated RF fixture.")
                    stage = "RF"
                    report["isolated_rf"] = True
                    run_private_modes(devices, report, config)
                    report.update(status="PASS", reason="Both repeaters forwarded private text in Normal, "
                                  "held it in Protected and Locked, and resumed forwarding after restore.")
                elif args.suite in ("quiet", "quiet-probe"):
                    if not args.isolated_rf:
                        raise Skip("Quiet measurement requires the isolated four-device RF topology.")
                    baseline = json.loads(args.baseline_report.read_text()) if args.baseline_report else None
                    if args.baseline_report and not isinstance(baseline, dict):
                        raise Skip("The SaveMeshcore quiet report must be a JSON object.")
                    stage = "RF"
                    report["isolated_rf"] = True
                    if args.suite == "quiet-probe":
                        run_quiet_probe(devices, report, config)
                        report.update(status="PASS", reason="Private probe reached Client B through both repeaters.")
                    else:
                        run_quiet(devices, report, baseline, config)
                        report.update(status="PASS", reason="Quiet stock-client delivery measurement recorded.")
                else:
                    selected = tuple(SCENARIOS) if args.all else (args.suite or "actor",)
                    if any(name not in SCENARIOS and name not in PREPARED_SCENARIOS for name in selected):
                        raise Skip(f"The {args.suite} suite is not implemented in this runner.")
                    if not args.isolated_rf:
                        raise Skip("RF trials require --isolated-rf for the shielded or attenuated bench.")
                    stage = "RF"
                    report["isolated_rf"] = True
                    try:
                        run_scenarios(devices, report, selected,
                                      direct_adverts_only=config.get("direct_adverts_only") is True,
                                      private_channel_only=config.get("private_channel_only") is True)
                        status = "PASS"
                        if any(case["status"] == "FAIL" for case in report["cases"]):
                            status = "FAIL"
                        elif args.all or any(case["status"] == "SKIP" for case in report["cases"]):
                            status = "SKIP"
                        covered = {case["name"] for case in report["cases"]}
                        report["cases"].extend(
                            {"name": name, "status": "SKIP", "reason": "Earlier scenario failed."}
                            for name in selected if name not in covered
                        )
                        if args.all:
                            report["unrun"] = list(REMAINING)
                            report["cases"].extend(
                                {"name": name, "status": "SKIP", "reason": "Release coverage still pending."}
                                for name in report["unrun"]
                            )
                        reason = f"{len(covered)} live scenario(s) recorded. See individual results."
                        report.update(status=status, reason=reason)
                    finally:
                        for role in REPEATERS:
                            try:
                                report["devices"][role]["final_policy"] = pairs(devices[role].cli("rules status"))
                            except (Failure, OSError, serial.SerialException):
                                report["devices"][role]["final_policy"] = "unavailable"
    except Skip as err:
        report.update(status="SKIP", reason=str(err))
    except (Failure, KeyError, TypeError, ValueError, OSError, serial.SerialException) as err:
        report.update(status="SKIP" if stage == "preflight" else "FAIL", reason=f"{stage}: {err}")
    except KeyboardInterrupt:
        report.update(status="FAIL", reason="Interrupted; check cleanup and stored rule IDs.")
    if args.all and not report["cases"]:
        report["cases"] = [{"name": name, "status": "SKIP", "reason": report["reason"]}
                           for name in (*SCENARIOS, *REMAINING)]
    if report["cases"] and report["status"] == "FAIL" and not any(
        case["status"] == "FAIL" for case in report["cases"]
    ):
        report["cases"].append({"name": "bench", "status": "FAIL", "reason": report["reason"]})
    write_report(args.report, report)
    print(f"{report['status']} — {report['reason']}")
    print(args.report.with_suffix(".json"))
    return {"PASS": 0, "FAIL": 1, "SKIP": 2}[report["status"]]


if __name__ == "__main__":
    sys.exit(main())
