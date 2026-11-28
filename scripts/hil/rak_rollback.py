"""Validate a RAK 3401 application-only SaveMeshcore rollback and Alpha return."""

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
import time
import uuid
from zipfile import BadZipFile, ZipFile

import serial

from run import CONFIG, Device, Failure, Skip, ports, preflight, saved_repeater_state, select_ports, write_report


RAK_VID = 0x239a
APPLICATION_PID = 0x8029
DFU_PIDS = {0x0029, 0x002a}


def verified_package(image, expected):
    try:
        with ZipFile(image) as archive:
            manifest = json.loads(archive.read("manifest.json"))["manifest"]
    except (BadZipFile, KeyError, ValueError) as error:
        raise Failure("Invalid RAK DFU package manifest.") from error
    if set(manifest) != {"application", "dfu_version"}:
        raise Failure("Use an application-only RAK DFU package.")
    digest = sha256(image.read_bytes()).hexdigest()
    if not re.fullmatch(r"[0-9a-f]{64}", expected) or digest != expected:
        raise Failure("RAK DFU package does not match the expected SHA-256.")
    return digest


def wait_for_port(binding, pids, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        matches = [port for port in ports() if port.location == binding.location
                   and port.serial_number == binding.serial_number and port.vid == RAK_VID
                   and port.pid in pids and not (sys.platform == "darwin" and port.device.startswith("/dev/tty."))]
        if len(matches) == 1:
            return matches[0]
        time.sleep(.25)
    raise Failure("The pinned RAK USB endpoint did not enumerate in the expected mode.")


def flash_rak(binding, image, nrfutil, expected, recover=False):
    verified_package(image, expected)
    allowed = DFU_PIDS | {APPLICATION_PID} if recover else {APPLICATION_PID}
    port = wait_for_port(binding, allowed, 18)
    if port.pid == APPLICATION_PID:
        with serial.Serial(port.device, 1200, timeout=.5, exclusive=True):
            time.sleep(.2)
        port = wait_for_port(binding, DFU_PIDS, 14)
    command = [sys.executable, str(nrfutil), "dfu", "serial", "--package", str(image),
               "--port", port.device, "--baudrate", "115200", "--singlebank"]
    result = subprocess.run(command, capture_output=True, text=True, timeout=110)
    if result.returncode or "Device programmed." not in result.stdout:
        raise Failure("RAK application-only DFU did not report successful programming.")
    return wait_for_port(binding, {APPLICATION_PID}, 18).device


def wait_for_application(device):
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        try:
            if device.cli("get role").lstrip("> ") == "repeater":
                return
        except Failure:
            pass
        time.sleep(.5)
    raise Failure(f"{device.name} repeater CLI did not become ready after flashing.")


def identify_repeater_after_boot(device, baseline=False):
    wait_for_application(device)
    for _ in range(3):
        # Drain any buffered startup replies before querying multiple fields.
        time.sleep(1)
        try:
            device.identify(baseline=baseline)
            return
        except (ValueError, Failure):
            continue
    raise Failure(f"{device.name} did not return a complete application identity after flashing.")


def baseline_snapshot(port, expected_key, role="R1"):
    device = Device(role, port)
    try:
        identify_repeater_after_boot(device, baseline=True)
        if device.key != expected_key:
            raise Failure(f"{role} primary identity changed after rollback.")
        state = {field: device.details[field] for field in ("version", "path_hash_bytes", "radio", "filters")}
        for command in ("get advert.interval", "get flood.advert.interval", "get loop.detect",
                        "get repeat", "region default", "region list allowed"):
            state[command] = device.cli(command).lstrip("> ")
        return state
    finally:
        device.usb.close()


def capture_hardened(config, report, include_devices, target="R1"):
    with ExitStack() as stack:
        devices = {}
        for role, port in select_ports(config).items():
            device = Device(role, port)
            stack.callback(device.usb.close)
            devices[role] = device
        time.sleep(1)
        for role, device in devices.items():
            if role == target and not include_devices:
                identify_repeater_after_boot(device)
            else:
                device.identify()
        if not include_devices:
            # The repeater queues a delayed zero-hop startup advert at boot.
            deadline = time.monotonic() + 25
            while (json.loads(devices[target].cli("stats-core"))["queue_len"]
                   and time.monotonic() < deadline):
                time.sleep(1)
        preflight(devices, config)
        if any(device.details["path_hash_bytes"] != 2 for device in devices.values()):
            raise Skip("The four-device rollback fixture requires 2-byte paths.")
        for role in ("R1", "R2"):
            for interval in ("advert.interval", "flood.advert.interval"):
                if devices[role].cli(f"get {interval}").lstrip("> ") != "0":
                    raise Skip("Both repeaters must have periodic adverts disabled.")
        if include_devices:
            report["devices"] = {role: device.details for role, device in devices.items()}
        return devices[target].key, saved_repeater_state(devices[target])


def round_trip(args, report):
    config = json.loads(args.config.read_text())
    alpha_digest = config["roles"]["R1"].get("firmware_sha256", "")
    alpha_commit = config["roles"]["R1"].get("firmware_git_sha", "")
    if not args.nrfutil.is_file() or not re.fullmatch(r"[0-9a-f]{40}", alpha_commit):
        raise Skip("Supply the PlatformIO nrfutil script and record the installed Alpha image commit.")
    verified_package(args.alpha, alpha_digest)
    verified_package(args.baseline, args.baseline_sha256)
    report["images"] = {"alpha": {"sha256": alpha_digest, "commit": alpha_commit},
                        "baseline": {"sha256": args.baseline_sha256}}

    selected = select_ports(config)["R1"]
    binding = next((port for port in ports() if port.device == selected or port.device == str(Path(selected).resolve())), None)
    if not binding or not binding.serial_number or not binding.location or (
        binding.vid, binding.pid
    ) != (RAK_VID, APPLICATION_PID):
        raise Skip("R1 must be an identified RAK 3401 with a stable USB serial and location.")
    key, before = capture_hardened(config, report, include_devices=True)
    report["alpha_before"] = before
    report["cleanup"]["R1"] = "restore pinned Alpha DFU package and verify current identity"
    try:
        path = flash_rak(binding, args.baseline, args.nrfutil, args.baseline_sha256)
        baseline = report["baseline"] = baseline_snapshot(path, key)
        changed = [field for field in baseline if field != "version" and before[field] != baseline[field]]
        if changed:
            raise Failure(f"Saved RAK settings changed after rollback: {', '.join(changed)}.")
    finally:
        flash_rak(binding, args.alpha, args.nrfutil, alpha_digest, recover=True)
        try:
            final_key, after = capture_hardened(config, report, include_devices=False)
        except Skip as error:
            raise Failure(f"Alpha restore verification failed: {error}") from None
        report["alpha_after"] = after
        if final_key != key or after != before:
            raise Failure("RAK Alpha restore changed the primary identity or saved state.")
        report["cleanup"]["R1"] = "Alpha image and saved state restored"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=CONFIG)
    parser.add_argument("--nrfutil", type=Path, required=True)
    parser.add_argument("--alpha", type=Path, required=True)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--baseline-sha256", required=True)
    parser.add_argument("--isolated-rf", action="store_true", required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    report = {"run_id": uuid.uuid4().hex, "started": datetime.now(timezone.utc).isoformat(),
              "operation": "rak-rollback", "devices": {}, "samples": [], "cleanup": {}}
    try:
        round_trip(args, report)
        report.update(status="PASS", reason="RAK rollback and Alpha restore preserved identity and saved state.")
    except Skip as error:
        report.update(status="FAIL" if report["cleanup"] else "SKIP", reason=str(error))
    except (Failure, OSError, ValueError, KeyError, subprocess.TimeoutExpired, KeyboardInterrupt) as error:
        report.update(status="FAIL", reason=str(error) or "Interrupted during rollback validation.")
    write_report(args.report, report)
    print(f"{report['status']} — {report['reason']}")
    print(args.report.with_suffix(".json"))
    return {"PASS": 0, "FAIL": 1, "SKIP": 2}[report["status"]]


if __name__ == "__main__":
    sys.exit(main())
