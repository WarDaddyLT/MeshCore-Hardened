"""Verify an application-only ThinkNode M5 rollback and Alpha restore."""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import uuid

from rak_rollback import baseline_snapshot, capture_hardened
from run import CONFIG, Failure, Skip, select_ports, write_report


def app_slot(installed, expected):
    if len(expected) != 0xc00 or len(installed) != 0x1000 or not installed.startswith(expected):
        raise Failure("ThinkNode partition table differs from the supplied build.")
    for start in range(0, len(expected), 32):
        entry = expected[start:start + 32]
        if entry[:4] != bytes((0xaa, 0x50, 0, 0x10)):
            continue
        offset, size = struct.unpack_from("<II", entry, 4)
        label = entry[12:28].split(b"\0", 1)[0]
        if (label, offset, size) == (b"app0", 0x10000, 0x140000):
            return offset, size
    raise Failure("Expected the pinned ThinkNode M5 app0 partition layout.")


def verify_image(path, digest):
    contents = path.read_bytes()
    if not re.fullmatch(r"[0-9a-f]{64}", digest) or sha256(contents).hexdigest() != digest:
        raise Failure("ThinkNode application does not match its expected SHA-256.")
    if contents[:1] != b"\xe9":
        raise Failure("Expected a raw ESP32 application image.")
    return len(contents)


def esptool(script, *args):
    result = subprocess.run([sys.executable, str(script), "--chip", "esp32s3", *map(str, args)],
                            capture_output=True, text=True, timeout=150)
    if result.returncode:
        command = next((arg for arg in args if arg in
                        {"get_security_info", "read_flash", "verify_flash", "write_flash"}), "operation")
        raise Failure(f"ThinkNode esptool {command} failed.")
    return result.stdout


def round_trip(args, report):
    config = json.loads(args.config.read_text())
    alpha = config["roles"]["R2"]
    digest = alpha.get("firmware_sha256", "")
    commit = alpha.get("firmware_git_sha", "")
    if not args.esptool.is_file() or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise Skip("Supply the PlatformIO esptool script and record the installed Alpha image commit.")
    sizes = [verify_image(args.alpha, digest), verify_image(args.baseline, args.baseline_sha256)]
    report["images"] = {"alpha": {"sha256": digest, "commit": commit},
                        "baseline": {"sha256": args.baseline_sha256}}
    key, before = capture_hardened(config, report, include_devices=True, target="R2")
    if "ThinkNode M5" not in report["devices"]["R2"]["board"]:
        raise Skip("R2 must be the pinned ThinkNode M5.")
    report["alpha_before"] = before
    port = select_ports(config)["R2"]
    prefix = ("--port", port)
    security = esptool(args.esptool, *prefix, "--no-stub", "get_security_info")
    if (not re.search(r"^Flags: 0x0+ \(0b0\)$", security, re.M)
            or not re.search(r"^Flash_Crypt_Cnt: 0x0+$", security, re.M)):
        raise Failure("ThinkNode security flags do not permit this application-only test.")
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "installed-partitions.bin"
        esptool(args.esptool, *prefix, "read_flash", "0x8000", "0x1000", path)
        installed = path.read_bytes()
    offset, size = app_slot(installed, args.partition_table.read_bytes())
    if max(sizes) > size:
        raise Failure("A ThinkNode image does not fit in the verified app0 partition.")
    address = hex(offset)
    report["app_slot"] = {"offset": offset, "size": size, "partition_table_sha256": sha256(installed).hexdigest()}
    esptool(args.esptool, *prefix, "verify_flash", address, args.alpha)
    report["cleanup"]["R2"] = "restore pinned Alpha app0 and verify identity and policy"
    try:
        esptool(args.esptool, *prefix, "--baud", "460800", "write_flash", address, args.baseline)
        baseline = report["baseline"] = baseline_snapshot(port, key, role="R2")
        changed = [field for field in baseline if field != "version" and before[field] != baseline[field]]
        if changed:
            raise Failure(f"Saved ThinkNode settings changed after rollback: {', '.join(changed)}.")
    finally:
        esptool(args.esptool, *prefix, "--baud", "460800", "write_flash", address, args.alpha)
        try:
            final_key, after = capture_hardened(config, report, include_devices=False, target="R2")
        except Skip as error:
            raise Failure(f"Alpha restore verification failed: {error}") from None
        report["alpha_after"] = after
        if final_key != key or after != before:
            raise Failure("ThinkNode Alpha restore changed the primary identity or saved state.")
        report["cleanup"]["R2"] = "Alpha application and saved state restored"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=CONFIG)
    parser.add_argument("--esptool", type=Path, required=True)
    parser.add_argument("--partition-table", type=Path, required=True)
    parser.add_argument("--alpha", type=Path, required=True)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--baseline-sha256", required=True)
    parser.add_argument("--isolated-rf", action="store_true", required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    report = {"run_id": uuid.uuid4().hex, "started": datetime.now(timezone.utc).isoformat(),
              "operation": "thinknode-rollback", "devices": {}, "samples": [], "cleanup": {}}
    try:
        round_trip(args, report)
        report.update(status="PASS", reason="ThinkNode rollback and Alpha restore preserved identity and saved state.")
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
