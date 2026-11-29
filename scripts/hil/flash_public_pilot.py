"""Install the three application-only pilot builds on the pinned isolated bench."""

import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

import serial

from rak_rollback import flash_rak, verified_package
from run import Device, Failure, ports, preflight, select_ports
from thinknode_rollback import app_slot, esptool, verify_image

R1_ENV = "RAK_3401_public_pilot"
R2_ENV = "ThinkNode_M5_public_pilot"
ADMIN_ENV = "WioTrackerL1Eink_public_pilot"


def wait_for_admin(binding, pid, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        matches = [port for port in ports() if port.vid == 0x2886 and port.pid == pid
                   and port.location == binding.location and port.serial_number == binding.serial_number
                   and not (sys.platform == "darwin" and port.device.startswith("/dev/tty."))]
        if len(matches) == 1:
            return matches[0]
        time.sleep(0.25)
    raise Failure("The pinned e-ink USB endpoint did not enumerate.")


def flash_admin(binding, image, nrfutil, digest):
    verified_package(image, digest)
    port = wait_for_admin(binding, 0x1667, 18)
    with serial.Serial(port.device, 1200, timeout=0.5, exclusive=True):
        time.sleep(0.2)
    port = wait_for_admin(binding, 0x1668, 18)
    command = [sys.executable, str(nrfutil), "dfu", "serial", "--package", str(image),
               "--port", port.device, "--baudrate", "115200", "--singlebank"]
    result = subprocess.run(command, capture_output=True, text=True, timeout=110)
    if result.returncode or "Device programmed." not in result.stdout:
        raise Failure("E-ink application-only DFU did not report successful programming.")
    wait_for_admin(binding, 0x1667, 18)


def flash_r2(port, env, image, digest, tool):
    size = verify_image(image, digest)
    prefix = ("--port", port)
    security = esptool(tool, *prefix, "--no-stub", "get_security_info")
    if (not re.search(r"^Flags: 0x0+ \(0b0\)$", security, re.M)
            or not re.search(r"^Flash_Crypt_Cnt: 0x0+$", security, re.M)):
        raise Failure("ThinkNode security flags do not permit application-only flashing.")
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "partitions.bin"
        esptool(tool, *prefix, "read_flash", "0x8000", "0x1000", path)
        offset, capacity = app_slot(path.read_bytes(), (env / "partitions.bin").read_bytes())
    if size > capacity:
        raise Failure("Pilot image does not fit the ThinkNode application slot.")
    esptool(tool, *prefix, "--baud", "460800", "write_flash", hex(offset), image)
    esptool(tool, *prefix, "verify_flash", hex(offset), image)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--output-config", type=Path, required=True)
    parser.add_argument("--build-dir", type=Path, default=Path(".pio/build"))
    parser.add_argument("--nrfutil", type=Path, required=True)
    parser.add_argument("--esptool", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--isolated-rf", action="store_true", required=True)
    args = parser.parse_args()
    if not re.fullmatch("[0-9a-f]{40}", args.commit) or args.output_config.exists():
        parser.error("Supply a full firmware commit and a fresh output config.")
    images = {
        "R1": args.build_dir / R1_ENV / "firmware.zip",
        "R2": args.build_dir / R2_ENV / "firmware.bin",
        "ADMIN": args.build_dir / ADMIN_ENV / "firmware.zip",
    }
    digests = {role: sha256(image.read_bytes()).hexdigest() for role, image in images.items()}
    for role in ("R1", "ADMIN"):
        verified_package(images[role], digests[role])
    verify_image(images["R2"], digests["R2"])
    config = json.loads(args.config.read_text())
    if not config.get("direct_adverts_only") or not config.get("private_channel_only"):
        raise Failure("Use the private-only, direct-advert bench config.")
    selected = select_ports(config)
    bindings = {port.device: port for port in ports()}
    with ExitStack() as stack:
        devices = {}
        for role, path in selected.items():
            node = Device(role, path)
            stack.callback(node.usb.close)
            node.identify()
            devices[role] = node
        preflight(devices, config)
    if bindings[selected["R1"]].vid != 0x239a or bindings[selected["ADMIN"]].vid != 0x2886:
        raise Failure("Pilot pinning expects the RAK and e-ink USB endpoints.")

    flash_rak(bindings[selected["R1"]], images["R1"], args.nrfutil, digests["R1"])
    print("R1 application programmed.", flush=True)
    flash_r2(selected["R2"], args.build_dir / R2_ENV, images["R2"], digests["R2"], args.esptool)
    print("R2 application programmed and verified.", flush=True)
    flash_admin(bindings[selected["ADMIN"]], images["ADMIN"], args.nrfutil, digests["ADMIN"])
    print("ADMIN application programmed.", flush=True)
    for role, digest in digests.items():
        config["roles"][role].update(firmware_git_sha=args.commit, firmware_sha256=digest)
    fd = os.open(args.output_config, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as output:
        json.dump(config, output, indent=2)
        output.write("\n")


if __name__ == "__main__":
    main()
