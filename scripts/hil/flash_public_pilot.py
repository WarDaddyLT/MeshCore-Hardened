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
from setup_bench import configure_companion, delete_other_channels, observer_secret
from thinknode_rollback import app_slot, esptool, verify_image

R1_ENV = "RAK_3401_public_pilot"
R2_ENV = "ThinkNode_M5_public_pilot"
ADMIN_ENV = "WioTrackerL1Eink_public_pilot"


def wait_for_wio(binding, bootloader, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        # On this board the DFU bootloader keeps the application's VID and PID.
        matches = [port for port in ports() if port.vid == 0x2886 and port.pid == 0x1667
                   and port.location == binding.location and port.serial_number == binding.serial_number
                   and (port.product == "TRACKER L1") == bootloader
                   and not (sys.platform == "darwin" and port.device.startswith("/dev/tty."))]
        if len(matches) == 1:
            return matches[0]
        time.sleep(0.25)
    raise Failure("The pinned Wio USB endpoint did not enumerate.")


def flash_wio(binding, image, nrfutil, digest):
    verified_package(image, digest)
    port = wait_for_wio(binding, bootloader=False, timeout=18)
    with serial.Serial(port.device, 1200, timeout=0.5, exclusive=True):
        time.sleep(0.2)
    for _ in range(2):
        port = wait_for_wio(binding, bootloader=True, timeout=18)
        # The composite USB device enumerates before its DFU serial handler is ready.
        time.sleep(3)
        command = [sys.executable, str(nrfutil), "dfu", "serial", "--package", str(image),
                   "--port", port.device, "--baudrate", "115200", "--singlebank"]
        result = subprocess.run(command, capture_output=True, text=True, timeout=110)
        if result.returncode == 0 and "Device programmed." in result.stdout:
            wait_for_wio(binding, bootloader=False, timeout=18)
            return
    raise Failure("Wio application-only DFU did not acknowledge programming after two attempts.")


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
    address = hex(offset)
    try:
        esptool(tool, *prefix, "verify_flash", address, image)
    except Failure:
        esptool(tool, *prefix, "--baud", "115200", "write_flash", address, image)
        esptool(tool, *prefix, "verify_flash", address, image)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--output-config", type=Path, required=True)
    parser.add_argument("--build-dir", type=Path, default=Path(".pio/build"))
    parser.add_argument("--nrfutil", type=Path, required=True)
    parser.add_argument("--esptool", type=Path, required=True)
    parser.add_argument("--observer", type=Path,
                        help="Restore private settings on the pinned e-ink if DFU changes its MeshCore key.")
    install = parser.add_mutually_exclusive_group()
    install.add_argument("--repeaters-only", action="store_true",
                        help="Keep the already-pinned ADMIN application and install the two repeater images.")
    install.add_argument("--admin-only", action="store_true",
                         help="Keep both pinned repeater images and install only the e-ink application.")
    install.add_argument("--r2-only", action="store_true",
                         help="Keep the RAK and both companions and install only the ThinkNode application.")
    install.add_argument("--actor-image", type=Path,
                         help="Install the named app-only Wio ZIP on the pinned OLED only.")
    parser.add_argument("--actor-sha256", help="Expected digest for --actor-image.")
    parser.add_argument("--commit", required=True)
    parser.add_argument("--isolated-rf", action="store_true", required=True)
    args = parser.parse_args()
    if not re.fullmatch("[0-9a-f]{40}", args.commit) or args.output_config.exists():
        parser.error("Supply a full firmware commit and a fresh output config.")
    if args.actor_image and (not re.fullmatch(r"[0-9a-f]{64}", args.actor_sha256 or "") or not args.observer):
        parser.error("--actor-image requires an expected --actor-sha256 and the private --observer file.")
    if args.actor_sha256 and not args.actor_image:
        parser.error("--actor-sha256 requires --actor-image.")
    images = {}
    if not args.admin_only and not args.actor_image:
        images["R2"] = args.build_dir / R2_ENV / "firmware.bin"
        if not args.r2_only:
            images["R1"] = args.build_dir / R1_ENV / "firmware.zip"
    if args.actor_image:
        images["ACTOR"] = args.actor_image
    elif not args.repeaters_only and not args.r2_only:
        images["ADMIN"] = args.build_dir / ADMIN_ENV / "firmware.zip"
    digests = {role: sha256(image.read_bytes()).hexdigest() for role, image in images.items()}
    if args.actor_image and digests["ACTOR"] != args.actor_sha256:
        raise Failure("The OLED application digest does not match the expected source.")
    for role in ("R1", "ADMIN", "ACTOR"):
        if role in images:
            verified_package(images[role], digests[role])
    if "R2" in images:
        verify_image(images["R2"], digests["R2"])
    config = json.loads(args.config.read_text())
    if not config.get("direct_adverts_only") or not config.get("private_channel_only"):
        raise Failure("Use the private-only, direct-advert bench config.")
    for role in ("R1", "R2", "ADMIN"):
        pinned = config["roles"][role]
        if role not in images and (
                not re.fullmatch(r"[0-9a-f]{40}", pinned.get("firmware_git_sha", ""))
                or not re.fullmatch(r"[0-9a-f]{64}", pinned.get("firmware_sha256", ""))):
            raise Failure(f"Record the pinned {role} pilot image before installing only the selected devices.")
    selected = select_ports(config)
    bindings = {port.device: port for port in ports()}
    with ExitStack() as stack:
        devices = {}
        for role, path in selected.items():
            node = Device(role, path)
            stack.callback(node.usb.close)
            devices[role] = node
        time.sleep(1)
        for node in devices.values():
            node.identify()
        preflight(devices, config)
    if bindings[selected["R1"]].vid != 0x239a or bindings[selected["ADMIN"]].vid != 0x2886:
        raise Failure("Pilot pinning expects the RAK and e-ink USB endpoints.")

    if "R1" in images:
        flash_rak(bindings[selected["R1"]], images["R1"], args.nrfutil, digests["R1"])
        print("R1 application programmed.", flush=True)
    if "R2" in images:
        flash_r2(selected["R2"], args.build_dir / R2_ENV, images["R2"], digests["R2"], args.esptool)
        print("R2 application programmed and verified.", flush=True)
    for role, name in (("ADMIN", "Bench Client A"), ("ACTOR", "Bench Client B")):
        if role not in images:
            continue
        binding = bindings[selected[role]]
        if binding.vid != 0x2886 or binding.pid != 0x1667 or not binding.serial_number:
            raise Failure(f"{role} needs its pinned Seeed Wio USB endpoint.")
        flash_wio(binding, images[role], args.nrfutil, digests[role])
        print(f"{role} application programmed.", flush=True)
        with ExitStack() as stack:
            device = Device(role, select_ports(config)[role])
            stack.callback(device.usb.close)
            time.sleep(1)
            device.identify()
            role_config = config["roles"][role]
            if role == "ACTOR" or device.key != role_config["public_key"].lower():
                if not args.observer or not role_config.get("serial_number"):
                    raise Failure(f"{role} needs its pinned USB serial and private fixture before re-pinning.")
                slot = configure_companion(device, name, observer_secret(args.observer))
                delete_other_channels(device, slot)
                config["bench_channel_slots"][role] = slot
                role_config.update(public_key=device.key, display_name=name)
    for role, digest in digests.items():
        config["roles"][role].update(firmware_git_sha=args.commit, firmware_sha256=digest)
    fd = os.open(args.output_config, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as output:
        json.dump(config, output, indent=2)
        output.write("\n")


if __name__ == "__main__":
    main()
