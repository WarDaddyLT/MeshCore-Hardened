"""Offline cross-check for the three F1 packages built by build-firmware-assets."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
import json
import struct
import zipfile


TARGETS = {
    "RAK_3401_repeater": ("repeaters", 0x26000, 815104),
    "SenseCap_Solar_repeater": ("repeaters", 0x27000, 811008),
    "WioTrackerL1_companion_radio_ble": ("wio", 0x27000, 708608),
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def verify(directory, name, address, maximum):
    image, = directory.glob(name + "-*.uf2")
    package = image.with_suffix(".zip")
    sums = {}
    for line in (directory / "SHA256SUMS.txt").read_text().splitlines():
        digest, filename = line.split(maxsplit=1)
        require(filename not in sums, f"duplicate checksum for {filename}")
        sums[filename] = digest
    for path in (image, package):
        require(sha256(path.read_bytes()).hexdigest() == sums[path.name], f"checksum mismatch for {path}")
    with zipfile.ZipFile(package) as archive:
        require(archive.testzip() is None, "corrupt DFU archive")
        manifest = json.loads(archive.read("manifest.json"))["manifest"]
        require(set(manifest) == {"application", "dfu_version"}, "unexpected DFU components")
        binary = archive.read(manifest["application"]["bin_file"])
    raw = image.read_bytes()
    require(0 < len(binary) <= maximum and len(raw) % 512 == 0, "invalid image size")
    payload = bytearray()
    for pos in range(0, len(raw), 512):
        block = raw[pos:pos + 512]
        first, second, flags, addr, size, index, total, family = struct.unpack_from("<8I", block)
        require((first, second, flags, family) == (0x0A324655, 0x9E5D5157, 0x2000, 0xADA52840),
                f"{image.name} invalid UF2 signature, flags or device family")
        require(block[-4:] == bytes.fromhex("306fb10a") and index == pos // 512 and total == len(raw) // 512,
                "invalid UF2 block sequence")
        require(addr == address + len(payload) and 0 < size <= 476, "invalid UF2 address or block size")
        payload.extend(block[32:32 + size])
    require(len(payload) <= maximum and payload[:len(binary)] == binary
            and all(b == 255 for b in payload[len(binary):]), "UF2 differs from DFU")
    return {"target": name, "app_bytes": len(binary), "app_free": maximum - len(binary),
            "uf2_sha256": sums[image.name], "zip_sha256": sums[package.name],
            "application_sha256": sha256(binary).hexdigest()}


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    print(json.dumps([verify(args.directory / role, name, base, size)
                      for name, (role, base, size) in TARGETS.items()], indent=2))
