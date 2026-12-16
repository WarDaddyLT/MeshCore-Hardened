"""Render Wio Hardened page draw calls from native_hardened after building Wio BLE."""
import os
from pathlib import Path
import re
import struct
import subprocess
import zlib


def capture():
    source = Path(".pio/libdeps/WioTrackerL1_companion_radio_ble/Adafruit GFX Library@1.13.0/glcdfont.c")
    data = source.read_text().split("PROGMEM = {", 1)[1].split("}", 1)[0]
    font = bytes(int(v, 16) for v in re.findall(r"0x[0-9a-fA-F]+", re.sub("//.*", "", data)))
    if len(font) != 256 * 5:
        raise ValueError("Unexpected GFX font")
    output = subprocess.check_output(
        [".pio/build/native_hardened/program", "--gtest_filter=HopTrust.OledFramesFitWioDisplay"],
        env=dict(os.environ, MCH_OLED_CAPTURE="1"), text=True)
    pixels = bytearray(128 * 64)
    for line in output.splitlines():
        if line.startswith("TEXT "):
            _, x, y, label = line.split(" ", 3)
            for i, char in enumerate(label.encode("ascii")):
                for dx in range(5):
                    bits = font[char * 5 + dx]
                    for dy in range(8):
                        if bits & (1 << dy):
                            pixels[128 * (int(y) + dy) + int(x) + i * 6 + dx] = 255
        elif line.startswith("RECT "):
            _, x, y, w, h = line.split()
            for row in range(int(y), int(y) + int(h)):
                start = 128 * row + int(x)
                pixels[start:start + int(w)] = b"\xff" * int(w)
            yield pixels
            pixels = bytearray(128 * 64)


def chunk(tag, data):
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))


def main():
    frames = list(capture())
    if len(frames) != 14:
        raise ValueError("Missing framebuffer captures")
    sheet(frames[:10], "hop-oled.png")
    sheet(frames[10:], "hop-oled-recovery.png")


def sheet(frames, filename):
    raw = bytearray()
    for i in range(0, len(frames), 2):
        for y in range(68):
            row = bytearray([44] * 264)
            if y < 64:
                for j in range(2):
                    start = 2 + j * 132
                    row[start:start + 128] = frames[i+j][128*y:128*(y+1)]
            raw.extend(3 * (b"\x00" + bytes(v for v in row for _ in range(3))))
    header = struct.pack(">IIBBBBB", 792, 102 * len(frames), 8, 0, 0, 0, 0)
    (Path("docs/hardened/_assets") / filename).write_bytes(
        b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


if __name__ == "__main__":
    main()
