"""Cross-check the STM32 size profile against RFC 8032 and the full table."""
import ctypes
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest


class Ed25519Test(unittest.TestCase):
    def test_signing(self):
        src = Path(__file__).resolve().parents[1] / "lib/ed25519"
        with tempfile.TemporaryDirectory() as tmp:
            builds = []
            for name in ("full", "small"):
                out = Path(tmp) / (name + ".so")
                flags = ["-DMESHCORE_SMALL_ED25519"] if name == "small" else []
                subprocess.run(["cc", "-shared", "-fPIC", "-O2", *flags, *src.glob("*.c"), "-o", out],
                               check=True)
                lib = ctypes.CDLL(str(out))
                lib.ed25519_create_keypair.restype = lib.ed25519_sign.restype = None
                builds.append(lib)
            for i in range(65):
                seed = hashlib.sha256(bytes([i])).digest() if i else bytes.fromhex(
                    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                msg = bytes(range(i * 3))
                results = []
                for lib in builds:
                    pub, priv, sig = (ctypes.create_string_buffer(n) for n in (32, 64, 64))
                    lib.ed25519_create_keypair(pub, priv, seed)
                    lib.ed25519_sign(sig, msg, ctypes.c_size_t(len(msg)), pub, priv)
                    self.assertEqual(lib.ed25519_verify(sig, msg, ctypes.c_size_t(len(msg)), pub), 1)
                    results.append((pub.raw, sig.raw))
                self.assertEqual(*results)
                if i == 0:
                    self.assertEqual(pub.raw.hex(), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                    self.assertEqual(sig.raw.hex(), "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                                      "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
