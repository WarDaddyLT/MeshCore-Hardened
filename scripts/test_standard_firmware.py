"""Release checks run offline, without a radio or PlatformIO toolchain."""
from pathlib import Path
import runpy
import tempfile
import unittest
from types import SimpleNamespace

import build_repeaters as assets


class Environment(dict):
    def PioPlatform(self):
        return SimpleNamespace(name=self['platform'])

    def Append(self, BUILD_FLAGS):
        self.setdefault('flags', []).extend(BUILD_FLAGS)


class StandardFirmware(unittest.TestCase):
    def flags(self, name, platform):
        env = Environment(PIOENV=name, platform=platform)
        runpy.run_path(str(Path(__file__).with_name('standard_firmware.py')),
                       init_globals={'Import': lambda name: None, 'env': env})
        return env.get('flags', [])

    def test_all_standard_roles_include_hop(self):
        for name in ('Board_companion_radio_ble', 'Board_companion_radio_usb',
                     'Board_Repeater', 'Board_repeater_bridge_espnow', 'Board_room_server'):
            for platform in ('ststm32','nordicnrf52','espressif32','raspberrypi'):
                with self.subTest(name=name, platform=platform):
                    flags = self.flags(name, platform)
                    self.assertIn('-DMESHCORE_AUTH_FLOOD', flags)
                    self.assertIn('-DMESHCORE_HOP', flags)
                    self.assertNotIn('-DFIVE_ISOLATED_USB', flags)

    def test_diagnostics_and_pilots_stay_separate(self):
        for name in (*assets.PILOT_TARGETS, 'WioTrackerL1_hop_bench'):
            self.assertNotIn('-DMESHCORE_HOP', self.flags(name, 'nordicnrf52'))

    def test_old_handler_alone_cannot_pass_release_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / 'firmware.elf'
            image.write_bytes(b'Err - invalid auth command or state')
            with self.assertRaisesRegex(ValueError, 'local-trust'):
                assets.verify_standard_image('Board_Repeater', image)
