from hashlib import sha256
import json
import stat
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import xml.etree.ElementTree as ET
from zipfile import ZipFile

from rak_rollback import identify_repeater_after_boot, verified_package, wait_for_application
from thinknode_rollback import app_slot
from run import RAW_RX, ROLES, Skip, decode_advert, decode_public_text, find_unacknowledged_deny, pin_keys, write_report
from run import CONTACT_INFO, CONTACT_MESSAGE, CONTACT_MESSAGE_V3, Device, Failure, decode_cli_reply, find_unacknowledged_rule
from run import test_manual_onboarding as run_manual_onboarding, test_remote_acl as run_remote_acl
from run import test_peer_onboarding as run_peer_onboarding
from run import confirm_sync_command, test_sync_fresh as run_sync_fresh
from run import run_direct_actor, sample_direct_actor, SEND_SELF_ADVERT, run_local_policy, read_pinned_repeater, run_private_modes, run_reboot, sample_private_mode
from run import decode_quiet_receipt, quiet_criteria, quiet_fixture, quiet_summary, validate_quiet_baseline, run_scenarios, pairs, test_shared_rule_recovery as run_shared_rule_recovery

from setup_bench import observer_secret


class ObserverSettingsTest(unittest.TestCase):
    def test_secret_is_private_and_reused(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "observer.txt"
            first = observer_secret(path)
            self.assertEqual(len(first), 16)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(observer_secret(path), first)
            path.chmod(0o644)
            with self.assertRaisesRegex(Failure, "private file"):
                observer_secret(path)


class DirectExchangeTest(unittest.TestCase):
    def exchange(self, reply, followup=None):
        import admin_clock
        client, relay = Mock(s="C", tx=[], lines=[]), Mock(s="B", tx=[], lines=[])
        client.app, relay.app = [], []
        now = [0.0]

        def send(*args):
            client.tx.append(bytes([7 << 2 | 2]))
            return bytes([6, 0])

        def tick(seconds):
            now[0] += seconds

        def respond(*args):
            if relay.send.call_count == 1:
                relay.tx.append(bytes([reply]))

        def delayed(*args):
            if followup is not None and client.send.called and now[0] >= 3 and relay.send.call_count == 1:
                client.tx.append(bytes([followup]))

        relay.send.side_effect = respond
        client.pump.side_effect = delayed
        count = 1 if followup is None else 2
        before = {s: {"tx": 0, "rx": 0} for s in ("C", "B")}
        after = {"C": {"tx": count, "rx": 1}, "B": {"tx": 1, "rx": count}}
        with patch.object(admin_clock, "request", side_effect=send), \
                patch.object(admin_clock, "radio_counters", side_effect=[before, after]), \
                patch.object(admin_clock.time, "sleep", side_effect=tick), \
                patch.object(admin_clock.time, "monotonic", side_effect=lambda: now[0]):
            return admin_clock.exchange(client, relay, bytes([26]))

    def test_direct_reply_finishes_without_extra_frame(self):
        self.assertEqual(self.exchange(1 << 2 | 2)["tx"], {"C": 1, "B": 1})

    def test_flood_reply_waits_for_one_direct_path(self):
        self.assertEqual(self.exchange(1 << 2 | 1, 8 << 2 | 2)["tx"], {"C": 2, "B": 1})

    def test_missing_or_unexpected_reciprocal_path_fails(self):
        for frame in (None, 8 << 2 | 1, 2 << 2 | 2):
            with self.assertRaises(RuntimeError):
                self.exchange(1 << 2 | 1, frame)


class AdvertPolicyTest(unittest.TestCase):
    def test_direct_only_fixture_skips_flood_advert_suite_before_running(self):
        report = {"cases": [], "samples": [], "temporary_rules": {}, "cleanup": {}}
        run_scenarios({}, report, ("actor",), direct_adverts_only=True)
        self.assertEqual(report["cases"][0]["status"], "SKIP")
        self.assertIn("direct adverts only", report["cases"][0]["reason"])
        self.assertEqual(report["samples"], [])


    def test_private_only_fixture_skips_public_filter_suite(self):
        report = {"cases": [], "samples": [], "temporary_rules": {}, "cleanup": {}}
        run_scenarios({}, report, ("filtering",), private_channel_only=True)
        self.assertEqual(report["cases"][0]["status"], "SKIP")
        self.assertIn("private channels only", report["cases"][0]["reason"])
        self.assertEqual(report["samples"], [])


class SerialDisconnectTest(unittest.TestCase):
    @patch("run.time.monotonic", side_effect=[0, 0, 5])
    def test_slow_rule_commit_waits_for_reply_without_retrying_write(self, clock):
        device = SimpleNamespace(name="R1", usb=Mock())
        device.usb.readline.side_effect = [b"", b"  -> OK\r\n"]
        self.assertEqual(Device.cli(device, "rules delete " + "1" * 32), "OK")
        device.usb.write.assert_called_once()


    def test_cli_normalizes_posix_input_flush_failure(self):
        try:
            import termios
        except ImportError:
            self.skipTest("POSIX serial transport only")
        from serial import SerialException

        device = SimpleNamespace(name="R1", usb=Mock())
        device.usb.reset_input_buffer.side_effect = termios.error(6, "Device not configured")
        with self.assertRaisesRegex(SerialException, "R1 USB input became unavailable"):
            Device.cli(device, "rules status")
        device.usb.write.assert_not_called()


class ThinkNodeRollbackLayoutTest(unittest.TestCase):
    def test_slot_requires_a_matching_build_table_and_pinned_app0_layout(self):
        entry = bytes.fromhex("aa5000100000010000001400") + b"app0" + bytes(16)
        expected = entry.ljust(0xc00, b"\xff")
        installed = expected.ljust(0x1000, b"\xff")
        self.assertEqual(app_slot(installed, expected), (0x10000, 0x140000))
        with self.assertRaisesRegex(Failure, "differs"):
            app_slot(installed, b"X" + expected[1:])
        other = expected.replace(b"app0", b"app1", 1)
        with self.assertRaisesRegex(Failure, "app0"):
            app_slot(other.ljust(0x1000, b"\xff"), other)


class RakRollbackPackageTest(unittest.TestCase):
    def test_application_identity_retries_stale_startup_reply(self):
        device = Mock()
        device.cli.return_value = "> repeater"
        device.identify.side_effect = [ValueError("startup response"), None]
        with patch("rak_rollback.time.sleep"):
            identify_repeater_after_boot(device, baseline=True)
        self.assertEqual(device.identify.call_count, 2)

    def test_application_wait_retries_boot_timeouts(self):
        device = Mock()
        device.cli.side_effect = [Failure("booting"), "> repeater"]
        with patch("rak_rollback.time.sleep"):
            wait_for_application(device)
        self.assertEqual(device.cli.call_count, 2)

    def test_only_an_application_package_with_the_expected_hash_is_accepted(self):
        with tempfile.TemporaryDirectory() as folder:
            image = Path(folder) / "firmware.zip"
            manifest = {"application": {}, "dfu_version": 0.5}
            with ZipFile(image, "w") as archive:
                archive.writestr("manifest.json", json.dumps({"manifest": manifest}))
            digest = sha256(image.read_bytes()).hexdigest()
            self.assertEqual(verified_package(image, digest), digest)
            with self.assertRaisesRegex(Failure, "expected SHA-256"):
                verified_package(image, "0" * 64)
            with ZipFile(image, "w") as archive:
                archive.writestr("manifest.json", json.dumps({"manifest": {**manifest, "bootloader": {}}}))
            with self.assertRaisesRegex(Failure, "application-only"):
                verified_package(image, sha256(image.read_bytes()).hexdigest())


class PrivateModeSuiteTest(unittest.TestCase):
    def test_counter_reconnect_rejects_a_different_identity_before_retrying(self):
        from serial import SerialException

        device = SimpleNamespace(name="R1", key="new", usb=Mock(), identify=Mock())
        read = Mock(side_effect=SerialException("USB disconnected"))
        config = {"roles": {"R1": {"public_key": "original"}}}
        with patch("run.reopen_repeater") as reopen:
            with self.assertRaisesRegex(Failure, "pinned identity"):
                read_pinned_repeater(device, config, {}, read)
        reopen.assert_called_once_with(device, config)
        read.assert_called_once_with(device)

    def test_cleanup_preserves_the_original_sample_failure(self):
        devices = {role: Mock() for role in ROLES}
        normal = "subnet=bench-policy local=normal effective=normal"
        for role in ("R1", "R2"):
            devices[role].cli.side_effect = [normal, "> 0", "> 0", Failure("USB cleanup")]
        report = {"cleanup": {}}
        config = {"bench_channel_slots": {"ACTOR": 2}}
        with patch("run.quiet_fixture"), patch("run.sample_private_mode", side_effect=Failure("rebooted")):
            with self.assertRaisesRegex(Failure, "rebooted"):
                run_private_modes(devices, report, config)
        self.assertEqual(set(report["cleanup"]), {"R1", "R2"})
        self.assertEqual(devices["R1"].cli.call_count, 4)

    def test_held_repeater_requires_receipt_without_forwarding(self):
        devices = {role: Mock() for role in ROLES}
        before = {"flood_rx": 0, "flood_tx": 0, "group_text_admitted_ms": 0, "identity": 0, "locked": 0}
        forwarded = {**before, "flood_rx": 1, "flood_tx": 1, "group_text_admitted_ms": 700}
        with patch("run.private_group_counters", side_effect=[before, before, forwarded, before]), \
                patch("run.time.sleep"):
            with self.assertRaisesRegex(Failure, "R2 did not record"):
                sample_private_mode(devices, 2, "normal", {"samples": []}, held_repeater="R2")

    def test_multiple_receptions_can_record_one_or_more_policy_drops(self):
        devices = {role: Mock() for role in ROLES}
        before = {"flood_rx": 0, "flood_tx": 0, "group_text_admitted_ms": 0, "identity": 0}
        after = {**before, "flood_rx": 2, "identity": 1}
        repeated = {**after, "identity": 2}
        with patch("run.private_group_counters", side_effect=[before, before, after, repeated]), \
                patch("run.time.sleep"):
            sample_private_mode(devices, 2, "protected", {"samples": []})

    def test_zero_transmits_without_a_drop_cannot_prove_containment(self):
        devices = {role: Mock() for role in ROLES}
        before = {"flood_rx": 0, "flood_tx": 0, "group_text_admitted_ms": 0, "identity": 0}
        after = {**before, "flood_rx": 1}
        report = {"samples": []}
        with patch("run.private_group_counters", side_effect=[before, before, after, after]), \
                patch("run.time.sleep"):
            with self.assertRaisesRegex(Failure, "expected private group forwarding outcome in protected"):
                sample_private_mode(devices, 2, "protected", report)
        self.assertEqual(report["samples"][0]["deltas"]["R1"]["flood_rx"], 1)


class LocalPolicyTest(unittest.TestCase):
    class Board:
        def __init__(self, number):
            self.key = str(number) * 64
            self.name = f"R{number}"
            self.rule = str(number) * 32
            self.active = False
            self.rev = 7
            self.subnet = "none"

        def cli(self, command):
            if command == "rules subnet mode":
                return f"subnet={self.subnet} local=normal effective=normal"
            if command in ("get advert.interval", "get flood.advert.interval"):
                return "> 0"
            if command == "rules status":
                return f"rev={self.rev} capacity=24"
            if command == "rules device client " + "a" * 64:
                return "trust=denied" if self.active else "trust=unknown"
            if command == "rules add deny client " + "a" * 64 + " local":
                self.active = True
                self.rev += 1
                return "OK " + self.rule
            if command == "rules list 0" and self.active:
                return f"next=1 {self.rule} deny client {'a' * 64} local"
            if command in ("rules list 0", "rules list 1"):
                return "End"
            if command == "rules delete " + self.rule:
                self.active = False
                self.rev += 1
                return "OK"
            raise AssertionError(command)

    def setUp(self):
        self.devices = {"R1": self.Board(1), "R2": self.Board(2), "ACTOR": SimpleNamespace(key="a" * 64)}
        self.report = {"samples": [], "temporary_rules": {}, "cleanup": {}}

    @patch("run.run_reboot")
    def test_reads_both_independent_ids_and_cleans_up(self, reboot):
        run_local_policy(self.devices, self.report, {})
        reboot.assert_called_once()
        self.assertEqual([row["rule_id"] for row in self.report["samples"]], ["1"*32, "2"*32]*2)
        self.assertEqual(self.report["cleanup"], {"R1": "removed", "R2": "removed"})

    @patch("run.run_reboot")
    def test_readback_failure_still_cleans_up(self, reboot):
        reboot.side_effect = lambda *_: setattr(self.devices["R2"], "active", False)
        with self.assertRaisesRegex(Failure, "R2 could not confirm"):
            run_local_policy(self.devices, self.report, {})
        self.assertEqual(self.report["cleanup"], {"R1": "removed", "R2": "removed"})

    @patch("run.run_reboot")
    def test_changed_device_never_gets_cleanup_write(self, reboot):
        reboot.side_effect = lambda *_: setattr(self.devices["R2"], "key", "c" * 64)
        with self.assertRaisesRegex(Failure, "could not be confirmed removed"):
            run_local_policy(self.devices, self.report, {})
        self.assertTrue(self.devices["R2"].active)
        self.assertFalse(self.devices["R1"].active)

    def test_subnet_refused_before_any_changes(self):
        self.devices["R2"].subnet = "lab"
        with self.assertRaises(Skip):
            run_local_policy(self.devices, self.report, {})
        self.assertEqual(self.devices["R1"].rev, 7)


    @patch("run.quiet_fixture")
    @patch("run.sample_private_mode")
    @patch("run.sample_direct_actor")
    def test_direct_and_private_controls_are_separate(self, sample, private, fixture):
        self.devices["ADMIN"] = Mock()
        config = {"bench_channel_slots": {"ADMIN": 2}}
        run_direct_actor(self.devices, self.report, config)
        self.assertEqual([call.args[2] for call in sample.call_args_list], ["before", "denied", "restored"])
        private.assert_called_once()
        self.assertEqual(private.call_args.kwargs["sender"], "ADMIN")
        self.assertEqual(private.call_args.args[1], 2)
        self.assertEqual(self.report["cleanup"], {"R1": "removed", "R2": "removed"})


class DirectActorTest(unittest.TestCase):
    @patch("run.time.sleep")
    def test_requires_fresh_verification_and_both_receivers(self, sleep):
        for changed in ({}, {"direct_rx": 0}, {"flood_tx": 1}, {"identity": 0}, {"attempts": 0},
                        {"invalid": 1}, {"uptime": 1}):
            with self.subTest(changed=changed):
                devices = {role: Mock() for role in ROLES}

                def replies(direct_rx=1, flood_tx=0, identity=1, attempts=1, invalid=0, uptime=20):
                    return [json.dumps(dict(direct_rx=direct_rx, direct_tx=0, flood_rx=0, flood_tx=flood_tx)),
                            f"identity={identity}", f"attempts={attempts}", f"invalid-advert={invalid}",
                            json.dumps(dict(uptime_secs=uptime))]

                start = replies(direct_rx=0, identity=0, attempts=0, uptime=12)
                devices["R1"].cli.side_effect = start + replies()
                devices["R2"].cli.side_effect = start + replies(**changed)
                if changed:
                    with self.assertRaisesRegex(Failure, "R2 lacks"):
                        sample_direct_actor(devices, {"samples": []}, "denied")
                else:
                    sample_direct_actor(devices, {"samples": []}, "denied")
                devices["ACTOR"].request.assert_called_once_with(bytes((SEND_SELF_ADVERT, 0)), 0)


class RebootSuiteTest(unittest.TestCase):
    def setUp(self):
        self.devices = {role: Mock(details={"path_hash_bytes": 2}, key=f"{i + 1:064x}")
                        for i, role in enumerate(ROLES)}
        for role, device in self.devices.items():
            device.name = role
        self.config = {"roles": {role: {"public_key": device.key} for role, device in self.devices.items()}}
        self.state = {"get advert.interval": "0", "get flood.advert.interval": "0"}

    def test_enabled_periodic_advert_skips_before_rebooting_either_device(self):
        with patch("run.saved_repeater_state",
                   side_effect=[self.state, {**self.state, "get flood.advert.interval": "47"}]):
            with self.assertRaisesRegex(Skip, "Disable periodic adverts"):
                run_reboot(self.devices, {}, self.config)
        for role in ("R1", "R2"):
            self.devices[role].usb.write.assert_not_called()

    def test_unchanged_uptime_fails_even_with_matching_settings(self):
        self.devices["R1"].cli.return_value = '{"uptime_secs": 105}'
        with patch("run.saved_repeater_state", return_value=self.state), patch("run.time.sleep"), \
                patch("run.reopen_repeater", return_value=107):
            with self.assertRaisesRegex(Failure, "uptime did not reset"):
                run_reboot(self.devices, {}, self.config)
        self.devices["R1"].usb.write.assert_called_once_with(b"reboot\r")
        self.devices["R2"].usb.write.assert_not_called()


class FreshSyncFixtureTest(unittest.TestCase):
    def test_prepared_peer_prevents_changes_to_either_repeater(self):
        devices = {role: Mock(details={"path_hash_bytes": 2}, name=role) for role in ROLES}
        for role in ("R1", "R2"):
            devices[role].name = role
        devices["R1"].cli.side_effect = ["onboarding=unmanaged transit=available", "key=off", "effective=normal"]
        devices["R2"].cli.side_effect = ["onboarding=unmanaged transit=available", "key=set", "effective=normal"]

        with self.assertRaisesRegex(Skip, "R2 needs an unmanaged Normal fixture"):
            run_sync_fresh(devices, {})

        expected = [("rules onboarding",), ("rules sync status",), ("rules subnet mode",)]
        for role in ("R1", "R2"):
            self.assertEqual([call.args for call in devices[role].cli.call_args_list], expected)

    def test_rejected_key_does_not_appear_in_failure_report(self):
        device = SimpleNamespace(name="R1", cli=Mock(return_value="Err"))
        secret = "a" * 32
        with self.assertRaises(Failure) as result:
            confirm_sync_command(device, f"rules sync.key {secret}", "private sync key installation")
        self.assertNotIn(secret, str(result.exception))


class QuietDeliveryTest(unittest.TestCase):
    def test_receipt_matches_stock_channel_frame_and_ignores_other_messages(self):
        timestamp = 1795000020
        text = b"HIL quiet 82fa0a29"
        data = bytes((2, 0x42, 0)) + timestamp.to_bytes(4, "little") + b"Bench: " + text
        self.assertEqual(decode_quiet_receipt(bytes((8,)) + data, 2, text, timestamp), 2)
        self.assertEqual(decode_quiet_receipt(bytes((17, 0, 0, 0)) + data, 2, text, timestamp), 2)
        self.assertIsNone(decode_quiet_receipt(bytes((17, 0)) + data, 2, text, timestamp))
        self.assertIsNone(decode_quiet_receipt(bytes((8,)) + data, 1, text, timestamp))
        self.assertIsNone(decode_quiet_receipt(bytes((8,)) + data, 2, text, timestamp + 1))
        self.assertIsNone(decode_quiet_receipt(bytes((8,)) + data, 2, b"unrelated", timestamp))

    def test_private_fixture_checks_different_slots_and_matching_scope(self):
        scope = "hardened"
        scope_record = bytes((28,)) + scope.encode().ljust(31, b"\0") + sha256(b"#hardened").digest()[:16]
        private = bytes(range(16))

        def companion(slot, key):
            records = {bytes((31, slot)): bytes((18, slot)) + b"Bench Private".ljust(32, b"\0") + key,
                       bytes((64,)): scope_record}
            return SimpleNamespace(details={"channel_slots": 40, "path_hash_bytes": 2}, request=lambda command, _: records[command])

        readback = {"region list allowed": scope, "region get *": "*", "get repeat": "> on"}
        repeater = SimpleNamespace(cli=readback.__getitem__, details={"path_hash_bytes": 2})
        config = {"bench_scope": scope, "bench_channel_slots": {"ADMIN": 1, "ACTOR": 2},
                  "roles": {role: {"firmware_sha256": "a" * 64, "firmware_git_sha": "b" * 40}
                            for role in ("R1", "R2")}}
        devices = {"R1": repeater, "R2": repeater, "ADMIN": companion(1, private), "ACTOR": companion(2, private)}
        fixture = quiet_fixture(devices, config)
        baseline = {"status": "PASS", "operation": "quiet", "repeater_profile": "savemeshcore",
                    "samples": [{"delivered": True, "latency_s": 1}] * 20}
        with self.assertRaisesRegex(Skip, "same private channel"):
            validate_quiet_baseline(baseline, {"quiet_fixture": fixture})
        devices["ACTOR"] = companion(2, b"a" * 16)
        with self.assertRaisesRegex(Skip, "same private test channel"):
            quiet_fixture(devices, config)

    def test_quiet_thresholds_keep_missed_sends_in_the_denominator(self):
        def results(good, seconds):
            return quiet_summary([{"delivered": trial < good, "latency_s": seconds}
                                  for trial in range(20)])

        baseline = results(20, 5)
        acceptable = quiet_criteria(results(19, 7), baseline)
        self.assertEqual(acceptable, {"p95_limit_s": 7, "delivery_pass": True, "latency_pass": True})
        self.assertFalse(quiet_criteria(results(18, 5), baseline)["delivery_pass"])
        self.assertFalse(quiet_criteria(results(20, 7.1), baseline)["latency_pass"])
        self.assertEqual(quiet_criteria(results(20, 12), results(20, 10))["p95_limit_s"], 12)


class RepeaterPreflightTest(unittest.TestCase):
    def repeater(self, policy):
        response = {"get role": "> repeater", "get public.key": "> " + "ab" * 32,
                    "get radio": "> 869.525, 250, 10, 5", "get path.hash.mode": "> 1", "board": "RAK3401",
                    "ver": "test", "rules status": policy, "filter": "> 1byte off, data on, public off"}
        return SimpleNamespace(name="R1", cli=response.__getitem__)

    def test_baseline_exposes_inherited_filters(self):
        repeater = self.repeater("Unknown command")
        Device.identify(repeater, baseline=True)
        self.assertEqual(repeater.details["filters"], {"1byte": "off", "data": "on", "public": "off"})
        self.assertEqual(repeater.details["radio"], [869525, 250000, 10, 5])
        with self.assertRaisesRegex(Skip, "Hardened rule store"):
            Device.identify(repeater)

    def test_hardened_requires_its_own_profile(self):
        repeater = self.repeater("rev=8 mode=normal")
        with self.assertRaisesRegex(Skip, "baseline CLI"):
            Device.identify(repeater, baseline=True)
        Device.identify(repeater)
        self.assertEqual(repeater.details["policy"], {"rev": "8", "mode": "normal"})


class ManualOnboardingTest(unittest.TestCase):
    def test_hold_probe_precedes_review_and_commit(self):
        token = "0000000702"
        pending = "subnet=bench onboarding=pending source=manual transit=held"
        active = "subnet=bench onboarding=active source=manual transit=available"

        class Joining:
            state = pending
            revision = 7

            def cli(self, command):
                if command == f"rules onboarding commit {token}":
                    self.state = active
                    self.revision = 8
                    return "OK - committed rev=8 transit=available"
                return {
                    "rules onboarding": self.state,
                    "rules status": f"rev={self.revision}",
                    "rules onboarding review": f"review={token} subnet=bench mode=normal filters=0/1/0 repeat=on",
                }[command]

        joining = Joining()
        devices = {"R1": SimpleNamespace(cli=lambda command: active), "R2": joining}
        report = {"samples": [], "cleanup": {}}
        observed = []

        def observe(devices, sender, observer, forward, report, held_repeater=None):
            observed.append((joining.state, forward, held_repeater))

        with patch("run.sample", side_effect=observe):
            run_manual_onboarding(devices, report)
        self.assertEqual(observed, [(pending, True, "R2"), (active, True, None)])
        self.assertEqual(report["samples"][0]["revision_after"], "8")

    def test_no_probe_or_write_if_already_active(self):
        active = "subnet=bench onboarding=active source=manual transit=available"
        devices = {role: SimpleNamespace(cli=lambda command: active) for role in ("R1", "R2")}
        with patch("run.sample") as sample, self.assertRaisesRegex(Skip, "set up R2"):
            run_manual_onboarding(devices, {})
        sample.assert_not_called()


class PeerOnboardingTest(unittest.TestCase):
    def test_snapshot_is_staged_with_matching_policy_before_activation(self):
        provider_key, joining_key = "11" * 32, "22" * 32
        mode = "subnet=bench mode=normal rev=0000000000000007 local=normal effective=normal"
        fetch = f"rules onboarding peer fetch {provider_key}"

        def provider_cli(command):
            return {
                "rules onboarding": "subnet=bench onboarding=active source=manual transit=available",
                f"rules peer status subnet {joining_key}": "peer=authenticated",
                f"rules authority {provider_key}": "subnet=allowed",
                "rules subnet mode": mode,
            }[command]

        def joining_cli(command):
            if command == fetch:
                requests.append(command)
                return "OK - policy snapshot request queued"
            if command == "rules onboarding":
                source = "peer" if requests else "manual"
                return f"subnet=bench onboarding=pending source={source} transit=held"
            if command == "rules onboarding peer":
                return next(transfer)
            return {
                f"rules peer status subnet {provider_key}": "peer=authenticated",
                f"rules authority {provider_key}": "subnet=allowed",
                "rules subnet mode": mode,
            }[command]

        requests = []
        transfer = iter(("peer=idle received=0 transit=held", "peer=pending received=0 transit=held",
                         "peer=staged received=150 transit=held"))
        devices = {"R1": SimpleNamespace(key=provider_key, cli=provider_cli),
                   "R2": SimpleNamespace(key=joining_key, cli=joining_cli)}
        report = {"samples": [], "cleanup": {}}
        with patch("run.activate_onboarding") as activate, patch("run.time.sleep"):
            run_peer_onboarding(devices, report)
        self.assertEqual(requests, [fetch])
        activate.assert_called_once_with(devices, report,
                                        {"subnet": "bench", "onboarding": "pending",
                                         "source": "peer", "transit": "held"})
        self.assertEqual(report["samples"][0]["received"], 150)


class AdvertTest(unittest.TestCase):
    def test_same_advert_across_paths(self):
        key = bytes(range(32))
        stamp = 1795000020
        payload = key + stamp.to_bytes(4, "little") + bytes(64) + b"\x81test"
        direct = decode_advert(bytes((RAW_RX, 0, 0, 0x11, 0)) + payload, key)
        routed = decode_advert(bytes((RAW_RX, 0, 0, 0x10, 1, 2, 3, 4, 0x41, 0xab, 0xcd)) + payload,
                               key)
        self.assertEqual(direct["path"], [])
        self.assertEqual(routed["path"], ["abcd"])
        self.assertEqual(routed["stamp"], stamp)
        self.assertEqual(direct["advert"], routed["advert"])

    def test_rejects_unrelated_and_incomplete_events(self):
        prefix = bytes((RAW_RX, 0, 0, 0x11, 0))
        key = bytes(range(32))
        self.assertIsNone(decode_advert(prefix + key, key))
        self.assertIsNone(decode_advert(prefix + bytes(101), key))
        self.assertIsNone(decode_advert(bytes((RAW_RX, 0, 0)), key))


class CleanupTest(unittest.TestCase):
    def test_lost_acknowledgment_without_commit(self):
        class Device:
            def cli(self, command):
                return "rev=4 capacity=24"

        self.assertIsNone(find_unacknowledged_deny(Device(), "12" * 32, 4))

    def test_lost_acknowledgment_with_exact_local_rule(self):
        key = "12" * 32
        rule_id = "34" * 16

        class Device:
            def cli(self, command):
                return {
                    "rules status": "rev=5 capacity=24",
                    "rules list 0": f"next=1 {rule_id} deny client {key} local",
                    "rules list 1": "End",
                }[command]

        self.assertEqual(find_unacknowledged_deny(Device(), key, 4), rule_id)

    def test_lost_acknowledgment_recovers_only_the_expected_scope(self):
        key = "12" * 32
        rule_id = "34" * 16

        class Device:
            name = "R1"

            def cli(self, command):
                return {
                    "rules status": "rev=5 capacity=24",
                    "rules list 0": f"next=1 {rule_id} deny client {key} global:bench",
                    "rules list 1": "End",
                }[command]

        self.assertEqual(find_unacknowledged_rule(Device(), "deny", key, 4, "global:bench"), rule_id)
        with self.assertRaisesRegex(Failure, "could not confirm"):
            find_unacknowledged_deny(Device(), key, 4)


class SharedRuleTest(unittest.TestCase):
    def test_deletion_waits_for_reconnection_and_restores_forwarding(self):
        rule_id = "ab" * 16
        state = {"R1": False, "R2": False, "R1_session": True, "R2_session": True}

        class Repeater:
            def __init__(self, name, key):
                self.name, self.key = name, key

            def cli(self, command):
                if command == "rules sync status":
                    return "domain=bench"
                if command.startswith("rules authority "):
                    return "global=allowed"
                if command.startswith("rules peer status domain "):
                    return "peer=authenticated" if state[self.name + "_session"] else "peer=offline"
                if command.startswith("rules device client "):
                    return "trust=denied" if state[self.name] else "trust=unknown"
                if command == "rules status":
                    return "rev=1"
                if command.startswith("rules add deny client "):
                    state["R1"] = state["R2"] = True
                    return f"OK {rule_id}"
                if command == f"rules show {rule_id}":
                    return rule_id if state[self.name] else "Err - no active rule"
                if command.startswith("rules peer disconnect domain "):
                    state[self.name + "_session"] = False
                    return "OK"
                if command == f"rules delete {rule_id}":
                    if state["R1_session"] or state["R2_session"]:
                        raise AssertionError("deny deleted before the domain session went offline")
                    state["R1"] = False
                    return "OK"
                if command.startswith("rules peer connect domain "):
                    state["R1_session"] = state["R2_session"] = True
                    state["R2"] = state["R1"]
                    return "OK"
                raise AssertionError(command)

        def wait(device, command, expected):
            self.assertEqual(pairs(device.cli(command)), expected)

        devices = {"R1": Repeater("R1", "11" * 32), "R2": Repeater("R2", "22" * 32),
                   "ACTOR": SimpleNamespace(key="33" * 32)}
        report = {"samples": [], "cleanup": {}, "temporary_rules": {}}
        with patch("run.wait_for_policy", side_effect=wait), patch("run.sample") as sample:
            run_shared_rule_recovery(devices, report)
        self.assertEqual([call.args[3] for call in sample.call_args_list], [False, True])
        self.assertEqual(report["cleanup"], {"shared deny": "removed"})
        self.assertEqual(report["temporary_rules"], {"shared deny": rule_id})


class FilterEvidenceTest(unittest.TestCase):
    def test_public_text_payload_fingerprint_survives_forwarding(self):
        payload = bytes((0x11, 0x1f, 0x34)) + bytes(16)
        direct = decode_public_text(bytes((RAW_RX, 0, 0, 0x15, 0)) + payload)
        relayed = decode_public_text(bytes((RAW_RX, 0, 0, 0x15, 0x41, 0xab, 0xcd)) + payload)
        self.assertEqual(direct[0], relayed[0])
        self.assertEqual(direct[1], [])
        self.assertEqual(relayed[1], ["abcd"])
        self.assertIsNone(decode_public_text(bytes((RAW_RX, 0, 0, 0x15, 0)) + payload[:-1]))


class RemoteAclTest(unittest.TestCase):
    def test_decodes_only_cli_replies_from_the_expected_contact(self):
        key = bytes(range(32))
        payload = key[:6] + bytes((0xff, 1)) + bytes(4) + b"OK"
        self.assertEqual(decode_cli_reply(bytes((CONTACT_MESSAGE,)) + payload, key), "OK")
        v3 = bytes((CONTACT_MESSAGE_V3, 0, 0, 0)) + payload
        self.assertEqual(decode_cli_reply(v3, key), "OK")
        self.assertIsNone(decode_cli_reply(v3[:-2], key))
        self.assertIsNone(decode_cli_reply(v3, bytes(32)))
        self.assertIsNone(decode_cli_reply(v3[:11] + bytes(1) + v3[12:], key))

    def test_requires_explicit_denial_on_both_repeaters(self):
        class Companion:
            test_only_inbox = True

            def __init__(self, name, denial):
                self.name = name
                self.denial = denial

            def request(self, payload, expected):
                if expected != CONTACT_INFO:
                    raise AssertionError("expected contact lookup")
                return bytes((CONTACT_INFO,)) + payload[1:]

            def repeater_reply(self, repeater, command):
                if command == b"rules status":
                    return "rev=7 mode=normal"
                if command != b"rules mode normal":
                    raise AssertionError("unexpected remote command")
                return self.denial

        devices = {"ADMIN": Companion("ADMIN", "OK"),
                   "ACTOR": Companion("ACTOR", "Err - write permission required")}
        for index, role in enumerate(("R1", "R2"), 1):
            devices[role] = SimpleNamespace(key=f"{index:064x}", cli=lambda command: "rev=7 mode=normal")
        report = {"samples": []}
        run_remote_acl(devices, report)
        self.assertEqual([sample["repeater"] for sample in report["samples"]], ["R1", "R2"])
        devices["ACTOR"].denial = "OK"
        with self.assertRaisesRegex(Failure, "explicitly deny"):
            run_remote_acl(devices, {"samples": []})


class ReportTest(unittest.TestCase):
    def test_missing_fixture_reports_each_case_and_never_opens_usb(self):
        import run
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "missing"
            args = ["run.py", "--all", "--config", str(path / "missing.json"), "--report", str(path)]
            with patch("sys.argv", args), patch("run.Device") as device:
                self.assertEqual(run.main(), 2)
                device.assert_not_called()
            report = json.loads(path.with_suffix(".json").read_text())
            cases = report["cases"]
            self.assertEqual(len(cases), len(run.SCENARIOS) + len(run.REMAINING))
            names = {case["name"] for case in cases}
            self.assertTrue({"actor", "local-policy", "direct-actor", "quiet", "notice-private"} <= names)
            self.assertFalse({"sync", "shared"} & names)
            self.assertTrue(all(case["status"] == "SKIP" and case["reason"] for case in cases))
            self.assertEqual(int(ET.parse(path.with_suffix(".xml")).getroot().get("skipped")), len(cases))


    def test_keeps_individual_pass_fail_and_skip_results(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bench"
            report = {"status": "FAIL", "reason": "see cases", "run_id": "test", "started": "test",
                      "operation": "all", "devices": {}, "samples": [], "cleanup": {},
                      "cases": [{"name": "actor", "status": "PASS", "reason": "verified"},
                                {"name": "filtering", "status": "FAIL", "reason": "no path"},
                                {"name": "sync", "status": "SKIP", "reason": "bench not ready"}]}
            write_report(path, report)
            suite = ET.parse(path.with_suffix(".xml")).getroot()
            self.assertEqual(suite.attrib["tests"], "3")
            self.assertEqual(suite.attrib["failures"], "1")
            self.assertEqual(suite.attrib["skipped"], "1")
            self.assertIsNotNone(suite.find("testcase[@name='filtering']/failure"))
            self.assertIsNotNone(suite.find("testcase[@name='sync']/skipped"))


class PinTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "hil_config.local.json"
        self.devices = {role: SimpleNamespace(key=f"{i + 1:064x}") for i, role in enumerate(ROLES)}
        self.config = {"roles": {role: {"serial_number": role, "public_key": ""} for role in ROLES}}
        self.path.write_text(json.dumps(self.config))

    def test_writes_every_pin_and_keeps_usb_selectors(self):
        pin_keys(self.path, self.devices, self.config)
        stored = json.loads(self.path.read_text())
        for role in ROLES:
            self.assertEqual(stored["roles"][role]["public_key"], self.devices[role].key)
            self.assertEqual(stored["roles"][role]["serial_number"], role)

    def test_existing_key_change_leaves_config_unchanged(self):
        self.config["roles"]["ACTOR"]["public_key"] = "ff" * 32
        self.path.write_text(json.dumps(self.config))
        before = self.path.read_bytes()
        with self.assertRaisesRegex(Skip, "ACTOR key changed"):
            pin_keys(self.path, self.devices, self.config)
        self.assertEqual(self.path.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
