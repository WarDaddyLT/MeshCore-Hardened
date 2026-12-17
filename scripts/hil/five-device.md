# Five-device application tests

[Setup, individual PASS criteria, evidence and known failures](../../docs/hardened/five-device-test-report.md)

Run from the checkout root. The following commands need no hardware.

```sh
python3 scripts/hil/five_bench.py plan
PYTHONPATH=scripts/hil python3 -m unittest discover -s scripts/hil -p test_five_app_matrix.py
python3 scripts/hil/five_bench.py audit .working/five-device-report/five-results.jsonl
```

The audit uses the original private JSONL if available. It expects Normal, Protected, three Protected retries, Secure and long samples in order. The original run returns nonzero for APP-054, 057 and 058. Use `audit FILE --suite secure` for one new batch. Audit checks the recorded observations, including order, counters, route selection and delivery counts. It cannot recheck the discarded plaintext or independently attest the firmware.

## Host regression

Build the PlatformIO native_hardened tests first to provide Crypto and ed25519 libraries. Place the [pinned archive](../../docs/hardened/source-baseline.md) in `.working/five-stock.tar.gz` and extract the verified archive with the top directory stripped into `.working/five-stock`. Use the development checkout with the Hop sources present. Run the following to build three C++17 fixtures and run all generated cases in a fresh ignored directory.

```sh
bash scripts/hil/build_five_host.sh
```

Inspect matrix.jsonl for expectations and network.jsonl for observations. FAIL returns nonzero. SPEC-UNRESOLVED counts are reported separately and remain open.

## Physical USB batches

Use only the five preconfigured isolated lab applications described in the report. To prepare a fresh build tree, run the following once with no existing .working/five-app-clean directory. Keep old evidence separate.

```sh
python3 scripts/hil/five_app.py
PLATFORMIO_BUILD_FLAGS="-DFIVE_ISOLATED_USB" pio run -d .working/five-app-clean \
  -e LilyGo_T-Echo-Lite_companion_radio_usb -e ThinkNode_M5_companion_radio_usb -e WioTrackerL1_repeater
```

These images replace the radio and wait for a lab startup command. Never distribute them as firmware updates. Install and provision separately. Confirm device identity, client modes, scope, trust, restart floor and build hashes before each batch. Use the same profile at both endpoints. Leave clients in binary companion mode or waiting for START RUN. The runner needs PySerial. It does not flash, erase, change trust or switch modes. It does set clocks, lab channel, scope and peer contacts, clear learned routes for discovery and change the sender name for long tests.

Keep a local JSON profile under .working/ with these fields.

| Field | Contents |
|---|---|
| mode | normal, protected or secure |
| revision, builds | Source commit and a map from each slot to its application SHA-256 |
| usb | Map from each slot to integer vid, integer pid, product and serial_number. For a serial-less bridge pin the physical USB location instead. |
| keys | Five distinct disposable public keys in hex, indexed by slot |
| region, channel | Private lab scope including its leading # and the lab channel key in hex |

```sh
python3 scripts/hil/five_bench.py run secure .working/five-device-report/secure-profile-local.json .working/secure-new.jsonl
```

Select normal, protected, retry, secure or lengths. Retry requires Protected and lengths requires Secure. Always choose a new output file. The runner checks repeater status and signed-profile trust decisions. Client mode and build hashes are operator-supplied preconditions. New runs align clocks before sending, so they may not reproduce the original timing failures. Setup errors abort the batch. Missing rows remain incomplete. Historical short paths, trust deletion, idle observations and manual inspection gates are documented separately and are outside the five-board send sequence.

## Protected clock comparison

Use `python3 scripts/hil/five_clock.py --legacy .working/five-device-report/timing-results.jsonl` to recheck the original private observations offline. To repeat the physical experiment, prepare all five USB lab applications in Protected or Secure with matching approvals and the original chain. Supply the corresponding profile using the schema above.

```sh
python3 scripts/hil/five_clock.py .working/clock-new.jsonl --run-profile .working/protected-local.json
```

The runner alternates aligned controls with E one second behind D. It sets lab clocks, repeats the three reverse sends, re-aligns at the end and leaves the selected profile unchanged. All 15 sends must deliver exactly once, including six with the offset. Both private paths require acknowledgements. Only the offline `--legacy` audit expects the old losses. See the [evidence table](../../docs/hardened/five-device-test-report.md#controlled-clock-comparison).
