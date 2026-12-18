# Hardware test runners

For the **hop-by-hop Alpha** use the [five-device USB runner](five-device.md), [results](../../docs/hardened/five-device-test-report.md) and [isolated RF plan](../../docs/hardened/physical-test-matrix.md). The actor bench and [directed Public pilot](authenticated-public-enrollment.md) below exercise separate fixtures. Their results cannot establish Protected or Secure operation on the Alpha.

## Four-device actor bench

The actor scenario checks whether two Hardened repeaters drop a banned device's signed advert while continuing to forward an ordinary, non-banned companion's advert. It uses the standard MeshCore Companion protocol on ADMIN and stock MeshCore USB Companion firmware on ACTOR. The run transmits five ordinary adverts and uses the repeaters' USB consoles to apply and remove two temporary local denies.

| Role | Device | Required firmware |
| --- | --- | --- |
| R1 | RAK 1W | MeshCore Hardened repeater with `rules device` |
| R2 | ThinkNode M5 | MeshCore Hardened repeater with `rules device` |
| ADMIN | Wio Tracker L1 Pro e-ink | USB-capable admin bench build of MeshCore Companion |
| ACTOR | Wio Tracker L1 OLED | Stock USB Companion protocol |

## Run from CLion

From the repository root in CLion's Terminal, with the four USB devices connected:

```sh
./scripts/hil/bench.sh list
./scripts/hil/bench.sh prepare
./scripts/hil/bench.sh run --isolated-rf
```

The first `prepare` installs the pinned dependency in `.venv/hil`, writes the four verified public-key pins to `hil_config.local.json`, and checks the bench. On another checkout, fill in the USB selectors in that local file first. Existing pins must match the attached devices. `run` repeats preflight before transmitting and writes its reports to `out/hil/actor.*`. Use `bench.sh preflight` for a read-only readiness check. Use `bench.sh build` to compile the installable RAK 1W and ThinkNode M5 images with PlatformIO. The build command only compiles, and firmware installation is a separate operation.

Use `./scripts/hil/bench.sh build-admin` to compile `.pio/build/WioTrackerL1Eink_hil_admin_usb/firmware.zip`. This test profile enables USB alongside BLE using the existing Companion code and board settings. Close any connected phone app before using the admin device on the USB bench. Record the image hash and source commit after authorized installation. Stock Android interoperability is verified separately with the stock app and firmware.

To run directly with a Python Run Configuration:

1. Install the requirements with `python -m pip install -r scripts/hil/requirements.txt`. Configure that Python interpreter in the CLion run configuration, or run the same commands in CLion's Terminal.
2. Use the repository root as the working directory and `scripts/hil/run.py` as the script. Run it with `--list` to see USB selectors.
3. Copy `hil_config.example.json` to `hil_config.local.json` in this directory. Fill in the stable selectors. On Linux, `"by_id": "/dev/serial/by-id/…"` can replace a serial number or location. Record the flashed artifact's source commit and SHA-256 as `firmware_git_sha` and `firmware_sha256` in each role. Run with `--identify` and pin the public keys in the local file after checking the devices.
4. Configure the same legal frequency, bandwidth, spreading factor and coding rate on all four devices. Keep both repeaters in Normal with an empty transmit queue and one free rule slot each. For this scenario, either use an accepted bench region on all devices or use an isolated setup that allows the unscoped adverts from both companions. Disable companion repeating and close serial monitors and apps that hold any bench port.
5. Run with `--preflight`. Match the report's settings with your isolated RF setup.
6. Run with `--suite actor --isolated-rf --report out/hil/actor`. Use an RF enclosure or controlled attenuation so the four radios can hear the intended test paths without sending adverts to a public mesh. The flag confirms isolation, legal settings and authorization to add and remove the temporary denies.

Equivalent commands for CLion's Terminal:

```sh
python scripts/hil/run.py --list
python scripts/hil/run.py --identify
python scripts/hil/run.py --preflight
python scripts/hil/run.py --suite actor --isolated-rf --report out/hil/actor
```

The runner writes JSON, JUnit XML and Markdown reports. The JSON includes both repeaters' forwarding counters and path evidence from the observing Companion. It fingerprints the enrolled bench identities and omits passwords, private keys and private channel secrets. If temporary rule cleanup fails, the report lists the exact rule IDs to inspect and remove. A successfully deleted rule can leave a tombstone in current firmware.

## Repeatable USB setup

From CLion's Terminal, select the four connected ports in the local config and run:

```sh
./scripts/hil/bench.sh setup --observer /path/outside/the/repository/hardened-bench.txt
```

The command checks and pins the four USB identities, sets EU/UK (Narrow), 2-byte path hashes and the `hardened` flood scope, enables repeater forwarding for that scope, disables periodic repeater adverts, and shares or reuses a private **Bench Private** channel on the companions. Set optional `display_name` in each role to choose its bench name. The observer file contains the private channel key and is restricted to its owner. Firmware installation is separate from setup.

Use `--anonymize` to renew the neutral display names on the four devices. Add `--private-only` to clear all other channels from the two bench companions. This choice is saved in the fixture. Suites that require Public traffic report SKIP with a private-only fixture.

The setup records the direct-adverts-only preference in the local fixture. Suites that require repeated signed adverts report SKIP under that preference. To send one ordinary scoped private ACTOR message for an observer, add `--check-channel --isolated-rf`. This checks the repeaters' TX counters and leaves the observer's inbox untouched.

To replace ACTOR, add `--actor-serial <USB-serial> --actor-name <existing-name>`. The runner checks that the replacement reports the selected name before it updates the fixture. After installing an exact image, add `--record-image ROLE COMMIT PATH` for each flashed role to record its source and SHA-256 in the local config.

## SaveMeshcore comparison setup

After installing the pinned SaveMeshcore builds on R1 and R2, keep the same four USB devices, known identity pins, and RF settings. Record the firmware provenance for the installed images in the local bench config. Run the baseline and Hardened checks with separate report paths so each report preserves the measured settings.

```sh
./scripts/hil/bench.sh preflight --baseline --report out/hil/savemeshcore-preflight
./scripts/hil/bench.sh preflight --report out/hil/hardened-preflight
```

Run the second command after restoring the Hardened bench images. Inspect both reports for matching radio and inherited filter settings before the RF comparison. Baseline preflight recognizes the control firmware's CLI profile. The report identifies the configured images by the hashes entered by the operator. Both commands require all four devices and perform no RF trials or flashing.

### RAK 1W application rollback and restore

On the approved isolated four-device fixture, start with the pinned Hardened images installed. Supply the two application-only RAK DFU ZIPs and the expected baseline hash from the build comparison. The Alpha image must match the existing R1 hash in the local config.

```sh
./scripts/hil/bench.sh flash-rak-rollback --isolated-rf \
  --nrfutil /path/to/platformio/packages/tool-adafruit-nrfutil/adafruit-nrfutil.py \
  --alpha /path/to/hardened/RAK_3401_repeater.zip \
  --baseline /path/to/baseline/RAK_3401_repeater.zip \
  --baseline-sha256 <expected-baseline-sha256> --report out/hil/rak-rollback
```

The command verifies the RAK USB serial and physical port through DFU, compares the primary identity and inherited settings under SaveMeshcore, and restores the Alpha package even when the baseline check fails. The RAK firmware schedules a zero-hop startup advert. The final preflight waits for the startup queue to drain before checking the restored policy. If cleanup fails, use the saved Alpha application ZIP to recover the pinned RAK and verify its original identity and policy over USB.

### ThinkNode M5 application rollback and restore

Start with the pinned Hardened images installed on the isolated four-device bench. Use the two ThinkNode M5 application binaries and the `partitions.bin` from the `ThinkNode_M5_Repeater` build. The runner compares the build partition table with the device table, checks security flags, and verifies the installed Alpha bytes in app0 before writing.

```sh
./scripts/hil/bench.sh flash-thinknode-rollback --isolated-rf \
  --esptool /path/to/platformio/packages/tool-esptoolpy/esptool.py \
  --partition-table .pio/build/ThinkNode_M5_Repeater/partitions.bin \
  --alpha /path/to/hardened/ThinkNode_M5_Repeater.bin \
  --baseline /path/to/baseline/ThinkNode_M5_Repeater.bin \
  --baseline-sha256 <expected-baseline-sha256> --report out/hil/thinknode-rollback
```

Writes are limited to the verified app0 slot at `0x10000`. The runner verifies the inherited settings in SaveMeshcore, restores the Alpha application, waits for the startup queue and compares saved policy. If cleanup fails, use the pinned Alpha application and verified layout to recover R2 before continuing RF tests.

### Quiet delivery comparison

In the isolated setup, arrange the radios so the receiving companion hears the sender through R1 and R2 in sequence. The comparison uses the shared private channel from `bench.sh setup`, with the saved slot on each companion. Use the same scoped fixture, channel, inherited filters and radio settings for both firmware profiles. Check the private channel and scope over USB with `./scripts/hil/bench.sh preflight --check-quiet-config`. Add `--baseline` when SaveMeshcore is installed. Confirm the duty cycle for the configured radio settings and reserve the ACTOR inbox before setting `test_only_inbox` to true under its role. Use `--suite quiet-probe --isolated-rf` to send one ordinary private message and check the path before a timed run.

```sh
./scripts/hil/bench.sh run --suite quiet --baseline --isolated-rf --report out/hil/quiet-baseline
./scripts/hil/bench.sh run --suite quiet --baseline-report out/hil/quiet-baseline.json --isolated-rf --report out/hil/quiet-hardened
```

Install the baseline repeater images for the first run and the Hardened images for the second. Update each image's recorded hash and commit after installation. Each run sends 20 ordinary messages from ADMIN, at most one per minute. The runner counts a delivery when ACTOR reports the matching stock message with exactly two hops and both repeaters record a flood transmission. Latency covers send request to observed Companion inbox delivery, with a 15-second observation window. Direct reception counts as a missed routed delivery. The report applies the quiet acceptance thresholds from the implementation plan to the two matching profiles.

## What the scenario verifies

- Both repeaters forward ADMIN and ACTOR before the deny.
- During the deny, the observing companion still hears ACTOR's direct advert. Neither repeater transmits it, and both show an identity drop.
- Both repeaters continue to forward ADMIN while the deny is active.
- After cleanup, both repeaters forward ACTOR again.

Nearby receivers may hear a source directly. The runner requires a matching last-hop path prefix and transmit counter change to verify each repeater's forwarding. Poor RF visibility or unrelated traffic can make the result inconclusive. A BLE-only companion may expose a serial port while lacking the wired Companion protocol. A missing USB response leaves the run unverified.

`--smoke` is an alias for the actor scenario. Run `./scripts/hil/bench.sh run --suite filtering --isolated-rf` to check Public group-text forwarding, the Public filter drop counter, and unaffected signed ADMIN adverts. Both companions need their stock Public channel in slot 0 and both repeaters must start with Public filtering off. The scenario records RF routing evidence and leaves the companion app inbox alone.

Run `./scripts/hil/bench.sh run --suite reboot` to verify persistence on the two pinned repeaters over USB. Both companions must be connected for identity and 2-byte path preflight. The suite requires the periodic advert intervals to be zero, reboots one repeater at a time, and checks that its uptime resets while its identity, filters, path size, committed policy status, subnet mode and onboarding state persist. It does not send RF messages or change settings. A reboot ends live policy sessions, which can be re-established through `rules peer connect`.

Run `./scripts/hil/bench.sh run --suite storage-usb` with a diagnostic-capable R1 to record the policy transaction stage and filesystem counts before and after a temporary rate change. The suite restores the original rate over USB and reports any incomplete cleanup.

Run `./scripts/hil/bench.sh run --suite private-modes --isolated-rf` to verify how stock private group text is handled in Normal, Protected, and Locked. The suite verifies the pinned private fixture and 2-byte settings, and queues four ordinary messages from the stock ACTOR at least eight seconds apart. It records repeater receive, transmit, admission, and drop counters. It uses only the configured private channel and sends no adverts. Local modes return to Normal, and the original signed subnet revision is checked. Recipient inboxes are left alone. This measures repeater forwarding behavior on the tabletop fixture. The separate quiet comparison measures delivery over a proven two-hop route.

Run `./scripts/hil/bench.sh run --suite security --isolated-rf` to check initial Protected probation, Locked admission, and ADMIN forwarding. ACTOR must start unenrolled and without an existing probation entry. Use a fresh bench configuration for this case and synchronize the radios' clocks. The test restores Normal and removes its temporary allow rules. Protected can retain ACTOR's probation record.

Run `./scripts/hil/bench.sh run --suite sync --isolated-rf` to verify signed subnet mode propagation and applied-policy confirmation. Both repeaters must already be onboarded into the same isolated test subnet, authenticated to each other, and on the same signed Normal revision. Both need R1's subnet publishing grant. The run publishes Protected on R1, checks the committed revision on R2, requests authenticated confirmation, and restores signed Normal on both.

On a fresh, dedicated bench, run `./scripts/hil/bench.sh run --suite sync-fresh --isolated-rf` to provision and verify that setup in one run. The suite checks the four pinned devices and 2-byte path settings before changing any policy. It requires two unmanaged repeaters in Normal with transit available and no sync key. It installs a random key over USB, configures reciprocal trust and R1 publishing under the separate `bench-policy` subnet, commits manual onboarding, and establishes a direct authenticated session. It sends no adverts or channel messages and reads neither Companion inbox. The suite leaves the bench subnet, key, and grants installed. Use the regular `sync` suite on subsequent runs with the prepared fixture and an authenticated session.

Run `./scripts/hil/bench.sh run --suite acl --isolated-rf` to verify remote CLI access over stock MeshCore. Import both repeaters as contacts on both companions. Provision ADMIN as administrator and ACTOR as a read-only client on each repeater. Reserve both companion inboxes for test messages and set `"test_only_inboxes": true` in the local config because the runner consumes replies through the stock inbox protocol. The runner checks that ADMIN can set the already active Normal mode, ACTOR can read policy status but receives an explicit denial for the same command, and the policy revision stays fixed.

Run `./scripts/hil/bench.sh run --suite shared --isolated-rf` to verify a temporary shared deny, retained policy during an authenticated session outage, and deletion convergence after reconnect. Both repeaters need the same configured test policy domain and a live domain session. R2 needs R1's global publisher grant. Use an otherwise quiet bench with available rule slots. The suite disconnects policy sessions over USB and leaves physical RF partition testing to a separate case.

Run `./scripts/hil/bench.sh run --suite onboarding-manual --isolated-rf` to verify durable manual activation on R2. Use a dedicated bench with both repeaters in the same test subnet in Normal mode. Keep R1 active and put R2 into onboarding over USB with `rules onboarding start`. Review the intended R2 settings before running. The suite observes R1 forward a stock ADMIN advert while R2 receives it and holds transit. It then commits R2's reviewed policy and requires RF evidence that both repeaters forward a second advert. R2 remains active after the test. Run this suite separately because it needs R2 to start with transit held.

Run `./scripts/hil/bench.sh run --suite private-onboarding --isolated-rf` on the pinned private 2-byte fixture with both repeaters active in the same Normal subnet and R2 manually onboarded. The suite restarts R2's manual onboarding, takes a review, and reboots R2 while transit is held. It checks that USB recovery remains available, the pre-reboot review is rejected, and only R1 forwards the stock private test message. The suite then commits a fresh review and requires both repeaters to resume forwarding. It queues no test adverts. The firmware may emit its zero-hop startup advert when rebooted. If the test stops while R2 is held, inspect and commit its reviewed bench policy over USB.

Run `./scripts/hil/bench.sh run --suite onboarding-peer --isolated-rf` with R1 as the snapshot provider and R2 pending. Follow the [peer onboarding provisioning steps](../../docs/hardened/hardened-repeater-cli.md#onboarding-from-a-peer), establish a fresh authenticated subnet session, and make sure R1 has published a signed Normal revision. Leave both repeaters' policies unchanged during the run. The runner requests a single snapshot, waits up to 51 minutes, compares R2's staged revision with R1's, and checks that R2 still holds transit until the reviewed policy is committed. It then verifies forwarding with an ordinary stock advert. R2 remains active after the test.

Run `./scripts/hil/bench.sh run --suite private-peer-onboarding --isolated-rf` on the private 2-byte fixture with both repeaters active, reciprocal trust and the R1 subnet publisher grant provisioned. The runner establishes the authenticated session if needed, restarts onboarding on R2, and tracks the signed snapshot transfer. It uses ordinary stock private group messages to check forwarding before the hold, after staging while transit is held, and after reviewed activation. The run queues no adverts and leaves R2 active with peer-sourced policy. A failed or incomplete transfer leaves R2 held for recovery and the report records what to inspect.

`./scripts/hil/bench.sh run --all --isolated-rf` runs the cases compatible with an already active bench and records outstanding release coverage as skipped. The default suite covers local policy. Historical subnet synchronization, shared rules and onboarding need explicit suite selection and their own prepared fixtures. A skipped case remains unverified. The remaining ACL and filter matrix, physical partition testing, Android and room identity, signed neighbour notices, and the baseline comparison remain release work.

## Isolated authenticated message pilot

The pilot sends one signed client message to R1 over radio. R1 and R2 first establish a signed directed session. R1 verifies the original author, hands the unchanged proof to R2 with a new link tag, and R2 verifies both proofs. The ACTOR remains connected for fixture validation. The suite leaves the ACTOR firmware and inbox alone.

Build only the three pilot applications, then use the existing private-only, direct-advert USB configuration.

```sh
pio run -e RAK_3401_public_pilot -e ThinkNode_M5_public_pilot -e WioTrackerL1Eink_public_pilot
python scripts/hil/flash_public_pilot.py --config <private-config> \
  --output-config <private-pilot-config> --commit <full-build-commit> \
  --nrfutil <adafruit-nrfutil.py> --esptool <esptool.py> \
  --observer <private-observer-file> --isolated-rf
./scripts/hil/bench.sh run --suite public-pilot --isolated-rf \
  --config <private-pilot-config> --report <report-path>
```

The pilot build is USB-only on the e-ink. It uses direct pilot frames with the authenticated Public wire profile and encrypts the bench message with the saved private test channel key. Each run provisions a fresh random scope and one author and peer per repeater. It clears the volatile pilot state at the end. Keep the topology and USB bench isolated. The report distinguishes the R1 ingress from the R2 handoff and includes the configured build hashes. Production enrollment and durable author replay state remain separate work. To verify authenticated delivery to the OLED, use the receiving companion workflow below.

Add `--pilot-reverse` to test ThinkNode ingress and RAK handoff receipt. Use `--pilot-mode protected` or `--pilot-mode locked` to test an explicitly allowed client in the strict modes. The runner records temporary policy IDs, restores the starting modes, and verifies removal. When only repeater firmware changed, the installer accepts `--repeaters-only` and carries the pinned ADMIN image hash forward.

Use `--pilot-peer-check unknown` to require a refusal when the pilot peer has no local binding. Use `--pilot-peer-check revoke` to establish a link, apply a temporary local peer deny, and verify that the next directed handoff is refused. Both checks restore the starting policy and exercise a trusted link afterward. Use `--pilot-reverse` for a ThinkNode trial against the RAK as the receiving repeater.

Use `--pilot-peer-check restart` to verify both repeaters retain their policy and establish a fresh session after reboot. Use `--pilot-peer-check reboot` to keep a temporary peer deny through a receiving repeater reboot and verify refusal over LoRa in each operating mode before restoring the policy.

Use `--pilot-mixed-mode --pilot-mode protected` or `--pilot-mixed-mode --pilot-mode locked` to keep the sending repeater in Normal while testing the receiving repeater's independent client policy. The recipient repeater must start with the pilot author unlisted. The runner verifies the negative observation and repeats the authenticated handoff after committing a temporary local allow.

Use `--pilot-stock-check` with the stock OLED to measure signed forwarding before, during, and after two ordinary stock private-channel messages. All three signed controls must arrive within 45 seconds each. The runner records per-repeater stock RX/TX deltas and leaves both companion inboxes alone.

Use `--pilot-stock-deny` to verify that a local deny overrides a stock client's allow on both repeaters. The stock companion sends one direct advert and the approved pilot sender supplies a positive control. Use `--pilot-signed-deny` separately to show that adding a local author deny stops an otherwise eligible signed handoff at the receiving repeater. Run each case in all three modes.

Run `bench.sh run --suite admin-return --isolated-rf --config <config> --report <report>` with the USB e-ink pilot build and pinned repeater contacts. The runner temporarily approves the pinned e-ink key as admin if needed and sends one read-only stock MeshCore `rules status` command per repeater and mode. A temporary USB capture accepts the first matching RF reply from the pinned repeater and clears after each check. The runner compares it with the USB status, leaves the ordinary companion inbox alone, and verifies restoration of the starting modes and ACL permissions.

### Authenticated receiving companion

Build the two repeater pilot environments and the pilot companion environment for each endpoint. The OLED target is `WioTrackerL1_public_pilot`. In a dedicated isolated fixture, pin the second pilot companion in the recipient slot represented by `ACTOR` and record its built image hash. Keep the stock actor fixture available for stock and admission cases.

Run `bench.sh run --suite public-pilot --pilot-recipient --pilot-mode <mode> --isolated-rf --config <recipient-config> --report <report>`. The runner establishes a separate directed session from the final repeater to the recipient. The recipient verifies the last link, original signature, author counter, and private channel before showing the text. The report checks that the receiving application observed exactly one matching message and that both repeater admissions and the final handoff were recorded.

If the diagnostic install reports a different MeshCore identity, verify the USB pin before continuing. The `--observer` option authorizes restoring its anonymous name, radio settings, and private channel on the same pinned USB serial and records the new key in the output config. Existing ADMIN grants on the repeaters still refer to the old key until an administrator updates them. The pilot provisions its own temporary author grant from the current pin.

Run `bench.sh run --suite enrollment-policy --isolated-rf --config <config> --report <report>` with the same setup and a pinned stock OLED whose inbox is reserved for tests. The runner verifies both repeater modes and ACLs after testing, disables its temporary enrollment passwords, and removes temporary contacts. Pass `--enrollment-free-contact-slots` only on a disposable stock companion. This option can permanently remove up to two existing contacts outside the pinned fixture to make room for the repeater contacts.

## Wio local trust over USB

Use three dedicated Wio Tracker L1 Pro OLED boards with recovery images and verified USB identities. This diagnostic exchanges test frames over USB only. It never uses the board's production identity or filesystem. It excludes the radio driver from packet movement and uses a synthetic clock. Do not select this build as a companion update.

From the repository root, build a temporary project configuration outside the standard suite.

```sh
lab_config="$(mktemp)"
cat platformio.ini scripts/hil/wio_hop_bench.ini > "$lab_config"
pio run --project-conf "$lab_config" -e WioTrackerL1_hop_bench
```

Record the SHA-256 of the resulting application ZIP. With authorization, apply the application-only DFU ZIP on each bench device. Leave the bootloader, SoftDevice and data volumes intact. Run the following command using the three matched serial ports in order. The runner requires PySerial. It checks the diagnostic version before creating ephemeral identities. Restart all three diagnostics before repeating a run.

```sh
python3 scripts/hil/wio_hop_bench.py "$PORT_A" "$PORT_B" "$PORT_C"
```

After testing restore each saved application, verify the expected version and identity, and check storage, mode and idle state. See the [laboratory protocol and results](../../docs/hardened/hop-lab.md) for what the timing samples cover.

## Local policy and direct-only fixtures

Use the pinned four-device fixture with disposable lab identities, disabled periodic adverts, two-byte path hashes, recorded image hashes and a verified private scope. Both commands require controlled RF isolation, including during reboot. Check the airtime budget first. Each test starts in Normal, installs temporary local denies for ACTOR, removes only its own rule IDs and records cleanup failures for manual recovery.

```sh
./scripts/hil/bench.sh run --suite local-policy --isolated-rf --report out/hil/local-policy
./scripts/hil/bench.sh run --suite direct-actor --isolated-rf --report out/hil/direct-actor
```

- **local-policy** requires standalone repeaters. Both must report the same effective denial and retain their own rule ID, revision, identity and settings after USB reboot. Each must return to its original trust decision after deletion. The test sends no application messages. Firmware can advertise at boot.
- **direct-actor** requires a direct-adverts-only fixture where both repeaters hear ACTOR. Each of three ordinary zero-hop adverts must produce one direct reception and a fresh verification on each repeater, without signature failures or retransmissions. Only the middle advert should increment the identity-drop counter. While denied, a separate private ADMIN message must produce forwarding evidence on each repeater. There is no application delivery claim.
- **actor** still requires forwarded adverts and skips on a direct-only fixture. Keep that result separate. Use the quiet comparison for end-to-end stock delivery on a controlled two-hop path.
