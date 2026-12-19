# What has been tested in Alpha 1?

**Community Alpha is for field testing.** The published files, locally compiled test builds and physical devices represent different evidence. Independent security review and over-the-air reliability testing remain [open](alpha-backlog.md). Do not rely on this Alpha as your only way to receive important notices.

## Hardware coverage at a glance

| Evidence | What it establishes | What remains unknown |
| --- | --- | --- |
| [Configured targets](firmware-catalog.md) | 430 combinations of board, role and interface are defined. A single radio can appear several times. | Whether your exact hardware revision works. |
| [Published builds](#alpha-1-release-inventory) | All 430 targets have files in the Alpha 1 inventories. | Whether each image boots, upgrades safely or performs reliably on its board. |
| [Downloaded files](#published-repeater-images) | Four RAK 1W and ThinkNode M5 repeater files matched their published checksums. | Runtime behaviour of those exact images. |
| [Host simulation](five-device-test-report.md) | Software fixtures exercise routing, admission and failure cases. | Physical radio range, airtime and latency. |
| [Five-board USB bench](five-device-test-report.md#what-ran) | Three Wio Tracker L1 Pro OLED repeaters and two USB companions ran the applications on microcontrollers. The host carried frames by cable. | Production RF, Bluetooth, mobile app and display behaviour. |
| [Independent review](alpha-backlog.md) | The design and tests are available for scrutiny. | Independent assurance of the protocol and its implementation. |

**Which board and role ran on the bench?** The companions used `LilyGo_T-Echo-Lite_companion_radio_usb` and `ThinkNode_M5_companion_radio_usb`. All three repeaters used `WioTrackerL1_repeater`. The [report](five-device-test-report.md#what-ran) records the board assignments and unverified PCB revisions. A ThinkNode companion result does not validate its repeater image. Treat any combination without specific evidence as unverified on hardware.

The original five-board run recorded **30 passes and 3 failures in 33 attempts**. The three failed sends passed on a separate clock-aligned retry. The later [clock tolerance run](five-device-test-report.md#bounded-clock-lead--17-december-2026) passed 15 wired sends on a different build. These counts describe the fixtures and do not estimate field delivery rates.

## Alpha 1 release inventory

On 19 December 2026 the catalog and the suite target list matched the following inventories for commit `cc8150a`. Each inventory’s firmware filenames, sizes and SHA-256 values matched GitHub’s release asset metadata. This comparison used metadata for all 859 files. The [four downloaded files](#published-repeater-images) were checked separately.

| Alpha 1 inventory | Unique build targets | Firmware files |
| --- | ---: | ---: |
| [Companion](https://github.com/WarDaddyLT/MeshCore-Hardened/releases/download/companion-v0.1.0-alpha.1/ASSET_INVENTORY.json) | 186 | 371 |
| [Repeater](https://github.com/WarDaddyLT/MeshCore-Hardened/releases/download/repeater-v0.1.0-alpha.1/ASSET_INVENTORY.json) | 155 | 311 |
| [Room server](https://github.com/WarDaddyLT/MeshCore-Hardened/releases/download/room-server-v0.1.0-alpha.1/ASSET_INVENTORY.json) | 89 | 177 |
| **Total** | **430** | **859** |

To repeat the check, run `bash build.sh build-firmware-assets --profile suite --list` and compare the names with the unique `build_target` entries across the three inventories. Match each `filename`, `size_bytes` and `sha256` to the asset name, size and digest in the corresponding GitHub release. Multiple formats and aliases can share one target. Before installing, verify your own download against that release’s `SHA256SUMS.txt`.

**Detailed evidence from 18 December 2026.** The following records include post-release checks. The build identifier and transport in each section define what the result covers.

## Published repeater images

The [repeater prerelease](https://github.com/WarDaddyLT/MeshCore-Hardened/releases/tag/repeater-v0.1.0-alpha.1) uses commit `cc8150a`. The table records the release builder’s static memory figures. Each link points to its original job.

| Environment | RAM bytes used / available | Flash bytes used / available |
| --- | ---: | ---: |
| [RAK_3401_repeater](https://github.com/WarDaddyLT/MeshCore-Hardened/actions/runs/50131497673/job/154580011034) | 75,668 / 235,520 | 541,748 / 815,104 |
| [ThinkNode_M5_Repeater](https://github.com/WarDaddyLT/MeshCore-Hardened/actions/runs/50131497673/job/154580020373) | 103,552 / 524,288 | 1,193,397 / 1,310,720 |

These four downloaded files matched the published SHA-256 list. The RAK 1W aliases share the RAK 3401 digests.

| File | SHA-256 |
| --- | --- |
| `RAK_1W_repeater-v0.1.0-alpha.1-cc8150a.uf2` | `f9e12f575076324cfd91e3c007d5b0d3d2382237b8d79b7f0bcd58aea9e4dad2` |
| `RAK_1W_repeater-v0.1.0-alpha.1-cc8150a.zip` | `9ee781b9b352d200c4f32b6215592cf364dfc39e67e6c34cd137a6127826b95b` |
| `ThinkNode_M5_Repeater-v0.1.0-alpha.1-cc8150a-merged.bin` | `a24945e72fb1aeb3375bcf48762fade5542fa117220f073a00ee84f34f4b160a` |
| `ThinkNode_M5_Repeater-v0.1.0-alpha.1-cc8150a.bin` | `7d3fc5fa283db4ecf356f16119388ba756b749f92284925c990ce51bd312502e` |

**Pending on these images** — clean install, upgrade, rollback and recovery, runtime CPU and memory, queue occupancy, RF airtime, matched stock delivery and Android compatibility. Prior rollback experiments used other builds. The ThinkNode application has 117,323 bytes of flash remaining.

## Standalone local policy · physical USB

Two Wio Tracker L1 OLED repeaters running the previously installed RF-disabled application overlay reported v1.18.0, build 15 Oct 2026. Both reported no subnet, local and effective Locked policy, and Secure hop mode. Serial numbers and full lab identities matched the private inventory. The installed binaries could not be tied to the current local package hashes. This exercise covers the CLI and persistent store on these devices only.

The USB adapter sent the same `rules add deny client <lab-key> local` operation to each repeater using the [shared temporary-rule helper](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/scripts/hil/run.py). The disposable ThinkNode companion key started unknown on both. Pass required an independent local rule ID, the matching client and scope in the rule list, a denied decision and the same revision, identity, mode and rule after reboot. Each local deletion had to restore the initial decision. The table gives the first 12 hexadecimal digits of SHA-256 over each returned rule ID string.

| Board | Start | Committed | After reboot | ID fingerprint before and after | Cleanup |
| --- | --- | --- | --- | --- | --- |
| A | 8 unknown | 9 denied | 9 denied | `f1d80ac24e30` | 10 unknown |
| B | 19 unknown | 20 denied | 20 denied | `4c8596a431e5` | 21 unknown |

**First attempt interrupted.** The USB adapter did not receive a usable write acknowledgment. A was already restored. B retained the temporary rule at revision 18. An exact match on revision, key, kind and local scope allowed targeted removal. **Rerun passed** using the CLI reply marker and a longer wait. Both repeaters remained in Secure. No RF delivery, physical outage, or remote CLI result follows from this test. The standard [four-device runner](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/scripts/hil/README.md#local-policy-and-direct-only-fixtures) starts in Normal and requires the separate controlled radio fixture.

## Host checks

- The direct-client fixture selects a local client pin via the production CLI, accepts fresh signed private text and path envelopes, removes the pin, reloads storage, rejects fresh envelopes and checks explicit reapproval in both signed modes. Separate native tests exercise encrypted routed text and receipt matching.
- Synthetic rules snapshots v5, v6 and v7 preserve the open and restricted mode values and existing denies through the first current-format write and restart. A corrupt older slot holds forwarding.
- The notice-key check refuses disabled and Public keys, including Public loaded from persistent storage. A private key remains usable after reboot. Stock app receipt and actual notice transmissions remain unmeasured.
- For each local mode, a read-only rule handler receives seven attempted policy edits. The test checks the refusal, unchanged revision, active grant and unchanged filesystem after each attempt.
- A disconnected budget test makes 10,000 calls at one simulated instant across the millisecond counter wrap boundary. A four-attempt verification budget admits four and rejects 9,996. Separate category and estimated airtime checks retain management capacity and refill at their configured boundaries. Timing inputs are synthetic. Radio airtime, CPU cost, queue occupancy and relative performance against SaveMeshcore require separate measurements.

## Four-device coverage

The [runner](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/scripts/hil/README.md) records each missing fixture as skipped. Its direct-only case measures a signed identity decision and a separate legitimate private transmission. Forwarded adverts and end-to-end application delivery have their own acceptance checks. The attached hardware consisted of three Wio OLEDs, one T-Echo Lite and one ThinkNode M5 running an RF-disabled transport. The RAK 1W and Wio e-ink fixture was unavailable. The [controlled RF matrix](physical-test-matrix.md) remains open.

## Administrator checks · physical USB

The T-Echo Lite companion C used stock binary commands with authenticated messaging paused. The Wio OLED repeater B received the resulting frames through the RF-disabled USB driver. The test switched the underlying repeater policy with the hop overlay off. Driver counts confirmed that each login reached B. The checks used disposable credentials and inspected B’s ACL directly.

| Operation | Required evidence | Observed |
| --- | --- | --- |
| Password enrollment in Normal | Administrator login confirmation and a new ACL entry | Passed |
| Same password after revocation in Protected and Locked | Each request reaches B, no admin confirmation, no new entry | Passed in both modes |
| Revoked client retries the old password in Normal after rotation, then after clearing | Both requests reach B without restoring access | Passed in both cases |

The first two write tests stopped on unexpected traffic. The second identified a delayed PATH from the companion. The [USB exchange helper](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/scripts/hil/admin_clock.py) now waits for one direct reciprocal PATH after a flooded login response and checks both driver counters. A missing path or unexpected additional command fails the exchange. The corrected administrator login observed two companion transmissions and one repeater response.

In Normal the enrolled administrator received a successful reply to a temporary rate change. The policy revision increased by one. USB restored the original rate. Both read-only and read-write roles received policy status and an explicit write refusal. The full USB policy status matched before and after each refused command. The temporary grant was revoked, password enrollment was disabled, and B reported Secure at revision 36. C removed the temporary contact and resumed its signed profile.

These are direct USB transport results on bench builds. They do not establish exact release-image behavior, stock phone or Web Serial behavior, Ethernet access, interrupted ACL updates, last-admin recovery or over-air operation.

## Post-release ACL regression tests

The [native ACL suite](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/test/test_hardened_policy/test_repeater_acl.cpp) links the repeater’s ACL implementation and legacy contacts reader against an in-memory filesystem. It covers legacy migration, last-administrator revocation, full-key re-enrollment, corruption of the newest slot and interrupted removal at eight simulated write boundaries. After an interrupted operation the previous permission can remain active. Always verify revocation with `get acl` after reboot and repeat it if necessary.

The tests also exercise USB argument echo and the Ethernet dispatcher’s status command allowlist. Physical Ethernet and Web Serial testing remain open. The USB echo change applies to builds after Alpha 1.

## Additional RF-disabled checks · 18 December 2026

These runs used the previously installed laboratory applications and a USB radio test double. The designated bench identities were checked before the trials. No radio frame contents or credentials are included.

| Test | Setup and pass condition | Result |
| --- | --- | --- |
| Local administrator persistence | B in Secure grants C administrator access over USB. After reboot the pinned key must remain listed. Remove it, restart again and require absence. | Passed both reboots. B remained in Secure at policy revision 40. |
| Public notice provisioning | A in Normal starts with notices off. Reject the built-in Public key and verify the channel stays off. Feed a verified direct advert from an allowed companion. | Passed. One verification, zero observed entries, zero pending notices and zero transmissions during the eight-second observation. |
| Private notice | A configures the disposable private channel. C must receive a notice in its matching companion channel slot with the expected fingerprint. | Passed. One verified advert, one observation, one driver transmission and one matching receipt. A disabled notices again and resumed Secure at revision 18. C resumed signed operation. |
| Direct-only admission | D sends one ordinary zero-hop advert before, during and after a temporary deny at A and B. Each repeater must verify each advert and drop the identity only during the deny. | Passed. Both repeaters recorded identity-drop deltas of 0, 1 and 0, no invalid signatures and no advert retransmissions. |
| Independent forwarding control | While D is denied, C sends one private group message to both Normal repeaters. Check each driver independently. | Passed. Each recorded one receive and one transmission. No final-recipient claim. Temporary denies were removed and both repeaters returned to Secure. |

The companion used stock binary commands on a lab build. Android receipt, a previously stored Public configuration on physical hardware, actual RF airtime and exact release-image behavior remain open. The persisted Public case has native coverage only.
