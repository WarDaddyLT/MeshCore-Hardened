# Alpha 1 acceptance evidence · 18 December 2026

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

The USB adapter sent the same `rules add deny client <lab-key> local` operation to each repeater using the [shared temporary-rule helper](../../scripts/hil/run.py). The disposable ThinkNode companion key started unknown on both. Pass required an independent local rule ID, the matching client and scope in the rule list, a denied decision and the same revision, identity, mode and rule after reboot. Each local deletion had to restore the initial decision. The table gives the first 12 hexadecimal digits of SHA-256 over each returned rule ID string.

| Board | Start | Committed | After reboot | ID fingerprint before and after | Cleanup |
| --- | --- | --- | --- | --- | --- |
| A | 8 unknown | 9 denied | 9 denied | `f1d80ac24e30` | 10 unknown |
| B | 19 unknown | 20 denied | 20 denied | `4c8596a431e5` | 21 unknown |

**First attempt interrupted.** The USB adapter did not receive a usable write acknowledgment. A was already restored. B retained the temporary rule at revision 18. An exact match on revision, key, kind and local scope allowed targeted removal. **Rerun passed** using the CLI reply marker and a longer wait. Both repeaters remained in Secure. No RF delivery, physical outage, or remote CLI result follows from this test. The standard [four-device runner](../../scripts/hil/README.md#local-policy-and-direct-only-fixtures) starts in Normal and requires the separate controlled radio fixture.

## Host checks

- The direct-client fixture selects a local client pin via the production CLI, accepts fresh signed private text and path envelopes, removes the pin, reloads storage, rejects fresh envelopes and checks explicit reapproval in both signed modes. Separate native tests exercise encrypted routed text and receipt matching.
- Synthetic rules snapshots v5, v6 and v7 preserve the open and restricted mode values and existing denies through the first current-format write and restart. A corrupt older slot holds forwarding.
- The notice-key check refuses disabled and Public keys, including Public loaded from persistent storage. A private key remains usable after reboot. Stock app receipt and actual notice transmissions remain unmeasured.
- For each local mode, a read-only rule handler receives seven attempted policy edits. The test checks the refusal, unchanged revision, active grant and unchanged filesystem after each attempt.
- A disconnected budget test makes 10,000 calls at one simulated instant across the millisecond counter wrap boundary. A four-attempt verification budget admits four and rejects 9,996. Separate category and estimated airtime checks retain management capacity and refill at their configured boundaries. Timing inputs are synthetic. Radio airtime, CPU cost, queue occupancy and relative performance against SaveMeshcore require separate measurements.

## Four-device coverage

The [runner](../../scripts/hil/README.md) records each missing fixture as skipped. Its direct-only case measures a signed identity decision and a separate legitimate private transmission. Forwarded adverts and end-to-end application delivery have their own acceptance checks. The attached hardware consisted of three Wio OLEDs, one T-Echo Lite and one ThinkNode M5 running an RF-disabled transport. The RAK 1W and Wio e-ink fixture was unavailable. The [controlled RF matrix](physical-test-matrix.md) remains open.

## Administrator checks · physical USB

The T-Echo Lite companion C used stock binary commands with authenticated messaging paused. The Wio OLED repeater B received the resulting frames through the RF-disabled USB driver. The test switched the underlying repeater policy with the hop overlay off. Driver counts confirmed that each login reached B. The checks used disposable credentials and inspected B’s ACL directly.

| Operation | Required evidence | Observed |
| --- | --- | --- |
| Password enrollment in Normal | Administrator login confirmation and a new ACL entry | Passed |
| Same password after revocation in Protected and Locked | Each request reaches B, no admin confirmation, no new entry | Passed in both modes |
| Revoked client retries the old password in Normal after rotation, then after clearing | Both requests reach B without restoring access | Passed in both cases |

The first two write tests stopped on unexpected traffic. The second identified a delayed PATH from the companion. The [USB exchange helper](../../scripts/hil/admin_clock.py) now waits for one direct reciprocal PATH after a flooded login response and checks both driver counters. A missing path or unexpected additional command fails the exchange. The corrected administrator login observed two companion transmissions and one repeater response.

In Normal the enrolled administrator received a successful reply to a temporary rate change. The policy revision increased by one. USB restored the original rate. Both read-only and read-write roles received policy status and an explicit write refusal. The full USB policy status matched before and after each refused command. The temporary grant was revoked, password enrollment was disabled, and B reported Secure at revision 36. C removed the temporary contact and resumed its signed profile.

These are direct USB transport results on bench builds. They do not establish exact release-image behavior, stock phone or Web Serial behavior, Ethernet access, interrupted ACL updates, last-admin recovery or over-air operation.

## Post-release ACL regression tests

The [native ACL suite](../../test/test_hardened_policy/test_repeater_acl.cpp) links the repeater’s ACL implementation and legacy contacts reader against an in-memory filesystem. It covers legacy migration, last-administrator revocation, full-key re-enrollment, corruption of the newest slot and interrupted removal at eight simulated write boundaries. After an interrupted operation the previous permission can remain active. Always verify revocation with `get acl` after reboot and repeat it if necessary.

The tests also exercise USB argument echo and the Ethernet dispatcher’s status command allowlist. Physical Ethernet and Web Serial testing remain open. The USB echo change applies to builds after Alpha 1.
