# F1 compatibility and migration

[Configure repeaters and clients by mode](mode-setup.md) · Setup, verification and rollback

**For existing F1 deployments.** For a new installation use [Protected or Secure](mode-setup.md#prepare-local-trust). These F1 limits apply only to the shared-roster service. A companion signs encrypted group text once. Enrolled relays verify the original author and the most recent transmitter, then sign each outgoing fragment. All participants need the same roster. The [Secure mode](project-goals.md) instead relies on local forwarding relationships.

## What changes

Every standard Bluetooth and USB companion, repeater and room-server build enables `MESHCORE_AUTH_FLOOD`. The service and stock export start off. Existing identities, operating mode, ACLs, region database, filters and stock packet types retain their formats. Earlier experimental `gw` bindings do not confer F1 rights. Re-enroll with fresh network and generation values. Directed pilot builds remain separate.

| Effective repeater mode | Service off | Service on | Stock text export |
| --- | --- | --- | --- |
| Normal | Existing MeshCore behavior | Ordinary traffic continues alongside verified broadcasts | Explicit only |
| Protected | Existing Protected rules | Require authorized F1 authors and transmitters. Require fresh allowed adverts without probation. Reject unsigned group transit. | Explicit only |
| Locked | Existing Locked rules | Require author, immediate relay, local identity and all transit checks | Suppressed |
| Legacy restricted | Existing restrictions | No F1 route | Suppressed |

A stricter subnet mode wins. Contact import, admin rights, radio credentials, channel access and signed traffic grants are separate. The original client signs encrypted group text. The last transmitting identity signs its declared path and fragment. This authenticates neither every historical hop nor the person holding the radio. An authorized client can supply its own display name. No private channel password is needed on a relay. F1 adds no signed DMs, arbitrary binary traffic, routing for stock-only intermediate nodes or automatic membership distribution.

## Roles

Companions originate and verify channel text. Repeaters also enforce local RuleStore policy. A room server can relay signed channel traffic independently of its ordinary private room posts. Configure its region and roster over physical serial, bind its own key as a repeater, then use `auth on`. Only active roster entries qualify. Room relays enforce scope and hop limits, suppress stock export and use `auth off` to stop. They have no repeater RuleStore. A room login cannot edit this roster.

## Provision a private test network

Use controlled isolation and disposable identities. Use only a private test region and private channel on an open bench. Any Public-channel interoperability check requires a separate, fully contained setup and explicit approval. Region codes alone do not contain RF. Record radio parameters, duty limits, image hashes, identities by alias, settings, and a known-good return image for each board.

Use USB serial at 115200 with carriage returns. For any companion, connect a local serial terminal before the first binary command after reboot and send `F1 RESCUE` followed by Return. Close the companion app first. Alternatively enter Wio USB Rescue by holding the control button during its startup rescue window. A completely blank volume may request `INITIALIZE EMPTY` over USB. Confirm only for an intentionally blank device. A storage hold requires investigation. Never erase an existing identity to resolve a fault.

On Wio upgrade, preserve both storage volumes. The companion moves legacy identity and preferences to internal storage and contacts, channels and advert records to secondary storage. It verifies copies before removing originals. A failed transfer, conflicting files, an incomplete identity or an orphaned staging file can stop startup. Preserve both copies and investigate offline. Do not select an identity solely by file date. The legacy advert file retains its recorded size during migration.

1. Read `auth key` on each device. Copy **public** values to a local copy of the [inventory](f1-enrollment.csv). Generate one network ID N and a separate G per key and role with `python3 -c 'import secrets; print(secrets.token_hex(16))'` for each value. Use the same records at every verifier. Keep the populated inventory out of Git.
2. On each repeater, use USB or an authenticated administrator session. Check `ver`, `get repeat`, `rules status`, `rules list`, `filter`, `rules traffic type 0x06`, `region get #bench` and `auth status`. Provision a unique administrator credential locally and confirm recovery before restricting traffic. Resolve any existing deny deliberately. Reuse matching local allows. Replace PEER with the other repeater. Omit WIO_B grants only for a receive-only endpoint that never originates traffic.
3. On isolated repeaters configure the region if missing. To prevent ordinary stock transit outside the test scope, deny wildcard and unrelated regions in the isolated profile. Record and restore their original settings. Substitute the placeholders in the commands below.

```text
region put #bench
region allowf #bench
region denyf *
region save
filter data on
rules traffic type 0x06 drop
rules add allow client <A_PK> local
rules add allow client <B_PK> local
rules add allow repeater <PEER_PK> local
```

On **each** participant, including the receiver, provision the same roster. A repeater self-binding requires its own primary key. A remote binding requires a matching role grant on each repeater. Self-binding does not require adding a self-allow. Bind only the roles each verifier needs.

```text
auth net <N>
auth scope #bench
auth bind client <A_PK> <A_G>
auth bind client <B_PK> <B_G>
auth bind repeater <RAK_PK> <RAK_G>
auth bind repeater <SOLAR_PK> <SOLAR_G>
auth on
auth status
auth status 1
auth list
```

Use `auth list 1` or the returned next cursor to continue. Confirm the network, scope, role, occupied slots, active state and storage health. On both managed repeaters set `auth export off`. Keep repeat enabled and start in Normal. Set the transmitting companion in USB Rescue with the following commands.

```text
auth path 2 8
auth rx both
auth tx signed
auth status
reboot
```

Set `auth rx verified` on the receiving companion and reboot. Pair or reconnect the official Android app. Set the same effective scope and provision the same private test channel on both endpoints. Use ordinary channel text. Check the OLED for signed TX. It shows up to 13 scope characters. Verify longer names over USB. An unavailable channel, scope mismatch, exhausted counter, excessive length, or queue pressure returns a send error. BLE OK means local queue admission. A missing fragment prevents delivery. The receiver needs the actual channel key. In `both` mode ordinary messages also appear and the app cannot indicate per-message verification. `verified` suppresses unsigned channel text. The phone's raw RX event can carry up to 173 radio bytes. Record Heard Repeats separately.

## Operate, revoke and recover

- Switch isolated repeaters with `rules mode normal`, `rules mode protected` or `rules mode locked`. Check `rules status`, `auth status` and `get repeat` after every change. Check `auth stats` for fragments, proofs, replay, scope, authorization and budget counters. `auth stats 1` shows jobs, pending frames, successful signed frames, completed signed messages, failed frames and completed exports. `auth stats 2` shows inbox deliveries, storage errors and verified self-echoes. Counters are volatile. A BLE-only Wio accepts read-only USB serial queries from `auth stats` through `auth stats 4` while BLE remains connected. Capture them before a reset. Use USB Rescue for configuration. On physical serial, `auth stats 3` reports incoming signature checks, cumulative and peak verification microseconds and file write attempts. Measure physical page erases separately. On nRF52, `auth stats 4` estimates internal filesystem bytes free (−1 if unknown) and reports the minimum remaining loop-task stack in bytes.
- For a stock edge, select **one** Normal or Protected repeater and use `auth export text`. Return it to `auth export off` after the test. The stock copy preserves the encrypted text and path but has no individual author proof. Export can extend the reach of private ciphertext. No unsigned copy is imported into F1. Multiple independent edges can produce multiple copies. A network-wide exactly-once guarantee is unavailable.
- Use `rules add deny client <A_PK> local` or `rules delete <ALLOW_ID>` on every affected repeater. Use `auth remove client <A_PK>` or `auth remove repeater <PEER_PK>` on all verifiers. A revoked device can still transmit on its own. Re-enrolling the identical record preserves its replay floor. To rotate, remove the old record and bind the same role and key with a fresh G on every verifier. A replaced generation stays retired. A transmission already on air cannot be recalled.
- Change scope with `auth scope #name` on all participants and change the app selection too. Keep the same N and generations. Explicit `auth scope *` requires wildcard permission, positive unscoped hop limit and the app's unscoped selection. Never use wildcard on this isolated-region bench.
- Roll back with `auth export off`, `rules mode normal`, then `auth off` on each repeater, respecting stricter subnet policy. On companions use `auth tx stock`, `auth rx stock`, `auth off`, `reboot`. Check ordinary delivery, identity, login, filters, type-six drop, scope and recorded settings. Keep the original setup if it was stricter. Preserve the journal and keys across firmware rollback.
- **Destructive F1 recovery only.** Repair the storage problem first. On nRF52 while held, physical `auth recover random` generates a new N locally and clears only F1 state. Read N with `auth status 1`. On other platforms preserve a damaged volume for offline recovery. On healthy devices `auth recover <NEW_N>` deliberately replaces the network with a fresh nonzero 32-digit hex value distinct from the current N. A freeze prevents recovery. If multiple devices are damaged, recover each independently first and migrate healthy devices to one new shared N. Generate all-new G values and re-enroll. Recovery disables the service and leaves Wio sending closed until reprovisioning or deliberate stock selection. Never restore old replay files. Coordinated full-volume rollback requires an external trusted checkpoint or fresh enrollment.

## Capacity

STM32 repeaters use a 12-packet pool to keep space for the filesystem and stack on 64 KiB devices. Their compact Ed25519 implementation trades signing speed for flash space. Measure queue pressure and latency on the target hardware.

There are eight slots per device including self, retired generations and disabled records. The four-device roster occupies four. Each repeater needs three remote allows for bidirectional delivery in addition to unrelated policy entries. The existing policy store has 24 total entries. Check `rules list` and `auth status 1` before expansion. There is no eviction. Beyond capacity, plan a separate membership migration. Do not silently drop old replay state.

Signed paths use two-byte hashes with eight hops by default. `auth path 2 12` and `auth path 3 8` are the maximum settings. Local flood limits can be stricter. Name, separator and text together fit 160 UTF-8 bytes. Up to three fragments occupy at most 255 radio bytes each. Four competing partial paths can be retained for ten minutes. Verification admits at most eight fragments per second globally and four per credential. Four pending jobs and a three-packet reserve bound staging. Delivery is best effort. A power cut after commit may consume an undelivered counter. Previously unseen delayed messages within the replay window have no wall-clock expiry.
