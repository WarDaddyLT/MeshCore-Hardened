# MeshCore Hardened

**Community Alpha · v0.1.0-alpha.1** · [Install and field-test](docs/hardened/f1-review.md) · [Configure signed multihop](docs/hardened/authenticated-flood.md)

Every standard release role includes opt-in signed channel text. Bluetooth and USB companions sign and verify, repeaters apply local forwarding rules, and enrolled room servers can relay signed frames. Hardware coverage varies by target.

![MeshCore Hardened project vision showing selective forwarding, private administration, and trusted repeaters.](docs/hardened/_assets/MeshCore%20Hardened%20Network%20Infographic.png)

*Project vision. First Alpha uses local policy and the authorized repeater CLI. The illustrated admin room is experimental and read-only, and policy sync is post-Alpha.*

**Keep legitimate messages moving through the repeaters you manage.** MeshCore Hardened adds practical controls for spam, floods, and misconfigured devices on LoRa meshes. Operators can filter traffic, restrict verified clients and peers, and check what a repeater actually forwarded or dropped. Stock MeshCore companions and apps continue to use ordinary messaging in **Normal** mode.

[Firmware catalog](docs/hardened/firmware-catalog.md) · [Get started](#get-started) · [Operator guide](docs/hardened/operator-guide.md) · [Operating modes](#operating-modes) · [Features and commands](#features-and-commands) · [Common incidents](#respond-to-common-incidents) · [Messaging compatibility](#messaging-compatibility) · [Bench results](#bench-results) · [Full documentation](docs/readme.md)

## What you get

| Layer | Capabilities |
| --- | --- |
| **MeshCore** | LoRa repeaters, adverts and contact discovery, direct and group messaging, channels, routing regions, and USB or remote management. Stock companions keep their standard app and firmware for ordinary messaging. |
| **SaveMeshcore** | Persistent filters for already-forwarded 1-byte floods, data and custom payloads, and stock Public group traffic. Repeater safety limits cover path hash width, multi-ACKs, loop detection, and advert intervals. |
| **Hardened** | Client and repeater allow and deny rules, Normal/Protected/Locked modes, probation and temporary enrollment freezes, packet and airtime limits, verified neighbour notices, administrator controls, and policy recovery. |

The [feature and protocol inventory](docs/hardened/meshcore-differences.md) lists additions and behavior changes relative to stock MeshCore. The [operator guide](docs/hardened/operator-guide.md) covers how to configure, verify, and undo each feature, including optional and post-Alpha features.

## Firmware downloads

**The full release suite covers 430 configured targets** across repeater, Bluetooth companion, USB companion, and room-server firmware. Pick the exact board and role from the [firmware catalog](docs/hardened/firmware-catalog.md). All configured release roles are available for on-demand builds.

[Releases](https://github.com/WarDaddyLT/MeshCore-Hardened/releases) · [On-demand and nightly builds](https://github.com/WarDaddyLT/MeshCore-Hardened/actions/workflows/firmware-assets.yml) · [Image formats and release guide](RELEASE.md)

## Get started

1. **Download firmware** for your board and role from the [full catalog](docs/hardened/firmware-catalog.md). Verify its SHA-256 against `SHA256SUMS.txt`.
2. **Back up and flash.** Use the board’s application update procedure to preserve identity and settings. Supported nRF52 bootloaders use UF2 or a serial DFU ZIP. ESP32 targets typically offer an application BIN for an existing compatible layout and a merged BIN for initial installation. [Firmware formats, local builds, and release guide](RELEASE.md)
3. **Configure your role.** Follow the setup for a [repeater](docs/hardened/operator-guide.md#set-up-a-repeater), [Bluetooth or USB companion](docs/hardened/operator-guide.md#set-up-bluetooth-and-usb-companions), or [room server](docs/hardened/operator-guide.md#set-up-a-standalone-room-or-inspect-the-experimental-admin-room).

For a repeater quick check, open USB serial at **115200 baud** with a carriage return line ending. Run these read-only commands, match the network’s radio settings, and use Normal for initial checkout.

```text
ver
get radio
filter
rules status
```

For a companion, pair the Bluetooth or USB image with the appropriate app or host, match the repeater’s radio settings, and import contacts or channels. For example, use `advert.zerohop` on the repeater to introduce it to a nearby companion, then check the imported key against `get public.key`. The [operator guide](docs/hardened/operator-guide.md) walks through repeater, client, and room setup and gives a working example for each feature.

## Features and commands

### Filter traffic before it spreads

| Inherited SaveMeshcore filter | Fresh default | How to use it |
| --- | --- | --- |
| **1-byte floods** | Off | `filter 1byte on` drops already-hopped floods with 1-byte path hashes. Zero-hop and direct packets still follow the other forwarding checks. |
| **Data and custom packets** | On | `filter data on` blocks group data, reserved unsigned types, and raw custom payloads during forwarding. |
| **Stock Public channel** | Off | `filter public on` blocks group text and data that match the default Public channel. |

Run `filter` to view all three settings. Use `off` to disable a filter. Hardened also enforces the inherited settings for 2- or 3-byte advert paths, one extra multi-ACK, loop detection, disabled periodic zero-hop adverts, and flood advert intervals of `0` or `47`–`168` hours. [SaveMeshcore filters and limits](docs/hardened/repeater_filter_cli.md)

Hardened adds more selective controls. Review the current policy with `rules traffic`. For example, cap group text at 30 forwarding candidates per minute with `rules traffic category group-text limit 30`. Use `rules drops group-text` to see category drops and `rules airtime` to inspect its configured airtime share. [Packet and airtime controls](docs/hardened/hardened-repeater-cli.md#forwarding-controls-by-packet-type-and-category)

### Operating modes

**Normal** is the default for everyday use. It forwards eligible stock MeshCore traffic, including ordinary group messages whose sender the repeater cannot verify. Configured packet filters, verified-key bans, and forwarding limits still apply. Set it with `rules mode normal`.

**Protected** drops traffic whose sender the repeater cannot verify. A fresh signed advert from an eligible new client or repeater starts probation. The share of its eligible adverts that may be forwarded grows from zero to the full probation allowance over 72 hours of repeater uptime. Stock group messages remain blocked, even on private channels. Set it with `rules mode protected`.

**Locked** restricts forwarding of signed client and repeater adverts to explicitly allowlisted keys. A deny rule still takes precedence, and completing Protected probation does not grant Locked access. Previously enrolled administrators retain authenticated local management access in both modes. Set it with `rules mode locked`.

![MeshCore Hardened operating modes comparing Normal, Protected, and Locked](docs/MeshCore_Hardened_Brand_Kit/diagrams/01-operating-modes.png)

Use `rules add deny client <full-public-key> local` to deny a verified client. Use `rules add allow repeater <full-public-key> local` to approve a verified repeater. Both rule types support either role. Check `rules list`, save the returned rule ID, and use `rules delete <rule-id>` to remove it. A deny takes precedence over an allow. `rules freeze start 60` temporarily blocks new automatic enrollment for 60 minutes while approved administrators retain access. [Trust, probation, and enrollment freeze](docs/hardened/hardened-repeater-cli.md#persistent-rules)

### Manage and observe your repeaters

| Feature | How to use it |
| --- | --- |
| **Administrator access** | From USB, approve a full key with `setperm <full-public-key> 3` or use the MeshCore web configurator’s **Access control** panel. Review with `get acl`. Password-based enrollment is available when configured in Normal and open for enrollment. |
| **Private neighbour notices** | Provision a private notification channel over USB and use `neighbours status` to check it. Notices are limited to qualifying signed adverts received directly. |
| **Diagnostics and recovery** | Use `rules status`, `rules drops`, and `rules work` for policy and forwarding diagnostics. Use `rules recovery` over USB if stored policy cannot be verified. |

For First Alpha, apply and verify local rules on each repeater that should enforce them. The optional read-only admin room and post-Alpha shared-policy features are described in the [Hardened CLI guide](docs/hardened/hardened-repeater-cli.md).

## Respond to common incidents

| Situation | What to do | Expected outcome |
| --- | --- | --- |
| You know the public key of an abusive client or misconfigured device. | Check it with `rules device client <key>`. Run `rules add deny client <key> local` on each repeater that should enforce the ban. Verify the decision and save the returned rule ID. | Those repeaters block eligible traffic attributable to the key. The deny wins over an allow. |
| A trusted repeater should stop carrying protected traffic. | Run `rules add deny repeater <key> local` on each managed repeater that should reject it. Verify with `rules device repeater <key>`. | Authenticated pilot links from that peer are refused where the deny applies. Ordinary legacy transit still follows its observable packet policy. |
| Spam is on stock Public, or it carries no verifiable sender key. | Use `filter public on` for stock Public. For category-wide pressure, use `rules traffic category group-text limit 30`. Check `rules drops group-text` and test ordinary messaging you still want to carry. | The repeater filters Public or caps group-text forwarding. Unattributed senders in the same category share its budget. |
| A bad actor floods with data or raw custom packets. | Check `filter data` and enable it with `filter data on` if appropriate. Check `rules drops` and confirm an unaffected traffic class still forwards. | The inherited filter drops group data, reserved unsigned types, and raw custom traffic without applying a blanket group-text ban. |
| A banned client keeps returning with new keys. | Use `rules mode protected` and check `rules device client <new-key>` after a fresh signed advert. Use `rules freeze start 60` to pause new automatic enrollment for 60 minutes if the incident is active. | A replacement starts at zero probation allowance. During the freeze, new automatic probation and password enrollment are held. |
| You need to contain an incident around one repeater. | First add local allows for the verified keys you want to keep. Run `rules mode locked` on that repeater and verify `rules status`. Restore with `rules mode normal` when ready. | That repeater forwards only eligible attributable traffic from explicitly approved keys. Apply the same policy separately on any other repeater that needs it. |
| An administrator loses a radio or knows an old enrollment password. | Over USB, run `setperm <key> 0` and confirm with `get acl`. Rotate the enrollment password with `password <new-password>` or clear it with `password`. | The old key loses administrator authority. The old password can no longer enroll it again in Normal. |
| The repeater holds forwarding after a storage problem. | Over USB, run `rules recovery`. If a verified revision is available, run `rules recover <revision>`, review `rules list` and `rules status`, then run `rules resume`. | Forwarding resumes with the reviewed rules once recovery is complete. |

Hardened enforces these decisions on repeaters you manage. Direct RF reception and unmanaged repeaters can still carry traffic outside that policy. See the [operator guide](docs/hardened/operator-guide.md) for setup, verification, and rollback examples.

## Messaging compatibility

**Ordinary traffic keeps the stock MeshCore wire format.** A repeater can tie a signed advert to a public key, but ordinary stock group text and data carry no verifiable individual sender key. Use channel, type, or category controls for that traffic. Protected and Locked drop unattributable transit, including ordinary group text on private channels.

**The earlier directed Public pilot is separate from signed multihop.** Dedicated repeater and companion builds sign the original group-text body and authenticate each directed handoff. The receiving pilot companion verifies the author and the final repeater link before delivery. The pilot uses version-two frames, fresh per-run scope, and temporary key bindings. See the [messaging changes](docs/hardened/meshcore-differences.md#messaging-and-protocol-changes) and [wire format](docs/hardened/authenticated-public-wire-format.md).

## Earlier bench results

The isolated LoRa bench uses a RAK 1W and ThinkNode M5 as repeaters, plus two companions. The report records firmware hashes, route evidence, and results by mode.

| What was tested | What the bench observed |
| --- | --- |
| **Stock group forwarding** | The repeaters forwarded eligible stock group text in Normal, held it in Protected and Locked, and resumed forwarding on return to Normal. |
| **Legitimate traffic during bounded stock traffic** | Authorized pilot control traffic continued before, during, and after the stock traffic within the 45-second acceptance window. |
| **Admin authorization** | Both repeaters answered approved admins and refused unauthorized reads in all three modes. Stock password login enrolled new keys only in Normal. |
| **Authenticated delivery and revocation** | Earlier task builds verified both repeater handoffs, one authenticated message at the receiving companion, and client and peer revocation. |
| **Integrated candidate** | Signed ingress and both repeater directions passed in all three modes. The mixed-mode run was interrupted. Remaining exact-image checks still gate the Alpha release. |

[Full results and firmware hashes](docs/hardened/alpha-test-report.md) · [Physical test matrix](docs/hardened/physical-test-matrix.md) · [Release readiness](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/29)

Based on a [pinned SaveMeshcore snapshot](docs/hardened/source-baseline.md). [MIT license](license.txt). Developed with AI assistance under author supervision.
