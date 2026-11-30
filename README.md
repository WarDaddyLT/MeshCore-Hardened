# MeshCore Hardened

![MeshCore Hardened project vision showing selective forwarding, private administration, and trusted repeaters.](docs/_assets/MeshCore%20Hardened%20Network%20Infographic.png)

*Project vision. First Alpha uses local policy and the authorized repeater CLI. The illustrated admin room is experimental and read-only, and policy sync is post-Alpha.*

**Keep legitimate messages moving through the repeaters you manage.** MeshCore Hardened adds practical controls for spam, floods, and misconfigured devices on LoRa meshes. Operators can filter traffic, restrict verified clients and peers, and check what a repeater actually forwarded or dropped. Stock MeshCore companions and apps continue to use ordinary messaging in **Normal** mode.

[Get started](#get-started) · [Features and commands](#features-and-commands) · [Messaging compatibility](#messaging-compatibility) · [Bench results](#bench-results) · [Full documentation](docs/readme.md)

## What you get

| Layer | Capabilities |
| --- | --- |
| **MeshCore** | LoRa repeaters, adverts and contact discovery, direct and group messaging, channels, routing regions, and USB or remote management. Stock companions keep their standard app and firmware for ordinary messaging. |
| **SaveMeshcore** | Persistent filters for already-forwarded 1-byte floods, data and custom payloads, and stock Public group traffic. Repeater safety limits cover path hash width, multi-ACKs, loop detection, and advert intervals. |
| **Hardened** | Client and repeater allow and deny rules, Normal/Protected/Locked modes, probation and temporary enrollment freezes, packet and airtime limits, verified neighbour notices, administrator controls, and policy recovery. |

The [complete feature and protocol inventory](docs/meshcore-differences.md) covers additions and behavior changes relative to stock MeshCore, including optional and post-Alpha features.

## Get started

1. **Pick the exact board.** The RAK 1W uses `RAK_3401_repeater`. The ThinkNode M5 uses `ThinkNode_M5_Repeater`. The RAK4631 has a separate target.
2. **Get the firmware.** Download a matching file from [Releases](https://github.com/WarDaddyLT/MeshCore-Hardened/releases) or a development package from [GitHub Actions](https://github.com/WarDaddyLT/MeshCore-Hardened/actions/workflows/firmware-assets.yml). The RAK 1W and ThinkNode M5 build nightly from `main`. Other boards and lab pilot targets are available on demand. Check `SHA256SUMS.txt` before flashing.
3. **Back up and flash.** Use the board’s application update procedure to preserve identity and settings. Supported nRF52 bootloaders use UF2 or a serial DFU ZIP. ThinkNode M5 uses an application BIN for an existing compatible layout or a merged BIN for initial installation. [Firmware formats, local builds, and release guide](RELEASE.md)
4. **Check and configure over USB.** Open the serial console at **115200 baud** with a carriage return line ending. Use the commands below to confirm the firmware, radio settings, filters, and operating mode. Match the network’s radio settings, then use Normal for initial checkout. [Repeater setup and recovery](docs/hardened-repeater-cli.md#first-alpha-manual-policy)

```text
ver
get radio
filter
rules status
```

## Features and commands

### Filter traffic before it spreads

| Inherited SaveMeshcore filter | Fresh default | How to use it |
| --- | --- | --- |
| **1-byte floods** | Off | `filter 1byte on` drops already-hopped floods with 1-byte path hashes. Zero-hop and direct packets still follow the other forwarding checks. |
| **Data and custom packets** | On | `filter data on` blocks group data, reserved unsigned types, and raw custom payloads during forwarding. |
| **Stock Public channel** | Off | `filter public on` blocks group text and data that match the default Public channel. |

Run `filter` to view all three settings. Use `off` to disable a filter. Hardened also enforces the inherited settings for 2- or 3-byte advert paths, one extra multi-ACK, loop detection, disabled periodic zero-hop adverts, and flood advert intervals of `0` or `47`–`168` hours. [SaveMeshcore filters and limits](docs/repeater_filter_cli.md)

Hardened adds more selective controls. Review the current policy with `rules traffic`. For example, cap group text at 30 forwarding candidates per minute with `rules traffic category group-text limit 30`. Use `rules drops group-text` to see category drops and `rules airtime` to inspect its configured airtime share. [Packet and airtime controls](docs/hardened-repeater-cli.md#forwarding-controls-by-packet-type-and-category)

### Control participation by key and mode

| Mode | When to use it | Command |
| --- | --- | --- |
| **Normal** | Keep ordinary stock messaging available, with filters and verified-key bans in force. | `rules mode normal` |
| **Protected** | Drop unattributable transit. Eligible new keys start at zero forwarding allowance after a fresh signed advert. The allowance grows over 72 hours of powered-on time. | `rules mode protected` |
| **Locked** | During an incident, limit eligible verified transit to explicitly approved keys. | `rules mode locked` |

Use `rules add deny client <full-public-key> local` to deny a verified client. Use `rules add allow repeater <full-public-key> local` to approve a verified repeater. Both rule types support either role. Check `rules list`, save the returned rule ID, and use `rules delete <rule-id>` to remove it. A deny takes precedence over an allow. `rules freeze start 60` temporarily blocks new automatic enrollment for 60 minutes while approved administrators retain access. [Trust, probation, and enrollment freeze](docs/hardened-repeater-cli.md#persistent-rules)

### Manage and observe your repeaters

| Feature | How to use it |
| --- | --- |
| **Administrator access** | From USB, approve a full key with `setperm <full-public-key> 3` or use the MeshCore web configurator’s **Access control** panel. Review with `get acl`. Password-based enrollment is available when configured in Normal and open for enrollment. |
| **Private neighbour notices** | Provision a private notification channel over USB and use `neighbours status` to check it. Notices are limited to qualifying signed adverts received directly. |
| **Diagnostics and recovery** | Use `rules status`, `rules drops`, and `rules work` for policy and forwarding diagnostics. Use `rules recovery` over USB if stored policy cannot be verified. |

For First Alpha, apply and verify local rules on each repeater that should enforce them. The optional read-only admin room and post-Alpha shared-policy features are described in the [Hardened CLI guide](docs/hardened-repeater-cli.md).

## Messaging compatibility

**Ordinary traffic keeps the stock MeshCore wire format.** A repeater can tie a signed advert to a public key, but ordinary stock group text and data carry no verifiable individual sender key. Use channel, type, or category controls for that traffic. Protected and Locked drop unattributable transit, including ordinary group text on private channels.

**Authenticated group text is a separate pilot profile.** Dedicated repeater and companion builds sign the original group-text body and authenticate each directed handoff. The receiving pilot companion verifies the author and the final repeater link before delivery. The pilot uses version-two frames, fresh per-run scope, and temporary key bindings. See the [messaging changes](docs/meshcore-differences.md#messaging-and-protocol-changes) and [wire format](docs/authenticated-public-wire-format.md).

## Bench results

Testing uses two managed repeaters and two companions on an isolated LoRa bench. The report records firmware hashes, route evidence, and results by mode.

| What was tested | What the bench observed |
| --- | --- |
| **Stock group forwarding** | The repeaters forwarded eligible stock group text in Normal, held it in Protected and Locked, and resumed forwarding on return to Normal. |
| **Legitimate traffic during bounded stock traffic** | Authorized pilot control traffic continued before, during, and after the stock traffic within the 45-second acceptance window. |
| **Admin authorization** | Both repeaters answered approved admins and refused unauthorized reads in all three modes. Stock password login enrolled new keys only in Normal. |
| **Authenticated delivery and revocation** | Earlier task builds verified both repeater handoffs, one authenticated message at the receiving companion, and client and peer revocation. |
| **Integrated candidate** | Signed ingress and both repeater directions passed in all three modes. The mixed-mode run was interrupted. Remaining exact-image checks still gate the Alpha release. |

[Full results and firmware hashes](docs/alpha-test-report.md) · [Physical test matrix](docs/physical-test-matrix.md) · [Release readiness](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/29)

Based on a [pinned SaveMeshcore snapshot](docs/source-baseline.md). [MIT license](license.txt). Developed with AI assistance under author supervision.
