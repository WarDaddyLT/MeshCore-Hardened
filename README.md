# MeshCore Hardened

**Community Alpha preparation** · [Release status](RELEASE.md) · [Setup by mode](docs/hardened/mode-setup.md) · [Test evidence](docs/hardened/five-device-test-report.md)

MeshCore Hardened lets each repeater operator decide which clients and neighbouring repeaters can use their node. Recipients can verify the original author independently of the relay. Normal preserves ordinary MeshCore messaging. Standard builds include Protected and Secure, activated explicitly on each device.

**Before field testing**, match the profile at both endpoints and every relay, synchronize UTC, and use at least one repeater for signed channel messages. Signed messages can lead each receiver’s clock by up to five seconds. Older builds reject any lead. Use [signed clock recovery](docs/hardened/mode-setup.md#signed-multi-hop-recovery) for a reset repeater. Keep USB access for configuration. See [Alpha limitations](docs/hardened/alpha-backlog.md).

[Firmware catalog](docs/hardened/firmware-catalog.md) · [Get started](#get-started) · [Operating modes](#operating-modes) · [Operator guide](docs/hardened/operator-guide.md) · [Full documentation](docs/readme.md)

## What you get

| Layer | Capabilities |
| --- | --- |
| **MeshCore** | LoRa repeaters, adverts and contact discovery, direct and group messaging, channels, routing regions, and USB or remote management. Stock companions keep their standard app and firmware for ordinary messaging. |
| **SaveMeshcore** | Persistent filters for already-forwarded 1-byte floods, data and custom payloads, and stock Public group traffic. Repeater safety limits cover path hash width, multi-ACKs, loop detection, and advert intervals. |
| **Hardened** | Client and repeater allow and deny rules, Protected and Secure forwarding, probation and temporary enrollment freezes, packet and airtime limits, verified neighbour notices, administrator controls, and policy recovery. |

The [feature and protocol inventory](docs/hardened/meshcore-differences.md) lists additions and behavior changes relative to stock MeshCore. The [operator guide](docs/hardened/operator-guide.md) covers how to configure, verify, and undo each feature, including optional and post-Alpha features.

## Firmware downloads

**The full release suite covers 430 configured targets** across repeater, Bluetooth companion, USB companion, and room-server firmware. Pick the exact board and role from the [firmware catalog](docs/hardened/firmware-catalog.md). All configured release roles are available for on-demand builds. Check the [release status](RELEASE.md) before installing an image.

[Releases](https://github.com/WarDaddyLT/MeshCore-Hardened/releases) · [On-demand and nightly builds](https://github.com/WarDaddyLT/MeshCore-Hardened/actions/workflows/firmware-assets.yml) · [Image formats and release guide](RELEASE.md)

## Get started

[Configure repeaters and clients by mode](docs/hardened/mode-setup.md) for setup steps, checks and rollback.

1. **Choose your board and role** in the [catalog](docs/hardened/firmware-catalog.md) and obtain the matching development artifact from the build workflow. Verify its SHA-256 against `SHA256SUMS.txt`.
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

| Profile | Repeater after provisioning | Companion |
| --- | --- | --- |
| Normal | Hop service and F1 off, `rules mode normal` | Stock messaging |
| Protected | `rules mode protected` then `auth hop protected`. Require local client approval at ingress. Valid relay proofs need no individual relay grant. | `auth hop protected` |
| Secure | `rules mode locked` then `auth hop secure`. Also require local approval of the immediate Secure relay. | `auth hop secure` and pin each approved final repeater |

**Locked is a repeater policy.** It does not activate Secure. Follow the [setup guide](docs/hardened/mode-setup.md#prepare-local-trust) for scope, grants, client bindings and rollback. Verify both `rules status` and `auth status`. Advert probation never authorizes signed client messages.

Use `rules add deny client <full-public-key> local` to deny a verified client. Use `rules add allow repeater <full-public-key> local` to approve a verified repeater. Both rule types support either role. Check `rules list`, save the returned rule ID, and use `rules delete <rule-id>` to remove it. A deny takes precedence over an allow. `rules freeze start 60` temporarily blocks new automatic enrollment for 60 minutes while approved administrators retain access. [Trust, probation, and enrollment freeze](docs/hardened/hardened-repeater-cli.md#persistent-rules)

### Manage and observe your repeaters

| Feature | How to use it |
| --- | --- |
| **Administrator access** | From USB, approve a full key with `setperm <full-public-key> 3` or use the MeshCore web configurator’s **Access control** panel. Review with `get acl`. Password-based enrollment is available when configured in Normal and open for enrollment. |
| **Private neighbour notices** | Provision a private notification channel over USB and use `neighbours status` to check it. Notices are limited to qualifying signed adverts received directly. |
| **Diagnostics and recovery** | Use `rules status`, `rules drops`, and `rules work` for policy and forwarding diagnostics. Use `rules recovery` over USB if stored policy cannot be verified. |

Apply and verify local rules on each repeater that should enforce them. The optional read-only admin room and post-Alpha shared-policy features are described in the [Hardened CLI guide](docs/hardened/hardened-repeater-cli.md).

## Respond to common incidents

| Situation | What to do | Expected outcome |
| --- | --- | --- |
| You know the public key of an abusive client or misconfigured device. | Check it with `rules device client <key>`. Run `rules add deny client <key> local` on each repeater that should enforce the ban. Verify the decision and save the returned rule ID. | Those repeaters block eligible traffic attributable to the key. The deny wins over an allow. |
| A trusted repeater should stop carrying protected traffic. | Run `rules add deny repeater <key> local` on each managed repeater that should reject it. Verify with `rules device repeater <key>`. | The local deny blocks signed handoffs from that identity. Apply it separately at every affected neighbour. |
| Spam is on stock Public, or it carries no verifiable sender key. | Use `filter public on` for stock Public. For category-wide pressure, use `rules traffic category group-text limit 30`. Check `rules drops group-text` and test ordinary messaging you still want to carry. | The repeater filters Public or caps group-text forwarding. Unattributed senders in the same category share its budget. |
| A bad actor floods with data or raw custom packets. | Check `filter data` and enable it with `filter data on` if appropriate. Check `rules drops` and confirm an unaffected traffic class still forwards. | The inherited filter drops group data, reserved unsigned types, and raw custom traffic without applying a blanket group-text ban. |
| A client returns with a new key. | Inspect the local grant list. In Secure, verify adjacent relay grants as well. | A new identity inherits no grant. Protected accepts unknown signed relays, so it cannot enforce infrastructure trust. |
| A signed message disappears. | Compare UTC, local profile, scope, client grants and final relay pins. Check `auth hop clock` over USB. | Use [signed multi-hop or direct recovery](docs/hardened/mode-setup.md#restart-and-clock-recovery) for a reset clock. Retry with fresh text after the restart hold. |
| An administrator loses a radio or knows an old enrollment password. | Over USB, run `setperm <key> 0` and confirm with `get acl`. Rotate the enrollment password with `password <new-password>` or clear it with `password`. | The old key loses administrator authority. The old password can no longer enroll it again in Normal. |
| The repeater holds forwarding after a storage problem. | Over USB, run `rules recovery`. If a verified revision is available, run `rules recover <revision>`, review `rules list` and `rules status`, then run `rules resume`. | Forwarding resumes with the reviewed rules once recovery is complete. |

Hardened enforces these decisions on repeaters you manage. Direct RF reception and unmanaged repeaters can still carry traffic outside that policy. See the [operator guide](docs/hardened/operator-guide.md) for setup, verification, and rollback examples.

## Messaging compatibility

Normal supports ordinary MeshCore messaging subject to local filters. Protected and Secure support scoped channel text and addressed private text between configured Hardened devices. Private discovery and learned routes use signed replies. A forwarding indication cannot establish recipient delivery. An enrolled administrator can request signed login and [clock recovery](docs/hardened/mode-setup.md#signed-multi-hop-recovery). General CLI forwarding remains unavailable over signed hops. The two-relay recovery test ran on a host. Physical end-to-end recovery is still unverified.

Keep existing [F1 profiles](docs/hardened/authenticated-flood.md) separate. Switching requires explicit local configuration. See [installation and rollback](docs/hardened/mode-setup.md#prepare-local-trust).

## Validation

The [five-board report](docs/hardened/five-device-test-report.md) covers two USB companions and three Wio repeaters using a simulated radio on physical devices. It includes the [clock experiment](docs/hardened/five-device-test-report.md#controlled-clock-comparison), host regression, production build sample and outstanding tests. The full catalog lists configured targets. Verify actual artifacts against the release inventory.
