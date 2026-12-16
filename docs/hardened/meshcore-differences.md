# What MeshCore Hardened changes

[Local trust](project-goals.md) lets each repeater approve clients and forwarding neighbours separately. The [setup guide](mode-setup.md) describes the active profile and its underlying policy.

MeshCore Hardened starts with the [pinned SaveMeshcore snapshot](source-baseline.md) and builds on the stock MeshCore repeater. This inventory covers the firmware and operator-visible differences, including experimental capabilities. The [operator guide](operator-guide.md) provides setup, exact commands, and verification examples for each feature.

## Stock MeshCore foundation

Standard MeshCore supplies LoRa routing and repeaters, device keys and signed adverts, contact import, direct messages, group channels, routing regions, and repeater management. The regular Hardened repeater targets keep those version-one packet formats and existing app workflows for ordinary Normal-mode traffic. The [stock packet reference](../packet_format.md), [payload reference](../payloads.md), and [CLI reference](../cli_commands.md) describe that foundation.

*The three layers show where the capabilities came from.*

```mermaid
flowchart LR
  accTitle: The three layers show where the capabilities came from
  A["MeshCore<br/>Routing, messaging, and contacts"] --> B["SaveMeshcore<br/>Repeater filters and settings"]
  B --> C["Hardened<br/>Local admission, budgets, and recovery"]
```

## Inherited from SaveMeshcore

| Addition | Behavior on a Hardened repeater |
| --- | --- |
| `filter 1byte` | Optionally blocks already-forwarded 1-byte-path floods. Fresh default is off. Zero-hop, direct, and wider paths stay subject to other forwarding checks. |
| `filter data` | Blocks group data `0x06`, reserved unsigned types `0x0C`–`0x0E`, and raw custom `0x0F` during forwarding. Fresh default is on. A saved off setting persists. |
| `filter public` | Optionally blocks stock Public group text and data. Fresh default is off. Checks the Public hash and 16-bit channel MAC, so the hash byte alone is insufficient. |
| Persistent filter settings | `filter` shows all settings. `filter <name>` reads one, and `filter <name> on` or `off` changes it. The separate filter store preserves settings across restarts. |
| Repeater safety limits | Advert path hashes use 2 or 3 bytes, multi-ACKs stay enabled at `1`, loop detection stays on, periodic zero-hop adverts are disabled, and the flood advert interval is disabled or `47`–`168` hours. The repeater repairs out-of-range saved values and rejects invalid writes. |

[Filter reference and exact defaults](repeater_filter_cli.md)

## Added or changed by Hardened

| Area | Difference from stock MeshCore | Where to use it |
| --- | --- | --- |
| Persistent policy | Local allow, deny, and filter rules have persistent IDs with listing, lookup, and targeted deletion. Deny takes precedence for verified keys. Local deleted slots can be reused, and shared deletion checkpoints prevent stale updates from restoring deleted rules. | [Rules and deletion](hardened-repeater-cli.md#persistent-rules) |
| Client and repeater trust | Full-key decisions, verified signed-advert activity counters, and freshness handling. Role changes do not bypass a deny. Activity is bounded and advisory. | [Device trust](hardened-repeater-cli.md#device-trust-and-activity) |
| Operating modes | Normal preserves ordinary operation. Protected requires client approval at ingress. Secure also checks the immediate relay. Locked is the underlying Secure policy. | [Setup](mode-setup.md) |
| Temporary enrollment freeze | A reboot-aware timer inhibits automatic registration, promotion, and new probation entries. Established administrators and explicit local policy changes remain available. | [Enrollment freeze](hardened-repeater-cli.md#locked-mode-and-the-enrollment-freeze) |
| Traffic shaping | Per-type and per-category packet decisions, category airtime budgets, bounded queue admission, and spare packet buffers for local services. Bridge exports also use policy and class budgets where supported. | [Packet and airtime controls](hardened-repeater-cli.md#forwarding-controls-by-packet-type-and-category) |
| Receive work and diagnostics | Early frame and duplicate checks, bounded expensive processing, a verified-advert cache, aggregate drops and work counters, and no new persistent packet journal. | [Diagnostics](hardened-repeater-cli.md#receive-work-and-diagnostics) |
| Administrator permissions | Privileged policy actions require USB or the correct authenticated mesh role. Fresh installs have no admin password. Normal supports configured password enrollment when open. Protected and Locked retain approved admins and restrict new password enrollment. The unauthenticated Ethernet CLI exposes limited read-only information. | [Administration](hardened-repeater-cli.md#administrator-enrollment) |
| Failure recovery | Versioned policy and ACL persistence. Unverified committed policy places forwarding on hold. USB recovery can inspect a known revision, restore or initialize policy, and explicitly resume transit. | [Storage recovery](hardened-repeater-cli.md#policy-storage-recovery) |
| Direct-neighbour notices | An optional private channel receives bounded notices after qualifying signed, zero-hop RF observations. Client notices require an allow. The repeater rejects the stock Public key for notices. | [Notice setup](hardened-repeater-cli.md#private-direct-neighbour-notices) |
| Secondary administration room | Experimental read-only room contact with a separate persisted identity, native signed contact export, on-demand zero-hop advert, and authorized access to current rules. CLI remains the write path. Stock Android room import and replies still need validation. | [Room workflow](hardened-repeater-cli.md#optional-administration-room) |
| Shared policy and subnets | Post-Alpha opt-in development features include separate named subnet membership, signed rule and mode updates, scoped publisher authorization and retirement, authenticated peers, deletion checkpoints, applied-policy confirmations, and bounded snapshot onboarding with reviewed activation. Regions and subnets are separate. | [Shared policy](hardened-repeater-cli.md#shared-policy) |
| Device profiles and tooling | Standard BLE and USB companions, repeaters and room servers. | [Firmware catalog](firmware-catalog.md) · [Test report](five-device-test-report.md) |

The compact LoRa-E5 Mini build omits the optional room and private notices and limits onboarding to the manual path. Configure and verify [manual policy](hardened-repeater-cli.md#manual-policy) on each standalone repeater.

## Messaging and protocol changes

| Traffic | Format | Behaviour |
| --- | --- | --- |
| Normal | Stock version one | Ordinary routing, subject to local filters and policy |
| Signed channel or addressed private text | `0x94` | Original author proof plus a replaceable forwarding proof. Signed channel delivery requires a relay. |
| Direct status | `0xaf` | A pinned client queries one repeater. Evidence describes that repeater only. |
| Companion link | Existing BLE or USB commands | A signed reply confirms private delivery. A forwarded group frame establishes only forwarding. |
| Existing F1 deployments | `0x54`, `0x55` | Separate shared-roster protocol, explicitly disabled before migration |

See the [wire format](hop-lab.md), [companion behaviour](../companion_protocol.md) and [operational limits](alpha-backlog.md). Treat display names, path hashes and unverified key claims as labels only.
