# What MeshCore Hardened changes

For the [community Alpha](f1-review.md), all standard roles include [signed multihop channel text](authenticated-flood.md). The earlier directed Public pilot has separate firmware and evidence.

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
| Operating modes | Normal keeps compatible stock traffic with limits. Protected drops unattributable transit and applies 72-hour probation to eligible fresh signed adverts. Locked requires a local allow for verified transit. Legacy Restricted mode remains available for saved configurations. | [Mode commands](hardened-repeater-cli.md#persistent-rules) |
| Temporary enrollment freeze | A reboot-aware timer inhibits automatic registration, promotion, and new probation entries. Established administrators and explicit local policy changes remain available. | [Enrollment freeze](hardened-repeater-cli.md#locked-mode-and-the-enrollment-freeze) |
| Traffic shaping | Per-type and per-category packet decisions, category airtime budgets, bounded queue admission, and spare packet buffers for local services. Bridge exports also use policy and class budgets where supported. | [Packet and airtime controls](hardened-repeater-cli.md#forwarding-controls-by-packet-type-and-category) |
| Receive work and diagnostics | Early frame and duplicate checks, bounded expensive processing, a verified-advert cache, aggregate drops and work counters, and no new persistent packet journal. | [Diagnostics](hardened-repeater-cli.md#receive-work-and-diagnostics) |
| Administrator permissions | Privileged policy actions require USB or the correct authenticated mesh role. Fresh installs have no admin password. Normal supports configured password enrollment when open. Protected and Locked retain approved admins and restrict new password enrollment. The unauthenticated Ethernet CLI exposes limited read-only information. | [Administration](hardened-repeater-cli.md#administrator-enrollment) |
| Failure recovery | Versioned policy and ACL persistence. Unverified committed policy places forwarding on hold. USB recovery can inspect a known revision, restore or initialize policy, and explicitly resume transit. | [Storage recovery](hardened-repeater-cli.md#policy-storage-recovery) |
| Direct-neighbour notices | An optional private channel receives bounded notices after qualifying signed, zero-hop RF observations. Client notices require an allow. The repeater rejects the stock Public key for notices. | [Notice setup](hardened-repeater-cli.md#private-direct-neighbour-notices) |
| Secondary administration room | Experimental read-only room contact with a separate persisted identity, native signed contact export, on-demand zero-hop advert, and authorized access to current rules. CLI remains the write path. Stock Android room import and replies still need validation. | [Room workflow](hardened-repeater-cli.md#optional-administration-room) |
| Shared policy and subnets | Post-Alpha opt-in development features include separate named subnet membership, signed rule and mode updates, scoped publisher authorization and retirement, authenticated peers, deletion checkpoints, applied-policy confirmations, and bounded snapshot onboarding with reviewed activation. Regions and subnets are separate. | [Shared policy](hardened-repeater-cli.md#shared-policy) |
| Device profiles and tooling | Application-only update and rollback procedures for the bench repeaters, a compact LoRa-E5 Mini profile, USB-capable bench companions, standard and pilot firmware packages, nightly builds, and an isolated four-device test runner. | [Release guide](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/RELEASE.md) · [Test report](alpha-test-report.md) |

The compact LoRa-E5 Mini build omits the optional room and private notices and limits onboarding to the manual path. First Alpha uses standalone local policy provisioned and verified per repeater. [First Alpha setup](hardened-repeater-cli.md#first-alpha-manual-policy)

## Messaging and protocol changes

*Ordinary messaging, the lab pilot, and policy exchange use distinct paths.*

```mermaid
flowchart TD
  accTitle: Ordinary messaging, the lab pilot, and policy exchange use distinct paths
  A["Firmware interfaces"] --> B["Stock version one<br/>Normal-mode legacy transit"]
  A --> C["Pilot version two<br/>Signed group text and directed links"]
  A --> D["Post-Alpha management<br/>Scoped policy in version-one control transport"]
```

| Traffic or interface | Format | Change in Hardened |
| --- | --- | --- |
| Stock direct text, stock group text and data, adverts, ACKs, and paths | Existing version-one MeshCore | The core message and packet encoding stays compatible. Repeater policy can restrict forwarding. Ordinary stock group text and data have no verifiable individual sender at transit. Direct text addressed to the repeater can use its existing endpoint authentication for management decisions. |
| Signed stock adverts | Existing version-one advert | Hardened verifies the full signing key for eligible identity decisions. An advert proves the advert’s origin and gives no proof of authorship for a separate stock group message. |
| Neighbour notices and admin room | Standard private group text and room-server formats | Hardened adds notice generation and a read-only room adapter. The private channel key enables channel participation. Administrator authority comes from the approved ACL. |
| Pilot client ingress and directed text | Version-two direct group text, header `0x56` | Dedicated builds add an original Ed25519 author signature, author reference and counter, stage, and per-link authentication. Stock builds do not handle these pilot frames. |
| Pilot peer setup | Version-two direct control, header `0x6e` | Signed challenge, response, and confirmation establish directional sessions for pilot handoffs. This exchange is separate from post-Alpha policy sync. |
| Shared policy and subnet management | Hardened-specific control payloads inside version-one MeshCore transport | Provisioned peers exchange signed shared policy over authenticated directional sessions. Policy payloads use AES-GCM and scoped publisher validation. These control messages are a post-Alpha management protocol. |
| Companion connection to a bench host | Existing stock command handling plus pilot-only opcodes | Dedicated companion builds add bench commands `0xf0`–`0xf4` for signed send, recipient configuration and status, stop, and temporary admin reply capture. The stock companion app uses its existing interface. |

### What the pilot adds to a message

*The author proof stays with the message while each directed link has separate authentication.*

```mermaid
flowchart LR
  accTitle: The author proof stays with the message while each directed link has separate authentication
  A["Author<br/>Sign original group body"] -->|Original author proof| R["R1<br/>Verify author"]
  R -->|Same author proof and R1-to-R2 tag| S["R2<br/>Verify author and link"]
  S -->|Same author proof and R2-to-companion tag| C["Pilot recipient<br/>Verify and deliver"]
```

- **Author proof across the route.** The 64-byte Ed25519 signature covers the body, full author and designated ingress keys, freshness counter, and 16-byte per-run scope. The two repeaters and the receiving pilot companion can verify the same original proof. Route changes leave the signature in place.
- **Separate proof for each handoff.** The directed link adds a 4-byte session reference, 4-byte sequence number, and 16-byte HMAC-SHA-256 tag. The next node checks both the immediate peer and the original author. Repeaters apply their own local policy before forwarding.
- **Smaller usable message budget.** The encoded group body allows up to 147 bytes. The name, separator, and text share up to 139 plaintext bytes. The current sender’s fixed 16-byte bench label leaves 123 bytes of entered text. Maximum ingress is 222 radio bytes. A full handoff with one 2-byte path entry is 248 bytes. The codec maximum is 254 with four entries, within the 255-byte radio limit.
- **The lab uses a private channel.** The `0x11` body marker identifies the pilot profile. The bench sender encrypts with the configured private channel secret and explicitly refuses the stock Public key. Repeaters can verify the author over the ciphertext. The receiving pilot companion also needs the channel secret. The repeater’s Public filter blocks this pilot profile even when the lab channel uses a private secret.
- **Current limits.** The pilot uses one temporary author binding per run, volatile author counters, and fresh local scope. There is no automatic downgrade into stock group traffic. The durable author roster, persistent replay floor, authenticated direct messaging, and additional authenticated packet classes remain future work. Standard legacy group traffic is still available in Normal.

[Byte layout and signed inputs](authenticated-public-wire-format.md) · [Current enrollment and proposed replay storage](authenticated-public-enrollment.md) · [Signed multihop and its trust boundaries](authenticated-flood.md)

### Post-Alpha management control allocations

| First control payload byte | Hardened management use |
| --- | --- |
| `0xA1` | Signed rule update |
| `0xA2`–`0xA3` | Shared deletion checkpoint root and records |
| `0xA4`–`0xA6` | Signed peer challenge, response, and confirmation |
| `0xA7` | Signed subnet operating-mode update |
| `0xA8`–`0xA9` | Applied-policy status query and reply |
| `0xAA`–`0xAC` | Onboarding snapshot query, proof, and chunks |

These are control payload subtypes. The distinct pilot version-two values `0x56` and `0x6e` are packet headers. The production scope for First Alpha excludes automatic policy exchange. [Shared policy commands](hardened-repeater-cli.md#shared-policy) · [Repeater protocol source](https://github.com/WarDaddyLT/MeshCore-Hardened/tree/main/examples/simple_repeater)
