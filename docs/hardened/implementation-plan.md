# Implementation plan

Build and flash development firmware as each feature lands. Formal native and four-device hardware testing follow feature implementation.

*The work builds from the imported baseline to validation on real devices.*

```mermaid
flowchart LR
  accTitle: The work builds from the imported baseline to validation on real devices
  S["Pinned baseline"] --> F["Firmware features and board builds"]
  F --> N["Native regression"]
  F --> R["Four-device LoRa bench"]
  N --> E["Release evidence"]
  R --> E
```

First Alpha uses local policy entered and verified on each standalone repeater through the authorized admin CLI. Named subnets, subnet onboarding, automatic policy distribution, and remote applied-policy confirmation move to the post-Alpha milestone. Validate local policy installation, readback, and persistence alongside the physical bad-actor and legitimate-delivery checks. [Manual workflow](hardened-repeater-cli.md#first-alpha-manual-policy)

First Alpha includes the authenticated Public group-text pilot with dedicated companion firmware. Keep ordinary stock traffic in Normal. The pilot uses manually installed full keys, original-author proofs that survive each hop, and authenticated directed repeater handoffs. [Protocol and acceptance plan](authenticated-messaging-plan.md)

| Phase | Status | Scope |
| --- | --- | --- |
| Source baseline | VERIFIED | Pinned [SaveMeshcore snapshot](source-baseline.md) in the independent MeshCore Hardened repository. |
| RAK3401 development build | VERIFIED | `pio run -e RAK_3401_repeater` produced `.pio/build/RAK_3401_repeater/firmware.zip` with all firmware features below. Flash usage is 439,968 bytes (54.0%) and static RAM usage is 48,716 bytes (20.7%). |
| Rule store and CLI | VERIFIED (build) | Persistent allow, deny and filter rules, stable IDs, pagination, durable deletion records and existing repeater CLI role checks. |
| Packet policy | VERIFIED (build) | Verified-identity enforcement, existing packet filters, type and category forwarding limits, and aggregate drop counters. |
| Normal and legacy mode migration | IN PROGRESS (RF validation pending) | Normal preserves the stock forwarding and enrollment paths. Saved open settings read as Normal and saved restrictions remain active. |
| RF forwarding airtime and queue limits | IN PROGRESS (RF validation pending) | Separate RF airtime budgets and outstanding queue limits by category, reserved packet buffers for local service, and per-category admission counters. The controlled comparison against the pinned baseline is pending. |
| Bounded receive work | IN PROGRESS (RF validation pending) | Early frame and duplicate checks, bounded verification and delayed queues, and volatile diagnostics instead of a persistent packet log. CPU, queue and airtime measurements under controlled RF load are pending. |
| Device trust and activity | IN PROGRESS (RF validation pending) | Persistent full-key trust rules, denies across advertised roles, and bounded recent advert counts and quotas in RAM. Legacy traffic still uses category controls. |
| Protected mode | IN PROGRESS (RF validation pending) | Drops unattributable transit, keeps authenticated management available, and applies a bounded 72-hour probation to fresh verified RF keys. |
| Locked mode and enrollment freeze | IN PROGRESS (RF validation pending) | Fresh allowlisted transit, persistent independent freeze, conservative expiry, and local operator recovery. |
| Direct-neighbour notifications | VERIFIED (build) | Private-channel notices for verified zero-hop observations, with a bounded deduplication table and send interval. |
| Policy synchronization | POST-ALPHA | Signed, encrypted global and regional updates between provisioned repeaters, including deletion records and explicit reconciliation. Builds exist. |
| Scoped publishing authority | POST-ALPHA | Scoped publisher grants and durable retirement for a compromised origin. |
| Authenticated policy peers | POST-ALPHA | Fresh signed proofs establish directional session keys. Accepted policy requires both an authenticated peer and the original authorized publisher's signature. |
| Named subnet onboarding hold | POST-ALPHA | New subnet assignments durably hold radio and bridge transit until reviewed activation. |
| Subnet mode propagation | POST-ALPHA | Signed mode changes fit one control payload and stay within the configured subnet. A member retains its committed revision across reboot and partitions. Local restrictions can keep its effective mode stricter. |
| Applied-policy confirmation | POST-ALPHA | On-demand authenticated subnet status distinguishes a recent matching reply from stale and unknown peers. Re-established sessions queue current policy and eligible deletion checkpoints. |
| Manual standalone policy | IN PROGRESS (RF validation pending) | Apply local policy on both repeaters through the authorized admin CLI and verify readback and persistence. |
| Peer onboarding | POST-ALPHA | An authenticated peer can supply a signed, scoped snapshot in bounded blocks. Verified staging preserves the forwarding hold. |
| Verified subnet onboarding activation | POST-ALPHA | Revision-bound review and durable activation of a named subnet. |
| Optional room identity | VERIFIED (build) | Separate persistent room identity, signed contact export, and a read-only room adapter. It defaults off pending stock Android validation. |
| Authenticated Public group-text pilot | IMPLEMENTED AS A LAB PILOT | Dedicated builds implement signed client ingress, directed repeater handoff, and verified companion delivery. Mixed task builds passed the agreed coverage. Exact-image acceptance and durable author replay recovery remain open. [Protocol and remaining work](authenticated-messaging-plan.md) |
| RAK3401 development flash | VERIFIED | USB DFU completed. The repeater returned in application mode and responded to `rules status` with revision 0, open mode, and capacity for 24 records. |
| Formal validation and release | IN PROGRESS | See the [Alpha test report](alpha-test-report.md) for the latest host and physical results. The [Alpha release issue](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/29) tracks the remaining exact-image RF matrix and stock Android checks. |

Run the host regression suite from the repository root.

```sh
pio test -e native -e native_kiss_modem -e native_savemesh -e native_savemesh_prefs -e native_hardened
```

An earlier development branch passed 83 native tests. The integrated candidate recorded in the [Alpha test report](alpha-test-report.md) passed 88. The hardened suite exercises the production rule store, peer session, receive checks, probation ledger, and airtime budgets with real Ed25519 and SHA-256 and a fault-injecting filesystem. Physical LoRa and Android behavior remain separate release checks.

The firmware CLI and the development limits are documented in the [repeater CLI guide](hardened-repeater-cli.md).

## Release progress

Track release readiness by the evidence in the following issues. Design documents, merged implementation, native test results, and exact-image hardware results record different milestones. Parent issues summarize their children.

*Release evidence comes from distinct checks that answer different questions.*

```mermaid
flowchart TD
  accTitle: Release evidence comes from distinct checks that answer different questions
  A["Release evidence"] --> N["Native regression and protocol vectors"]
  A --> R["Stock RF service and routed comparison"]
  A --> B["Board resources and rollback"]
  A --> P["Authenticated Public pilot delivery and revocation"]
  A --> H["Artifact hashes, release notes, and publication"]
```

| Release evidence | Source of record |
| --- | --- |
| Final native regression and authenticated protocol vectors | [MSHCHRD-25](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/25) |
| Stock-client bad-actor containment and continued legitimate service | [MSHCHRD-27](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/27), including the [routed baseline comparison](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/72) |
| Exact-image board, resource, upgrade, and rollback evidence | [MSHCHRD-28](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/28) |
| Authenticated Public delivery, replay resistance, and local revocation across two hops | [MSHCHRD-92](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/92) |
| Verified artifact hashes, release notes, and publication | [MSHCHRD-29](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/29) |

### Blacklist RF bench

The RAK3401 detected the enrolled ThinkNode M5 from a signed zero-hop advert. The M5 ran the official MeshCore USB companion v1.18.0 build. Captures matched the RAK3401's hop hash for the M5's signed flood advert before adding a deny rule and after deleting it. With the deny rule active, the RAK3401 recorded one identity drop and zero flood transmissions for the advert trial.

The RAK3401 forwarded private group text before, during, and after the deny. The captures matched the temporary channel and the RAK3401's hop hash. Legacy group text carries no cryptographically verifiable sender identity for a transit repeater.

The T-Echo Lite Kit accepted official firmware updates over DFU but did not answer companion queries over USB. The RAK3401's USB console applied and removed the test rules, so the T-Echo remote admin flow remains pending. Cleanup restored the repeater's previous forwarding and notification settings, cleared the temporary M5 channel, and left no active test rules. The two test deletion records remain in the rule store.

## First-alpha bench builds

The SaveMeshcore builds use the [pinned source snapshot](source-baseline.md) from import commit `0bf5d85388fb98bd0b392301776786b56c31079b`. The installed Hardened pair uses build commit `352c496d096d870a3283dc0b0eb9dabf84cc7c42`, whose source tree was merged in the [RAK policy storage repair](https://github.com/WarDaddyLT/MeshCore-Hardened/pull/104).

Run `pio run -e RAK_3401_repeater -e ThinkNode_M5_Repeater` from each source tree. The RAK 1W artifact is the RAK3401 DFU application ZIP. The ThinkNode M5 artifact is the ESP32-S3 application binary.

| Bench role and PlatformIO target | Build | Static RAM used | Application flash used |
| --- | --- | ---: | ---: |
| R1 RAK 1W, `RAK_3401_repeater` | SaveMeshcore | 35,652 / 235,520 bytes | 413,232 / 815,104 bytes |
| R1 RAK 1W, `RAK_3401_repeater` | Hardened | 66,644 / 235,520 bytes | 494,656 / 815,104 bytes |
| R2 ThinkNode M5, `ThinkNode_M5_Repeater` | SaveMeshcore | 63,672 / 524,288 bytes | 1,132,821 / 1,310,720 bytes |
| R2 ThinkNode M5, `ThinkNode_M5_Repeater` | Hardened | 94,584 / 524,288 bytes | 1,190,273 / 1,310,720 bytes |

PlatformIO reports 81,424 additional flash bytes and 30,992 additional static RAM bytes on the RAK 1W, and 57,452 additional flash bytes and 30,912 additional static RAM bytes on the ThinkNode M5. The RAM figures are linker estimates. Runtime headroom, forwarding CPU cost, and airtime under controlled load remain pending. The earlier [RAK rollback](https://github.com/WarDaddyLT/MeshCore-Hardened/pull/98) and [ThinkNode rollback](https://github.com/WarDaddyLT/MeshCore-Hardened/pull/99) runs used the previous Hardened build.

| Build and artifact | SHA-256 for the bench copy |
| --- | --- |
| SaveMeshcore R1 `firmware.zip` | `fddb0069f3b76d391a923252d6072c3df803493ec835dd1769ab349fa5119a46` |
| SaveMeshcore R2 `firmware.bin` | `359bb8766f106ee8a37e9c9b46f12cbe778440bb04b6c3a142af0ca05c323b49` |
| Hardened R1 `firmware.zip` | `8ee043b0275993396bbf008670fd7044c7c5b200a5f8ab26135deae52fc72d53` |
| Hardened R2 `firmware.bin` | `f3e75f079c1720e45b90124a0bb2fc98d73e9149f6d1441ab362ea5c706e1edb` |
| Wio Tracker L1 Pro e-ink USB ADMIN bench `firmware.zip` | `51d8fcd159b013d7ad1d7e6400e82b1c28dcc5170c8288bab1c4dbed8a0c74e3` |

The e-ink ADMIN bench application and the stock Wio Tracker L1 OLED ACTOR both passed USB preflight. On the initial bench, ACTOR reported vendor firmware `G0.1.5S2.3.0M1.18.0` without a verified image hash. See the [Alpha test report](alpha-test-report.md) for current firmware provenance and test results. Record installed artifact provenance using the [four-device bench configuration](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/scripts/hil/README.md).

The RAK passed clean-slate commissioning after a USB filesystem reset. It generated a fresh identity and retained the restored ACL, signed Normal policy, and private bench scope after reboot. The [storage issue](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/103) records the durable write on both populated and fresh storage.

In four-device run `9abdc45866794369a0edef269d2833a2`, both installed Hardened repeaters forwarded the test group's text in Normal, recorded policy drops with zero retransmits in Protected and Locked, and resumed forwarding after restoring Normal. The [runner fix and report checksum](https://github.com/WarDaddyLT/MeshCore-Hardened/pull/105) document recovery of two RAK USB read interruptions on that run. The [quiet routed comparison](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/72), attributable bad-actor tests on these images, and stock Android interoperability remain release gates.

## Forwarding and identity audit

| Current receive or transmit path | Identity evidence and alpha treatment |
| --- | --- |
| Direct RF transit, including TRACE and multipart ACKs | A path selects a next hop. It does not identify the source or relay. Direct packets reach the repeater policy hook before duplicate checks on several branches. In Normal, keep the stock routing behavior with packet and category controls. Protected and Locked require verified attribution for ordinary transit, including any control frame eligible for forwarding. |
| Flood and transport-scoped flood | Region, hop, loop, and duplicate checks constrain the route. Stock group text and group data carry channel data but no verifiable sender. A stock anonymous request carries a claimed key whose authentication is checkable at its destination. Normal uses packet, region, recognized-channel, and class controls for this transit traffic. Protected and Locked drop unattributable traffic. |
| Client and repeater advertisements | The flood handler verifies the signature before invoking the advert callback. The direct forwarding hook currently verifies only in cases where a key decision would otherwise block the advert. Protected and Locked must verify each admitted advert, with separate freshness evidence before crediting probation. An advert does not authenticate later group messages or establish the most recent RF hop. |
| Primary local service and optional admin room | Authenticated local management uses a full key selected through the MeshCore shared-secret exchange, with current ACL checks. The local room is read-only. Keep bounded USB recovery and authenticated management available independent of forwarding mode. Replies still use the radio budget. |
| Bridge input and output | Bridge input enters the delayed receive queue, and bridge output can be selected from RX or TX logging hooks. Treat both as policy boundaries. A bridge connection or injected packet provides no additional proof of the stock packet's original sender. |
| Locally created packets and policy control | Signed self-adverts, discovery, replies, notices, and sync can enter the dispatcher without going through the ordinary forwarding hook. Apply the budget for their own category and the same radio constraints. Verify authenticated control peers and the policy issuer separately. |

Audit references include [core routing](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/src/Mesh.cpp), [radio dispatch](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/src/Dispatcher.cpp), [repeater policy](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/examples/simple_repeater/MyMesh.cpp), [RS232 bridging](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/src/helpers/bridges/RS232Bridge.cpp), and [ESP-NOW bridging](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/src/helpers/bridges/ESPNowBridge.cpp). The mode behavior above is the implementation target.

## Policy precedence and recovery

*The forwarding policy applies identity and mode decisions between validation and resource admission.*

```mermaid
flowchart LR
  accTitle: The forwarding policy applies identity and mode decisions between validation and resource admission
  P["Validate frame and route"] --> F["Apply inherited filters"]
  F --> I["Attribute only verifiable sources"]
  I --> D["Deny takes precedence, then local mode"]
  D --> Q["Charge budgets and check queue"]
  Q --> A["Forward eligible traffic"]
```

1. Parse the frame and apply the route's structure, path, scope, loop, and duplicate checks before expensive decisions where routing semantics permit. Keep inherited filters in force.
2. Attribute a source only when the frame or authenticated management exchange supports it. A matching deny takes precedence over an allowlist or probation. Apply the active mode to remaining traffic. Normal can admit stock legacy traffic. Protected requires attribution and can admit probationary keys. Locked needs a verified allowlisted key.
3. Charge approved traffic to a category budget and, where attributable, the corresponding per-key budget. The radio scheduler still applies the configured airtime and queue limits. Aggregate counters report the drop reason.
4. In First Alpha, apply restrictions on each intended repeater through the authorized CLI and confirm its local policy. A reboot retains committed policy. An interrupted first-time setup keeps managed forwarding disabled. Post-Alpha shared mode updates require an authorized issuer and authenticated policy propagation. Subnet and region scope remain independent.
5. Use trustworthy elapsed time for probation and temporary restrictions. An unreliable clock cannot advance probation or silently relax a restriction. Resume time-based changes once the clock can support them. Keep authorized USB recovery available.

## RF acceptance thresholds

Use these initial thresholds for the controlled alpha bench. Confirm the packet size, transmission interval, legal airtime, and RF isolation in preflight for each board and preset. Record at least 20 intended stock-client deliveries per profile and run both an idle and a loaded scenario with the same radio configuration and inherited filters on SaveMeshcore and Hardened. Run a separate isolated category-limit scenario with the data filter off on both builds. Verify the forwarding route through path or repeater counter evidence.

| Profile | Pass threshold |
| --- | --- |
| Quiet Normal | At least 95% stock-client delivery. The 95th-percentile delivery time is at most the baseline value plus the greater of two seconds or 20%. |
| Normal under controlled load in a different category | At least 90% delivery for the legitimate messages, with 95th-percentile delivered-message latency at most 15 seconds. Record attacker-category forwarding airtime against the configured cap and confirm dispatcher limits. |
| Unaffected repeater | Meets the quiet Normal thresholds while the other repeater changes local mode or experiences controlled abuse. |
| Protected and Locked | Zero forwarded frames from the disallowed test classes or attributable banned keys. Verify intended stock exclusions, allowed attributable traffic, and unchanged policy on the unaffected subnet. |
| Local policy and recovery | Verify local settings through the authorized CLI, including readback after reboot. Return to quiet Normal thresholds after restoring Normal and clearing the controlled load. |
| Authenticated Public pilot | Prove two managed hops, continued enrolled delivery, and rejection of traffic from a client or repeater after local revocation. Record exact image hashes, path and TX evidence, throughput and resource costs. |

Record every attempted legitimate send in the delivery-rate denominator. Report latency for delivered messages. A same-class legacy spam test measures total class containment and documents any stock-message loss separately because the repeater has no verifiable sender to prioritize within that class.
