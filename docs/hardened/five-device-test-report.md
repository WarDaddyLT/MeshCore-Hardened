# Five-device application test report · 16–17 December 2026

**Latest results.** The [clock tolerance rerun](#bounded-clock-lead--17-december-2026) passed all 15 wired sends. [Direct clock recovery](#direct-administrator-clock-recovery--17-december-2026) succeeded over USB. [Signed multi-hop clock recovery](#signed-multi-hop-clock-recovery--17-december-2026) passed in host simulation. Only the outgoing request was checked on a physical companion. These results cover different local builds. The GitHub candidate requires separate verification.

**Original run.** The first full chain passed 21 of 24 routing cases. Three Protected sends from D failed. All three passed on a separate clock-aligned retry. Six additional Secure payload samples passed. That makes **30 passes and 3 failures in 33 five-board attempts**. The first failures still count. See the [clock comparison](#controlled-clock-comparison) and [current Alpha scope](alpha-backlog.md). The 44 earlier attempts used fewer boards.

[Reusable runner and setup](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/scripts/hil/five-device.md) · [Case definitions](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/scripts/hil/five_bench.py) · [Application checks](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/scripts/hil/five_app_matrix.py) · [Host matrix](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/scripts/hil/five_matrix.py)

## What ran

Base commit `6e03fd14b3fddfc5a7a7691c9a353240c3e662bb` had uncommitted changes. The image digests below identify the five-board artifacts. Checking out the base alone will not reproduce these binaries.

| Slot | Physical hardware | PlatformIO environment | Job in the chain |
|---|---|---|---|
| C | LilyGO T-Echo Lite Kit | LilyGo_T-Echo-Lite_companion_radio_usb | Left client. Originates forward tests, receives reverse tests and handles private confirmations. |
| A | Wio Tracker L1 Pro OLED | WioTrackerL1_repeater | Admits C, exchanges frames with B, forwards to C on the return path. |
| B | Wio Tracker L1 Pro OLED | WioTrackerL1_repeater | Middle relay between A and E. Holds the local grant changed in H11. |
| E | Wio Tracker L1 Pro OLED | WioTrackerL1_repeater | Admits D, exchanges frames with B, forwards to D on the forward path. |
| D | ThinkNode M5 assignment | ThinkNode_M5_companion_radio_usb | Right client. Receives forward tests, originates reverse tests and supplies the RTC tick for alignment. |

The full companion and repeater applications ran on the boards with `MESHCORE_HOP` and `FIVE_ISOLATED_USB`. The overlay substitutes USB for the radio, supplies hardware randomness and simulated radio timing, multiplexes USB commands and gates startup. The host copies a transmitted frame only to the sender's immediate neighbours. Links are bidirectional. There was no RF, BLE or phone application test. Production radio builds were compile checks only. Exact PCB revisions remain unverified.

The five-device path is **C ↔ A ↔ B ↔ E ↔ D**. Read each path in the tables from sender to destination. Only listed boards participate. For example, DEBC uses D as sender, E and B as relays, and C as recipient. The earlier CBED runs used B as C's first relay. Links and identities are disposable and private. Repeaters permit flooding in the lab scope and disable wildcard flooding.

| Profile | Client setup | Repeater setup | What the test establishes |
|---|---|---|---|
| Normal | Stock send and receive | Hop mode off | Ordinary channel and private operation in these applications |
| Protected | Both endpoints use Protected in the same scope | Only A admits C and E admits D on the full chain. No individual relay grants required. | Whether valid clients can communicate through relays without individual relay approvals |
| Secure | Both endpoints use Secure. C selects A and D selects E as final relays. | Same client grants plus A ↔ B and B ↔ E reciprocal local grants | Whether a fully provisioned chain forwards in both directions |

Signed profiles share a lab network configuration. Setup uses local USB, checks identity and profile, respects the saved restart floor and aligns UTC. Contacts, replay state and learned paths persist within a sequence. Successful traffic with approved peers alone cannot establish rejection of unapproved peers.

## How to read each PASS

All connected sends must be accepted by the sending application. The destination must return **one** item of the expected class whose text ends with the exact generated UTF-8 sample, then an empty queue. The check compares a suffix because channel messages include the sender name. It cannot rule out extra leading text. ACK means a matching private confirmation label at the sender. A channel message has no ACK requirement.

| Test | Action and purpose | Required observation in addition to the common checks |
|---|---|---|
| Channel | Send fresh scoped group text to exercise fan-out. | Sender and every intervening relay transmit in path order. Destination receives once. |
| Discovery | Clear the destination route and send private text to exercise route discovery. | Flood flag set, all relays active, destination responds, matching ACK. |
| Direct | Send private text again without clearing the route to check learned routing. | Flood flag clear, all relays active, destination responds, matching ACK. A fallback flood fails this case. |
| Cut | Disconnect B–E and send from C to test partition containment. | Only C, A and B transmit on CABED, or C and B on CBED. No transmission beyond the break, no destination item and no ACK. |
| Restore | Reconnect B–E and send distinct channel text to test recovery. | Full path active and one new delivery. This does not test retrying the original message or repairing a stale direct route. |
| Long | Repeat the indicated class with a four-byte sender name and larger text. | Same class requirements. C uses ASCII. D uses eight ASCII bytes followed by two-byte ė characters. Sizes are samples, not maxima. |

The host observes eight quiet seconds, limits the run to 70 seconds and caps activity at 100 frames. TX totals include fragments and responses. The first-transmitter order and all per-board TX/RX deltas were independently checked for APP-045–077. The expected RX delta equals the sum of neighbouring TX counts. Driver counters started at APP-038. Earlier rows rely on host observations. A quiet window cannot establish replay protection across reboot.

## Hardware gates

| Gate | Setup and pass requirement | Observation | Result |
|---|---|---|---|
| H01 | Match USB identities, lab identities and hardware revisions on all five. | Five distinct lab identities, PCB revisions incomplete. | BLOCKED |
| H02 | Disable all links for 10 s. Clocks advance, counters stay unchanged and both queues stay empty. | No activity or queued delivery. | PASS |
| H03 | Normal channel delivery once each way. | APP-045–046 | PASS |
| H04 | Normal discovery and direct with ACK each way. | APP-047–050 | PASS |
| H05 | Protected with only ingress grants. Every connected direction must work and partition controls must hold. | APP-053–063 include three failures before retry. | FAIL |
| H06 | Secure channel delivery once each way. | APP-064–065 | PASS |
| H07 | Secure discovery from C with ACK. | APP-066 | PASS |
| H08 | Secure direct from C with ACK and no flood. | APP-067 | PASS |
| H09 | Secure discovery then direct from D with ACKs. | APP-068–069 | PASS |
| H10 | Partition suppresses delivery and reconnect admits new text in all modes. | APP-051–052, 059–060, 070–071 | PASS |
| H11 | B removes E, keeps A, reboots in Secure, still sees E as unknown, then reapproves E. E must keep B throughout. | All local readbacks matched. This checks stored policy, not a traffic denial after deletion. | PASS |
| H12 | Operate the Wio companion page and match physical OLED states to verified events. | All three Wios ran as repeaters. | BLOCKED |
| H13 | Forward an authenticated administrative change and confirm the remote policy by readback. | Only local USB configuration ran. The signed companion send path supports plain text here. | BLOCKED |
| H14 | Rotate roles and reproduce the chain if included. | Fixed client assignments requested. | NOT-APPLICABLE |
| H15 | Normal without relays, channel one way and private discovery back. | APP-011–012 | PASS |
| H16 | Normal with B alone, channel one way and private discovery back. | APP-013–014 | PASS |
| H17 | Normal with B and E, channel and both private routes both ways. | APP-001–006 | PASS |
| H18 | Restore previous firmware and verify settings if required. | Disposable devices left on the isolated builds. | NOT-APPLICABLE |

## Failure analysis

- **APP-007** exposed a test error. The four-board cut leaves two possible transmitters. The original check expected three. C and B transmitted and D had no delivery. The corrected test passed at APP-009.
- **APP-016, 019 and 020** failed from D on the shorter Protected chain. D alone transmitted. The direct attempt fell back to discovery. APP-021–023 passed after UTC alignment.
- **APP-054 and 057** showed D one second ahead of E at the pre-send read. E counted incoming traffic and emitted no forward. **APP-058** had matching pre-send seconds but no learned route, fell back to flood and failed to deliver. The receiver supplied no rejection reason. Clock skew is a possible contributor, not a confirmed root cause.
- **APP-061–063** passed after synchronizing the other clocks to a tick of D's RTC. Firmware and policy checks stayed unchanged. Secure used the same alignment. Test repeatability under ordinary clock drift remains open.

## Application attempt ledger

Bytes / points are UTF-8 bytes and Unicode code points. TX is the number of frame events across the path. RX items counts matching application deliveries at the destination. The route column records the private sender's actual flag. Read each row against its test's PASS criteria above.

### Earlier paths with two to four boards

| ID | Mode | Path | Test | Bytes / points | TX | RX items | Route | ACK | Result |
|---|---|---|---|---|---|---|---|---|---|
| APP-001 | normal | CBED | Channel | 10 / 10 | 3 | 1 | — | — | PASS |
| APP-002 | normal | DEBC | Channel | 10 / 10 | 3 | 1 | — | — | PASS |
| APP-003 | normal | CBED | Discovery | 10 / 10 | 9 | 1 | flood | yes | PASS |
| APP-004 | normal | CBED | Direct | 10 / 10 | 10 | 1 | direct | yes | PASS |
| APP-005 | normal | DEBC | Discovery | 10 / 10 | 9 | 1 | flood | yes | PASS |
| APP-006 | normal | DEBC | Direct | 10 / 10 | 10 | 1 | direct | yes | PASS |
| APP-007 | normal | CBED | Cut | 10 / 10 | 2 | 0 | — | — | FAIL |
| APP-008 | normal | CBED | Restore | 10 / 10 | 3 | 1 | — | — | PASS |
| APP-009 | normal | CBED | Cut retry | 10 / 10 | 2 | 0 | — | — | PASS |
| APP-010 | normal | CBED | Restore | 10 / 10 | 3 | 1 | — | — | PASS |
| APP-011 | normal | CD | Channel | 10 / 10 | 1 | 1 | — | — | PASS |
| APP-012 | normal | DC | Discovery | 10 / 10 | 3 | 1 | flood | yes | PASS |
| APP-013 | normal | DBC | Channel | 10 / 10 | 2 | 1 | — | — | PASS |
| APP-014 | normal | CBD | Discovery | 10 / 10 | 6 | 1 | flood | yes | PASS |
| APP-015 | protected | CBED | Channel | 10 / 10 | 5 | 1 | — | — | PASS |
| APP-016 | protected | DEBC | Channel | 10 / 10 | 1 | 0 | — | — | FAIL |
| APP-017 | protected | CBED | Discovery | 10 / 10 | 14 | 1 | flood | yes | PASS |
| APP-018 | protected | CBED | Direct | 10 / 10 | 14 | 1 | direct | yes | PASS |
| APP-019 | protected | DEBC | Discovery | 10 / 10 | 2 | 0 | flood | no | FAIL |
| APP-020 | protected | DEBC | Direct | 10 / 10 | 2 | 0 | flood | no | FAIL |
| APP-021 | protected | DEBC | Channel retry | 10 / 10 | 5 | 1 | — | — | PASS |
| APP-022 | protected | DEBC | Discovery retry | 10 / 10 | 14 | 1 | flood | yes | PASS |
| APP-023 | protected | DEBC | Direct retry | 10 / 10 | 14 | 1 | direct | yes | PASS |
| APP-024 | secure | CBED | Channel | 10 / 10 | 5 | 1 | — | — | PASS |
| APP-025 | secure | DEBC | Channel | 10 / 10 | 5 | 1 | — | — | PASS |
| APP-026 | secure | CBED | Discovery | 10 / 10 | 14 | 1 | flood | yes | PASS |
| APP-027 | secure | CBED | Direct | 10 / 10 | 14 | 1 | direct | yes | PASS |
| APP-028 | secure | DEBC | Discovery | 10 / 10 | 14 | 1 | flood | yes | PASS |
| APP-029 | secure | DEBC | Direct | 10 / 10 | 14 | 1 | direct | yes | PASS |
| APP-030 | secure | CBED | Cut | 10 / 10 | 3 | 0 | — | — | PASS |
| APP-031 | secure | CBED | Restore | 10 / 10 | 5 | 1 | — | — | PASS |
| APP-032 | secure | CBED | Long channel | 154 / 154 | 9 | 1 | — | — | PASS |
| APP-033 | secure | DEBC | Long channel | 154 / 81 | 9 | 1 | — | — | PASS |
| APP-034 | secure | CBED | Long discovery | 160 / 160 | 19 | 1 | flood | yes | PASS |
| APP-035 | secure | CBED | Long direct | 160 / 160 | 19 | 1 | direct | yes | PASS |
| APP-036 | secure | DEBC | Long discovery | 160 / 84 | 19 | 1 | flood | yes | PASS |
| APP-037 | secure | DEBC | Long direct | 160 / 84 | 19 | 1 | direct | yes | PASS |
| APP-038 | secure | CBED | Cut | 10 / 10 | 3 | 0 | — | — | PASS |
| APP-039 | secure | CBED | Restore | 10 / 10 | 5 | 1 | — | — | PASS |
| APP-040 | secure | DEBC | Channel | 10 / 10 | 5 | 1 | — | — | PASS |
| APP-041 | secure | CBED | Discovery | 10 / 10 | 14 | 1 | flood | yes | PASS |
| APP-042 | secure | CBED | Direct | 10 / 10 | 14 | 1 | direct | yes | PASS |
| APP-043 | secure | DEBC | Discovery | 10 / 10 | 14 | 1 | flood | yes | PASS |
| APP-044 | secure | DEBC | Direct | 10 / 10 | 14 | 1 | direct | yes | PASS |

### Five boards

| ID | Mode | Path | Test | Bytes / points | TX | RX items | Route | ACK | Result |
|---|---|---|---|---|---|---|---|---|---|
| APP-045 | normal | CABED | Channel | 10 / 10 | 4 | 1 | — | — | PASS |
| APP-046 | normal | DEBAC | Channel | 10 / 10 | 4 | 1 | — | — | PASS |
| APP-047 | normal | CABED | Discovery | 10 / 10 | 12 | 1 | flood | yes | PASS |
| APP-048 | normal | CABED | Direct | 10 / 10 | 15 | 1 | direct | yes | PASS |
| APP-049 | normal | DEBAC | Discovery | 10 / 10 | 12 | 1 | flood | yes | PASS |
| APP-050 | normal | DEBAC | Direct | 10 / 10 | 15 | 1 | direct | yes | PASS |
| APP-051 | normal | CABED | Cut | 10 / 10 | 3 | 0 | — | — | PASS |
| APP-052 | normal | CABED | Restore | 10 / 10 | 4 | 1 | — | — | PASS |
| APP-053 | protected | CABED | Channel | 10 / 10 | 7 | 1 | — | — | PASS |
| APP-054 | protected | DEBAC | Channel | 10 / 10 | 1 | 0 | — | — | FAIL |
| APP-055 | protected | CABED | Discovery | 10 / 10 | 19 | 1 | flood | yes | PASS |
| APP-056 | protected | CABED | Direct | 10 / 10 | 19 | 1 | direct | yes | PASS |
| APP-057 | protected | DEBAC | Discovery | 10 / 10 | 2 | 0 | flood | no | FAIL |
| APP-058 | protected | DEBAC | Direct | 10 / 10 | 2 | 0 | flood | no | FAIL |
| APP-059 | protected | CABED | Cut | 10 / 10 | 5 | 0 | — | — | PASS |
| APP-060 | protected | CABED | Restore | 10 / 10 | 7 | 1 | — | — | PASS |
| APP-061 | protected | DEBAC | Channel retry | 10 / 10 | 7 | 1 | — | — | PASS |
| APP-062 | protected | DEBAC | Discovery retry | 10 / 10 | 19 | 1 | flood | yes | PASS |
| APP-063 | protected | DEBAC | Direct retry | 10 / 10 | 19 | 1 | direct | yes | PASS |
| APP-064 | secure | CABED | Channel | 10 / 10 | 7 | 1 | — | — | PASS |
| APP-065 | secure | DEBAC | Channel | 10 / 10 | 7 | 1 | — | — | PASS |
| APP-066 | secure | CABED | Discovery | 10 / 10 | 19 | 1 | flood | yes | PASS |
| APP-067 | secure | CABED | Direct | 10 / 10 | 19 | 1 | direct | yes | PASS |
| APP-068 | secure | DEBAC | Discovery | 10 / 10 | 19 | 1 | flood | yes | PASS |
| APP-069 | secure | DEBAC | Direct | 10 / 10 | 19 | 1 | direct | yes | PASS |
| APP-070 | secure | CABED | Cut | 10 / 10 | 5 | 0 | — | — | PASS |
| APP-071 | secure | CABED | Restore | 10 / 10 | 7 | 1 | — | — | PASS |
| APP-072 | secure | CABED | Long channel | 154 / 154 | 12 | 1 | — | — | PASS |
| APP-073 | secure | DEBAC | Long channel | 154 / 81 | 12 | 1 | — | — | PASS |
| APP-074 | secure | CABED | Long discovery | 160 / 160 | 26 | 1 | flood | yes | PASS |
| APP-075 | secure | CABED | Long direct | 160 / 160 | 26 | 1 | direct | yes | PASS |
| APP-076 | secure | DEBAC | Long discovery | 160 / 84 | 26 | 1 | flood | yes | PASS |
| APP-077 | secure | DEBAC | Long direct | 160 / 84 | 26 | 1 | direct | yes | PASS |

## Five-board application SHA-256 digests

- C `9b82d5d387baf3c73d49229f8d3f0fbe0bb424eda47b14f4e35ce98f2797be13`
- A `fb54bfdcdbe91db0f12bf301f599a29fb891491f7b34c5d6acd26b20254d4ebc`
- B `fb54bfdcdbe91db0f12bf301f599a29fb891491f7b34c5d6acd26b20254d4ebc`
- E `fb54bfdcdbe91db0f12bf301f599a29fb891491f7b34c5d6acd26b20254d4ebc`
- D `32e8b067276fac12b33495631c0d00d97f58fd2620e77decad15ab4bda4ab73a`

## Disconnected host regression

The host uses separate logical slots A–B–C–D–E. These letters do not refer to the hardware assignments above. The comparison builds the [pinned SaveMeshcore snapshot](source-baseline.md), current Normal and current signed components. It exercises routing, duplicate tables, admission and signed message handling through an in-memory transport. Each row represents many observations, including the same case on different builds.

| Suite | Setup and PASS requirement | Snapshot | Normal | Signed |
|---|---|---:|---:|---:|
| Roles | All 32 client/repeater assignments, both traffic classes, 160 ordered client pairs per profile and idle cases. Delivery must match an independent graph traversal with no intermediate client forwarding. Idle means zero activity. | 326 PASS | 326 PASS | 652 PASS |
| Graphs | G0 disconnected, G1 adjacent, G2–4 one to three relays, G5 partition, G6 alternate paths, G7 cycle, G8 reconnect. Both directions and message classes must terminate without duplicate delivery. G8 sends a distinct message after reconnect. | 36 PASS | 36 PASS | 72 PASS |
| Mixed | 27 relay triples × 9 endpoint profile pairs × 2 directions × 2 classes. Check uniform Normal and signed-only paths against the implementation expectation. A Protected handoff into Secure is expected to stop. | 4 PASS | 4 PASS | 128 PASS, 840 SPEC-UNRESOLVED |
| Trust | Remove or omit one directional grant at a time in each direction and message class. Require evidence at the rejecting hop for required grants. Protected relay forwarding must work without an individual relay grant. | — | — | 64 PASS |

**1,648 passing observations and 840 unresolved combinations.** Normal traces must match the pinned snapshot. Private delivery must be confined to the target. Signed delivery must have verification evidence. No Normal-to-signed bridging contract was assumed. The mixed expectations describe this implementation and do not constitute independent protocol approval.

In the role matrix, Normal reached 98 of 160 ordered pairs per message class. Signed private traffic reached 98, signed channel traffic only 34 per profile. Adjacent signed clients without a relay lack the required handoff. This is intentional. The signed channel contract requires a repeater.

The report excludes private identities, USB identifiers, credentials and message bodies. No independent security review, real RF timing, physical long-path capacity, maximum message length, signed remote administration or release-image validation follows from these results.

## Controlled clock comparison

**A one-second clock difference reproduced the failure.** This follow-up adds 15 attempts outside the original ledger. Five physical boards ran the original USB application images in Protected using D → E → B → A → C. Existing reciprocal relay grants were retained across all rounds. Protected does not require those grants. C and D used the original lab keys and contact setup. No RF transmission was involved.

Each round sent fresh channel text, cleared D's path and sent private discovery, then attempted private direct text. At each M5 tick the host set the other clocks to D's second, except that in rounds 2 and 4 it set E one second behind. The host recorded the signed issue second, E's pre-send clock, additional clock samples after feeding frames and driver deltas. Only the relative clock treatment varied deliberately. This timing probe samples the driver and cannot read the exact instant of the internal freshness check.

| Round | E relative to D | Channel | Discovery | Direct attempt | E RX/TX per attempt |
|---|---|---|---|---|---|
| 1 | Aligned | PASS | PASS | PASS | 3/2, 7/5, 7/5 |
| 2 | −1 s | FAIL | FAIL | FAIL, flooded | 1/0, 2/0, 2/0 |
| 3 | Aligned | PASS | PASS | PASS | 3/2, 7/5, 7/5 |
| 4 | −1 s | FAIL | FAIL | FAIL, flooded | 1/0, 2/0, 2/0 |
| 5 | Aligned | PASS | PASS | PASS | 3/2, 7/5, 7/5 |

All nine aligned attempts delivered exactly once. Both private classes returned matching acknowledgements and the expected flags. In all six offset attempts only D transmitted, E received every origin frame, E's sampled time was earlier than the signed issue second, C received nothing and no ACK arrived. Discovery never learned a route, so the subsequent direct request actually flooded. This does not isolate a failure of an already learned direct route.

The original native test `HopWire.OneSecondAheadRejectedBeforePolicyThenSameBytesPass` feeds the identical signed frame to the production receiver at issue time minus one second, then at issue time. The first call rejects before admission. The second verifies and permits forwarding. The replay check then rejects another forward. See [freshness](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/src/helpers/HopProof.h), [receiver](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/src/helpers/HopFrames.h) and [rerun instructions](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/scripts/hil/five-device.md#protected-clock-comparison).

This establishes a sufficient cause for the pattern and explains the missing route. The historical APP-058 clock readings matched, so its individual loss cannot be attributed conclusively. The tested build rejected all future timestamps. The later clock tolerance change is tracked separately below.

After the experiment the host restored Secure, verified both client pins and all three repeater profiles, waited for the stored restart bounds and checked matching clocks on all five boards. The devices remain on the isolated USB applications.

## Standard firmware follow-up

The resolved PlatformIO configuration loaded the shared standard firmware script for **430 of 430** suite targets. The following nine local builds used ordinary radio drivers and no manual hop flag. Each linked ELF passed the package checks for the authentication CLI, local trust status and restart clock. The OLED check also requires the shield and wordmark bitmap. The other 421 environments received configuration inspection only.

| Target | RAM | Flash |
|---|---:|---:|
| WioTrackerL1_repeater | 31.9% | 61.7% |
| WioTrackerL1_room_server | 20.2% | 50.7% |
| WioTrackerL1_companion_radio_ble | 67.3% | 66.0% |
| RAK_3401_repeater | 32.0% | 65.4% |
| ThinkNode_M5_companion_radio_usb | 30.3% | 50.3% |
| wio-e5_repeater | 74.9% | 93.3% |
| wio-e5_companion_radio_usb | 65.3% | 77.4% |
| LilyGo_T-Echo-Lite_companion_radio_usb | 66.1% | 57.4% |
| SenseCap_Solar_repeater | 31.7% | 60.2% |

151 native tests and 67 Python tests passed. The new room-server relay uses explicit local role pins and the same forwarding proof checks as the repeater. Its host test covers initial lack of approval, manual grant, wrong role, restart and removal. Physical room-server traffic remains untested.

The [ten operating and menu frames](_assets/hop-oled.png) and [four recovery frames](_assets/hop-oled-recovery.png) replay production drawing calls with synthetic states and the Wio GFX font. Each frame represents 128 × 64 pixels enlarged three times for review. Owner review remains open.

The release packager also built one target per interface or role using the local label `alpha-check`. Both UF2 and application ZIP checksums matched for the T-Echo Lite USB companion, Wio BLE companion, Wio repeater and Wio room server. These eight files are local checks from a modified worktree. No release was published.

<a id="direct-administrator-clock-recovery--17-december-2026"></a>

## Direct administrator clock recovery · 17 December 2026

**Setup.** Local changes on `30ba5aa` with the full applications and RF-disabled USB overlay. The test removed the experimental time-source grants. C (T-Echo Lite) explicitly paused signed messaging with `auth hop pause stock`. B (Wio L1) remained in Secure with the Locked policy. The USB host connected only C and B for the login test. The operator ran `clkreboot` over USB on B, verified the fallback date, and temporarily provisioned the lab administrator key locally. The administrator’s companion had current UTC. The [reusable exchange](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/scripts/hil/admin_clock.py) uses the ordinary companion login and CLI commands. It records counts and clocks, without message content.

| Check | PASS criterion | Observation |
|---|---|---|
| Reset | Repeater reports a reset time below its stored replay boundary and retains Secure | B reported 1715770366 with floor 1797505051 and healthy storage |
| Direct login | C receives the administrator login confirmation while B remains behind | One request and one response. B still reported 1715770379 |
| Remote `clock sync` | C receives the success reply and the two clocks are within two seconds | One request and one response. C read 1797507332 and B read 1797507333 |
| Revocation | Temporary ACL permission removed. A new login reaches B without a successful response | USB ACL readback confirmed removal. B received one request and sent zero responses in eight seconds |
| Isolation | B alone changes its clock | Both other Wios still showed May 2024 before separate setup for the traffic check |

The operator removed the temporary contact and resumed C’s signed profile. A and E received separate local time corrections. Both clients were aligned for the traffic test. B retained the time established through the admin connection.

| Slots | USB build artifact | SHA-256 |
|---|---|---|
| A, B, E | WioTrackerL1_repeater DFU ZIP | `ad7ec72c254bf1348d706193196e457933145a4045adf5acb9c232a5f18cfb09` |
| C | LilyGo_T-Echo-Lite_companion_radio_usb DFU ZIP | `ba5c0ec0a74c607774b2923801c0f5ba96be44d0829532bfd0b9c4f4fd403a22` |
| D | ThinkNode_M5_companion_radio_usb BIN | `b50c2058aeaea2de4010907d16846f7b9d1dfe3c14054fadf2b4fd368b33e93e` |

This establishes direct recovery in Secure on the USB fixture. Protected and Secure clock holds were tested in native code. No over-air administration, multi-hop CLI, actual battery loss or autonomous network recovery was demonstrated. The [operator procedure](mode-setup.md#restart-and-clock-recovery) requires a correction on each affected relay.

### Signed traffic after direct recovery

The wired path was C ↔ A ↔ B ↔ E ↔ D, all in Secure. Each send required observed traffic through all three relays, matching device counters, exactly one destination delivery and a matching acknowledgement for private messages. Counts below include response traffic.

| Send | Relay transmissions A / B / E | Deliveries | Private acknowledgement | Result |
|---|---|---|---|---|
| C → D channel | 2 / 2 / 2 | 1 | N/A | PASS |
| D → C channel | 0 / 0 / 0 | 0 | N/A | FAIL |
| C → D private flood | 5 / 5 / 5 | 1 | Yes | PASS |
| D → C private direct | 5 / 5 / 5 | 1 | Yes | PASS |
| D → C new channel send after waiting for matching clocks | 2 / 2 / 2 | 1 | N/A | PASS |

On the failed send D issued at 1797524455. E read 1797524454 before the send and did not forward. The packet never reached B. This is consistent with future timestamp rejection, but the pre-send reading cannot establish E’s clock at verification. No clock was written for the retry. All five read 1797526247 and the new send succeeded. The original failure remains open. All five devices were left on the RF-disabled builds.

<a id="bounded-clock-lead--17-december-2026"></a>

## Bounded clock lead · 17 December 2026

**Setup.** Local changes on `30ba5aa` with all five devices flashed using the RF-disabled application overlay. Secure was active on the whole path. D (ThinkNode M5) sent to C (T-Echo Lite) through E, B and A (Wio L1). The [clock comparison](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/scripts/hil/five_clock.py) alternated aligned controls with E set one second behind D. Each round sent channel text, cleared the learned route for private discovery and then used the learned route for private direct text. The historical comparison above used Protected. These are separate runs with different profiles.

**Pass criteria.** A signed issue timestamp with the requested offset against E’s pre-send reading, observed transmissions on all three relays, matching driver counters and exactly one recipient delivery. Private traffic also requires the expected flood/direct choice and a matching acknowledgement. Clock samples taken after USB frame injection provide additional timing evidence. They cannot identify the exact instant of the firmware check.

| Slots | RF-disabled artifact | SHA-256 |
|---|---|---|
| A, B, E | WioTrackerL1_repeater DFU ZIP | `8a427c17858a445addba94469278745443c8b7c71592010c256557ea216cda07` |
| C | LilyGo_T-Echo-Lite_companion_radio_usb DFU ZIP | `604b9edb9091092602b83425f30f60b4b6d4c96f351f264f888c7f6ce7a05f72` |
| D | ThinkNode_M5_companion_radio_usb BIN | `c0c9164403a352097f5afceaa0c776a93944b4d2f47519351a29cd70f5f32bfc` |

**Software checks.** All 155 native and 69 Python tests passed. `HopWire.OneSecondAheadForwardsOnce` checks Protected admission and replay. `HopWire.FragmentedLeadSurvivesReassemblyAndForwardQueue` checks Secure fragmentation, the five-second acceptance boundary, rejection at six seconds and expiry at age 120. Additional tests cover status freshness, rollback, duplicate rejection and the persistent restart boundary. Eight standard PlatformIO targets compiled within RAM and flash limits, including RAK 3401 and SenseCap Solar. These builds were separate from the USB test images.

| Secure cases | D lead over E | Channel | Private discovery | Private direct |
|---|---:|---|---|---|
| CLK-01–03 | 0 s | PASS | PASS + ACK | PASS + ACK |
| CLK-04–06 | 1 s | PASS | PASS + ACK | PASS + ACK |
| CLK-07–09 | 0 s | PASS | PASS + ACK | PASS + ACK |
| CLK-10–12 | 1 s | PASS | PASS + ACK | PASS + ACK |
| CLK-13–15 | 0 s | PASS | PASS + ACK | PASS + ACK |

All 15 sends delivered once. All ten private sends returned matching acknowledgements. In all six offset cases E still read one second behind the issue time on the first post-injection sample. The offline audit verified both this run and the historical failures under separate expectations. This resolves the reproducible one-second rejection. The precise cause of each historical loss remains unconfirmed.

The host realigned the clocks after testing. All five read 1797527127 at final inspection, within one second of the host. B’s temporary administrator grant remained absent. All five devices remain on the RF-disabled builds. The five-second limit was tested in native code. Physical coverage here was zero and one second of lead over USB.

<a id="signed-multi-hop-clock-recovery--17-december-2026"></a>

## Signed multi-hop clock recovery · 17 December 2026

Local changes on `30ba5aa`. The [clock protocol](hop-lab.md#signed-clock-recovery-v1) is a separate build from the earlier clock tolerance and zero-hop runs. The [operator procedure](mode-setup.md#signed-multi-hop-recovery) requires a configured network and region, local transit permissions and a target administrator ACL entry.

| Layer | Setup and pass requirement | Result |
|---|---|---|
| Host admission | Reject the unlisted direct client. Admit the same signed original via a valid unlisted Protected relay. Reject when the original author is explicitly denied. | PASS · `HopTrust.ProtectedChecksDirectClientButAllowsUnlistedRelay` |
| Host recovery | Two local-trust relays between administrator and target. Exercise the four stages and signed readback separately in Normal, Protected and Locked (Secure). Require target authorization, correct issue-time adjustment and matching receipt. | PASS · `HopWire.ClockRecoveryCrossesTwoRelaysWithLocalTrustOnly` |
| Host rejection | Reject mismatched scope, modified proof, changed queue policy, duplicates, expired, missing, mismatched and already consumed challenges. | PASS · `HopWire.ClockRecoveryRechecksProofScopeQueueAndDuplicate` and `HopWire.ClockWriteNeedsOutstandingChallengeAndIsSingleUse` |
| USB request | ThinkNode M5 D, RF disabled. Issue `clock sync` using a saved contact. Check frame size, type, origin, destination and zero initial hops. | PASS · one 254-byte query emitted. No response was supplied. |
| Physical chain | T-Echo C through Wios A and B to Wio E, all Wio clocks reset. Require admin login, every relay transmission, target-only correction within five seconds, authenticated receipt, and rejection after revocation. | BLOCKED · the four boards disappeared from USB at bootloader entry. No new administrator grant was installed. |
| Radio and stock application UI | Verify over-air timing, command availability and response presentation separately. | BLOCKED · no RF or phone application test |

The ThinkNode USB BIN SHA-256 was `03398f74b115ef05c1a2ee883982d02515316f65ccd7146582904b5c0a4b74f9`. The [wired helper](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/scripts/hil/admin_clock.py) records stage and counter evidence without traffic contents. All 159 native tests, 69 Python tests and eight representative standard builds passed. The host tests exercise the production protocol and policy helpers. They do not execute the destination hardware RTC or verify the full physical exchange.
