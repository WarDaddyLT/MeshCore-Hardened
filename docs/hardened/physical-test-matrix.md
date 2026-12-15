# Physical LoRa test matrix

For the [community Alpha](f1-review.md), all standard roles include [signed multihop channel text](authenticated-flood.md). The earlier directed Public pilot has separate firmware and evidence.

This is the bench reference for First Alpha. Run the four link groups in **Normal**, **Protected**, and **Locked**. Record results for each build and mode. Keep the current evidence table separate from expected behavior.

## Four-device bench

*USB controls the fixture and collects evidence. The tested traffic travels over LoRa.*

```mermaid
flowchart TD
  accTitle: USB controls the fixture and collects evidence. The tested traffic travels over LoRa
  H["USB host"] -.-> A["ADMIN<br/>Wio Tracker e-ink"]
  H -.-> B["R1<br/>RAK 1W"]
  H -.-> C["R2<br/>ThinkNode M5"]
  H -.-> D["ACTOR or pilot recipient<br/>Wio Tracker OLED"]
  A -->|LoRa ingress| B
  B -->|LoRa handoff| C
  C -->|C3 recipient only| D
```

| Role | Physical device | Assignment |
| --- | --- | --- |
| ADMIN | Wio Tracker L1 Pro e-ink | Enrolled pilot client and approved administrator |
| R1 | RAK 1W | Primary managed repeater |
| R2 | ThinkNode M5 | Trusted managed peer, or untrusted or denied peer for the relevant case |
| ACTOR | Wio Tracker L1 OLED | Stock companion used for bounded unknown-client and policy tests |

Confirm all four pinned USB identities and use USB for control and evidence collection. Traffic under test travels over LoRa. Use the isolated private fixture, anonymous names, scope `hardened`, 2-byte path entries, and direct adverts only. The recorded bench ran at 869.618 MHz, 62.5 kHz, SF8, CR 4/8. Verify the actual settings in preflight. Keep private channel secrets out of reports.

Apply and read back rules through the authorized CLI on each repeater. Start with both repeaters in the mode listed unless the case specifies a mixed setup. Restore the baseline and verify cleanup between cases. Use R2 as the untrusted or banned repeater so the OLED stays on stock firmware.

## Client and repeater

*Each client case proves a different part of the packet or service path.*

```mermaid
flowchart TD
  accTitle: Each client case proves a different part of the packet or service path
  A["Client-to-repeater cases"] --> C["C1<br/>Signed ingress and forwarding"]
  A --> D["C2<br/>Authorized command and reply"]
  A --> E["C3<br/>Both transmissions and one verified application delivery"]
  A --> F["C4<br/>Stock transit follows local mode"]
```

| ID | Test | Participants | Normal | Protected | Locked |
| --- | --- | --- | --- | --- | --- |
| C1 | Signed pilot text from an established client | ADMIN → R1 | R1 verifies and forwards eligible text | R1 verifies and forwards within the client's allowance | R1 forwards with the required local allow |
| C2 | Authorized read-only remote command and reply | ADMIN ↔ R1, then ADMIN ↔ R2 | Authorized reply arrives over LoRa | Same | Same |
| C3 | Authenticated application delivery through the managed path | Pilot sender → R1 → R2 → pilot receiver | Receiver verifies the original author and displays one message | Same within local limits | Same with the required local client and peer allows |
| C4 | Stock private group text | ACTOR → R1 and R2, observed separately | Eligible text forwards within filters and budgets | Unattributable transit is dropped | Unattributable transit is dropped |

C2 covers the management return path. C3 requires a pilot-capable receiving endpoint and proof of both repeater hops. The OLED runs stock firmware for stock-client cases and switches to a dedicated pilot build for C3, then returns to stock.

## Bad actor client and repeater

| ID | Test | Participants | Normal | Protected | Locked |
| --- | --- | --- | --- | --- | --- |
| C5 | Compare legitimate traffic before, during, and after bounded stock traffic | ACTOR and ADMIN → R1 | Stock traffic stays within its class budget and ADMIN retains service | Unattributable traffic is dropped and ADMIN retains service | Unattributable traffic is dropped and ADMIN retains service |
| C6 | Deny wins over an existing allow | Identifiable test client and an approved control → R1 | Attributable traffic from the denied key is dropped and the control passes | Same regardless of accrued trust | Same even with an allow entry |
| C7 | Replacement key after a ban | E-ink with a separate bench credential → R1 | Key follows Normal admission and budgets | Unapproved key is refused. An eligible approved new key starts at zero allowance and progresses linearly over 72 hours | Key is refused until explicitly allowlisted |
| C8 | Unauthorized management and login-based enrollment policy | ACTOR ↔ R1, then ACTOR ↔ R2 | Unauthorized read is refused. Configured stock admin login remains available with valid credentials | Unauthorized read is refused. Disabled password enrollment cannot add a key. Existing approved admin retains access | Same as Protected with enrollment disabled |

For C6, use a verifiably attributable stock packet for the stock case and a temporary pilot credential for signed group-text revocation. For Alpha, verify first observation, strict-mode refusal, zero initial forwarding allowance, and persistence across reboot on hardware. Verify the 24-, 48-, and 72-hour allowances in native tests. Physical elapsed-time samples are optional and recorded separately.

## Repeater and repeater

*The mixed-mode case isolates the receiving repeater's decision.*

```mermaid
flowchart LR
  accTitle: The mixed-mode case isolates the receiving repeater's decision
  A["Pilot author"] --> R["R1 remains in Normal"]
  R --> S{"R2 applies its own mode and local policy"}
  S -->|Eligible here| F["Continue"]
  S -->|Local allow required and missing| D["Drop"]
  D -.-> V["Commit the intended local allow and retest with fresh traffic"]
```

| ID | Test | Participants | Normal | Protected | Locked |
| --- | --- | --- | --- | --- | --- |
| R1 | Trusted directed link and author proof | ADMIN → RAK → ThinkNode | Peers authenticate. ThinkNode independently verifies the handoff and original client signature | Same with local author and peer policy enforced | Same with required client and peer allows |
| R2 | Reverse directed route | ADMIN → ThinkNode → RAK, with ThinkNode configured as ingress | RAK independently verifies peer and author | Same within local policy | Same with required allows |
| R3 | Independent local mode decisions | ADMIN → RAK → ThinkNode. RAK stays Normal and ThinkNode changes mode | Both admit eligible control traffic | ThinkNode applies its own eligibility and allowance | ThinkNode drops a client missing its local allow. After the local allow is committed, a fresh message passes |
| R4 | Recovery after reboot | ADMIN, RAK, ThinkNode | A fresh peer session restores forwarding and saved policy persists | Same with restrictions retained | Same with allows and denies retained |

## Bad actor repeater and repeater

*These cases check the receiver's policy at the directed handoff boundary.*

```mermaid
flowchart TD
  accTitle: These cases check the receiver's policy at the directed handoff boundary
  S["R2 offers a directed handoff"] --> R{"Receiving repeater checks current peer grant"}
  R -->|Grant missing or revoked| D["Expected refusal"]
  R -->|Authorized evidence| V["Continue checking author, mode, and limits"]
  D -.-> C["Restore intended policy and verify a trusted control"]
```

| ID | Test | Participants | Normal | Protected | Locked |
| --- | --- | --- | --- | --- | --- |
| R5 | Managed handoff from a repeater without a local peer grant | ThinkNode → RAK | RAK refuses the managed handoff | Same | Same |
| R6 | Revoke an established peer session | ThinkNode → RAK, starting from a successful trusted control | After the local deny commits, the next handoff is refused | Same | Same even if the peer's allow remains |
| R7 | Peer deny across reboot and mode changes | Denied ThinkNode → RAK | Deny persists and handoff is refused | Same | Same |
| R8 | Restore the trusted control | ADMIN, RAK, ThinkNode | A fresh session and permitted message pass after temporary denial is removed and trust is restored | Same under Protected policy | Same with required allows restored |

This bench has one managed repeater path. During R5–R7, verify that ADMIN can still use RAK's authorized local service. Restore ThinkNode's grant and verify routed delivery under R8. Testing rerouting around a denied peer requires another trusted path.

## Evidence and pass criteria

*Trace the transmission path before crediting a delivery case.*

```mermaid
flowchart LR
  accTitle: Trace the transmission path before crediting a delivery case
  S["Pin device identities and firmware hashes"] --> P["Record starting policy and mode"]
  P --> O["Observe expected TX, drop, or delivery"]
  O --> C["Restore policy and verify cleanup"]
  C --> R["Record verdict and evidence"]
```

- **Forwarding.** Record sender submission, admission, transmitting repeater, path or authenticated handoff, and application delivery where applicable. The tabletop clients can hear direct RF. A client inbox receipt alone cannot prove that either repeater transmitted.
- **Drops.** Record the receive or setup attempt, the local policy decision, and zero retransmissions of the blocked traffic. For a mid-session deny, record the commit and first refused handoff.
- **Continued service.** Record legitimate delivery and latency before, during, and after the bounded test traffic. Set the delivery and latency thresholds before running the case.
- **Reproducibility.** Record run ID, exact image hashes and source revision, pinned roles, radio settings, mode and rule revision, RX/TX/drop evidence, and cleanup. Record **PASS**, **FAIL**, or **SKIP** with a reason. Exact release images must pass the four-device Alpha acceptance cases before release.

Use the [hardware runner and report guide](https://github.com/WarDaddyLT/MeshCore-Hardened/tree/main/scripts/hil) to run the cases. See the [Alpha test report](alpha-test-report.md) for observed results and evidence.
