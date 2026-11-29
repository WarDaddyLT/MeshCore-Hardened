# Authenticated messaging implementation plan

First Alpha includes single-frame authenticated Public group text through standalone managed repeaters. A legitimate enrolled client should be able to communicate through Protected and Locked while those repeaters stop forwarding traffic associated with locally revoked client and repeater keys. The [project goals](../GOALS.MD) define the outcome. The [first Alpha plan](implementation-plan.md) retains its stock-client compatibility and physical release gates.

## Scope and success criteria

- Start with the Public group-text profile and a dedicated pilot companion build. Keep stock companions and the stock app working as today in Normal. Confirm stock interoperability separately for any ordinary Public copy emitted at an approved boundary.
- Capable receiving clients and managed repeaters independently verify the original author. Directed repeater links authenticate the immediate peer. Provision keys and revocations on each repeater through the authorized admin CLI. Use local policy readback. Automatic rule distribution, peer snapshot onboarding, and remote policy confirmation follow after Alpha.
- Bind proof to the immutable message and its version, purpose, audience, scope and freshness. Define protection for mutable routing metadata separately. Treat route prefixes and credential selectors as lookup aids. In Protected or Locked, a missing or unverifiable proof cannot qualify a message for authenticated forwarding.
- Keep the original **180-byte proposed application budget** distinct from the **255-byte radio-frame limit** and the existing **184-byte stock payload allocation**. Use 2-byte path entries on the bench. Validate the complete envelope and measure transmission time per hop and verification cost before freezing a wire format.

## Author proof and neighbour handoff

```mermaid
flowchart LR
    C[Enrolled client] -->|Message and author signature| R1[Ingress repeater]
    R1 -->|Original author signature and R1 session tag| R2[Next repeater]
    R2 -->|Original author signature and fresh link protection| RX[Capable receiver or next managed hop]
```

Each verifier checks the exact signed message and its version, purpose, channel, scope, and freshness. Signing the ciphertext allows verification with the enrolled public key. A receiver that needs the text uses the channel key separately. The shared stock Public key does not establish an individual sender.

Use Ed25519 as the initial author-signature design. A signed advert can introduce the full public key. An operator can also enter it directly without an advert. The authorized CLI approves the key, and the client keeps the private signing key on-device. A short enrolled key reference only selects the full key. Handle ambiguous references and maintain bounded replay state across reboot or credential changes.

Provision trusted repeater neighbours separately from client enrollment. Establish the pilot's directed sessions through manually installed peer keys. The sessions must work without named subnet membership, a signed subnet mode, or automatic policy synchronization. Explore an authenticated key exchange and a 16-byte HMAC-SHA-256 tag with a separate per-session counter. Bind routing information that changes at each hop to the link tag. Rekey before counter reuse and define how sessions restart after reboot. Reuse reviewed primitives and evaluate which existing peer-session components fit the data path. Each managed hop replaces the link tag and keeps the original client signature.

The first-hop path idea supplies frame capacity for an explicitly versioned authentication envelope. A stock client sends zero first-hop path entries. After ingress verification, use the normal path field for two-byte routing entries. Define mixed-profile decoding and downgrade handling before implementation.

### Security and capacity tradeoffs

- A trusted relay can drop or delay packets and interfere with local RF. Independent author verification lets each managed repeater reject an invalid author proof or a locally revoked client. Separate neighbour authentication lets it refuse or limit a repeater by its configured identity.
- An ingress-only proof could save airtime and route capacity by letting downstream peers rely on the ingress decision. Retaining the author signature is the Alpha pilot requirement given the compromised-repeater threat.
- A 16-byte pairwise tag applies to a directed link. Sending separately to several neighbours increases transmissions. An independently verifiable broadcast would need a different wire and airtime budget. A single shared MAC key would permit any holder to create group tags.
- A public hash serves as a fingerprint. Ed25519 proof uses 64 bytes. BLS12-381 can use a 48-byte signature with a 96-byte public key and greater verification cost. Keep BLS as a comparison until it has a security and board performance assessment.

For sizing only, take a maximum **185-byte** stock scoped first-hop Public frame. That leaves **70 bytes** below the 255-byte radio limit before routing entries. Assume a 64-byte author signature, a 4-byte enrolled key reference, a 4-byte author counter, a 16-byte neighbour tag, and a 4-byte link counter. This illustrative **92-byte overhead** assumes session selection is implicit. Any additional identifier reduces the budget. The existing name and message share one byte budget, and encryption keeps its 16-byte block padding.

| Max bytes for `name: message` | Two-byte routing entries available |
| ---: | ---: |
| 160 | Frame exceeds the ceiling |
| 139 | 5 |
| 123 | 13 |
| 107 | 21 |
| 91 | 29 |
| 75 | 32 |

The current 64-byte path allocation caps the 2-byte path at 32 entries. Actual forwarding limits can be lower. Compare with a delegated 20-byte handoff that leaves 25 entries at full stock text size, before adding any identity references. The table is a design estimate. Verify exact encoding, hop count and the overhead of a directed route on hardware.

### Manual enrollment capacity

Start by designing for **32 enrolled clients per RAK3401 repeater** and a separate bounded table of trusted direct neighbours. A 48–64-byte record with two durable copies costs 3–4 KiB for 32 clients, 6–8 KiB for 64, and 12–16 KiB for 128 before filesystem overhead. The tested RAK reported roughly 6.3–8.1 KiB of unreferenced filesystem blocks in two configurations. Validate commits, full-table behavior and recovery before choosing the supported limit. Each managed hop needs the enrolled client keys relevant to its forwarding scope, including clients beyond direct radio reach. [RAK storage investigation](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/103)

## Implementation sequence

### 1. Establish the security and resource requirements

1. **Specify trust boundaries and packet guarantees.** Describe who authenticates each protected packet class, which fields they verify, and how direct client delivery differs. Define behavior for unknown versions, stock traffic in strict modes, scope boundaries, and authenticated peer or publisher compromise. Record which packet classes the pilot can forward.
2. **Design enrollment, revocation and replay protection.** Define administrative approval, full-key identity, credential replacement, key storage, revocation and recovery. Bind Protected’s 72-hour probation to eligible enrolled credentials and define conservative behavior across reboot or clock loss. Specify replay state, policy age and partition behavior. State when revocation takes effect at managed repeaters and at clients.
3. **Budget single-frame messages and choose reviewed primitives.** Compare independently verifiable origin proofs, session authentication and group encryption. Budget the complete record, nonce and tag where applicable, routing overhead, and worst-case stack, RAM, flash and airtime. Review the design before implementing a new wire format.

### 2. Build and validate the First Alpha Public pilot

4. **Implement the protected frame and companion support.** Implement sending and receiving, independently verify origin and freshness, and preserve existing stock behavior in Normal. Use deterministic encoding, defined error handling and independent test vectors.
5. **Integrate authenticated repeater forwarding.** Apply scoped policy and current revocation, verify the author and immediate peer at their respective boundaries, and preserve the original proof across both repeaters. Enforce Normal, Protected and Locked behavior and bound verification, admission, queues and airtime. Keep administrative recovery available.
6. **Validate the four-device pilot.** Use the Public frame format inside the isolated private bench. Demonstrate that the enrolled sender’s message crosses R1 and R2, the revoked sender’s message is no longer forwarded after each repeater's local CLI update, and the enrolled sender continues to get through. Verify peer revocation separately. Prove the route with path and repeater TX evidence. Exercise permitted forwarding, bounded failure handling, reboot, replacement credentials, and stale policy. Record delivery, latency, airtime and CPU/memory costs. Run stock Normal and stock ACTOR acceptance separately.

### 3. Extend the authenticated profile after Alpha

7. **Define direct delivery and expand permitted packet coverage.** Evaluate private group text, independently verifiable repeater broadcast, and how direct-only clients obtain and enforce authorization and revocation. Apply the packet guarantees from step 1 to each additional admitted class, including acknowledgement and path responses. Keep unvalidated classes unavailable in the authenticated profile.
8. **Review security and document deployment.** Obtain independent review of the complete protocol and implementation. Close findings, validate the mixed-network boundary and absence of silent downgrade, and demonstrate safe upgrade, rollback and USB recovery. Publish the compatibility matrix and operational limits. Scope any release to the evidence available on the actual firmware images.

## Release evidence

Record the exact firmware revisions and image hashes, supported boards and settings, PASS/FAIL/SKIP results, observed route, policy revisions, and legitimate delivery results. Keep bench channel secrets and private keys out of reports. Treat unauthorized traffic that reaches a managed repeater, a peer using stale policy, and a receiver that hears a client directly as separate test observations. Record the time between issuing revocation and the point where it is enforced at each required boundary.

## GitHub tracking

The First Alpha pilot is tracked under [MSHCHRD-84](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/84). [MSHCHRD-92](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/92) gates [the Alpha release](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/29). GitHub tracks follow-on authenticated profile work separately from the post-Alpha policy synchronization milestone.

| Sequence | Work item | GitHub |
| --- | --- | --- |
| 1 | Protocol and trust model | [MSHCHRD-85](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/85) |
| 1.1 | Packet guarantees and trust boundaries | [MSHCHRD-86](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/86) |
| 1.2 | Enrollment, revocation and replay | [MSHCHRD-87](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/87) |
| 1.3 | Payload budget and crypto review | [MSHCHRD-88](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/88) |
| 2 | First Alpha Public group-text pilot | [MSHCHRD-89](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/89) |
| 2.1 | Protected frames and companion support | [MSHCHRD-90](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/90) |
| 2.2 | Authenticated repeater forwarding | [MSHCHRD-91](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/91) |
| 2.3 | Four-device delivery and revocation validation | [MSHCHRD-92](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/92) |
| 3 | Authenticated profile deployment | [MSHCHRD-93](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/93) |
| 3.1 | Direct delivery and additional packet classes | [MSHCHRD-94](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/94) |
| 3.2 | Independent review and rollout validation | [MSHCHRD-95](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/95) |
