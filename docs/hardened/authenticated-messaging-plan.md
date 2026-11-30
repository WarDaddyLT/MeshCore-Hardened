# Authenticated messaging implementation plan

First Alpha includes single-frame authenticated Public group text through standalone managed repeaters. A legitimate enrolled client should be able to communicate through Protected and Locked while those repeaters stop forwarding traffic associated with locally revoked client and repeater keys. The [project goals](project-goals.md) define the outcome. The [first Alpha plan](implementation-plan.md) retains its stock-client compatibility and physical release gates.

## Current implementation

Dedicated repeater and companion builds implement signed client ingress, authenticated directed handoff, and verified application delivery. The bench uses one author, a fresh scope per run, and manually configured full keys. The current scope, bindings, and author freshness counters are volatile. Permanent multi-client enrollment and replay recovery remain proposed. The [wire format](authenticated-public-wire-format.md) documents the implemented frame, and the [Alpha test report](alpha-test-report.md) separates task-build evidence from exact-image acceptance.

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

## Packet and trust contract

The pilot carries Public group text through directed links between standalone devices. The operator provisions the same pilot scope and the relevant full author and peer keys on each verifier. This scope identifies the allowed traffic for the pilot and needs no routing-region changes, subnet membership, or policy distribution service.

*The receiving role determines which proofs must be available.*

```mermaid
flowchart TD
  accTitle: The receiving role determines which proofs must be available
  F{"Frame presented to receiver"} -->|Client ingress| I["Author proof and designated ingress"]
  F -->|Directed repeater handoff| R["Immediate peer proof and original author proof"]
  F -->|Final pilot delivery| C["Final link proof, author proof, and receiver freshness"]
  F -->|Ordinary stock frame| S["Version-one parser and mode-specific legacy policy"]
```

| Receiver and input | Evidence required to process it | Result |
| --- | --- | --- |
| Designated ingress repeater receiving a pilot client frame | The author signature verifies against a locally enrolled full key. The signed scope, channel, purpose, freshness, and designated ingress match local policy. | Apply the client decision and forwarding budget. Retain the signed message and author proof. Add a directed handoff only for an eligible next neighbour. |
| Managed repeater receiving a pilot handoff | The immediate sender is a locally trusted, non-revoked repeater. The link proof binds the whole protected body and this directed handoff. The original author signature and freshness independently pass the receiver's checks. | Apply both peer and author policy. Forward the unchanged author proof with a fresh link proof for the next hop. |
| Capable client receiving the final pilot handoff | The final repeater link and the original author proof independently verify. The client checks its configured scope, enrolled author key, and replay state. | Deliver as authenticated pilot text. Treat ordinary stock reception separately. |
| Any receiver receiving a stock group-text or group-data frame | The legacy channel check applies at the receiver where appropriate. No individual author evidence is available to pilot policy. | Normal retains its existing stock forwarding rules and budgets. Protected and Locked block unattributable stock transit, including messages on Public. |
| Any receiver receiving a stock advert, management message or other stock class | The existing parser and class-specific authentication apply. | Keep existing local services and forwarding policy. A valid advert can introduce a key. Approval and proof for each pilot message remain necessary. |

### Stage, identity, and signed inputs

- **Format discriminator.** Use a distinct versioned group-text envelope. Give client ingress and directed handoff distinct frame stages. Limit pilot interpretation to supported Public text frames and directed routes. Reject unknown versions, invalid lengths, unsupported stages, and out-of-scope frames before normal group processing. Keep the legacy version on the existing path.
- **Immutable author proof.** Bind a protocol discriminator, version, message purpose, Public channel identity, local pilot scope, designated ingress identity, author freshness, and exact encoded message body. The author signature must survive all routing changes. Resolve the full author and designated ingress identities using locally approved records. The final wire budget must account for any reference needed for an unambiguous lookup.
- **Ingress binding.** A client enters through its designated repeater. A repeater receiving the client-stage frame must match that signed ingress identity to its own full key. This prevents a removed handoff from qualifying as a new client ingress at another repeater. Keep the designated ingress binding verifiable downstream. Failover requires an authorized binding change and a newly signed message.
- **Directed handoff.** Use a distinct link authentication context, identify the immediate sender and intended receiver through the authenticated session, and bind link freshness, direction, the immutable author record, signature, and outgoing routing information. Validate the link proof against the current local peer grant. Routing hashes only select paths; the proof must bind the full peer identities through the session.
- **No downgrade inside a managed route.** A pilot frame that fails any check ends at that receiver. Forwarding cannot rewrite it as ordinary Public text. Stock Normal continues to handle genuine legacy traffic under legacy rules. Export to a stock Public frame, independently verifiable repeater broadcast, and protected direct client-to-client messaging are outside the First Alpha pilot.

### Receive and forwarding order

*The receive contract checks shape and link eligibility before author verification.*

```mermaid
flowchart TD
  accTitle: The receive contract checks shape and link eligibility before author verification
  A["Check frame and scope"] --> B{"Stage"}
  B -->|Client ingress| C["Check designated ingress"]
  B -->|Directed handoff| D["Check current peer grant and link proof"]
  C --> E["Verify original author and apply local policy"]
  D --> E
  E --> F["Check and reserve freshness"]
  F --> G["Deliver or wrap for an eligible next hop"]
```

1. Check the radio-frame size, version, stage, route encoding, destination, and configured pilot scope. Bound key and session lookup and apply fixed receive-work limits.
2. For a directed handoff, check the current peer grant and verify the link proof before scheduling author signature verification. For a client-stage frame, check that this repeater is the designated ingress before scheduling the bounded author check.
3. Verify the original author signature and check current local author policy. A deny takes precedence in every mode. The current pilot requires a local allow in Protected and Locked. A separate [probation task](https://github.com/WarDaddyLT/MeshCore-Hardened/pull/121) exercises the 72-hour allowance for eligible pilot keys in Protected. Existing type and category restrictions and airtime budgets still apply.
4. Verify the relevant replay state and reserve the accepted freshness values before delivering or queuing the message. Allocate or advance replay state only for an authenticated identity or session. Keep authenticated replay decisions separate from legacy duplicate hints so an invalid frame cannot suppress a later valid one.
5. For forwarding, select a configured next neighbour, enforce route and airtime bounds, and authenticate the outgoing route under that session. If proof, policy, replay state, route capacity, or session state is unavailable, drop the frame and record an aggregate reason.

A revoked peer loses authority at each repeater where the operator has applied the local change, including for a session that was already active. A compromised trusted repeater can delay or drop traffic and can still occupy local RF airtime. Passing the neighbour check cannot supply the missing author proof or override the receiving repeater's current client ban.

The canonical byte layout, replay persistence, and session freshness rules must be resolved under [enrollment and replay](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/87) and [frame budgeting](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/88). Prototype checks must cover valid ingress and two directed handoffs, mismatched ingress and peer grants, changed signed content, stale counters, alternate stages, unknown versions, scope mismatch, and legacy behavior in each mode. Acceptance requires the original author proof and directed route evidence on the exact images.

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

The current 64-byte path allocation caps the 2-byte path at 32 entries. Actual forwarding limits can be lower. Compare with a delegated 20-byte handoff that leaves 25 entries at full stock text size, before adding any identity references. The table is a design estimate. The [candidate directed wire budget](authenticated-public-wire-format.md) accounts for the stage and explicit session reference and omits optional stock transport codes. Verify exact encoding, hop count and the overhead of a directed route on hardware.

### Proposed manual enrollment capacity

The lab pilot has one temporary author binding. The durable design target is **32 enrolled clients per RAK3401 repeater** and a separate bounded table of trusted direct neighbours. A 48–64-byte record with two durable copies costs 3–4 KiB for 32 clients, 6–8 KiB for 64, and 12–16 KiB for 128 before filesystem overhead. The tested RAK reported roughly 6.3–8.1 KiB of unreferenced filesystem blocks in two configurations. Validate commits, full-table behavior and recovery before choosing the supported limit. Each managed hop needs the enrolled client keys relevant to its forwarding scope, including clients beyond direct radio reach. [RAK storage investigation](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/103)

The [enrollment and replay page](authenticated-public-enrollment.md) records current behavior and the proposed durable counter blocks, recovery, and verification inputs.

## Implementation sequence

*The pilot is one milestone in the broader authenticated messaging plan.*

```mermaid
flowchart LR
  accTitle: The pilot is one milestone in the broader authenticated messaging plan
  R["Define security and resource requirements"] --> P["Build the First Alpha group-text pilot"]
  P --> T["Verify eligible delivery and revocation"]
  T --> X["Post-Alpha<br/>Extend authenticated messaging and review rollout"]
```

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
