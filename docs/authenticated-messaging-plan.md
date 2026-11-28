# Authenticated messaging implementation plan

This post-Alpha milestone closes the gap between applying a ban to a known device key and identifying that key on an individual message. A legitimate client should still be able to communicate through a Protected or Locked subnet while repeaters stop forwarding a revoked device’s messages. The [project goals](../GOALS.MD) define the outcome. The [first Alpha plan](implementation-plan.md) retains its stock-client compatibility and physical release gates.

## Scope and success criteria

- Start with one single-frame private group-message format and a dedicated test build of the companion firmware. Keep stock companions and the stock app working as today in Normal. Assess which stock app workflows the new companion build can support before promising compatibility for authenticated messages.
- Receiving clients and managed repeaters independently verify the original author. Repeater-to-repeater links authenticate the immediate peer. Use the existing signed policy system to distribute revocations and confirm the applied revision. Evaluate how much of the current control-plane session design can be reused for data traffic without consuming the control-plane airtime budget.
- Bind proof to the immutable message and its version, purpose, audience, scope and freshness. Define protection for mutable routing metadata separately. Treat route prefixes and credential selectors as lookup aids. In Protected or Locked, a missing or unverifiable proof cannot qualify a message for authenticated forwarding.
- Start payload budgeting at **180 encoded bytes**, including security fields inside the routing envelope, and confirm that allocation before choosing a wire format. Use 2-byte path entries on the bench. Measure transmission time per hop and verification cost on the target boards. Defer fragmentation until a measured use case justifies it.

## Implementation sequence

### 1. Establish the security and resource requirements

1. **Specify trust boundaries and packet guarantees.** Describe who authenticates each protected packet class, which fields they verify, and how direct client delivery differs. Define behavior for unknown versions, stock traffic in strict modes, scope boundaries, and authenticated peer or publisher compromise. Record which packet classes the pilot can forward.
2. **Design enrollment, revocation and replay protection.** Define administrative approval, full-key identity, credential replacement, key storage, revocation and recovery. Bind Protected’s 72-hour probation to eligible enrolled credentials and define conservative behavior across reboot or clock loss. Specify replay state, policy age and partition behavior. State when revocation takes effect at managed repeaters and at clients.
3. **Budget single-frame messages and choose reviewed primitives.** Compare independently verifiable origin proofs, session authentication and group encryption. Budget the complete record, nonce and tag where applicable, routing overhead, and worst-case stack, RAM, flash and airtime. Review the design before implementing a new wire format.

### 2. Build and validate the private group pilot

4. **Implement the protected frame and companion support.** Implement sending and receiving, independently verify origin and freshness, and preserve existing stock behavior in Normal. Use deterministic encoding, defined error handling and independent test vectors.
5. **Integrate authenticated repeater forwarding.** Apply scoped policy and current revocation, verify the author and immediate peer at their respective boundaries, and preserve the original proof across both repeaters. Enforce Normal, Protected and Locked behavior and bound verification, admission, queues and airtime. Keep administrative recovery available.
6. **Validate the four-device pilot.** On an isolated private bench, demonstrate that the enrolled sender’s message crosses R1 and R2, the revoked sender’s message is no longer forwarded after policy applies to both, and the enrolled sender continues to get through. Prove the route with path and repeater TX evidence. Exercise permitted forwarding, bounded failure handling, reboot, replacement credentials, and stale policy. Record delivery, latency, airtime and CPU/memory costs against targets agreed before the run.

### 3. Complete the authenticated profile and prepare rollout

7. **Define direct delivery and expand permitted packet coverage.** Decide how direct-only clients obtain and enforce authorization and revocation. Apply the packet guarantees from step 1 to each additional admitted class, including acknowledgement and path responses. Keep unvalidated classes unavailable in the authenticated profile.
8. **Review security and document deployment.** Obtain independent review of the complete protocol and implementation. Close findings, validate the mixed-network boundary and absence of silent downgrade, and demonstrate safe upgrade, rollback and USB recovery. Publish the compatibility matrix and operational limits. Scope any release to the evidence available on the actual firmware images.

## Release evidence

Record the exact firmware revisions and image hashes, supported boards and settings, PASS/FAIL/SKIP results, observed route, policy revisions, and legitimate delivery results. Keep bench channel secrets and private keys out of reports. Treat unauthorized traffic that reaches a managed repeater, a peer using stale policy, and a receiver that hears a client directly as separate test observations. Record the time between issuing revocation and the point where it is enforced at each required boundary.

## GitHub tracking

The [Authenticated messaging milestone](https://github.com/WarDaddyLT/MeshCore-Hardened/milestones) is tracked under [MSHCHRD-84](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/84). GitHub records the parent-child relationships and dependencies. Foundation work can begin ahead of Alpha. Implementation of the pilot follows the [stock-client Alpha release](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/29).

| Sequence | Work item | GitHub |
| --- | --- | --- |
| 1 | Protocol and trust model | [MSHCHRD-85](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/85) |
| 1.1 | Packet guarantees and trust boundaries | [MSHCHRD-86](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/86) |
| 1.2 | Enrollment, revocation and replay | [MSHCHRD-87](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/87) |
| 1.3 | Payload budget and crypto review | [MSHCHRD-88](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/88) |
| 2 | Private group pilot | [MSHCHRD-89](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/89) |
| 2.1 | Protected frames and companion support | [MSHCHRD-90](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/90) |
| 2.2 | Authenticated repeater forwarding | [MSHCHRD-91](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/91) |
| 2.3 | Four-device delivery and revocation validation | [MSHCHRD-92](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/92) |
| 3 | Authenticated profile deployment | [MSHCHRD-93](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/93) |
| 3.1 | Direct delivery and additional packet classes | [MSHCHRD-94](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/94) |
| 3.2 | Independent review and rollout validation | [MSHCHRD-95](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/95) |
