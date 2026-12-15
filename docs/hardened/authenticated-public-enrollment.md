# First Alpha Public enrollment and replay

The Public pilot uses manually provisioned keys and local policy on standalone repeaters. The [pilot wire format](authenticated-public-wire-format.md) defines the author and directed-handoff proofs.

## What the current pilot implements

*Pilot bindings are temporary while ordinary local rules remain persistent.*

```mermaid
flowchart TD
  accTitle: Pilot bindings are temporary while ordinary local rules remain persistent
  U["USB bench provisioning"] --> V["Temporary author, ingress, and peer bindings"]
  V --> C["Volatile author counters for this run"]
  U -.-> P["Persistent local policy<br/>Separate from pilot state"]
```

- Each repeater holds one temporary author reference, full author key, and ingress key, plus one configured repeater peer. It can also bind a separate receiving companion. The recipient keeps one configured author, ingress, and sending peer. The bench runner provisions these bindings over USB for an isolated run.
- Repeater and recipient author counters are increasing within the configured run. The sender counter, verifier counter, and current pilot bindings are volatile. `pilot stop`, a fresh scope, and reboot affect the temporary session and counters. Use a fresh pilot scope for each run. A durable peer epoch on the repeater supports directed-session setup and does not persist author replay state.
- Local rules are separate and persistent. The pilot on `main` requires an explicit local author allow in Protected and Locked and checks denies in every mode. [PR #121](https://github.com/WarDaddyLT/MeshCore-Hardened/pull/121) adds explicitly approved pilot probation and has separate bench evidence.

## Proposed durable profile

The remainder of this page describes design targets. The 32-author roster, durable author counter blocks and replay floors, out-of-order bitmap, and USB replay recovery are not implemented by the current pilot.

## Credentials and provisioning

1. Provision the approved Public pilot scope and full keys on each participating device. For an author, record its full public key, a stable selector, its designated ingress binding, and its local admission state. A signed advert can supply key material. Approval is an authorized CLI action.
2. Provision trusted directed neighbours separately. Peer trust allows a link to carry pilot frames. Local author enrollment determines who can originate them. A publisher or ordinary management role gains neither pilot permission through that role alone.
3. Use a configured ingress directory to resolve the full designated repeater key. An author record can refer to that directory instead of duplicating a 32-byte ingress key. Changes to the binding retain the existing author's replay state. Keep the selector and scope mappings consistent on every device that verifies the message. Reject ambiguous or absent mappings.
4. Store the enrollment, revocation, and protected replay floor durably before acknowledging a change. Keep the private signing key on the client. Show enrolled and revoked status, full public keys, and local replay floors through authorized readback. Keep counters and session state bounded. Retain no message history.

Start with 32 author records on the RAK3401. Revoked author keys and their replay floors count toward that limit. At capacity, reject new enrollment and preserve current policy. Evaluate actual encoded byte counts, filesystem reserve, and durable variants on both boards before choosing the supported capacity. Keys retained for prior scope configurations can be released by deliberately retiring that scope. An operator must provision a fresh scope before using a wiped or rolled-back roster for protected traffic.

### Admission and revocation

An enrolled key can supply an author proof. Local forwarding policy still controls whether the message proceeds. Protected may admit a newly enrolled key into the existing probation schedule. Explicit allow grants remain deliberate administrative decisions. Locked requires the local allow decision. Apply client denies ahead of both. Use dependable elapsed time for probation, independently of the message counter.

*The proposed durable design ties replay state to the full author key.*

```mermaid
flowchart LR
  accTitle: The proposed durable design ties replay state to the full author key
  A["Authorized enrollment"] --> E["Record full key and replay state"]
  E --> D["Local revocation"]
  D --> F["Retain replay floor for that key"]
  F --> R["Re-approval retains the floor"]
  D --> K["Replacement key needs separate approval"]
```

Revocation is local. Remove the author allowance or deny the author on each intended verifier. Preserve that key's replay floor if the same key is later re-approved. A replacement key needs a new approval, distinct selector, and its own probation and replay state. Changing a peer grant invalidates active sessions with that peer. Recheck current grants at use time. Ordinary stock Normal forwarding keeps its existing rules.

## Author freshness

Use a nonzero unsigned 32-bit author counter, scoped to the enrolled full key and pilot profile. The signature binds the counter. The base plan uses counter blocks of 32. All arithmetic validates the upper bound before computing a new block. Reserve zero and stop before counter wrap. Renew the credential or the provisioned scope before exhausting the space.

### At the author

Durably reserve a block before signing from it. Within a running session, issue each counter at most once. After reboot, skip the entire last reserved block and reserve the next block before sending again. Use a counter record scoped to the active author key and pilot scope. If the counter cannot be read or committed, hold pilot sending and expose local recovery.

### At every managed receiver

Track a durable block ceiling per full author key and pilot scope. On entry to a new block, commit its upper boundary before a frame from that block is delivered or queued. Keep one volatile bitmap for that block. Accept an unused member of the active block in any order. Once a newer block is admitted, discard the older bitmap and close the older block. After reboot, also close the last reserved block, including any of its unused counters.

*Under the proposed design, durable replay state advances only after successful checks.*

```mermaid
flowchart TD
  accTitle: Under the proposed design, durable replay state advances only after successful checks
  A["Candidate passes proof and local policy"] --> B{"Counter block"}
  B -->|Older or already seen| D["Reject"]
  B -->|Active and unused| M["Mark counter used"]
  B -->|Newer| C{"Ceiling commit succeeds?"}
  C -->|No| X["Hold delivery"]
  C -->|Yes| M
  M --> Q["Queue or deliver"]
```

Select the candidate record without modifying state. Verify the stage, required link proof, author signature, and current local policy first. For a newer block, advance the durable ceiling only after those checks and admission succeed. A failed write yields no delivery and leaves the previous valid ceiling in place. Reserve replay state before handoff or delivery. This uses one ceiling update per normally traversed counter block. Keep a bounded policy for authenticated jumps so a faulty sender cannot consume journal bandwidth assigned to other authors. Counters grant no trust or extra send quota.

Closing a block can drop legitimate late frames around a receiver reboot or a boundary. The Alpha recovery path is local. Read the durable ceilings at each configured verifier on the affected path and advance the author over USB to the first block above the highest reported ceiling. The client persists the advance before sending. Allow forward-only advances and require local authorization. Never lower a receiver's replay floor to recover message delivery. Measure the resulting outage and document the procedure with the pilot. Later work can assess authenticated resynchronization without changing the Alpha trust semantics.

### At a directed link

Keep link replay state separate from author counters. Bind the two full endpoint keys, direction, and pilot context to a fresh authenticated session. Track an independent receive counter or bounded window per direction. Reject old sessions after reboot or revocation. Re-establish with fresh authenticated handshake inputs and rekey before link counter wrap. Link replay state does not replace the durable author decision. Review the handshake, key separation, and byte layout under frame budgeting.

## Verification inputs

| Case | Expected result |
| --- | --- |
| Fresh enrolled author sends counters 6, 9, 8, then 8 again | Commit ceiling 32 once. Accept the first three and reject the repeated 8. |
| Receiver reboots with ceiling 32, then receives counters 9, 32, and 33 | Reject 9 and 32. Verify 33 and commit ceiling 64 before forwarding. |
| Receiver enters the next block but the durable commit fails | Retain the last sealed ceiling, keep the newer frame out of delivery, and expose recovery. |
| Sender reboots after reserving the first block | Reserve the next block before signing. The first possible counter is 33. |
| Author flags change from allowed to denied and back | Reject while denied and retain the same replay ceiling on re-approval. |
| Authorized USB recovery advances an author past ceiling 64 | First new counter is at least 65. Attempts to reuse an older block fail. |
| Ambiguous selector or missing ingress binding | Reject and leave author and link replay state unchanged. |
| Separate peer link keys or session generations | Advance counters only for the authenticated direction and current session. |
| Reboot with an unverifiable roster or replay record | Hold protected forwarding and preserve USB recovery and permitted stock operation. |

Measure serialized storage at empty and full enrollment, peak RAM, writes per active author, retained state after failed writes and reboot, and delivery recovery on the exact pilot images. The durable-profile verification plan calls for counter block edges, exhaustion, out-of-order handling, clock changes, mismatched scopes, failed authentication, lost writes, and full capacity. Current pilot results are recorded separately in the [Alpha test report](alpha-test-report.md). Run the physical pilot separately from the stock-client release checks.
