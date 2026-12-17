# Hop-by-hop trust in MeshCore Hardened

[Configure repeaters and clients by mode](mode-setup.md) · Setup, verification and rollback

Each repeater decides locally whose traffic it will forward. Recipients independently verify the original author. Operators need no central registry or shared membership database. Standard images include local trust. Operators [activate it explicitly](mode-setup.md#prepare-local-trust).

## Implementation status

The Alpha supports signed channel text through a repeater, [addressed private messages](hop-lab.md#addressed-peer-traffic) and [direct status reports](hop-lab.md#direct-status-exchange). Repeater operators inspect approvals with `rules list client` and `rules list repeater`. The unfiltered view includes shared policy and denies. Existing F1 installations keep their configuration until an explicit switch.

The [receiver](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/src/helpers/HopProof.h) rejects messages issued at or before initialization, more than five seconds ahead of local UTC or at least 120 seconds ago. It keeps up to 16 accepted digests. A full table can reject legitimate traffic until entries expire. The [persistent restart bound](hop-lab.md#restart-protection-for-signed-group-text) can delay operation after reboot. The [five-device report](five-device-test-report.md#controlled-clock-comparison) demonstrates why UTC must agree at every hop.

## How a message crosses the network

Consider a message travelling from Alice through R1, R2 and R3 to Bob in Secure mode.

| Device | Decision on this journey |
| --- | --- |
| Alice | Signs the original message with her own identity. |
| R1 | Checks Alice's signature and local client permission. Signs the outgoing handoff. |
| R2 | Checks Alice's original signature, R1's handoff and R1's local repeater permission. Signs its own handoff to replace R1's. |
| R3 | Checks Alice's original signature and the handoff from locally trusted R2. Applies its own forwarding rules. |
| Bob | Checks the final handoff and verifies Alice's original signature. Shows separately whether he personally trusts Alice's full key. |

R2 need not enroll Alice. For replies, configure the corresponding trust relationships in the reverse direction. Local approval is directional. A name, short path hash or shared channel key cannot grant permission.

The author signs the content and its context, including scope, destination or channel, message identity and freshness. A relay may change routing information while preserving the original signed content. Each handoff authenticates the current sender and routing information. The recipient cannot reconstruct a verified history of every hop or prove physical proximity from a signature.

## Repeater operating modes

Use the [operator guide](operator-guide.md#choose-and-verify-an-operating-mode) to configure these profiles.

| Decision | Normal | Protected | Secure |
| --- | --- | --- | --- |
| Ordinary application forwarding | Stock behavior with configured filters and limits | Excluded | Excluded |
| First repeater receiving a client transmission | Stock behavior | Manually approved client | Manually approved client |
| Relayed message | Stock behavior | Verify handoff without requiring local relay approval | Verify handoff and require local relay approval |
| Original author signature | Stock behavior | Required | Required |

Protected cannot establish that an unknown relay actually checked the originating client. A sender can generate another key and claim to be a relay. Choose Secure throughout a network that depends on client admission. Secure requires a signed Secure declaration from each approved forwarding neighbour. A compromised relay can falsely claim compliance. A reported mode cannot prove honest enforcement.

Authenticated traffic must never silently fall back to ordinary text, even during routing retries. If an authenticated operation is unsupported, the client must report that limitation. Changing back to Normal is an explicit choice.

## Local containment and field maintenance

Operators manually add and remove full identities on each repeater. Client, repeater and administrator permissions are separate. An applicable deny overrides an allow. Unknown senders receive no pending enrollment slots or permanent records. A new key needs its own approval. Bound verification work, temporary packet storage and airtime across all senders so rotating keys cannot evade every limit. Saturation can still disrupt service.

A compromised trusted relay can admit unauthorized clients, drop traffic or misreport its status. It cannot sign as an uncompromised author. To isolate a relay, the maintenance team should take these steps.

1. Confirm the full compromised key and identify every neighbor that accepts it. Check for separate administrative permissions.
2. Establish an alternate management path where possible. Have each neighbor deny the key, revoke any separate access and recheck queued traffic before sending.
3. Read back the effective decision on each repeater and verify it survives restart. Track unreachable devices separately. A local change leaves other repeaters' policies intact.
4. Use physical USB recovery if a route is lost. Verify replacement identities independently before granting access.

### Remote CLI changes

**[Backlog A01](alpha-backlog.md).** The [clock recovery exchange](mode-setup.md#signed-multi-hop-recovery) supports pre-enrolled administrator login and clock correction. Use local USB for other policy changes. The following describes general administration in future releases.

A technician must be able to administer a remote repeater through authorized intermediate repeaters. The relays forward encrypted requests and replies under the same admission, scope, replay and airtime rules as other authenticated traffic. Only the addressed device executes a command. It checks the technician's full identity, current local privileges and request freshness. Grant each technician individual administrative access only where needed.

Bind the authenticated result to the target, request and applied configuration revision. A route change may cut off the reply even after a successful write. Try another permitted route and read back the effective state before retrying. A timeout leaves the outcome unknown. A duplicate request must never repeat a write, including after a restart. No management exception permits a revoked handoff.

### What the client can show

The [Wio Tracker L1 Pro OLED page](mode-setup.md#wio-oled-controls) separates the local toggle, selected repeater, reported mode, access decision, last transmission and evidence age. Only fresh authenticated evidence from the selected verified identity can establish ALLOWED or DENIED. Silence leaves access UNCONFIRMED. Show NO REPLY, UNVERIFIED or STALE as appropriate. STOCK ONLY requires explicit evidence. FORWARDED describes that repeater's action. End-to-end delivery needs separate recipient evidence.

## Compatibility and evidence

Preserve stored identities, rules, settings and replay state on upgrade. Keep existing F1 behavior identifiable until an operator explicitly migrates. Changing the Locked label alone cannot provide Secure semantics. Do not silently convert a shared roster into local trust or export authenticated messages as stock traffic.

See the [current evidence](five-device-test-report.md), [optional RF checks](physical-test-matrix.md) and [Alpha backlog](alpha-backlog.md). Signed delivery does not guarantee confidentiality, availability or physical adjacency. Maximum payloads across every path, hardware power-loss recovery and RF latency remain open.
