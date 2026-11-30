# Physical LoRa test matrix

This is the bench reference for First Alpha. Run the four link groups in **Normal**, **Protected**, and **Locked**. Record results for each build and mode. Keep the current evidence table separate from expected behavior.

## Four-device bench

| Role | Physical device | Assignment |
| --- | --- | --- |
| ADMIN | Wio Tracker L1 Pro e-ink | Enrolled pilot client and approved administrator |
| R1 | RAK 1W | Primary managed repeater |
| R2 | ThinkNode M5 | Trusted managed peer, or untrusted or denied peer for the relevant case |
| ACTOR | Wio Tracker L1 OLED | Stock companion used for bounded unknown-client and policy tests |

Confirm all four pinned USB identities and use USB for control and evidence collection. Traffic under test travels over LoRa. Use the isolated private fixture, anonymous names, scope `hardened`, 2-byte path entries, and direct adverts only. The recorded bench ran at 869.618 MHz, 62.5 kHz, SF8, CR 4/8. Verify the actual settings in preflight. Keep private channel secrets out of reports.

Apply and read back rules through the authorized CLI on each repeater. Start with both repeaters in the mode listed unless the case specifies a mixed setup. Restore the baseline and verify cleanup between cases. Use R2 as the untrusted or banned repeater so the OLED stays on stock firmware.

## Client and repeater

| ID | Test | Participants | Normal | Protected | Locked |
| --- | --- | --- | --- | --- | --- |
| C1 | Signed pilot text from an established client | ADMIN → R1 | R1 verifies and forwards eligible text | R1 verifies and forwards within the client's allowance | R1 forwards with the required local allow |
| C2 | Authorized read-only remote command and reply | ADMIN ↔ R1, then ADMIN ↔ R2 | Authorized reply arrives over LoRa | Same | Same |
| C3 | Authenticated application delivery through the managed path | Pilot sender → R1 → R2 → pilot receiver | Receiver verifies the original author and displays one message | Same within local limits | Same with the required local client and peer allows |
| C4 | Stock private group text | ACTOR → R1 and R2, observed separately | Eligible text forwards within filters and budgets | Unattributable transit is dropped | Unattributable transit is dropped |

C2 covers the management return path. C3 requires a pilot-capable receiving endpoint and proof of both repeater hops.

## Bad actor client and repeater

| ID | Test | Participants | Normal | Protected | Locked |
| --- | --- | --- | --- | --- | --- |
| C5 | Compare legitimate traffic before, during, and after bounded stock traffic | ACTOR and ADMIN → R1 | Stock traffic stays within its class budget and ADMIN retains service | Unattributable traffic is dropped and ADMIN retains service | Unattributable traffic is dropped and ADMIN retains service |
| C6 | Deny wins over an existing allow | Identifiable test client and an approved control → R1 | Attributable traffic from the denied key is dropped and the control passes | Same regardless of accrued trust | Same even with an allow entry |
| C7 | Replacement key after a ban | E-ink with a separate bench credential → R1 | Key follows Normal admission and budgets | Unapproved key is refused. An eligible approved new key starts at zero allowance and progresses linearly over 72 hours | Key is refused until explicitly allowlisted |
| C8 | Unauthorized management and login-based enrollment policy | ACTOR ↔ R1, then ACTOR ↔ R2 | Unauthorized read is refused. Configured stock admin login remains available with valid credentials | Unauthorized read is refused. Disabled password enrollment cannot add a key. Existing approved admin retains access | Same as Protected with enrollment disabled |

For C6, use a verifiably attributable stock packet for the stock case and a temporary pilot credential for signed group-text revocation. For Alpha, verify C7 first observation, strict-mode refusal, zero initial forwarding allowance, and persistence across reboot on the physical bench. Verify the 24-, 48-, and 72-hour forwarding allowances in native tests. Physical elapsed-time samples are optional follow-up and must be recorded separately.

## Repeater and repeater

| ID | Test | Participants | Normal | Protected | Locked |
| --- | --- | --- | --- | --- | --- |
| R1 | Trusted directed link and author proof | ADMIN → RAK → ThinkNode | Peers authenticate. ThinkNode independently verifies the handoff and original client signature | Same with local author and peer policy enforced | Same with required client and peer allows |
| R2 | Reverse directed route | ADMIN → ThinkNode → RAK, with ThinkNode configured as ingress | RAK independently verifies peer and author | Same within local policy | Same with required allows |
| R3 | Independent local mode decisions | ADMIN → RAK → ThinkNode. RAK stays Normal and ThinkNode changes mode | Both admit eligible control traffic | ThinkNode applies its own eligibility and allowance | ThinkNode drops a client missing its local allow. After the local allow is committed, a fresh message passes |
| R4 | Recovery after reboot | ADMIN, RAK, ThinkNode | A fresh peer session restores forwarding and saved policy persists | Same with restrictions retained | Same with allows and denies retained |

## Bad actor repeater and repeater

| ID | Test | Participants | Normal | Protected | Locked |
| --- | --- | --- | --- | --- | --- |
| R5 | Managed handoff from a repeater without a local peer grant | ThinkNode → RAK | RAK refuses the managed handoff | Same | Same |
| R6 | Revoke an established peer session | ThinkNode → RAK, starting from a successful trusted control | After the local deny commits, the next handoff is refused | Same | Same even if the peer's allow remains |
| R7 | Peer deny across reboot and mode changes | Denied ThinkNode → RAK | Deny persists and handoff is refused | Same | Same |
| R8 | Restore the trusted control | ADMIN, RAK, ThinkNode | A fresh session and permitted message pass after temporary denial is removed and trust is restored | Same under Protected policy | Same with required allows restored |

This bench has one managed repeater path. During R5–R7, verify that ADMIN can still use RAK's authorized local service. Restore ThinkNode's grant and verify routed delivery under R8. Testing rerouting around a denied peer requires another trusted path.

## Evidence and pass criteria

- **Forwarding.** Record sender submission, admission, transmitting repeater, path or authenticated handoff, and application delivery where applicable. The tabletop clients can hear direct RF. A client inbox receipt alone cannot prove that either repeater transmitted.
- **Drops.** Record the receive or setup attempt, the local policy decision, and zero retransmissions of the blocked traffic. For a mid-session deny, record the commit and first refused handoff.
- **Continued service.** Record legitimate delivery and latency before, during, and after the bounded test traffic. Set the delivery and latency thresholds before running the case.
- **Reproducibility.** Record run ID, exact image hashes and source revision, pinned roles, radio settings, mode and rule revision, RX/TX/drop evidence, and cleanup. Record **PASS**, **FAIL**, or **SKIP** with a reason. Exact release images must pass the four-device Alpha acceptance cases before release.

Use the [bench runner and report guide](scripts/hil/README.md). The existing `public-pilot` suite covers the forward proof of concept. This matrix also defines cases that still need implementation or physical evidence.

## Recorded physical results

| Case | Evidence status |
| --- | --- |
| C1, R1, and R2 in all three modes | **PASS** on repeater firmware `ade0541`. Six runs verified both directions with matching author counters, one handoff at the target, zero direct target admissions, and restored starting policy. |
| C2 in all three modes | **PASS** on repeaters `cd9c629` with e-ink pilot `09617c0`. Both repeaters returned authorized status over LoRa matching USB in all three modes. The runner cleared its temporary capture and restored both modes and ACL permissions. |
| C3 in all three modes | **PASS** on the isolated four-device bench with R1 `0879386`, R2 and OLED `cc0bfd4`, and the e-ink sender `09617c0`. Each run recorded both managed handoffs and exactly one authenticated OLED application message with matching text. Run IDs in Normal, Protected, and Locked were `88ca56205f114e0496bb3383b57e0843`, `086b98dc4ecd4f169beb4ffbe89c068a`, and `cc07d756eee941c5b2e3e0ce40b32bbc`. Temporary policy was restored. |
| C4 in all three modes | **PASS** on repeater firmware `ade0541`. Run `058da1808b7e4b6e97c253269cf43115` verified both repeaters forwarded in Normal, held stock group text in Protected and Locked, and resumed after Normal was restored. |
| C5 in all three modes | **PASS** on repeater firmware `cd9c629`. Both repeaters heard the two bounded stock messages. The signed pilot controls arrived before, during, and after that traffic within the 45-second deadline. Stock forwarding followed the selected mode. |
| C6 in all three modes | **PASS** on repeater firmware `cd9c629`. Both repeaters refused the denied stock client's direct advert while the approved pilot client still forwarded. Separately, the target stopped admitting signed group handoffs after committing an author deny that took precedence over the existing allow. Temporary rules and modes were restored. |
| C8 in all three modes | **PASS** on both repeaters `0879386`, with e-ink pilot `09617c0` and the official stock OLED companion `81dbae5`. Run `1e92acc27b684bddb2f47fd8621b90c1` verified six approved-admin replies, six refused unauthorized reads, and password enrollment in Normal only on both repeaters. Starting modes and ACLs were restored. Both temporary passwords were disabled. |
| R4 in all three modes | **PASS** on repeater firmware `cd9c629`. Both repeaters retained their identities and saved policy, then completed a fresh authenticated handoff after reboot. |
| R3 with a Normal origin and Protected or Locked target | **PASS** on repeater firmware `cd9c629`. The target received the first directed frame while the author was unlisted and did not admit it. Adding a local author allow admitted the next independently signed handoff without changing the origin's mode. |
| R5 in all three modes | **PASS** on repeater firmware `cd9c629`. The RAK refused setup from the ThinkNode without its local pilot peer binding. Each case restored the binding and then verified a trusted handoff. |
| R6 and R8 in all three modes | **PASS** on repeater firmware `cd9c629`. After the RAK committed the ThinkNode deny, the ThinkNode queued a fresh handoff and the RAK refused it without advancing its accepted counter. After removing the temporary rule, a fresh trusted session and handoff passed. |
| R7 in all three modes | **PASS** on repeater firmware `cd9c629`. After reboot, the RAK read back the existing ThinkNode deny and refused a fresh directed handoff in each mode. A trusted handoff passed after cleanup. |
| Exact two-hop stock comparison | **SKIP.** The nearby receiving client heard the probe directly with zero hops. |
| C7 first observation and reboot | **PASS on repeater pilot `0879386`.** The new key forwarded in Normal, was refused without approval in Protected and Locked, and started Protected probation with zero forwarding allowance after explicit approval. The entry survived the RAK reboot. Run evidence started at 2026-11-29 22:59:30 UTC. The 24-, 48-, and 72-hour allowances are covered by native tests. The optional physical elapsed-time samples were not run. |
| Preflight after the OLED cable swap | **PASS.** All four USB endpoints responded with their pinned identities. |

The [pilot pull request](https://github.com/WarDaddyLT/MeshCore-Hardened/pull/113) records the passing run and report checksum. The [implementation plan](docs/implementation-plan.md) records the earlier candidate mode results and image hashes.
