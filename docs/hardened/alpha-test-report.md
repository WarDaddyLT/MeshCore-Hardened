# Alpha test report

For the [community Alpha](f1-review.md), all standard roles include [signed multihop channel text](authenticated-flood.md). The earlier directed Public pilot has separate firmware and evidence.

**Status on 30 November 2026.** The agreed 16-case [matrix](physical-test-matrix.md) has passing coverage across earlier task builds. The integrated-image bench run was stopped after C1, R1, and R2 passed. Exact-image Alpha acceptance remains open. See [MSHCHRD-92](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/92) and [MSHCHRD-29](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/29).

## Integrated candidate

Source `98a34f47246cbe7410c1a4634d3a32cf20e7dffc` from the probation integration branch [#121](https://github.com/WarDaddyLT/MeshCore-Hardened/pull/121). The isolated fixture used 869.618 MHz, 62.5 kHz, SF8, CR 4/8, two-byte paths, and the private bench channel. Preflight confirmed four pinned USB devices. All 88 PlatformIO native tests and 37 hardware-runner unit tests passed.

*The integrated run and earlier task builds cover different sets of evidence.*

```mermaid
flowchart TD
  accTitle: The integrated run and earlier task builds cover different sets of evidence
  A["Integrated candidate<br/>Four devices confirmed"] --> B["Host checks<br/>88 native and 37 runner unit tests passed"]
  A --> C["LoRa run<br/>C1, R1, and R2 passed in all three modes"]
  A --> D["R3 interrupted in Protected<br/>Cleanup confirmed"]
  A --> E["Remaining integrated cases<br/>Not run"]
```

| Role | Application | SHA-256 |
| --- | --- | --- |
| R1 | RAK 1W pilot DFU ZIP | `26aa50e4113208a41dfe04970658ff0e2f2dde884a5284abb7862a07ac4a5ed0` |
| R2 | ThinkNode M5 pilot BIN | `fc3eeee78235513998b7aee86905d5d587caeb0cdaecb93514d2288f8226c9dd` |
| ADMIN | Wio e-ink pilot DFU ZIP | `a58d786fef47430f5695b11876d6b551867d4abad9370986c999ab58cfa69f34` |
| ACTOR | Wio OLED stock v1.18.0 DFU ZIP, source `81dbae5` | `d53a06a42b728934903c4c7d480f642031b4272c16f870be5af55b6f9bd88fc3` |
| Recipient | Wio OLED pilot DFU ZIP, built for C3 and not installed during this run | `ed5e7f9258c05f85ec78a29ac9c1b97d7a6c83bb85463591f9323080bc735a3d` |

| Case | Normal | Protected | Locked |
| --- | --- | --- | --- |
| C1, R1 | **PASS** `4c4085658a454d958dbeb8039d17563d` | **PASS** `c5553cb00bc44523b3f21b1f43538143` | **PASS** `551ef581302140d695c6ed318e3742f4` |
| R2 | **PASS** `39778027260a4b46ae4d8ea44a9f125f` | **PASS** `10b5bd6fa0da4acbae918085356f2646` | **PASS** `e0a866344b4e48b4900283858dbff90d` |
| R3, receiving repeater only | N/A | **INTERRUPTED** `ccf7e6507e594aafbffe9b23d8c2c593` | **NOT RUN** |
| C2–C8, R4–R8 | See exact-image coverage below | See exact-image coverage below | See exact-image coverage below |

The forward and reverse tests recorded distinct client ingress and authenticated repeater handoff. The interrupted R3 report records peer setup, restoration of R2's starting mode, and both pilot sessions stopped. The runner returns `FAIL` for an interrupted run. R3 has no candidate policy verdict. C2–C8 and R4–R8 were **NOT RUN** on this candidate. C7 exercises all relevant modes as one physical run.

## Earlier task-build evidence

*The report separates earlier coverage from the routed comparison that was skipped.*

```mermaid
flowchart LR
  accTitle: The report separates earlier coverage from the routed comparison that was skipped
  A["Earlier task builds"] --> B["Passing coverage across the 16-case matrix"]
  A --> C["Quiet stock two-hop comparison"]
  C --> D["Receiver heard the client directly"]
  D --> E["Two-hop comparison skipped"]
```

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
| C7 | **PASS** for physical admission and reboot persistence on `0879386`, run `06a01635527e4775bc7b667a2203c256`. The replacement was refused without approval in Protected and Locked, and approved Protected probation started at zero. Native checks passed at 24, 48, and 72 hours. Optional physical elapsed-time samples were not run. [Evidence](https://github.com/WarDaddyLT/MeshCore-Hardened/pull/121) |
| Preflight after the OLED cable swap | **PASS.** All four USB endpoints responded with their pinned identities. |

The [pilot pull request](https://github.com/WarDaddyLT/MeshCore-Hardened/pull/113) records the historical run and report checksum.

See the [GitHub test evidence index](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/92#issuecomment-7265274028) for links to the individual result discussions and the [unit-test workflow](https://github.com/WarDaddyLT/MeshCore-Hardened/actions/workflows/run-unit-tests.yml) for CI history.
