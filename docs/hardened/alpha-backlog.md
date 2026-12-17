# Hop-by-hop Alpha scope and backlog

The Alpha supports a single operating profile along a route. Standard images contain hop-by-hop trust. Operators choose when to activate it. Use [the mode guide](mode-setup.md) for migration and recovery.

**Warning for field testers.** Use the same profile at both endpoints and all relays. A mixed path can lose messages. Never retry by silently switching to stock. Synchronize UTC on every participating device. Signed messages can lead each receiver’s clock by up to five seconds. Older builds reject any lead. Use at least one repeater for signed channel messages. This is intentional. Addressed private messages have separate routing rules.

| Task | Alpha decision | Completion criteria |
|---|---|---|
| A01 · General signed multi-hop administration | Deferred beyond [administrator login and clock recovery](mode-setup.md#restart-and-clock-recovery). | Demonstrate a destination-authorized write and signed readback through two relays, rejection of unauthorized requests, replay handling and safe recovery after a lost response. |
| A02 · Mixed profiles | Unsupported for Alpha. Keep the warning in release notes. | Define expected delivery or rejection for every endpoint and relay combination. Resolve the 840 undefined host cases and test for downgrade. |
| A03 · Independent protocol review | Deferred beyond Alpha. No security assurance claimed. | Review versioned encoding, trust boundaries, clock and replay logic, failure modes and remediation. |
| A04 · RF and physical UI | Accept wired functional evidence and owner review of [host OLED frames](_assets/hop-oled.png) for Alpha. | Validate the actual controls, panel, radio path and latency separately. The five-board USB run has no RF power setting or measured RF result. |
| A05 · Clock robustness | Use [signed multi-hop or direct recovery](mode-setup.md#restart-and-clock-recovery) when UTC is lost. | Evaluate RTC retention and visibility of lost synchronization while retaining the five-second lead limit and restart protection. Repeat the [clock experiment](five-device-test-report.md#controlled-clock-comparison). |

Deferral changes release scope only. Historical failures, blocked measurements and undefined combinations retain their original classifications.
