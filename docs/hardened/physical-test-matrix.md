# Physical LoRa test matrix

## Hop-by-hop Alpha validation plan

**Test plan.** See the [five-board results](five-device-test-report.md) for completed work and the [Alpha backlog](alpha-backlog.md) for deferred coverage. Record passes, failures, blocked cases and unresolved specifications separately for each image.

| Exercise | Required evidence |
| --- | --- |
| Local admission | On a client → R1 → R2 → client path, enroll the author only at R1. Check R1 admission, R2 acceptance of R1 and recipient author verification. Repeat in reverse with the other client enrolled only at R2. Vary each grant independently. Confirm Protected accepts a valid unknown relay and Secure rejects it. |
| Containment | Deny a previously trusted relay while traffic is queued. Verify that each updated neighbor stops accepting it after commit and restart. Check that a replacement key has no inherited permissions. |
| Integrity and replay | Alter content, scope and destination independently. Test expiry, repeated fragments, power loss, invalid clock and full storage. Record delivery and forwarding separately. |
| Routing | Compare Normal with the pinned stock baseline. Check flood, direct, discovery, lost ACKs, route changes and loops. Verify finite transmissions, one application delivery and no unsigned fallback. |
| Deferred remote administration | Use a technician authorized only at the destination for administration. Verify encrypted requests, signed readback, duplicate-write handling across reboot, unauthorized rejection and a change that removes the return route. |
| Resource limits | Simulate 10,000 unknown identities. Measure memory, writes, verification load, airtime and legitimate traffic progress. Check for zero automatic enrollments. |
| Capacity and timing | Measure UTF-8 bytes by message class and path width, fragment count and usable hops. Record sample counts, median and p95 for signing, verification, scheduling, radio and total latency on Wio L1 Pro OLED, RAK WisMesh 1W and Solar Pro. |
| Client and migration | Capture actual OLED states including silence, stale evidence and explicit rejection. Verify F1 data and identity preservation, recovery and no implicit mode change. |

Use isolated fixtures for overload and fault simulations. Follow the controlled RF and independent evidence requirements below for physical tests. Label simulation results separately.

See the [three-Wio USB report](hop-lab.md#three-wio-usb-results) for hardware processing and frame lengths. The two Wio relays used a test policy in RAM. The optional RF check below remains unmeasured.

## Optional isolated four-device RF check

This plan is separate from the [five-board USB report](five-device-test-report.md). The [Alpha scope](alpha-backlog.md) accepts wired functional evidence. No over-air result was inferred.

Use two Hardened companions and two managed repeaters in a controlled RF enclosure or attenuated fixture. Match exact board variants and stable USB identifiers to each image. Record the firmware hashes, recovery images, allowed radio settings, private scope, channel, airtime budget, clocks and role assignments before transmitting. Low power and a private region alone cannot establish isolation or topology. Keep identifiers and credentials in private records.

| Slot | Role and setup |
| --- | --- |
| A | Client approved at R1. In Secure pin R1 for replies. |
| R1 | Approve A. In Secure approve R2. |
| R2 | Approve B. In Secure approve R1. |
| B | Client approved at R2. In Secure pin R2 for incoming traffic. |

Use controlled links A ↔ R1 ↔ R2 ↔ B. Verify the graph independently. Use a fresh baseline for each matching profile. In Normal, compare ordinary channel, private discovery and learned direct sends with the pinned stock baseline. In Protected and Secure, send fresh signed channel text and private text in both directions. Record each admission, actual relay transmission, return path, application queue and acknowledgement separately.

A connected channel case requires one matching delivery and independent evidence from both relays. A private case also requires the expected discovery or direct flag and matching acknowledgement. A direct RF shortcut invalidates the path observation. Record missing observations as blocked, unexpected behaviour as failed and unsupported mixed profiles separately. Restore the authorized starting configuration and verify it after testing.

Keep negative cases, overload, cycles and malformed input in disconnected host tests. Use only ordinary traffic in the RF fixture.
