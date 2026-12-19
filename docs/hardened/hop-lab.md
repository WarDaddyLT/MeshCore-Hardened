# Alpha local trust protocol and measurements

**Alpha protocol.** Standard firmware includes the parser. Local trust requires explicit activation. The USB diagnostic stays outside the release suite. Header values and field sizes below describe [the current implementation](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/src/helpers/HopFrames.h). They are not a public allocation. See [mode setup](mode-setup.md) for operational firmware.

## Direct status exchange

The [status implementation](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/src/helpers/HopStatus.h) uses header `0xaf`, two transport codes and an empty path. A request or reply occupies 173 bytes including six framing bytes, a 103-byte report and a 64-byte signature. The report holds a request or reply byte, four little-endian UTC seconds, a 16-byte challenge, two full 32-byte identities, mode and decision bytes and a 16-byte name. The signature covers the SHA-256 digest of `MCH-STA`, version byte 1, the scope and the report. Status packets are never forwarded by the application.

Both ends verify the destination, region, signature and freshness. A client requires the selected pinned key and a matching outstanding challenge. The repeater reports local client admission only. A busy node, traffic filter or rate limit can suppress a reply. Each node reserves at most one outgoing status packet, attempts at most one targeted verification per UTC second and queues at most one status transmission per 30 seconds. No enrollment records are created. These limits can also delay legitimate requests under load. A zero-length path does not rule out an external retransmission.

Run `python3 scripts/hil/wio_hop_frames.py` after building Wio BLE and running native_hardened to reproduce the [host frames](mode-setup.md#wio-oled-controls).

## Scope and trust

Participants use a 16-byte network identifier and a 16-byte region key. Both must be nonzero. All scalar fields below are unsigned and little-endian. The example uses a fixed region for each receiver. Reset partial state whenever the scope or policy changes. Each device signs with its own Ed25519 key. Neither the region code nor possession of a channel key grants authority.

The [admission check](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/examples/simple_repeater/HopAdmission.h) requires an approved local client for a zero-hop frame. A relayed frame in Secure needs the immediate sender's full key on the local repeater list and a signed Secure declaration. Protected accepts an otherwise unknown relay with a valid signature. A deny on either the author or the relay blocks forwarding. The client verifies both proofs independently and keeps personal trust in the author separate. Trust in earlier forwarding decisions is transitive. Even a signed path cannot prove physical adjacency.

## Signatures and stable identity

Use the first seven ASCII bytes shown for each domain followed by byte 1. Concatenate fields with no padding except the explicit path padding. SHA-256 digests are 32 bytes. Signatures are 64 bytes and public keys are 32 bytes.

| Proof | Signed input |
| --- | --- |
| Author | SHA-256 of `MCH-AUT`, version, network, region, author key, 16-byte nonce, issue time (4), hash width (1), hop limit (1), encrypted group payload length (1), SHA-256 of that payload |
| Relay | `MCH-HOP`, version, author digest, relay key, mode (1), hop count (1), path padded on the right with zero bytes to 64 bytes |
| Fragment | SHA-256 of `MCH-FRG`, version, network, region, packet header, encoded path length, actual path, fragment prefix and fragment data |

The author digest is the stable message ID. The relay replaces the previous handoff while preserving the original signature. Issue time is in seconds. A sender must choose a fresh nonce for each original message. Retransmission of the same original keeps its nonce. The receiver accepts messages strictly newer than its initialization time, at most five seconds ahead of local UTC and younger than 120 seconds. Signed status reports use the same lead allowance and expire at 20 seconds. Local timers never use the allowance. A digest accepted five seconds early can occupy a slot for 125 seconds. The relay preserves the author’s issue time, so the allowance does not accumulate across hops. Unavailable time and clock rollback fail closed. Sixteen live digests fit in each volatile replay table. Full tables refuse new messages until expiry. Host tests use synthetic time. The [five-board clock experiment](five-device-test-report.md#controlled-clock-comparison) used device clocks.

### Restart protection for signed group text

After proof and policy checks, before a relay queues the message or a client delivers it, the firmware reserves UTC seconds through the current time plus 120 seconds. A reservation is reused only while it covers local UTC plus the full five-second lead. This can renew the reservation five seconds earlier. The two F1 journals and their commit witness must agree. Clock entries use the reserved slot equal to roster capacity, carry the upper bound in the value field and leave the profile revision and F1 counters unchanged. Compaction copies the bound into the base entry. No sender, path or content goes into a clock entry.

On restart, the endpoint waits until UTC reaches the saved bound and then rejects every issue time at or before initialization. This covers the latest possible accepted timestamp even if power failed immediately after delivery. A restart can therefore delay service and discard fresh messages during recovery. Advancing the clock far into the future can extend the hold. A failed reservation suppresses delivery or forwarding. An interrupted update can leave storage on hold.

The native tests exercise clock rollback, reservation reuse, journal compaction, interrupted writes, corrupt copies, pause, reactivation and F1 counter retention. A trustworthy clock is still required. This mechanism cannot detect restoration of an entire older filesystem or establish true UTC. Older firmware may discard the bound when saving a legacy profile. It does not provide durable transaction IDs for remote commands. Flash endurance, real power cuts and time recovery on target hardware remain unverified.

## Frame layout

The outer packet uses experimental header `0x94`, a two-byte MeshCore transport code computed over the completed payload, a second code of zero, the encoded path length and the path. Total length must be at most 255 bytes. Path hashes use widths 1, 2 or 3. Count must fit six bits and path storage must fit 64 bytes.

For a zero-hop payload of at most 131 bytes, send one compact frame. Its fields are marker 3, issue time (4), author key, nonce, hop limit, author signature and encrypted group payload. This case has no relay signature. For longer client records and every relayed record, use the fragment format below.

| Offset within packet payload | Field |
| --- | --- |
| 0 | Origin 0, Protected relay 1 or Secure relay 2 |
| 1 | Zero-based fragment index |
| 2 | Total record size (2) |
| 4 | Issue time (4) |
| 8 | First 16 bytes of SHA-256 over the full record |
| 24 | Current sender public key (32) |
| 56 | Balanced record slice |
| Final 64 bytes | Fragment signature |

An origin record contains the nonce, hop limit, author signature and encrypted group payload. A relayed record prefixes the author key and current relay signature. The record tag groups fragments only. Each fragment has its own signature and the receiver verifies the complete author and relay proofs after reassembly.

For a path of P bytes, fragment space is 255 − 6 − P − 120. Divide the record into the minimum number N of frames, rounding up. Slice i starts at floor(i × size / N) and ends before floor((i + 1) × size / N). An incomplete record expires after 30 seconds or at message expiry, whichever comes first. Receivers use two bounded slots and allow eight verification attempts per second across senders. These are experimental limits. Saturation, including legitimate bursts at long path lengths, can cause drops.

## Addressed peer traffic

Addressed text uses the existing experimental outer envelope. Bit 7 of the fragment role selects an addressed record. The low bits still identify an originating client or the mode of the immediate forwarding repeater. Every addressed record uses signed fragments. No compact group encoding is accepted for a peer message.

Immediately after the 81-byte nonce, limit and signature section, the record carries the inner MeshCore payload type plus one, a hop count (255 for discovery by flooding), the full 32-byte destination and, for direct routing, the requested ordered path. Hash width is the signed width of the group format. The inner payload follows. The author signs the digest using the `MCH-PER` version 1 domain, with the body hash covering these peer fields and the entire encrypted payload. The current handoff authenticates the prefix already traversed. A relay must match the next requested path entry, pass local admission and avoid repeating its hash. A path hash selects a route and grants no trust. A direct recipient must match all 32 destination bytes and the completed hop count.

A signed text recipient checks the author against its contacts, verifies the handoff and decrypts with the original author's shared secret. A zero-relay delivery requires a personal author pin. Replies use an encrypted PATH packet containing the observed forward path, the ACK type and the complete 32-byte original message digest. Only a signed reply from the expected full recipient key matching a live digest can update the route and confirm a send. The 32-bit app label remains local. The companion retains eight outstanding entries for up to 120 seconds. New sends can replace the oldest entry. Profile changes invalidate pending confirmations.

The first send uses the contact route if known. A nonzero retry attempt requests signed flooding. The receiver suppresses duplicate application delivery for the same author, application timestamp and text for 120 seconds, while allowing another reply to a newly signed retry. This volatile 16-entry table can suppress intentional identical texts in the same second. Reboot or profile changes clear it. A busy transmitter may miss the reply. A sender must explicitly retry. Login and remote administration remain unavailable in this build.

For peer text the record length is 81 + 34 + requested path bytes + encrypted payload bytes, plus 96 for a relayed record. A 180-byte inner payload with a 64-byte direct route occupies 455 record bytes at a relay. At the final hop, seven fragments of 65 record bytes fit the 255-byte frame limit. The native test verifies this encoding with a synthetic PATH payload. The text composer caps ordinary text at 160 UTF-8 bytes and extended retries at 158. These are source limits. The five-board USB chain delivered 160-byte private samples. Exact limits across all routes, timeout calibration and radio performance still require measurements.

## Channel payload budget

For channel text the inner payload has a one-byte channel selector and a two-byte MAC plus ciphertext padded to 16-byte blocks. It ranges from 19 to 179 bytes. With a four-byte sender name, two separator bytes and five application header bytes, 117 ASCII text bytes fit the compact frame. The 160-byte application limit including name and separator permits 154 ASCII text bytes total. For two-byte UTF-8 units these limits are 58 and 77 whole repetitions, for three-byte units 39 and 51, and for four-byte units 29 and 38.

| Path | Inner bytes | Record bytes | Number of frames |
| --- | ---: | ---: | ---: |
| Origin, compact boundary | 131 | Compact | 1 |
| Origin, maximum | 179 | 260 | 3 |
| First relay, two-byte path | 179 | 356 | 3 |
| Full 63, 64 or 63 path bytes at widths 1, 2 or 3 | 179 | 356 | 6 |

These are format limits. The native tests construct maximum encoded paths. They do not establish that a real route will cross this many repeaters. The longest case needs more fragments than the default four-packet group queue limit. The scheduler holds one encoded record and queues one fragment at a time. It preserves the reserved management slots and rechecks the policy revision, scope, clock and exact frame before each transmission. A revocation or failed send cancels the unsent remainder. A busy scheduler can reject another message. The [USB application tests](five-device-test-report.md) observed discovery, direct sends and matching acknowledgements. Over-air comparisons remain unmeasured. Signed remote management is deferred.

## Reproduction and limits

Run `pio test -e native_hardened` for serialized frames through the dispatcher, reordering, tamper rejection and role decisions. The [USB diagnostic](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/scripts/hil/wio_hop_bench.py) passes those frames by cable with disposable identities and a volatile policy fixture. It does not configure a live repeater, use persistent RuleStore media, exercise RF scheduling or establish delivery latency. Independent cryptographic review, interoperability testing and exact release-image measurements remain open.

## Three-Wio USB results

On 16 December 2026 three Wio Tracker L1 Pro boards ran the same `WioTrackerL1_hop_bench` application from the development worktree based on `6e03fd1`. The diagnostic DFU ZIP SHA-256 was `7863707b463f2cb90f9a7e8fb7fdfbb294c10cdd4bb6528f1977d0068a90eb25`. The build used 26,004 bytes of RAM and 314,132 bytes of flash. These totals exclude the production companion, repeater and BLE services.

The host moved serialized packets by USB with no radio send. Each device used a fresh disposable identity. The first exercise ran A → B → C → A, with B and C acting as Secure relays and A verifying the returned message. The other exercises ran A → B → C, with C verifying and decrypting the message. There was no fourth independent endpoint.

**Passed** — unknown client rejection, altered frame rejection, repeated ingress rejection, unknown Secure relay rejection, two signed relay handoffs, Protected acceptance of an unknown relay, separate verified and trusted author results, duplicate suppression, out-of-order reassembly and exact synthetic ASCII content. The local policy was an in-memory fixture. Native tests exercise the separate RuleStore integration.

| ASCII text bytes | Origin frame sizes in bytes | First relay frame sizes in bytes |
| ---: | --- | --- |
| 1 | 143 | 226, 226 |
| 32 | 175 | 242, 242 |
| 117 | 255 | 230, 231, 231 |
| 118 | 240, 240 | 236, 236, 236 |
| 154 | 212, 213, 213 | 246, 247, 247 |

Ten trials used 32-byte text, a four-byte sender name, two-byte path entries, an isolated random scope and nRF52840 CC310. Firmware measured elapsed microseconds on the device. Values below are milliseconds rounded to one decimal place. The nearest-rank p95 is the maximum of this small sample.

| Operation | Median | p95 |
| --- | ---: | ---: |
| Author digest and signing on A | 11.7 | 11.7 |
| Standalone author digest and verification on C | 17.6 | 18.6 |
| B processing the complete one-frame ingress through preparing the outgoing record | 102.5 | 103.5 |

The relay measurement includes repeated proof checks and handoff signing. It excludes outgoing fragment encoding, scheduling, USB movement and radio airtime. The verification measurement is a separate repeat after successful receipt. No stock comparison, over-air latency, practical maximum hop count, durable replay test or RAK/Solar timing is established by this run.

## Signed clock recovery v1

The [recovery implementation](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/src/helpers/HopClock.h) uses scoped control header `0xac`, zero path bytes, two transport codes and a 248-byte body. Each transmission occupies 254 bytes. The fixed body contains the stage (1), administrator and target public keys (32 each), stage data (22), origin signature (64), relay count (1), current sender public key (32) and handoff signature (64). The two SHA-256 transcripts start with `MCH-RTC` and domain byte 1 or 2, then the 16-byte network and 16-byte region. The origin signs the fields through stage data. Each sender signs all fields through the immediate sender key. Relays preserve origin evidence and replace the handoff. Recovery uses a separate flood capped at eight forwarding relays and the local flood limit. It does not carry arbitrary commands or chat.

| Stage | Signer | Stage data |
|---|---|---|
| 1 Query | Administrator | 10 random bytes and 12 zeros |
| 2 Challenge | Target | Query prefix and 12 fresh target bytes |
| 3 Set | Administrator | First 18 bytes of SHA-256 of challenge data and four-byte little-endian UTC |
| 4 Receipt | Target | Same token and actual RTC readback |
| 5 Login | Administrator | 18 random bytes and four zeros |
| 6 Authorized | Target | Login prefix and current RTC reading |

A target checks its current ACL and local denies on each request. Login reports existing administrator membership. No forwarding grant, login response or transport code permits a clock write. Only a signed Set matching the target’s live, single-use challenge can change the RTC. Reboot discards the challenge. Endpoint timers use elapsed milliseconds. The target estimates return travel from half the challenge round trip and refuses backward changes. A delayed or asymmetric route can introduce error. The operator must supply correct UTC and verify that traffic resumes. The persisted signed-data restart boundary remains in force.

Relays suppress eight recently verified records for 120 seconds and admit at most one verification attempt per 250 ms. Old queries can consume capacity or elicit a fresh challenge after cache loss. They cannot by themselves set time. A full cache, lost response, policy change, timeout or congestion can require a retry. The signed fields expose identities and time to observers. This protocol depends on fresh device entropy, trusted administrator keys and correct local trust configuration. It has not had an independent security review.
