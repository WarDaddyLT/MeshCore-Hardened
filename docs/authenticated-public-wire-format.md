# First Alpha authenticated Public wire budget

This candidate format follows the [pilot trust contract](authenticated-messaging-plan.md). The layout, algorithms, and storage measurements need review before production implementation. The pilot uses current Public group text as its encrypted body, a single locally provisioned 16-byte pilot scope, and manually trusted directed peers. The scope is separate from routing regions and named subnets.

## Frame layout

Use the next payload-version value, currently named `PAYLOAD_VER_2` and encoded as `01` in the upper header bits. Pilot group text uses a direct route without transport codes. Its header is `0x56`. Ordinary version-one packets keep the existing encoding and receive path.

| Field in wire order | Size | Notes |
| --- | ---: | --- |
| Mesh header | 1 | Pilot version, group-text type, direct route. |
| Path descriptor and path entries | 1 + 2 per entry | Two-byte entries only. Client ingress uses zero entries. Handoffs use at most four entries in this profile. |
| Stage | 1 | `0x01` for client ingress, `0x02` for an authenticated directed handoff. |
| Author reference | 4 | Selects the same locally enrolled record on every verifier. |
| Author counter | 4 | Nonzero and little-endian. Uses the durable author replay policy. |
| Public group body | 3 + 16 per AES block | Existing Public channel hash and channel MAC followed by the ciphertext. Accept at most nine blocks. |
| Author signature | 64 | Ed25519 over the original message record. Carried unchanged. |
| Link session reference | 4 | Handoff only. An identifier for the established directed session. |
| Link sequence | 4 | Handoff only. Nonzero and little-endian. |
| Link tag | 16 | Handoff only. First 16 bytes of HMAC-SHA-256. |

The frame must have the exact lengths implied by the stage, decoded path, and ciphertext block count. The body occupies at most 147 bytes, within the proposed 180-byte application budget. Client ingress is at most 222 radio bytes. The maximum-size handoff is 246 bytes before its path entries and 254 bytes with four entries, within the 255-byte ceiling. The name, separator, and message can use 139 plaintext bytes after the timestamp and subtype.

A two-repeater pilot can use three radio transmissions, including ingress and final delivery, with room for the corresponding two-byte route entries. Reuse the direct path representation and verify actual routing against both repeater TX observations. The byte count alone says nothing about which nodes forwarded a frame.

The 184-byte stock packet payload array cannot hold the largest protected envelope. Keep stock packet storage and forwarding behavior intact. The current repeater and companion pools have 32 and 16 packet slots. Adding 97 bytes to every slot would cost 3,104 and 1,552 bytes respectively before alignment. Measure a bounded pilot allocation against those baselines before choosing the representation. Reject incomplete, oversized, and unsupported version/type/route combinations at dispatch. If the pilot queue fills, preserve space for local management and the stock path.

## Authentication inputs

All fixed-width integers use little-endian order. The domain labels below are ASCII without a trailing NUL. Specify independent test vectors for each input before implementing the codec. The version-one Public channel MAC remains part of the group body. Individual author authority comes from the Ed25519 proof.

- **Author signature.** Sign the concatenation of `MH-PUBLIC-ORIGIN-1`, the 16-byte pilot scope, the full 32-byte author key, the full 32-byte designated ingress key, the four on-air author reference bytes, the four on-air author counter bytes, the group body length as a 16-bit integer, and the exact group body. The domain establishes the version, purpose, and Public channel profile. Each verifier resolves the same author and ingress keys through approved local records. The ingress verifies its own key matches the signed identity. Route, stage, and link metadata can change without rewriting this proof.
- **Directed handoff tag.** Authenticate the concatenation of `MH-PUBLIC-LINK-1`, the pilot scope, the full sender and receiver keys in that order, the protected radio frame length excluding the link tag as a 16-bit integer, and the entire on-air frame through the link sequence field. The HMAC covers the immediate direction, route metadata, author fields, original signature, session reference, and sequence. Verify in constant time and update the replay window only after proof and local policy checks succeed.

[Ed25519 specification](https://www.rfc-editor.org/rfc/rfc8032) · [HMAC specification](https://www.rfc-editor.org/rfc/rfc2104)

## Directed session

The candidate setup uses header `0x6e` for version-two direct control and path descriptor `0x40`. The body contains a one-byte subtype, the ordered 32-byte initiator and responder keys, their two 16-byte freshness tokens, and a 64-byte signature. This frame is 163 radio bytes. Subtypes `0x01`, `0x02`, and `0x03` identify challenge, response, and confirmation. The challenge carries a zero responder token. Each signature covers `MH-PUBLIC-SETUP-1`, the 16-byte pilot scope, and the exact body before the signature. The initiator signs the challenge and confirmation. The responder signs the response.

Check that the local device is the intended endpoint, that the peer is currently permitted, and that each transition matches its outstanding transcript. Bound work and keep at most one pending setup per approved peer. An initial challenge cannot replace a working session. The initiator becomes ready after validating the response and sending confirmation. The responder becomes ready after validating that confirmation. Reject unexpected tokens and invalid counter values without changing the existing session. Generate a 16-byte token from a durably reserved 32-bit boot epoch, a 32-bit per-boot allocation counter, and eight fresh random bytes. Hold setup when durable epoch reservation fails or a counter is exhausted. Discard sessions on reboot or local revocation.

The candidate reuses the existing identity shared-secret primitive and rejects an all-zero result. For HKDF-SHA-256, the input key material is that shared secret. The salt is the SHA-256 digest of `MH-PUBLIC-SETUP-1`, the pilot scope, both ordered endpoint keys, and both nonzero tokens. Expand with `MH-PUBLIC-LINK-KEY-1` plus a direction byte for a 32-byte HMAC key, and `MH-PUBLIC-LINK-REF-1` plus that byte for the four-byte lookup reference. Direction `0x00` is initiator to responder and `0x01` is responder to initiator. Reject ambiguous live references and rekey before sequence reuse. Protocol review must cover shared-secret validation and independent verification of the transcript and derivation. Static identity shared secrets lack forward secrecy, so keep the author signature independently verifiable across the route. [HKDF specification](https://www.rfc-editor.org/rfc/rfc5869)

## Measurements and acceptance

Verify minimal, maximum, and out-of-range frames, immutable signing bytes across two hops, canonical lengths, distinct peer keys and scopes, replay windows, and stock-version dispatch. On RAK3401 and ThinkNode M5, report Ed25519 and HMAC CPU time, peak RAM, flash footprint, and forwarding airtime. Require frames within 255 radio bytes, retain the reserved management buffers, and apply the predeclared forwarding and delivery limits during the physical pilot. Hardware results belong in the [physical pilot gate](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/92).
