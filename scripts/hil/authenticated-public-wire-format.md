# Directed Public pilot wire budget

The checked-out pilot implements this envelope in dedicated `MESHCORE_PUBLIC_PILOT` builds. It wraps the stock group-text body, uses a 16-byte per-run scope, and requires manually bound directed peers. The sender uses the configured private bench channel secret and rejects the stock Public key. The `0x11` body marker identifies the profile, and the receiver uses the configured secret to authenticate and decrypt the group body. The scope is separate from routing regions and named subnets. The [enrollment page](authenticated-public-enrollment.md) distinguishes current counter behavior from the proposed durable profile.

## Frame layout

The pilot uses `PAYLOAD_VER_2`, encoded as `01` in the upper header bits. Pilot group text uses a direct route without transport codes. Its header is `0x56`. Ordinary version-one packets keep the existing encoding and receive path.

*The directed handoff keeps the signed author record and adds link fields.*

```mermaid
flowchart LR
  accTitle: The directed handoff keeps the signed author record and adds link fields
  H["Header, path descriptor, and optional two-byte entries"] --> A["Stage, author reference, and counter"]
  A --> B["Group body<br/>Up to 147 bytes"]
  B --> S["Author signature<br/>64 bytes"]
  S --> L["Handoff only<br/>Session, sequence, and tag"]
```

| Field in wire order | Size | Notes |
| --- | ---: | --- |
| Mesh header | 1 | Pilot version, group-text type, direct route. |
| Path descriptor and path entries | 1 + 2 per entry | Two-byte entries only. Client ingress uses zero entries. Handoffs use at most four entries in this profile. |
| Stage | 1 | `0x01` for client ingress, `0x02` for an authenticated directed handoff. |
| Author reference | 4 | Selects the same locally enrolled record on every verifier. |
| Author counter | 4 | Nonzero and little-endian. The pilot uses a volatile monotonic author counter scoped to the run. |
| Public group body | 3 + 16 per AES block | Pilot profile marker `0x11`, then the stock channel MAC and group ciphertext. Accept at most nine blocks. |
| Author signature | 64 | Ed25519 over the original message record. Carried unchanged. |
| Link session reference | 4 | Handoff only. An identifier for the established directed session. |
| Link sequence | 4 | Handoff only. Nonzero and little-endian. |
| Link tag | 16 | Handoff only. First 16 bytes of HMAC-SHA-256. |

The frame must have the exact lengths implied by the stage, decoded path, and ciphertext block count. The body occupies at most 147 bytes, within the proposed 180-byte application budget. Client ingress is at most 222 radio bytes. The maximum-size handoff is 246 bytes before its path entries and 254 bytes with four entries, within the 255-byte ceiling. The name, separator, and message can use 139 plaintext bytes after the timestamp and subtype.

The tested route uses three message transmissions after session setup: client ingress, R1 to R2, and R2 to recipient. The codec allows up to four path entries. The current forwarding path emits one two-byte destination entry per directed handoff. Verify both repeater transmissions and the recipient delivery using the [physical test matrix](README.md#isolated-authenticated-message-pilot).

Stock builds allocate 184 payload bytes per packet. Pilot builds allocate 253 bytes per packet, an increase of 69 bytes before alignment. The stock-version parser still enforces the 184-byte limit. Pilot dispatch checks the permitted header, path, and frame shape. Whole-build RAM, CPU, and airtime measurements remain part of release validation.

## Authentication inputs

All fixed-width integers use little-endian order. The domain labels below are ASCII without a trailing NUL. Specify independent test vectors for each input before implementing the codec. The stock-format channel MAC remains part of the group body. Individual author authority comes from the Ed25519 proof.

*The author signs the immutable record. Each link authenticates its immediate forwarding envelope.*

```mermaid
flowchart TD
  accTitle: The author signs the immutable record. Each link authenticates its immediate forwarding envelope
  M["Immutable author record<br/>Body, author and ingress, scope, freshness"] --> S["Ed25519 author proof"]
  S --> W["Directed frame"]
  R["Outgoing route and link freshness"] --> W
  P["Immediate peer direction and session"] --> W
  W --> H["Handoff authentication tag"]
```

- **Author signature.** Sign the concatenation of `MH-PUBLIC-ORIGIN-1`, the 16-byte pilot scope, the full 32-byte author key, the full 32-byte designated ingress key, the four on-air author reference bytes, the four on-air author counter bytes, the group body length as a 16-bit integer, and the exact group body. The domain establishes the version, purpose, and Public channel profile. Each verifier resolves the same author and ingress keys through approved local records. The ingress verifies its own key matches the signed identity. Route, stage, and link metadata can change without rewriting this proof.
- **Directed handoff tag.** Authenticate the concatenation of `MH-PUBLIC-LINK-1`, the pilot scope, the full sender and receiver keys in that order, the protected radio frame length excluding the link tag as a 16-bit integer, and the entire on-air frame through the link sequence field. The HMAC covers the immediate direction, route metadata, author fields, original signature, session reference, and sequence. Verify in constant time and update the replay window only after proof and local policy checks succeed.

[Ed25519 specification](https://www.rfc-editor.org/rfc/rfc8032) · [HMAC specification](https://www.rfc-editor.org/rfc/rfc2104)

## Directed session

The candidate setup uses header `0x6e` for version-two direct control and path descriptor `0x40`. The body contains a one-byte subtype, the ordered 32-byte initiator and responder keys, their two 16-byte freshness tokens, and a 64-byte signature. This frame is 163 radio bytes. Subtypes `0x01`, `0x02`, and `0x03` identify challenge, response, and confirmation. The challenge carries a zero responder token. Each signature covers `MH-PUBLIC-SETUP-1`, the 16-byte pilot scope, and the exact body before the signature. The initiator signs the challenge and confirmation. The responder signs the response.

*The responder becomes ready only after checking confirmation.*

```mermaid
sequenceDiagram
  accTitle: The responder becomes ready only after checking confirmation
  participant I as Initiator
  participant R as Responder
  I->>R: Signed challenge
  R->>I: Signed response
  I->>I: Verify response
  I->>R: Signed confirmation
  Note over I: Initiator ready after sending
  R->>R: Verify confirmation
  Note over R: Responder ready
```

Check that the local device is the intended endpoint, that the peer is currently permitted, and that each transition matches its outstanding transcript. Bound work and keep at most one pending setup per approved peer. An initial challenge cannot replace a working session. The initiator becomes ready after validating the response and sending confirmation. The responder becomes ready after validating that confirmation. Reject unexpected tokens and invalid counter values without changing the existing session. The repeater generates a 16-byte token from a durably reserved 32-bit boot epoch, a 32-bit per-boot allocation counter, and eight fresh random bytes. It holds setup when reservation fails or a counter is exhausted. The receiving lab companion uses random tokens and a freshly provisioned scope. Discard sessions on reboot or local revocation.

The candidate reuses the existing identity shared-secret primitive and rejects an all-zero result. For HKDF-SHA-256, the input key material is that shared secret. The salt is the SHA-256 digest of `MH-PUBLIC-SETUP-1`, the pilot scope, both ordered endpoint keys, and both nonzero tokens. Expand with `MH-PUBLIC-LINK-KEY-1` plus a direction byte for a 32-byte HMAC key, and `MH-PUBLIC-LINK-REF-1` plus that byte for the four-byte lookup reference. Direction `0x00` is initiator to responder and `0x01` is responder to initiator. Reject ambiguous live references and rekey before sequence reuse. Protocol review must cover shared-secret validation and independent verification of the transcript and derivation. Static identity shared secrets lack forward secrecy, so keep the author signature independently verifiable across the route. [HKDF specification](https://www.rfc-editor.org/rfc/rfc5869)

## Measurements and acceptance

Verify minimal, maximum, and out-of-range frames, immutable signing bytes across two hops, canonical lengths, distinct peer keys and scopes, replay windows, and stock-version dispatch. On RAK3401 and ThinkNode M5, report Ed25519 and HMAC CPU time, peak RAM, flash footprint, and forwarding airtime. Require frames within 255 radio bytes, retain the reserved management buffers, and apply the predeclared forwarding and delivery limits during the physical pilot. Hardware results belong in the [physical pilot gate](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/92).

*Radio size increases when a handoff carries path entries.*

```mermaid
flowchart LR
  accTitle: Radio size increases when a handoff carries path entries
  I["Maximum client ingress<br/>222 bytes"] --> H["Maximum handoff before entries<br/>246 bytes"]
  H --> O["One path entry<br/>248 bytes"]
  H --> F["Four path entries<br/>254 bytes"]
  F -.-> C["Radio ceiling<br/>255 bytes"]
```
