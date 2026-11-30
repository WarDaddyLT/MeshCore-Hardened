# MeshCore Hardened project goals

## Why this project exists

People use MeshCore to communicate. A legitimate user should still be able to send a message when another device spams the mesh, floods it with data, or consumes forwarding capacity because it is misconfigured. Operators need a way to exclude disruptive devices and keep their traffic from spreading through the repeaters they manage.

*A managed repeater makes the forwarding decision at the boundary it controls.*

```mermaid
flowchart LR
  accTitle: A managed repeater makes the forwarding decision at the boundary it controls
  A["Legitimate traffic"] --> R{"Managed repeater"}
  B["Disruptive or misconfigured traffic"] --> R
  R -->|Eligible| N["Managed neighbours"]
  R -->|Blocked or over budget| D["Local drop"]
  U["Unmanaged radios"] -.-> N
```

## Main goals

1. **Keep harmful devices and traffic out of the managed network.** Give operators effective ways to ban abusive or disruptive clients and repeaters, block unwanted traffic regardless of attribution, and restrict forwarding by operating mode. A replacement key starts with no trust. Apply the same standards to intentional abuse and misconfigured equipment.
2. **Keep legitimate users communicating during abuse and retaliation.** Contain harmful traffic near where it enters and preserve service for legitimate traffic. If interference prevents reception in one area, keep the rest of the managed network operating.
3. **Keep legitimate messaging available in Protected and Locked subnets.** Give managed repeaters and receiving clients a way to verify the original author of each protected message. Apply device bans, probation, allowlists, and fair-use limits to verified credentials so permitted users can continue messaging during an incident.

The managed network consists of the repeaters running Hardened. It may be the entire forwarding network or a segment of a wider MeshCore mesh. First Alpha preserves the stock MeshCore app and companion firmware for ordinary traffic in Normal. It also includes a single-frame authenticated Public group-text pilot that uses updated companion firmware and managed repeaters. Administrators may flash dedicated companion firmware for management. The repeaters enforce policy even when no administrator is online.

First Alpha operators enter and verify local policy, enrolled client keys, and trusted repeater peers on each standalone managed repeater through the authorized admin CLI. Named subnet membership, subnet onboarding, and automatic policy propagation are post-Alpha milestones. Operators can still isolate an affected part of the network by applying local modes and rules to the relevant repeaters.

Use the [implementation plan](implementation-plan.md) and [Alpha test report](alpha-test-report.md) to track which goals have working firmware and hardware evidence.

## Threats and remedies

*The strongest available evidence determines which containment control can apply.*

```mermaid
flowchart TD
  accTitle: The strongest available evidence determines which containment control can apply
  A["Unwanted traffic reaches a managed repeater"] --> E{"Can the repeater attribute this frame?"}
  E -->|Verified full key| K["Apply local deny or trust policy"]
  E -->|Unattributable| C["Apply packet, channel, or category controls"]
  K --> B["Respect the repeater's forwarding budgets"]
  C --> B
  I["Local RF interference"] -.-> R["Reception may still be disrupted"]
```

| Threat | How we intend to respond |
| --- | --- |
| **Flooding with text, data, discovery, anonymous requests, or other packet types** | Let operators allow, limit, or drop specific packet types and broader categories. Give categories separate forwarding budgets within a common airtime limit so pressure in one category leaves capacity for others. Keep the existing SaveMeshcore filters available. |
| **Persistent spam or unwanted traffic from misconfigured devices** | Apply the narrowest effective packet, channel, region, or sustained-rate restriction. Ban the device when its identity and activity can be verified. Use traffic-level controls when the sender cannot be attributed. |
| **Ban evasion through new keys or many apparent identities** | Maintain persistent full-key denylists for clients and repeaters in all modes. In Protected mode, put new verified keys on a 72-hour probation and cap their combined traffic. Switch to Locked mode when only allowlisted keys should participate. |
| **Impersonation or replay** | Verify authorship and freshness for each protected message, deduplicate repeated packets, and reject stale management and policy changes. Base trust and bans on verified evidence. Nicknames, short path hashes, and channel membership carry no sender authority. |
| **Abuse by an approved client or repeater** | Keep traffic limits in force for approved devices. Let operators revoke a client credential, repeater peer trust, or policy publishing authority. Preserve the original author proof across hops so a relay cannot authenticate a message on a client’s behalf. |
| **Traffic amplification, routing loops, or malformed packets** | Check frame structure, duplicates, paths, hops, and loops across forwarding paths. Bound queues and expensive packet processing so legitimate traffic retains room to move. |
| **Local RF interference or jamming** | Keep unaffected repeaters operating independently and limit the spread of harmful traffic that can be received and forwarded. Recovery inside an affected area may require alternate coverage or a coordinated channel change. |

## Repeater operating modes

Every mode applies the same persistent client and repeater denylists. A deny takes precedence over probation status or an allowlist entry. Packet filters and airtime limits apply in every mode.

*All modes share the deny decision and forwarding limits.*

```mermaid
flowchart TD
  accTitle: All modes share the deny decision and forwarding limits
  A["Candidate passes packet filters"] --> D{"Verified key denied?"}
  D -->|Yes| X["Drop"]
  D -->|No| M{"Local mode"}
  M -->|Normal| N["Legacy traffic can qualify"]
  M -->|Protected| P["Verified source and applicable allowance"]
  M -->|Locked| L["Verified source with explicit allow"]
  N --> Q["Airtime and other forwarding limits"]
  P --> Q
  L --> Q
```

| Mode | What the repeater forwards |
| --- | --- |
| **Normal** | Traffic that passes ordinary forwarding checks and filters, including stock traffic without a verifiable sender. Attributable traffic from a banned key is dropped. |
| **Protected** | Traffic from verifiable, non-banned sources. A new key may enter probation when the repeater receives its first fresh, verifiable packet. Its forwarding allowance starts at zero and grows over 72 hours. Unattributable traffic is dropped. |
| **Locked** | Traffic from a verified client or repeater explicitly on the allowlist and absent from the denylist. A newly seen key cannot gain forwarding access by waiting or sending traffic. Unattributable traffic is dropped. |

The repeater can handle packets used to establish identity locally under separate limits. Identity verification is required to attribute traffic to a specific key. Any packet can be dropped without identifying its sender.

### Protected mode probation

The forwarding allowance, or karma, grows linearly with time since the first fresh, verifiable packet from the new key. Sending more traffic earns no extra allowance.

*The ramp measures the share of otherwise eligible traffic before other limits.*

```mermaid
flowchart LR
  accTitle: The ramp measures the share of otherwise eligible traffic before other limits
  A["First verified reception<br/>0%"] --> B["24 hours<br/>One-third"]
  B --> C["48 hours<br/>Two-thirds"]
  C --> D["72 hours onward<br/>Full allowance"]
```

| Time since first verified reception | Share of otherwise eligible traffic permitted for forwarding |
| --- | --- |
| First reception | 0% |
| 24 hours | One-third |
| 48 hours | Two-thirds |
| 72 hours onward | 100%, subject to normal filters, rate limits, and airtime limits |

Keep both per-device limits and a shared limit for all probationary devices. A ban takes precedence over the allowance, and a replacement key earns nothing from the old one. Preserve enough state across reboots to enforce probation. An unreliable clock must never shorten it.

Stock legacy group traffic carries no sender identity a transit repeater can verify. Protected and Locked modes therefore drop those packets even when an approved stock client sent them. Normal preserves stock group messaging with packet and category controls. In the First Alpha Public pilot, capable clients supply the proof required for per-device decisions in strict modes. Eligible new credentials follow the 72-hour probation in Protected. Replacement keys require separate approval and start with their own trust state. Hardened controls its own forwarding and services. Local RF saturation can still prevent reception.

### Subnet mode policy

A subnet is a named group of managed repeaters that share an operating-mode policy. Subnets work like regions in that both distribute policy to a defined group. Subnets have their own configuration, explicit membership, and policy identifiers. Region and subnet scopes are independent. Subnet mode updates apply only to members of the named subnet, and region updates operate within their own scope.

*Post-Alpha subnet membership lets operators restrict one group independently.*

```mermaid
flowchart TD
  accTitle: Post-Alpha subnet membership lets operators restrict one group independently
  A["Authorized operator"] --> B["Affected subnet<br/>Locked"]
  A --> C["Neighbour subnet<br/>Normal"]
  B --> D["Its managed members"]
  C --> E["Its managed members"]
```

Administrators assign Normal, Protected, or Locked to each subnet. This lets them lock an affected subnet while neighbouring subnets continue operating in Normal.

### Authenticated policy propagation

Managed repeaters authenticate one another for policy exchange using provisioned full repeater keys and freshness checks. A nearby signed advert can identify its signer. Policy exchange requires a configured trust relationship.

*A receiving repeater checks both peer trust and the policy issuer's authority.*

```mermaid
flowchart LR
  accTitle: A receiving repeater checks both peer trust and the policy issuer's authority
  I["Authorized publisher"] --> S["Signed revision"]
  S --> P["Authenticated peer relay"]
  P --> R{"Receiver checks issuer, scope, and revision"}
  R -->|Valid| C["Commit and report applied"]
  R -->|Rejected| K["Keep last valid policy"]
```

Each receiving repeater independently verifies the original policy signature, the issuer’s authority for the scope, and the revision before persisting and applying the update. A trusted peer can relay a policy, but relay permission gives it no authority to issue policy. Apply subnet mode changes only within their named subnet. Missed updates are reconciled when members reconnect. Until then, members keep their last valid policy.

Make applied mode and revision available through authenticated, on-demand peer status. A repeater reports a change as applied only after committing it. For peers that have given no fresh confirmation, operators see stale or unknown status. Ordinary stock traffic continues to follow the configured forwarding mode.

### Authenticated messaging

Start with single-frame authenticated Public group text in First Alpha. Bind the message to its enrolled author, channel and scope, type, and freshness. Managed repeaters and capable receiving clients independently verify the author’s proof. Authenticate each directed repeater handoff separately and retain the original proof across managed hops. Each repeater applies locally committed authorization, revocation, and forwarding limits. A revoked credential stops participating where the operator has applied the revocation.

Design authenticated private group messaging, direct client delivery, and additional packet categories separately. Cover reboot, disconnected repeaters, and stale local policy before relying on enforcement across a segment. Preserve stock interoperability in Normal. See the [authenticated messaging implementation plan](authenticated-messaging-plan.md).

## General hardening

- **Protect administration.** Keep the existing web and USB CLI workflows for approving admin keys. Normal also allows stock login to enroll a key when an admin password has been configured. Protected and Locked disable password-based enrollment while retaining access for enrolled keys. Have repeaters verify current authority, command scope, and freshness on every management action, including commands signed by a dedicated admin companion. Retain physical USB recovery.
- **Keep policy local, durable, and reversible.** Default restrictions to the affected repeater. Share signed policy when an incident spans a managed segment and show which repeaters have applied it. Define predictable lockdown expiry and preserve revocations and deletions across reboots and delayed synchronization.
- **Collect only the evidence needed to act.** Keep approved keys and trust decisions in bounded storage. Use bounded recent counters for fresh, authenticated activity and aggregate counters for unattributed traffic. Give operators enough information to identify and undo a mistaken restriction without keeping message histories or movement records.
- **Preserve normal operation.** Keep the primary repeater identity and stock routing behavior. Bound CPU, RAM, flash writes, and airtime. Define safe recovery from storage failure, bad policy, and interrupted upgrades.

## How we decide what matters

Prioritize work that makes a ban harder to evade, reduces the spread of harmful traffic, or preserves legitimate communication. Management interfaces and optional features earn their place by helping operators achieve those outcomes.

Measure legitimate stock-client message delivery and delay before, during, and after controlled abuse. Compare Hardened against the pinned SaveMeshcore baseline under the same RF settings and load. Verify that Normal preserves stock group traffic, Protected enforces the 72-hour schedule across reboots, and Locked admits only allowlisted keys. Test that bans stay in force across mode changes and any replacement key starts from zero in Protected. Verify subnet mode propagation through authenticated peers, rejection of stale or unauthorized updates, isolation between subnets, and reconciliation after a partition. Set acceptance thresholds before testing. A higher drop count alone cannot show that users could still communicate.

For authenticated messaging, demonstrate on the four-device bench that an enrolled client’s protected message crosses both repeaters, a revoked client’s protected message stops when both repeaters have applied the ban, and the enrolled client continues communicating. Record route evidence, delivery, delay, and the cost in bytes, airtime, and device resources.

The [README](https://github.com/WarDaddyLT/MeshCore-Hardened#readme) describes the current firmware. The [implementation plan](implementation-plan.md) records work in progress and validation evidence.
