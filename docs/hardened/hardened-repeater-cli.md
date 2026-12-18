# MeshCore Hardened repeater CLI

[Configure repeaters and clients by mode](mode-setup.md) · Setup, verification and rollback

**Read both layers.** `rules status` shows the repeater policy. `auth status` shows the selected protocol. Configure [client and repeater approvals](mode-setup.md#prepare-local-trust) before activating a profile over USB.

| Desired profile | Policy command | Activation |
| --- | --- | --- |
| Protected | `rules mode protected` | `auth hop protected` |
| Secure | `rules mode locked` | `auth hop secure` |

There is no `rules mode secure` command. Use `auth hop off` before changing the policy. To return to Normal, keep F1 disabled and run `rules mode normal`. Check `auth hop clock` for the restart floor. Signed administrator login and clock correction are available across hops. General signed administration remains [deferred](alpha-backlog.md). Plan for USB access.

The Protected and Locked sections below describe the underlying policy for adverts, enrollment and ordinary transit. Neither advert probation nor administrator access grants signed ingress.

The existing MeshCore repeater CLI and SaveMeshcore filter commands are available alongside the commands below. The new features use the repeater's existing public identity for management. Configure the optional features from the USB serial console. The isolated secondary room identity starts disabled.

## Administrator enrollment

After an RTC reset, an enrolled administrator can use `clock sync` over signed hops in Protected or Secure. In Normal, request `clock sync signed` for the same exchange. Keep the relay in its current policy mode. See [multi-hop and direct recovery](mode-setup.md#restart-and-clock-recovery) for the companion setting, forward-only clock correction and `clkreboot` procedure.

The MeshCore USB web configurator's **Access control** panel uses the same `get acl` and `setperm` commands as the serial console. Use that panel or `setperm <64-hex-public-key> 3` over USB to approve a key directly. An enrolled key can use stock repeater login with an empty password where the client permits it.

*Approved operators can inspect the ACL before and after a change.*

```mermaid
sequenceDiagram
  accTitle: Approved operators can inspect the ACL before and after a change
  participant O as USB operator
  participant R as Repeater
  participant A as Approved companion
  O->>R: Approve the full key
  O->>R: Read back the ACL
  A->>R: Authenticate using stock repeater login
  R-->>A: Apply the current ACL role
  O->>R: Revoke the key when required
```

Normal mode allows the stock remote login to enroll or promote a key through a configured admin password. Use `password <new-password>` to set it or `password` with no argument to clear it. Fresh installs have no admin password configured. Protected, Locked, and a temporary enrollment freeze block password-based enrollment or promotion. Previously enrolled administrators can still authenticate in all modes. Guest login follows its own permissions and freeze checks.

On builds after Alpha 1, the USB console suppresses argument echo for `password` and `set guest.password`. Disable local echo and session recording in your terminal before entering secrets.

Use `get acl` on USB to review installed roles and `setperm <64-hex-public-key> 0` to revoke an entry. An unambiguous byte-aligned prefix also works for revocation. In Normal, rotate or clear the enrollment password if a revoked operator knows it.

The first ACL change copies the existing roles into the repeater's versioned ACL store. A successful command commits the new roles before returning. Routes are rebuilt through normal MeshCore exchanges. If a committed ACL cannot be read, use physical USB to enroll a trusted administrator again. The repeater keeps the legacy contacts file for rollback. An older firmware uses the legacy permissions, so review the ACL after a rollback. Stock-client interoperability and power-loss behavior on hardware remain pending.

The unauthenticated Ethernet console exposes only `eth.status`, `ver`, and `board`. Manage the repeater through USB or the authenticated mesh CLI.

## Persistent rules

*Local and shared deletions have different storage consequences.*

```mermaid
flowchart TD
  accTitle: Local and shared deletions have different storage consequences
  A["Authorized rule change"] --> B["Save and read back alternate snapshot"]
  B --> C["Activate policy with persistent rule ID"]
  C --> D{"Delete rule by ID"}
  D -->|Local| E["Slot can be reused"]
  D -->|Shared at origin| F["Retain deletion for convergence"]
```

```text
rules status
rules count
rules list [cursor]
rules list client [cursor]
rules list repeater [cursor]
rules show <rule-id-or-prefix>
rules add allow client <64-hex-public-key> [scope]
rules add deny client <64-hex-public-key> [scope]
rules add allow repeater <64-hex-public-key> [scope]
rules add deny repeater <64-hex-public-key> [scope]
rules device <client|repeater> <64-hex-public-key>
rules add filter 1byte|data|public on|off [scope]
rules delete <rule-id-or-prefix>
rules mode [normal|protected|locked|restricted]
rules freeze [start [minutes]|extend <minutes>|end]
rules rate <packets-per-minute>
rules airtime [percent]
rules drops [category]
```

In standard builds, use `rules list client` and `rules list repeater` to inspect local approvals separately. Repeat the same command with the returned `next` cursor until `End`. Each view excludes shared grants, deleted entries and keys denied under either role. Both views are empty while storage recovery or onboarding prevents transit. Use plain `rules list` to inspect all active rules, including denies and shared policy. An approval does not grant CLI administration or enroll a key in F1.

Scope defaults to `local`. Use `global:<domain>` or `region:<name>` after provisioning sync. Rule changes and explicit sync requests require physical USB or the mesh admin role. Read-only and read-write ACL users can inspect rules and status. Use full 32-hex-character rule IDs when deleting. Prefixes of at least eight hex characters work when unique across active rules and retained deletion records. A shared rule is deleted on its originating repeater. `rules list` returns one active rule per response. Pass the returned `next` value as the next cursor until the response is `End`.

Normal is the default mode. It forwards stock traffic subject to the configured filters, attributable bans, and forwarding limits. An existing `open` setting reads as `normal` after upgrade, and `rules mode open` remains an alias. An existing `restricted` setting remains active and keeps its prior allowlist and enrollment behavior. Upgrade leaves the saved rule and filter settings in place.

### Protected mode

Use `rules mode protected` to stop unattributable transit, including stock group messages and ordinary direct packets whose source the repeater cannot verify. The repeater continues to accept locally authenticated management for approved keys. Password-based enrollment and unauthenticated discovery replies are disabled. A policy update can relay after the existing peer, signature, and scope checks succeed.

*Fresh, eligible adverts and unattributable transit take different paths.*

```mermaid
flowchart TD
  accTitle: Fresh, eligible adverts and unattributable transit take different paths
  I["Protected transit candidate"] --> A{"Verified fresh eligible advert?"}
  A -->|Unattributable| D["Drop transit"]
  A -->|Approved key| Q["Other forwarding limits still apply"]
  A -->|Eligible unknown key| N["Create probation at zero"]
  N --> S["Save entry before forwarding"]
  S --> L["Uptime advances allowance within shared limits"]
```

Signed client and repeater adverts from approved keys can still pass subject to the ordinary forwarding limits. A fresh, verified RF advert from an unknown key starts probation at zero. The fraction of eligible adverts that may be forwarded grows linearly with elapsed uptime, reaching one-third at 24 hours, two-thirds at 48 hours, and the full probation allowance at 72 hours. An unattributable message never inherits the advert's identity. Each probation key gets at most six eligible candidates per signed minute. While the key is still on probation, admitted adverts also share six forwarding opportunities per minute. The ordinary airtime, queue and packet policies apply throughout.

The repeater tracks up to 12 probation keys and reuses entries resolved by an administrator allow or deny. Freshness requires a synchronized repeater clock. Forwarding credit comes from monotonic uptime, so time offline or an adjustment to the wall clock does not fast-forward probation. New entries are saved in batches with at least a minute between writes and can forward only after their first successful save. Progress checkpoints are 15 minutes apart. A reboot can discard unsaved progress. A new key starts over. Use `rules device <role> <key>` to read whole hours remaining and `rules drops` to inspect probation drops.

When an admin enters Protected, the repeater discards packets still queued for transmit. Bridge transit in Protected requires an explicitly allowed signed advert. Use `rules mode normal` to restore normal forwarding.

### Locked mode and the enrollment freeze

Use `rules mode locked` to require a fresh, signed client or repeater advert from an explicitly allowed key. A deny still takes precedence. Probation completion alone gives no Locked forwarding access. Legacy group messages and other unattributable transit are dropped even when a channel is private. Bridge transit follows the same approved-advert policy. Locked relay of existing policy sync requires a separately trusted and allowlisted repeater, plus the existing scope and signature checks. Entering Locked clears queued transmissions. Local authenticated administration remains available over USB and for enrolled administrators. Use `rules drops` to read Locked drops.

*Locked determines forwarding eligibility. The freeze independently controls new enrollment.*

```mermaid
flowchart TD
  accTitle: Locked determines forwarding eligibility. The freeze independently controls new enrollment
  L["Locked forwarding"] --> D["Require explicit allow for verified eligible transit"]
  L --> X["Matching deny takes precedence"]
  F["Enrollment freeze<br/>Independent of mode"] --> N["Pause automatic enrollment and new probation"]
  F --> E["Keep approved keys and authorized manual changes available"]
```

`rules freeze start` begins a local 60-minute enrollment freeze. Supply minutes to choose another duration from 1 to 10080. `rules freeze extend <minutes>` adds time up to seven days remaining. `rules freeze end` ends the freeze. USB operators and authenticated mesh administrators can change it. An active freeze blocks new password-based enrollment and promotion, new guest registration, and new automatic Protected probation entries. Approved keys and existing probation keep their forwarding policy. Explicit authorized ACL and rule edits remain available for recovery and deliberate onboarding.

The freeze is independent of mode and stays active across reboot. It counts powered-on time, checkpoints remaining time every 15 minutes, and ends after a successful expiry write. Reboot can restore up to the last checkpoint's remaining time. Wall-clock changes leave the timer alone. If storage cannot record expiry, the freeze stays active and can be ended by an authorized operator when storage recovers.

The store supports 24 total entries. The `free` count in `rules status` includes unused slots and deleted local rules. A deleted local rule remains identifiable until its slot is reused. Shared deletion records stay in the store to prevent stale peers from restoring deleted rules. New entries are rejected when no slots can be reused. Rule updates are read back from the alternate snapshot before the active state changes.

Deny takes precedence over allow for a verified identity. A deny covers the full key across device roles, including a changed advertised role. An allow applies to its specified role. Traffic addressed to this device can also use the identity matched by its existing MeshCore management authentication. Forwarded legacy traffic without a verifiable sender follows packet-class policy. Restricted mode admits attributable traffic from allowed identities and preserves access for existing management ACL entries unless an explicit deny applies. `rules rate` applies the same per-minute packet count separately to anonymous requests, group text, and group data. A value of `0` disables that cap.

## Device trust and activity

`rules device client <key>` and `rules device repeater <key>` show the effective trust decision and recent signed advert counts for the full key. Add or remove trust through the persistent `rules add allow`, `rules add deny`, and `rules delete` commands. For a deliberate key change, deny the old key and then explicitly allow the replacement. Device trust is independent of the management ACL and policy publication authority.

Activity uses bounded RAM with reserved entries for approved keys. The repeater counts verified client and repeater advertisements received on RF when the signed timestamp is at most 60 seconds behind or 15 seconds ahead of the repeater clock. Within that window, repeated or older timestamps for a tracked key are dropped without increasing its count. Each tracked key can use six increasing timestamps per signed minute. Outside the freshness window or when an unknown key cannot be tracked, normal category controls still apply. Bridge exports use their own category controls.

The counts are advisory. Received activity cannot grant trust or create a ban. Counters reset at reboot, and a valid advert replayed within the freshness window may be observed after that reset. Legacy transit messages have no verifiable sender key for a per-device count. Keep the repeater clock synchronized when inspecting recent activity.

Managed filter rules can add restrictions to the existing filters. The most specific active managed filter wins, in the order local, region, then global. Within a scope, revisions are ordered numerically with the originating key breaking ties. A managed `off` removes the restriction contributed by managed rules. Use the existing `filter` command for the independently persisted base filter.

## Forwarding controls by packet type and category

These controls are local to the repeater. They apply to RF forwarding and bridge exports. Local management requests still use the existing ACL.

*Category resources still operate within repeater-wide transmission limits.*

```mermaid
flowchart LR
  accTitle: Category resources still operate within repeater-wide transmission limits
  I["Forwarding candidate"] --> F["Base filters and local policy"]
  F --> T["Type and category controls"]
  T --> A["Category airtime and queue admission"]
  A --> R["Radio scheduler and duty cycle"]
```

```text
rules traffic
rules traffic type 0x06
rules traffic type 6 drop
rules traffic type 0x06 allow
rules traffic category group-text
rules traffic category group-text limit 30
```

Use decimal packet types `0` to `15` or hex `0x00` to `0x0f`. Omit the action to read the current setting. Actions are `allow`, `drop`, or `limit <1..600>` forwarding candidates per minute. USB and mesh admins can make changes. Inspect-only ACL roles can read settings. All new settings initially allow traffic through this policy.

| Category | Packet types |
| --- | --- |
| `group-text` | Group text |
| `group-data` | Group data |
| `direct-text` | Direct text, including transit CLI text |
| `discovery` | Advertisements and route traces |
| `anonymous` | Anonymous requests |
| `routing` | ACK, returned paths, and multipart |
| `management` | Request, response, and control |
| `other` | Reserved and custom types |

A type drop or category drop blocks that traffic. An allow leaves the other configured controls in force, including the inherited SaveMeshcore filters and `rules rate`. A frame must fit every applicable type and category cap. RF and bridge exports use separate packet-count budgets.

Each RF forwarding category gets its own estimated airtime budget. `rules airtime` reads the current share, and `rules airtime <1..100>` sets it as a percentage of the configured dispatcher duty cycle. The default is 25%. At a configured 10% duty cycle, the default gives each category 2.5% of wall-clock time over sustained traffic. Each budget can accumulate credit for two maximum-size frames and charges the outgoing frame size at the current radio settings. `rules airtime 0` disables category airtime budgets. The dispatcher still enforces the shared radio limit for all transmissions, including local replies.

Forwarding admission limits each category to four outstanding packets in the outbound queue and leaves three free packet buffers for other operations, including local management replies. Stock queue priority still applies. Legacy senders within one category share its budget. Local forwarding controls cannot prevent nearby radios from occupying the RF channel.

`rules drops` shows totals by reason. `rules drops <category>` reports airtime drops, queue drops, and the estimated airtime admitted for RF forwarding. Admission totals include frames that may later fail to transmit. Use radio counters and path evidence to validate actual RF delivery.

Valid v5 and v6 rule snapshots load with the default airtime share. A v5 snapshot also defaults its type and category packet policies to allow. Snapshots from v5 through v7 load with an empty probation ledger. Snapshots from v5 through v8 load with the enrollment freeze off. The next policy write uses v9. Back up policy before installing an older build that lacks this snapshot format.

## Receive work and diagnostics

The repeater checks the packet envelope and supported payload lengths before processing RF packets. Direct transit duplicates are checked before forwarding policy. Signature verification for signed adverts has a bounded cache of recent results and its own work limit. Failed signature checks never create identity bans. Anonymous requests addressed to the primary identity, policy sync, and the optional room each have independent limits for expensive receive work. Delayed RF packets and bridge input leave three buffers free for other operations.

*Early classification limits expensive work and exposes aggregate counters.*

```mermaid
flowchart LR
  accTitle: Early classification limits expensive work and exposes aggregate counters
  A["Received frame"] --> P["Check envelope and supported lengths"]
  P --> D["Check direct duplicates where applicable"]
  D --> B["Apply bounded work for the relevant class"]
  B --> C["Read aggregate counters over CLI"]
```

Use `rules work` to read aggregate volatile counters for malformed frames, RF delay-queue drops, invalid advert signatures, and advert verification cache hits. Use `rules work advert`, `rules work anonymous`, `rules work sync`, or `rules work room` to read admitted verification attempts and work-limit drops. These counters reset at reboot. Compare them with `rules drops` and `stats-radio` when measuring responsiveness.

Bridge exports observe forwarding enablement, flood scope and hop limits, and the existing packet policies. An exported advertisement must have a valid signature. Policy-sync packets stay on the RF sync path. Optional room and neighbour notices still require separate stock-client and airtime validation.

The repeater stores no packet journal. `log stop` reports that logging is disabled. A file left by older firmware can be removed explicitly with `log erase` over USB.

## Policy storage recovery

The repeater checks each committed policy snapshot and its revision record at boot. If the expected policy is missing or corrupt, RF forwarding and bridge exports stop. The USB CLI and enrolled local management remain available.

*The recovery hold remains until the operator reviews policy and resumes explicitly.*

```mermaid
flowchart TD
  accTitle: The recovery hold remains until the operator reviews policy and resumes explicitly
  A["Boot verifies committed policy"] --> Q{"Policy usable?"}
  Q -->|Yes| N["Normal startup checks"]
  Q -->|No| H["Hold RF forwarding and bridge export"]
  H --> U["Inspect over USB"]
  U --> S["Restore a readable revision or initialize empty policy"]
  S --> R["Review settings before explicit resume"]
```

On nRF52, run `rules storage` over USB to see the last policy transaction stage, bytes accepted for its staging file, snapshot size, and LittleFS block usage. The stage starts at `none` after reboot and becomes `committed` after a successful save. The filesystem count estimates referenced blocks. A save can reclaim the older inactive slot while leaving the current sealed policy in place.

1. Run `rules recovery` over USB to see the storage status and last readable revision.
2. Use `rules recover <last-revision>` to restore the last readable policy explicitly. If no snapshot can be used, `rules recover empty` initializes an empty managed policy. Either recovery command clears the sync key. The empty recovery also clears managed rules and secondary room settings. The primary identity, administrator ACL, and base filters are stored separately.
3. Review or reprovision the policy, then run `rules resume` over USB. The hold survives reboot and stays in effect until resume succeeds.

Valid snapshots from older builds are recorded on upgrade. Interrupted writes preserve the previous sealed snapshot. If the boot checks cannot establish which policy is safe to use, forwarding stays held and the repeater reports recovery is required.

## Private direct-neighbour notices

*A notice requires an eligible observation and an available private channel.*

```mermaid
flowchart LR
  accTitle: A notice requires an eligible observation and an available private channel
  A["Signed zero-hop RF advert"] --> V["Verify signature and eligibility"]
  V --> K["Deduplicate the observed identity"]
  K --> B["Apply notice send budget"]
  B --> C["Private group channel"]
```

```text
neighbours channel <32-hex-private-channel-key>
neighbours channel off
neighbours status
neighbours show <index>
neighbours reset
```

Use the same 16-byte secret in the stock app's private channel. The repeater rejects the built-in Public key during setup. A previously saved Public key is reported as `channel=blocked` and cannot send notices. Configure and reset from USB. A verified zero-hop radio advertisement can queue a notice for a repeater or for a client enrolled with an allow rule. The table holds up to 32 identities per boot or deliberate reset. It sends at most one notice every five minutes. With a default transport region, notices use that region. Otherwise they are zero-hop. A signed advert authenticates its contents. MeshCore hop metadata describes the received route and cannot prove physical proximity against an RF replay.

## Manual policy

Keep a text copy of the intended CLI commands. Apply it line by line on each intended standalone repeater over the authorized admin CLI and check each reply before continuing. Use USB for initial management access. The Alpha procedure leaves named subnet membership unset and uses the local mode on each repeater.

*Each standalone repeater has its own installed rules and readback.*

```mermaid
flowchart TD
  accTitle: Each standalone repeater has its own installed rules and readback
  A["Reviewed CLI command list"] --> R["Apply on R1"]
  A --> S["Apply on R2"]
  R --> X["Verify R1 and record its local rule IDs"]
  S --> Y["Verify R2 and record its local rule IDs"]
```

For example, after replacing the placeholder with the full public key, apply the following on each repeater that should enforce these settings.

```text
rules mode normal
filter data on
rules traffic category group-text limit 30
rules add deny client <full-public-key> local
```

Verify each device with `rules status`, `filter`, the specific `rules traffic` query, and `rules list`. A local rule gets its own ID on each repeater. Record each ID for later removal. Check for existing rules before reapplying a command list. Use `rules delete <id>` on each repeater to remove an old local rule. If the repeater already has a signed subnet mode from a development setup, check its effective mode with `rules subnet mode`.

## Scope of the following controls

Shared policy and optional administration rooms are separate from Alpha local trust. They are unnecessary for client admission or relay approval.

## Shared policy

Named subnet management, manual subnet onboarding, and automatic policy sync are post-Alpha. The existing commands below document the development features.

```text
rules domain <domain>
rules region <meshcore-region-name>
rules sync.key <32-hex-private-sync-key>
rules sync.key off
rules trust <64-hex-repeater-public-key>
rules untrust <64-hex-repeater-public-key>
rules subnet [name]
rules subnet mode [normal|protected|locked]
rules subnet sync
rules subnet peer [query] <64-hex-repeater-public-key>
rules onboarding
rules onboarding start
rules authority <64-hex-public-key>
rules publisher grant|retire global|region|subnet <64-hex-public-key>
rules relay allow|remove <64-hex-repeater-public-key>
rules peer connect|disconnect|status domain|subnet <64-hex-repeater-public-key>
rules sync status
rules sync
rules checkpoint
rules checkpoint global|region
```

Configure the domain, sync key, and authorized origins over USB on each participating repeater. Use a dedicated randomly generated 16-byte sync key. For regional policy, configure the same region name in the MeshCore region map on participating repeaters. Domain, region, and subnet names accept up to 15 lowercase letters, digits, underscores, or hyphens. A scope name is fixed while it has signed records, a committed checkpoint, or scoped authority entries. [MeshCore region management](../cli_commands.md#region-management-v110)

Shared updates are signed with the originating repeater key after it authorizes the change. Each receiving repeater checks the scope grant and verifies the origin signature independently. Sync messages are encrypted with AES-128-GCM and carry one update per packet. Local rules stay on their repeater. A write queues shared updates, and `rules sync` resends active rules and deletion records after a partition. Senders queue at most one update per minute. For a multi-hop reconciliation, run sync on intermediate repeaters that already hold the current state.

`rules subnet <name>` assigns this repeater to one named managed subnet, independently of its MeshCore region. `rules authority <key>` reports peer, relay, and publisher settings. For shared global and regional rules, use a `domain` session. Use a `subnet` session to share the mode within the configured subnet.

Assigning a new subnet name holds RF and bridge forwarding in the same durable write. Upgrading a repeater with an existing subnet also requires onboarding. `rules onboarding` reports the selected subnet, onboarding state, and transit availability. `rules onboarding start` is a USB-only command that puts a configured repeater back into onboarding. USB management and authenticated policy exchange stay available during onboarding. `rules resume` controls the separate storage recovery hold.

On both repeaters, set the same dedicated random sync key and trust the other's full public key. In Locked, a domain-session peer also needs a repeater allow rule. Trusted subnet control peers can still share signed mode changes in Locked. A repeater deny rule blocks both session types. Use `rules peer connect` on one end and wait for `rules peer status` to show `peer=authenticated` at both ends. The handshake uses three signed proofs, reserves a durable freshness epoch on first use after boot, and expires pending state after four minutes. Active sessions expire after one hour. If the last proof is lost, disconnect on both ends before reconnecting. A repeater holds up to eight sessions. After restoring a policy snapshot with USB recovery, provision a fresh dedicated sync key on participating nodes before reconnecting.

Session frames go directly between authenticated peers. For a peer to carry another publisher's signed rules or checkpoints, grant that peer `rules relay allow <key>` on the receiver. The receiver still verifies the original publisher and scope. Peer handshakes, rule updates, and checkpoint frames use the same one-frame-per-minute transmit budget. A session and its sequence counters are volatile. Reconnect and run `rules sync` after a reboot or an expired session.

`rules subnet mode` shows the committed signed mode, hexadecimal revision, local setting, and effective mode. A local administrator can publish a new mode only when the repeater's own key has a subnet publisher grant. Members retain their last verified revision during a partition. Each signed mode fits in one 130-byte control payload. Newer revisions win, with a tie between distinct publishers resolved by the lexicographically greater full public key. A trusted session that reconnects queues the last committed mode. Third-party mode records require the same explicit relay grant as other policy. The more restrictive local mode stays in force. Retirement blocks new updates from the retired key and keeps the last committed mode until an authorized publisher replaces it.

Use `rules subnet peer query <key>` on an authenticated subnet link to request the peer's committed revision, effective mode, and transit state. Read the last response with `rules subnet peer <key>`. A matching reply is `confirmed` for up to five minutes while the session remains active. A different revision, expired confirmation, or disconnected session is `stale`. A peer that has never answered is `unknown`. A fresh reply can confirm a revision while the peer reports its transit as held. These confirmations describe what the peer reported when it answered. They produce no periodic polling.

When a domain session reconnects, shared rules and retained deletions are queued again. An origin that has compacted its deletions can also rebuild and resend its signed checkpoints. Local rules stay local. A stale subnet status response queues the latest local signed subnet mode for reconciliation. Request confirmation again after it arrives.

### Manual onboarding

1. Assign a subnet with `rules subnet <name>` over USB. For an existing member use `rules onboarding start`. Confirm that onboarding is pending and transit is held.
2. Enter the intended starting policy with the normal authorized rule, mode, filter, and traffic commands. Use `rules list`, `rules status`, `rules traffic`, and `filter` to inspect it. Rules are local unless an authorized publisher explicitly gives them a shared scope.
3. Run `rules onboarding review` over USB or authenticated admin CLI. Check the effective mode, the base filters in 1-byte/data/Public order, and the saved repeat setting. Copy the displayed review token.
4. Run `rules onboarding commit <review>`. Forwarding becomes available only after the reviewed policy revision and its activation are committed to flash. A changed policy, reboot before commit, or failed write requires another review or retry while forwarding remains held. A saved `repeat off` still holds ordinary transit.

Manual onboarding works without an available peer. It preserves accepted shared rules and their deletion state. Later authenticated reconciliation applies verified shared updates while preserving the local starting policy.

### Onboarding from a peer

*A verified snapshot can be staged while forwarding remains held.*

```mermaid
flowchart LR
  accTitle: A verified snapshot can be staged while forwarding remains held
  H["Joining repeater holds forwarding"] --> P["Authenticate provider"]
  P --> S["Receive and verify scoped snapshot"]
  S --> T["Stage while held"]
  T --> R["Review and commit locally"]
  R --> A["Forwarding becomes eligible"]
```

1. Over USB, configure the joining repeater's subnet and matching domain and region names. Provision reciprocal peer trust, the common sync key, and the publisher keys for the shared rules and subnet mode. Grant the snapshot provider subnet publishing authority on both repeaters. Grant the provider global or regional publishing authority on the joining repeater for any corresponding deletion floors it attests.
2. Connect the joining repeater to the provider with `rules peer connect subnet <provider-key>`. Wait for both devices to report an authenticated session. The provider must have completed its own onboarding.
3. Run `rules onboarding peer fetch <provider-key>` on the joining repeater. Check `rules onboarding peer` for progress. Every block counts against the existing policy airtime budget. A full transfer can take more than half an hour.
4. Wait for `peer=staged`. Inspect the policy and use the same review and commit commands as manual onboarding. Receiving a snapshot leaves transit held.

`rules onboarding` reports whether the policy source is manual or peer-supplied. A staged peer policy and the forwarding hold survive reboot. Review again after reboot. Activation verifies that the provider still has peer trust and each scope grant used for the snapshot's deletion state. If that authority has been withdrawn, forwarding stays held. An operator may start manual onboarding again over USB and explicitly review the resulting policy.

The requested snapshot binds the signature to the requesting repeater, a fresh request, and the configured scopes. It contains the signed subnet mode, shared rules and deletion state. Local settings stay on the source. The joining repeater verifies original signatures and scope grants and keeps its own policy and newer accepted state. The provider stops a transfer if the shared contents change. A missing block, disconnected session, or reboot before staging leaves the receiving policy held. Use `rules onboarding peer cancel` to clear the current transfer before retrying. The compact Wio E5 and Wio E5 Mini builds support manual onboarding and omit the experimental administrator room and private neighbour notices.

Grant a full origin key separately for each scope where a receiving repeater should accept its signatures. A repeater's own key can issue global and regional rules after configuring the corresponding scope. Subnet publishing requires its own grant. On upgrade, any previously trusted keys retain their existing global or regional publishing permissions. New `rules trust` entries grant peer permission only.

To retire an unavailable or compromised publisher, run `rules publisher retire <scope> <key>` on each affected repeater over USB. This atomically removes that key's rules for the scope and blocks its later updates and checkpoints, including delayed copies. The retired key cannot be granted the same scope again. Grant a fresh key and reissue the intended rules to rotate it. Peer trust and other scope grants remain independent. The authority table holds 12 keys including retired entries. Retirements are local durable operations and require provisioning on each affected repeater.

Run `rules checkpoint global` or `rules checkpoint region` on the originating repeater to reclaim its shared deletion slots for that scope. It commits a signed checkpoint and queues its active rules. A peer applies the checkpoint atomically after it receives and verifies every record. It preserves newer updates and ignores older updates covered by the committed checkpoint, including after reboot. A peer that installs a checkpoint queues it for relay. Its revision floor survives removing and re-adding the origin key. Checkpoint floor storage holds up to nine full origin keys including the local repeater.

`rules checkpoint` reports the transfer state. Each repeater stages one transfer at a time for up to 30 minutes. The checkpoint header and its records share the one-frame-per-minute policy send budget. After missed frames, reboot, or a partition, issue a fresh checkpoint on the originating repeater and verify the receiving rule list. Use checkpoint-capable firmware on each managed peer that needs to apply or relay checkpoints.

## Optional administration room

```text
get admin.enabled
set admin.enabled on|off
get admin.name
set admin.name <short-name>
get admin.pubkey
get admin.advert
get admin.advert <zero-based-part-index>
admin.advert once
```

Enable the room from USB. The repeater keeps a separate room-server keypair across reboots, and its public repeater key remains the routing identity. The room sends no periodic advertisements. `get admin.advert` returns the transfer ID, part count, byte count, and SHA-256 of the native signed advert. Retrieve each part within five minutes, match the transfer ID, then concatenate the hex in index order. This is the native advert payload used in the upstream `meshcore://<hex>` card format. `admin.advert once` exposes the contact directly over radio for manual validation.

The room uses the repeater's existing ACL and native room login with an empty password. Send `rules count`, `rules list`, `rules show`, or `rules status` in the room. Only the current state is returned. Rule changes go through the repeater CLI because native room messages lack a signed write command. No room messages or responses are saved by the firmware. Android import, login, and reply display remain pending on-device validation.
