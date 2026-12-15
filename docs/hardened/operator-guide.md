# MeshCore Hardened operator guide

For the [community Alpha](f1-review.md), all standard roles include [signed multihop channel text](authenticated-flood.md). The earlier directed Public pilot has separate firmware and evidence.

This guide shows how to set up a repeater and companion radios, then configure each Hardened feature. Commands marked **pilot** or **post-Alpha** apply only to those workflows. Start with a standard repeater image and local policy for ordinary operation.

Replace angle-bracket placeholders with your own values. A full MeshCore public key has 64 hex characters. A private channel or policy key has 32 hex characters. Keep private keys and passwords out of logs and shared command lists.

## Set up a repeater

*The repeater setup ends with a readback over the physical console.*

```mermaid
flowchart LR
  accTitle: The repeater setup ends with a readback over the physical console
  A["Match board and role"] --> B["Back up and flash"]
  B --> C["Read board, firmware, and public key over USB"]
  C --> D["Set radio and Normal mode"]
  D --> E["Verify radio, repeat, and policy settings"]
```

1. Find the exact board and repeater target in the [firmware catalog](firmware-catalog.md). Download the matching image and verify its `SHA256SUMS.txt` entry. Back up the existing settings before flashing. Use the board's application upgrade procedure to retain its saved state. [Image formats and flashing paths](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/RELEASE.md)
2. Open the physical USB serial console at **115200 baud** with a carriage return line ending. Read `ver`, `board`, `get public.key`, `get radio`, `get repeat`, `filter`, and `rules status`. Keep a record of the repeater's public key.
3. Name the repeater and set the same permitted radio parameters that the companion radios use. The firmware command takes MHz, kHz, spreading factor, and coding-rate denominator in that order. An isolated bench example follows. Use your own network values for deployment. Run `time` with the output of `date +%s` on a correctly synchronized computer if the repeater's `clock` is behind.

```text
set name Example R1
set radio 869.618,62.5,8,8
set path.hash.mode 1
rules mode normal
set repeat on
get name
get radio
get repeat
clock
rules status
```

Use `time <current-epoch-seconds>` to set an unsynchronized clock. The firmware refuses to move a running clock backwards. Use `advert.zerohop` for one local signed discovery advert when you are ready to announce the repeater. `set repeat off` pauses ordinary forwarding when you need to stop it. [Stock CLI reference](../cli_commands.md)

## Set up Bluetooth and USB companions

*Both companion roles need the same radio settings as the repeater.*

```mermaid
flowchart TD
  accTitle: Both companion roles need the same radio settings as the repeater
  A{"Host connection"} -->|Bluetooth| B["BLE companion firmware"]
  A -->|Cable| C["USB companion firmware"]
  B --> R["Match radio settings and synchronize clock"]
  C --> R
  R --> K["Import contacts and verify keys"]
  K --> T["Verify messaging in Normal"]
```

1. Select the **Bluetooth companion** target to pair a radio over BLE, or the **USB companion** target for a host with a MeshCore-compatible wired client. Flash the target matching the exact board. A standalone room server and a repeater use their own firmware targets. [Firmware catalog](firmware-catalog.md)
2. Connect to the companion with its app or wired client. Set the same frequency, bandwidth, spreading factor, and coding rate as the repeater. Synchronize the companion clock. Set the path hash width used by the network where the app exposes that setting.
3. Import contacts from signed adverts or stock contact cards. To add the repeater locally, receive its `advert.zerohop` and confirm the imported full public key against `get public.key` on its USB console. Use the same contact discovery workflow for a client that needs direct messaging.
4. For a private group channel, create it on one companion and import its channel QR code or enter the same name and secret on the other companion. Start with both repeaters in **Normal**. Send a short message from one companion and check it on the other. Compare repeater counters or route evidence if you need to prove forwarding. Nearby companions can hear one another directly. [Contact and channel formats](../qr_codes.md) · [Companion protocol](../companion_protocol.md)

A stock client uses its existing key and ordinary MeshCore messages. Admin access, a local forwarding allow, and a private channel key are separate settings.

## Choose and verify an operating mode

| Mode | What to verify with stock clients | How to use it |
| --- | --- | --- |
| **Normal** | Eligible stock group text can still forward. Type, category, airtime, channel settings, and attributable denies still apply. | `rules mode normal`, then `rules status`. Send an ordinary test message and check forwarding. |
| **Protected** | Unattributable transit, including stock private-channel group text, is held. An eligible new signed advert enters probation at zero. An approved admin can still contact the repeater. | `rules mode protected`, then `rules status`. Have the new client send a fresh signed advert. Check `rules device client <client-key>` and `rules drops`. |
| **Locked** | Eligible attributable traffic requires an explicit local allow and still follows any deny. Stock group text stays unattributable. | Add needed client and repeater allows first. Run `rules mode locked`, then verify `rules status` and the intended key decisions. Check administrator access before disconnecting USB. |

```text
rules add allow client <approved-client-key> local
rules add allow repeater <approved-repeater-key> local
rules device client <approved-client-key>
rules mode locked
rules status
rules drops
```

Use `rules mode normal` to restore ordinary transit. If a development subnet is already configured, check `rules subnet mode` for the effective mode. A stricter signed setting can still apply. Leave named subnets unset for standalone First Alpha operation.

### Probation and temporary enrollment freeze

In Protected, a fresh signed advert from an eligible new key starts probation. The allowance for otherwise eligible adverts rises from zero to one-third at 24 hours, two-thirds at 48 hours, and the full probation allowance at 72 hours of elapsed uptime. Other traffic limits still apply. An ordinary stock message gains no author proof from a previous advert. The clock must be synchronized for a signed observation to qualify. Time offline and changes to the wall clock do not advance probation.

```text
rules device client <candidate-client-key>
rules freeze start 60
rules freeze
rules freeze extend 15
rules freeze end
```

A freeze pauses new automatic enrollments, guest registration, promotion, and new probation entries. Existing approved keys and deliberate manual changes remain available. Use this when you need to stop new identities joining while you review local policy. [Mode and freeze details](hardened-repeater-cli.md#locked-mode-and-the-enrollment-freeze)

## Allow, deny, inspect, and revoke devices

Add a rule on every repeater that should enforce it. Replace the key with the client or repeater's verified full public key. Check the returned rule ID and retain it for removal.

*Local rule IDs let an operator verify and undo a decision on each affected repeater.*

```mermaid
flowchart LR
  accTitle: Local rule IDs let an operator verify and undo a decision on each affected repeater
  A["Identify the verified full key"] --> B["Add rule on each affected repeater"]
  B --> C["Save the returned local IDs"]
  C --> D["Check rule and device readback"]
  D -.-> E["Delete the intended local ID to undo"]
```

```text
rules add deny client <client-key> local
rules add deny repeater <repeater-key> local
rules list
rules show <rule-id>
rules device client <client-key>
rules device repeater <repeater-key>
rules delete <rule-id>
```

Use `allow` in place of `deny` to approve a key. Deny wins if both exist. A key deny applies to traffic that the repeater can attribute and does not turn a stock group message into attributable traffic. Use a channel or category control for that case. `rules list` returns a `next` cursor when more rules exist. Pass it to `rules list <cursor>` until the reply is `End`. [Rules and activity](hardened-repeater-cli.md#persistent-rules)

## Filter packets and manage airtime

| Feature | Example | Verify or undo |
| --- | --- | --- |
| SaveMeshcore 1-byte flood filter | `filter 1byte on` | Check `filter 1byte`. Undo with `filter 1byte off`. |
| SaveMeshcore data filter | `filter data on` | Check `filter data`. Fresh installs start on. A saved off setting persists. |
| SaveMeshcore stock Public filter | `filter public on` | Check `filter public`. Use `off` to allow eligible traffic through this filter again. |
| Managed filter rule | `rules add filter public on local` | Save the returned ID. Remove that rule with `rules delete <rule-id>`. The base `filter public` setting is independent. |
| Per-type drop | `rules traffic type 0x06 drop` | Check `rules traffic type 0x06`. `rules traffic type 0x06 allow` removes this decision. Inherited filters can still drop it. |
| Per-category limit | `rules traffic category group-text limit 30` | Read `rules traffic category group-text` and `rules drops group-text`. Restore with `rules traffic category group-text allow`. |
| Separate category airtime | `rules airtime 25` | Read `rules airtime` and `rules drops group-text`. `25` is 25% of the repeater's configured duty-cycle budget for each category. |
| Stock unattributed class cap | `rules rate 30` | Read `rules status`. `rules rate 0` disables this cap. Other filters and budgets stay active. |
| Inherited repeater safety limits | `set path.hash.mode 1`, `set multi.acks 1`, `set loop.detect minimal`, `set advert.interval 0`, `set flood.advert.interval 0` | Read each setting with `get <setting>`. The repeater rejects values outside [the supported ranges](repeater_filter_cli.md#enforced-repeater-settings). |

The per-type and per-category limits count forwarding candidates. Use `stats-packets`, `stats-radio`, and path evidence to check actual transmission. Limits apply to your repeater's forwarding. Other radios can still transmit and consume local airtime. [Category names and counters](hardened-repeater-cli.md#forwarding-controls-by-packet-type-and-category)

## Enroll and revoke administrators

On the repeater's USB console, approve the companion's full public key with role `3`. The **Access control** panel of the compatible USB web configurator uses the same ACL commands.

*Management authority and forwarding permission are configured separately.*

```mermaid
flowchart TD
  accTitle: Management authority and forwarding permission are configured separately
  U["USB operator approves full key"] --> A["Admin ACL"]
  P["Configured password enrollment in open Normal mode"] --> A
  A --> C["Authenticated management"]
  A --> R["Remove key to revoke authority"]
  F["Local forwarding allow"] --> T["Traffic eligibility"]
```

```text
setperm <admin-client-key> 3
get acl
```

Import the repeater's contact on that companion and use stock repeater login. An already enrolled administrator can use an empty password where the client supports it. Send `rules status` using the repeater's remote command interface and compare the reply with USB. An admin ACL controls management permissions. It is separate from a forwarding allow.

Configured password enrollment is available in Normal when enrollment is open. To use it, run `password <temporary-password>` on USB and sign in from the intended companion. Run `get acl` to verify enrollment. Use `password` with no argument to clear the password afterward. Protected and Locked block new password enrollment or promotion. An approved admin keeps access. Revoke a key with `setperm <admin-client-key> 0`. Rotate or clear a password that the revoked operator knows. [Administrator access and recovery](hardened-repeater-cli.md#administrator-enrollment)

## Receive private direct-neighbour notices

Create a dedicated private group channel on a companion and use the same 16-byte channel secret on the repeater. Use the repeater's USB console. For a client notice, add a local allow for that client first. A qualifying direct repeater advert does not use that client allow rule.

```text
rules add allow client <client-key> local
neighbours channel <32-hex-private-channel-key>
neighbours status
neighbours show 0
```

Send one signed zero-hop advert from the eligible device. Verify the observation with `neighbours status` and check the private channel on the companion. Notices have a five-minute send limit. `neighbours channel off` disables notices. `neighbours reset` starts a new observation epoch. The repeater rejects the stock Public key for notices. [Eligibility and scope](hardened-repeater-cli.md#private-direct-neighbour-notices)

## Inspect drops and recover policy storage

*Use readback to distinguish ordinary packet drops from a policy storage hold.*

```mermaid
flowchart TD
  accTitle: Use readback to distinguish ordinary packet drops from a policy storage hold
  A["Read policy, work, and radio counters"] --> B{"Unverified policy holding transit?"}
  B -->|No| C["Inspect relevant drop or work category"]
  B -->|Yes| R["Inspect recovery over USB"]
  R --> I["Restore a readable revision or deliberately initialize empty policy"]
  I --> P["Review or reprovision policy"]
  P --> S["Resume over USB"]
```

```text
rules status
rules drops
rules work
rules work advert
stats-core
stats-radio
stats-packets
```

Use the counters to distinguish policy drops, bounded receive work, airtime, and queue pressure. Use `rules storage` on nRF52 to inspect the last policy save stage. If the repeater holds transit because it cannot verify stored policy, start with `rules recovery` over USB.

```text
rules recovery
rules recover <last-readable-revision>
rules status
rules list
rules resume
```

Review the restored rules before resuming. Use `rules recover empty` only if you intend to replace the managed policy with an empty configuration. Recovery clears the policy sync key. Reprovision it before reconnecting post-Alpha peers. The repeater keeps no new persistent packet journal. `log erase` over USB removes a log file left by older firmware if needed. [Detailed recovery procedure](hardened-repeater-cli.md#policy-storage-recovery)

## Set up a standalone room or inspect the experimental admin room

For an ordinary room, choose the **room server** target for the exact board. Configure its radio, name, and guest password over USB. Send a local advert, import the room on the companion, and log in with the configured guest password. [Baseline room CLI](../cli_commands.md)

*The room-server target and the repeater's optional admin room have separate uses.*

```mermaid
flowchart TD
  accTitle: The room-server target and the repeater's optional admin room have separate uses
  A{"Which room do you need?"}
  A -->|Ordinary room| B["Flash standalone room-server target"]
  B --> C["Configure and use guest login"]
  A -->|Inspect repeater policy| D["Enable experimental admin room on supported repeater"]
  D --> E["Approved key reads current policy"]
  D --> F["Primary CLI remains the write path"]
```

```text
set name Example Room
set radio 869.618,62.5,8,8
set guest.password <room-password>
advert.zerohop
```

The optional Hardened administration room is a different feature on supported repeater builds. On its USB console, approve the management key, then configure the room. Import the secondary contact from the signed advert or use a one-off `admin.advert once` on an isolated setup. Try native room login with the approved key and an empty password, then send `rules status` or `rules list` as room text. Use the primary repeater CLI for writes. Stock Android room interoperability remains pending.

```text
setperm <admin-client-key> 3
set admin.enabled on
set admin.name Example R1 Admin
get admin.pubkey
get admin.advert
get admin.advert 0
```

Read every returned advert part in order. `set admin.enabled off` disables the adapter. The compact LoRa-E5 Mini target omits the room and private neighbour notifications. [Contact export and room limits](hardened-repeater-cli.md#optional-administration-room)

## Run the isolated authenticated group-text pilot

Use the dedicated pilot profile for the two repeaters and Wio companion endpoints. First provision the isolated private fixture and pin the four USB identities in a private config. The pilot requires a USB host to configure the temporary author, peer, and scope. Ordinary Bluetooth and USB companion release targets use the stock messaging protocol.

*The report must show distinct ingress, both directed repeater transmissions, and one delivery.*

```mermaid
sequenceDiagram
  accTitle: The report must show distinct ingress, both directed repeater transmissions, and one delivery
  participant S as Pilot sender
  participant A as R1
  participant B as R2
  participant D as Pilot recipient
  S->>A: Signed ingress
  A->>B: Directed handoff
  B->>D: Directed handoff
  Note over D: One verified application delivery
```

```sh
bash build.sh build-firmware-assets --profile pilot --list
./scripts/hil/bench.sh run --suite public-pilot --pilot-recipient \
  --pilot-mode normal --isolated-rf --config <private-recipient-config> \
  --report <report-path>
```

Install and pin the pilot recipient before using `--pilot-recipient`. Run in `protected` or `locked` to exercise explicit local allows. Verify separate ingress, both repeater handoffs, and one verified application delivery in the report. The supported fixture, firmware install commands, and cleanup are in the [pilot runner guide](https://github.com/WarDaddyLT/MeshCore-Hardened/tree/main/scripts/hil#isolated-authenticated-message-pilot). [Stock and pilot messaging differences](meshcore-differences.md#messaging-and-protocol-changes)

## Try shared policy and subnet onboarding in a lab

These features are implemented for post-Alpha development. Use a private test setup and the same randomly generated sync key on both participants. For a domain example, set both to `rules domain example-ops`. On each repeater set `rules sync.key <32-hex-sync-key>` and `rules trust <other-repeater-key>` over USB. Grant R1's publisher key on R2 before asking R2 to accept R1's rules.

*Post-Alpha policy exchange requires both a trusted link and an authorized issuer.*

```mermaid
flowchart LR
  accTitle: Post-Alpha policy exchange requires both a trusted link and an authorized issuer
  U["Set up private lab trust and scope over USB"] --> P["Authenticate peer session"]
  P --> S["Send signed scoped policy"]
  S --> R["Read back rules or verify staged snapshot"]
  R -.-> A["Onboarding only<br/>Review and commit before forwarding"]
```

```text
rules publisher grant global <r1-key>
rules peer connect domain <other-repeater-key>
rules peer status domain <other-repeater-key>
rules sync status
```

Wait for `peer=authenticated` on both ends. On R1, run `rules add deny client <test-client-key> global:example-ops`, then `rules sync`. Check `rules list` on R2. Delete the rule by its ID on R1 and check that R2 applies the deletion. For scoped regional rules, set up matching routing regions and use `rules region <region>` and the regional publisher grant. Grant `rules relay allow <peer-key>` on a receiver when that peer should relay a different origin's rules. Use `rules checkpoint global` or `rules checkpoint region` on the origin to compact shared deletions. Use `rules publisher retire <scope> <key>` only when deliberately retiring that publisher on the receiving repeater. [Policy scope and transfer checks](hardened-repeater-cli.md#shared-policy)

For the subnet workflow, first use `rules subnet example-lab` over USB. This holds transit. Apply the intended initial policy, then review and commit it. Use the actual token returned by `rules onboarding review`.

```text
rules onboarding
rules onboarding review
rules onboarding commit <review-token>
rules onboarding
```

If another approved repeater should supply policy, authenticate a `subnet` peer session and authorize the provider for the needed scopes. On the joining repeater run `rules onboarding peer fetch <provider-key>`, then `rules onboarding peer` until the snapshot stages. Review and commit it using the same commands. Use `rules onboarding peer cancel` if the transfer must be restarted. A staged snapshot alone leaves forwarding held.

On a configured subnet publisher, use `rules publisher grant subnet <publisher-key>` on participating nodes before publishing with `rules subnet mode protected`. Use `rules subnet sync` to queue the current signed mode. A peer with an authenticated subnet session can request readback using `rules subnet peer query <peer-key>` and then `rules subnet peer <peer-key>`. Verify the revision and reported effective mode. [Manual and peer onboarding](hardened-repeater-cli.md#manual-onboarding)
