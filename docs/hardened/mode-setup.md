# Configure repeaters and clients by operating mode

[First setup](start-here.md) · [Terms explained](start-here.md#terms-you-may-see-during-setup) · [Hardware evidence](alpha-1-evidence.md)

Choose one profile across the entire route. Configure repeaters over USB and companions through USB Rescue. The Wio OLED can pause or resume a provisioned client profile. It cannot change a repeater.

| Profile | Repeater | Client |
| --- | --- | --- |
| [Normal](#normal) | Normal policy with signed chat off | Stock messaging |
| [Protected](#protected-with-local-trust) | Protected policy plus explicit local client grants | Protected, verified handoff required for channels |
| [Secure](#secure-with-local-trust) | Locked policy plus explicit client and neighbouring relay grants | Secure, pin the approved final relay |

**Start with [local trust setup](#prepare-local-trust)** for either signed mode. Locked alone does not activate Secure. For existing shared-roster installations, see [F1 compatibility](authenticated-flood.md).

## Before changing anything

1. Save each device's version, public identity, existing policy, radio settings, region, channel selection and recovery image privately. Check the full public keys with their owners. Use the same radio parameters and intended region throughout. Clients must share the same application channel. A relay needs no private channel password for F1.
2. On each repeater, use USB serial at 115200 baud with carriage returns. Check `ver`, `get repeat`, `get radio`, `rules status`, `rules list`, `get acl` and `auth status`. Provision [individual administrators](operator-guide.md#enroll-and-revoke-administrators) separately. Keep USB recovery available. Current Protected and Locked block ordinary transit CLI traffic, so changing a distant relay can cut off access.
3. On a Hardened companion, close the app, reboot and send `F1 RESCUE` over USB before any binary commands. Use `auth key` and `auth status`. A running BLE companion exposes limited counters on USB. Reenter Rescue to configure it. Stop if storage reports `fs=hold` and follow [recovery guidance](authenticated-flood.md). Never initialize an existing device to switch modes.
4. For a bench test use an isolated private region and channel with controlled RF. Follow the [physical matrix](physical-test-matrix.md) before transmitting. Region names do not isolate radio energy. Check replies after each command and stop on an error.

## Normal

**Repeater.** If `auth status` reports a hop profile, first run `auth hop off`. Then disable export and F1 before restoring ordinary transit.

```text
auth export off
auth off
rules mode normal
rules status
auth status
get repeat
```

Check for effective Normal, `on=0` and forwarding enabled. Use `set repeat on` only if this device should forward. If a stricter mode persists, inspect `rules subnet mode`. Configured filters and limits still apply.

**Client.** Stock clients need no Hardened commands. If a Hardened companion reports a hop profile, use `auth hop off stock` in USB Rescue first. Then confirm ordinary transmission and reception.

```text
auth tx stock
auth rx stock
auth off
auth status
reboot
```

Expect `tx=stock`, `rx=stock` and `on=0` before reboot. Reconnect the app and verify ordinary messaging in the selected region. Stock channel text supplies no individual author proof.

## Switching between profiles

Read `auth status` first. If a hop profile is active or paused, disconnect apps and run `auth hop off stock` in companion USB Rescue and `auth hop off` on each participating relay before reconfiguration. This clears selected pins. Keep the verified directory entries. Reapply the intended pins after selecting a new profile.

When upgrading rules snapshots v5 through v7, Open becomes Normal and Restricted stays Restricted. Existing denies remain in force. On a repeater with an inherited Restricted policy, inspect the existing rules, denies and administrator ACL before replacing that policy. No old F1 binding automatically authorizes a client or relay.

## Prepare local trust

Standard companion and repeater images include the local trust protocol. **Match profiles on the entire route.** Mixed profiles are unsupported. Signed channel text requires a repeater. Signed messages can lead each receiver’s clock by up to five seconds. Older builds reject any lead. The current scope includes encrypted channel and private text. Signed administrator login and clock recovery are supported separately. Other remote commands and unsupported send requests return an error while the new mode is active. Use physical USB for activation and changes. Keep this experimental configuration on controlled test devices.

Build representative standard images without extra flags.

```sh
pio run -e WioTrackerL1_companion_radio_ble -e RAK_3401_repeater -e SenseCap_Solar_repeater
```

These images have compiled locally. They have not passed the controlled radio matrix. Keep other devices on their existing firmware and retain known-good recovery images.

1. Back up the current configuration and verify USB access. Use a named private region. On a dedicated isolated fixture, create it with `region put #bench`, permit it with `region allowf #bench`, disable wildcard flooding with `region denyf *` and persist with `region save`. Substitute your own region. Review existing region policy before changing it. Wildcard scope is unsupported.
2. On each repeater disable F1 export and service using `auth export off` then `auth off`. On each companion explicitly set `auth tx stock`, `auth rx stock`, then `auth off`. Keep apps disconnected until activation finishes. No existing F1 grant automatically becomes a client pin.
3. Set `auth net <N>` and `auth scope #bench` on all devices, substituting your isolated region. Use the same nonzero 32-hex network identifier. Reuse an existing identifier if already provisioned. Do not recover or erase an existing profile to change networks. Check `auth status 1`. Set the same sending scope and channel on both clients. Match clocks and verify the repeaters have forwarding enabled and a sufficient scoped flood limit.
4. Before activation, on each client use `auth bind repeater <relay-public-key> <G>` to store each desired final relay locally. Optionally use `auth bind client <author-public-key> <G>` for personal author trust. Reuse existing matching bindings, otherwise generate a fresh 32-hex generation for each binding. These commands modify the local F1 directory too. Review it before ever re-enabling F1. The eight slots include retired entries. The hop protocol requires no shared roster or matching generation on the other devices.
5. On each repeater use `rules add allow client <client-public-key> local` for every approved local ingress client. Check the effective grant and denies before activation. Configure repeater grants as described below.

**Rollback.** On a client, `auth hop off stock` explicitly resumes stock messaging. On a repeater, use `auth hop off` before changing the underlying rules mode. This clears the hop pin selection, preserves the directory and leaves F1 off. Verify `auth status` before restoring any previous configuration. Disable the new protocol on the same firmware before installing an older F1 image. The older reader rejects the active version-two snapshot. Never erase storage to bypass this check.

## Protected with local trust

**Repeater and client setup.** Complete the [prerequisites](#prepare-local-trust). For two-way traffic with A near R1 and B near R2, approve A on R1 and B on R2. If either client can enter through both repeaters, approve it at both. No pending queue or shared F1 roster is required by this design.

**Repeater.** Run `rules mode protected`, then `auth hop protected` and `auth status`. Expect `hop=protected` and `policy=protected`. Verify the original author and the forwarding signature on every handoff. A relay need not be individually approved. A valid signature from a self-declared relay could therefore bypass client admission. Use Secure when admission must hold across the managed network.

**Clients.** In USB Rescue run `auth hop protected`, then `auth status` and `reboot`. Check the selected region and private channel in the app. A Protected client may accept a valid handoff from an unknown repeater. Verify the original author independently. A verified signature alone does not make the author a personally trusted contact.

## Secure with local trust

Complete the [prerequisites](#prepare-local-trust). For the same two-way path, prepare these approvals. Repeat each relationship on every legitimate alternate route.

| Device | Client keys to approve | Repeater keys to approve |
| --- | --- | --- |
| R1 | A | R2 |
| R2 | B | R1 |
| A | Personal author trust is optional | R1 as the final relay for replies |
| B | Personal author trust is optional | R2 as the final relay for incoming traffic |

**Repeater.** The current local rule commands below prepare R1's grants. They affect current policy immediately. On R2, replace the client placeholder with B’s public key and the repeater placeholder with R1’s public key. Replace placeholders with verified 64-hex-character public keys. Keep the returned rule IDs.

```text
rules add allow client <A_PK> local
rules add allow repeater <R2_PK> local
rules device client <A_PK>
rules device repeater <R2_PK>
rules status
```

Standard builds also support `rules list client` and `rules list repeater`. Follow each list's `next` cursor separately. A deny on either role overrides an allow. After configuring the grants, run the following commands on each repeater.

```text
rules mode locked
auth hop secure
rules status
auth status
```

Check for underlying policy `locked` and protocol `hop=secure`. A stricter subnet policy or a storage fault can prevent activation. A mismatch stops hop forwarding.

**Clients.** On A use R1's verified full key. On B use R2's. Enter the following in USB Rescue, substituting the stored final relay key.

```text
auth hop secure
auth hop pin <relay-public-key>
auth list
auth status
reboot
```

Verify `hop=secure`, healthy storage and a nonzero pin mask. Compare the mask with the listed slots. Bit zero selects slot zero. `auth list` shows the next cursor, one greater than the current slot. Secure reception requires a pinned repeater. An optional author pin uses the same command with the stored client key. Remove a pin with `auth hop unpin <public-key>`. Pinning a client does not grant relay permission. Use the same network, region and channel. Verify the final relay by full key before relying on its report. The OLED page separates local status, access and forwarding. Silence is inconclusive. A forwarding report does not prove delivery.

## Private messages in Protected and Secure

1. Configure each repeater and client for the selected mode as above. Make sure both clients know the other’s verified full contact key. Use the same private network and sending region in both directions. The app’s six-byte contact prefix must identify one contact unambiguously.
2. For a route through repeaters, approve each sending client at its ingress repeater. In Secure, pin the last repeater at each receiving client and approve each incoming adjacent relay at each forwarding repeater. For a direct link with no repeaters, bind each client as a client on the other device before activation and use `auth hop pin <client-public-key>` on each side.
3. In a controlled test, send plain private text with the ordinary companion command. An unknown path triggers signed flooding. A valid recipient reply confirms the message and supplies the path for the next send. The OLED FORWARDED indication alone is insufficient to confirm receipt.
4. To recover from a broken path, retry with a nonzero attempt and the original timestamp and text. This requests a signed flood. Check for the recipient confirmation and updated contact path. The app must initiate this retry. See [peer traffic and limits](hop-lab.md#addressed-peer-traffic).

### Removing a direct client

On the receiving companion, use USB Rescue to run `auth hop unpin <client-public-key>` and verify the pin mask with `auth status` and `auth list`. In Protected and Secure this removes local permission for zero-hop private text and signed path replies, including after restart. A saved contact or directory binding alone grants no permission. To restore access, explicitly pin the client again.

Repeat on the other companion if revocation should apply in both directions. Unpinning is local. A valid relayed message may still arrive as verified authorship under the receiving profile’s relay policy. To block admission at a repeater, apply the relevant local deny there. Signed channel text still requires a relay.

## Room server relay

The room server can relay signed traffic separately from its own room posts. Its room user list grants no forwarding rights. Use local serial commands. Enable repeating with `set repeat on` and check `get repeat`. Set the scoped region and flood limit, disable F1 with `auth off`, and configure `auth net <N>` and `auth scope #bench` as above. In Normal, keep hop mode off.

1. Before activation, bind each local client with `auth bind client <public-key> <G>` and each required relay with `auth bind repeater <public-key> <G>`. The same eight-slot directory and generation rules apply.
2. Select `auth hop protected` or `auth hop secure`. Explicitly run `auth hop pin <public-key>` for each ingress client and, in Secure, each trusted neighbouring relay. Binding alone never grants admission. Protected accepts valid relay proofs without a relay pin.
3. Check `auth status` and compare the pin mask with `auth list`. Use `auth hop unpin <public-key>` to remove local approval. Use `auth hop off` before editing the directory or returning to ordinary transit. Existing room posts retain their own protocol.

Room relay coverage is limited to host policy tests and a Wio build. Validate with disposable devices before deployment.

## Restart and clock recovery

### Signed multi-hop recovery

Use a current Hardened companion and updated repeater firmware throughout the path. The [two-relay test](five-device-test-report.md#signed-multi-hop-clock-recovery--17-december-2026) ran in host simulation. Physical multi-hop operation and phone UI support still need validation. This operation works independently of the signed chat clock hold. It addresses one repeater at a time. Intermediates can participate with a reset RTC and never adopt the transmitted time.

1. Before deployment, provision the same `auth net` and named `auth scope` on all participants, including Normal-mode nodes using this extension. Enable flooding for the region. Save the verified repeater contact on the companion and use `setperm <full-admin-public-key> 3` on the target. Preserve access to USB for recovery.
2. Allow the administrator as a local client at ingress. Approve adjacent repeaters in both directions for Normal and Secure signed recovery. Protected accepts a verified relay unless denied. A Secure companion must pin its last relay. Local denies, blocked control traffic, disabled forwarding and unhealthy storage can prevent recovery.
3. Check UTC on the administrator device and select the configured region. In Protected or Secure use empty-password login with the enrolled identity if the app requires login. Send the exact repeater CLI command `clock sync`. The companion uses a signed challenge and response even without a prior login. In Normal, `clock sync` retains stock behaviour. Use `clock sync signed` explicitly to request signed recovery in any mode.
4. Look for `OK - clock set UTC <epoch>` from the target. A send confirmation only means queued. If the receipt is lost the clock might already have changed. Wait for the exchange to expire before retrying. The companion permits one exchange at a time for up to 60 seconds. A full relay cache can delay retries for up to two minutes.
5. Check signed traffic after the restart hold. If multiple clocks were lost, repeat the operation for each affected target. No time is distributed automatically. A clock ahead of the estimate requires the direct reset procedure below.

Only login and clock correction use this path. Arbitrary CLI commands, password enrollment and remote `clkreboot` are outside the signed exchange. The [wire format and limitations](hop-lab.md#signed-clock-recovery-v1) describe delay estimation and the eight-relay limit.

### Direct fallback and USB

A repeater can accept a **direct administrator login** while its signed data service is waiting for UTC. Leave the repeater in Protected or Secure. Neighbour clocks stay unchanged. Each relay with a lost clock needs its own correction.

1. Before deployment, provision the administrator’s full public key in the repeater ACL and save the repeater as a contact on the admin device. A forwarding grant alone does not confer administrator access. Explicit denies still apply.
2. Within direct range, check the admin device’s UTC and select a zero-hop route to the saved repeater. Use an ordinary MeshCore management client. If the companion has signed mode enabled, explicitly turn it off on the Wio or use `auth hop pause stock` in USB Rescue and reboot. Keep ordinary messaging paused during maintenance because the companion now sends stock traffic.
3. Log in using the existing ACL identity. Run `clock` and, if the repeater is behind, `clock sync`. The existing command sets the repeater to the sender timestamp plus one second. Check `clock` again. The command refuses to move time backwards.
4. Only if the repeater is ahead and needs to be reset, use `clkreboot`. It sets the clock to 15 May 2024 and immediately reboots with no reply. Reconnect and use `clock sync`. A reset does not clear a persisted replay boundary.
5. Restore the companion’s signed mode using the Wio menu or `auth hop resume` in USB Rescue and reboot. Allow the restart hold to expire and send a fresh signed test message. A successful login alone does not verify forwarding.

With physical USB access, use `time <current-Unix-seconds>` to advance a repeater. The USB console has no remote sender timestamp for `clock sync`. The signed service treats dates before 1 January 2025 as unsynchronized, including the default reset date. A plausible but inaccurate later date can still cause delivery failures.

For both Protected and Secure profiles, use physical `auth hop clock` on a client or repeater to read `restart_floor_utc` in Unix seconds. Zero means no prior reservation was loaded at boot. This value is a lower bound for startup, not the current time. Check UTC against a reliable source and wait for it to reach the bound. A quick reboot after receiving group traffic can cause up to 120 seconds of **Clock hold** with an accurate clock. A clock moved backwards during operation must also catch up to the last observed time. Send a new message after recovery.

If `auth status` reports a storage hold, preserve the identity and filesystem for diagnosis. Do not clear the logs or advance the clock to bypass the hold. Keep the same firmware while recovering. Downgrading to a legacy F1 writer can remove [restart protection](hop-lab.md#restart-protection-for-signed-group-text).

## Wio OLED controls

On the Wio Tracker L1 Pro OLED companion, configure the client profile and pin each repeater you want to check over USB first. Keep the clock synchronized. Navigate one page right from Home to **HARDENED**. Press the center button to open actions, move left or right to choose and press again to select. An idle menu closes after 12 seconds.

- **Turn off** switches to ordinary messaging. **Turn on** restores the saved Protected or Secure profile. Both default to Cancel. Select Yes and press to confirm. Wait for outgoing traffic to finish before changing modes. Check the header after a change. HOLD indicates a storage problem. Use USB Rescue if setup is missing or storage is unavailable.
- The equivalent physical client commands are `auth hop pause stock` and `auth hop resume`. Both retain the profile and pins across reboot. The separate `auth hop off stock` operation clears the profile and pins.
- **Next repeater** cycles through locally configured repeater keys. The six hex digits identify a key prefix for display only. UNVERIFIED means the selected key is unpinned. The page cannot discover unknown neighbours or prove physical proximity.
- **Check access** requests a signed report from the selected pinned repeater. This transmits over radio. Use an isolated test region and controlled RF. Wait at least 30 seconds between checks. CHECKING becomes NO REPLY after 20 seconds without a valid answer. Silence leaves access UNCONFIRMED and cannot establish STOCK ONLY.
- **Mode** and **Access** show the repeater's signed mode and local client decision. Age counts seconds since that answer. Evidence becomes STALE after 120 seconds. ALLOWED cannot override other forwarding filters. **Last TX** shows FORWARDED only after verification of the selected repeater's complete first-hop retransmission of the latest signed group message. A missed echo leaves forwarding unconfirmed. Recipient delivery requires separate evidence.

These 128 × 64 frames use synthetic identities and the page's drawing commands with the Wio GFX font. They were rendered on the host. Physical controls and panel output still need validation.

![Wio OLED status, forwarded message, timeout and confirmation examples](_assets/hop-oled.png)

![No selected repeater, clock hold, setup required and storage hold](_assets/hop-oled-recovery.png)

## Verify and roll back

Verify `auth status` on every participant and `rules status` on each repeater. On an isolated fixture send distinct channel and private messages in both directions. Check the first discovery, subsequent learned route and matching private acknowledgements. Compare counter changes with independent forwarding and recipient observations. A local send acknowledgment alone is insufficient. Verify the same settings after reboot.

To undo a rule, inspect `rules show <rule-id>` and remove only the intended local rule with `rules delete <rule-id>`. Recheck for other grants or denies. Restore the recorded operating mode, region, filters and client settings. Use the [Normal procedure](#normal) only when returning deliberately to ordinary traffic. Preserve identities, existing ACLs and replay records. See the [repeater CLI](hardened-repeater-cli.md) before changing an inherited configuration.
