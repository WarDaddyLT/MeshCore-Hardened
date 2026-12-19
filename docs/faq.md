# MeshCore Hardened Alpha FAQ

[First setup](hardened/start-here.md) · [Terms explained](hardened/start-here.md#terms-you-may-see-during-setup) · [Hardware evidence](hardened/alpha-1-evidence.md)

[Image selection](#which-image-do-i-install) · [Outages](#what-happens-if-the-internet-or-power-goes-out) · [Trust](#does-every-repeater-need-a-list-of-every-user) · [Troubleshooting](#why-did-a-message-disappear)

## Does installing Hardened automatically restrict my radio?

No. Signed messaging is opt-in. A new installation starts in **Normal**. An upgrade can retain an existing profile and filters. Check your settings before changing modes. On a configured Wio Tracker L1 Pro OLED, move one page right from Home to [HARDENED](hardened/how-to.md#turn-hardened-on-or-off-on-a-wio) to check the local setting.

## What happens if the internet or power goes out?

The radio mesh can operate without internet access or a central membership server. Each powered repeater uses its own saved rules. If a repeater loses power, messages need another working route. If no route remains, groups can lose contact until a link returns.

After power returns, a repeater that lost its clock may need [clock recovery](hardened/mode-setup.md#restart-and-clock-recovery) before signed chat works again. Even with correct time, a brief restart hold can apply. Test with a fresh message in both directions.

## Do newly switched-on radios form a separate open network?

No automatic split or fallback occurs. Radios using ordinary MeshCore can still communicate directly or through compatible Normal repeaters if their radio settings, channel, range and local filters permit it. That ordinary traffic can coexist with signed traffic in the same area.

A new client without approval cannot send signed channel messages through a Protected or Secure repeater as a direct client. An operator must [approve its public key](hardened/how-to.md#add-a-client) at each repeater it might use to enter the network. A power outage does not open enrollment.

## Could I miss an important Public message?

**Yes.** A handheld in Protected or Secure ignores ordinary unsigned channel text, even if it can hear the sender. The firmware cannot tell that a message is urgent. A radio in Normal also cannot read signed channel traffic as ordinary chat.

If your community uses ordinary Public for notices, keep a compatible radio in Normal with Public available and check that the route carries it. To monitor both kinds of traffic at once, use a second radio. Switching one handheld between modes can leave gaps. Agree on a fallback channel and test it before an outage.

## I can see a device. Is it allowed to send through my repeater?

Visibility alone grants no permission. An **advert** announces a device’s identity. A **neighbours request** asks a repeater which other repeaters it has heard. Entries can outlast the radio link. Neither list confirms that a client is approved or that messages can reach a destination.

Check the full public key against the [local trust rules](hardened/how-to.md#add-a-client). On a configured Wio, [Check access](hardened/mode-setup.md#wio-oled-controls) can request a signed report from a pinned repeater. No reply leaves the result unknown.

## Does every repeater need a list of every user?

No. Consider a message from Alice through R1 and R2 to Ben in **Secure**. R1 approves Alice as a local client. R2 approves R1 as the previous relay. Ben pins R2 and can verify Alice’s signature without R2 having to enroll Alice. For replies, R2 must approve Ben, R1 must approve R2 and Alice must pin R1.

If Alice moves and starts sending directly through R2, R2 now needs to approve her too. This is why operators should prepare alternate routes before a disruption. In **Protected**, the first repeater still checks clients, but receiving repeaters accept valid signed relay handoffs without individual approval unless denied.

## Does a valid signature mean I should trust the message?

A valid signature ties the signed content to a public key. It cannot establish that the person behind the key is honest or that the information is accurate. Verify important identities independently. In Protected, a sender can claim the relay role without individual relay approval. Choose Secure if you need to restrict forwarding to known repeaters.

## Which image do I install?

Choose the exact device, revision, display and role in the [firmware catalog](hardened/firmware-catalog.md). BLE and USB companions connect to different hosts. A repeater forwards eligible traffic. A standalone room server hosts a room and can optionally relay signed messages. A catalog entry confirms a build target. Consult the [test report](hardened/five-device-test-report.md) for measured coverage.

Check the SHA-256 and [image format](release/ASSET_CONVENTIONS.md) before installation. Preserve identity, settings and data volumes. Use a matching application image for an existing compatible layout.

## Which mode do I need?

Use **Normal** for ordinary MeshCore traffic. **Protected** requires approved clients at ingress but accepts otherwise valid handoffs from unlisted relays. **Secure** also requires explicit local approval of the immediate forwarding relay and its signed Secure declaration. Match the profile across the route. Mixed profiles are [unsupported in this Alpha](hardened/alpha-backlog.md).

## Is Locked the same as Secure?

No. Locked is a repeater policy. Secure is a signed messaging profile. Follow [Secure setup](hardened/mode-setup.md#secure-with-local-trust) to provision both layers. Check `rules status` and `auth status`. A channel secret, an administrator login or a signed advert cannot grant signed client admission.

## Can two clients communicate without a repeater?

Normal allows direct communication. Signed channel messages require at least one repeater. A signed private message can use a zero-relay route when both clients explicitly trust each other as clients. See [private messaging](hardened/mode-setup.md#private-messages-in-protected-and-secure). A companion does not relay traffic for other clients.

## How do I add or remove a neighbour?

Verify the full public key. On each relevant repeater, approve the identity in the appropriate client or repeater list. Use `rules device client <key>` or `rules device repeater <key>` to inspect the effective decision. Delete the intended rule by ID and recheck other grants and denies. Changes are local. In Protected, removing a relay allow alone cannot block a valid handoff. See [local containment](hardened/project-goals.md#local-containment-and-field-maintenance).

## Can I administer a distant relay?

An enrolled administrator can use [signed login and clock recovery](hardened/mode-setup.md#signed-multi-hop-recovery) over configured Hardened repeaters. In Protected and Secure, send `clock sync`. In Normal, send `clock sync signed` for the signed exchange. Normal keeps ordinary `clock sync` unchanged. Alpha 1 cannot carry general CLI commands over signed hops. Administrator privileges, client admission and relay trust are separate. Fresh Hardened repeaters have no default administrator password. See [administrator setup](hardened/operator-guide.md#enroll-and-revoke-administrators).

## Why did a message disappear?

1. Match the frequency, bandwidth, spreading factor and coding rate across the route. Check the named scope, network identifier and channel or destination contact.
2. Check UTC on every node. The [clock comparison](hardened/five-device-test-report.md#controlled-clock-comparison) reproduced losses with a one-second difference on older builds. Updated receivers allow a lead of up to five seconds. After reboot, inspect `auth hop clock` over USB and wait for the [restart bound](hardened/mode-setup.md#restart-and-clock-recovery).
3. Verify ingress approvals, relay grants, final relay pins, filters and both directions of the route. A missed discovery reply can leave the next send without a learned route.

## What does the OLED prove?

ALLOWED or DENIED describes a signed response from the selected repeater. FORWARDED indicates that the client verified a matching first-hop retransmission. Silence leaves access unconfirmed. A private delivery confirmation requires a matching recipient reply. See the [display examples](hardened/mode-setup.md#wio-oled-controls).

## How far can a packet travel?

The path field fits up to 63 one-byte, 32 two-byte or 21 three-byte hashes. These are encoding limits. Flood policy, packet size, link quality and time limits can reduce the actual range. See [frame budgets](hardened/hop-lab.md#frame-layout) and [repeater limits](hardened/repeater_filter_cli.md).

## Can I keep an existing F1 network?

Yes. The [shared-roster service](hardened/authenticated-flood.md) remains separate. Switching to local trust requires explicit configuration. Follow [migration and rollback](hardened/mode-setup.md#switching-between-profiles) before installing older firmware. Keep backups private.

For the original upstream device and app questions see the [pinned SaveMeshcore FAQ](https://github.com/aigarslv/SaveMeshcore/blob/b9b71db0d949682f59540fa979d15cee83be7fc8/docs/faq.md).
