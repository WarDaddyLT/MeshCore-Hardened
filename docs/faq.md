# MeshCore Hardened Alpha FAQ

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

An enrolled administrator can use [signed login and clock recovery](hardened/mode-setup.md#signed-multi-hop-recovery) over configured Hardened repeaters. In Protected and Secure, send `clock sync`. In Normal, send `clock sync signed` for the signed exchange. Normal keeps ordinary `clock sync` unchanged. Use USB for other policy changes when signed forwarding is active. Administrator privileges, client admission and relay trust are separate. Fresh Hardened repeaters have no default administrator password. See [administrator setup](hardened/operator-guide.md#enroll-and-revoke-administrators).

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
