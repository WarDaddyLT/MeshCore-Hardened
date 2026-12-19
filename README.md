# MeshCore Hardened

MeshCore Hardened adds optional signed messaging and **hop-by-hop trust** to MeshCore. Each repeater operator decides which local clients to admit. In Secure mode, operators also approve the neighbouring repeaters they accept messages from. Recipients can verify who signed the original message.

**Community Alpha** · [Download firmware](https://github.com/WarDaddyLT/MeshCore-Hardened/releases) · [FAQ](docs/faq.md) · [Documentation](docs/readme.md)

## Operating modes

| Choose | When you want |
| --- | --- |
| **Normal** | Ordinary MeshCore messaging with existing repeater filters. |
| **Protected** | Signed messages and approved clients at the first repeater. Valid relay handoffs need no individual approval unless denied. |
| **Secure** | Protected features plus explicit trust in each incoming Secure repeater. Clients pin their final repeater. |

Installing Hardened leaves signed messaging opt-in. Match the mode across the route. **A client in Protected or Secure can miss ordinary Public messages.** [Read the outage FAQ](docs/faq.md#could-i-miss-an-important-public-message) before switching.

## Get started

1. [Find your board and role](docs/hardened/firmware-catalog.md) and [check the image format](docs/release/ASSET_CONVENTIONS.md).
2. [Set up a repeater](docs/hardened/operator-guide.md#set-up-a-repeater), [handheld](docs/hardened/how-to.md#set-up-my-client) or [room server](docs/hardened/operator-guide.md#set-up-a-standalone-room-or-inspect-the-experimental-admin-room).
3. [Choose a mode](docs/hardened/mode-setup.md), check UTC and test messages in both directions. Signed channel messages require a repeater.

**Managing a mounted repeater?** Alpha 1 supports [signed login and clock recovery](docs/hardened/mode-setup.md#signed-multi-hop-recovery) across configured relays. Plan for physical access if you need to change the signed profile.

[Operator guide](docs/hardened/operator-guide.md) · [Troubleshooting](docs/hardened/operator-guide.md#respond-to-common-incidents) · [Test results](docs/hardened/five-device-test-report.md) · [Alpha limitations](docs/hardened/alpha-backlog.md) · [Build and release guide](RELEASE.md)
