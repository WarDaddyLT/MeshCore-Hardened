# MeshCore Hardened

MeshCore Hardened is community firmware for handheld radios, repeaters and room servers. You can use ordinary MeshCore messaging or join a group that verifies who signed each message and controls which radios can forward it.

**Community Alpha** · [Download firmware](https://github.com/WarDaddyLT/MeshCore-Hardened/releases) · [First setup](docs/hardened/start-here.md) · [FAQ](docs/faq.md) · [All documentation](docs/readme.md)

The team has tested messaging on five boards connected by USB. Over-the-air reliability and independent security review remain open. [Check the evidence for your equipment](docs/hardened/alpha-1-evidence.md).

## Which mode should I use?

| Choose | When |
| --- | --- |
| **Normal** | You want ordinary MeshCore messages, including Public notices. Start here if you are unsure. |
| **Protected** | Your group signs messages and the first repeater approves each sending client. Other repeaters can forward valid signed messages without individual approval unless blocked. |
| **Secure** | Your group also wants each repeater to approve the neighbouring repeaters it accepts messages from. |

Signed modes are optional. **You can miss ordinary Public messages in Protected or Secure.** [Plan for outages](docs/faq.md#could-i-miss-an-important-public-message) before switching.

## Get started

1. [Find your exact board and role](docs/hardened/firmware-catalog.md).
2. [Set up a handheld](docs/hardened/start-here.md#use-a-handheld), [run a repeater](docs/hardened/start-here.md#run-a-repeater) or [host a room](docs/hardened/start-here.md#host-a-room).
3. [Check that messages arrive in both directions](docs/hardened/start-here.md#check-your-first-message).

[MeshCore](https://github.com/meshcore-dev/MeshCore) provides radio messaging and routing. [SaveMeshcore](https://github.com/aigarslv/SaveMeshcore) adds traffic filters. Hardened adds signed messaging and [hop-by-hop trust](docs/hardened/start-here.md#what-does-hop-by-hop-trust-mean).

[Operator guide](docs/hardened/operator-guide.md) · [Troubleshooting](docs/hardened/operator-guide.md#respond-to-common-incidents) · [Alpha limitations](docs/hardened/alpha-backlog.md) · [Build and release guide](RELEASE.md)
