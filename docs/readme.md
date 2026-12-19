# MeshCore Hardened documentation

**New to MeshCore Hardened?** [Choose a radio and send your first message](hardened/start-here.md). If you need ordinary Public notices, start in Normal. Read the [outage FAQ](faq.md#could-i-miss-an-important-public-message) before switching.

**Community Alpha.** [Check the evidence for your board](hardened/alpha-1-evidence.md). Radio reliability and independent security review remain open.

| I want to… | Start here |
| --- | --- |
| Choose between Normal, Protected and Secure | [Mode comparison](faq.md#which-mode-do-i-need) and [terms explained](hardened/start-here.md#terms-you-may-see-during-setup) |
| Join an existing group | [Handheld setup](hardened/how-to.md#set-up-my-client) and [Wio OLED controls](hardened/how-to.md#turn-hardened-on-or-off-on-a-wio) |
| Operate a repeater | [Initial setup](hardened/operator-guide.md#set-up-a-repeater), [approve a client](hardened/how-to.md#add-a-client) and [change modes](hardened/mode-setup.md) |
| Understand how trust works | [A two-repeater example](hardened/start-here.md#what-does-hop-by-hop-trust-mean) and [design goals](hardened/project-goals.md) |
| Check release readiness | [Alpha limitations](hardened/alpha-backlog.md), [bench report](hardened/five-device-test-report.md) and [release process](release/README.md) |

[FAQ](faq.md) · [All Hardened guides](hardened/readme.md) · [Operator guide](hardened/operator-guide.md)

## Firmware and network operation

| Task | Guide |
| --- | --- |
| Install or upgrade firmware | [Find the correct image](hardened/firmware-catalog.md), [check its format](release/ASSET_CONVENTIONS.md) and verify its SHA-256 against the release checksums. |
| Compare firmware features | [MeshCore, SaveMeshcore and Hardened](hardened/meshcore-differences.md) |
| Change forwarding limits | [Filters and airtime](hardened/operator-guide.md#filter-packets-and-manage-airtime) |
| Investigate a problem | [Common incidents](hardened/operator-guide.md#respond-to-common-incidents) and [clock recovery](hardened/mode-setup.md#restart-and-clock-recovery) |
| Build a specific target | [On-demand and nightly builds](https://github.com/WarDaddyLT/MeshCore-Hardened/actions/workflows/firmware-assets.yml) |

## MeshCore operation and documentation

| Document | What it covers |
| --- | --- |
| [Baseline MeshCore CLI](cli_commands.md) | Shared commands for repeaters, room servers, and sensors, with links to Hardened overrides. |
| [MeshCore FAQ](faq.md) | Choosing a mode, outages, Public messages, device discovery, trust and troubleshooting. |
| [Radio presets](radio_presets.md) | Upstream app preset format and the relationship between presets and configured bench parameters. |
| [nRF52 power management](nrf52_power_management.md) | Board-specific low-voltage protection, wake sources, and shutdown diagnostics. |
| [Build the docs locally](docs.md) | MkDocs setup, local preview, and strict link validation. |

## MeshCore protocol and companion reference

| Document | What it covers |
| --- | --- |
| [Packet format](packet_format.md) | Radio envelope, routes, encoded path sizes, payload limits, and version dispatch. |
| [Payload formats](payloads.md) | Stock adverts, direct messages, acknowledgments, group traffic, and control payloads. |
| [Number allocations](number_allocations.md) | Imported group datagram type registry and the development range. |
| [Companion protocol](companion_protocol.md) | Stock app transport, command and response frames, contacts, channels, and message handling. |
| [Binary statistics](stats_binary_frames.md) | Companion core, radio, and packet statistics frames and field sizes. |
| [QR codes and import links](qr_codes.md) | Stock contact and channel URI formats, including optional region scope. |
| [KISS modem protocol](kiss_modem_protocol.md) | The separate KISS firmware target, serial framing, and modem-specific extensions. |
| [Terminal Chat CLI](terminal_chat_cli.md) | Commands provided by the separate `simple_secure_chat` example firmware. |

## Repository guides

[README](https://github.com/WarDaddyLT/MeshCore-Hardened#readme) · [Release instructions](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/RELEASE.md) · [Contributing](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/CONTRIBUTING.md) · [Security policy](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/SECURITY.md)
