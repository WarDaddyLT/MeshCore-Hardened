# MeshCore Hardened documentation

[FAQ](faq.md) · [Field instructions](hardened/how-to.md) · [Add a client](hardened/how-to.md#add-a-client) · [Set up a handheld](hardened/how-to.md#set-up-my-client)

[Configure repeaters and clients by mode](hardened/mode-setup.md) · Setup, verification and rollback

Start with the [local trust model](hardened/project-goals.md), [firmware catalog](hardened/firmware-catalog.md) and [operator guide](hardened/operator-guide.md). Review the [Alpha limitations](hardened/alpha-backlog.md) and [five-device evidence](hardened/five-device-test-report.md) before field testing.

[All Hardened guides](hardened/readme.md) · [Release process](release/README.md) · [Wio OLED preview](hardened/mode-setup.md#wio-oled-controls)

The following references describe the underlying MeshCore protocols and tools. Signed profiles have additional restrictions. Use the mode guide for Hardened configuration.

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
