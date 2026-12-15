# MeshCore Hardened documentation

[Community Alpha](hardened/f1-review.md) includes opt-in [signed multihop](hardened/authenticated-flood.md). The companion still uses normal channel-text commands. Author verification requires the signed radio profile and an enrolled key.

See the [Hardened project documentation](hardened/readme.md) for the project goals, operator guides, firmware catalog, protocol plans, test evidence, and release notes.

## MeshCore operation and documentation

| Document | What it covers |
| --- | --- |
| [Baseline MeshCore CLI](cli_commands.md) | Shared commands for repeaters, room servers, and sensors, with links to Hardened overrides. |
| [MeshCore FAQ](faq.md) | General setup and routing answers with Hardened-specific differences called out. |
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
