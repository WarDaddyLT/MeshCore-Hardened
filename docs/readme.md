# MeshCore Hardened documentation

Start with the project goals and the repeater CLI. Use the Alpha test report to see which behaviors were verified on hardware and which still need exact-image validation.

## Project and validation

| Document | What it covers |
| --- | --- |
| [Project goals](project-goals.md) | Threats, forwarding modes, probation, and the outcomes that guide development. |
| [Differences from stock MeshCore](meshcore-differences.md) | Inherited SaveMeshcore features, Hardened additions, and changes to on-air and companion messaging. |
| [Implementation plan](implementation-plan.md) | First Alpha scope, feature progress, outstanding validation, and post-Alpha work. |
| [Physical LoRa test matrix](physical-test-matrix.md) | Four-device roles, cases C1–C8 and R1–R8, expected outcomes, and evidence requirements. |
| [Alpha test report](alpha-test-report.md) | Completed and interrupted bench runs, image hashes, host test results, and remaining acceptance cases. |
| [Source baseline](source-baseline.md) | Pinned SaveMeshcore revision, archive hash, provenance, and import boundaries. |
| [Build the docs locally](docs.md) | MkDocs setup, local preview, and strict link validation. |

## Repeater operation

| Document | What it covers |
| --- | --- |
| [Operator guide](operator-guide.md) | Repeater, Bluetooth and USB client, and room setup. Examples for every Hardened feature, with readback and recovery. |
| [Firmware catalog](firmware-catalog.md) | Every configured standard target, grouped by repeater, Bluetooth companion, USB companion, and room server. |
| [Hardened repeater CLI](hardened-repeater-cli.md) | Administrator enrollment, local rules, mode changes, quotas, notices, and optional services. |
| [Repeater filters and enforced settings](repeater_filter_cli.md) | SaveMeshcore filter defaults, packet selection, and repeater-specific safety limits. |
| [Baseline MeshCore CLI](cli_commands.md) | Shared commands for repeaters, room servers, and sensors, with links to Hardened overrides. |
| [MeshCore FAQ](faq.md) | General setup and routing answers with Hardened-specific differences called out. |
| [Radio presets](radio_presets.md) | Upstream app preset format and the relationship between presets and configured bench parameters. |
| [nRF52 power management](nrf52_power_management.md) | Board-specific low-voltage protection, wake sources, and shutdown diagnostics. |

## Authenticated Public pilot

| Document | What it covers |
| --- | --- |
| [Authenticated messaging plan](authenticated-messaging-plan.md) | Trust boundaries, current pilot coverage, release criteria, and future protocol work. |
| [Enrollment and replay](authenticated-public-enrollment.md) | Temporary pilot enrollment, current freshness behavior, and the proposed durable replay design. |
| [Wire format](authenticated-public-wire-format.md) | Frame layout, byte budget, author proof, and the directed peer-session format. |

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
