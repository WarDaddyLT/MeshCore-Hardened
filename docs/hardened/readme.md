# Hardened project documentation

Start with the project goals and repeater CLI. The Alpha test report records the hardware evidence and remaining validation.

*Choose a reading path based on the work you need to do.*

```mermaid
flowchart TD
  accTitle: Choose a reading path based on the work you need to do
  S{"What are you working on?"} --> O["Operating a node<br/>Catalog, operator guide, and CLI"]
  S --> D["Understanding the design<br/>Goals, provenance, and implementation"]
  S --> P["Reviewing pilot authentication<br/>Trust, enrollment, and wire layout"]
  S --> T["Checking release readiness<br/>Matrix, evidence, and notes"]
```

## Project and validation

| Document | What it covers |
| --- | --- |
| [Project goals](project-goals.md) | Threats, forwarding modes, probation, and the outcomes that guide development. |
| [Differences from stock MeshCore](meshcore-differences.md) | Inherited SaveMeshcore features, Hardened additions, and changes to on-air and companion messaging. |
| [Community Alpha](f1-review.md) | Image selection, upgrades, test coverage and field reports. |
| [Physical LoRa test matrix](physical-test-matrix.md) | Four-device roles, cases C1–C8 and R1–R8, expected outcomes, and evidence requirements. |
| [Alpha test report](alpha-test-report.md) | Completed and interrupted bench runs, image hashes, host test results, and remaining acceptance cases. |
| [Source baseline](source-baseline.md) | Pinned SaveMeshcore revision, archive hash, provenance, and import boundaries. |

## Repeater operation

| Document | What it covers |
| --- | --- |
| [Operator guide](operator-guide.md) | Repeater, Bluetooth and USB client, and room setup. Examples for every Hardened feature, with readback and recovery. |
| [Firmware catalog](firmware-catalog.md) | Every configured standard target, grouped by repeater, Bluetooth companion, USB companion, and room server. |
| [Authenticated multi-hop channel text](authenticated-flood.md) | Provision OLED Wios and repeaters, switch modes, revoke membership and recover over USB. See the [field guide](f1-review.md). |
| [Hardened repeater CLI](hardened-repeater-cli.md) | Administrator enrollment, local rules, mode changes, quotas, notices, and optional services. |
| [Repeater filters and enforced settings](repeater_filter_cli.md) | SaveMeshcore filter defaults, packet selection, and repeater-specific safety limits. |

## Authenticated Public pilot

| Document | What it covers |
| --- | --- |
| [Signed channel text](authenticated-flood.md) | Author and relay verification, enrollment and recovery. |
| [Enrollment and replay](authenticated-public-enrollment.md) | Temporary pilot enrollment, current freshness behavior, and the proposed durable replay design. |
| [Wire format](authenticated-public-wire-format.md) | Frame layout, byte budget, author proof, and the directed peer-session format. |

## Release notes

- [Release management](../release/README.md) covers independent versioning, asset integrity, and approval.
- [Alpha RC1](release-notes/1.18.0-hardened-alpha-rc1.md) covers the changes, installation, compatibility, and validation for the prerelease.

[Back to the documentation index](../readme.md)
