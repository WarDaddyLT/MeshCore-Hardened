# MeshCore Hardened

MeshCore Hardened is repeater firmware for LoRa MeshCore networks. It gives operators control over what their repeaters forward so spam, floods, and misconfigured devices are less likely to disrupt legitimate traffic. Stock MeshCore companions and apps use ordinary messaging in **Normal** mode.

## What it adds

| Feature | What it does |
| --- | --- |
| **SaveMeshcore filters and safety limits** | Filter already-hopped 1-byte floods, data packets, and stock Public traffic. Enforce safer settings for path hashes, loop detection, acknowledgements, and advert intervals. |
| **Local forwarding controls** | Allow, drop, or rate-limit packet types and categories. Apply separate traffic budgets and inspect what the repeater dropped. |
| **Client and repeater rules** | Store allow and deny rules by full public key for traffic the repeater can authenticate. Legacy group traffic uses packet or channel controls because it carries no verifiable sender key. |
| **Three operating modes** | Normal preserves compatible stock traffic. Protected drops unattributable transit and applies a 72-hour ramp to eligible verified devices. Locked requires explicit approval for verified transit. Denies apply in every mode. |
| **Administration and notice options** | Manage rules over USB or the authorized MeshCore CLI. Optionally send private notices for verified direct neighbours. A read-only admin room is experimental. |

First Alpha uses local policy on each repeater. Dedicated lab builds test authenticated group text across managed repeaters. Named subnets and automatic policy synchronization are post-Alpha work. See the [documentation](docs/readme.md) and [test report](docs/alpha-test-report.md) for current limits and validation.

## Get started

1. Find the exact board target. The RAK 1W uses `RAK_3401_repeater`. The ThinkNode M5 uses `ThinkNode_M5_Repeater`.
2. Download the matching file from [Releases](https://github.com/WarDaddyLT/MeshCore-Hardened/releases), or use [Build flashable firmware assets](https://github.com/WarDaddyLT/MeshCore-Hardened/actions/workflows/firmware-assets.yml) for nightly or on-demand development builds. Verify the file with the supplied `SHA256SUMS.txt`.
3. Back up the board’s settings and use its application update procedure. Use the matching UF2 or serial DFU ZIP for supported nRF52 bootloaders. On ESP32, use the application BIN for a compatible installed layout or the merged BIN for an initial install. [Asset formats and build instructions](RELEASE.md)
4. Connect over USB at **115200 baud**. Run `ver`, `get radio`, `filter`, and `rules status`. Match the network’s radio settings and start in Normal. Follow the [repeater CLI guide](docs/hardened-repeater-cli.md#first-alpha-manual-policy) to configure and verify local policy.

Based on a [pinned SaveMeshcore snapshot](docs/source-baseline.md). Distributed under the [MIT license](license.txt), with separate notices for bundled components. Developed with AI assistance under author supervision.
