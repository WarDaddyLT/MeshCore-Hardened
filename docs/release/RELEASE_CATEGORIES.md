# Release categories

| Category | Firmware role | Target naming | Workflow profile |
| --- | --- | --- | --- |
| Companion | Client radio for a companion app or host | Existing targets containing the BLE or USB companion role marker | companion-ble, companion-usb |
| Repeater | Mesh node that relays traffic | Existing repeater targets, including their configured variants | repeater |
| Room Server | Standalone room service firmware | Existing room-server targets | room-server |

For the first project version, prepare three separate GitHub releases from the same reviewed suite candidate.

| Release title | GitHub tag |
| --- | --- |
| MeshCore Hardened Companion v0.1.0-prealpha.1 | companion-v0.1.0-prealpha.1 |
| MeshCore Hardened Repeater v0.1.0-prealpha.1 | repeater-v0.1.0-prealpha.1 |
| MeshCore Hardened Room Server v0.1.0-prealpha.1 | room-server-v0.1.0-prealpha.1 |

Each release carries its own category's firmware, inventory, notes, checksums and license notices. Both Bluetooth and USB interfaces belong in the Companion release. Hardware families and flash formats have separate inventory fields. Each category advances through the [version lifecycle](VERSIONING.md) independently.

The suite profiles select combinations of standard targets. The Public pilot is an isolated compatibility profile with separately identified Companion and Repeater targets. The exact pilot combinations and stock compatibility limits are described in the [firmware catalog](../hardened/firmware-catalog.md).

## Upstream comparison

| MeshCore v1.18.0 reference | Uploaded firmware assets | Generated source archives |
| --- | ---: | ---: |
| Companion | 339 | 2 |
| Repeater | 193 | 2 |
| Room Server | 165 | 2 |
| Total | 697 | 6 |

The upstream releases organize firmware in separate role releases. The historical Hardened RC1 groups firmware under one Hardened release and distinguishes roles and formats in filenames. Managed releases follow the upstream category split and use independent Hardened version numbers. Coverage depends on the reviewed Hardened build targets. The upstream counts document the reference inventory.
