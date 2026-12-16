# Release categories

| Category | Firmware role | Target naming | Workflow profile |
| --- | --- | --- | --- |
| Companion | Client radio for a companion app or host | Existing targets containing the BLE or USB companion role marker | companion-ble, companion-usb |
| Repeater | Mesh node that relays traffic | Existing repeater targets, including their configured variants | repeater |
| Room Server | Standalone room service firmware | Existing room-server targets | room-server |

Prepare three category drafts from one reviewed suite candidate. Both Bluetooth and USB interfaces belong in the Companion release. Each category contains its own inventory, notes, checksums and license notices.

| Title pattern | Tag pattern |
| --- | --- |
| `MeshCore Hardened Companion <version>` | `companion-<version>` |
| `MeshCore Hardened Repeater <version>` | `repeater-<version>` |
| `MeshCore Hardened Room Server <version>` | `room-server-<version>` |

Use the same project version including its leading `v` for this Alpha. The [version helper](VERSIONING.md) checks each category independently. Select the complete `suite` profile. The [catalog](../hardened/firmware-catalog.md) lists standard environments. Diagnostic and pilot targets are outside this release.
