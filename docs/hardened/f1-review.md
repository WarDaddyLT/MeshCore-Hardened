# Community Alpha field guide

**v0.1.0-alpha.1** targets community testing. The standard suite includes signed multihop channel text on 96 Bluetooth companions, 90 USB companions, 155 repeaters and 89 room servers. It starts off. The separate directed Public pilot and bench diagnostics are outside this release.

## Choose and install an image

1. Match the exact board, display, radio variant and role in the [catalog](firmware-catalog.md). For the OLED Wio Tracker L1 Pro with Bluetooth, use `WioTrackerL1_companion_radio_ble`. The e-ink and 1 W targets are separate.
2. Check the downloaded file against the category’s `SHA256SUMS.txt`. On macOS use `shasum -a 256 filename`. Record the current version, public identity, settings and a working recovery image before updating.
3. For an existing compatible Wio bootloader, enter UF2 mode with a double reset, copy only the matching UF2 to its boot volume and let it restart. The application DFU ZIP is an alternative for serial update tools. Keep both data volumes intact. Other platforms have [different formats](../release/ASSET_CONVENTIONS.md).
4. Look for the Hardened shield and wordmark on the OLED. Small displays use text. Headless boards have no splash. Confirm identity, ordinary channel delivery and admin access before enabling [signed multihop](authenticated-flood.md). Change default administration credentials before connecting to a network.

## Evidence and limits

| Check | Coverage |
| --- | --- |
| Standard release | GitHub must compile and package the entire suite from one source revision. Check the candidate run, inventory and hashes for the actual result. |
| Host validation | Native tests cover signatures, reassembly, replay, policy, storage faults and routing. The compact STM32 signer is compared with the full table and an RFC 8032 vector. |
| Earlier three-Wio diagnostics | Three private-region RF rotations demonstrated authorized delivery through a relay. USB probes checked rejection, revocation, persistence and replay. Diagnostic firmware used different images and a lab storage adapter. |
| RAK3401, SenseCAP Solar and official Android | Physical and app checks waived for this Alpha. Compatibility remains unverified. |
| Remaining hardware | Community field testing pending. There is no exact-image four-device result or fleet deployment approval. Battery cost, flash wear, sustained load and rollback require field measurements. |

## Report a field result

Use a private test channel and isolated region. Record board, display, firmware filename and SHA-256, app and OS versions, mode, hop count, before/after `auth stats` and independent relay TX evidence. Compare ordinary delivery, signed delivery, removal of an enrolled key and reboot persistence. Include expected and actual outcomes and recovery steps. The [test worksheet](f1-bench.csv) is blank by design.

Remove secrets, locations and private messages before filing a [field report](https://github.com/WarDaddyLT/MeshCore-Hardened/issues). Report security concerns privately through the repository Security tab. Stop on storage hold or identity change. Preserve the volumes and follow the [recovery procedure](authenticated-flood.md#operate-revoke-and-recover).
