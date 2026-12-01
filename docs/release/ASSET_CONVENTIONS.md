# Asset conventions

Use the exact PlatformIO environment, including its board spelling, firmware role, connection variant and case. A managed release contains the selected role profiles under one independent version. Use the [firmware catalog](../hardened/firmware-catalog.md) to choose supported targets.

```text
<PlatformIO-environment>-<release-tag>-<short-Hardened-source-SHA>.<ext>
<PlatformIO-environment>-<release-tag>-<short-Hardened-source-SHA>-merged.bin
```

| Reference release | Convention retained |
| --- | --- |
| [MeshCore Companion v1.18.0](https://github.com/meshcore-dev/MeshCore/releases/tag/companion-v1.18.0) | Separate Bluetooth and USB companions. Example `Ebyte_EoRa-S3_companion_radio_ble-v1.18.0-81dbae5.bin`. |
| [MeshCore Repeater v1.18.0](https://github.com/meshcore-dev/MeshCore/releases/tag/repeater-v1.18.0) | Exact repeater environment, with app and merged images where supported. Example `Ebyte_EoRa-S3_Repeater-v1.18.0-81dbae5-merged.bin`. |
| [MeshCore Room Server v1.18.0](https://github.com/meshcore-dev/MeshCore/releases/tag/room-server-v1.18.0) | Distinct room-server role. Example `Ebyte_EoRa-S3_room_server-v1.18.0-81dbae5.bin`. |
| [MeshCore Hardened RC1](https://github.com/WarDaddyLT/MeshCore-Hardened/releases/tag/v1.18.0-hardened-alpha-rc1) | One Hardened release with role names in individual assets, separate checksums, and a short Hardened commit in every firmware filename. |

For example, the new naming yields `ThinkNode_M5_Repeater-v0.1.0-prealpha.1-abcdef0.bin`, `ThinkNode_M5_Repeater-v0.1.0-prealpha.1-abcdef0-merged.bin`, and `RAK_3401_repeater-v0.1.0-prealpha.1-abcdef0.zip`.

| Artifact | Meaning |
| --- | --- |
| ESP32 `.bin` | Application image for a matching existing partition layout |
| ESP32 `-merged.bin` | Initial flash image that includes bootloader and partition table |
| nRF52 `.zip` | Board-specific serial DFU package where available |
| `.uf2` | Board-specific UF2 bootloader image |
| `.bin`, `.hex` on other platforms | Use the format specified by the board’s flashing instructions |
| Actions candidate ZIP | Download container for the release assets |
| `pilot` profile | Isolated test firmware with its own PlatformIO target and compatibility limits |

The [build guide](../../RELEASE.md) gives hardware-specific packaging details. Build coverage and hardware validation are recorded separately. Keep the compatibility information and limitations in the reviewed evidence and the release notes.

Each release includes `LICENSE.txt`, `LICENSE-ed25519.txt`, `SHA256SUMS.txt`, `release-manifest.json` and `RELEASE_NOTES.md`. The checksum manifest lists every uploaded file except itself. The JSON manifest records the full Hardened source commit, upstream metadata, profile, target list, exact Actions run and attempt, archive digest and validation URL. GitHub’s built-in Source code downloads are generated from the tag and sit outside the uploaded-asset checksum list.

To verify a complete set in a clean directory, run `sha256sum -c SHA256SUMS.txt` on Linux or `shasum -a 256 -c SHA256SUMS.txt` on macOS. For partial downloads, compare the selected file’s SHA-256 with its exact filename entry. Use [GitHub release verification](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/secure-your-dependencies/verify-release-integrity) to verify GitHub’s immutable release and its attestation.
