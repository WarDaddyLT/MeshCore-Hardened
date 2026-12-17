# Build and release MeshCore Hardened

## Hop-by-hop Alpha

The [Alpha](docs/hardened/project-goals.md) includes hop-by-hop trust in standard builds. The [first version](docs/release/VERSIONING.md) for all three categories is `v0.1.0-alpha.1`.

Build **suite** from one reviewed commit with **Targets** empty. Verify the full inventory, hashes and feature coverage. Use the same run for all three category drafts. Keep the GitHub prerelease flag, review of generated files and existing [publication approvals](docs/release/RELEASE_MANAGEMENT.md).

### Alpha acceptance and open work

- **Standard builds.** The shared PlatformIO script includes local trust in standard images. Normal remains selectable and upgrading does not enroll anyone. Verify the full suite on the candidate commit. The [bench report](docs/hardened/five-device-test-report.md) distinguishes configuration coverage from binaries checked locally.
- **Supported use.** Match profiles end to end, synchronize UTC, and use at least one repeater for signed channel messages. Signed messages can lead each receiver’s clock by up to five seconds. Older builds reject any lead. Include these warnings, the [setup guide](docs/hardened/mode-setup.md) and recovery instructions in every draft.
- **Alpha evidence.** The owner accepts the wired application bench for functional coverage. No additional RF run is required for this Alpha. Record actual RF, physical OLED controls and other untested targets separately. The [OLED previews](docs/hardened/_assets/hop-oled.png) are host renders. Physical controls and panel validation remain open. The [clock recovery evidence](docs/hardened/five-device-test-report.md#signed-multi-hop-clock-recovery--17-december-2026) separates simulated multi-hop recovery from the single-device request check.
- **Deferred work.** [Backlog](docs/hardened/alpha-backlog.md) covers general remote CLI forwarding beyond signed login and clock recovery, mixed profiles, independent protocol review and field validation. Avoid claims of independently reviewed security or verified RF performance.
- **Publication requirements.** Verify a full candidate and its checksums, attach representative evidence and limitations, and obtain approval. No previous release or hardware waiver establishes acceptance of these binaries.

### Local OLED test package

```sh
bash build.sh build-firmware-assets --profile companion-ble --version v0.1.0-dev \
  --target WioTrackerL1_companion_radio_ble --output out/alpha-oled
```

Use a clean source revision for reproducible attribution. Check [mode setup and rollback](docs/hardened/mode-setup.md) before upgrading an existing deployment.

## Downloadable development and nightly builds

Open [Build flashable firmware assets](https://github.com/WarDaddyLT/MeshCore-Hardened/actions/workflows/firmware-assets.yml) in GitHub Actions. Every night at 02:23 UTC, the workflow builds `RAK_3401_repeater` and `ThinkNode_M5_Repeater` from the current `main` commit. Use **Run workflow** for other targets or a different version label. Select the **repeater** profile for standard Hardened firmware. Enter one or more space-separated PlatformIO targets to override its default pair. Select **companion-ble**, **companion-usb**, or **room-server** for those firmware roles, and enter the exact target. A blank target uses the RAK 1W example in those profiles.

Download the ZIP under **Artifacts** on the successful run, then extract it. The ZIP is a download container. For serial DFU use the board-specific `.zip` inside it. Verify the extracted firmware with `shasum -a 256 -c SHA256SUMS.txt` or `sha256sum -c SHA256SUMS.txt`. The run summary lists the full source commit, profile, and checksums. Artifacts expire after seven days. Save the exact files locally when starting validation so they remain available for the release gate.

The same packager is available locally:

```sh
bash build.sh build-firmware-assets --profile suite --list
bash build.sh build-firmware-assets --profile repeater --version v0.1.0-dev \
  --target RAK_3401_repeater --target ThinkNode_M5_Repeater --output out/board-assets
```

An omitted `--target` in the local command builds every environment in the selected profile. Files include the version and commit abbreviation. GitHub's nightly and manual builds run with read-only repository access and attach files to the Actions run.

## Standard release workflow

Use the [release management procedure](docs/release/RELEASE_MANAGEMENT.md), [version lifecycle](docs/release/VERSIONING.md) and [approval checklist](docs/release/RELEASE_CHECKLIST.md). The `suite` profile builds the standard roles listed in the [firmware catalog](docs/hardened/firmware-catalog.md). Keep diagnostic and pilot images outside the Alpha suite.

## Local tooling

Install PlatformIO and ensure `pio` is on PATH. The release workflow and local packager use the same `build-firmware-assets` command. Use `--profile suite` to include all four interfaces and roles. Use `--check` for compilation logs without packages.

```sh
bash build.sh build-firmware-assets --profile suite --list
bash build.sh build-firmware-assets --profile repeater --check --target RAK_3401_repeater
```

The check continues after a failed target, writes a log per target and a summary, and returns a nonzero status on failure. Packaging requires a new output directory. It verifies the authentication and clock handlers in standard images and the splash bitmap in Wio L1 OLED companions. A `-dirty` filename indicates a modified checkout. Use a reviewed clean commit for release files.

| Platform | Artifacts |
| --- | --- |
| ESP32 | Application BIN and merged BIN |
| nRF52 | UF2 and DFU ZIP |
| Wio WM1110 | UF2 |
| RP2040 and RP2350 | BIN and UF2 |
| STM32 | BIN and HEX |

The merged ESP32 BIN includes the bootloader and partition table for a fresh install. Use the application BIN for a matching existing partition layout.
