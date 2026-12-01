# Build and release MeshCore firmware

## First Alpha candidate

For the historical [Alpha RC1 release](https://github.com/WarDaddyLT/MeshCore-Hardened/releases/tag/v1.18.0-hardened-alpha-rc1), choose the exact board and role under **Assets** and verify that file using its published `FIRMWARE-SHA256SUMS.txt`.

Build new candidates with **Build release candidate** on `main` using the next [independent Hardened version](docs/release/VERSIONING.md). Use the stable, repeatable [release procedure](docs/release/RELEASE_MANAGEMENT.md) and its [checklist](docs/release/RELEASE_CHECKLIST.md) after testing the exact artifact. The historical RC1 approval applies only to RC1.

The [Alpha release issue](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/29) records the required physical validation. Before creating a GitHub Alpha release, record the firmware Git commit and SHA-256 of both installed repeater images in the local bench configuration, complete the four-device validation, and link the passing evidence from the issue.

First Alpha uses local policy entered and verified on each standalone repeater through the authorized admin CLI. Named subnets, subnet onboarding, automatic policy propagation, and remote applied-policy confirmation are post-Alpha. [Manual policy procedure](docs/hardened/hardened-repeater-cli.md#first-alpha-manual-policy)

First Alpha also requires the authenticated Public pilot on the exact candidate. Record the pilot companion image hashes, two-repeater forwarding evidence, rejection after local revocation, and continued legitimate delivery. The stock ACTOR test and stock Normal compatibility checks remain required. [Pilot acceptance issue](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/92)

Prepare the local bundle from the saved RAK 1W application DFU ZIP and ThinkNode M5 application BIN for the verified candidate.

```sh
python3 scripts/package_alpha_candidate.py \
  --actor-report out/hil/actor.json --commit "$FIRMWARE_COMMIT" \
  --r1-zip /path/to/tested/RAK_3401_repeater.zip \
  --r2-bin /path/to/tested/ThinkNode_M5_Repeater.bin \
  --output out/repeaters/alpha-candidate
```

Use the standalone `--suite actor` report from the isolated bench. The output contains both images, `SHA256SUMS.txt`, and an evidence manifest linking the exact images to the stock test run. Include the separate passing Public pilot report and matching companion and repeater hashes in the First Alpha release evidence. The current local command verifies the stock report. Check all release evidence under MSHCHRD-29 before creating a tag or draft.

## Downloadable development and nightly builds

Open [Build flashable firmware assets](https://github.com/WarDaddyLT/MeshCore-Hardened/actions/workflows/firmware-assets.yml) in GitHub Actions. Every night at 02:23 UTC, the workflow builds `RAK_3401_repeater` and `ThinkNode_M5_Repeater` from the current `main` commit. Use **Run workflow** for other targets or a different version label. Select the **repeater** profile for standard Hardened firmware. Enter one or more space-separated PlatformIO targets to override its default pair. Select **companion-ble**, **companion-usb**, or **room-server** for those firmware roles, and enter the exact target. A blank target uses the RAK 1W example in those profiles. Select **pilot** for the dedicated RAK 1W, ThinkNode M5, Wio e-ink, and Wio OLED pilot images. The pilot is for the isolated bench.

Download the ZIP under **Artifacts** on the successful run, then extract it. The ZIP is a download container. For serial DFU use the board-specific `.zip` inside it. Verify the extracted firmware with `shasum -a 256 -c SHA256SUMS.txt` or `sha256sum -c SHA256SUMS.txt`. The run summary lists the full source commit, profile, and checksums. Artifacts expire after seven days. Save the exact files locally when starting validation so they remain available for the release gate.

The same packager is available locally:

```sh
bash build.sh build-firmware-assets --profile suite --list
bash build.sh build-firmware-assets --profile repeater --version v0.1.0-dev \
  --target RAK_3401_repeater --target ThinkNode_M5_Repeater --output out/board-assets
bash build.sh build-firmware-assets --profile pilot --version v0.1.0-dev \
  --output out/pilot-assets
```

An omitted `--target` in the local command builds every environment in the selected profile. Files include the version and commit abbreviation. GitHub's nightly and manual builds run with read-only repository access and attach files to the Actions run.

## Standard release workflow

Use the [release management procedure](docs/release/RELEASE_MANAGEMENT.md), [version lifecycle](docs/release/VERSIONING.md) and [approval checklist](docs/release/RELEASE_CHECKLIST.md). The `suite` profile builds the standard roles listed in the [firmware catalog](docs/hardened/firmware-catalog.md). Include the isolated pilot when the candidate needs the standard and pilot images built together.

For First Alpha, keep the exact-image physical and native gates in [MSHCHRD-29](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/29). Link the passing evidence in the draft workflow input. The workflow preserves uploaded files through approval and publication.

## Local tooling

To inspect the list locally, install PlatformIO and make `pio` available on PATH.

```sh
bash build.sh build-repeater-firmwares --list
```

To check all repeater builds locally, run the following command. It continues after a failed build, saves one log per target and a `summary.txt` under `out/repeater-check/`, and exits with status 1 if any target fails. Repeat `--target` to check a subset or use `--output` to choose a new log directory.

```sh
bash build.sh check-repeater-firmwares
```

The workflow uses `build-repeater-firmwares` with `--version` and `--target` to package each board. For an individual development package, use `--output` to choose a new output directory.

```sh
bash build.sh build-repeater-firmwares --version v0.1.0-dev \
  --target RAK_3401_repeater --target Heltec_v3_repeater \
  --output out/repeaters/local-check
```

Local outputs default to `out/repeaters/<version>/`. The script finalizes the output directory after every selected target produces its expected files and refuses to overwrite an existing directory. Filenames include the short Git revision and a `-dirty` suffix when the checkout has local changes.

| Platform | Artifacts |
| --- | --- |
| ESP32 | Application BIN and merged BIN |
| nRF52 | UF2 and DFU ZIP |
| Wio WM1110 | UF2 |
| RP2040 and RP2350 | BIN and UF2 |
| STM32 | BIN and HEX |

The merged ESP32 BIN includes the bootloader and partition table for a fresh install. Use the application BIN for a matching existing partition layout.
