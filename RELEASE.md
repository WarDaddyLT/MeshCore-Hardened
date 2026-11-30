# Build and release MeshCore firmware

## First Alpha candidate

On the published GitHub prerelease, choose the individual firmware file under **Assets** for your exact board and role. Verify that file using `FIRMWARE-SHA256SUMS.txt`. The standard and isolated pilot ZIPs remain available for bulk download. The release workflow's `attach_candidate_files` option can add or resume individual uploads for an existing mutable candidate from its verified ZIPs.

To build the full candidate in GitHub Actions, open [MeshCore firmware suite release](https://github.com/WarDaddyLT/MeshCore-Hardened/actions/workflows/repeater-release.yml), select the source branch, enter `v1.18.0-hardened-alpha-rc1` in `candidate_version`, and leave the release tag blank. The candidate workflow uses the branch's commit at dispatch and requires a matching Markdown file in [release notes](docs/release-notes/). Download the combined firmware, checksums, release notes, and build record from the successful run's **Artifacts** section. The artifact is retained for 30 days. Build the isolated pilot separately from the same source commit using the `pilot` profile below. Preserve the downloaded images for hardware acceptance.

For Alpha RC1, the maintainer approved the existing physical matrix and results as sufficient for prerelease publication. On the default branch, select `publish_candidate` to build the isolated pilot alongside the full standard suite. GitHub Actions verifies both ZIPs and attaches them, the notes, the build record, and checksums before publishing the prerelease. Extract the ZIP for your firmware suite and choose your exact board and role from the catalog. This approval applies only to RC1. [Release evidence and approval](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/29)

The [Alpha release issue](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/29) records the required physical validation. Before creating a GitHub Alpha release, record the firmware Git commit and SHA-256 of both installed repeater images in the local bench configuration, complete the four-device validation, and link the passing evidence from the issue.

First Alpha uses local policy entered and verified on each standalone repeater through the authorized admin CLI. Named subnets, subnet onboarding, automatic policy propagation, and remote applied-policy confirmation are post-Alpha. [Manual policy procedure](docs/hardened-repeater-cli.md#first-alpha-manual-policy)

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
bash build.sh build-firmware-assets --profile repeater --version v1.18.0-hardened-dev \
  --target RAK_3401_repeater --target ThinkNode_M5_Repeater --output out/board-assets
bash build.sh build-firmware-assets --profile pilot --version v1.18.0-hardened-dev \
  --output out/pilot-assets
```

An omitted `--target` in the local command builds every environment in the selected profile. Files include the version and commit abbreviation. GitHub's nightly and manual builds run with read-only repository access and attach files to the Actions run.

## Publish the verified Alpha assets

Complete the physical and native gates in [MSHCHRD-29](https://github.com/WarDaddyLT/MeshCore-Hardened/issues/29) before creating an Alpha tag or draft. Download the exact files whose hashes appear in the acceptance reports. Use the distinct Alpha tag `alpha-vX.Y.Z` so the standard full-matrix workflow does not rebuild them. Upload the verified binaries, their checksums, applicable notices, and release notes to the draft under that tag. Keep standard repeater and lab pilot files identifiable by their environment names. If publishing a selection from a larger package, generate `SHA256SUMS.txt` for that selection and verify each selected digest against the tested evidence first.

## Full-suite GitHub release

After release acceptance and authorization, use a tag such as `firmware-v1.18.0-hardened` to build the full standard suite. For an existing tag, run **MeshCore firmware suite release** from the Actions tab and enter the tag. The legacy `repeater-vX.Y.Z-hardened` tag remains available for a repeater-only bundle.

The full suite currently covers **430 configured targets** across repeater, Bluetooth companion, USB companion, and room-server firmware. The workflow uses the exact PlatformIO environments listed in the [firmware catalog](docs/firmware-catalog.md). It groups targets into batches to fit GitHub's job matrix. After every job completes, it verifies each target's artifact checksums and uploads the combined files with `SHA256SUMS.txt` to the draft for review. The pilot uses a separate build profile and its own validation evidence.

The published catalog describes which firmware can be built for each board and role. Review the physical test report for the devices and combinations exercised on hardware. The First Alpha exact-image acceptance gate still applies before creating an Alpha tag or draft. [Physical evidence](docs/alpha-test-report.md)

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
bash build.sh build-repeater-firmwares --version v1.18.0-hardened \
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
