<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/$repo/$branding_commit/docs/MeshCore_Hardened_Brand_Kit/branding/color/C2_color_dark_background_lockup_720w.png">
  <img src="https://raw.githubusercontent.com/$repo/$branding_commit/docs/MeshCore_Hardened_Brand_Kit/branding/color/C2_color_lockup_720w.png" alt="MeshCore Hardened" width="420">
</picture>

## Release details

| Field | Value |
| --- | --- |
| Project version | `$version` |
| Firmware category | $category |
| GitHub tag | `$tag` |
| Release maturity | $maturity |
| Upstream MeshCore version | `$upstream` |
| Imported SaveMeshcore commit | `$baseline` |
| Source commit | [`$commit`](https://github.com/$repo/commit/$commit) |
| Release date | [GitHub publication date](https://github.com/$repo/releases/tag/$tag) |
| Draft prepared (UTC) | $prepared_date |
| Build provenance | [Actions candidate $run_id](https://github.com/$repo/actions/runs/$run_id) |

## Summary of changes and fixed issues

Fixed issues appear under **Fixed issues** when merged pull requests carry the `bug` label. The linked changes identify which fixes are recorded for this release.

$changes

## Signed multihop

Standard builds include opt-in [signed channel text](https://github.com/$repo/blob/$commit/docs/hardened/authenticated-flood.md). Check the [field guide](https://github.com/$repo/blob/$commit/docs/hardened/f1-review.md) before upgrading. Keep existing data volumes and record the original public identity. Compilation and package verification do not establish radio or Android compatibility.

## Known issues

$known_issues

## Validation status

$validation

## Artifact inventory

$inventory

See `ASSET_INVENTORY.json` for the reviewed filename, exact hardware and build target, category, interface, format, version, full commit, size, SHA-256 and validation status of each firmware asset. Use `SHA256SUMS.txt` to verify downloads.

## Compatibility warnings

Select the exact hardware, firmware category, interface and flash format. Check the candidate validation report for tested combinations and the [firmware catalog]($catalog) for flashing requirements and pilot limitations. Build coverage and checksum verification alone establish asset integrity and provenance. Use the linked report for hardware coverage.
