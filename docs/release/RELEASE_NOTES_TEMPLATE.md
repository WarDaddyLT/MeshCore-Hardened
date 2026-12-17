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

Compare the [security model](https://github.com/$repo/blob/$commit/docs/hardened/project-goals.md) with the validation status below. Check the [operator guide](https://github.com/$repo/blob/$commit/docs/hardened/operator-guide.md) for supported modes and recovery. Preserve the existing identity and data volumes. A successful build alone cannot establish authenticated forwarding or hardware compatibility.

**Alpha operating limits.** Match operating profiles throughout the route and synchronize UTC. Signed messages can lead each receiver’s clock by up to five seconds. Older builds reject any lead. Signed channel messages require a repeater. Pre-enrolled administrators can use [signed login and clock recovery](https://github.com/$repo/blob/$commit/docs/hardened/mode-setup.md#signed-multi-hop-recovery). Two-relay recovery passed in simulation. Physical multi-hop recovery and mobile app support are unverified. Keep USB access for other administration. Mixed-mode support and independent protocol review are [deferred](https://github.com/$repo/blob/$commit/docs/hardened/alpha-backlog.md).

## Known issues

$known_issues

## Validation status

$validation

## Artifact inventory

$inventory

See `ASSET_INVENTORY.json` for the reviewed filename, exact hardware and build target, category, interface, format, version, full commit, size, SHA-256 and validation status of each firmware asset. Use `SHA256SUMS.txt` to verify downloads.

## Compatibility warnings

Select the exact hardware, firmware category, interface and flash format. Check the candidate validation report for tested combinations and the [firmware catalog](https://github.com/$repo/blob/$commit/docs/hardened/firmware-catalog.md) for target names. Match each downloaded file against the checksum manifest. Check the [installation guide](https://github.com/$repo/blob/$commit/docs/hardened/mode-setup.md) before changing an existing profile.
