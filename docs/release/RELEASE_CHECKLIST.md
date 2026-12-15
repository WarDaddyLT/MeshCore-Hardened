# Release checklist

## Candidate

- [ ] For `v0.1.0-alpha.1`, verify the full suite run and checksums for 430 targets. Record the run URL, separate actual hardware results from waived or pending checks and use the [community field guide](../hardened/f1-review.md).

- [ ] Select the next tag using [Versioning](VERSIONING.md). For `v0.1.0-prealpha.1`, use one suite candidate that contains all three categories and prepare three separate drafts from it.
- [ ] Confirm the build ran on the intended full source SHA and upstream metadata describes the reviewed baseline.
- [ ] Review `ASSET_INVENTORY.json`. Confirm all planned roles and targets produced every expected format, the category and interface match the board, and license notices are present.
- [ ] Verify `SHA256SUMS.txt` and run the applicable host and hardware checks on these exact files.
- [ ] For Alpha and later, supply the reviewable exact-candidate evidence link. Apply the [First Alpha gates](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/RELEASE.md#first-alpha-candidate) where applicable and document any untested hardware or compatibility limits.

## Draft and approval

- [ ] Check the category in the title and tag, review that category’s firmware, and compare the draft source, profile, exact filenames, byte sizes, checksums and evidence with the candidate run.
- [ ] Review generated changes and any protocol, migration, board, flashing or stock-client limitations in the linked evidence.
- [ ] Confirm the draft is a GitHub prerelease for pre-alpha, alpha, beta or RC.
- [ ] Confirm the publication environment requires explicit approval by an owner or maintainer.
- [ ] Approve the publication deployment only after reviewing the draft linked from the workflow.

## After publication

- [ ] Check the Actions summary for the exact tag SHA, correct prerelease flag and publication date.
- [ ] Verify release assets and notes are available, and stable releases alone advance Latest.
- [ ] Record the release URL and validation evidence in the release tracking issue. Use the next lifecycle version for subsequent changes.
