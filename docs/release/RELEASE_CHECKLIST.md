# Release checklist

## Candidate

- [ ] Select the next tag using [Versioning](VERSIONING.md).
- [ ] Confirm the build ran on the intended full source SHA and upstream metadata describes the reviewed baseline.
- [ ] Confirm all planned roles and targets produced their platform-specific formats and applicable license notices.
- [ ] Verify `SHA256SUMS.txt` and run the applicable host and hardware checks on these exact files.
- [ ] For Alpha and later, supply the reviewable exact-candidate evidence link. Apply the [First Alpha gates](../../RELEASE.md#first-alpha-candidate) where applicable and document any untested hardware or compatibility limits.

## Draft and approval

- [ ] Review the draft source, profile, target list, checksums and evidence against the candidate run.
- [ ] Review generated changes and any protocol, migration, board, flashing or stock-client limitations in the linked evidence.
- [ ] Confirm the draft is a GitHub prerelease for pre-alpha, alpha, beta or RC.
- [ ] Confirm immutable releases are enabled and the publication environment requires explicit approval by an owner or maintainer.
- [ ] Approve the publication deployment only after reviewing the draft linked from the workflow.

## After publication

- [ ] Check the Actions summary for the exact tag SHA, correct prerelease flag and `immutable: true`.
- [ ] Verify release assets and notes are available, and stable releases alone advance Latest.
- [ ] Record the release URL and validation evidence in the release tracking issue. Use the next lifecycle version for subsequent changes.
