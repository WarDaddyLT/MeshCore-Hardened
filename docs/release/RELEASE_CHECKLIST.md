# Release checklist

## Candidate

- [ ] Review the [security model](../hardened/project-goals.md), versioned protocol and [validation evidence](../hardened/physical-test-matrix.md). Separate hardware, simulation and compile-only coverage. Identify migration and recovery limits.

- [ ] Confirm the [next version](VERSIONING.md) for each category. The first is `v0.1.0-alpha.1`. Prepare all three category drafts from one verified suite candidate.
- [ ] Confirm the build ran on the intended full source SHA and upstream metadata describes the reviewed baseline.
- [ ] Review `ASSET_INVENTORY.json`. Confirm all planned roles and targets produced every expected format, the category and interface match the board, and license notices are present.
- [ ] Verify `SHA256SUMS.txt` and run the applicable host and hardware checks on these exact files.
- [ ] For Alpha and later, supply the reviewable exact-candidate evidence link. Apply the [hop-by-hop Alpha gates](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/RELEASE.md#hop-by-hop-alpha) where applicable and document any untested hardware or compatibility limits.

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
