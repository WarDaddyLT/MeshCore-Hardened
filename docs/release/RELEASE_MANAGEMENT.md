# Release management

## One-time repository configuration

A repository administrator completes these steps before the first publication.

1. In **Settings → General → Releases**, enable [release immutability](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/establish-provenance-and-integrity/prevent-release-changes). This applies to future releases. Existing tags and releases remain historical.
2. In **Settings → Environments**, create [`release-publication`](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments). Add authorized release maintainers as required reviewers. Disable administrator bypass and restrict deployments to the `main` branch. Enable **Prevent self-review** when a second authorized reviewer is available. If the owner is the only reviewer, that owner can dispatch and then explicitly approve in a separate action.
3. Add `RELEASE_SETTINGS_TOKEN` as a secret in that environment. Use a fine-grained token restricted to this repository with **Administration: Read** and the default metadata permission. The token checks the immutable-release setting after approval. GitHub’s per-run token performs release and tag operations. Rotate the settings token when it expires, and keep it out of repository files.
4. Protect `main` and require review for release workflow and helper changes. Where available, apply tag protections to the managed release tags to restrict updates and deletion. Keep tag creation available to the approved publication job.

The workflows run from `main`. Publication checks that required reviewers are configured. The protected job checks release immutability before creating a tag. Reviewers enforce the [release checklist](RELEASE_CHECKLIST.md).

## Routine release administration

1. Open **Actions → Build release candidate → Run workflow** on `main`. Enter the [next version](VERSIONING.md), profile and optional targets. An omitted target list builds the selected profile. Choose `suite` for standard repeater, Bluetooth companion, USB companion and room-server targets. Use `pilot` for isolated test firmware alone or `suite-with-pilot` to build both sets from one source commit. Start on the exact commit you intend to release. Copy the run ID from the URL or summary.
2. Download the candidate artifact from the successful run. Verify its checksums and test those files. For Alpha and later, link a report identifying the exact source SHA and tested image hashes, including applicable hardware or stock-client compatibility limits. Follow the [First Alpha validation gates](../../RELEASE.md#first-alpha-candidate) when applicable. Retain the report for the reviewer.
3. Open **Actions → Prepare release draft → Run workflow** on `main`. Enter the matching version, candidate run ID and validation link. Alpha and later require an HTTPS evidence URL. The workflow checks the lifecycle, rejects existing tags and drafts, validates the archive and files, and creates a draft at the full build SHA. GitHub-generated change notes are combined with standard provenance and validation notes. Copy the draft ID and review URL from its summary.
4. Open **Actions → Publish approved release → Run workflow** on `main`. Enter the version and draft ID. Use the default unchecked tag-recovery option for a routine release. The inspection job verifies the draft’s identity, checksums and notes and records a digest of its contents.
5. An authorized owner or maintainer opens the draft, checks the [checklist](RELEASE_CHECKLIST.md), then approves the environment deployment. The publication job requires a recorded approval for the environment and rechecks the approved draft and the repository’s immutable-release setting. It creates the tag at the approved SHA, publishes the draft and verifies the tag, maturity and GitHub immutability in the run summary.

The build has read-only access. Draft preparation and publication share a concurrency group, including time spent waiting for approval. Standard, legacy and nightly jobs have no path to publish a release. Use the Actions summaries as the administrative record.

## Immutability

Keep published title, maturity, notes, files and tags unchanged. Publish a new version for corrections. GitHub locks the assets and associated tag on an immutable release and generates a release attestation. GitHub still permits authorized editors to change some descriptive fields. The workflow never does that. The checksummed `RELEASE_NOTES.md` preserves the approved notes with the assets. [GitHub release behavior](https://docs.github.com/en/repositories/releasing-projects-on-github/managing-releases-in-a-repository)

## Failure handling

| Failure | Recovery |
| --- | --- |
| Compile or candidate packaging failed | Review the failed batch log. Rerun or dispatch a fresh candidate and test the resulting attempt. Draft preparation only accepts the successful run’s final attempt. |
| Candidate artifact expired or failed integrity verification | Build a new candidate and validate the replacement bytes. Run artifacts expire under the repository’s Actions retention policy. Drafts retain their uploaded assets. |
| A draft already exists or upload stopped halfway | Check its ID and ensure it is still a draft with no tag. Delete only the incomplete, unpublished draft through the Releases UI, then rerun preparation. If the draft is complete, use it for approval. |
| Candidate changed after approval was requested | Cancel the waiting run and recheck the draft against the evidence before requesting approval again. |
| Publication stopped after creating the tag | Confirm the release is still a draft and the failed run created the tag at the approved source SHA. Dispatch publication again for the same draft with **Recover only an interrupted publication that already created its tag** enabled. Review is required again. The recovery path verifies and uses the existing tag without modifying it. |
| A publish call timed out and the release status is uncertain | Inspect the actual release and tag first. If it is published, verify its immutability and digest, and leave it in place. |
| Settings token or immutable-release check failed | Verify the setting, fine-grained repository access and secret expiration. Rerun publication with a fresh review after repairing the setup. |
| GitHub returns 403 or 404 during tag creation or release mutation | Check token permissions, branch and tag protection, and whether workflow files differ between the source SHA and the default branch. GitHub can require workflow write permission for such a target. Use an eligible, reviewed candidate and revalidate its bytes if it must be rebuilt. |

If a tag exists at a different commit, stop and investigate. The workflows leave existing tags and published releases in place.
