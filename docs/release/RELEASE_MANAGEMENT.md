# Release management

## One-time repository configuration

A repository administrator completes these steps before the first publication.

1. In **Settings → Environments**, create [`release-publication`](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments). Add authorized release maintainers as required reviewers. Disable administrator bypass and restrict deployments to the `main` branch. Enable **Prevent self-review** when a second authorized reviewer is available. If the owner is the only reviewer, that owner can dispatch and then explicitly approve in a separate action.
2. Protect `main` and require review for release workflow and helper changes. Where available, apply tag protections to the managed release tags to restrict updates and deletion. Keep tag creation available to the approved publication job.

The workflows run from `main`. Publication checks that required reviewers are configured. Reviewers enforce the [release checklist](RELEASE_CHECKLIST.md).

## Community Alpha

For `v0.1.0-alpha.1`, select **suite**, leave **Targets** empty and use the successful candidate run URL as evidence. Verify all 430 builds, inventory and hashes. Use that single run for Companion, Repeater and Room Server. Include the [field guide](../hardened/f1-review.md) and disclose untested hardware. The [Alpha exception](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/RELEASE.md#first-alpha-candidate) applies only to this version. Publication requires independent review of the generated files and the existing environment approval.

## Routine release administration

1. Open **Actions → Build release candidate → Run workflow** on `main`. Enter the [next version](VERSIONING.md), profile and optional targets. An omitted target list builds the selected profile. Choose `suite` for standard repeater, Bluetooth companion, USB companion and room-server targets. Use `pilot` for isolated test firmware alone or `suite-with-pilot` to build both sets from one source commit. For the first version, use the default `suite` profile to build Companion, Repeater and Room Server from one source commit. Start on the exact commit you intend to release. Copy the run ID from the URL or summary.
2. Download the candidate artifact from the successful run. Review its firmware inventory and verify its checksums. Test those same files. For Alpha and later, link a report identifying the exact source SHA and tested image hashes, including applicable hardware or stock-client compatibility limits. Follow the [First Alpha validation gates](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/RELEASE.md#first-alpha-candidate) when applicable. Retain the report for the reviewer.
3. Open **Actions → Prepare release draft → Run workflow** on `main`. Choose the category and enter the matching project version, candidate run ID and validation link. Confirm inventory review. Fill in the optional known-issues field when an issue or limit needs to appear in the notes. Alpha and later require an HTTPS evidence URL. The workflow checks the lifecycle, rejects existing tags and drafts, validates the archive and files, and creates a category draft at the full build SHA. It verifies the complete candidate and uploads only the selected category’s firmware. The [release-note template](RELEASE_NOTES_TEMPLATE.md) combines GitHub-generated change notes with provenance, validation, compatibility and inventory. The GitHub release page displays the actual publication date. The draft creation date is recorded separately in UTC. Copy the draft ID and review URL from its summary.
4. Open **Actions → Publish approved release → Run workflow** on `main`. Enter the same category and project version, then the draft ID. Use the default unchecked tag-recovery option for a routine release. The inspection job verifies the draft’s identity, checksums and notes and records a digest of its contents.
5. An authorized owner or maintainer opens the draft, checks the [checklist](RELEASE_CHECKLIST.md), then approves the environment deployment. The publication job requires a recorded approval for the environment and rechecks the approved draft and its checksum inventory. It creates the tag at the approved SHA, publishes the draft and verifies the tag, maturity, publication date and asset inventory. The Actions summary records the result.

For the first version, repeat steps 3–5 for all three categories with the same suite run ID. Each draft gets its own [category tag](RELEASE_CATEGORIES.md) and approval. The build has read-only access. Within each category, draft preparation and publication share a concurrency group, including time spent waiting for approval. Standard, legacy and nightly jobs have no path to publish a release. Use the Actions summaries as the administrative record.

## Published release policy

GitHub’s repository-level release immutability setting is off. The release workflows reject reused versions within a category and existing tags, and preserve the approved assets and notes during publication. Maintainers keep published tags and assets in place and use a new version for firmware corrections. The checksummed `RELEASE_NOTES.md` records the notes approved at publication.

See [Troubleshooting](TROUBLESHOOTING.md) for failed workflows and interrupted publication recovery.
