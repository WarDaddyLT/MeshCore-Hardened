# Troubleshooting

| Failure | Recovery |
| --- | --- |
| Invalid tag or release stage | Check the next version in [Versioning](VERSIONING.md). Use the exact same version for build, draft and publication. |
| Existing tag or published release | Check the existing tag and release first. Keep the published assets and tag in place. Tag recovery applies only to the same draft and SHA after an interrupted publication. |
| Missing metadata, duplicate filename or unsupported artifact | Review the inventory failure and the relevant candidate batch. Correct the target selection or packaging in source, then build and validate a fresh candidate. |
| Invalid checksum | Check the reported filename and verify the clean candidate download. If the uploaded candidate is corrupt, build and validate a fresh candidate. |
| Candidate is missing the selected category | Use a candidate containing the selected category. For the first version, build the suite profile and use that run for all three drafts. |
| Incomplete validation | Review the exact candidate and provide the required evidence link. Confirm inventory review when preparing the draft. |
| Compile or candidate packaging failed | Review the failed batch log. Rerun or dispatch a fresh candidate and test the resulting attempt. Draft preparation only accepts the successful run’s final attempt. |
| Candidate artifact expired or failed integrity verification | Build a new candidate and validate the replacement bytes. Run artifacts expire under the repository’s Actions retention policy. Drafts retain their uploaded assets. |
| A draft already exists or upload stopped halfway | Check its ID and ensure it is still a draft with no tag. Delete only the incomplete, unpublished draft through the Releases UI, then rerun preparation. If the draft is complete, use it for approval. |
| Candidate changed after approval was requested | Cancel the waiting run and recheck the draft against the evidence before requesting approval again. |
| Publication stopped after creating the tag | Confirm the release is still a draft and the failed run created the tag at the approved source SHA. Dispatch publication again for the same draft with **Recover only an interrupted publication that already created its tag** enabled. Review is required again. The recovery path verifies and uses the existing tag without modifying it. |
| A publish call timed out and the release status is uncertain | Inspect the actual release and tag first. If it is published, verify the tag SHA and asset digests. |
| GitHub returns 403 or 404 during tag creation or release mutation | Check token permissions, branch and tag protection, and whether workflow files differ between the source SHA and the default branch. GitHub can require workflow write permission for such a target. Use an eligible, reviewed candidate and revalidate its bytes if it must be rebuilt. |

If a tag exists at a different commit, stop and investigate. The workflows leave existing tags and published releases in place.
