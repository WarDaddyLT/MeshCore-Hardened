# MeshCore Hardened releases

MeshCore Hardened has its own release series. The [community Alpha](../hardened/f1-review.md) follows `v0.1.0-prealpha.1`. All three categories use one verified suite run. The upstream MeshCore baseline and imported SaveMeshcore revision are recorded separately.

| Task | Reference |
| --- | --- |
| Select the next tag and maturity stage | [Versioning](VERSIONING.md) |
| Select a firmware role | [Release categories](RELEASE_CATEGORIES.md) |
| Identify a board image or verify its integrity | [Asset conventions](ASSET_CONVENTIONS.md) |
| Review exact candidate files | [Asset inventory](ASSET_INVENTORY.md) |
| Configure approvals, prepare a draft or recover a run | [Release management](RELEASE_MANAGEMENT.md) |
| Review and approve a candidate | [Release checklist](RELEASE_CHECKLIST.md) |
| See the generated notes structure | [Release notes template](RELEASE_NOTES_TEMPLATE.md) |
| Recover from a failed run | [Troubleshooting](TROUBLESHOOTING.md) |
| Build local or nightly firmware outside a release | [Build guide](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/RELEASE.md) |

Use the same candidate files for testing, the draft and publication. Build a suite candidate, prepare one draft per category after validation, and obtain a release reviewer’s approval for each publication. All three stages run in GitHub Actions. Published releases and historical tags stay in place.
