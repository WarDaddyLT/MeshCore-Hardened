# MeshCore Hardened releases

MeshCore Hardened has its own release series. The first release is `v0.1.0-prealpha.1`. The Upstream MeshCore baseline and imported SaveMeshcore revision are recorded separately.

| Task | Reference |
| --- | --- |
| Select the next tag and maturity stage | [Versioning](VERSIONING.md) |
| Identify a board image or verify its integrity | [Asset conventions](ASSET_CONVENTIONS.md) |
| Configure approvals, prepare a draft or recover a run | [Release management](RELEASE_MANAGEMENT.md) |
| Review and approve a candidate | [Release checklist](RELEASE_CHECKLIST.md) |
| Build local or nightly firmware outside a release | [Build guide](../../RELEASE.md) |

Use the same candidate files for testing, the draft and publication. Build a candidate, prepare its draft after validation, then dispatch publication and obtain a release reviewer’s approval. All three stages run in GitHub Actions. Published releases and historical tags stay in place.
