# Asset inventory

Each candidate contains an `ASSET_INVENTORY.json` file generated from its resolved PlatformIO packaging plan and checksum-verified files. Review it before preparing a draft. Each draft carries a checksummed inventory of its category with the review status and records the person who attested to review in `release-manifest.json`. The publication workflow compares the inventory again against GitHub's asset sizes and SHA-256 digests.

Each firmware row records the existing filename, exact build target and case-sensitive hardware identifier, category, applicable interfaces, any remaining target qualifier, format and merged-image variant, independent version, full source commit, byte size, SHA-256 and validation status. The uploaded firmware keeps the existing candidate filename and bytes. License files, release metadata and GitHub-generated source archives sit outside firmware totals.

| State | Meaning |
| --- | --- |
| Verified | Candidate file matches its planned target, packaging format, source revision and checksum. |
| Approved | The draft preparer attested to reviewing the verified inventory. The draft still requires publication approval. Hardware test coverage comes from the evidence report. |
| Missing | An expected target or format, checksum-listed file or required metadata file is absent. |
| Unsupported | A target lies outside the selected profile or the expected formats for its packaging platform. |
| Duplicate | A checksum list or GitHub asset list repeats a filename, or distinct names claim the same target and format. |
| Unclassified | A target or filename fails classification, or a candidate file falls outside its checksum list. |
| Failed validation | A listed file fails its hash, size or source revision check, or required review evidence is missing. |

The workflow reports failures in its log and step summary. Only verified firmware rows enter the candidate inventory. Use the resulting version-specific inventory and the [firmware catalog](../hardened/firmware-catalog.md) as the compatibility review inputs.

## Local verification sample

The following two Repeater files were built and checksum-verified locally for `RAK_3401`, version `v0.1.0-prealpha.1`, from commit `6143ee5d089ea58fa9b7a2f7919df1a5768ea5d0`. The interface field is empty. Validation covers packaging integrity. Hardware and publication review are pending.

| Filename | Format | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| RAK_3401_repeater-v0.1.0-prealpha.1-6143ee5.uf2 | UF2 | 989696 | f594cc2e0152cac1d160ca3fbbbeb6f0c64af427a5d6f9fc01d5cc9acf8c9ee4 |
| RAK_3401_repeater-v0.1.0-prealpha.1-6143ee5.zip | ZIP DFU | 495427 | bd4c4d45a7d513ba6cbb2ee2803e0b0341b04088a83d8c75c9d805fde199a410 |
