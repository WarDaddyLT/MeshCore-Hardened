# Asset inventory

Each candidate contains an `ASSET_INVENTORY.json` file generated from its resolved PlatformIO packaging plan and checksum-verified files. Review it before preparing a draft. Each draft carries a checksummed inventory of its category with the review status and records the person who attested to review in `release-manifest.json`. The publication workflow compares the inventory again against GitHub's asset sizes and SHA-256 digests.

Each firmware row records the existing filename, exact build target and case-sensitive hardware identifier, category, applicable interfaces, any remaining target qualifier, format and merged-image variant, independent version, full source commit, byte size, SHA-256 and validation status. The uploaded firmware keeps the existing candidate filename and bytes. License files, release metadata and GitHub-generated source archives sit outside firmware totals.

The RAK WisMesh 1W repeater includes two additional download names, `RAK_1W_repeater` in UF2 and ZIP formats. Each inventory row uses `alias_of` to identify the matching `RAK_3401_repeater` filename. Both names must have identical bytes. They count separately as assets and share a single build target.

| State | Meaning |
| --- | --- |
| Verified | Candidate file matches its planned target, packaging format, source revision and checksum. |
| Approved | The draft preparer attested to reviewing the verified inventory. The draft still requires publication approval. Hardware test coverage comes from the evidence report. |
| Missing | An expected target or format, checksum-listed file or required metadata file is absent. |
| Unsupported | A target lies outside the selected profile or the expected formats for its packaging platform. |
| Duplicate | A checksum list or GitHub asset list repeats a filename, or distinct names claim the same target and format outside the verified alias mapping. |
| Unclassified | A target or filename fails classification, or a candidate file falls outside its checksum list. |
| Failed validation | A listed file fails its hash, size or source revision check, or required review evidence is missing. |

The workflow reports failures in its log and step summary. Only verified firmware rows enter the candidate inventory. Use the resulting version-specific inventory and the [firmware catalog](../hardened/firmware-catalog.md) as the compatibility review inputs.

## Reviewing the Alpha inventory

Compare the resolved target names against the [firmware catalog](../hardened/firmware-catalog.md). Expect multiple files for environments that emit more than one flash format. Compare each checksum with the file of the same name. Neither a catalog entry nor a locally packaged sample establishes that a release asset exists or has run on hardware.
