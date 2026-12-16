# Versioning

**First release.** A category with no published managed versions starts at `v0.1.0-alpha.1`. Use the complete `suite` candidate with Targets blank, the same source commit and an HTTPS evidence link for all three drafts. Verify the full commit and checksums to distinguish any previously downloaded images with the same version label.

Hardened uses its own `vMAJOR.MINOR.PATCH` version and three GitHub tag series. GitHub tags use `companion-`, `repeater-` or `room-server-` followed by the project version. Firmware filenames use the project version and the exact PlatformIO target. Version components and prerelease iterations are decimal integers without leading zeroes. A prerelease iteration starts at 1.

| Stage | Example | GitHub prerelease | Intended use |
| --- | --- | --- | --- |
| Pre-alpha | `v0.2.0-prealpha.1` | Yes | Early builds with explicit test coverage and limitations |
| Alpha | `v0.1.0-alpha.1` | Yes | Community field testing after full suite packaging and review |
| Beta | `v0.1.0-beta.1` | Yes | Broader usage and compatibility validation |
| Release candidate | `v0.1.0-rc.1` | Yes | Candidate for stable publication |
| Stable | `v0.1.0` | No | Accepted build after the RC gate |

After the first Alpha, each category advances from its own published history. For example, the next version can be `v0.1.0-alpha.2` or `v0.1.0-beta.1`. See the [release title and tag patterns](RELEASE_CATEGORIES.md). For subsequent prereleases of the same maturity, increment by one. To advance, move to the next listed stage and start its iteration at 1. Stable follows an RC. Start every new, higher core version at `prealpha.1` after the previous core version reaches stable.

GitHub publishes prereleases with Latest disabled. The most recently published stable category release becomes the repository-wide Latest. Candidate and nightly labels are separate from release tags. For example, `v0.1.0-dev` is a development build label.

[Upstream metadata](https://github.com/WarDaddyLT/MeshCore-Hardened/blob/main/.github/release-upstream.json) records the MeshCore baseline and the imported SaveMeshcore snapshot. Update that file and the [source baseline](../hardened/source-baseline.md) in the same reviewed change when the baseline changes. The independent tag and image version continue on Hardened’s own release series.
