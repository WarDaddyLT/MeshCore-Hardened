# Versioning

Release tags use Hardened’s own `vMAJOR.MINOR.PATCH` version. Version components and prerelease iterations are decimal integers without leading zeroes. A prerelease iteration starts at 1.

| Stage | Example | GitHub prerelease | Intended use |
| --- | --- | --- | --- |
| Pre-alpha | `v0.1.0-prealpha.1`, `v0.1.0-prealpha.2` | Yes | Early builds with explicit test coverage and limitations |
| Alpha | `v0.1.0-alpha.1` | Yes | First integrated candidate after required host and radio validation |
| Beta | `v0.1.0-beta.1` | Yes | Broader usage and compatibility validation |
| Release candidate | `v0.1.0-rc.1` | Yes | Candidate for stable publication |
| Stable | `v0.1.0` | No | Accepted build after the RC gate |

The first managed release is exactly `v0.1.0-prealpha.1`. For subsequent prereleases of the same maturity, increment by one. To advance, move to the next listed stage and start its iteration at 1. Stable follows an RC. Start every new, higher core version at `prealpha.1` after the previous core version reaches stable.

GitHub publishes prereleases with Latest disabled. Only a new stable release becomes Latest. Candidate and nightly labels are separate from release tags. For example, `v0.1.0-dev` is a development build label.

[Upstream metadata](../../.github/release-upstream.json) records the MeshCore baseline and the imported SaveMeshcore snapshot. Update that file and the [source baseline](../hardened/source-baseline.md) in the same reviewed change when the baseline changes. The independent tag and image version continue on Hardened’s own release series.

The historical [Hardened RC1](https://github.com/WarDaddyLT/MeshCore-Hardened/releases/tag/v1.18.0-hardened-alpha-rc1) and upstream-style tags stay as published. Their tags do not advance the new lifecycle.
