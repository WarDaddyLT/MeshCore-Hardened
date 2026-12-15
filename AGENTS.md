# MeshCore Hardened maintainer instructions

Keep task briefs, prompts and private bench notes in ignored `.working/`. Public documentation describes the shipped interface, evidence, limitations and recovery procedure. Exclude agent instructions from source archives.

## Firmware

- Inspect the checked-out PlatformIO environments and source before editing. Preserve licenses, attribution, the pinned import baseline, ordinary MeshCore interoperability and existing identities, data and settings on upgrade.
- Keep the standard suite consistent across platforms. Signed multihop is opt-in. Preserve stock Normal operation, existing filters and safety bounds. Keep experimental protocols and hardware diagnostics outside the standard suite.
- Authenticate administrative operations, signatures, full identities, scope and freshness. A display name, hash or shared channel key cannot grant authority. Deny overrides allow. Discard invalid frames without blaming an unverified identity. Preserve bounded memory, replay protection, durable rule IDs and deletion, airtime limits and fail-closed storage. Never archive private traffic.
- Keep private keys, credentials, locations, populated rosters and local device configuration out of Git, logs and release packages. Do not push, publish, reset, deploy or change live devices without authorization.

## Verification

Run the native suites, relevant Python tests and representative firmware builds. Check flash and RAM limits. Record pass, failure and skipped coverage separately. Follow the [release process](docs/release/RELEASE_MANAGEMENT.md) and [checklist](docs/release/RELEASE_CHECKLIST.md).

Use the [physical matrix](docs/hardened/physical-test-matrix.md) for formal four-device validation. Confirm stable USB identities, controlled RF, scope and airtime before transmission. Require independent forwarding evidence. Identify exact firmware hashes and preserve recovery images. Never infer hardware, stock app, security or production readiness from a successful build. The community Alpha exception applies only as documented in [RELEASE.md](RELEASE.md).
