# Third-Party Licenses

Status as of 2026-12-04 (milestone M0).

## Incorporated third-party source code

None. This repository does not contain, vendor, or copy source code from any third-party project.

## Compiled dependencies

The workspace has no external Cargo dependencies. `Cargo.lock` lists only the workspace crate
`nokitty-cli`. Verify at any time with:

```bash
cargo tree --locked --workspace
```

When a dependency is added, its license must appear in the allow-list in `deny.toml` and be
recorded in the table below in the same pull request.

| Dependency | Version | License | Introduced by | Notes |
|---|---|---|---|---|
| (none) | | | | |

## Upstream cryptographic providers (not incorporated)

| Project | Upstream license (verified 2026-12-04) | Status in NoKitty |
|---|---|---|
| OpenSSL (`openssl/openssl`) | Apache License 2.0 (upstream `LICENSE.txt`) | Not incorporated. Readiness documented in `docs/development/PROVIDER_READINESS.md`. |
| liboqs (`open-quantum-safe/liboqs`) | MIT License for the project overall, with per-subcomponent licenses listed in its README | Not incorporated. Readiness documented in `docs/development/PROVIDER_READINESS.md`. |

Either entry changes to "Incorporated" only through a reviewed pull request that adds the
upstream license text, the upstream copyright notices, and any required modification notices.

## Tooling (not distributed with NoKitty)

| Tool | Version pinned | License | Purpose |
|---|---|---|---|
| cargo-deny | 0.22.3 | MIT OR Apache-2.0 (`license` field of the published crate manifest, read 2026-12-04) | Dependency policy in CI |
| cargo-cyclonedx | 0.5.10 | Apache-2.0 (`license` field of the published crate manifest, read 2026-12-04) | SBOM generation in CI |

Tooling licenses are taken from crate metadata only; they were not reviewed against the full
license texts. Development tools are not redistributed as part of NoKitty.
