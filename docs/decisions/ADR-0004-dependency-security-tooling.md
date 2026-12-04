# ADR-0004: Dependency security tooling

- **Status:** Accepted (owner approval, 2026-12-04)
- **Date:** 2026-12-04
- **Author:** Agent 01 (Foundation)
- **Review required from:** owner

## Context

Supply-chain checks must cover known vulnerabilities, prohibited licenses, unmaintained or problematic
dependencies where detectable, unapproved sources, unexpected Git dependencies, and lockfile consistency.
Redundant tools should be avoided. An SBOM must be generated where practical.

## Decision

- **cargo-deny 0.22.3** for the dependency policy: `advisories`, `bans`, `licenses`, and `sources`. Configured in
  `deny.toml`. Advisories and yanked crates are denied; no advisory is ignored.
- **cargo-cyclonedx 0.5.10** for CycloneDX 1.5 JSON SBOM generation.
- **Lockfile consistency** through `cargo metadata --locked` (CI) and `--locked` on every command.
- Sources: crates.io only. Unknown registries and unknown git sources are denied.

## Alternatives considered

1. **cargo-audit.** Evaluated and not adopted. It covers the RustSec advisory check that cargo-deny's `advisories`
   check also covers. Running both would duplicate coverage, which the assignment forbids. Installation was started
   and then cancelled before completion; no cargo-audit result is claimed.
2. **Using only `cargo tree`.** Rejected. It does not check advisories or licenses.
3. **A CBOM generator now.** Not adopted. No cryptographic inventory capability exists to generate one.

## Security implications

- The advisory check depends on the RustSec database fetched over the network at CI time. A fetch failure is a
  failed check, not a pass.
- Exceptions are the main risk. `deny.toml` holds an empty `ignore` list. Any future exception requires a
  reviewed entry with identifier, reason, reviewer, and review date.

## Licensing implications

The license allow-list is intentionally narrow: permissive licenses only (Apache-2.0, MIT, BSD, ISC, CC0, Zlib,
BSL-1.0, Unicode). Copyleft is denied. The list was chosen to accommodate the planned OpenSSL (Apache-2.0) and
liboqs (MIT, with listed subcomponent licenses) integrations. Subcomponent licenses that fall outside the list
(for example, some CC0-adjacent or public-domain notices) must be evaluated when those integrations are proposed.

## Consequences

- Cargo.lock currently has no external dependencies; the advisory, license, and source checks run against the
  workspace graph only. This is verified in ACCEPTANCE.md.
- SBOM is the SBOM; it is not a CBOM. `docs/architecture/SUBSYSTEMS.md` states the distinction.

## Review requirements

Owner review. Any dependency exception requires owner review and a recorded reason.
