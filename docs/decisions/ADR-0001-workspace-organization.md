# ADR-0001: Rust workspace organization

- **Status:** Accepted (owner approval, 2026-12-04)
- **Date:** 2026-12-04
- **Author:** Agent 01 (Foundation)
- **Review required from:** owner; cryptographic architecture reviewer for future crate boundaries

## Context

NoKitty needs a repository layout that supports independent development by three agents and that does
not commit to unapproved architecture. The planned subsystem registry (`docs/architecture/SUBSYSTEMS.md`)
is provisional.

## Decision

- A single Cargo workspace at the repository root, with `resolver = "3"` and edition 2024.
- Workspace members are added only when a crate has functional content. At M0 the only member is
  `crates/nokitty-cli`.
- Shared package metadata and lint policy are defined once in the root `Cargo.toml` under
  `[workspace.package]` and `[workspace.lints]`. Member crates inherit them.
- Each crate is a library plus, where it is user-facing, a binary. Logic lives in the library so it can be
  tested without process execution. Binaries perform I/O only.
- Crates are not published (`publish = false`) until an owner-approved release.

## Alternatives considered

1. **Separate repositories per subsystem.** Rejected. It multiplies CI, versioning, and review overhead for a
   project at M0, and makes cross-crate contract review harder.
2. **Placeholder crates for every proposed subsystem.** Rejected. The assignment forbids meaningless placeholder
   crates and nonfunctional workspace members.
3. **A `src/` single crate.** Rejected. It would force the CLI and any future library to share one publish unit
   and one feature set.

## Security implications

The workspace boundary is a place to enforce `unsafe` policy. `unsafe_code` is denied for all members.
Future cryptographic crates may need a documented exception. None is granted here. None identified otherwise.

## Licensing implications

All member crates inherit `license = "Apache-2.0"`. No licensing effect beyond that.

## Consequences

- Future crates must be added to `members` in a pull request that includes their requirements and tests.
- Dependencies between crates are declared explicitly; `nokitty-cli` depends on no NoKitty crate at M0.

## Review requirements

Owner review. Cryptographic architecture review is required before any cryptographic crate is added.
