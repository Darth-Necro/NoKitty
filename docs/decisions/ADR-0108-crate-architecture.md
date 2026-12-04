# ADR-0108: Crate architecture for v0.1

- **Status:** Proposed (Agent 03 recommendation; owner acceptance required; an agent does not accept its own ADR)
- **Date:** 2026-12-04
- **Author:** Agent 03 (cryptographic architecture)
- **Review required from:** owner; Agent 01 (workspace)

## Context

PROMPT CODE 003 §43 proposed 14 crates. Rust has no friend crates, so an unforgeable grant requires the issuer and the type in one crate.

## Decision

Five crates for v0.1 (`docs/architecture/CRATE_ARCHITECTURE.md`):

- `nokitty-core`: types, registry, policy engine, provider contract, codecs;
- `nokitty-openssl`;
- `nokitty-oqs` (research, feature-gated);
- `nokitty` (facade);
- `nokitty-cli`.

Policy and key codecs merge into core. Agility, envelope, signatures, discovery, intelligence, migration
and recovery crates are not created in v0.1.

## Alternatives considered

1. **The 14 proposed crates.** Rejected for v0.1: empty or placeholder crates; grant unforgeability impossible
   across crates without `unsafe` or public constructors.
2. **A single crate.** Rejected: provider isolation and the research feature boundary need crate
   boundaries.
3. **A separate `nokitty-policy` with a sealed-trait token.** Rejected: sealing prevents *implementation*,
   not *construction*, of a token type across crates.
4. **Providers as dynamically loaded plugins.** Rejected: `unsafe` loading, ABI instability, and a
   supply-chain risk.

## Rationale

Minimum crate count that preserves the security boundaries (grant issuance, FFI confinement, research isolation).

## Security implications

NK-ARCH-001, 002, 003; H-5 graph checks.

## Compatibility implications

Applications depend only on `nokitty`.

## Licensing implications

None identified.

## Verification

H-1, H-2, H-5.

## Consequences

Agent 01's `SUBSYSTEMS.md` needs the H-1 update. Deferred crates get ADRs when their release arrives.

## Reconsideration conditions

When a deferred subsystem enters scope, or if core grows beyond reviewable size (split codecs into a dependency of core, never policy).

## Review requirements

Owner acceptance; Agent 01 confirms the workspace layout.
