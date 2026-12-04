# ADR-0109: Cryptographic agility boundaries

- **Status:** Proposed (Agent 03 recommendation; owner acceptance required; an agent does not accept its own ADR)
- **Date:** 2026-12-04
- **Author:** Agent 03 (cryptographic architecture)
- **Review required from:** owner

## Context

Agility must not become negotiation or silent downgrade (`specifications/CRYPTO_AGILITY.md`, `DOWNGRADE_RESISTANCE.md`).

## Decision

Agility happens only through:

- registry releases;
- versioned policies;
- immutable contexts bound to providers;
- explicit migrations.

Fixed, non-agile elements:

- the grant mechanism and gate order;
- exact identifiers;
- seed-only key format;
- KDF `info` layout v1;
- the 128-bit tag.

## Alternatives considered

1. **Runtime negotiation with a preference list.** Rejected: a downgrade vector (D-1).
2. **Automatic upgrade to the "best available" algorithm.** Rejected: silent behavior change; capability ≠ authorization.
3. **A separate `nokitty-agility` crate.** Rejected for v0.1: no responsibility beyond policy and binding.
4. **Fully configurable everything.** Rejected: the security floors must not be configurable.

## Rationale

Replaceability without application changes, and without any path for an adversary to choose the mechanism.

## Security implications

NK-INV-001, 003, 015, 016.

## Compatibility implications

Changing defaults requires a new policy version, which is visible to applications.

## Licensing implications

None identified.

## Verification

Tests listed in `DOWNGRADE_RESISTANCE.md` §7.

## Consequences

NK-AGILITY-001..004.

## Reconsideration conditions

When a protocol or format with in-band identifiers is designed (must authenticate them).

## Review requirements

Owner acceptance.
