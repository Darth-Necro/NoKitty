# ADR-0107: Deterministic policy model

- **Status:** Proposed (Agent 03 recommendation; owner acceptance required; an agent does not accept its own ADR)
- **Date:** 2026-12-04
- **Author:** Agent 03 (cryptographic architecture)
- **Review required from:** owner

## Context

Capability must not imply authorization. Configuration errors (ADV-9) are a leading cause of cryptographic misuse.

## Decision

Policy engine per `specifications/POLICY_ENGINE.md`:

- pure evaluation over gates G0–G7;
- default deny; deny overrides;
- no wildcards; whole-document validation;
- unforgeable `Grant`;
- monotonic, mode-preserving installation;
- built-in profiles `nokitty-default` and `nokitty-strict`;
- no external policy files in v0.1.

## Alternatives considered

1. **Allow-by-default with a deny list.** Rejected: new algorithms would become implicitly allowed.
2. **A general policy language (Rego, CEL).** Rejected: large dependency, harder to reason about,
   non-deterministic extensions possible.
3. **Allow overrides deny.** Rejected: a single permissive rule could defeat a security deny.
4. **External signed policies in v0.1.** Deferred to v0.2 (needs key custody and monotonic storage).

## Rationale

A small, total, deterministic decision function can be tested exhaustively (Lemmas 2–7 in `MATHEMATICAL_SECURITY_MODEL.md`).

## Security implications

NK-INV-002, 004, 013, 016, 017; T-02, T-03, T-05, T-17.

## Compatibility implications

The policy types are public for inspection. Construction goes through typed builders.

## Licensing implications

None identified.

## Verification

All `nk_pol_*` and `nk_inv_*` tests; `nk_arch_004` exhaustive determinism.

## Consequences

NK-POL-001..014.

## Reconsideration conditions

When external policies are introduced (v0.2): the canonical encoding and signature format need a new ADR.

## Review requirements

Owner acceptance.
