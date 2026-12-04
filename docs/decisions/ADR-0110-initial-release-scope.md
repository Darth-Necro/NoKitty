# ADR-0110: v0.1 release scope freeze

- **Status:** Proposed (Agent 03 recommendation; owner acceptance required; an agent does not accept its own ADR)
- **Date:** 2026-12-04
- **Author:** Agent 03 (cryptographic architecture)
- **Review required from:** owner (scope is owner authority)

## Context

PROMPT CODE 003 forbids expanding the initial release indefinitely and reserves scope decisions to the owner.

## Decision

v0.1 scope is `specifications/RELEASE_V0_1.md`:

- §1 lists criteria S1–S17;
- §2 lists the deferrals;
- §4 sets the freeze rules.

Maturity at release is *Experimental development* (ADR-0006; M-0 in `SECURITY_CLAIMS.md`).

## Alternatives considered

1. **Include a file-encryption command.** Rejected: no approved format (`ENCRYPTED_DATA_FORMATS.md`).
2. **Include hybrids.** Rejected: no final general-purpose specification.
3. **Include SLH-DSA.** Deferred to v0.2 (signing evidence missing).
4. **Ship only the policy engine and registry, without providers.** Rejected: no usable cryptography;
   does not exercise the provider contract.

## Rationale

The smallest release that exercises every architectural boundary (provider, policy, secrets, encodings) with standardized algorithms.

## Security implications

Fewer features, fewer formats and a smaller attack surface for the first review.

## Compatibility implications

The deferred features do not constrain the v0.1 API (`PUBLIC_API.md` §5).

## Licensing implications

None identified.

## Verification

`RELEASE_V0_1.md` §5 release gate, with evidence in `ACCEPTANCE.md` (H-13).

## Consequences

Scope changes need justification, criteria, requirement IDs and owner authorization (§4).

## Reconsideration conditions

Owner decision only.

## Review requirements

Owner authorization is required for the freeze to take effect.
