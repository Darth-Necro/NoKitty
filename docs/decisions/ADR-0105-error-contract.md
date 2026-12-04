# ADR-0105: Error contract

- **Status:** Proposed (Agent 03 recommendation; owner acceptance required; an agent does not accept its own ADR)
- **Date:** 2026-12-04
- **Author:** Agent 03 (cryptographic architecture)
- **Review required from:** owner; Agent 02

## Context

Errors must never be converted into success, must not form oracles, and must map onto stable CLI exit codes.

## Decision

`ErrorKind` (27 kinds, `#[non_exhaustive]`) with a fixed exit-code map:

| Exit code | Meaning |
|---|---|
| 3 | invalid signature |
| 4 | authentication failed |
| 5 | policy |
| 6 | unsupported |
| 7 | invalid input |
| 8 | resource |
| 9 | provider |
| 10 | invalid policy |
| 70 | internal |

Conservative normalization: every verification failure is `InvalidSignature`; decapsulation never
reports a re-encryption mismatch. Error contexts are static strings without secret data. Specification:
`specifications/ERROR_CONTRACT.md`; executable form `errors.rs`.

## Alternatives considered

1. **Detailed provider error strings exposed to callers.** Rejected: an oracle risk and an unstable interface.
   Provider details are available only under the `diagnostics` feature, as numeric codes.
2. **A single opaque error.** Rejected: callers need to distinguish policy denial from invalid input.
3. **Agent 02's 9-kind taxonomy.** Subsumed: every kind maps to a contract kind.
4. **`anyhow`-style dynamic errors.** Rejected: not matchable; leak-prone.

## Rationale

Errors are part of the security interface: stable, exhaustive and non-revealing.

## Security implications

NK-INV-018 (fail closed); T-24 (no oracles).

## Compatibility implications

Exit codes are a stable CLI interface from v0.1.

## Licensing implications

None identified.

## Verification

`nk_inv_018_every_denial_maps_to_a_nonzero_failure`; CLI exit-code tests.

## Consequences

NK-CRYPTO-044, NK-CRYPTO-025.

## Reconsideration conditions

When language bindings are authorized (mapping to their idioms without changing kinds).

## Review requirements

Owner acceptance.
