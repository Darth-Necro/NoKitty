# ADR-0104: Secret representation

- **Status:** Proposed (Agent 03 recommendation; owner acceptance required; an agent does not accept its own ADR)
- **Date:** 2026-12-04
- **Author:** Agent 03 (cryptographic architecture)
- **Review required from:** owner; Agent 02

## Context

Secrets in Rust memory must not leak through `Debug`, `Display`, `Clone`, serialization or logs. Agent
02's prototype `Secret` (redacted Debug, no Display/Clone/Serialize, zeroize on drop) is consistent with
this. Zeroization cannot reach provider-internal copies, swap, core dumps or registers (Findings §4).

## Decision

`Secret<T: Zeroize>`:

- private field;
- `new`, plus `expose_secret(&self) -> &T` as the only accessor;
- no `Clone`, `Copy`, `Display`, `serde`;
- `Debug` prints a redacted marker and the length only;
- zeroize on drop.

Typed aliases: `SharedSecret`, `MlKemSeed` (64 bytes), `MlDsaSeed` (32 bytes), `Aes256Key`, `SecretVec`.
Seeds are exported by `seed_into` directly into a `Secret`-owned buffer.

## Alternatives considered

1. **The `secrecy` crate.** Viable, but rejected to keep `nokitty-core` dependency-free apart from `zeroize`. The
   semantics are equivalent.
2. **Plain `Vec<u8>` plus discipline.** Rejected: no compile-time protection.
3. **`mlock`-backed allocations.** Deferred: platform-specific; partially addresses swap only (R-1).
4. **Keep secrets only inside the provider (opaque handles), never in Rust memory.** Adopted where possible
   (private keys stay native). It is impossible for shared secrets and decrypted plaintext, which must
   reach the caller.

## Rationale

Compile-time prevention of the common leak paths, with a single greppable exposure point (H-7).

## Security implications

NK-INV-007. The residual risks are stated, not hidden (R-1, R-5).

## Compatibility implications

None.

## Licensing implications

`zeroize` Apache-2.0 OR MIT.

## Verification

Compile-fail doctests (E0599, E0277); redaction test; H-7.

## Consequences

NK-ARCH-011, NK-CRYPTO-014.

## Reconsideration conditions

If a standard, audited secret-container crate becomes a de facto requirement for interoperability with downstream users.

## Review requirements

Owner acceptance.
