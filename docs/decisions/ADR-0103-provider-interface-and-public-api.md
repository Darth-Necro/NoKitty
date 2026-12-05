# ADR-0103: Provider interface and public API shape

- **Status:** Accepted with amendment A1 (owner approval, 2026-12-04)
- **Date:** 2026-12-04
- **Author:** Agent 03 (cryptographic architecture)
- **Review required from:** owner; Agent 02

## Context

Providers must be replaceable without silent behavior change, and authorization must be enforceable
structurally. Agent 02 proposed a contract sketch (`PROVIDER_COMPATIBILITY.md` §4). Agent 03's normative
interface is `reference-models/nokitty-refmodel/src/contract.rs`.

## Decision

1. The provider interface is `contract.rs`, copied verbatim into `nokitty-core::provider`, with only two
   substitutions (`OPUS_TO_SONNET_CONTRACT.md` §2).
2. Every provider method takes a `&Grant` and calls `check_grant` first.
3. The public API (`nokitty` facade) follows `PUBLIC_API.md`:
   - typed keys;
   - no string algorithm selection;
   - no nonce parameters;
   - an explicit `expected` algorithm for verification;
   - mandatory signature context;
   - private-key export through a separately named method.
4. Provider traits are `Send + Sync`. The OpenSSL adapter satisfies this through the `openssl` crate's
   own `Send`/`Sync` implementations for `PKey<T>` and related types (verified in its source,
   `src/pkey.rs` uses `generic_foreign_type_and_impl_send_sync!` for `PKey<T>`; `src/lib_ctx.rs` uses `foreign_type_and_impl_send_sync!` for `LibCtx`), with per-call contexts (no shared `EVP_PKEY_CTX`).

## Alternatives considered

1. **Agent 02's sketch (`kem(&self, alg) -> &dyn Kem`, capability list, no grant parameter).** Not adopted as
   is. It matches on capability ≠ authorization, no substitution, validated lengths, 16-byte tags and
   test-only determinism, but it has no unforgeable authorization token, so a caller could reach a
   provider without a policy decision. Its error taxonomy is subsumed by `ERROR_CONTRACT.md`.
2. **Authorization checked only in the facade.** Rejected: a second call path (a future crate, a test helper)
   could bypass it. Grant-in-signature makes bypass a compile error.
3. **`!Send`/`!Sync` adapters (Agent 02 rule 8).** Rejected for the trait bound: it would make `Context`
   unusable across threads. The safety argument rests on the `openssl` crate's audited `Send`/`Sync`
   implementations plus per-call contexts. liboqs adapters hold no shared mutable state either.
4. **Generic (monomorphized) providers instead of trait objects.** Rejected: it would make provider choice a
   compile-time decision and complicate the policy-ordered binding.

## Rationale

Structural enforcement (types) is preferred over procedural enforcement (convention) for authorization.

## Security implications

Unforgeable grants (NK-INV-002); one call, no fallback (NK-INV-003); no in-band algorithm selection (NK-INV-009).

## Compatibility implications

`CONTRACT_VERSION` 0.1. A breaking change bumps the major version; providers refuse a mismatched major.

## Licensing implications

None identified.

## Verification

Port of `tests/invariants.rs`; compile-fail doctests; NK-CRYPTO-040..045.

## Consequences

Agent 02 implements against `contract.rs` now (C-1 port by Agent 03). Agent 02's PROVIDER_COMPATIBILITY §4 is superseded as a proposal by this ADR. Its evidence remains valid.

## Reconsideration conditions

If a provider cannot implement a method without violating the contract, or if the grant mechanism proves too costly for an operation class (no evidence so far).

## Review requirements

Owner acceptance; Agent 02 confirms implementability (no open C-item blocking).

## Amendment A1 (accepted by the owner, 2026-12-04)

**Owner decision (2026-12-04):** accepted with ADR-0103 and with ADR-0101 amendment A1 (option (a)).
Items 1 and 2 below are part of the accepted decision.

Recorded by Agent 03 on 2026-12-04 at head `6c256a9`; the decision text above is unchanged.

1. **Decision 4's safety argument.** Decision 4 rests `Send + Sync` on the `openssl` crate's
   implementations, but the implementation does not use that crate (ADR-0101 amendment A1).
   - The owned FFI declares its own `unsafe impl Send/Sync` for `LibCtx` and `Pkey`.
   - The justification is in `docs/security/FFI_REVIEW.md` §6: documented for `OSSL_LIB_CTX`; for a
     shared `EVP_PKEY`, only the general `openssl-threads(7)` rule plus concurrency tests.
   - The trait bound is unchanged. Its evidence is now the FFI review, not the `openssl` crate source.
2. **Named policy defaults.** `PUBLIC_API.md` §4 rule 3 refers to `ctx.policy().default_kem()`. This is now
   implemented:
   - `PolicyDefaults` is attached with `Policy::with_defaults` and validated against the policy's own gates.
   - `evaluate` never reads it.
   - `POLICY_ENGINE.md` §3 documents it.
   - Built-in defaults: `ml-kem-768`/`ml-dsa-65` in the default profile and `ml-kem-1024`/`ml-dsa-87` in
     the strict profile.

   This adds to the ADR-0107 policy model and needs the owner's acceptance with it.
