# Security Invariants (NK-INV-001 … NK-INV-020)

| Field | Value |
|---|---|
| Author | Agent 03 |
| Status | PROPOSED (pending owner acceptance) |
| Date | 2026-12-04 |
| Executable oracle | `reference-models/nokitty-refmodel` (tests named `nk_inv_NNN_*` in `tests/invariants.rs`, plus module unit tests) |

An invariant is a property that MUST hold in every reachable state of every build that NoKitty
releases. Each invariant is checked at the stated verification level (`VERIFICATION_STRATEGY.md`).
"Refmodel" means the property is executed against the reference model today. "Port" means the same test
MUST pass against `nokitty-core` or the facade once the code exists (contract item C-1). An invariant whose
only verification is "Port" or "CI" is **specified, not yet verified**, and is reported that way.

Each entry gives: **Statement**, **Scope**, **Preconditions**, **Expected behavior**,
**Failure conditions**, **Component**, **Verification**, **Negative tests**, **Limitations**.

---

### NK-INV-001: Unknown identifiers never resolve

- **Statement.** Every string, OID or numeric code that is not exactly a registered identifier yields
  `UnknownAlgorithmIdentifier`. It never maps to a default, an alias or the nearest match.
- **Scope.** `Algorithm::from_canonical_id`, `oid::algorithm_from_der`, CLI `--alg`, any future
  configuration parser.
- **Preconditions.** None.
- **Expected behavior.** Exact, case-sensitive match against `Algorithm::ALL`. Unknown → error.
- **Failure conditions.** An alias (`kyber768`, `ML-KEM-768`, `mlkem768`), a prefix or suffix match, or a
  well-formed but unregistered OID resolves to an algorithm.
- **Component.** `nokitty-core::ids`, `nokitty-core::oid`.
- **Verification.** Refmodel: `nk_inv_001_unknown_identifiers_never_resolve`,
  `ids::tests::parse_is_exact_no_aliases`, `oid::tests::unknown_but_wellformed_oid_is_rejected_not_guessed`.
  Port. Level 6: fuzzing of the parser.
- **Negative tests.** Case variants, whitespace, NUL bytes, Unicode confusables, one-arc-off OIDs.
- **Limitations.** None known.

### NK-INV-002: Capability is not authorization; every provider call carries a valid grant

- **Statement.** No provider operation executes unless the policy engine issued a `Grant` for
  exactly that (policy, algorithm, operation, provider). Grants cannot be constructed, cloned or
  altered outside the engine.
- **Scope.** Every method of every provider trait; the facade enforcement path.
- **Preconditions.** A validated `Policy`.
- **Expected behavior.** The facade evaluates and then makes one call. The provider calls `check_grant` first and
  returns `PolicyDenied` on mismatch.
- **Failure conditions.** Any provider call without a grant, or with a grant for a different
  algorithm, operation or provider; a provider capability that implies permission.
- **Component.** `nokitty-core::policy` (issuer), `nokitty-core::provider` (`check_grant`), `nokitty`
  (enforcement path).
- **Verification.** Refmodel: `nk_inv_002_capability_is_not_authorization_exhaustive`,
  `nk_inv_002_unauthorized_request_never_reaches_provider`,
  `nk_inv_002_provider_rejects_mismatched_grant`, `nk_inv_002_classification_table_snapshot`. Four
  compile-fail doctests (E0451 struct literal, E0308 clone). Port.
- **Negative tests.** Denied algorithm: zero provider calls (mock counter). Grant for ML-KEM-768 used with
  ML-KEM-1024. Grant from provider A presented to provider B.
- **Limitations.** Unforgeability is a Rust visibility property. Code inside `nokitty-core` can still
  construct grants. That module is the audit surface. `unsafe` transmutation is forbidden by
  `forbid(unsafe_code)` in core.

### NK-INV-003: No fallback, retry or substitution

- **Statement.** One request produces at most one provider call. On failure, NoKitty returns the
  error and does not try another provider, another algorithm or another parameter set.
- **Scope.** Facade dispatch.
- **Preconditions.** None.
- **Expected behavior.** The provider is bound once at context construction, in policy order. A missing capability
  gives `UnsupportedAlgorithm`.
- **Failure conditions.** A second call after a failure; selection of a provider at call time; silent
  parameter change.
- **Component.** `nokitty` (dispatch).
- **Verification.** Refmodel: `nk_inv_003_provider_failure_is_not_retried_elsewhere`,
  `nk_inv_003_incapable_bound_provider_is_an_error_not_a_fallback`. Port.
- **Negative tests.** Failing mock provider plus a second, healthy provider in the context: the call
  counter of the second stays 0.
- **Limitations.** Applications can implement their own retries above NoKitty. That is out of scope.

### NK-INV-004: Research code cannot enter operational use

- **Statement.** An algorithm classified `ResearchOnly`, or a provider of class `Research`, is never
  authorized under an operational policy. Research-feature code is absent from release builds.
- **Scope.** Registry, policy validation and evaluation, Cargo features, release CI.
- **Preconditions.** None.
- **Expected behavior.** `Policy::new` rejects operational documents that allow research algorithms or list research
  providers. G2 and G3 deny at evaluation. `PolicyStore::install` forbids mode changes.
- **Failure conditions.** Any operational grant for a research item; `nokitty-oqs` linked into a
  default build.
- **Component.** `nokitty-core::{registry, policy}`; workspace features; Agent 01 CI (H-6).
- **Verification.** Refmodel: `nk_inv_004_research_cannot_enter_operational`,
  `registry::tests::hybrid_without_final_spec_is_research_only`. CI: H-5 (`cargo tree`), H-6
  (release binary inspection). Port.
- **Negative tests.** Hand-built operational policy with an Allow for `x25519-ml-kem-768`. Operational
  policy listing `liboqs`. Research policy installed over an operational lineage.
- **Limitations.** Research builds are still under the user's control. A user who enables
  `research-oqs` and builds a research policy gets research behavior by design.

### NK-INV-005: No unauthenticated plaintext is released

- **Statement.** `open` returns plaintext only after the full tag verified. On failure it returns
  `AuthenticationFailed` and no bytes of plaintext, and any intermediate buffer is zeroized.
- **Scope.** AEAD open (facade and provider).
- **Preconditions.** A valid `AeadKey`.
- **Expected behavior.** One-shot decryption into a provider-internal or `Secret`-owned buffer. Tag length set to 16
  before finalization. The buffer is returned only on success.
- **Failure conditions.** Any partial plaintext observable on failure; acceptance of a tag shorter
  than 16 bytes (Agent 02 finding F4 shows OpenSSL accepts shorter tags if asked).
- **Component.** `nokitty-openssl` (AEAD), `nokitty` (`open`).
- **Verification.** Two layers.
  - **Facade layer** (refmodel, `dispatch::Context::{seal, open}`):
    - the `Sealed` type fixes the nonce at 12 bytes and the tag at 16, so a truncated tag cannot be
      expressed (compile-fail doctests in `lib.rs`);
    - every provider failure during `open` becomes `AuthenticationFailed` with one fixed text, and
      provider detail is not leaked (`nk_inv_005_every_open_failure_is_uniform_and_releases_nothing`);
    - a provider "success" whose plaintext length differs from the ciphertext length is not released
      (`nk_inv_005_wrong_length_plaintext_from_provider_is_never_released`);
    - size checks precede the provider (`nk_inv_011_aead_size_and_key_checks_precede_the_provider`).
  - **Provider layer:** the Level 5 tamper suite (`AUTHENTICATED_ENCRYPTION.md` §7), whether OpenSSL
    verifies the tag before NoKitty receives any byte. Agent 02's probes executed this on raw OpenSSL
    (Findings §2.4).
  - **Status:** the facade layer is verified in the refmodel; the provider layer is not yet verified in
    NoKitty code.
- **Negative tests.** Flip each byte of the ciphertext, tag, nonce and AAD; truncated tag (15, 12, 1, 0
  bytes); truncated ciphertext; wrong key; empty AAD versus missing AAD.
- **Limitations.** Applies to the one-shot API only. No streaming API exists in v0.1. The facade
  cannot detect a provider that returns `Ok` with plaintext for a forged tag; that is what the
  provider-layer tests are for.

### NK-INV-006: Invalid signatures never verify

- **Statement.** `verify` returns success only if the provider reports the signature valid for the
  exact (algorithm, public key, message, context). Every other outcome, including provider errors and
  malformed input, is `InvalidSignature`. Authorization and key-binding failures keep their own kinds
  (`KeyUsageViolation`, `PolicyDenied` and the other policy kinds), which are also failures.
- **Scope.** Facade `verify`, provider `SignatureOps::verify`.
- **Preconditions.** None.
- **Expected behavior.** Length check against the standard before the provider. Exactly one provider call. Errors
  normalized.
- **Failure conditions.** `Ok` on any provider error; `Ok` for a signature of the wrong length;
  three-valued result collapsed to success.
- **Component.** `nokitty` (dispatch), `nokitty-openssl`.
- **Verification.** Refmodel: `nk_inv_006_invalid_signature_never_succeeds`,
  `nk_inv_006_wrong_length_signature_rejected_before_provider`. Level 3: ACVP sigVer. Level 5: flips at
  the start, middle and end; all-zero signature. Port.
- **Negative tests.** As listed in `OPUS_TO_SONNET_CONTRACT.md` §13 item 4.
- **Limitations.** Correctness of the provider's verification algorithm is assumption A3.

### NK-INV-007: Secrets are contained

- **Statement.** Secret-bearing values (`Secret<T>` and the typed keys that hold them) do not
  implement `Clone`, `Copy`, `Display` or `serde` traits. Their `Debug` output contains no secret byte.
  They are zeroized on drop. Raw access is only through `expose_secret`.
- **Scope.** `nokitty-core::provider` secret types; facade typed keys.
- **Preconditions.** None.
- **Expected behavior.** Compile-time rejection of misuse; redacted `Debug`.
- **Failure conditions.** Any of the forbidden trait implementations; secret bytes in `Debug`; a log or
  error message containing secret bytes.
- **Component.** `nokitty-core`, `nokitty`.
- **Verification.** Refmodel: `nk_inv_007_secret_debug_is_redacted`; compile-fail doctests E0599
  (clone) and E0277 (Display). CI: H-7 (`expose_secret` occurrence count, reviewed on change). Port.
- **Negative tests.** The compile-fail cases.
- **Limitations.** Copies inside the provider, the OS and hardware are outside Rust's reach (residual
  risk R-1, `THREAT_MODEL.md`). `zeroize` is best effort against compiler elision of the final write.

### NK-INV-008: Keys and contexts are bound to one purpose

- **Statement.** A key is bound at creation or import to exactly one algorithm and parameter set. It is
  used only for operations of that algorithm. Signature contexts are 1..=255 bytes (empty only via
  the named interop constructor). KEM shared secrets enter key derivation only through the canonical
  `info` encoding.
- **Scope.** Typed keys, G6, `SignatureContext`, `kdf_info`.
- **Preconditions.** None.
- **Expected behavior.** Mismatch → `KeyUsageViolation` (deny reason `KeyAlgorithmMismatch`) with zero provider
  calls.
- **Failure conditions.** An ML-DSA-65 key used for ML-DSA-87; a KEM key used for signing; two
  distinct `info` field lists that encode to the same bytes.
- **Component.** `nokitty-core::{policy, provider, kdf_info}`.
- **Verification.** Refmodel: `nk_inv_008_key_algorithm_binding`,
  `nk_inv_008_signature_context_bounds`, `kdf_info::tests::injective_over_adversarial_corpus`,
  `kdf_info::tests::layout_is_stable`. Port.
- **Negative tests.** Every pair of distinct algorithms within a family; context lengths 0 and 256.
- **Limitations.** Binding a key to an identity (who owns it) is not in v0.1 (R-8).

### NK-INV-009: Untrusted metadata never selects an algorithm

- **Statement.** The algorithm of a request comes from a typed key handle or an explicit `expected`
  argument. It never comes from a field of an untrusted message, ciphertext, signature or file header.
- **Scope.** Facade API; any future envelope parser.
- **Preconditions.** None.
- **Expected behavior.** A mismatch between the expected algorithm and the key yields `KeyUsageViolation` before the
  provider call.
- **Failure conditions.** Any code path where parsed data chooses the algorithm.
- **Component.** `nokitty`.
- **Verification.** Refmodel: `nk_inv_009_verifier_expected_algorithm_overrides_key_metadata`. Port. Code
  review rule (`PUBLIC_API.md` §4).
- **Negative tests.** A public key whose SPKI OID says ML-DSA-44, verified with `expected = MlDsa87`.
- **Limitations.** Formats that carry an algorithm OID (SPKI) are parsed. The OID is then *checked*
  against the expectation, never *followed*.

### NK-INV-010: Encodings are parsed strictly

- **Statement.** DER is accepted only in its canonical form: minimal lengths, no indefinite length, no
  trailing bytes, exact OID arcs, parameters absent where the RFC says absent. PEM is accepted only with
  the exact RFC 7468 label. ML-KEM encapsulation keys pass the FIPS 203 §7.2 modulus check.
- **Scope.** `nokitty-core` codecs (OID, SPKI, PKCS#8, PEM), `fips203`.
- **Preconditions.** Length bounds already checked (NK-INV-011).
- **Expected behavior.** Any deviation → `MalformedEncoding` or `InvalidKey`. There is no repair or normalization.
- **Failure conditions.** BER accepted; trailing data ignored; NULL parameters accepted; expanded
  private keys accepted where seed-only is required; coefficient ≥ 3329 accepted.
- **Component.** `nokitty-core::{oid, keys, fips203}`.
- **Verification.** Refmodel: `oid::tests::strictness`, `oid::tests::matches_externally_published_encodings`,
  `fips203::tests::*`, and `key_formats::tests::*`. The last group checks the SPKI and seed-only PKCS#8
  codec against the IETF LAMPS working group's published example keys (`KEY_FORMATS.md` §1). It also
  checks that every truncation is rejected, and that every single-byte mutation of a valid encoding is
  either rejected or re-encodes to identical bytes (no normalization). Level 5 (malformed DER list,
  contract §13 item 9). Level 6 (fuzzing). Port.
- **Negative tests.** Contract §13 item 9; `key_formats::tests::{structural_strictness,
  version_attributes_and_embedded_public_key, algorithm_binding, spki_bit_string_and_modulus_check}`.
- **Limitations.** PEM (RFC 7468) is not in the refmodel. The `publicKey` equality check of
  `KEY_FORMATS.md` §3 rule 6 needs key derivation, which is provider-level. The SPKI tests use the
  published header octets, not the published key bodies, because the model cannot derive keys.

### NK-INV-011: Resource bounds precede allocation and provider calls

- **Statement.** Every externally supplied length is checked against the exact standard size, or an
  explicit maximum (`RESOURCE_LIMITS.md`), before any allocation that depends on it and before any
  provider call. All size arithmetic is checked.
- **Scope.** Facade, codecs, CLI input reading.
- **Preconditions.** None.
- **Expected behavior.** Oversized or wrong-size input → `InvalidInputLength` or `ResourceLimitExceeded`.
- **Failure conditions.** Allocation proportional to an unchecked attacker-chosen length; integer overflow
  in size computation; an FFI call with an unchecked length (cf. Agent 02 finding F1/F3).
- **Component.** `nokitty-core::{sizes, aead_limits}`, `nokitty`, `nokitty-cli`.
- **Verification.** Refmodel: `sizes::tests::*` (formulas against FIPS 203/204/205),
  `aead_limits::tests::sizes`, `nk_inv_006_wrong_length_signature_rejected_before_provider`. Port. Level 6.
- **Negative tests.** Lengths L−1, L+1, 0, `usize::MAX`-adjacent values; CLI input of limit+1 bytes.
- **Limitations.** Memory used inside the provider is not bounded by NoKitty.

### NK-INV-012: Recovery requires an independent quorum

- **Statement.** A trust-recovery action needs approvals from at least `t ≥ 2` distinct, registered,
  uncompromised authorities, with `t ≤ n`. A replacement key is never a compromised key and never a
  recovery-authority key.
- **Scope.** Recovery engine (architecture only in v0.1).
- **Preconditions.** A valid recovery configuration.
- **Expected behavior.** `Config::new` rejects `t < 2`, `t > n` and duplicate authorities. `authorize` rejects insufficient,
  duplicate or compromised approvals.
- **Failure conditions.** A single approval suffices; a compromised authority's approval counts.
- **Component.** Future `nokitty-recovery`. Model: `recovery.rs`.
- **Verification.** Refmodel: `nk_inv_012_recovery_requires_independent_quorum`.
- **Negative tests.** Duplicate approvals by one authority; approval by a compromised authority;
  replacement equal to the compromised key.
- **Limitations.** Independence of authorities is organizational, not cryptographic. The model checks
  identity distinctness only.

### NK-INV-013: Lifecycle state gates operations

- **Statement.** The key's lifecycle state bounds the operations it permits (`KeyState::permits`):
  `Generated` permits export only; `Active` and `Retiring` permit every applicable operation;
  `Retired` permits Decapsulate, Verify, Open, ExportPublicKey and ImportPublicKey; `Revoked` and
  `Compromised` permit only Decapsulate and Open, so owners can recover existing data (Verify is denied
  because, without trusted timestamps, a signature cannot be dated before the revocation); `Destroyed`
  permits nothing. No producing operation is ever permitted outside `Active` and `Retiring`.
- **Scope.** G6; key lifecycle.
- **Preconditions.** Key context supplied to the engine.
- **Expected behavior.** Denial with deny reason `KeyStateForbids`, error kind `KeyStateViolation`.
- **Failure conditions.** Signing with a retired, revoked or compromised key.
- **Component.** `nokitty-core::{policy, key_lifecycle}`.
- **Verification.** Refmodel: `nk_inv_013_and_014_lifecycle_gates_in_policy`,
  `key_lifecycle::tests::producing_ops_never_allowed_outside_active_retiring`. Port.
- **Negative tests.** Exhaustive over state × operation.
- **Limitations.** v0.1 has no persistent key store. The state is supplied by the application.

### NK-INV-014: Compromise is terminal

- **Statement.** No transition leads from `Revoked`, `Compromised` or `Destroyed` back to a usable state.
  A migration cannot roll back to a compromised source.
- **Scope.** Lifecycle transitions; migration rollback.
- **Preconditions.** None.
- **Expected behavior.** Transition error; `RollbackForbidden`.
- **Failure conditions.** Any path back to `Active`.
- **Component.** `nokitty-core::key_lifecycle`; future migration engine.
- **Verification.** Refmodel: `key_lifecycle::tests::no_path_back_to_usable_states`,
  `key_lifecycle::tests::exhaustive_reachability_from_compromised`,
  `nk_inv_014_compromised_mechanism_not_reactivated_by_rollback`.
- **Negative tests.** All edges from terminal states, by all actors.
- **Limitations.** Same as NK-INV-013.

### NK-INV-015: Downgrades are explicit, authorized and non-replayable

- **Statement.** A migration target is never weaker than its source in any slot (classification rank,
  security category, presence) unless a downgrade exception is explicitly authorized. Even with an
  exception, the target is never ineligible (not Approved or ApprovedRestricted). Each authorization is
  bound to one migration and one sequence number and cannot be replayed.
- **Scope.** Migration engine; `check_not_weaker`.
- **Preconditions.** A ledger with registered authorities.
- **Expected behavior.** `DowngradeError` or `MigrationError`.
- **Failure conditions.** Silent downgrade; a replayed authorization accepted.
- **Component.** Future `nokitty-migration`. Model: `migration.rs`.
- **Verification.** Refmodel:
  `nk_inv_015_migration_downgrade_requires_explicit_exception_and_is_never_to_ineligible`,
  `nk_inv_015_replayed_authorization_rejected`.
- **Negative tests.** ML-KEM-1024 → ML-KEM-768 without exception; target Disabled with an exception;
  same authorization presented twice.
- **Limitations.** "Weaker" is defined by the registry's ordinal ranking and NIST categories, which is a
  partial order (`DOWNGRADE_RESISTANCE.md` §2).

### NK-INV-016: Policy installation is monotonic

- **Statement.** Within a lineage (policy `id`), an installed policy's version is strictly greater
  than every previously installed version. The mode never changes within a lineage.
- **Scope.** `PolicyStore::install`.
- **Preconditions.** None.
- **Expected behavior.** `InstallError::{LineageMismatch, ModeChange, NonMonotonicVersion}`.
- **Failure conditions.** Older or equal version installed; mode switched.
- **Component.** `nokitty-core::policy`.
- **Verification.** Refmodel: `nk_inv_016_policy_store_is_monotonic_and_mode_preserving`. Port.
- **Negative tests.** Equal version; lower version; operational → research.
- **Limitations.** In-memory only in v0.1. Monotonicity across restarts needs persistent monotonic
  storage (v0.2, `DOWNGRADE_RESISTANCE.md` §4.3).

### NK-INV-017: Provider identity, version and authorization are distinct facts

- **Statement.** The engine authorizes a provider by (id, class, runtime version ∈ accepted ranges).
  A key handle carries the identity of the provider that created it and is usable only with that
  provider.
- **Scope.** G3; `KeyHandle`; dispatch.
- **Preconditions.** Provider initialized and self-tested.
- **Expected behavior.** Deny reasons `ProviderNotAuthorized`, `ProviderClassMismatch`, `ProviderVersionRejected`
  (error kinds `ProviderNotAuthorized`, `ProviderVersionRejected`); foreign handle → `ProviderMismatch`.
- **Failure conditions.** A provider whose version is outside the accepted ranges is used. A foreign handle is
  accepted.
- **Component.** `nokitty-core::policy`, `nokitty`.
- **Verification.** Refmodel: `nk_inv_017_provider_identity_version_and_authorization_are_distinct`.
  Port. Level 5 test 7 (version outside ranges, with the real provider).
- **Negative tests.** OpenSSL 3.0.13 (system build, no PQC), 3.6.x (EOL), 4.2.0 (not yet evaluated).
- **Limitations.** The version reported at runtime is trusted. A tampered `libcrypto` that lies about its
  version is an ADV-8 supply-chain attack (H-3 pinning).

### NK-INV-018: Fail closed

- **Statement.** Every denial and every error maps to a non-zero exit code and a non-success result.
  No code path converts an `Err` into an `Ok`.
- **Scope.** All crates.
- **Preconditions.** None.
- **Expected behavior.** `ErrorKind::exit_code() != 0` for every kind. `From<DenyReason>` is total.
- **Failure conditions.** A success return after an internal failure.
- **Component.** `nokitty-core::errors`, `nokitty-cli`.
- **Verification.** Refmodel: `nk_inv_018_every_denial_maps_to_a_nonzero_failure`. CLI exit-code table
  test. Code review: grep for `unwrap_or`, `ok()`, `.unwrap_or_default()` on security results.
- **Negative tests.** All `DenyReason` variants.
- **Limitations.** None known.

### NK-INV-019: Deterministic test hooks are absent from release builds

- **Statement.** Fixed-randomness interfaces (`ikme` for ML-KEM encapsulation, `deterministic` or fixed
  `rnd` for ML-DSA, seeded DRBGs) exist only behind the `kat-internal` feature. That feature is never
  in `default` and never enabled by `nokitty-cli` or a release build.
- **Scope.** Provider crates; workspace features; release CI.
- **Preconditions.** None.
- **Expected behavior.** Symbols absent from release binaries. The types `KatOnly<T>` are not constructible
  without the feature.
- **Failure conditions.** A release binary that can sign deterministically or encapsulate with fixed
  entropy.
- **Component.** `nokitty-openssl`; Agent 01 CI.
- **Verification.** CI: H-6. Port: `cargo build --release` feature resolution check. **Status: port check
  verified** by `crates/nokitty-cli/tests/release_features.rs` (runs in every `cargo test --workspace`;
  evidence in `ACCEPTANCE.md`). The H-6 release-binary job is not yet in CI.
- **Negative tests.** CI job builds the CLI and asserts `kat-internal` is not in the resolved feature
  set (`cargo tree -e features`).
- **Limitations.** Applications that depend on `nokitty-openssl` directly with the feature can enable it.
  The feature is documented as test-only.

### NK-INV-020: AES-GCM nonces are unique per key

- **Statement.** For each AES-256-GCM key, NoKitty generates every nonce internally as 96 random bits from
  the provider DRBG and performs at most 2^32 seal invocations (SP 800-38D §8.3). The callers never
  supply a nonce. The invocation counter is never decremented, even when a seal fails.
- **Scope.** `AeadKey`, `InvocationBudget`, facade `seal`.
- **Preconditions.** DRBG properly seeded (assumption A4).
- **Expected behavior.** The (2^32 + 1)-th seal returns `KeyInvocationLimitReached`.
- **Failure conditions.** A nonce parameter in any public API; budget refund; non-atomic counter.
- **Component.** `nokitty-core::aead_limits`, `nokitty`.
- **Verification.** Refmodel: `aead_limits::tests::budget_is_exact_and_never_exceeds_standard`,
  `aead_limits::tests::budget_holds_under_concurrency`, `aead_limits::tests::constants_match_standard`.
  Port.
- **Negative tests.** Budget with a small limit, reserved concurrently from many threads.
- **Limitations.** The budget is per in-memory key object. Two independent `AeadKey` objects holding the same key bytes
  have independent budgets. v0.1 prevents this: raw imports cannot seal
  (`allow_seal_with_imported_symmetric_key = false`), and `derive_aead_key` consumes a `KemSharedSecret`
  that only encapsulation (fresh, `Generated`) or decapsulation (reproducible, `Imported`) creates. Cross-process budgets need persistent state (v0.2+).
  The random-nonce collision probability is ≈ q²/2^97 for q seals, about 2^-33 at q = 2^32.

---

## Summary matrix

| ID | Refmodel test | Port required | Other verification | Current status |
|---|---|---|---|---|
| 001 | yes | yes | Level 6 | Verified in refmodel |
| 002 | yes (+compile-fail) | yes | — | Verified in refmodel |
| 003 | yes | yes | — | Verified in refmodel |
| 004 | yes | yes | H-5, H-6 | Verified in refmodel; CI pending |
| 005 | yes, facade layer (+compile-fail) | yes | Level 5 (provider layer) | Facade verified in refmodel; provider layer pending |
| 006 | yes | yes | Levels 3, 5 | Verified in refmodel |
| 007 | yes (+compile-fail) | yes | H-7 | Verified in refmodel |
| 008 | yes | yes | — | Verified in refmodel |
| 009 | yes | yes | — | Verified in refmodel |
| 010 | yes (OID, SPKI, seed-only PKCS#8, FIPS 203 §7.2); PEM not modeled | yes | Levels 5, 6 | Verified in refmodel except PEM |
| 011 | yes | yes | Level 6 | Verified in refmodel |
| 012 | yes | at implementation | — | Verified in refmodel |
| 013 | yes | yes | — | Verified in refmodel |
| 014 | yes (incl. `nk_inv_014_partially_executed_migration_cannot_be_aborted`) | yes | — | Verified in refmodel |
| 015 | yes | at implementation | — | Verified in refmodel |
| 016 | yes | yes | — | Verified in refmodel |
| 017 | yes | yes | Level 5 | Verified in refmodel |
| 018 | yes | yes | CLI test | Verified in refmodel |
| 019 | no | — | H-6 | Specified |
| 020 | yes | yes | — | Verified in refmodel |

"Verified in refmodel" means the property holds for the executable model, at commit time, under
`cargo test --locked`. It is not a statement about the product, which does not yet exist.
