# Architecture Requirements Registry

| Field | Value |
|---|---|
| Author | Agent 03 |
| Status | PROPOSED (pending owner acceptance). Extends Agent 01's `REQUIREMENTS.md` (NK-FND-*) and sits beside Agent 02's `docs/development/PROVIDER_REQUIREMENTS.md` (NK-PROV-*). No identifier is reused or aliased. |
| Date | 2026-12-04 |
| Status tracking | Evidence is recorded in `ACCEPTANCE.md` (Agent 01's ledger), not here |

Column **Rel.** gives the release that must satisfy the requirement: 0.1, a later version, or R
(research only). Column **Verify** names the verification level (`VERIFICATION_STRATEGY.md` §2) or the
test.

Identifier rules:

- Identifiers are stable.
- A withdrawn requirement keeps its number with status "withdrawn".
- New requirements take the next free number in their namespace.

## NK-ARCH: architecture

| ID | Requirement | Source | Rel. | Verify |
|---|---|---|---|---|
| NK-ARCH-001 | The crate graph is acyclic and exactly as in `CRATE_ARCHITECTURE.md` §3 | CRATE_ARCHITECTURE | 0.1 | H-5 |
| NK-ARCH-002 | `nokitty-core`, `nokitty` and `nokitty-cli` are `#![forbid(unsafe_code)]` | CRATE_ARCHITECTURE §2 | 0.1 | L1 |
| NK-ARCH-003 | `unsafe` appears only in `src/ffi/` of provider crates, each block with a SAFETY comment; inventory maintained | FFI_SECURITY, ADR-0101 | 0.1 | L1, review |
| NK-ARCH-004 | Policy evaluation is a pure, deterministic function of (policy, request) | POLICY_ENGINE §2 | 0.1 | `nk_arch_004_evaluation_is_deterministic` |
| NK-ARCH-005 | Capability never implies authorization | ALGORITHM_REGISTRY §2 | 0.1 | `nk_inv_002_*` |
| NK-ARCH-006 | All randomness comes from the provider DRBG; NoKitty has no RNG of its own | RANDOMNESS §1–§3 | 0.1 | Review; grep for RNG crates (H-5) |
| NK-ARCH-007 | The facade is the only crate applications depend on; provider types never appear in its public API | PUBLIC_API §5 | 0.1 | `cargo public-api` review / L1 |
| NK-ARCH-008 | The reference model is never a dependency of a product crate and keeps running in CI as the oracle | CRATE_ARCHITECTURE §5 | 0.1 | H-10 |
| NK-ARCH-009 | Operational and research modes are disjoint policy lineages | POLICY_ENGINE §8 | 0.1 | `nk_inv_004_*`, `nk_inv_016_*` |
| NK-ARCH-010 | No mandatory external service; no network access by any v0.1 crate | Mission; CRYPTOGRAPHIC_INTELLIGENCE §2 | 0.1 | H-5 (no network crates) |
| NK-ARCH-011 | Secret material crosses the provider boundary only as shared secrets, seeds on explicit export, KDF output and plaintext | SECRET_HANDLING §1 | 0.1 | Review; H-7 |
| NK-ARCH-012 | No `serde`, `log` or `tracing` dependency in `nokitty-core` | CRATE_ARCHITECTURE §2 | 0.1 | H-5 |
| NK-ARCH-013 | Security limitations documented and consistent with the threat model and claims | THREAT_MODEL §8, SECURITY_CLAIMS | 0.1 | Review (S15) |
| NK-ARCH-014 | No AI component in any cryptographic decision or runtime path | AI_RESEARCH_BOUNDARY §2 | 0.1 | Review |

## NK-CRYPTO: primitives and providers

| ID | Requirement | Source | Rel. | Verify |
|---|---|---|---|---|
| NK-CRYPTO-001 | One canonical, exact, case-sensitive identifier per algorithm and parameter set; no aliases | ALGORITHM_REGISTRY §1 | 0.1 | `ids::tests::*`, `nk_inv_001_*` |
| NK-CRYPTO-002 | The registry classifies every algorithm exactly once; unknown → Unknown | ALGORITHM_REGISTRY §3 | 0.1 | `registry::tests::registry_covers_every_algorithm_exactly_once` |
| NK-CRYPTO-003 | Quantum-vulnerable algorithms are never Approved | ALGORITHM_REGISTRY §3 | 0.1 | `registry::tests::quantum_vulnerable_algorithms_are_never_approved_for_production` |
| NK-CRYPTO-010 | ML-KEM-768 and ML-KEM-1024 KeyGen/Encaps/Decaps through the provider; ML-KEM-512 restricted | KEY_ESTABLISHMENT | 0.1 | L3 ACVP |
| NK-CRYPTO-011 | NoKitty performs the FIPS 203 §7.2 type and modulus check on every imported `ek` | KEY_ESTABLISHMENT §4 | 0.1 | `fips203::tests::*`, N-2 |
| NK-CRYPTO-012 | Decapsulation passes implicit rejection through unchanged; no explicit rejection signal is added | KEY_ESTABLISHMENT §5, ERROR_CONTRACT | 0.1 | N-3 |
| NK-CRYPTO-013 | Ciphertext length is checked exactly before the provider | KEY_ESTABLISHMENT §4 | 0.1 | N-1 |
| NK-CRYPTO-014 | Shared secrets are `Secret`-wrapped and used only as KDF input | KEY_ESTABLISHMENT §6, SECRET_HANDLING §2 | 0.1 | Type review |
| NK-CRYPTO-015 | KeyGen retains the seed (`retain_seed`) so seed-only export is possible | KEY_FORMATS §2 | 0.1 | L3 keyGen + export round trip |
| NK-CRYPTO-016 | Encapsulation with fixed entropy (`ikme`) exists only under `kat-internal` | RANDOMNESS §5 | 0.1 | H-6 |
| NK-CRYPTO-020 | ML-DSA-65 and ML-DSA-87 pure-mode KeyGen/Sign/Verify; ML-DSA-44 restricted | DIGITAL_SIGNATURES §1 | 0.1 | L3 ACVP |
| NK-CRYPTO-021 | Hedged signing by default; deterministic signing only under `kat-internal` | DIGITAL_SIGNATURES §4 | 0.1 | H-6 |
| NK-CRYPTO-022 | Signature context mandatory, 1..=255 bytes; empty only via the named interop constructor | DIGITAL_SIGNATURES §3 | 0.1 | `nk_inv_008_signature_context_bounds` |
| NK-CRYPTO-023 | Verification requires an expected algorithm | DIGITAL_SIGNATURES §5 | 0.1 | `nk_inv_009_*` |
| NK-CRYPTO-024 | Signature length checked exactly before the provider | DIGITAL_SIGNATURES §5 | 0.1 | `nk_inv_006_wrong_length_signature_rejected_before_provider` |
| NK-CRYPTO-025 | Every non-valid verification outcome is `InvalidSignature` | ERROR_CONTRACT | 0.1 | `nk_inv_006_invalid_signature_never_succeeds` |
| NK-CRYPTO-026 | HashML-DSA and SLH-DSA are not executable in v0.1 (Disabled) | ALGORITHM_REGISTRY §3 | 0.1 | `nk_inv_002_classification_table_snapshot` |
| NK-CRYPTO-027 | Context string passed to the provider for both Sign and Verify (`set_context_string`) | DIGITAL_SIGNATURES §3 | 0.1 | N-4 (wrong context) |
| NK-CRYPTO-030 | SHA-256/384/512, SHA3-256/512 digests; SHAKE128/256 restricted | ALGORITHM_REGISTRY §3 | 0.1 | L3 |
| NK-CRYPTO-031 | AES-256-GCM with 96-bit nonce and 128-bit tag only | AUTHENTICATED_ENCRYPTION §1 | 0.1 | L3, N-6 |
| NK-CRYPTO-032 | Nonces generated internally; no nonce parameter in any public API | AUTHENTICATED_ENCRYPTION §2 | 0.1 | API review |
| NK-CRYPTO-033 | Per-key invocation budget of 2^32, atomic, never refunded | AUTHENTICATED_ENCRYPTION §2 | 0.1 | `aead_limits::tests::*`, N-7 |
| NK-CRYPTO-034 | Plaintext returned only after full tag verification | AUTHENTICATED_ENCRYPTION §4 | 0.1 | N-6 |
| NK-CRYPTO-035 | Imported AES keys cannot seal unless the policy flag is set | AUTHENTICATED_ENCRYPTION §2 item 4 | 0.1 | `nk_pol_imported_symmetric_key_cannot_seal_by_default`, N-8 |
| NK-CRYPTO-036 | HKDF-SHA-256/384/512 with canonical `info` (layout v1) | KEY_DERIVATION | 0.1 | RFC 5869 A.1–A.3; `kdf_info::tests::*` |
| NK-CRYPTO-040 | `nokitty-core::provider` equals `contract.rs` up to the allowed substitutions | PROVIDER_CONTRACT §5 | 0.1 | Diff review |
| NK-CRYPTO-041 | Every provider method calls `check_grant` first | PROVIDER_CONTRACT §5 | 0.1 | `nk_inv_002_provider_rejects_mismatched_grant` |
| NK-CRYPTO-042 | `Grant` is unforgeable outside `nokitty-core` (no public constructor, no Clone) | POLICY_ENGINE §6 | 0.1 | Compile-fail doctests |
| NK-CRYPTO-043 | Key handles carry their provider identity; foreign handles → `ProviderMismatch` | PROVIDER_CONTRACT §5 | 0.1 | N-11 |
| NK-CRYPTO-044 | Provider errors are normalized per the mapping table; no `Err` → `Ok` | PROVIDER_CONTRACT §6 | 0.1 | `nk_inv_018_*` |
| NK-CRYPTO-045 | Capabilities are reported only after passing self-tests | PROVIDER_CONTRACT §4 | 0.1 | Provider init test with injected failure |
| NK-CRYPTO-050 | OpenSSL accepted runtime versions: [3.5.0, 3.6.0) ∪ [4.0.0, 4.2.0); everything else rejected | PROVIDER_CONTRACT §3.1 | 0.1 | N-10 |
| NK-CRYPTO-051 | Private `OSSL_LIB_CTX`; only the `default` provider loaded into it | PROVIDER_CONTRACT §4 | 0.1 | Integration test with an extra provider in the global context |
| NK-CRYPTO-052 | Every fetch uses property query `provider=default` | PROVIDER_CONTRACT §4 | 0.1 | Review; same test |
| NK-CRYPTO-053 | The runtime library version is read (not header version) | PROVIDER_CONTRACT §4 | 0.1 | Review |
| NK-CRYPTO-054 | Binding: `openssl` ≥ 0.10.79 (pinned exactly; 0.10.82 verified), `openssl-sys` 0.9.118, plus minimal FFI for encapsulate/decapsulate and `EVP_PKEY_CTX_new_from_pkey` | ADR-0101 | 0.1 | `Cargo.lock`; UNSAFE_INVENTORY |
| NK-CRYPTO-055 | The OpenSSL error queue is cleared after every failure | PROVIDER_CONTRACT §6 | 0.1 | Test: failure then success, no stale error |
| NK-CRYPTO-056 | Contexts (`EVP_PKEY_CTX`, `EVP_CIPHER_CTX`) are per call, never cached or shared | PROVIDER_CONTRACT §4 | 0.1 | Review |
| NK-CRYPTO-057 | liboqs only as a research-class provider behind `research-oqs`; dynamically linked; exact-length checks before every call | PROVIDER_CONTRACT §3.2, RESEARCH_CHARTER RC-4/5 | R | H-4, H-6 |
| NK-CRYPTO-058 | CLI writes private keys 0600 with `O_EXCL`; refuses to read keys with any group/other permission bit (fstat on the open descriptor) | PUBLIC_API §6, STATE_MODELS §8 | 0.1 | N-14 |

## NK-POL: policy engine

| ID | Requirement | Source | Rel. | Verify |
|---|---|---|---|---|
| NK-POL-001 | Default deny | POLICY_ENGINE §5 G5 | 0.1 | `nk_pol_restricted_requires_explicit_rule_and_deny_overrides` |
| NK-POL-002 | Deny overrides allow | G5 | 0.1 | same |
| NK-POL-003 | Rules name one concrete algorithm; no wildcards | §3 | 0.1 | Type structure |
| NK-POL-004 | Ambiguous, conflicting or duplicate documents are rejected as a whole | §4 | 0.1 | `nk_pol_validation_rejects_ambiguity` |
| NK-POL-005 | Gate order G0–G7 as specified; first failing gate determines the reason | §5 | 0.1 | `nk_inv_017_*`, `nk_inv_002_capability_is_not_authorization_exhaustive` |
| NK-POL-006 | Legacy and deprecated algorithms allow consuming operations only, even in hand-built policies | §4, G2 | 0.1 | `nk_pol_legacy_is_consume_only_even_if_policy_is_hand_built` |
| NK-POL-007 | ApprovedRestricted requires an explicit rule and never appears in defaults | ALGORITHM_REGISTRY §2 | 0.1 | `registry::tests::defaults_are_only_approved` |
| NK-POL-008 | Time is an explicit input; `not_after` without `now` → deny | G0 | 0.1 | `nk_pol_time_is_an_explicit_input` |
| NK-POL-009 | `min_category` floor enforced for categorized algorithms | G4 | 0.1 | `nk_inv_002_capability_is_not_authorization_exhaustive` |
| NK-POL-010 | Key gate: presence, algorithm binding, lifecycle, imported-key seal flag | G6 | 0.1 | `nk_inv_008_*`, `nk_inv_013_*`, `nk_pol_imported_*` |
| NK-POL-011 | Policy installation is monotonic and mode-preserving | §9 | 0.1 | `nk_inv_016_*` |
| NK-POL-012 | Built-in profiles `nokitty-default` v1 and `nokitty-strict` v1 exactly as specified | §8 | 0.1 | Snapshot test (port) |
| NK-POL-013 | External policies are signed by a dedicated ML-DSA-87 policy-authorization key with context `nokitty.policy.v1` | TRUST_MANAGEMENT §3 | 0.2 | Design review |
| NK-POL-014 | Highest installed version persisted (release floor plus `not_after` window) | DOWNGRADE_RESISTANCE §4.3 | 0.2 | Design review |

## NK-KEY: key lifecycle

| ID | Requirement | Source | Rel. | Verify |
|---|---|---|---|---|
| NK-KEY-001 | Lifecycle states and permitted operations per `KeyState::permits` | KEY_LIFECYCLE §3 | 0.1 | `nk_inv_013_*`, `key_lifecycle::tests::*` |
| NK-KEY-002 | No transition back to a usable state from Retired, Revoked, Compromised or Destroyed | KEY_LIFECYCLE §4 | 0.1 | `key_lifecycle::tests::no_path_back_to_usable_states` |
| NK-KEY-003 | Only the Owner activates; untrusted actors take no edge | STATE_MODELS §5 | 0.1 | `key_lifecycle::tests::only_owner_activates`, `untrusted_actor_can_take_no_edge` |
| NK-KEY-004 | One role, one algorithm, one parameter set per key | KEY_LIFECYCLE §2 | 0.1 | `nk_inv_008_key_algorithm_binding` |
| NK-KEY-005 | Persistent, append-only, signed key-state event log | KEY_LIFECYCLE §8 | 0.2 | Design review |

## NK-FMT: formats

| ID | Requirement | Source | Rel. | Verify |
|---|---|---|---|---|
| NK-FMT-001 | Strict DER: definite minimal lengths, no trailing bytes, no unknown fields | KEY_FORMATS §3.1 | 0.1 | N-12, L6 |
| NK-FMT-002 | AlgorithmIdentifier OID exact; parameters absent | KEY_FORMATS §3.2 | 0.1 | N-12 |
| NK-FMT-003 | Inner key lengths exact per parameter set | KEY_FORMATS §3.3 | 0.1 | N-12 |
| NK-FMT-004 | PKCS#8 private keys seed-only; expanded and `both` forms rejected | KEY_FORMATS §2 | 0.1 | N-12 |
| NK-FMT-005 | After private-key import, the derived public key matches any supplied public key | KEY_FORMATS §3.5 | 0.1 | Unit test |
| NK-FMT-006 | PEM per RFC 7468, exact labels | KEY_FORMATS | 0.1 | N-13 |
| NK-FMT-007 | Any future encrypted format meets EF-1..EF-10 | ENCRYPTED_DATA_FORMATS §2 | 0.3 | Design review |

## NK-AGILITY

| ID | Requirement | Source | Rel. | Verify |
|---|---|---|---|---|
| NK-AGILITY-001 | Algorithm defaults live only in versioned built-in policies | CRYPTO_AGILITY §4 | 0.1 | Review |
| NK-AGILITY-002 | Provider replacement only via a new `Context` and policy version; no call-time selection | CRYPTO_AGILITY §2.1 | 0.1 | `nk_inv_003_*` |
| NK-AGILITY-003 | Raising a classification needs an ADR and evidence; lowering may be done on security grounds alone | ALGORITHM_REGISTRY §6 | 0.1 | Process |
| NK-AGILITY-004 | No hybrid or composite construction is approved without a published RFC (or equivalent final standard) and proof | HYBRID_CRYPTOGRAPHY §3 | 0.3 | Registry review |

## NK-MIG: migration

| ID | Requirement | Source | Rel. | Verify |
|---|---|---|---|---|
| NK-MIG-001 | Migration follows the phase machine of `migration.rs` | MIGRATION_ENGINE §3 | 0.4 | Refmodel port |
| NK-MIG-002 | Not-weaker check; downgrade only with an explicit exception; never to an ineligible target | DOWNGRADE_RESISTANCE §5 | 0.4 | `nk_inv_015_*` |
| NK-MIG-003 | Authorization bound to id, from, to and a strictly increasing sequence | MIGRATION_ENGINE M-3 | 0.4 | `nk_inv_015_replayed_authorization_rejected` |
| NK-MIG-004 | No rollback to a compromised or ineligible source, or after retirement | M-6 | 0.4 | `nk_inv_014_compromised_mechanism_not_reactivated_by_rollback` |
| NK-MIG-005 | No abort after partial execution | M-7 | 0.4 | `nk_inv_014_partially_executed_migration_cannot_be_aborted` |

## NK-REC: recovery

| ID | Requirement | Source | Rel. | Verify |
|---|---|---|---|---|
| NK-REC-001 | Threshold t ≥ 2, t ≤ n, no duplicate authorities | RECOVERY_ENGINE §3 | 0.4 | `nk_inv_012_*` |
| NK-REC-002 | Ineligibility propagates from a compromised registrar | R-5 | 0.4 | `nk_inv_012_*` |
| NK-REC-003 | Containment needs no quorum; restoration does | RECOVERY_ENGINE §2 | 0.4 | Design review |
| NK-REC-004 | Approvals are independent ML-DSA-87 signatures, counted, with context `nokitty.recovery.v1` | RECOVERY_ENGINE §5 | 0.4 | Design review |

## NK-TRUST

| ID | Requirement | Source | Rel. | Verify |
|---|---|---|---|---|
| NK-TRUST-001 | v0.1 makes no identity-binding claim; documentation says so | TRUST_MANAGEMENT §2 | 0.1 | Review (S15) |
| NK-TRUST-002 | Trust anchors are configured, never discovered or taken from data | TRUST_MANAGEMENT §4 | 0.2 | Design review |
| NK-TRUST-003 | Intelligence records and AI outputs never change trust, policy, registry or key state | CRYPTOGRAPHIC_INTELLIGENCE §5, AI_RESEARCH_BOUNDARY | All | Review |

## NK-RES: resources

| ID | Requirement | Source | Rel. | Verify |
|---|---|---|---|---|
| NK-RES-001 | Exact-length checks precede allocation and provider calls | RESOURCE_LIMITS §1 | 0.1 | `sizes::tests::*`, N-1 |
| NK-RES-002 | AEAD one-shot ≤ 64 MiB, AAD ≤ 64 KiB, GCM maximum plaintext ≤ 2^36 − 32 bytes | RESOURCE_LIMITS, AUTHENTICATED_ENCRYPTION | 0.1 | `aead_limits::tests::sizes` |
| NK-RES-003 | CLI reads input with a bound (`take(limit + 1)`) | RESOURCE_LIMITS §2 | 0.1 | N-14 |
| NK-RES-004 | All size arithmetic is checked | RESOURCE_LIMITS §1 | 0.1 | clippy `arithmetic_side_effects` in core (proposal) |

## NK-VERIFY

| ID | Requirement | Source | Rel. | Verify |
|---|---|---|---|---|
| NK-VERIFY-001 | Level-1 static checks green on the release commit | VERIFICATION_STRATEGY §2 | 0.1 | CI |
| NK-VERIFY-002 | CLI installable with `--locked`; commands and exit codes as specified | PUBLIC_API §6 | 0.1 | CI smoke tests |
| NK-VERIFY-010 | Level-5 negative suite N-1..N-15 passes with exact kinds | VERIFICATION_STRATEGY §3 | 0.1 | CI |
| NK-VERIFY-020 | Every vector file has a provenance manifest; no expected value from the implementation under test | VERIFICATION_STRATEGY §4 | 0.1 | Review |
| NK-VERIFY-030 | Level-4 interoperability recorded (operational blocking; research non-blocking) | VERIFICATION_STRATEGY §2.4 | 0.1 | CI artifacts |
| NK-VERIFY-040 | Documented, pinned, signature-verified OpenSSL build and toolchain pin | SUPPLY_CHAIN §3 | 0.1 | H-3 |
| NK-VERIFY-041 | `cargo deny` green; native-library attribution complete | SUPPLY_CHAIN §2 | 0.1 | CI, `THIRD_PARTY_LICENSES.md` |
| NK-VERIFY-050 | Fuzz targets of `VERIFICATION_STRATEGY.md` §2.5 exist and run nightly | §2.5 | 0.2 (targets 0.1) | H-8 |
| NK-VERIFY-060 | Independent cryptographic review before maturity M-2 | SECURITY_CLAIMS §2 | M-2 | Report |
