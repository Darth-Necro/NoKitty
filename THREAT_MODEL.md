# NoKitty Cryptographic Threat Model

| Field | Value |
|---|---|
| Author | Agent 03 (cryptographic architecture) |
| Status | PROPOSED (pending owner acceptance) |
| Date | 2026-12-04 |
| Scope | NoKitty v0.1 as frozen in `specifications/RELEASE_V0_1.md`. Deferred subsystems are addressed in §9 so that their threats are recorded before they are designed. |
| Method | Asset-centric enumeration. Each threat is mapped to the invariant that mitigates it (`specifications/SECURITY_INVARIANTS.md`) and to the test that checks the invariant. A threat with no mapped invariant is listed as a residual risk (§8). |

Normative keywords MUST, MUST NOT, SHOULD and MAY follow RFC 2119 and RFC 8174.

## 1. System under analysis

NoKitty v0.1 is a Rust library (`nokitty`) plus a CLI (`nokitty-cli`). Both perform cryptographic
operations by delegating every primitive to an external provider. The operational provider is OpenSSL
3.5 LTS or 4.0/4.1. liboqs is a research-only provider behind a non-default feature. NoKitty
implements no cryptographic primitive itself. It implements:

- identifiers and the algorithm registry;
- the policy engine and its grants;
- encodings (DER, PEM, OID), with strict parsing;
- input validation, including the FIPS 203 §7.2 encapsulation-key check;
- KDF `info` encoding;
- AEAD nonce generation (through the provider DRBG) and invocation budgets;
- the error contract;
- secret containment in Rust memory.

Trust boundaries:

```
 untrusted input ──► [B1] CLI / facade edge ──► [B2] policy engine ──► [B3] provider FFI ──► OpenSSL
 (files, bytes,                                    (nokitty-core)            (nokitty-openssl/ffi)
  key files, args)                                                                     ▲
                                                   [B4] build & supply chain ──────────┘
                                                   [B5] research boundary (nokitty-oqs, feature-gated)
```

| Boundary | What crosses it | Trusted side assumes |
|---|---|---|
| B1 | Bytes from files, stdin, arguments; key files | Nothing about content, length or encoding |
| B2 | Typed requests (algorithm from typed key or explicit `expected` argument) | Requests are well-typed. The engine decides whether they are allowed. |
| B3 | Validated, exact-length buffers plus a `Grant` | The provider implements the standard correctly (assumption A3) |
| B4 | Source code, crates, the OpenSSL tarball, toolchain | Pinned artifacts match their recorded digests |
| B5 | Research provider code | Nothing. Research code is never on the operational path. |

## 2. Assets

| ID | Asset | Security property |
|---|---|---|
| AS-1 | ML-DSA signing keys (seed ξ, 32 bytes) | Confidentiality, integrity, controlled use |
| AS-2 | ML-KEM decapsulation keys (seed d‖z, 64 bytes) | Confidentiality, controlled use |
| AS-3 | Shared secrets from KEM | Confidentiality, single use as KDF input |
| AS-4 | AES-256 keys derived by HKDF | Confidentiality; nonce uniqueness per key |
| AS-5 | Plaintext under AEAD | Confidentiality and integrity |
| AS-6 | Signatures and verification outcomes | Integrity: only valid signatures verify |
| AS-7 | Policy document and its version | Integrity; no rollback |
| AS-8 | Registry classification | Integrity; changes only by release |
| AS-9 | Provider identity and version | Authenticity: the bound provider is the one evaluated |
| AS-10 | Release artifacts and build inputs | Integrity and provenance |
| AS-11 | Public-key bindings to an identity | Out of scope for v0.1 (no PKI). See §9. |

## 3. Adversaries

| ID | Adversary | Capabilities | In scope |
|---|---|---|---|
| ADV-1 | Network/data adversary | Reads, modifies, replays, truncates, reorders any ciphertext, signature, public key or encoded key that NoKitty consumes | Yes |
| ADV-2 | Malicious input author | Crafts any byte string, any length, any DER structure; chooses OIDs and algorithm labels | Yes |
| ADV-3 | Quantum-capable future adversary | Records traffic now. Later runs Shor's algorithm against classical public-key cryptography and Grover-type search against symmetric primitives. | Yes, for algorithm selection only |
| ADV-4 | Local unprivileged user | Reads files with weak permissions; observes process listings and timing at coarse granularity | Partial (key-file permissions only) |
| ADV-5 | Same-host privileged attacker | Reads process memory, core dumps, swap; attaches debuggers | **No** (residual risk R-1) |
| ADV-6 | Microarchitectural side-channel attacker | Cache, branch-predictor and timing measurements, co-resident | **No** for NoKitty code paths that handle no secret-dependent branching. The provider's constant-time properties are inherited (A3, R-3). |
| ADV-7 | Physical attacker | Fault injection, power and EM analysis | **No** |
| ADV-8 | Supply-chain attacker | Compromises a crate, a tarball, a mirror or the CI | Yes, via pinning and verification (§6.6) |
| ADV-9 | Misconfiguration (insider error) | Writes a policy that is ambiguous, too weak, or enables research code | Yes |
| ADV-10 | AI-assisted cryptanalysis | Faster discovery of structural weaknesses | Treated as ADV-3 plus an increased rate of algorithm breaks. Mitigated by agility, not by any claim of resistance (`specifications/AI_RESEARCH_BOUNDARY.md`). |

## 4. Assumptions

| ID | Assumption | Consequence if false |
|---|---|---|
| A1 | ML-KEM is IND-CCA2 secure, under the Module-LWE assumption, at the claimed categories (FIPS 203 §3, overview of the scheme; security categories per FIPS 203 §8, parameter sets) | Confidentiality of AS-3 to AS-5 fails. Agility is the response (§7). |
| A2 | ML-DSA is SUF-CMA secure, under Module-LWE and Module-SIS, at the claimed categories (FIPS 204 §3, overview; strong unforgeability is the stated design goal) | Integrity of AS-6 fails |
| A3 | The pinned OpenSSL build implements FIPS 203/204, SP 800-38D, FIPS 180-4/202 and RFC 5869 correctly. Its decapsulation and signing do not leak secrets through timing to ADV-1. | Every property above fails silently. Mitigation: Level-3 KATs, Level-4 cross-implementation tests and pinning detect functional errors only. They do not detect side channels (R-3). |
| A4 | The provider's DRBG is properly seeded and fork-safe | Nonce reuse (AS-4) and key predictability. Open coordination item C-4 (U-RND-1). |
| A5 | AES-256 and SHA-2/SHA-3 retain their generic security against quantum search at the categories used | Category assignments change |
| A6 | The operating system enforces file permissions and process isolation | ADV-4 reads key files |
| A7 | The Rust compiler and the standard library are correct; `forbid(unsafe_code)` holds outside `ffi/` | Memory-safety guarantees fail |

Assumptions A1 and A2 are standard computational assumptions. NoKitty does not prove them. It cites
them. The reductions are given in the FIPS documents and the referenced literature
(`specifications/MATHEMATICAL_SECURITY_MODEL.md` §3).

## 5. Threat enumeration

STRIDE-style category in parentheses: S spoofing, T tampering, R repudiation, I information
disclosure, D denial of service, E elevation of privilege.

| ID | Threat | Category | Adversary | Mitigation | Invariant | Verification |
|---|---|---|---|---|---|---|
| T-01 | Attacker labels a message with a weaker algorithm so the verifier selects it ("algorithm confusion", cf. JWT `alg` attacks) | S, E | ADV-2 | Algorithm comes from the typed key or the `expected` argument, never from data | NK-INV-009 | `nk_inv_009_verifier_expected_algorithm_overrides_key_metadata` |
| T-02 | Unknown or aliased identifier silently resolves to a default | E | ADV-2, ADV-9 | Exact parsing; no aliases; unknown → error | NK-INV-001 | `nk_inv_001_unknown_identifiers_never_resolve`; `ids::tests::parse_is_exact_no_aliases` |
| T-03 | Provider that has a capability is used without authorization | E | ADV-9 | Unforgeable `Grant` required by every provider method | NK-INV-002 | `nk_inv_002_*` (four tests); compile-fail doctests |
| T-04 | Provider failure triggers fallback to another provider or weaker algorithm | E, T | ADV-1, ADV-9 | One bound provider; no retry; no search | NK-INV-003 | `nk_inv_003_*` |
| T-05 | Research algorithm (non-standard, unreviewed) reaches operational use | E | ADV-9 | Classification gate; mode/class separation; feature gating; CI binary check | NK-INV-004 | `nk_inv_004_research_cannot_enter_operational`; H-6 |
| T-06 | Release of unauthenticated plaintext (decrypt-then-verify, streaming release) | I, T | ADV-1 | One-shot `open`; plaintext returned only after the tag check | NK-INV-005 | Level-5 AEAD tamper suite (`AUTHENTICATED_ENCRYPTION.md` §7) |
| T-07 | Forged or malformed signature accepted; error mapped to success | S | ADV-1, ADV-2 | `verify` returns `Ok(())` only on provider "valid"; every other outcome is `InvalidSignature` | NK-INV-006, NK-INV-018 | `nk_inv_006_*` |
| T-08 | Secret leaks through `Debug`, `Display`, logs, `Clone` copies or serialization | I | ADV-4, ADV-5 | `Secret<T>`: no Clone/Display/serde; redacted Debug; zeroize | NK-INV-007 | `nk_inv_007_secret_debug_is_redacted`; compile-fail doctests |
| T-09 | Key used with another parameter set or another algorithm (cross-parameter confusion) | T, E | ADV-2 | Key bound to one algorithm at creation or import; mismatch denied | NK-INV-008 | `nk_inv_008_key_algorithm_binding` |
| T-10 | Signature context omitted or confused across applications (cross-protocol replay) | S | ADV-1 | Context mandatory (1..=255 bytes); empty only through the named interop constructor | NK-INV-008 | `nk_inv_008_signature_context_bounds` |
| T-11 | Non-canonical DER (BER, trailing data, NULL parameters) accepted, enabling malleability or parser differentials | T | ADV-2 | Strict DER; exact OID; no trailing bytes | NK-INV-010 | `oid::tests::strictness`; Level-6 fuzzing |
| T-12 | Oversized input exhausts memory before validation | D | ADV-2 | Length bounds before allocation; bounded reads | NK-INV-011 | `sizes::tests::*`; `aead_limits::tests::*`; `nk_inv_006_wrong_length_signature_rejected_before_provider` |
| T-13 | Malformed ML-KEM encapsulation key (coefficient ≥ q) accepted | T | ADV-2 | NoKitty-side FIPS 203 §7.2 modulus check before the provider | NK-INV-010 | `fips203::tests::*` |
| T-14 | AES-GCM nonce reuse under one key (catastrophic: authentication key recovery, Joux 2006) | I, T | ADV-1 | Internal random 96-bit nonces; per-key budget 2^32; no nonce parameter in the API | NK-INV-020 | `aead_limits::tests::budget_*` |
| T-15 | AES-GCM accepts a truncated tag (observed in OpenSSL: Agent 02 finding F4) | S, T | ADV-1 | Tag type is `[u8; 16]`; tag length set to exactly 16 before `DecryptFinal` | NK-INV-005 | Level-5 tamper suite, truncated-tag case |
| T-16 | Key used after compromise or revocation for producing operations | E | ADV-9 | Lifecycle gate G6; monotone states | NK-INV-013, NK-INV-014 | `nk_inv_013_and_014_lifecycle_gates_in_policy`; `key_lifecycle::tests::*` |
| T-17 | Policy rollback to an older, weaker version | T, E | ADV-9, ADV-8 | Monotonic version within lineage; mode immutable | NK-INV-016 | `nk_inv_016_policy_store_is_monotonic_and_mode_preserving` |
| T-18 | Downgrade during migration (target weaker than source) | T, E | ADV-9 | `check_not_weaker`; explicit, authorized, non-replayable exception | NK-INV-015 | `nk_inv_015_*` |
| T-19 | Recovery by a single or compromised authority | E | ADV-9, ADV-8 | Threshold ≥ 2 of independent, uncompromised authorities | NK-INV-012 | `nk_inv_012_recovery_requires_independent_quorum` |
| T-20 | A provider of an unaccepted version (pre-PQC, EOL, unknown future line) is used | E | ADV-8, ADV-9 | Version allowlist in policy; G3 | NK-INV-017 | `nk_inv_017_provider_identity_version_and_authorization_are_distinct` |
| T-21 | Key handle from provider A used with provider B | T | ADV-9 | Handles carry the issuing provider identity; mismatch is `ProviderMismatch` | NK-INV-017 | `nk_inv_002_provider_rejects_mismatched_grant`; Level-5 test 8 |
| T-22 | KAT/deterministic hooks (fixed `rnd`, fixed `ikme`) present in a release build | I | ADV-8 | `kat-internal` feature never in `default`; CI check on the release binary | NK-INV-019 | H-6 |
| T-23 | Context-free reuse of a KEM shared secret as a key (no domain separation) | I | ADV-1 | Shared secret is consumed only by HKDF with canonical `info` | NK-INV-008 | `kdf_info::tests::injective_over_adversarial_corpus` |
| T-24 | Error messages or exit codes distinguish failure causes in a way that forms an oracle | I | ADV-1 | Conservative normalization (`ERROR_CONTRACT.md` §4); implicit rejection for ML-KEM | NK-INV-018 | `nk_inv_018_every_denial_maps_to_a_nonzero_failure`; Level-5 implicit-rejection test |
| T-25 | Private-key file readable by other users | I | ADV-4 | CLI refuses keys with `mode & 0o077 != 0`; creates them `0600` with `O_EXCL` | — (CLI requirement NK-CRYPTO-058) | Level-5 test 10 |
| T-26 | Compromised dependency or tarball | T | ADV-8 | Exact pins; `Cargo.lock`; tarball SHA-256 and signature check; `cargo deny` | — (process control) | H-3, H-5, NK-VERIFY-040/041 |
| T-27 | liboqs 0.16.0 SLH-DSA verify over-reads signatures shorter than n bytes (Agent 02 finding F1; fixed upstream in `98e0db3c`, not yet released) | D, I | ADV-2 | Research only. Exact-length check before any FFI call. Process isolation for research tools. | NK-INV-004, NK-INV-011 | Level-5 wrong-length tests; Agent 02 reproducer |
| T-28 | liboqs calls `exit()` on RNG failure (Agent 02 finding F2) | D | — | Research only; never in an operational process | NK-INV-004 | H-6 |
| T-29 | "Harvest now, decrypt later" against classical key exchange | I | ADV-3 | No classical KEM or key agreement is approved; X25519 is Disabled in v0.1 | NK-INV-004 (registry) | `registry::tests::quantum_vulnerable_algorithms_are_never_approved_for_production` |
| T-30 | Repudiation: signer later denies a signature | R | — | Out of scope. ML-DSA provides unforgeability, not non-repudiation as a legal property; there is no timestamping or key-binding PKI in v0.1. | — | — |

## 6. Threat analyses by subsystem

### 6.1 Key establishment (ML-KEM)

- **Chosen-ciphertext attacks.** ML-KEM.Decaps uses the Fujisaki–Okamoto transform with implicit
  rejection (FIPS 203 Alg. 18). A modified ciphertext yields a pseudorandom key K̄ = J(z‖c) rather than
  an error. NoKitty MUST NOT add an explicit check that would reintroduce a decryption-failure oracle.
  Agent 02 executed the implicit-rejection behavior on both providers
  (`docs/development/PROVIDER_IMPLEMENTATION_FINDINGS.md` §2.4).
- **Malformed encapsulation keys.** NoKitty performs the §7.2 modulus check itself (T-13). It does not
  depend on provider behavior, even though OpenSSL also rejects at import (Findings §2.4).
- **Ciphertext binding.** FIPS 203 derives K from m and H(ek), not from c. A protocol that needs
  binding to the ciphertext MUST include c (or its hash) in the KDF `info`
  (`specifications/KEY_ESTABLISHMENT.md`).
- **Timing.** KyberSlash-class division timing leaks affected some Kyber implementations. NoKitty has
  no secret-dependent arithmetic. Provider timing is residual risk R-3.

### 6.2 Signatures (ML-DSA)

- **Context separation.** FIPS 204 §5.2 prepends the context to M′. A mandatory, application-specific
  context prevents cross-protocol signature reuse (T-10).
- **Pure versus pre-hash.** Separate identifiers; HashML-DSA Disabled in v0.1. A signature in one mode
  never verifies in the other (FIPS 204 §5.4).
- **Hedged signing.** The default uses fresh `rnd`. This mitigates fault attacks on deterministic
  signing and side channels that rely on repeated identical computations. Deterministic signing is
  KAT-only (T-22).
- **Malleability.** ML-DSA is designed for strong unforgeability (FIPS 204). NoKitty still treats signatures as
  opaque, exact-length byte strings and does not canonicalize them.

### 6.3 Authenticated encryption (AES-256-GCM)

- **Nonce misuse.** Fatal under GCM (T-14). The API has no nonce argument. Nonces come from the provider DRBG.
  With random 96-bit nonces, SP 800-38D §8.3 limits invocations to 2^32 per key. NoKitty enforces the
  limit with an atomic, non-refundable budget.
- **Tag truncation.** Pinned to 128 bits (T-15).
- **Streaming release.** Not offered in v0.1 (T-6). The one-shot limit is 64 MiB
  (`specifications/RESOURCE_LIMITS.md`).
- **Key commitment.** GCM is not key-committing. A ciphertext can be crafted that decrypts under
  two keys (the partitioning-oracle literature). v0.1 offers no multi-key or password-based decryption, so
  this attack does not apply. Any future envelope format MUST address it
  (`specifications/ENCRYPTED_DATA_FORMATS.md`).

### 6.4 Policy and agility

- Default deny, deny overrides, no wildcards, rejection of ambiguous documents (T-02, T-03, ADV-9).
- Evaluation is pure, so the decision for a request is reproducible (NK-ARCH-004).

### 6.5 FFI boundary

- `unsafe` is confined to `ffi/` modules. Every buffer length is checked against the standard before
  the call and against the output after it (`specifications/FFI_SECURITY.md`).
- The OpenSSL error queue is cleared after every failure, so stale errors are never attributed to a
  later call.

### 6.6 Supply chain

`docs/architecture/SUPPLY_CHAIN.md` gives the full analysis. Summary:

- exact crate pins and a committed lockfile;
- `cargo deny` for advisories, bans, licenses and sources;
- an OpenSSL tarball pinned by SHA-256 and checked against its signature;
- no `openssl-src` vendored build for releases (its bundled 3.5 lags upstream);
- reproducible-build instructions.

## 7. Cryptographic-break response (agility as mitigation)

If A1 or A2 fails for a parameter set, or a provider defect is found, the response is a policy and
registry change, never a code fallback:

1. Registry release reclassifies the algorithm: Approved → Deprecated (consume-only) or Disabled.
2. A new policy version removes the Allow rules.
3. Keys migrate under `specifications/MIGRATION_ENGINE.md`.

`specifications/CRYPTO_AGILITY.md` gives the boundaries. The design point is that a break requires no
API change, because the API never names a default algorithm implicitly (`PUBLIC_API.md` §4).

## 8. Residual risks (accepted for v0.1, stated in `docs/security/SECURITY_LIMITATIONS.md`)

| ID | Risk | Why accepted | Revisit |
|---|---|---|---|
| R-1 | Memory disclosure to a privileged local attacker (ADV-5): copies inside OpenSSL, swap, core dumps, registers | Outside the capability of a user-space library. Zeroize covers Rust-owned buffers only (Agent 02 Findings §4). | When an OS-backed key store is designed |
| R-2 | No independent cryptographic review of NoKitty | No funding or engagement yet | Before any maturity above Experimental development (`SECURITY_CLAIMS.md`) |
| R-3 | Provider side channels (timing, cache) | Inherited from OpenSSL. NoKitty cannot test constant-time behavior in CI with confidence. | A dudect/ctgrind-style research job (`VERIFICATION_STRATEGY.md` Level 8) |
| R-4 | DRBG fork safety unconfirmed (A4, C-4) | Documented assumption | When C-4 is closed |
| R-5 | Provider zeroization on free unconfirmed (C-5) | Documented assumption | When C-5 is closed |
| R-6 | Platforms other than Linux untested | Linux AArch64 runs the native provider suite in CI as a non-blocking job: first green run 48253460129 (job 148129315116, commit `116b9f8`, OpenSSL 3.5.10, `check-mandatory-tests: 280 tests passed, 0 ignored`). macOS is non-blocking and had not yet passed on 2026-12-09; Windows is not tested. | When AArch64 is blocking after several green runs, and when macOS and Windows pass |
| R-7 | Lattice assumptions are younger than RSA/ECC assumptions | Mitigated partially by SLH-DSA (hash-based) planned for v0.2 and by hybrid constructions once standardized | Each registry release |
| R-8 | No public-key authentication (PKI, trust anchors) in v0.1 | Applications must bind keys to identities themselves | `specifications/TRUST_MANAGEMENT.md`, v0.2+ |

## 9. Threats recorded for deferred subsystems

| Subsystem | Principal threats | Where addressed |
|---|---|---|
| Envelope / file encryption | Key commitment; header malleability; algorithm downgrade in headers; truncation of chunked streams | `specifications/ENCRYPTED_DATA_FORMATS.md` |
| Hybrid KEM | Combiner that fails if one component fails; component-key reuse across combiners | `specifications/HYBRID_CRYPTOGRAPHY.md` |
| External policies | Unsigned or replayed policy; authority-key compromise | `specifications/TRUST_MANAGEMENT.md`, `specifications/DOWNGRADE_RESISTANCE.md` |
| Migration | Partial migration leaving mixed state; rollback to a compromised source | `specifications/MIGRATION_ENGINE.md` |
| Recovery | Collusion below threshold; social engineering of authorities | `specifications/RECOVERY_ENGINE.md` |
| Discovery and inventory | Scanner executes untrusted code; inventory leaks secrets | `specifications/DISCOVERY_AND_INVENTORY.md` |
| Intelligence feed | Poisoned advisories that trigger unauthorized changes | `specifications/CRYPTOGRAPHIC_INTELLIGENCE.md` |
| AI components | Model output treated as authority | `specifications/AI_RESEARCH_BOUNDARY.md` |

## 10. Review

The model is re-reviewed:

- on every registry release;
- on every change to a trust boundary;
- whenever a provider version line is added;
- after any security finding against NoKitty or a provider.

## References

- NIST FIPS 203, FIPS 204, FIPS 205 (2024-08-13).
- NIST SP 800-38D (2007), §5.2.1.2 and §8.
- A. Joux, "Authentication Failures in NIST version of GCM", comment to NIST, 2006.
- NIST SP 800-227 (final 2025-09-18), recommendations for KEMs.
- NIST IR 8547 (final), transition to post-quantum cryptography.
- Agent 02 evidence: `docs/development/PROVIDER_IMPLEMENTATION_FINDINGS.md` (findings F1–F8).
