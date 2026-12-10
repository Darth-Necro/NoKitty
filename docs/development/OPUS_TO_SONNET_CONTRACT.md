# Implementation Contract: Agent 03 → Agent 02

| Field | Value |
|---|---|
| Issued by | Agent 03 (cryptographic architecture) |
| For | Agent 02 (provider and systems implementation) |
| Status | BINDING: the owner accepted ADR-0101 to ADR-0111 on 2026-12-04 (ADR-0101 with amendment A1, the owned-FFI binding). Changes are announced in this file. |
| Date | 2026-12-04 |
| Baseline | Agent 01 foundation PR #2 (`claude/dreamy-cerf-22mhbs`): edition 2024, Rust 1.97.0, workspace lints `unsafe_code = "deny"`, clippy pedantic |

Agent 02 implements against this contract. Where the contract is silent on a security-relevant choice,
**stop and raise a coordination item** (§20). Do not decide it.

## 1. Approved crate boundaries

`docs/architecture/CRATE_ARCHITECTURE.md` §2–§3. Create these crates:

- `nokitty-core` (Agent 03 delivers the policy, registry and codec port; Agent 02 may create the crate
  skeleton and the provider-trait module first);
- `nokitty-openssl`;
- `nokitty`;
- `nokitty-oqs` (behind the feature `research-oqs`).

## 2. Required Rust interfaces

Copy `reference-models/nokitty-refmodel/src/contract.rs` into `nokitty-core::provider` **verbatim**.
Two substitutions only:

- `Secret<T>` gains zeroize;
- `Grant` is imported from `nokitty_core::policy`.

Satisfy the workspace lint set: add `# Errors` docs and `#[must_use]` where clippy pedantic requires
them. Pedantic findings are not grounds to change the interface.

Port these tests to `nokitty-core`:

- `ids.rs`, `registry.rs`, `policy.rs`, `errors.rs`, `oid.rs`, `kdf_info.rs`, `fips203.rs`, `sizes.rs`,
  `aead_limits.rs`, `key_lifecycle.rs`;
- `tests/invariants.rs`;
- the four compile-fail doctests. Verify their error codes on stable by compiling each case, because
  stable rustdoc does not check `compile_fail` codes.

Porting is Agent 03's task (C-1). Agent 02 consumes the result.

## 3. Approved algorithms and parameter sets

`specifications/ALGORITHM_REGISTRY.md` §3.1, which lists:

- ML-KEM-768 and ML-KEM-1024 (ML-KEM-512 restricted);
- ML-DSA-65 and ML-DSA-87, pure mode (ML-DSA-44 restricted);
- AES-256-GCM;
- SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-512;
- SHAKE128 and SHAKE256 (restricted);
- HKDF-SHA-256, HKDF-SHA-384, HKDF-SHA-512.

**Do not implement:**

- HashML-DSA;
- SLH-DSA;
- X25519;
- Ed25519;
- any hybrid;
- any non-FIPS post-quantum algorithm.

## 4. Provider selection requirements

The `Context` binds providers in policy order, once (`PROVIDER_CONTRACT.md` §8). There is no
call-time search and no retry. The enforcement model is `dispatch.rs`.

## 5. Provider initialization requirements (OpenSSL)

1. `openssl` ≥ 0.10.79 and `openssl-sys` ≥ 0.9.118, pinned exactly (`=0.10.82` and `=0.9.118` are the
   versions Agent 02 executed). Build against OpenSSL ≥ 3.5 (`cfg(ossl350)`). Use the safe APIs that exist:
   `PKey::private_key_from_seed` (takes a `LibCtxRef` and a property query), `seed_into`,
   `PkeyCtxRef::set_context_string`. These are verified in the 0.10.82 source (`docs/process/AGENT_03_REVIEW.md` RV-1).
2. Create a private `OSSL_LIB_CTX` and load the `default` provider into it. Every fetch uses the
   property query `"provider=default"`. If a rust-openssl API cannot take a library context plus a
   property query for some operation, use `openssl-sys` in `src/ffi/` for that call
   (`FFI_SECURITY.md` §1).
3. Read the runtime version. Reject versions outside [3.5.0, 3.6.0) ∪ [4.0.0, 4.2.0).
4. Run the self-tests (`PROVIDER_CONTRACT.md` §4.2) and report only the capabilities that passed.
5. Set and verify `ml-kem.retain_seed` and `ml-dsa.retain_seed` = true. Restrict `input_formats` to seed
   forms on import.

## 6. Secret-bearing data types

`Secret<T>`, `SharedSecret`, `MlKemSeed`, `MlDsaSeed`, `Aes256Key`, `SecretVec`
(`SECRET_HANDLING.md` §2). Seeds are exported by `seed_into` into a `Secret`-owned buffer.

## 7. FFI safety requirements

`FFI_SECURITY.md` §2–§3. In short:

- `unsafe` only in `src/ffi/`;
- every block has a `// SAFETY:` comment covering each applicable item;
- output sizes come from the standard and are checked after the call;
- `UNSAFE_INVENTORY.md` is maintained.

The expected FFI surface is `EVP_PKEY_encapsulate_init`, `EVP_PKEY_encapsulate`,
`EVP_PKEY_decapsulate_init`, `EVP_PKEY_decapsulate`, `EVP_PKEY_CTX_new_from_pkey` (not declared by
`openssl-sys` 0.9.118; Agent 02 declared it by hand in the probes), plus any library-context fetch helper
that C-6 identifies.

## 8. Input validation requirements

| Input | Requirement | Spec |
|---|---|---|
| ML-KEM `ek` | Exact length + **NoKitty-side** §7.2 modulus check before the provider | `KEY_ESTABLISHMENT.md` §4 |
| ML-KEM `ct` | Exact length before the provider | same |
| ML-DSA `pk` / `sig` | Exact length (signatures before the provider) | `DIGITAL_SIGNATURES.md` §5 |
| ctx | 1..=255 (empty only through the interop constructor) | same §3 |
| SPKI / PKCS#8 | Strict DER, OID exact, parameters absent, seed-only private keys | `KEY_FORMATS.md` §3 |

## 9. Error-handling requirements

`ERROR_CONTRACT.md`. Use the mapping table in `PROVIDER_CONTRACT.md` §6. Clear the OpenSSL error queue
after every failure. No `Err` → `Ok` conversions.

## 10. Resource limits

`RESOURCE_LIMITS.md` §1–§2. Use checked arithmetic. Read CLI input with a bound (`take(limit+1)`).

## 11. Authorization behavior

Every provider method calls `check_grant` first. The facade evaluates the policy before every call. The
AEAD budget is reserved before `seal`. `Seal` with an imported AES key is denied unless the policy flag
is set.

## 12. Research isolation requirements

- `nokitty-oqs` is behind the `research-oqs` feature of `nokitty`. It is not in `default`.
- Its provider class is `Research`.
- It never appears in `nokitty-default` or `nokitty-strict`.
- The `kat-internal` feature is never in `default` and never enabled by `nokitty-cli`.

## 13. Required negative tests (minimum)

For each approved algorithm, every test below MUST assert the exact `ErrorKind`, and MUST assert zero
plaintext or zero success where applicable:

1. Wrong-length key, ciphertext, signature, nonce and tag.
2. ML-KEM `ek` with a coefficient equal to 3329 at index 0 and at the last index.
3. Tampered ML-KEM `ct` returns `Ok` with a different secret (implicit rejection).
4. Signature tests:
   - verify with the wrong context;
   - with the wrong message;
   - with a key for the wrong parameter set (the provider is not called);
   - with one flipped bit at the start, middle and end;
   - with an all-zero signature of the correct length.
5. The AEAD tamper suite (`AUTHENTICATED_ENCRYPTION.md` §7).
6. Policy-denied algorithm: zero provider calls.
7. A provider version outside the accepted ranges is rejected.
8. A foreign key handle gives `ProviderMismatch`.
9. Malformed DER:
   - truncated input, trailing bytes, NULL parameters, unknown OID, wrong inner length;
   - an expanded or `both` private-key form is rejected.
10. A private-key file with mode 0644 is refused by the CLI.

## 14. Known-answer test requirements

`VERIFICATION_STRATEGY.md` §4. Sources:

- NIST ACVP-Server `gen-val/json-files` for ML-KEM (`keyGen`, `encapDecap`), ML-DSA (`keyGen`,
  `sigGen`, `sigVer`), SHA-2, SHA-3, AES-GCM and HKDF where available;
- RFC 5869 Appendix A.

Every vector file needs a provenance manifest. Never generate expected values with the implementation
under test.

## 15. Interoperability requirements

Record, do not assume:

- NoKitty SPKI and PKCS#8 against the `openssl pkey` / `genpkey` CLI from the pinned build;
- research job: OpenSSL ↔ liboqs cross-encaps and cross-verify.

## 16. Initial release exclusions

`RELEASE_V0_1.md` §2. No file encryption command, no envelope, no vault, no hybrid.

## 17. Requirement identifiers

`specifications/ARCHITECTURE_REQUIREMENTS.md`. Reference the IDs in commits and in `ACCEPTANCE.md`
entries.

## 18. Definition of completion (Agent 02 scope)

- S2–S8 and S10–S14 of `RELEASE_V0_1.md` §1 are evidenced, with commands and results, on a CI run of
  the PR head.
- `UNSAFE_INVENTORY.md` is complete.
- No open C-item (§20) is blocking.

## 19. Things Agent 02 must not decide

Any change to:

- an algorithm, a parameter set or a mode;
- a nonce strategy;
- a key or signature encoding;
- a KDF `info` layout;
- a provider class;
- a fallback behavior;
- a secret-exposure surface.

Each of these requires Agent 03.

## 20. Coordination items (open)

| ID | Item | Owner | Blocking? |
|---|---|---|---|
| C-1 | Port the reference model into `nokitty-core` (policy, registry, codecs, tests) once Agent 01's workspace merges | Agent 03 | Blocks S9 only. Agent 02 can start S4/S6–S8 against `contract.rs` with a local copy. |
| C-2 | RFC 9881 / RFC 9935 private-key `CHOICE` tags. **Agent 03 part done:** tags read from the LAMPS working-group ASN.1 modules and executed in `key_formats.rs`, which reproduces the published seed-only examples exactly (`KEY_FORMATS.md` §1). **Remaining (Agent 02):** cross-check against OpenSSL seed-only output and report any discrepancy. | Agent 02 → Agent 03 | Blocks the S6/S7 key export only |
| C-3 | Confirm that `ikme` (ML-KEM encaps KAT) and `test-entropy`/`deterministic` (ML-DSA) exist in the pinned OpenSSL | Agent 02 | **Evidence supplied** by the probes (ACVP encaps and deterministic sigGen KATs pass on 3.5.10 and 4.1.1: Findings §2.3). Close when re-run through `nokitty-openssl`. |
| C-4 | Confirm fork-safe reseeding (U-RND-1) and the CTR_DRBG default (U-RND-2) | Agent 02 | Non-blocking (documented assumption) |
| C-5 | Confirm OpenSSL clears ML-KEM and ML-DSA key material on free (`SECRET_HANDLING.md` §4) | Agent 02 | Non-blocking |
| C-6 | Whether rust-openssl exposes library-context-aware constructors for every needed operation; if not, list the FFI additions for Agent 03 review | Agent 02 | Blocks the FFI review |
| C-7 | Confirm whether `cfg(ossl350)` was active in the probe build (RV-1). The safe seed and context APIs are gated on it. | Agent 02 | Non-blocking |
| C-8 | Agent 02 handoff §A.12 questions (a)–(g) are answered in `docs/process/AGENT_03_REVIEW.md` RV-5. Raise any disagreement as a new C-item. | Agent 02 | Non-blocking |

## 21. Reconciliation with Agent 02's PROMPT CODE 002 evidence

Agent 02's executed evidence (PR #5) is adopted as listed in `docs/process/AGENT_03_REVIEW.md` §2. Where this contract
and Agent 02's proposal in `PROVIDER_COMPATIBILITY.md` §4 differ, this contract governs, for these
reasons:

| Topic | Agent 02 proposal | This contract | Reason |
|---|---|---|---|
| Authorization | Policy layer filters capabilities | Unforgeable `Grant` argument on every provider method | Structural enforcement (ADR-0103) |
| Threading | `!Send + !Sync` adapters | `Send + Sync` traits | Evidence in the `openssl` crate source (RV-3) |
| Error taxonomy | 9 kinds | 27 kinds (`ERROR_CONTRACT.md`) | Superset. Every Agent 02 kind maps to one. |
| Private keys | Open question | Seed-only PKCS#8 | ADR-0106; finding F5 |
| AEAD nonce | Open question | Internal random nonces, 2^32 budget, 16-byte tag | `AUTHENTICATED_ENCRYPTION.md`; finding F4 |
| liboqs | Research, process isolation recommended | Research-only feature, process isolation for tools, dynamic linking | ADR-0111; findings F1, F2, F7 |

The investigations Agent 02 has already completed are not to be repeated. The open work is the
implementation of the crates against this contract, plus C-2, C-6 and C-7.
