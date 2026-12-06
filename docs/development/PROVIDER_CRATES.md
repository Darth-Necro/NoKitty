# Provider Crates (Agent 02): `nokitty-core` skeleton, `nokitty-openssl`, `nokitty-oqs`

Implements `docs/development/OPUS_TO_SONNET_CONTRACT.md` (Agent 03, branch `claude/zealous-ramanujan-g2gesj`,
PR #6, **not merged at the time of writing**).

**Approval gate.** *Update 2026-12-04:* the owner accepted ADR-0101 to ADR-0111. ADR-0101 was accepted with
amendment A1, option (a): the `openssl-sys` plus owned-FFI binding that these crates use. The contract is
therefore binding, and the OpenSSL dependency has an approved ADR. ADR-0111 governs liboqs (research
only). The original gate text follows. That contract was marked PROPOSED and became binding only when the
owner accepted ADR-0101 to ADR-0111; ADR-0101 (OpenSSL as the operational provider and the Rust binding)
was itself *Proposed*. `CLAUDE.md`
forbids dependencies on OpenSSL or liboqs without an approved ADR. This change therefore must not be merged
until the owner has accepted ADR-0101 (OpenSSL dependency) and, for the research provider, the ADR that governs
liboqs. The crates were built against the proposed text so that its feasibility is evidenced (ADR-0101 lists
Agent 02 as a required reviewer); if the owner changes the contract, the crates change with it. Nothing here is audited, FIPS validated, or approved for
production-sensitive use. Algorithm authorization is not decided here: every provider method requires a `Grant`
issued by the policy engine.

## 1. What exists

| Crate | In product workspace | Contents | Status |
|---|---|---|---|
| `crates/nokitty-core` | yes | `ids`, `registry`, `key_lifecycle`, `errors`, `policy`, `sizes`, `fips203`, `aead_limits` copied unchanged from the reference model at `e29dcc5`, plus `provider` = `contract.rs` with the two permitted substitutions (zeroizing `Secret<T>`, `Grant` from `policy`). | **Provisional skeleton** (item C-1). Agent 03 owns the full port. A manual `Debug` for `KeyPair` and a crate-level lint allowance were added; no behavior was changed. |
| `crates/nokitty-openssl` | yes | `OpenSslProvider`: ML-KEM-512/768/1024, ML-DSA-44/65/87 (pure, hedged), AES-256-GCM, SHA-256/384/512, SHA3-256/512, SHAKE128/256, HKDF-SHA-256/384/512. | Implemented; verified on OpenSSL 4.1.1 and 3.5.10 (section 3). |
| `crates/nokitty-oqs` | **no** (standalone `[workspace]`) | `OqsProvider` (class `Research`): ML-KEM and ML-DSA only. | Implemented; verified against liboqs 0.16.0 `STD` (section 3). |

`nokitty-oqs` is outside the product workspace because it cannot build without liboqs, which the CI image does
not have; the contract also requires it to sit behind a `research-oqs` feature of the `nokitty` facade crate,
which does not exist yet. The crate must be wired in by whoever creates that facade (Agent 03 / Agent 01).

Contract items **not** delivered: the `nokitty` facade crate (it enforces policy evaluation and the AEAD budget and
is specified in `PUBLIC_API.md`, an Agent 03 document on the unmerged PR #6), the production strict-DER parser and
PEM codecs in `nokitty-core` (assigned to Agent 03 by item C-1; §13.9's malformed-DER tests belong with that parser),
and HashML-DSA/SLH-DSA/X25519 (explicitly out of scope, contract section 3).

Added in the follow-up pass: `nokitty_core::keyfile` (item 13.10 and NK-CRYPTO-058: private-key files with any group or
other permission bit are refused using `fstat` on the open descriptor, input bounded at `limit + 1`, creation with
`O_EXCL` and mode `0600`; 4 unit tests including mode `0644`), and the OpenSSL command-line DER cross-check below
(§15 first bullet; item C-2).

## 2. Contract conformance

| Contract | Result |
|---|---|
| §5.1 versions | `openssl-sys =0.9.118`; built against 3.5.10 and 4.1.1 headers. (`openssl` crate not needed: all calls go through `openssl-sys`.) |
| §5.2 private context, `provider=default` | Done: `OSSL_LIB_CTX_new` + `default` provider; every fetch passes `provider=default`. Not tested: that a *different* provider loaded in the process default context cannot be reached (no test loads one). |
| §5.3 version gate | Done via `policy::OPENSSL_ACCEPTED`; system OpenSSL 3.0.13 is rejected with `ProviderVersionRejected` (test `version_gate_is_consistent`, run on 3.0.13, 3.5.10, 4.1.1). |
| §5.4 self-tests, report only passing capabilities | Done for every reported capability (ML-KEM/ML-DSA round trips and seed round trips, GCM known answer, digest known answers, HKDF known answer). SHA-384/512 HKDF are checked for output length only at initialization. |
| §5.5 `retain_seed` | **Partial.** Initialization fails if a generated ML-KEM-768 or ML-DSA-65 key cannot export its seed, so retention is *verified*; the `ml-kem.retain_seed`/`ml-dsa.retain_seed` options are **not set** by this code (OpenSSL 3.5.10 and 4.1.1 retain by default). `input_formats` is not configured; instead the import API accepts only seeds and public keys. |
| §7 FFI | `unsafe` only in `src/ffi`; every block has `SAFETY`; inventory in `docs/security/UNSAFE_INVENTORY.md`. |
| §8 validation | ML-KEM `ek`: exact length plus NoKitty-side modulus check before the provider; `ct`, `pk`, `sig` exact lengths before the provider; context 1..=255 via `SignatureContext`. SPKI/PKCS#8: not implemented. |
| §9 errors | Static, secret-free context strings; OpenSSL error queue cleared on every failure. |
| §10 limits | `aead_limits::check_sizes` before seal/open; XOF output capped at `NOKITTY_ONE_SHOT_MAX`; HKDF `L <= 255*HashLen`. CLI bounded reads: not applicable yet. |
| §11 | Every method calls `check_grant` first (tests: wrong-operation and wrong-algorithm grants give `PolicyDenied`). The AEAD invocation budget is reserved by the facade, which does not exist yet. |
| §12 | `nokitty-oqs` reports `ProviderClass::Research`; the built-in operational policy denies it with `ProviderNotAuthorized` (test). No `kat-internal` feature exists. |

## 3. Executed evidence

Commands and raw output: `docs/development/evidence/provider-verify-openssl-4.1.1.txt` and `...-3.5.10.txt`.

| Command | Result |
|---|---|
| `cargo deny --locked check advisories bans licenses sources` (cargo-deny 0.22.3, installed locally) | exit 0: advisories, bans, licenses, sources ok. The first CI run of this change failed the `bans` check (wildcard path dependency without a version); fixed by adding `version = "0.1.0"` to the path dependencies. |
| `./scripts/verify.sh` (system OpenSSL 3.0.13; the product CI's configuration) | exit 0; fmt, check, clippy `-D warnings`, test, doc, CLI smoke, `check-docs.sh` all pass. The 9 provider tests are `#[ignore]` there and **do not run in CI** (section 4). |
| `OPENSSL_DIR=<4.1.1> NK_LIBOQS_DIR=<0.16.0 STD> scripts/provider-verify.sh` | exit 0: core 32 passed; openssl 10 + 2 DER-interop passed (incl. `--include-ignored`); oqs 6 passed (cross-provider interop included); oqs fmt and clippy `-D warnings` clean. |
| same with OpenSSL 3.5.10 | exit 0, identical counts. |

Test content (all in `crates/nokitty-openssl/tests/provider.rs` and `crates/nokitty-oqs/tests/provider.rs`):

- **Known answers** (`tests/vectors/MANIFEST.md`): ACVP ML-DSA keygen vectors imported *by seed* must reproduce the expected public key exactly; for ML-KEM the check is indirect (a ciphertext encapsulated to the ACVP public key must decapsulate under the key derived from the ACVP seed, and the seed must round-trip); SHA-2, SHA-3, SHAKE and HKDF (RFC 5869 A.1) vectors; AES-256-GCM (McGrew-Viega test case 16) at initialization. Gap: no ACVP `encapDecap` or `sigGen`/`sigVer` through this API (the contract's `seal`/`sign` generate their own entropy; deterministic test hooks were not added).
- **Negative** (contract §13): wrong lengths for key, ciphertext, signature; modulus-check failures at coefficient index 0 and last; implicit rejection (`Ok`, different, deterministic secret); wrong context, wrong message, flips at start/middle/end, all-zero signature of correct length; key for another parameter set; AEAD tamper suite (AAD, nonce, ciphertext, tag, truncation, wrong key); wrong grant; foreign and impostor handles give `ProviderMismatch`.
- **Interop through the contract**: ML-KEM-512/768/1024 encapsulate in one provider and decapsulate in the other, both directions; ML-DSA-44/65/87 sign in one and verify in the other, both directions, with a non-empty and an empty context; **the same 64-byte seed yields byte-identical ML-KEM public keys in OpenSSL and liboqs** (new evidence).
- **DER interop with the `openssl` command line (C-2, §15)**, `tests/der_interop.rs`, OpenSSL 4.1.1 and 3.5.10, all six parameter sets: (a) `openssl genpkey -provparam ml-{kem,dsa}.output_formats=seed-only` output is exactly `30{02 01 00, 30{06 OID}, 04{80 seed}}` (version 0, parameters absent, `seed [0]` = tag `0x80`, 64 or 32 bytes) and is **byte-identical** to the PKCS#8 produced by a small test-only encoder written from the specification summary; (b) the provider, given only that seed, derives the public key whose SPKI equals `openssl pkey -pubout`; (c) PKCS#8 and SPKI produced by the test encoder from provider-generated keys are accepted by `openssl pkey`, which reports the algorithm name and reproduces our SPKI byte for byte; (d) a truncated SPKI is rejected by OpenSSL. **Observation:** `openssl pkey` accepts one trailing byte after a valid SPKI, so OpenSSL cannot be used to enforce strict DER (NoKitty's own parser must, as KEY_FORMATS.md §3 already requires). The RFC 9881/9935 texts were not retrievable (rfc-editor.org blocked): the tags were confirmed against OpenSSL's output, not against the RFC ASN.1 module, so C-2 is satisfied by cross-check only; no discrepancy was found.
- **Mutation check** (manual, not committed): forcing `verify` to accept, deleting the signature-length check, and ignoring GCM finalization each made at least one test fail. Deleting the ML-KEM ciphertext-length check did **not** fail any test: OpenSSL independently rejects that input with the same error kind, so that test cannot distinguish "length checked before the provider" from "length checked by the provider". The requirement "before the provider" is therefore implemented but not independently proven.

## 4. Known limitations and open items

0. The strict DER parser that must reject trailing bytes, NULL parameters, unknown OIDs, wrong inner lengths and expanded or `both` private-key forms (contract §13.9) is **not implemented here**; only the OpenSSL reference behavior was recorded.
1. **CI does not execute the provider tests.** The product CI image has OpenSSL 3.0.13, which the version gate correctly rejects; the nine tests that need OpenSSL >= 3.5 are `#[ignore]`d and `nokitty-oqs` is not a workspace member. A CI job that builds the pinned providers (`research/provider-probes/tools/build_providers.sh`) and runs `scripts/provider-verify.sh` is proposed for Agent 01 (`.github/workflows/ci.yml` is not modified here).
2. The `HKDF` operation needs a `KeyContext` in the policy engine's `Request` (`needs_key(Derive)` is true in the reference model), although HKDF has no key object. Raised as a coordination item for Agent 03; tests pass an `Active` key context for the HKDF algorithm.
3. C-3 (ikme / deterministic parameters): OpenSSL 4.1.1 accepts `ikme` for ML-KEM encapsulation and `deterministic` for ML-DSA signing (used by the research probes' KATs). `test-entropy` was not tested. They are not exposed in `nokitty-openssl`.
4. C-4 (fork-safe reseeding): **partially evidenced.** `tests/fork_safety.rs` generates a key and seals (random nonce) before `fork()`, then once in the child and once in the parent; the three nonces are pairwise distinct, so no duplicated DRBG state was observed (5 repeated runs each on OpenSSL 4.1.1 and 3.5.10; absence of a collision in one trial is not proof of fork-safe reseeding, and the CTR_DRBG default itself was not checked). C-5 (clearing of key material on free): **partly evidenced, NoKitty side only.** `nokitty-core/tests/secret_zeroize.rs` runs `Secret<[u8; 32]>` and `Secret<[u8; 64]>` drop in place and shows every byte is zero afterwards; with the `zeroize()` call removed from `Drop` both tests fail (mutation check run, source restored). Not covered: heap-backed secrets (dropping frees the buffer, which cannot be read back soundly), and any key material held inside OpenSSL `EVP_PKEY` or liboqs structures, which NoKitty cannot inspect.
5. C-6: `rust-openssl` has no library-context-aware constructors for the operations used, so every call is an `openssl-sys` FFI call; the hand-declared signatures need header review (`UNSAFE_INVENTORY.md`).
6. liboqs finding F1 (SLH-DSA verify over-reads signatures shorter than n bytes) is fixed upstream in `98e0db3c` (PR #2587) but not in a final release; it is mitigated here by exact-length checks. F2 (RNG failure calls `exit`) remains open upstream and is not mitigable in-process.
7. `nokitty-core` is a verbatim skeleton; 28 inherited unit tests pass, the model's `tests/invariants.rs` and compile-fail doctests were **not** ported (Agent 03's task C-1).

## Coordination record for Agent 03: ADR reconciliation items (Agent 02)

These are implementation facts and open questions raised while porting the reference model into
`nokitty-core` and the `nokitty` facade. Agent 02 has not decided any of them. Each needs an Agent 03
decision or an ADR note before ADR-0101..0111 are accepted.

| ID | Item | Implemented behavior | Question for Agent 03 |
|---|---|---|---|
| C-1 | Reference model to core port | `oid`, `kdf_info`, `key_formats`, policy, `Grant` and `Secret` ported; 15 core invariants and 22 facade enforcement tests pass; migration and recovery stay in the reference model | Confirm that scope of port is acceptable for S9 |
| C-6 | FFI review | All 8 OpenSSL externs and the liboqs externs match the headers (`docs/security/FFI_REVIEW.md`) | Open items O-1 to O-3 in that document |
| C-9 | `Derive` needs a key context under `needs_key(op)` | The facade passes a synthetic key context (Active, Generated, bound to the HKDF algorithm) | Agent 03: accepted. The synthetic context carries no secret and only lets G4 run; `needs_key(Derive)` stays true |
| C-10 | Origin of keys from `derive_aead_key` | Resolved by Agent 03: `derive_aead_key` consumes a `KemSharedSecret`, which only `encapsulate`/`decapsulate` create. Encapsulation secrets give `Generated` keys (seal allowed by default); decapsulation secrets give `Imported` keys (open only by default) | No `KeyOrigin::Derived` variant: provenance of the secret, not derivation, decides. Tests `kdf_derive_is_authorized_and_derived_aead_key_origin_follows_the_kem_secret`, `kem_to_hkdf_to_aead_under_the_default_policy` |
| C-11 | PEM strictness | Decoding accepts only canonical form: LF only, 64-column lines, mandatory padding, zero trailing bits, case-sensitive labels, one object | Agent 03: accepted; `KEY_FORMATS.md` §1 now states the canonical LF-only form |
| C-12 | `research-oqs` feature | Declared and empty in the facade; not wired to `nokitty-oqs`, which keeps its own `[workspace]` | Decide workspace layout (exclude entry versus joining the workspace) |

Evidence for the items above is in `ACCEPTANCE.md` (v0.1 reconciliation table) and the test names in
`crates/nokitty/src/tests.rs`, `crates/nokitty-core/tests/invariants.rs` and `crates/nokitty/tests/openssl_e2e.rs`.
