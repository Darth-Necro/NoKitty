# Provider Implementation Findings (PROMPT CODE 002, Agent 02)

Status of this document: engineering evidence, **not** an architecture decision. Nothing here authorizes an algorithm,
freezes a public interface, or claims independent cryptographic review, FIPS validation, quantum resistance or
AI-cryptanalysis resistance. All items marked *Proposed* are for Opus review.

Evidence categories are kept separate throughout: **capability**, **self-consistency**, **known-answer (KAT)**,
**cross-provider interoperability**, **negative/security-property**, **observation**. They are not interchangeable.

---

## 0. Execution context

| Item | Value |
|---|---|
| Repository | `Darth-Necro/NoKitty` (`origin` = `https://github.com/Darth-Necro/NoKitty`) |
| Starting state | **No commits on any branch; `git ls-remote origin` empty; `GET /repos/Darth-Necro/NoKitty/pulls?state=all` returned `[]`.** No Haiku foundation, no Opus architecture branch, no open PR existed at start. |
| Starting commit SHA | none (unborn branch) |
| Working branch | `claude/wizardly-heisenberg-2tp155` (session-mandated). **Deviation:** the prompt's `sonnet/002-provider-engineering` was not used because the cloud session requires its assigned branch. |
| Host | Ubuntu 24.04.5 LTS, kernel 6.18.44, x86-64, Intel Xeon @ 2.10 GHz, 4 vCPU, 15 GiB RAM (shared cloud VM) |
| Toolchain | rustc/cargo 1.97.0, gcc 13.3.0, clang 18.1.3, cmake 3.28.3, ninja 1.11.1, GNU make 4.3, perl 5 |
| System OpenSSL | 3.0.13 (Ubuntu) — **has no ML-KEM/ML-DSA/SLH-DSA** (`evidence/openssl-system-3.0.13-cli.txt`); never used for results |
| Network | GitHub clone via session proxy: allowed. crates.io: allowed. `rfc-editor.org`, `datatracker.ietf.org`, `openssl-library.org`: **blocked by proxy (HTTP 403 / connect fail)** |

**Repository object format:** the remote reports `object-format=sha256`. The session's initial local repository was SHA-1 and a first push failed (`the receiving end does not support this repository's hash algorithm`); the local repository was re-initialized with `git init --object-format=sha256` (old `.git` retained outside the tree) and the two commits recreated from the identical working tree. All commit identifiers in these documents are therefore 64-hex SHA-256 ids. Other agents' clones must also be SHA-256.

Because the shared workspace did not exist, **no Cargo workspace was created** and nothing outside `research/` and
`docs/development/` was touched. The probe crate is a standalone package (`[workspace]` root of its own) at
`research/provider-probes/`.

---

## 1. Verified findings (upstream facts)

### 1.1 OpenSSL

Verified from `git ls-remote --tags` and `NEWS.md` of the checked-out tag (`openssl-4.1.1` = commit
`e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`):

| Line | Newest tag seen | Release date (NEWS.md) |
|---|---|---|
| 4.1 | `openssl-4.1.1` | 1 Dec 2026 (security patch; most severe CVE "Moderate") |
| 4.1.0 | | 23 Oct 2026 |
| 4.0 | `openssl-4.0.4` | 4.0.0: 14 Apr 2026 |
| 3.6 | `openssl-3.6.5` | 3.6.0: 1 Oct 2025 |
| 3.5 | `openssl-3.5.10` | 3.5.0 precedes 3.5.1 (1 Jul 2025) |

* Branches `openssl-3.0` … `openssl-4.1` exist upstream.
* **ML-KEM, ML-DSA, SLH-DSA first appear in 3.5** — upstream test data files carry `FIPSversion = >=3.5.0` for them.
* License: Apache-2.0 (`LICENSE.txt`, tag `openssl-4.1.1`).
* Build requirements (INSTALL.md): C compiler, Perl 5 with core modules + `Text::Template`, make. Configure used:
  `./Configure --prefix=… --libdir=lib shared enable-fips` (4.1.1) — built and installed without error in this environment.
* RNG: `openssl version -a` reports `Seeding source: os-specific`; default provider uses OpenSSL's DRBG.
* **Support/LTS lifecycle: NOT VERIFIED.** `openssl-library.org` release-strategy pages are blocked by the proxy and the
  source tree contains no machine-readable end-of-life dates. Do not infer an LTS designation from this document.

### 1.2 liboqs

* Newest release tag: `0.16.0` (commit `5a1a854b0dc9f2141bdc771c555ee60c37950183`); `OQS_VERSION_TEXT` = `0.16.0` in `CMakeLists.txt`.
* License: MIT overall; third-party components differ (README "License" section): ML-KEM `mlkem-native_*` = MIT or Apache-2.0 or ISC;
  ML-DSA `src/sig/ml_dsa/pqcrystals-*` = CC0 or Apache-2.0 (the 0.16 tree also contains `mldsa-native_*`); Falcon aarch64 = Apache-2.0;
  XKCP = CC0 with BSD-3/CRYPTOGAMS exceptions. A formal per-file license audit remains for Haiku's license tooling.
* Build: CMake ≥ 3.15 (some options ≥ 3.18), GCC ≥ 7.1.0 (`OQS_MINIMAL_GCC_VERSION`).
* Upstream statement (README, verbatim): *"WE DO NOT CURRENTLY RECOMMEND RELYING ON THIS LIBRARY IN A PRODUCTION ENVIRONMENT OR TO PROTECT ANY SENSITIVE DATA."*
  and *"This project is not commercially supported."* This is the basis for the research-only designation.
* Implementation provenance (README table / `docs/algorithms/*.md`): ML-KEM = `pq-code-package/mlkem-native@0ba906c` (actively maintained, Tier 1);
  ML-DSA = `pq-code-package/mldsa-native@9b0ee84` (actively maintained); SLH-DSA = `pq-code-package/slhdsa-c@a0fc1ff` (**best effort** maintenance).
* README: *"Names of algorithms standardized by NIST — ML-KEM, ML-DSA, SLH-DSA — are stable"*; Kyber/Dilithium/SPHINCS+ research names are separate identifiers
  (`Kyber512`… are compiled in but disabled in an `STD` build — see §2.1).
* `OQS_ALGS_ENABLED=STD` restricts the build to NIST-standardized algorithms (CONFIGURE.md). Default is `All`, **which includes experimental algorithms**.
* RNG (`src/common/rand/rand.c`): default `OQS_randombytes_system` → `getentropy()` (≤256-byte chunks) or `/dev/urandom`; `OQS_randombytes_switch_algorithm("OpenSSL")` fails unless
  built with `OQS_USE_OPENSSL`; custom callback possible via `OQS_randombytes_custom_algorithm`. **On any randomness failure the library calls `exit(EXIT_FAILURE)`** (void signature) — not catchable.
* liboqs does not validate buffer lengths: every API takes raw pointers and trusts the caller (see §2.4, F1, F4).
* Upstream security advisories: **not enumerated** — the GitHub API for `open-quantum-safe/liboqs`/`openssl/openssl` is outside this session's authenticated scope (read-only git only).

### 1.3 Rust bindings (crates.io index, queried during the session)

| Crate | Version | Finding |
|---|---|---|
| `openssl` | 0.10.82 (Apache-2.0) | Builds and runs against OpenSSL **4.1.1** (verified). Exposes `KeyType::ML_KEM_*`, `ML_DSA_*`; keygen, raw key import/export, `Signer`. **Does not expose** `EVP_PKEY_encapsulate/decapsulate`, seed-based import, `context-string`/`deterministic` signing params, SLH-DSA key types, or XOF finalization. |
| `openssl-sys` | 0.9.118 (MIT) | Accepts OpenSSL 1.1.0/1.1.1/3.x/**4.x**. Declares `EVP_PKEY_encapsulate*/decapsulate*`, `EVP_PKEY_fromdata`, `OSSL_PARAM_*`. **Missing:** `ERR_error_string_n`, `EVP_PKEY_CTX_new_from_pkey` (declared by hand in `ossl.rs`). |
| `oqs` / `oqs-sys` | 0.11.0 / `0.11.0+liboqs-0.13.0` | Wraps **liboqs 0.13.0**, three minor versions behind 0.16.0; feature set has `ml_kem`, `ml_dsa`, `sphincs` but no `slh_dsa`. **Not built or executed here** (would not match the pinned 0.16.0). |
| `zeroize` | 1.9.2 (Apache-2.0 OR MIT) | Used for the prototype `Secret` type. |

Static/dynamic linking matrix (executed, release build, all 178 probe PASS where linked):

| OpenSSL | liboqs | Result |
|---|---|---|
| shared | shared | works (default) |
| **static** (`OPENSSL_STATIC=1`, `libcrypto.a`) | shared | **works**, 178 PASS |
| shared | **static** (`liboqs.a`, `NK_LIBOQS_STATIC=1`) | **works**, 178 PASS |
| static | static | **link failure: 13 duplicate symbols** (`keccak_1600_*`, `SHA3_shake{128,256}_x4_*avx512vl`, …) — both archives export the same Keccak helper names |

---

## 2. Executed compatibility probes

All numbers below come from `research/provider-probes` (`provider-probe probe`; full log `evidence/probe-run.txt`).
Final suite result: **TOTAL 187 · PASS 178 · FAIL 0 · OBSERVED 9 · SKIPPED 0**.

### 2.1 Capability (OpenSSL 4.1.1 default provider; liboqs 0.16.0 `STD` build)

* OpenSSL: ML-KEM-512/768/1024, ML-DSA-44/65/87, all 12 SLH-DSA parameter sets, X25519, Ed25519, AES-256-GCM, SHA-256/384/512, SHA3-256/512, SHAKE128/256, HKDF — all present (CLI: `evidence/openssl-4.1.1-cli.txt`; runtime: `cap.*` probes).
  Hybrid KEMs also listed by `openssl list -kem-algorithms` (`X25519MLKEM768`, `X448MLKEM1024`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `curveSM2MLKEM768`) — **observed only, deliberately not used** (hybrid composition is reserved for Opus).
* liboqs `STD` build: ML-KEM-512/768/1024, ML-DSA-44/65/87, all 12 `SLH_DSA_PURE_*` sets, plus Falcon-512/1024/padded (not in the NoKitty candidate list; not exercised). `Kyber512/768/1024`, BIKE, HQC, FrodoKEM, Classic-McEliece, MAYO, CROSS… are present in the identifier table but report `enabled=false`.
  A default-configuration (`All`) build was also compiled to confirm the difference; research/historical algorithms are enabled there.
* Capability ≠ authorization: nothing in the probes derives a default algorithm from these lists.

### 2.2 Sizes observed (bytes)

| Alg | pk | sk (expanded) | ct / sig | ss | seed(s) |
|---|---|---|---|---|---|
| ML-KEM-512 | 800 | 1632 | 768 | 32 | keypair 64 / encaps 32 |
| ML-KEM-768 | 1184 | 2400 | 1088 | 32 | 64 / 32 |
| ML-KEM-1024 | 1568 | 3168 | 1568 | 32 | 64 / 32 |
| ML-DSA-44 | 1312 | 2560 | 2420 | – | 32 (OpenSSL) |
| ML-DSA-65 | 1952 | 4032 | 3309 | – | 32 |
| ML-DSA-87 | 2592 | 4896 | 4627 | – | 32 |
| SLH-DSA-SHA2-128f / SHAKE-128f | 32 | 64 | 17088 | – | – |
| SLH-DSA-SHA2-128s | 32 | 64 | 7856 | – | – |

OpenSSL and liboqs report identical lengths for every shared parameter set.

### 2.3 Known-answer results (independent vectors — §3)

| Operation | OpenSSL 4.1.1 | liboqs 0.16.0 |
|---|---|---|
| ML-KEM keygen from seed (ACVP) 512/768/1024 | PASS ×3 | PASS ×3 (`keypair_derand`) |
| ML-KEM encapsulation, fixed entropy (ACVP) ×3 | PASS ×3 | PASS ×3 (`encaps_derand`) |
| ML-KEM decapsulation (BoringSSL KATs, 2 per set) | PASS ×6 | PASS ×6 |
| ML-DSA keygen from seed (ACVP) ×3 | PASS ×3 | not applicable (no public derand keygen for signatures) |
| ML-DSA deterministic sign + context (ACVP siggen) ×3 | PASS ×3 | – |
| liboqs verifies the independent ACVP ML-DSA signature; tampered copy rejected; liboqs signature under the ACVP key verifies in OpenSSL ×3 | – | PASS ×3 |
| SLH-DSA keygen from seed (ACVP), all 12 sets | PASS ×12 | not executed |
| SHA-256/384/512, SHA3-256/512 (NIST/FIPS vectors) | PASS | – |
| SHAKE128/256 incl. prefix property | PASS | – |
| HKDF-SHA256 (RFC 5869 A.1) | PASS | – |
| AES-256-GCM with AAD (GCM spec TC16) | PASS | – |
| X25519 (RFC 7748 §6.1), Ed25519 (RFC 8032 §7.1 test 1) | PASS | – |

**Not executed (honest gaps):** SLH-DSA signing/verification KATs (ACVP siggen/sigver); ML-DSA sigver KATs and Wycheproof files; HashML-DSA / pre-hash and external-μ modes; ML-KEM ACVP "security-category" variants; AES-GCM NIST CAVP bulk vectors.

### 2.4 Negative / security-property behaviour (selected; full list in log)

* **ML-KEM implicit rejection** (FIPS 203): a bit-flipped ciphertext decapsulates to `Ok(K')` with `K' ≠ K`, deterministic — both providers. Wrong-length ciphertexts are *errors* in OpenSSL (short, long, empty) and rejected by the wrapper for liboqs.
* **Encapsulation-key modulus check** (FIPS 203 §7.2): coefficient 0xFFF in `ek` is **rejected** at import by OpenSSL and rejected at `encaps` by liboqs (recorded as observation, not asserted).
* **ML-DSA / SLH-DSA tamper**: modified message, modified signature head/tail, truncated, extended, empty, wrong key, wrong context all rejected; empty message round-trips; 256-byte context rejected (OpenSSL).
* **AES-256-GCM**: modified ciphertext/tag/AAD/key/IV, missing AAD, truncated ciphertext, 31-byte key all fail authentication; empty plaintext round-trips.
* **X25519** all-zero (low-order) peer key: derive **fails** in OpenSSL 4.1.1 (good), still must be tested in any wrapper.
* **Ed25519** tampered signature/message rejected.
* **Lifecycle**: 200× repeated init + create/use/free of both providers; failed lookup does not poison the OpenSSL error queue. `valgrind --leak-check=full` over the whole suite: **0 errors, 0 definitely/indirectly/possibly lost bytes** (still-reachable 423,661 B = OpenSSL global state) — `evidence/valgrind-memcheck-stderr.txt`.

### 2.5 Interoperability (raw FIPS 203/204/205 encodings only)

| Scenario | Params | Result |
|---|---|---|
| OpenSSL keygen → liboqs encaps → OpenSSL decaps | ML-KEM-512/768/1024 | PASS |
| liboqs keygen → OpenSSL encaps → liboqs decaps | ML-KEM-512/768/1024 | PASS |
| liboqs expanded dk imported into OpenSSL; decaps agrees; OpenSSL re-derives identical ek | ML-KEM ×3 | PASS |
| OpenSSL expanded dk exported to liboqs; decaps agrees | ML-KEM ×3 | PASS |
| OpenSSL sign (empty + explicit ctx) → liboqs verify | ML-DSA ×3, SLH-DSA-{SHA2,SHAKE}-128f | PASS |
| liboqs sign (empty + explicit ctx) → OpenSSL verify (raw pk import) | same | PASS |
| liboqs expanded sk → OpenSSL; pk re-derived identically; OpenSSL signature verifies in liboqs | same | PASS |

**Not executed:** DER/PEM/SubjectPublicKeyInfo/PKCS#8 (liboqs has no ASN.1 encoding layer; OpenSSL encoders were not exercised); seed-only private-key interchange (liboqs `OQS_KEM_keypair_derand` accepts a seed for ML-KEM only; no equivalent for signatures); pre-hash modes; SLH-DSA `s` variants and 192/256-bit sets (interop covered 128f only).
No failed interoperability scenario was observed. No conversion hack was used.

### 2.6 Preliminary performance (evidence/bench.txt)

Release build, one thread, shared VM, medians over 300 samples (20/5 for SLH-DSA), **not product benchmarks**. Selected medians (µs):
OpenSSL ML-KEM-768 keygen/encaps/decaps 34.1/19.9/31.1 vs liboqs 8.2/8.6/10.7; ML-DSA-65 sign 183/78 (OpenSSL/liboqs); AES-256-GCM 1 MiB encrypt 86.9 (≈12 GB/s).
Methodology caveat: the OpenSSL path in the probes allocates an `EVP_PKEY_CTX` (and for signing an `EVP_MD_CTX`) per call, so per-call overhead is included; liboqs numbers have no equivalent allocation. The ratio therefore overstates the provider difference. liboqs was built `DIST_BUILD` (runtime CPU dispatch).

---

## 3. Authoritative test-vector sources

| Source | Content used | Version | License / redistribution | Transformation |
|---|---|---|---|---|
| OpenSSL `test/recipes/30-test_evp_data/*.txt` @ `e6d19b7ea8…` (tag `openssl-4.1.1`) | ML-KEM keyGen/encapDecap, ML-DSA keyGen/sigGen, SLH-DSA keyGen — derived by OpenSSL from **NIST ACVP-Server** `internalProjection.json` | ACVP "version 42" per file header | Apache-2.0 (OpenSSL); underlying NIST ACVP data is US-Government work | first record per algorithm; lowercased hex; `tools/extract_vectors.py` |
| same | ML-KEM decapsulation KATs | BoringSSL `mlkem*_decap` (via OpenSSL) | Apache-2.0 / BoringSSL terms | first two records per set |
| same | SHA-2/SHA-3/SHAKE, HKDF (RFC 5869 A.1), AES-256-GCM (GCM spec TC16), X25519 (RFC 7748 §6.1), Ed25519 (RFC 8032 §7.1 T1) | as cited in the data-file headers | Apache-2.0 | first matching record |

RFC text could not be fetched directly (proxy blocks `rfc-editor.org`); RFC vectors were taken from OpenSSL's data files, which cite the RFC sections. Direct NIST CSRC/ACVP-Server fetches were not attempted and remain future work.
Vectors in the fixture were **never produced by the implementation under test**. Deterministic APIs (`seed`, `ikme`, `encaps_derand`, `keypair_derand`, `deterministic`) exist only in the probe crate and are marked TEST/KAT ONLY.

---

## 4. Security findings

| ID | Finding | Evidence | Disposition |
|---|---|---|---|
| **F1** | liboqs 0.16.0 `OQS_SIG_verify` for SLH-DSA **ignores `signature_len`**: a zero-length signature (non-readable pointer) → **SIGSEGV** (exit 139); a signature shortened by 1/100 bytes is silently over-read. ML-DSA and Falcon returned `false` for the same inputs. | `tools/short_sig_experiment.sh`, `evidence/short-sig-experiment.txt`; gdb backtrace `sha2_256_update ← sha2_256_h_msg ← slh_verify ← OQS_SIG_slh_dsa_pure_sha2_128f_verify` | **Upstream report recommended** (not filed from this session). Wrapper enforces exact length for ML-DSA/SLH-DSA/padded-Falcon before the FFI call. **Correction (Agent 03, 2026-12-05):** the "1/100 bytes silently over-read" statement was inferred, not observed. A guard-page test (`research/provider-probes/evidence/short-sig-guard-page.txt`) shows that 0.16.0 over-reads only when `signature_len` < n (16 bytes): `h_msg` reads R before `slh_verify_digest` checks the length. Fixed upstream by upstream commit `98e0db3c` (liboqs PR #2587, merged 2026-11-24; first tag `0.17.0-rc1`). |
| F2 | liboqs RNG failure terminates the process (`exit`); cannot be translated to `RandomnessFailure`. | `rand.c` source | Provider unusable for any context requiring graceful degradation → reinforces research-only. |
| F3 | liboqs performs no buffer-length validation anywhere. | API signatures; wrapper | Every FFI entry point validates lengths first (implemented). |
| F4 | OpenSSL AES-GCM **accepts truncated tags** (15, 12 and 1 byte accepted by the safe crate's `decrypt_aead`). | observation `aead.obs.truncated-tag` | A NoKitty AEAD contract must pin tag length to 16 bytes. |
| F5 | OpenSSL ML-DSA key imported from *expanded* private key carries **no seed**; `export_seed` fails. | `sig.obs.imported-seed-retained` | Seed vs expanded storage is an Opus key-format decision (§6). |
| F6 | OpenSSL 4.1.1: SLH-DSA seed cannot be supplied through `EVP_PKEY_fromdata("seed")` (fails with an empty error queue); it works via `EVP_PKEY_CTX_set_params("seed")` on a keygen context. ML-KEM/ML-DSA accept `fromdata`. | probe history; `generate_from_seed` | Documented; implementation uses keygen-context seed. |
| F7 | Static linking of both `libcrypto.a` and `liboqs.a` into one binary fails (duplicate Keccak symbols). | build log | Link one provider dynamically, or isolate providers into separate processes/crates. |
| F8 | liboqs `suf_cma=false` for SLH-DSA entries (`euf_cma=true`) per library metadata. | `slh.self` log | Informational for policy. |

**Randomness (NK-PROV-012):** OpenSSL entropy failure surfaces as an `EVP_PKEY_keygen`/`EVP_PKEY_encapsulate` error return (path *not executed* — cannot force entropy failure safely here); liboqs failure is fatal (F2). No probe seeds from time/PID; deterministic APIs are test-only.

**Secret handling (NK-PROV-013):** prototype `Secret` — redacted `Debug`, no `Display/Clone/Serialize`, zeroize-on-drop (`zeroize` 1.9.2), `ct_eq` via `CRYPTO_memcmp`. Limits: zeroization does not reach copies in OpenSSL/liboqs internals, kernel buffers, swap, core dumps, CPU registers, or allocator reuse; OpenSSL's `get_octet_string_param` export necessarily creates a Rust-side copy.
Secrets are never printed by probes; `Debug` prints `Secret(<redacted, N bytes>)`. Error strings are limited to library/reason text.

**FFI safety (NK-PROV-014):** all `unsafe` is in `src/ossl.rs` and `src/oqs.rs`; each block has a `SAFETY` comment, enforced by `clippy::undocumented_unsafe_blocks = deny` and `unsafe_op_in_unsafe_fn = deny`. RAII guards own every native handle; sizes use a length-query call then `usize` buffers; no `Send`/`Sync` is asserted (raw pointers ⇒ `!Send`/`!Sync`). One deliberately UB-prone function (`verify_unchecked_experiment`) exists solely for F1 and is only reachable from the `raw-short-sig` child-process subcommand.

---

## 5. Proposed implementation decisions (for Opus; **not frozen**)

1. **OpenSSL series:** technically viable for all required operations: 4.1.1 (executed); 3.5.x result recorded in `PROVIDER_COMPATIBILITY.md` §6. Which series NoKitty tracks is a lifecycle policy decision that this session could not verify (§1.1).
2. **Rust binding:** `openssl-sys` (+ minimal reviewed `unsafe` adapter) for PQ operations; `openssl` safe crate for classical primitives; pin exact versions.
3. **liboqs:** hand-written FFI against a pinned commit, `STD` build, `OQS_USE_OPENSSL=OFF`; do **not** adopt `oqs`/`oqs-sys` 0.11.0 (liboqs 0.13.0).
4. **Isolation:** liboqs compiled `OQS_ALGS_ENABLED=STD`, reachable only through a separate crate behind a cargo feature that is off by default, never registered in default provider selection (see `PROVIDER_COMPATIBILITY.md` §5).
5. **Wrapper rules:** length-validate before FFI; reject (not truncate) wrong sizes; pin AEAD tag to 16 bytes; error taxonomy in `src/error.rs`.

## 6. Unresolved architectural questions (for Opus)

1. Private-key representation to store/exchange: seed (ML-KEM 64 B, ML-DSA 32 B) vs expanded (F5)? Seed-only is smaller and re-derivable but liboqs cannot import a signature seed.
2. Pure vs pre-hash ML-DSA/SLH-DSA, context-string policy (empty vs mandatory domain separation), and whether deterministic vs hedged signing is allowed.
3. Which OpenSSL series to pin (LTS policy unverifiable here) and whether FIPS-provider builds are a goal (not exercised; `enable-fips` built but not loaded).
4. Whether liboqs participates only as an out-of-process/test oracle (F1, F2 make in-process use risky).
5. AEAD interface: nonce management ownership (caller vs library), tag-length pinning, and AES-GCM nonce-reuse prevention — nothing here generates nonces.
6. Whether Falcon/FN-DSA (present in liboqs STD) is in or out of the registry — not in the supplied candidate list, therefore untouched.

## 7. External environment restrictions

* `openssl-library.org`, `rfc-editor.org`, `datatracker.ietf.org` unreachable (proxy 403) → OpenSSL lifecycle dates and RFC text unverified at source.
* GitHub API for upstream repos (advisories, issues, releases metadata) not available; only anonymous git reads.
* No second machine / hardware: AArch64, macOS, Windows **not tested**; no platform support is claimed.
* Shared cloud VM: timing numbers indicative only.
* Repository foundation (Cargo workspace, CI) absent at start; `cargo … --workspace` equivalents were run per-package.
