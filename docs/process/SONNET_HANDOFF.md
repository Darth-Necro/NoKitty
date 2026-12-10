# Agent 02 (Sonnet) Handoff — PROMPT CODE 002

Probe code commit: `846492fc2ebd7b06a458fc460572ec7355583f2463929a8e611338a7505aea69`. Documentation commit(s) follow it on the same branch (`claude/wizardly-heisenberg-2tp155`; deviation from the prompt's `sonnet/002-provider-engineering`, mandated by the cloud session).
Verdict: **PROVIDER_ENGINEERING_ARCHITECTURE_PENDING** — every independent technical task executable in this environment was executed; no production provider crates (`crates/nokitty-openssl`, `crates/nokitty-oqs`) were created because no approved contract existed (at start the repository was empty; afterwards Opus's unmerged branch `claude/zealous-ramanujan-g2gesj` appeared with an executable *reference model* under `reference-models/`, not an accepted contract and not reconciled with this work) and the prompt forbids placeholder or contract-establishing crates.

## A. Handoff to Opus (architecture decisions needed)

Numbers refer to prompt §28.

1. **Viable OpenSSL version:** 4.1.1 (`e6d19b7e…`, 1 Dec 2026) and 3.5.10 both pass all 187 probes with identical outcomes. Distro OpenSSL 3.0.13 lacks all PQ algorithms. *Decision needed:* which series to track; LTS/EOL dates **could not be verified** (site blocked) — verify at openssl-library.org before deciding.
2. **Viable liboqs version:** 0.16.0 (`5a1a854b…`), `STD` build. Upstream says not for production.
3. **Viable Rust bindings:** `openssl 0.10.82` + `openssl-sys 0.9.118` (work with 4.1.1 and 3.5.10) plus a small reviewed `unsafe` adapter; hand-written FFI for liboqs 0.16.0. `oqs`/`oqs-sys` 0.11.0 wrap liboqs 0.13.0 — not recommended.
4. **Native dependencies:** OpenSSL: C compiler, Perl 5 + Text::Template, make. liboqs: cmake ≥3.15, C compiler ≥ GCC 7.1, ninja/make. No OpenSSL needed by liboqs with `OQS_USE_OPENSSL=OFF`.
5. **Actually supported standardized algorithms (executed):** ML-KEM-512/768/1024, ML-DSA-44/65/87, SLH-DSA (12 sets; signing evidence for 128f), AES-256-GCM, SHA-256/384/512, SHA3-256/512, SHAKE128/256, HKDF-SHA256, X25519, Ed25519 — OpenSSL. liboqs: ML-KEM, ML-DSA, SLH-DSA only.
6. **Key representations available:** raw public; expanded private (both providers); seeds (OpenSSL: ML-KEM 64 B, ML-DSA 32 B, SLH-DSA via keygen ctx; liboqs: ML-KEM derand only). Expanded-private import loses the seed (F5). **Decision needed:** store seed vs expanded vs both.
7. **Interop that works:** all raw-encoding scenarios in Findings §2.5 (ML-KEM ×3 four ways; ML-DSA ×3 and SLH-DSA-128f ×2 both directions incl. context strings).
8. **Interop that fails / unexecuted:** none failed. **Not executed:** DER/PEM/SPKI/PKCS#8, HashML-DSA/pre-hash, external-μ, seed-only signature exchange, SLH-DSA 192/256/s sets.
9. **Secret-handling limits:** zeroization cannot reach provider-internal copies, swap, core dumps, registers; exports copy into Rust memory; liboqs RNG failure kills the process; see Findings §4.
10. **Unsafe interfaces required:** 77 `unsafe` blocks (49 in `ossl.rs`, 27 in `oqs.rs`, 1 in `main.rs`), each with a `SAFETY` comment enforced by lint; list of FFI functions in `src/ossl.rs`/`src/oqs.rs`; `verify_unchecked_experiment` is an intentional UB-risk function for F1 only.
11. **Practical provider abstractions:** sketch + rules in PROVIDER_COMPATIBILITY §4 (closed algorithm enum, capability ≠ authorization, validated newtypes, no provider types in the public API).
12. **Needs architectural clarification:** (a) private-key storage form; (b) pure vs pre-hash, context-string policy, hedged vs deterministic signing; (c) AEAD nonce ownership and tag pinning (F4); (d) whether liboqs runs out-of-process (F1, F2); (e) FIPS-provider ambition (`enable-fips` built, never loaded/tested); (f) Falcon presence in `STD`; (g) hybrid constructions (OpenSSL ships `X25519MLKEM768` etc. — **unused here**).
13. **Experimental algorithms to isolate:** everything in liboqs not in {ML-KEM, ML-DSA, SLH-DSA}: Kyber (proven non-interoperable with ML-KEM, `evidence/kyber-vs-mlkem-all-build.txt`), BIKE, HQC, FrodoKEM, Classic-McEliece, NTRU/sntrup, MAYO, CROSS, Falcon (decision). `All` enables 262 identifiers vs `STD` 22.
14. **Decisions affecting migration:** seed-vs-expanded key format; algorithm identifier scheme (OIDs vs closed enum — OpenSSL already carries OIDs, liboqs uses names, mapping layer required: `SLH_DSA_PURE_*`); signature context policy (changing later breaks verification); OpenSSL series pin/upgrade policy; one-provider-per-process static-link constraint (F7).
15. **Unavailable capabilities:** liboqs: AES-GCM, hashes, KDFs (it is KEM/SIG only); liboqs seed-based signature keygen; ASN.1 encodings. Neither provider evaluated for constant-time behavior here.

**Open security finding to route upstream (F1):** liboqs 0.16.0 SLH-DSA `OQS_SIG_verify` ignores `signature_len` (SIGSEGV on a zero-length signature with a non-readable pointer; over-reads on short signatures). Reproducer: `tools/short_sig_experiment.sh`. Disclosure per liboqs `SECURITY.md` has **not** been made from this session. *Update (Agent 03, 2026-12-05): the over-read is limited to signatures shorter than n bytes and is already fixed upstream in public (liboqs `98e0db3c`, PR #2587); no report is needed. See `SECURITY_CLAIMS.md` §6.*

## B. Handoff to Haiku (infrastructure / CI)

* **Do not** add `research/provider-probes` to the primary workspace without discussion — it deliberately has its own `[workspace]`. If Haiku prefers a workspace member, remove the `[workspace]` table and re-lock.
* **Packages (Ubuntu 24.04):** `build-essential cmake ninja-build perl git pkg-config` (+ `valgrind` optional). Rust ≥ 1.85 (`rust-version`); tested 1.97.0.
* **Provider build:** `NK_PREFIX=… research/provider-probes/tools/build_providers.sh` (SHA-pinned; verified end-to-end here). Cache `$NK_PREFIX` keyed on the two SHAs in the script — OpenSSL is the long pole (several minutes on 4 vCPU; not precisely timed).
* **Test commands:** `research/provider-probes/tools/verify_all.sh` with `OPENSSL_DIR` and `NK_LIBOQS_DIR` set. Whole probe suite runs in ≈1 s (debug) after building.
* **Rust feature flags:** none. Env: `OPENSSL_DIR`, `OPENSSL_LIB_DIR`, `OPENSSL_STATIC=1`, `NK_LIBOQS_DIR`, `NK_LIBOQS_STATIC=1`.
* **Linking constraint:** do not statically link `libcrypto.a` and `liboqs.a` into one binary (duplicate Keccak symbols).
* **Dependency/audit:** pins are exact (`=`) with `Cargo.lock` committed; licenses all MIT/Apache-2.0 (`evidence/crate-licenses.txt`). `cargo-audit`/`cargo-deny` were unavailable here — please run them. Native components need attribution/redistribution handling (OpenSSL Apache-2.0; liboqs MIT + subcomponent licenses, see LIBOQS_INTEGRATION §6).
* **Artifacts:** probe binary dynamically links `libcrypto.so.{3,4}` and `liboqs.so.9` via embedded rpath (rpath is an absolute build-prefix path — relocate with `patchelf` or set `LD_LIBRARY_PATH` for packaging).
* **CI proposal (not added):** provider job = build/cached providers → `verify_all.sh`; optional nightly valgrind run (≈ minutes) and a matrix on OpenSSL 3.5.x vs 4.1.x. I created no workflow files.
* **Fixtures:** `fixtures/kat_subset.txt` (200 KB) includes public ACVP test-vector private keys — they are *published test vectors, not secrets*; secret-scanners may flag the hex. Allow-list the file.

## C. External blockers (genuine only)

| Cause | Affected | Done | Required action | Remaining verification |
|---|---|---|---|---|
| Proxy blocks `openssl-library.org`, `rfc-editor.org`, `datatracker.ietf.org` | NK-PROV-001 (lifecycle), NK-PROV-017 (RFC text) | versions/dates from git tags + NEWS; RFC vectors via OpenSSL test data | allow-list hosts or supply policy page | OpenSSL LTS/EOL dates; direct RFC cross-check |
| GitHub API for upstream repos outside session scope | NK-PROV-001 (advisories) | read-only git clones | attach upstream repos with API access or review advisories manually | advisory history for liboqs 0.16.0 / OpenSSL 4.1.x |
| No Haiku/Opus branches or contracts (repository empty) | NK-PROV-015/022, production crates | proposals + probes | Opus contract; Haiku workspace | implement `nokitty-openssl`/`nokitty-oqs` against approved contract |
| Single Linux x86-64 host | NK-PROV-021 (other platforms) | n/a | CI runners for AArch64/macOS/Windows | cross-platform builds and probes |

## D. GitHub integration record

* Branch: `claude/wizardly-heisenberg-2tp155`. Probe commit: `846492fc2ebd7b06a458fc460572ec7355583f2463929a8e611338a7505aea69`. Documentation commit and final HEAD SHA, push verification and the draft PR reference are reported in the session's final engineering report and visible on the PR (a commit cannot embed its own SHA).
* No force-push, no deletions, no merges of others' work, no settings changes. After my first push, `main` gained Haiku's M0 foundation (PR #2 merged: workspace, CI, ADRs, `docs/development/PROVIDER_READINESS.md`). I merged `origin/main` into this branch with `--allow-unrelated-histories` (no rewrite). `scripts/verify.sh` (fmt, check, clippy, test, doc, CLI smoke, `check-docs.sh`) exits 0 on the merged tree; `cargo-deny` was not installed locally, so the dependency policy is unverified here. `research/provider-probes` is not a member of the root workspace and is not exercised by root CI; a provider CI job is Haiku's decision.
* Reconciliation: Haiku's readiness report marks OpenSSL PQC exposure (U-4), liboqs releases (U-7) and Rust binding approaches (U-9) unverified; this work supplies executed evidence for them (Findings §1, OPENSSL_INTEGRATION, LIBOQS_INTEGRATION). Opus's reference model on `claude/zealous-ramanujan-g2gesj` was not integrated or compared against PROVIDER_COMPATIBILITY §4; Opus should reconcile.
* Final valgrind status at the probe commit: `research/provider-probes/evidence/valgrind-memcheck-stderr-final.txt`.

## E. Second pass (provider crates)

Agent 03's `OPUS_TO_SONNET_CONTRACT.md` is now available, so the provider crates were implemented. Details, evidence, deviations and open items: [PROVIDER_CRATES.md](../development/PROVIDER_CRATES.md); unsafe inventory: [../security/UNSAFE_INVENTORY.md](../security/UNSAFE_INVENTORY.md).

Revised verdict: **PROVIDER_ENGINEERING_IMPLEMENTED_CI_PENDING** for the provider scope of the contract (ML-KEM, ML-DSA, AES-256-GCM, digests, HKDF; liboqs research provider). It is not "complete": the `nokitty` facade, the production strict DER/SPKI/PKCS#8/PEM parser and codecs (only a test-only encoder cross-checked against the `openssl` command line exists), and a CI job that executes the native-library tests do not exist; C-4 (fork-safe reseeding) and C-5 (key clearing) are only partly evidenced as stated in PROVIDER_CRATES.md, and `nokitty-core` is a provisional skeleton pending Agent 03's port (C-1). The verdict assumes CI on the pull request head is green.

Approval gate: merging the provider crates requires the owner's acceptance of ADR-0101 (OpenSSL dependency); see the first paragraph of [PROVIDER_CRATES.md](../development/PROVIDER_CRATES.md). Feasibility feedback for ADR-0101 (Agent 02 is a required reviewer): the binding choice works as written; `openssl-sys` also lacks `EVP_DigestSignInit_ex`/`EVP_DigestVerifyInit_ex`, `RAND_bytes_ex`, `OSSL_PARAM_construct_utf8_string` and the `OPENSSL_version_*` functions, which the owned FFI module declares; the `openssl` crate itself was not needed.
