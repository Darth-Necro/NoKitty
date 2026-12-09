# Provider Engineering Requirements (NK-PROV-001 … 024)

Separate technical record; does not overwrite or alias the foundation requirement registry.

States: **VERIFIED** (executed, evidence cited) · **PARTIAL** (executed in part; gap stated) · **DOCUMENTED** (analysis/proposal only, no executable verification) · **BLOCKED** (external restriction) · **PENDING** (not yet done).
No requirement is marked VERIFIED for anything that was not executed.

**Update (second pass):** Agent 03's contract became available. `crates/nokitty-core` (provisional skeleton), `crates/nokitty-openssl` and the standalone `crates/nokitty-oqs` now exist; see [PROVIDER_CRATES.md](PROVIDER_CRATES.md). The states below that this changes are listed in the table at the end of this file.

| ID | Requirement | State | Evidence / gap |
|---|---|---|---|
| NK-PROV-001 | Authoritative upstream version verification | **PARTIAL** | Releases, dates, licenses, build requirements verified from upstream git tags/NEWS/README/CMake (Findings §1). **Gap:** OpenSSL support/LTS lifecycle and upstream security-advisory lists not retrievable (`openssl-library.org` proxy-blocked; GitHub API outside scope). |
| NK-PROV-002 | OpenSSL native capability verification | **VERIFIED** | CLI evidence + 187 probes on 4.1.1 and 3.5.10; `evidence/openssl-4.1.1-cli.txt`. |
| NK-PROV-003 | liboqs native capability verification | **VERIFIED** | `provider-probe capabilities`; STD vs All counts (22 vs 262). |
| NK-PROV-004 | Rust integration feasibility | **VERIFIED** | `openssl`/`openssl-sys` against 4.1.1 and 3.5.10; hand FFI vs liboqs 0.16.0; static/dynamic matrix. `oqs`/`oqs-sys` 0.11.0 assessed from index metadata only (not built). |
| NK-PROV-005 | Provider dependency documentation | **DOCUMENTED** | OPENSSL_INTEGRATION §6, LIBOQS_INTEGRATION §6, `evidence/cargo-tree.txt`. No advisory scan tool available. |
| NK-PROV-006 | Provider licensing documentation | **PARTIAL** | Crate licenses extracted by `cargo metadata`; native licenses from upstream README/LICENSE. **Gap:** no per-file audit of liboqs third-party trees or redistribution-notice automation. |
| NK-PROV-007 | Standardized algorithm capability registry | **PARTIAL** | Human-readable matrix with exact identifiers/sizes (PROVIDER_COMPATIBILITY §1–2). **Gap:** not a machine-readable registry; SLH-DSA 192/256 and `s` variants lack signing evidence; authorization intentionally absent. |
| NK-PROV-008 | ML-KEM executable operation verification | **VERIFIED** | All 3 parameter sets: SELF, ACVP keygen/encap KAT, BoringSSL decap KAT (both providers), 4 interop scenarios, implicit rejection, length/malformed-key negatives. |
| NK-PROV-009 | ML-DSA executable operation verification | **VERIFIED** (pure mode) | All 3 sets: SELF, ACVP keygen + deterministic siggen KAT, liboqs verifies independent signature, interop both directions with and without context, tamper negatives. **Gap:** HashML-DSA, external-μ, ACVP sigver/Wycheproof not run. |
| NK-PROV-010 | SLH-DSA executable operation verification where supported | **PARTIAL** | Keygen KAT all 12 sets (OpenSSL); SELF/NEG/interop for the two `128f` sets; timing for `128s`. **Gap:** no signing/verification KAT; other 10 sets lack SELF/interop. |
| NK-PROV-011 | Authenticated encryption verification | **VERIFIED** (AES-256-GCM, OpenSSL) | KAT with AAD + 10 negative checks. **Gap:** only one KAT vector; nonce generation/management out of scope. |
| NK-PROV-012 | Cryptographic randomness investigation | **PARTIAL** | Source-level analysis of both RNG paths; fresh-keygen distinctness sanity probe. **Gap:** entropy-failure behavior not executed for OpenSSL; liboqs exits (source evidence F2). |
| NK-PROV-013 | Secret ownership and handling assessment | **DOCUMENTED** + prototype | `Secret` type tested for redaction (`secret_is_redacted`); limits of zeroization stated (Findings §4). |
| NK-PROV-014 | FFI safety assessment | **PARTIAL** | Safety-comment lint gate, RAII ownership, length discipline; valgrind clean over the whole suite; ASan and TSan (with instrumented OpenSSL) clean over the provider and facade tests, including multi-threaded stress tests (`ACCEPTANCE.md` B3, B4). 5 `unsafe impl Send/Sync`, each citing OpenSSL 3.5.10 documentation. **Gap:** two rest on general guidance only (`UNSAFE_INVENTORY.md` T-1, T-2); sanitizers cover Linux x86-64 and OpenSSL 3.5.10 only. |
| NK-PROV-015 | Proposed provider contract | **DOCUMENTED** | PROVIDER_COMPATIBILITY §4 — proposal for Opus; not frozen. |
| NK-PROV-016 | Cross-provider interoperability assessment | **PARTIAL** | Raw-encoding interop VERIFIED (ML-KEM ×3, ML-DSA ×3, SLH-DSA 128f ×2). **Gap:** DER/PEM/SPKI/PKCS#8, pre-hash modes, seed-only exchange not executed. |
| NK-PROV-017 | Authoritative test-vector identification | **PARTIAL** | Sources identified and a provenance-tagged subset imported (Findings §3). **Gap:** direct NIST ACVP-Server fetch not performed; subset is first-record-per-algorithm. |
| NK-PROV-018 | Negative operation tests | **PARTIAL** | Wrong lengths, malformed keys, tampering, wrong AAD/key, implicit rejection, unsupported algorithm, repeated init, error-queue hygiene. **Gap:** oversized-input (> GiB) rejection, invalid operation sequencing, forced provider failure, boundary sizes beyond ±1 not covered. |
| NK-PROV-019 | Research provider isolation requirements | **DOCUMENTED** | Requirements R1–R5 + executed STD/All measurement; mechanism choice deferred to Opus. |
| NK-PROV-020 | Preliminary performance baseline | **VERIFIED** (preliminary) | `evidence/bench.txt`; shared-VM caveats; not a product benchmark. |
| NK-PROV-021 | Reproducible provider build instructions | **VERIFIED** for Linux x86-64 | `tools/build_providers.sh` (SHA-pinned) — end-to-end execution recorded in PROVIDER_VERIFICATION. Other platforms not claimed. |
| NK-PROV-022 | Architecture handoff to Opus | **DOCUMENTED** | `docs/process/SONNET_HANDOFF.md` §A. |
| NK-PROV-023 | Verification handoff to Haiku | **DOCUMENTED** | `docs/process/SONNET_HANDOFF.md` §B. |
| NK-PROV-024 | GitHub integration | **PARTIAL** | Branch pushed (sha256 repo), `origin/main` merged without rewrite, draft PR opened; CI result recorded in `docs/process/SONNET_HANDOFF.md` §D / PR. Branch name deviates from the prompt (`sonnet/002-provider-engineering`). |

## Update after the second pass (provider crates)

| ID | New state | Basis |
|---|---|---|
| NK-PROV-015 | **PARTIAL** (implemented against Agent 03's normative contract, not mine) | `nokitty-openssl` and `nokitty-oqs` implement `nokitty_core::provider`; the contract itself is Agent 03's and unmerged. |
| NK-PROV-014 | **PARTIAL** | `unsafe` confined to `src/ffi`, inventory in `docs/security/UNSAFE_INVENTORY.md`; Valgrind memcheck executed over the new crates' test binaries (OpenSSL 4.1.1 + liboqs 0.16.0, debug build, `--error-exitcode=99 --leak-check=full --errors-for-leak-kinds=definite`, `--test-threads=1`): `nokitty-openssl` provider (10 tests, `--include-ignored`), `der_interop` (2) and `nokitty-oqs` provider (6) all exited 0. Since 2026-12-09: ASan and TSan runs, see `ACCEPTANCE.md` B3, B4 and `UNSAFE_INVENTORY.md`. Miri cannot cross FFI; fuzzing does not reach the provider. |
| NK-PROV-018 | **PARTIAL** (extended) | Contract section 13 items 1-8 executed for ML-KEM, ML-DSA and AES-256-GCM; item 10 (key-file mode 0644) implemented and tested in `nokitty_core::keyfile`; item 9 (strict-DER rejection) not implemented (Agent 03's parser, C-1). |
| NK-PROV-016 | **PARTIAL** (extended) | Cross-provider interop through the contract executed for ML-KEM and ML-DSA, including seed-derived key equality; seed-only PKCS#8 and SPKI cross-checked against the `openssl` CLI for all six sets (C-2); PEM and strict-DER rejection not executed. |
| NK-PROV-021 | **PARTIAL** | `scripts/provider-verify.sh` runs the suites; the product CI does not (see PROVIDER_CRATES section 4). |
