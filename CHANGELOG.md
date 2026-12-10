# Changelog

All notable changes to NoKitty are recorded here. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/). Versioning will follow
[Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html) once a release is published. No
release has been published; every entry below is on `main` and unreleased.

## [Unreleased]

### Added (2026-12-09, advanced mathematical assurance, NK-AMATH)

- `verification/nokitty-amath` (verification only; no product crate depends on it):
  - exact-arithmetic collision-probability enclosures with written proofs, checked against an
    independent Python reference;
  - an advisory AES-GCM safety-budget calculator (`examples/aead_budget.rs`) that never relaxes a
    mandatory limit;
  - exhaustive interleaving checks of the `InvocationBudget` and `StateCell` CAS loops;
  - lifecycle and policy-composition models executed against the production functions;
  - recovery cut-set analysis.
- `docs/assurance/ADVANCED_MATH_ASSURANCE.md`: plan, proofs, assumptions, findings F-1, F-2, O-1 and O-2
  for Agent 03 review, O-3 on the NK-DEF accuracy corpus, and O-4 on the two `nokitty-kani` crates.

### Added (2026-12-09, bounded model checking)

- `verification/nokitty-kani/`: Kani harnesses (kani-verifier 0.68.0) for `oid::decode`,
  `pem::decode`, `decode_spki`, `decode_pkcs8_seed` and `check_encapsulation_key`. Each proof holds
  only within its stated bound; the README lists what verified and what did not complete.
  `scripts/ci-kani.sh` and a `kani` job in `Assurance` run the harnesses that verified.
- `verification/nokitty-properties/tests/exhaustive_reencode.rs`: every OID with 1 to 3 content bytes
  re-encodes to itself.

### Fixed (2026-12-09)

- The Miri job exceeded its 60-minute limit after the mutation-testing tests were added. The PEM
  exact-limit test now asserts a pinned label and payload pair instead of searching for one.

### Added (2026-12-09, developer documentation)

- `crates/nokitty/examples/`: `mldsa_sign_verify`, `mlkem_roundtrip`, `aes_gcm_seal_open`,
  `custom_policy_deny`; the native CI jobs run them.
- A crate-level guide in `nokitty` (the `Context`, the policy grant model, error handling) and doctests
  on the operation groups, `Context::builder`, `ContextBuilder::build`, `Digest::output_len`,
  `policy::Builtin::from_name` and `openssl_provider`.

### Added (2026-12-09, release pipeline, not used)

- `.github/workflows/release.yml`: on a `v*` tag or a manual dispatch (`dry_run` defaults to true),
  builds `-p nokitty-cli` against the pinned OpenSSL, generates the CycloneDX SBOM, signs with
  Sigstore keyless (`cosign sign-blob`), verifies the signatures, and creates SLSA provenance. A draft
  release is created only on a tag push or when `dry_run` is false. No tag or release has been created.
- `SECURITY.md`: how to verify a release signature and its provenance.

### Added (2026-12-09, supply chain)

- OpenSSF Scorecard workflow (`scorecard.yml`) with read-only default permissions and SARIF upload.
- `scripts/check-reproducible.sh` and a `reproducible` job: the CLI is built twice from clean target
  directories at different paths, and the SHA-256 of the two binaries must match.
- `deny.toml`: duplicate crate versions are denied.

### Added (2026-12-09, continuous fuzzing)

- ClusterFuzzLite (`.clusterfuzzlite/`, `cflite_pr.yml`, `cflite_batch.yml`): 300 s code-change fuzzing
  on pull requests; weekly batch fuzzing with the corpus persisted as workflow artifacts, followed by a
  coverage run. The weekly 30-minute runs in `assurance.yml` moved there.
- `scripts/fuzz-coverage.sh` and a `fuzz-coverage` job that uploads per-target line coverage.
- Seed corpora minimized with `cargo fuzz cmin` (oid 34 to 10, pem 9 to 6) with no loss of line,
  region or function coverage.

### Added (2026-12-09, defensive health check)

- `nokitty-assess` crate and `nokitty assess cert|pubkey|keyfile`: read-only, local, bounded health check with
  evidence-based findings (text and JSON), post-quantum classification, synthetic fixtures and accuracy corpus
  (NK-DEF-004 to NK-DEF-009, 017, 018; ADR-0201 accepted).

### Fixed (2026-12-09, command-line input handling and assessment reports)

- Command-line arguments that are not valid UTF-8 are refused with exit status 2 and a message that shows the
  argument escaped. They used to be converted with U+FFFD replacement characters, which could read or create a
  file other than the one named. File names that are not valid UTF-8 are therefore not supported.
- A path that is not a regular file (FIFO, socket, device, directory) is refused before it is opened, by the CLI
  readers, the private-key reader and `nokitty assess cert|pubkey`. A FIFO that has no writer no longer blocks
  the process.
- A command that writes a public output and a secret output now creates the public file first and removes what
  it created if a later step fails, so no secret key is left without its public key and no partial signature or
  ciphertext is left behind. Write errors that only surface at flush are reported, and the message says whether
  the partial file could be removed.
- `nokitty assess` text and JSON reports write control, bidirectional-formatting, DEL and C1 characters, and the
  invisible format characters U+00AD, U+200B to U+200D, U+2060 and U+FEFF, in file names and PEM labels as
  escapes, so an input file cannot start a terminal control sequence, forge a line of the report or take the
  name of another file by a character that has no visible form. The text report writes a backslash as two, so a
  file whose name holds the text `\u{1b}` and a file whose name holds the escape character print differently and
  the text can be decoded back to the name. Other Unicode format characters are not escaped, and a legitimate
  zero width non-joiner or joiner is shown as an escape.
- `nokitty`, `nokitty-cli` (library and binary) and `nokitty-assess` declare `#![forbid(unsafe_code)]`, and a
  test fails if a crate root loses it (NK-ARCH-002).
- `scripts/check-no-research.sh` (H-5, H-6) inspects the binary that cargo built when `CARGO_TARGET_DIR` is set.
  It used to read `target/release/nokitty` regardless, so it failed with "not built" in a clean checkout or
  examined a stale file.

### Added (2026-12-09, mutation testing)

- `scripts/ci-mutants.sh`, `.cargo/mutants.toml` and a weekly, non-blocking `mutants` job in
  `assurance.yml` (cargo-mutants 27.1.0). Tests added to kill surviving mutants: nokitty-core 86.0 % to
  723 of 724 non-equivalent mutants caught; facade policy paths 84.7 % to 100 % (`TESTING.md` §6).

### Fixed (2026-12-09, thread safety)

- The OpenSSL provider leaked the per-thread DRBGs of every worker thread that outlived the provider's
  library context (about 5.9 KB per thread). The provider now uses one process-wide private library
  context that is never freed (`UNSAFE_INVENTORY.md` T-3).
- Concurrent provider initialization raced inside libcrypto's `default` provider load. Loads and
  unloads are now serialized (T-4).

### Added (2026-12-09, benchmarks)

- `verification/nokitty-bench`: criterion benchmarks of the facade against direct provider calls, with
  recorded local results; the ASan job runs each benchmark once.

### Added (2026-12-09, error contract)

- `crates/nokitty/src/tests/error_contract.rs`: every `ErrorKind` is provoked through the facade or
  reserved with a reason; exit codes are checked against `ERROR_CONTRACT.md` and `GETTING_STARTED.md`.

### Added (2026-12-09, differential oracle)

- `diff_refmodel` compares `oid::encode` and `Policy::evaluate` between `nokitty-core` and the reference
  model; `reference-models/nokitty-refmodel/README.md` documents the oracle and divergences D-1 to D-7.

### Added (2026-12-09, known-answer coverage)

- RFC 5869 Appendix A.2 and A.3 in `hkdf.txt` and Wycheproof AES-256-GCM (66 cases, decrypt direction)
  in `wycheproof_aes256gcm.txt`, both extracted by `tools/extract_vectors.py` with provenance manifests
  and run as mandatory native tests.

### Added (2026-12-09, API stability gate)

- `missing_docs` is a workspace lint; every public item of the library crates is documented.
- `api/`: cargo-public-api snapshots of `nokitty` and `nokitty-core`, checked by
  `scripts/check-public-api.sh` and the `public-api` job in `assurance.yml`.

### Added (2026-12-09, thread safety)

- `crates/nokitty/tests/concurrency.rs`: multi-threaded tests on one shared `Context`, mandatory in
  the native job.
- `scripts/ci-tsan.sh`, `scripts/tsan-suppressions.txt` and a `tsan` job in `assurance.yml`;
  `scripts/ci-build-openssl.sh` accepts `CONFIGURE_EXTRA`.

### Added

- **`nokitty-core`**: the algorithm registry, policy engine with named `default` and `strict`
  profiles, provider contract, and error contract (`ErrorKind` with stable CLI exit codes). Also
  strict DER, SPKI, seed-only PKCS#8, PEM and OID codecs, the FIPS 203 §7.2 encapsulation-key check,
  AEAD invocation budgets, KDF `info` encoding, and the key-lifecycle, migration and recovery state
  machines. No cryptographic primitive is implemented here. `#![forbid(unsafe_code)]`.
- **`nokitty`** (facade): `Context`/`ContextBuilder`, and the `Kem`, `Signatures`, `Aead`, `Digest`,
  `Hasher` and `Kdf` operations. Each is gated by a policy grant before any provider call. Includes
  `Context::provider_identity`.
- **`nokitty-openssl`**: an OpenSSL provider through `openssl-sys =0.9.118` plus an owned FFI module
  (ADR-0101 A1). It refuses any runtime outside [3.5, 3.6) or [4.0, 4.2). Provides ML-KEM-768/1024,
  ML-DSA-65/87, SHA-2, SHA-3, HKDF and AES-256-GCM. Known-answer hooks are behind the
  `kat-internal` feature, which only tests enable.
- **`nokitty-cli`**: the `providers`, `policy show`, `registry`, `hash`, `sign keygen|create|verify`
  and `kem keygen|encapsulate|decapsulate` commands. Key and secret files are written mode 0600, and
  a group- or world-readable key file is refused.
- **`nokitty-oqs`**: a liboqs research provider. It is excluded from the workspace and reachable only
  through the non-default `research-oqs` feature.
- **Tests**: NIST ACVP and PQ known-answer vectors for ML-KEM and ML-DSA; digest, HKDF and AES-GCM
  vectors, each with a provenance manifest; a Level-5 negative suite; `openssl` CLI interop tests; a
  CLI exit-status matrix; fork-safety and zeroization tests; and compile-fail doctests for
  capability types.
- **CI**: native jobs that build OpenSSL 4.1.1 and 3.5.10 from a SHA-256-pinned, OpenPGP-verified
  tarball and run every provider-dependent test; a mandatory-test gate that fails when a required
  test is skipped or missing; a liboqs research job; and a reference-model job.
- **Architecture**: ADR-0101 to ADR-0111 (owner-accepted 2026-12-04), the threat model, security
  invariants, and the v0.1 release specification.
- **Assurance**: property-based tests (`verification/nokitty-properties`) for canonical-encoding
  uniqueness of the OID, PEM, SPKI and PKCS#8 codecs, for policy-engine soundness (no grant
  without an Allow rule; Deny overrides), and for lifecycle monotonicity over transition paths;
  libFuzzer targets for every decoder plus a differential target against the reference model
  (`fuzz/`); Miri on `nokitty-core`; AddressSanitizer over the provider, facade and CLI tests
  (`scripts/ci-asan.sh`); coverage reporting; a non-blocking macOS native job; and
  `scripts/check-vector-provenance.sh`. Fuzzing, Miri, ASan and coverage run in
  `.github/workflows/assurance.yml`.

### Changed

- `ErrorKind`, `Algorithm` and `Operation` are `#[non_exhaustive]`.
- The duplicate `crypto-provider.yml` workflow and `scripts/build-openssl.sh` are removed. The
  native jobs in `ci.yml` cover the same tests, and `scripts/check-mandatory-tests.sh` now fails
  any run in which a test is reported as ignored. This replaces a hand-maintained test count.

### Fixed

- `oid::encode` accepted subidentifiers that `oid::decode` rejects (more than 9 octets), and
  computed the first subidentifier without overflow checking. Found by property testing. Product
  code encodes only registered constant OIDs, so this was not reachable from untrusted input.

### Security

- Finding F1 (liboqs 0.16.0 SLH-DSA short-signature over-read) was bounded with a guard-page test.
  It is fixed upstream in liboqs PR #2587. NoKitty's wrapper checks exact lengths before the call,
  and liboqs is never in the default build.

## Foundation (M0)

### Added

- Cargo workspace with a pinned toolchain (Rust 1.97.0), workspace lint policy, `deny.toml`,
  CycloneDX SBOM generation, and SHA-pinned GitHub Actions.
- Governance, security policy, licensing, requirements registry and ADR-0001 to ADR-0006.
