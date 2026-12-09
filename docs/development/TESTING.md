# Testing

How NoKitty is tested, what each layer establishes, and the command that runs it. Levels refer to
`specifications/VERIFICATION_STRATEGY.md`. What a passing result allows the project to claim is
governed by `docs/security/SECURITY_CLAIMS.md` §3.

## 1. Layers

| Layer (Level) | What it establishes | Location | Command | Runs in CI |
|---|---|---|---|---|
| Unit and invariant tests (1–2) | Registry, policy engine, codecs, lifecycle, error contract; ported reference-model invariants (NK-INV-*) | `crates/*/src`, `crates/nokitty-core/tests/invariants.rs` | `cargo test --workspace --locked` | `Verify` |
| Compile-fail doctests (2) | Capability types (`Grant`, `Secret`, keys) cannot be forged or misused | `crates/nokitty-core/src`, `crates/nokitty/src/keys.rs` | same | `Verify` |
| Dependency policy | Core depends only on `zeroize`; no serialization or logging crates; research provider confined to its feature | `crates/nokitty-core/tests/dependency_policy.rs`, `crates/nokitty-cli/tests/release_features.rs`, `scripts/check-no-research.sh` | same, plus `bash scripts/check-no-research.sh` | `Verify` |
| Known-answer tests (3) | Conformance to NIST ACVP and PQ KAT vectors for ML-KEM and ML-DSA; digests, HKDF and AES-GCM vectors | `crates/nokitty/tests/acvp*.rs`, `crates/nokitty/tests/vectors/` | `cargo test --workspace --locked -- --include-ignored` (needs OpenSSL ≥ 3.5) | native jobs |
| Vector provenance | Each vector file matches the SHA-256 recorded in its provenance manifest | `scripts/check-vector-provenance.sh` | `bash scripts/check-vector-provenance.sh` | `Verify` |
| Interoperability (4) | SPKI, PKCS#8 and signatures exchange with the `openssl` CLI | `crates/nokitty-cli/tests/interop.rs`, `crates/nokitty-openssl/tests/der_interop.rs` | as for KATs | native jobs |
| Negative tests (5) | Exact error kinds for wrong lengths, tampering, wrong context, bad permissions, malformed encodings | `crates/nokitty/tests/negative.rs`, `crates/nokitty/tests/openssl_e2e.rs` | as for KATs | native jobs |
| Property-based tests (6) | Canonical-encoding uniqueness for OID, PEM, SPKI and PKCS#8; the policy engine grants only what an Allow rule names, and Deny overrides; lifecycle monotone over arbitrary transition paths | `verification/nokitty-properties/tests/properties.rs` | `cargo test -p nokitty-properties --locked` (raise cases with `PROPTEST_CASES`) | `Verify` |
| Exhaustive models and exact bounds (7) | Every interleaving (≤ 3 threads × 2 calls) of the `InvocationBudget` and `StateCell` CAS loops under a weak-memory abstraction; lifecycle Lemma 9 and temporal properties; policy × lifecycle composition over 1,023,120 requests; collision-probability enclosures; recovery cut sets ([ADVANCED_MATH_ASSURANCE.md](../assurance/ADVANCED_MATH_ASSURANCE.md)) | `verification/nokitty-amath/` | `cargo test -p nokitty-amath --locked`; `python3 verification/nokitty-amath/tools/collision_reference.py --check` | `Verify` |
| Fuzzing (6) | No panic on arbitrary input, canonical-encoding properties, agreement with the reference model | `fuzz/` (see [fuzz/README.md](../../fuzz/README.md)) | `cd fuzz && cargo +nightly fuzz run <target>` | `Assurance` |
| Miri | No undefined behavior in `nokitty-core`, test suite included | — | `MIRIFLAGS="-Zmiri-strict-provenance -Zmiri-disable-isolation" cargo +nightly miri test -p nokitty-core` | `Assurance` |
| AddressSanitizer | No Rust-side memory errors or leaks across the OpenSSL FFI boundary | `scripts/ci-asan.sh` | `OPENSSL_DIR=<prefix> bash scripts/ci-asan.sh` | `Assurance` |
| ThreadSanitizer | No data race reported across the OpenSSL FFI boundary for the tests that run, including multi-threaded stress tests on one shared `Context`; std rebuilt and libcrypto instrumented | `scripts/ci-tsan.sh`, `crates/nokitty/tests/concurrency.rs`, `scripts/tsan-suppressions.txt` | `OPENSSL_DIR=<TSan-instrumented prefix> bash scripts/ci-tsan.sh` | `Assurance` |
| Public API snapshot | The public API of `nokitty` and `nokitty-core` changes only together with a reviewed snapshot in `api/` | `api/`, `scripts/check-public-api.sh` | `bash scripts/check-public-api.sh` | `Assurance` |
| Error-contract completeness | Every `ErrorKind` is provoked through the facade or reserved with a reason; exit codes match `ERROR_CONTRACT.md` and `GETTING_STARTED.md` | `crates/nokitty/src/tests/error_contract.rs` | `cargo test --locked -p nokitty --lib error_contract` | `CI` |
| Benchmarks (not a gate) | Facade overhead against direct provider calls; CI only checks that every benchmark runs once | `verification/nokitty-bench/` | `cargo bench --locked --manifest-path verification/nokitty-bench/Cargo.toml` | `Assurance` (`--test` mode) |
| Coverage | Line coverage, including provider tests (reported, not gated) | — | `cargo llvm-cov --workspace -- --include-ignored` | `Assurance` |
| Installed binary | `cargo install` result performs real sign, verify and KEM workflows with correct exit codes | `scripts/verify-install.sh` | `bash scripts/verify-install.sh` | native jobs |

Not covered at all: side-channel evaluation (Level 8, `THREAT_MODEL.md` R-3), Windows, and AArch64.
macOS runs as a non-blocking job.

## 2. Tests that need OpenSSL 3.5 or later

Tests that call the real provider are `#[ignore]`d in a plain `cargo test`, because many systems
ship OpenSSL 3.0, which the provider refuses. They run with `-- --include-ignored` and
`OPENSSL_DIR` set (see [GETTING_STARTED.md](GETTING_STARTED.md)). In CI:

- the native jobs (OpenSSL 4.1.1 and 3.5.10) run every test with `--include-ignored`;
- `scripts/check-mandatory-tests.sh` fails the job if any test in `scripts/mandatory-tests.txt` did
  not run and pass, or if any test target reports a test as ignored. A skipped crypto test therefore
  cannot produce a green run.

## 3. Test-design rules

- A test exercises code behavior. Assertions that compare a constant to itself are not tests.
- Test vectors come from a standard or a reviewed upstream source, with a provenance manifest.
  They are never fabricated.
- Generated-input tests must be shown to be non-vacuous: their generators must produce inputs on
  which the property's hypothesis holds. The policy property generates valid policies by
  construction for this reason.
- Integration tests execute the real compiled binary through `CARGO_BIN_EXE_nokitty`.

## 4. Regression rules

- Every fixed defect gets a test that fails before the fix and passes after, where practical.
- Tests are not weakened to pass. If a test is wrong, the PR explains the change to it.
- Fuzzer findings are recorded in [fuzz/README.md](../../fuzz/README.md), section "Findings".

## 5. Evidence

Results are recorded in `ACCEPTANCE.md` with the exact command and exit status. A requirement is
`VERIFIED_LOCAL` only after a command has run successfully and the result is recorded. It is
`VERIFIED_CI` only after a GitHub Actions run for the same commit has passed.
