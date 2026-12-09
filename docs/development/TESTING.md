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
| Exhaustive OID re-encode (7) | Every OID with 1 to 3 content bytes (16 843 008 inputs): each accepted input re-encodes to itself, and the accepted count equals one derived from X.690 §8.19 | `verification/nokitty-properties/tests/exhaustive_reencode.rs` | `cargo test -p nokitty-properties --locked --test exhaustive_reencode` | `Verify` |
| Kani bounded proofs (7) | No panic or overflow in the core decoders, and exactness of the ML-KEM-512 modulus check, for every input within each harness's stated bound (evidence, not a release gate) | `verification/nokitty-kani/` (see its [README](../../verification/nokitty-kani/README.md)), `scripts/ci-kani.sh` | `bash scripts/ci-kani.sh <out>` (kani-verifier 0.68.0) | `Assurance` |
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

Not covered at all: side-channel evaluation (Level 8, `THREAT_MODEL.md` R-3) and Windows. macOS and
Linux AArch64 run as non-blocking jobs.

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

## 6. Mutation testing

`scripts/ci-mutants.sh` runs cargo-mutants 27.1.0 (installed with
`cargo install cargo-mutants --version 27.1.0 --locked`) over two scopes:

- all of `nokitty-core`;
- the facade's policy-enforcement paths: `crates/nokitty/src/{context,ops,keys}.rs`. This run
  includes the `#[ignore]`d tests that need OpenSSL 3.5 at runtime (`-- -- --include-ignored`), so it
  needs `OPENSSL_DIR`.

The `mutants` job in `.github/workflows/assurance.yml` runs the script weekly and on manual dispatch.
It is non-blocking (`continue-on-error: true`) and uploads both `mutants.out` directories. A missed
mutant is a test gap: kill it with a test, or record it below as equivalent and add its exact
`file:line:col` pattern to `.cargo/mutants.toml`. Because each pattern names the line and column, it
stops matching when the code moves, and the mutant is reported again rather than staying hidden.

### Scores (2026-12-09)

Score = caught / (caught + missed). Unviable mutants (they do not compile) are not counted.

| Scope | Run | Caught | Missed | Unviable | Score |
|---|---|---|---|---|---|
| nokitty-core | before | 641 | 104 | 65 | 86.0 % |
| nokitty-core | after the new tests, no exclusions | 723 | 22 | 65 | 97.0 % |
| facade (3 files) | before, mock-provider tests only | 76 | 42 | 62 | 64.4 % |
| facade (3 files) | before, with native tests | 100 | 18 | 62 | 84.7 % |
| facade (3 files) | after, with native tests, E-5 excluded | 117 | 0 | 62 | 100 % |

The core "after" run with the exclusions is recorded in `ACCEPTANCE.md` (rows C1 and C2). The tests
added to kill mutants are in:

- `crates/nokitty-core/tests/mutation_kills.rs`;
- the `#[cfg(test)]` modules of `key_formats.rs` and `policy.rs`;
- `crates/nokitty/src/tests/mutation_kills.rs`, together with the mock provider's `skew` field.
  `skew` returns a key with the wrong provider, algorithm or kind, so the facade's provider-output
  consistency checks become reachable.

### Equivalent and unkillable mutants

- **E-1: `|` to `^` on disjoint bits.** The sites are:
  - `fips203.rs` 51:34 and 52:39;
  - `key_formats.rs` 189:58;
  - `oid.rs` 71:44 and 121:26;
  - `pem.rs` 42:28, 42:40 and 122:26.

  At each site the two operands have no set bit in common (for example `0x80 | (v & 0x7f)`, or a
  value shifted left combined with one masked below the shift). With no common bit, `a | b == a ^ b`
  for every input. Equivalent.
- **E-2: `aead_limits.rs` 98:74, `>` to `==` or `>=` in the `SP800_38D_MAX_PLAINTEXT` comparison.**
  The left operand of `||`, `len > NOKITTY_ONE_SHOT_MAX`, already rejects every length above
  `NOKITTY_ONE_SHOT_MAX` (64 MiB). That limit is below `SP800_38D_MAX_PLAINTEXT`, so the right
  operand is only evaluated with `len <= 64 MiB`, where `>`, `==` and `>=` are all false. Equivalent
  while the one-shot limit is the smaller one. A compile-time assertion in
  `crates/nokitty-core/tests/mutation_kills.rs` checks that ordering, so if it changes the test
  target stops compiling and the exclusion has to be reconsidered.
- **E-3: `keyfile.rs` 134:5 and 146:5.** These are the `cfg(not(unix))` stubs. They are not compiled
  on Linux, where mutation testing runs, so the mutants cannot be tested here; they are not
  equivalent. Windows CI is not in scope.
- **E-4: `keyfile.rs` 52:33, `||` to `&&` in the device/inode re-check.** This check detects a path
  swapped between `symlink_metadata` and `open`. Killing the mutant takes a swap that changes the
  inode but keeps the device (or the reverse) inside that window, which a deterministic test cannot
  arrange without fault injection. It is not equivalent: the mutant weakens a time-of-check to
  time-of-use defense. It is deliberately **not** excluded, so it stays visible as the one missed
  mutant in every report.
- **E-5: `context.rs` 113:9, `Context::builder()` to `Default::default()`.** The function body is
  `ContextBuilder::default()`, so the mutant returns the same value. Equivalent.
