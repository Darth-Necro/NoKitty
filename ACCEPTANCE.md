# Acceptance and Evidence Ledger

Last updated 2026-12-04 (M0). Every requirement in [REQUIREMENTS.md](REQUIREMENTS.md) appears here.

## Status vocabulary

| Status | Meaning |
|---|---|
| `NOT_STARTED` | No work performed. |
| `IN_PROGRESS` | Work performed; acceptance condition not yet met. |
| `IMPLEMENTED` | Artifact exists; no executable verification has been recorded for it. |
| `VERIFIED_LOCAL` | The applicable command or test was executed in this environment and succeeded. |
| `VERIFIED_CI` | A GitHub Actions run for the same commit succeeded. |
| `BLOCKED_EXTERNAL` | Work cannot complete because of a named external cause. |
| `FAILED` | An executed verification failed. |
| `NOT_APPLICABLE` | The requirement does not apply, with stated reason. |

Rules: `VERIFIED_LOCAL` requires a recorded command and result. `VERIFIED_CI` requires a CI run for the same commit.
Documentation alone is never recorded as verification.

## Local verification record (2026-12-04)

Environment: Linux, `cargo 1.97.0 (c980f4866 2026-06-30)`, `rustc 1.97.0 (2d8144b78 2026-07-07)`, toolchain
selected by `rust-toolchain.toml` (confirmed by `rustup show active-toolchain`).

| # | Command | Exit | Result |
|---|---|---|---|
| L1 | `git diff --check` | 0 | No whitespace errors |
| L2 | `cargo fmt --all -- --check` | 0 | Formatting clean |
| L3 | `cargo check --workspace --all-targets --locked` | 0 | Compiled |
| L4 | `cargo clippy --workspace --all-targets --locked -- -D warnings` | 0 | No warnings |
| L5 | `cargo test --workspace --locked` | 0 | 8 unit tests and 9 integration tests passed (17 total) |
| L6 | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | 0 | Documentation generated |
| L7 | `cargo run --locked -q -p nokitty-cli -- --help` | 0 | Help text printed |
| L8 | `cargo run --locked -q -p nokitty-cli -- --version` | 0 | `nokitty 0.1.0` |
| L9 | `cargo run --locked -q -p nokitty-cli -- --bogus` | 2 | Usage error on stderr (expected) |
| L10 | `cargo cyclonedx --format json --spec-version 1.5 --all-features --override-filename nokitty-sbom` | 0 | SBOM generated; JSON parsed; `bomFormat` = `CycloneDX`, `specVersion` = `1.5`, component `nokitty-cli 0.1.0`, 0 external components |
| L11 | `cargo deny --locked check advisories bans licenses sources` | 0 | `advisories ok, bans ok, licenses ok, sources ok`. Warnings: license allowances not encountered (expected with no dependencies). |
| L12 | `bash scripts/check-docs.sh` (first run, before `ACCEPTANCE.md` existed) | 1 | Correctly reported the missing file and the links to it |
| L13 | `bash scripts/check-docs.sh` (after this file was added) | 0 | All required files present; no broken relative links |
| L14 | `bash scripts/verify.sh` (full sequence, L1 to L13 plus cargo-deny) | 0 | `verify.sh: all executed steps passed` |
| L15 | `actionlint -no-color .github/workflows/ci.yml .github/workflows/supply-chain.yml` | 0 | No findings |
| L16 | `shellcheck scripts/*.sh` (shellcheck 0.11.0, via shellcheck-py) | 0 | No findings |

## Requirements

| ID | Acceptance condition | Verification method | Evidence location | Status | Responsible |
|---|---|---|---|---|---|
| NK-FND-001 | Workspace builds with a committed lockfile | L3, L4, `cargo metadata --locked` | `Cargo.toml`, `Cargo.lock` | VERIFIED_CI | Agent 01 |
| NK-FND-002 | CLI supports `--help` and `--version`, performs no crypto | L7, L8, integration tests | `crates/nokitty-cli/` | VERIFIED_CI | Agent 01 |
| NK-FND-003 | Toolchain pinned and active | `rustup show active-toolchain` | `rust-toolchain.toml`, ADR-0002 | VERIFIED_CI | Agent 01 |
| NK-FND-004 | Formatting check passes | L2 | `rustfmt.toml`, CI `ci.yml` | VERIFIED_CI | Agent 01 |
| NK-FND-005 | Clippy passes with warnings denied | L4 | `Cargo.toml` `[workspace.lints]`, CI | VERIFIED_CI | Agent 01 |
| NK-FND-006 | Unit and integration tests pass | L5 | `crates/nokitty-cli/src/lib.rs`, `tests/cli.rs` | VERIFIED_CI | Agent 01 |
| NK-FND-007 | Advisory check configured and passes; no advisory ignored | L11, L14 | `deny.toml`, `supply-chain.yml` | VERIFIED_CI | Agent 01 |
| NK-FND-008 | License check configured and passes | L11, L14 | `deny.toml`, `docs/legal/LICENSING.md` | VERIFIED_CI | Agent 01 |
| NK-FND-009 | Setup documentation sufficient for a new contributor | Clean-clone build and test (section "Clean clone test") | `docs/development/GETTING_STARTED.md` | VERIFIED_LOCAL | Agent 01 |
| NK-FND-010 | Apache-2.0 `LICENSE` unmodified; `NOTICE` limited; licensing analysis | SHA-256 of `LICENSE` recorded; review | `LICENSE`, `NOTICE`, `docs/legal/LICENSING.md` | IMPLEMENTED | Agent 01 |
| NK-FND-011 | Attribution framework exists with rules | Review | `THIRD_PARTY_LICENSES.md` | IMPLEMENTED | Agent 01 |
| NK-FND-012 | Authority matrix, rules, handoffs | Review | `AGENTS.md`, `docs/governance/AGENT_COORDINATION.md` | IMPLEMENTED | Agent 01 |
| NK-FND-013 | Policy, limitations, and disclosure route; open item recorded | Review; B-2 recorded | `SECURITY.md`, `docs/security/SECURITY_LIMITATIONS.md` | IMPLEMENTED | Agent 01 |
| NK-FND-014 | Maturity declared consistently | Integration test asserts maturity text | `crates/nokitty-cli/tests/cli.rs` | VERIFIED_CI | Agent 01 |
| NK-FND-015 | PR template and contribution rules | Review; PR creation pending (see NK-FND-020) | `.github/pull_request_template.md`, `CONTRIBUTING.md` | IMPLEMENTED | Agent 01 |
| NK-FND-016 | Status ledger and acceptance ledger exist | Review | `PROJECT_STATUS.md`, this file | IMPLEMENTED | Agent 01 |
| NK-FND-017 | Provider readiness with sources and verification date | Review of cited sources (2026-12-04) | `docs/development/PROVIDER_READINESS.md` | IMPLEMENTED | Agent 01 |
| NK-FND-018 | Branding restrictions documented; no final artwork | Review | `branding/BRAND_GUIDELINES.md` | IMPLEMENTED | Agent 01 |
| NK-FND-019 | CycloneDX SBOM generated | L10 | `.github/workflows/supply-chain.yml` (`sbom` job) | VERIFIED_CI | Agent 01 |
| NK-FND-020 | Identity verified; branch pushed; PR opened; CI observed on PR head | `gh api repos/Darth-Necro/NoKitty` (owner, empty-repo state, push permission); `git ls-remote`; PR #2 at https://github.com/Darth-Necro/NoKitty/pull/2; CI runs listed below | `PROJECT_STATUS.md`, this file, PR #2 | VERIFIED_CI | Agent 01 |
| NK-FND-021 | `unsafe` denied; undocumented `unsafe` denied; panic patterns warned | L4 (lint configuration applied to all targets) | `Cargo.toml` `[workspace.lints]` | VERIFIED_CI | Agent 01 |
| NK-FND-022 | Required-file and link check runs and passes | L12, L13, L14 | `scripts/check-docs.sh`, `ci.yml` | VERIFIED_CI | Agent 01 |
| NK-FND-023 | ADRs exist for each M0 engineering decision | Review | `docs/decisions/` | IMPLEMENTED | Agent 01 |

### CI status

Recorded for head commit `8beab83` (PR #2, `https://github.com/Darth-Necro/NoKitty/pull/2`). The tree is identical to
the foundation commit `d144436`; this ledger-only commit changes `ACCEPTANCE.md` alone.

| Workflow | Event | Run | Result |
|---|---|---|---|
| `ci.yml` (Verify, ubuntu-24.04) | pull_request | https://github.com/Darth-Necro/NoKitty/actions/runs/47342841850 | success |
| `ci.yml` (Verify, ubuntu-24.04) | push | https://github.com/Darth-Necro/NoKitty/actions/runs/47342822115 | success |
| `supply-chain.yml` (cargo-deny, cargo-cyclonedx) | pull_request | https://github.com/Darth-Necro/NoKitty/actions/runs/47342841789 | success |
| `supply-chain.yml` (cargo-deny, cargo-cyclonedx) | push | https://github.com/Darth-Necro/NoKitty/actions/runs/47342822194 | success |

Requirements at `VERIFIED_CI` are those whose acceptance condition is exercised by these green jobs:
NK-FND-001 to 008, 014, 019, 020, 021, 022. NK-FND-009 remains `VERIFIED_LOCAL` (clean-clone test).

Current head `2e2a775`: all four runs (CI and Supply chain, push and pull_request) completed with success; PR #2 `mergeable: true`, `mergeable_state: clean`.

## Clean clone test

Executed 2026-12-04 on commit `f52cc84` (branch `claude/dreamy-cerf-22mhbs`). That commit was amended before push to record this result. The amendment changed only this file, so the code tested is identical to the pushed commit. Procedure: `git clone` of the
committed branch into an empty directory, then `cargo build --workspace --locked`, `cargo test --workspace --locked`,
`cargo run --locked -q -p nokitty-cli -- --help` and `-- --version`. Results: build exit 0; tests 8 unit and 9
integration passed; `--help` exit 0; `--version` printed `nokitty 0.1.0`; the clone had no uncommitted changes.
This verifies NK-FND-009 for the commands listed in GETTING_STARTED.md sections 3 through 6.

## Blockers referenced here

See `PROJECT_STATUS.md`, section "Known blockers" (B-1 through B-5).

## PROMPT CODE 004 reconciliation (2026-12-04)

Current evidence, by requirement. Documentation-only commits after `8beab83` did not change any code; their tree
differs from the verified tree only in documents, as stated per commit below.

| Commit | Content change | Verification |
|---|---|---|
| `8beab83` | Merge of `main` into foundation; identical tree to `d144436` | CI and Supply chain green (runs 47342822115, 47342841850, 47342822194, 47342841789) |
| `2e2a775` | ACCEPTANCE.md only | Runs green (47343331487, 47343331540, 47343339995, 47343339974) |
| `e6d889e` | ACCEPTANCE.md, PROJECT_STATUS.md, PROVIDER_READINESS.md only | Runs green (Verify and SBOM and cargo-deny, all success) |
| `47b9b81` | ADR status and PROJECT_STATUS only | Runs green (47345070392, 47345070041, 47345080666, 47345080795) |

Commit `47b9b81` was the PR #2 head. PR #2 was merged into `main` as `829f36d` on 2026-12-04 at 13:35:24Z. Its CI covers the same code as `d144436`, plus documentation. CI on `829f36d`: Verify, CycloneDX SBOM, and cargo-deny all `success`.

Post-merge status commits on the session branch (documentation only; no code, workflow, or dependency change):

| Commit | Change | CI (push and pull_request) | Local verification |
|---|---|---|---|
| `1094571` | PROJECT_STATUS.md, AGENT_COORDINATION.md | Verify, SBOM, cargo-deny: all `success` | `scripts/verify.sh` exit 0; `check-docs.sh` exit 0 |
| `50518c0` | ACCEPTANCE.md | Verify, SBOM, cargo-deny: all `success` | `check-docs.sh` exit 0; `git diff --check` clean |

Limitation: `50518c0` is the head of draft PR #4 at the time this row was written. A row recording the CI of the commit that contains this row cannot exist in the file itself; the PR's check runs are the evidence for that commit.
Repository description and topics were re-attempted on 2026-12-04 and refused by the proxy (HTTP 403, "Repository settings writes are not permitted through this proxy"). The repository has no description and no topics.

| ID | Status now | Basis |
|---|---|---|
| NK-FND-013 | IMPLEMENTED | Policy is complete. The reporting channel is **disabled** (API verified 2026-12-04). Owner action required. |
| NK-FND-015 | IMPLEMENTED | PR #2 exists and is ready for review. Merge is not done. |
| NK-FND-016 | IMPLEMENTED | `PROJECT_STATUS.md` reconciled 2026-12-04. |
| NK-FND-020 | VERIFIED_CI | Identity, branch, PR, and CI verified on `47b9b81`. Default branch still the session branch (owner action B-1). |

Dependabot pull requests (not merged; CI evidence only):

| PR | Change | Head | CI | Compatibility note |
|---|---|---|---|---|
| #1 | `actions/upload-artifact` 6.0.0 → 7.0.2 (`cf430e03…`) | `2773bb3` | CI and Supply chain success | Release notes unreachable (HTTP 403). Compatibility is established by the SBOM job on that head only. |
| #3 | `actions/checkout` 6.0.3 → 7.0.1 (`3d3c42e5…`) | `b7e37e7` | CI and Supply chain success | Release notes unreachable (HTTP 403). Compatibility is established by the Verify and cargo-deny jobs on that head only. |

Both SHAs were verified against `git ls-remote --tags` on 2026-12-04 (tags `v7.0.1` and `v7.0.2`, lightweight).
PR #3 was merged into `main` at 2026-12-04 14:52:43Z (`main` at `24ca7ae`; check runs success). PR #1 is open,
targets `main`, and awaits an owner decision.

## v0.1 acceptance reconciliation, Agent 02 view (S1 to S17)

Criteria are from `specifications/RELEASE_V0_1.md`. Each row states only what was run in the working tree
on branch `claude/provider-crates-1796391909` (uncommitted at the time of writing; commit denied by the
permission classifier). Nothing here is marked verified without a recorded command. Statuses use the vocabulary above. `IN_PROGRESS` means
some evidence exists and a gap is listed; none of these rows is `VERIFIED_LOCAL` for the whole criterion. No criterion is claimed complete; v0.1 is not ready.

| ID | Status | Evidence (command and result) | Gap |
|---|---|---|---|
| S1 | IN_PROGRESS | `cargo clippy --workspace --all-targets --locked -- -D warnings` exit 0; `cargo fmt --all -- --check` exit 0; `cargo test --workspace --locked` 115 passed, 0 failed | CI has not run on this head; `cargo doc` and `cargo deny` not re-run after the facade was added |
| S2 | IN_PROGRESS | CLI commands `providers`, `policy show`, `registry`, `hash`, `sign keygen/create/verify`, `kem keygen/encapsulate/decapsulate` exercised manually; exit codes 3 and 7 observed | `cargo install --path` not run; full exit-code matrix not tested |
| S3 | IN_PROGRESS | `nokitty-core` provider contract is `contract.rs` plus zeroizing `Secret`; compile-fail doctests for `Grant` (2) and `Secret` (3) pass | `Sealed` and `AeadKey` compile-fail tests not written; doctests not checked for failing for the intended reason |
| S4 | IN_PROGRESS | Version gate rejects system OpenSSL 3.0.13; provider tests pass on 4.1.1 and 3.5.10 (`scripts/provider-verify.sh`, exit 0 in the FFI review run) | Level 3 KATs for every S6 to S8 algorithm not evidenced |
| S5 | IN_PROGRESS | `nokitty providers` implemented; `nk_inv_002_*` ported (facade: 2 tests, core: exhaustive capability test) all pass | CLI output not captured as a record |
| S6 | IN_PROGRESS | ML-KEM-768/1024 round trips and SPKI/PKCS#8 interop with `openssl` CLI (4 ignored interop tests pass on 4.1.1) | ACVP keyGen/encapDecap not run; implicit-rejection test not evidenced; ML-KEM-512 restricted path only mock-tested. Implicit rejection and length checks: `cargo test -p nokitty --test openssl_e2e -- --ignored` 7 passed on OpenSSL 4.1.1 and 3.5.10 |
| S7 | IN_PROGRESS | ML-DSA-65/87 sign/verify with context and import/export interop with `openssl` CLI on 4.1.1 | ACVP keyGen/sigGen/sigVer not run; deterministic KAT build not evidenced |
| S8 | IN_PROGRESS | AEAD budget, imported-key seal gate and open-failure uniformity tested against a mock provider only | SHA-256 and SHA3-256 `abc` vectors, AES-GCM tamper suite and HKDF purpose binding pass in the `openssl_e2e` run (7 passed on 4.1.1 and 3.5.10); full ACVP or SP 800-38D vector sets and RFC 5869 Appendix A not run |
| S9 | IN_PROGRESS | 15 core invariants and 22 facade enforcement tests ported and passing | Migration and recovery tests remain in the reference model by design; port status for those is not decided here (Agent 03) |
| S10 | IN_PROGRESS | `bash scripts/check-no-research.sh` exit 0: no `oqs` crate in default `nokitty-cli` graph (H-5), no liboqs strings in release binary (H-6) | `research-oqs` wired to `nokitty-oqs` on main (`7757168`). Release CLI assertions (no `research-oqs`, no `nokitty-oqs`, no liboqs link) in `nokitty-cli/tests/release_features.rs`, run in CI and in the mandatory-test gate. `check-no-research.sh` re-run on the merged tree (`54bf40b`, default target dir): exit 0, `ok: no research strings in target/release/nokitty` |
| S11 | IN_PROGRESS | `Secret<T>` zeroize test, redaction tests, compile-fail doctests pass | "No serde or logging dependency in core crates" not checked by a command |
| S12 | IN_PROGRESS | Negative tests: wrong length, wrong context, mode-0644 key refused, SPKI/PKCS#8 truncation and trailing bytes, cross-type import, strict-PEM rejections (`openssl_e2e`, 7 passed on 4.1.1 and 3.5.10) | Level-5 suite in `VERIFICATION_STRATEGY.md` section 3 not complete; malformed-DER facade tests not written |
| S13 | NOT_STARTED | None | No vector provenance manifest |
| S14 | IN_PROGRESS | (a) `cargo test -p nokitty-cli --test interop -- --ignored` 4 passed on OpenSSL 4.1.1 | (a) not run on 3.5.10; (b) OpenSSL to liboqs cross-test not run |
| S15 | NOT_STARTED | Agent 01 owns `SECURITY_LIMITATIONS.md` | Not reviewed here |
| S16 | IN_PROGRESS | `scripts/ci-build-openssl.sh` verifies the tarball SHA-256 (pinned, and equal to the upstream-published value) and the OpenPGP signature for 4.1.1 and 3.5.10 (`VERIFY_ONLY=1`, exit 0); wrong key pin and mismatched signature exit 1 | Key fingerprint pin not cross-checked against openssl.org; the full pinned build path first runs in CI on PR #12 |
| S17 | IN_PROGRESS | `cargo deny --locked check advisories bans licenses sources` passed in `scripts/verify.sh` on the docs branch (no facade crate) | Not re-run with the facade and new dependencies; OpenSSL and liboqs attribution not reviewed |

## Agent 03 integration record (2026-12-04)

Single facade after reconciling the two competing `crates/nokitty` implementations: Agent 02's facade,
CLI, end-to-end and interop tests are the base; Agent 03's hardened core codecs (`kdf_info`,
`key_formats`, `oid`), strict profile and known-answer tests are kept; Agent 03's duplicate facade and
PEM codec are retired. Changes made by Agent 03 in the reconciled facade:

- C-10 resolved: `KemSharedSecret` (no public constructor, not `Clone`, consumed by `derive_aead_key`);
  derived-key origin follows the secret's provenance.
- Key lifecycle (O-06): every typed key carries an atomic state; `transition` uses
  `key_lifecycle::transition` as owner; the state enters every policy request.
- Policy clock: the context supplies `now` when the policy has `not_after` (previously always `None`, so
  any expiring policy failed with `TimeRequired`).
- Duplicate provider identifiers refused at build; family check before policy on every key import;
  `verifying_key` and `encapsulation_key` derive public keys from private ones; `MAX_XOF_OUTPUT` and digest
  output-length checks; `generate_key_with_limit`.

Verification on the reconciled tree, OpenSSL 3.5.10 at runtime (`OPENSSL_DIR`, `LD_LIBRARY_PATH` set):

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | exit 0 |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | exit 0 |
| `cargo test --workspace --locked -- --include-ignored` | 171 passed, 0 failed |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | exit 0 |
| `bash scripts/check-docs.sh` | exit 0 |
| `cargo test -p nokitty --locked --test acvp -- --include-ignored` | 8 passed: ACVP ML-DSA keyGen (75), ML-KEM keyGen (75), ML-DSA sigVer pure (45), GCM (4), digests (7), KEM-HKDF-AEAD under the default policy, FIPS 203 §7.2 modulus check, family confusion |
| Mutation checks (state ignored in key context; unchecked lifecycle transition; derived-key provenance dropped; family check removed; AEAD budget not reserved) | 5 of 5 detected by the test suite |

Follow-up on the same branch: `keyfile` refuses symbolic links (lstat, then device/inode match on the
open descriptor) and removes a partial file when writing or `fsync` fails (tests
`symbolic_links_are_refused_for_reading_and_writing`, `a_failed_write_or_flush_removes_the_partial_file`);
`crates/nokitty-cli/tests/exit_codes.rs` drives the binary through exit statuses 0, 2, 3, 5, 6, 7 and 8,
checks 0600 modes and that the KEM secret never reaches stdout or stderr (exit 4 has no CLI path in v0.1:
there is no AEAD command; 9, 10 and 70 cannot be provoked without fault injection). After these changes:
`cargo test --workspace --locked -- --include-ignored` 174 passed, 0 failed; clippy, fmt, rustdoc and
`check-docs` exit 0. O-14 FFI review recorded in `docs/security/FFI_REVIEW.md`.

Level-5 negative suite (`VERIFICATION_STRATEGY.md` §3) against the real provider:
`crates/nokitty/tests/negative.rs`, 12 tests covering N-1 to N-9, N-12 and N-15 for all three ML-KEM and
ML-DSA parameter sets (FIPS 203 §7.2 coefficient 3329 at the first and last index and 4095 in the middle,
each accepted at 3328; implicit rejection stable across calls; all-zero and foreign-key signatures;
every nonce, ciphertext and AAD byte and all 128 tag bits; non-minimal, three-octet and indefinite DER
lengths in SPKI and PKCS#8; producing operations in Retired, Revoked, Compromised and Destroyed). N-10,
N-11, N-13 and N-14 were already covered (core `invariants.rs`, provider tests, `pem.rs`,
`exit_codes.rs`). The AES key, nonce and tag lengths are fixed by type; three `compile_fail,E0308`
doctests in `crates/nokitty/src/keys.rs` pin that (each snippet compiled separately and failed with
E0308; the corrected snippet compiles). Mutation checks: accepting a non-minimal `81` or `82` length,
removing the key-state gate and removing the G4 minimum-category gate each fail exactly one test.
`cargo test --workspace --locked -- --include-ignored`: 205 passed, 0 failed; clippy `-D warnings` and fmt
exit 0. Added after: `n12_pkcs8_v2_embedded_public_key_must_match_the_seed` (`KEY_FORMATS.md` §3 rules 5
and 6, all six parameter sets, hand-built RFC 5958 v2 structures; a matching key imports, another key's
or a one-bit-flipped `publicKey` is `InvalidKey`, `publicKey` in v1 and `attributes` are
`MalformedEncoding`, version 2 is `UnsupportedFormatVersion`). Removing the derived-versus-embedded
comparison in either the ML-DSA or the ML-KEM import path fails this test.

S11 dependency rule enforced by `crates/nokitty-core/tests/dependency_policy.rs` (4 tests): parses the
workspace `Cargo.lock`, refuses any `serde*`, `log`, `tracing*`, `slog*`, `env_logger`, `log4rs`, `fern`,
`oqs` or `oqs-sys` package, and confines `nokitty-oqs` to the facade (the only dependent; not reachable from
`nokitty-core` or `nokitty-openssl`; its own closure clean). Since `7757168` (main) wires `research-oqs`, the
lock records `nokitty-oqs` as that optional dependency. It also requires the `nokitty-core` closure to be exactly
{`nokitty-core`, `zeroize`}. Mutation: a `serde` edge injected into `nokitty-core` in the lock (test binary
run directly, so cargo cannot rewrite the lock first) fails 2 of 3 tests; the restored lock passes 3 of 3.

S2 install: `cargo install --path crates/nokitty-cli --locked --root <scratch>` exit 0; the installed
`nokitty providers` exit 0 (OpenSSL 3.5.10, 56 self-tested capabilities, bound by policy);
`printf abc | nokitty hash --alg sha-256` printed
`ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` (FIPS 180-4 example value), exit 0.

Further known answers through the facade (`crates/nokitty/tests/acvp.rs`, 11 tests in all):
`acvp_mlkem_encapsulation_key_check` (ACVP encapDecap encapsulationKeyCheck, 30 cases, 15 valid imported
and 15 invalid refused with `InvalidKey`, codec and import agreeing on every case);
`independent_mlkem_kat_decapsulation_and_implicit_rejection_from_seeds` (post-quantum-cryptography/KAT,
three parameter sets: seed to `pk`, `ct` to `ss`, invalid `ct_n` to the implicit-rejection secret `ss_n`);
`independent_mldsa_kat_seed_import_and_verification` (same source, deterministic and hedged for each
parameter set: seed to `pk`, KAT signature verifies, other context or message is `InvalidSignature`).
`python3 -I tools/extract_vectors.py <cached sources> <out>` reproduces every committed vector file byte
for byte, and each `derived_sha256` matches. A one-digit change to `ss_n` or to an ekcheck verdict in a
working copy fails the corresponding test. ACVP encapsulation with fixed `m` and ML-DSA sigGen remain
unrun: they need a deterministic-randomness hook in the provider (provider lane).
`hkdf_known_answers_at_the_provider_contract`: RFC 5869 Appendix A.1 (HKDF-SHA-256) and Wycheproof
tcId 11 (HKDF-SHA-384, HKDF-SHA-512) through `KdfOps::hkdf` with a grant issued by `Policy::evaluate` (the
facade accepts only canonical `info`, so raw RFC inputs cannot pass through it); a grant for another HKDF
variant is `PolicyDenied`; L = 255 * HashLen succeeds; L = 0 and 255 * HashLen + 1 are `InvalidInputLength`.
A one-digit change to an expected OKM in a working copy fails the test.
`cargo test --workspace --locked -- --include-ignored`: 217 passed, 0 failed.

Named policy defaults (`PUBLIC_API.md` §4 rule 3): `PolicyDefaults`, `Policy::with_defaults`,
`default_kem()` and `default_signature()`. The built-in profiles declare them, and `nokitty policy show`
prints them. Tests:
- `rules_permit_agrees_with_evaluate_on_every_pair`: the provider-free gate equals `evaluate` on all
  35 x 14 pairs for three policies, including one that allows the category-1 sets below `min_category`;
- `built_in_profiles_publish_named_defaults`;
- `defaults_must_be_of_the_right_family_and_authorized`;
- CLI `policy_show_prints_the_named_defaults`.

Mutation: dropping G4 from the provider-free gate fails two tests. Dropping its deny check is an equivalent
mutant, because validation rejects allow/deny conflicts. `cargo test --workspace --locked --
--include-ignored`: 221 passed, 0 failed.

Fixed-randomness known answers (`crates/nokitty/tests/acvp_runtime.rs`, 2 tests):
- `acvp_mlkem_encapsulation_with_fixed_m_on_keys_exported_by_nokitty`: all 75 ACVP ML-KEM `encapsulation`
  cases. Each `ek` is imported through the facade and exported as SPKI PEM by NoKitty. The bound
  runtime's `openssl pkeyutl -encap -pkeyopt hexikme:<m>` reproduces `c` and `k` exactly.
- `mldsa_kat_signatures_from_seed_keys_exported_by_nokitty`: the six post-quantum-cryptography/KAT ML-DSA
  pure records. Each seed is imported through the facade and exported as seed-only PKCS#8 PEM. The
  runtime's `deterministic:1` or `hextest-entropy:<rnd>` signing reproduces the KAT signature, which
  then verifies through the facade.

A one-digit change to `k` or `sig` in a working copy fails each test. Scope: these cases check NoKitty's
key encodings and the runtime's algorithms against ACVP and the KAT. The provider's own paths are covered
by the next section.

Fixed-randomness known answers through the provider's own code paths (owner-approved `kat-internal` hook,
RANDOMNESS section 5, NK-INV-019, NK-CRYPTO-016, NK-CRYPTO-021):
- `nokitty-openssl` feature `kat-internal` (never default). It adds `OpenSslProvider::kat_encapsulate`
  (OpenSSL `ikme`) and `kat_sign` (OpenSSL `test-entropy`; `rnd = 0^32` is the deterministic variant).
  Both share one implementation with `KemOps::encapsulate` and `SignatureOps::sign`: grant check,
  algorithm and key-kind checks, and the same FFI call. Production passes `None`. The feature is enabled
  only by the `nokitty` crate's dev-dependency.
- `crates/nokitty/tests/kat_internal.rs`, 2 tests:
  - `acvp_mlkem_encapsulation_with_fixed_m_through_the_provider`: all 75 ACVP ML-KEM `encapsulation` AFT
    cases (25 per parameter set). Each `ek` is imported through the provider contract, including the
    FIPS 203 section 7.2 checks. `c` and `k` match exactly. A grant for Decapsulate or for another
    parameter set is refused with `PolicyDenied`. Two production encapsulations under the same key differ.
  - `mldsa_kat_signatures_through_the_provider`: the six post-quantum-cryptography/KAT ML-DSA pure records
    (3 deterministic, 3 hedged with the KAT `rnd`). Imported seed, exported public key equals `pk`, the
    signature equals `sig` and verifies. A Verify grant cannot sign. Two production signatures of the same
    input differ, and neither equals the fixed-randomness answer.
- `crates/nokitty-cli/tests/release_features.rs`, 3 tests covering the H-6 assertions. They run in every
  CI job through `cargo test --workspace`; a separate H-6 workflow job is still absent.
  - `cargo tree -p nokitty-cli -e normal,build,features` resolves none of `research`, `research-oqs`,
    `kat-internal` or `diagnostics`. A positive control shows the query does see `kat-internal` in the
    `nokitty` test graph.
  - `ldd` on the CLI binary lists no liboqs. It lists `libcrypto.so.3` and `libc.so.6`, so the method does
    see dynamic libraries. No liboqs build was available here for a direct positive control.
  - Mutation: the CLI enabling `nokitty/research-oqs` fails the test with
    `forbidden features resolved in the release CLI: ["research-oqs"]`.
- `cargo build --release -p nokitty-cli`, then `nm -C` on the binary: 0 symbols matching `kat_encapsulate`
  or `kat_sign`.

Mutation, each run against the tests above and then reverted (all detected):
- M1: `ikme` dropped from the init call.
- M2: `test-entropy` never set.
- M3: production signing given `rnd = 0^32`.
- M4: grant check removed from the shared encapsulate.
- M5: production encapsulation given a fixed `m`. This first survived, because production output was only
  compared with the KAT answer; the test now also requires two production calls to differ.
- M6: `default = ["kat-internal"]` in `nokitty-openssl`, which fails the release-feature test.

`Cargo.lock` is unchanged. `cargo test --workspace --locked -- --include-ignored` (OpenSSL 3.5.10): 229 passed,
0 failed. fmt, clippy `-D warnings` (workspace, and `nokitty-openssl --features kat-internal`), rustdoc
`-D warnings` and `check-docs.sh`: OK.

Not run locally: `cargo deny` (tool not installed in this environment) and OpenSSL 4.1.1. Both ran in CI
on `3bc3a8f`, and all 7 jobs succeeded:
- native OpenSSL 4.1.1 (job 145371570156) and 3.5.10 (job 145371570167): 227 passed, 0 failed, 0 ignored,
  including the 2 `kat_internal` and 2 `release_features` tests;
- `Verify`: 166 passed, 61 ignored (the native-runtime tests);
- cargo-deny, refmodel, SBOM and liboqs research jobs: success.
Vector provenance for S13: `crates/nokitty/tests/vectors/*.provenance.toml`.

Owner decisions, 2026-12-04 (given in the Agent 03 session; recorded here, not made by an agent):
- ADR-0101 to ADR-0111: accepted.
- ADR-0101 amendment A1, option (a): the binding is `openssl-sys =0.9.118` plus the owned FFI module.
- ADR-0103 amendment A1: accepted.
- Non-author review of the `kat-internal` FFI change: assigned to Agent 02. Agent 02 reviewed `3bc3a8f` in
  its own session ("NoKitty cryptographic provider engineering", 2026-12-04) and found **no defects**:
  - the `ikme` and `test-entropy` buffers and parameter arrays outlive their calls;
  - `None` keeps the previous NULL behaviour;
  - `&[u8; 32]` enforces the FIPS 203/204 lengths;
  - production and `kat_*` share the same checks.

  Agent 02 has not posted the verdict on GitHub, pending the owner's confirmation of the assignment.

  Its caution: a workspace-wide `--all-targets` build enables `kat-internal` through the dev-dependency, so
  release artifacts must come from `-p nokitty-cli` or `cargo install`. Every release-style build in the
  repository does so (`check-no-research.sh`: `cargo build --release -p nokitty-cli`;
  `verify-install.sh`: `cargo install --path crates/nokitty-cli`). No release workflow exists yet.
- PR #6: to be marked ready for review. Merging remains the owner's action.

Specification documents that only cite an accepted ADR remain PROPOSED as documents.

Further owner decisions, 2026-12-04:
- F1 (liboqs SLH-DSA `signature_len`): a private coordinated report upstream, filed by the owner. Not filed;
  superseded on 2026-12-05. Upstream had already fixed it in public: upstream commit `98e0db3c` (liboqs PR #2587, merged 2026-11-24; first tag `0.17.0-rc1`). A guard-page test
  (`research/provider-probes/evidence/short-sig-guard-page.txt`) shows liboqs 0.16.0 over-reading only when `signature_len` < 16, and no over-read at
  liboqs `main` `c6afe36`.
- Release signing: Sigstore keyless, `SUPPLY_CHAIN.md` §5 option (a). Not implemented; no release is
  authorized.
- `RELEASE_V0_1.md` stays PROPOSED as a document.
- Default branch: the owner will set it to `main`. The API still reported `claude/dreamy-cerf-22mhbs` at
  recording time.

## Defensive health check (NK-DEF) evidence, 2026-12-09

Base revision `b0d4884` plus the uncommitted change set that this section ships with. Toolchain `rustc 1.97.0
(2d8144b78 2026-07-07)`, `cargo-deny 0.22.3`, Linux x86_64, OpenSSL 3.0.13 CLI (fixture generation only).
Native OpenSSL tests (`#[ignore]`d, need OpenSSL 3.5+/4.x) were **not** run here and are unaffected by this change.
No CI run exists for this change set yet; nothing below is `VERIFIED_CI`.

| # | Command | Exit | Result |
|---|---|---|---|
| D1 | `bash scripts/verify.sh` | 0 | `verify.sh: all executed steps passed` (fmt, check, clippy `-D warnings`, test, doc `-D warnings`, CLI smoke, check-docs, `cargo deny`: advisories ok, bans ok, licenses ok, sources ok) |
| D2 | `cargo test -p nokitty-assess --locked` | 0 | 11 unit + 17 behavioural + 1 accuracy tests passed |
| D3 | `cargo test -p nokitty-cli --locked --test assess_cli` | 0 | 6 passed |
| D4 | `cargo test -p nokitty-assess --test accuracy -- --nocapture` | 0 | `corpus=24 true_positives=15 false_positives=0 false_negatives=0 incomplete_correct=24` (self-consistency on a small synthetic corpus; not a real-world accuracy figure) |
| D5 | `cargo tree -p nokitty-assess --locked` | 0 | Dependencies: `nokitty-core`, `zeroize 1.9.2` only |
| D6 | `bash scripts/gen-assess-fixtures.sh` | 0 | 14 public fixtures written; private keys not retained |

Defects found while testing (all fixed before this record): the first draft reported an unrecognized-curve EC key
without its quantum class (test expectation and behavior reconciled: any EC key is quantum-vulnerable); a test
clock earlier than the fixtures' `notBefore` produced a not-yet-valid finding (fixed the test clock). A
key-file finding was first classed `confirmed-weakness` although the file contents are never examined; it is now
`potential-weakness` with medium confidence.

| ID | Condition | Evidence | Status | Responsible |
|---|---|---|---|---|
| NK-DEF-001 | Existing functionality and gaps identified | `docs/development/DEFENSIVE_PLAN.md` §1 (open PRs not enumerable from this session) | IMPLEMENTED | Agent 01 area |
| NK-DEF-002 | Consistent defensive/open-source identity | Not reconciled; README tone and mission wording are owner decisions | IN_PROGRESS | Owner |
| NK-DEF-003 | Prioritized, justified plan | `DEFENSIVE_PLAN.md` §2, `ASSESSMENT.md` §8 | IMPLEMENTED | Agent 01 area |
| NK-DEF-004 | Local read-only assessment implemented and verified | D1, D2, D3; `inspection_never_modifies_its_inputs` | VERIFIED_LOCAL | Agent 01 area |
| NK-DEF-005 | Findings carry id, evidence, confidence, explanation, remediation | D2 (`json_is_well_formed_and_stable`) | VERIFIED_LOCAL | Agent 01 area |
| NK-DEF-006 | Inputs bounded and negative-tested | D2 (bounds, symlink, truncation and bit-flip tests). **Gap:** no fuzz target | VERIFIED_LOCAL | Agent 01 area |
| NK-DEF-007 | Sensitive data excluded from default reports | D2 (privacy tests); `ASSESSMENT_PRIVACY.md` | VERIFIED_LOCAL | Agent 01 area |
| NK-DEF-008 | PQ methodology standards-based and reproducible | `ASSESSMENT.md` §5. **Gap:** NIST IR 8547 primary text unread; citations unverified against primary sources | IN_PROGRESS | Agent 01 area |
| NK-DEF-009 | PQ assessment executable and tested | D2 (`pq::tests`, certificate tests); classification only | VERIFIED_LOCAL | Agent 01 area |
| NK-DEF-010 | CBOM architecture | Needs Agent 03 contract (NK-PRO-011) and owner authorization | BLOCKED_EXTERNAL | Agent 03 / Owner |
| NK-DEF-011 | Policy-enforcement properties verified | Not started (WP-3) | NOT_STARTED | Agent 01 / Agent 03 |
| NK-DEF-012 | Authenticity/integrity workflows tested | Not started (WP-4) | NOT_STARTED | Agent 01 / Agent 02 |
| NK-DEF-013 | Key lifecycle reconciled | Not started | NOT_STARTED | Agent 03 |
| NK-DEF-014 | Migration/recovery architecture | Needs Agent 03 contracts | BLOCKED_EXTERNAL | Agent 03 |
| NK-DEF-015 | Mathematical assurance integrated | Not started | NOT_STARTED | Agent 03 |
| NK-DEF-016 | Research isolated from production builds | Pre-existing (ADR-0111, `research-oqs` feature); not re-verified here | IMPLEMENTED | Agent 03 |
| NK-DEF-017 | Accuracy evaluated on synthetic datasets | D4; small, same-author corpus | VERIFIED_LOCAL | Agent 01 area |
| NK-DEF-018 | Privacy requirements executable | D2 privacy tests | VERIFIED_LOCAL | Agent 01 area |
| NK-DEF-019 | Findings understandable and actionable | Text/JSON output reviewed by the author only; no user testing | IN_PROGRESS | Agent 01 area |
| NK-DEF-020 | Accessibility established and tested | Plain text/JSON, no colour dependence by construction; no tests | IN_PROGRESS | Agent 01 area |
| NK-DEF-021 | EN/ES documentation strategy | Not started | NOT_STARTED | Agent 01 area |
| NK-DEF-022 | Technical examples reproducible | `ASSESSMENT.md` §6 commands executed locally; not run in CI | IN_PROGRESS | Agent 01 area |
| NK-DEF-023 | Vulnerability reporting operational or blocker recorded | Pre-existing blocker B-2 (private reporting disabled) | BLOCKED_EXTERNAL | Owner |
| NK-DEF-024 | Evidence reproducible | D1 to D6 | IN_PROGRESS | Agent 01 area |
| NK-DEF-025 | CI complies with zero-cost target | No workflow changed; existing `cargo test --workspace` runs the new tests | IN_PROGRESS | Agent 01 |
| NK-DEF-026 | No unauthorized paid infrastructure | None added; D5 shows no new dependency | VERIFIED_LOCAL | Agent 01 |
| NK-DEF-027 | Claims match evidence | Stale `SECURITY_LIMITATIONS.md` SL-1/SL-4 corrected, SL-12 added; full reconciliation of other documents not done | IN_PROGRESS | Agent 01 |
| NK-DEF-028 | Existing assurance not weakened | D1 passes with no test, lint or policy change | VERIFIED_LOCAL | Agent 01 |
| NK-DEF-029 | Independent review completed | None. An agent cannot approve its own work | NOT_STARTED | Owner / Agent 03 |
| NK-DEF-030 | Useful capability evaluable without trusting experimental crypto | `nokitty assess` runs without any provider; review pending | IN_PROGRESS | Agent 01 area |

## Mathematical assurance (NK-MATH), 2026-12-09

Scope, plan and disagreements: [docs/assurance/MATH_ASSURANCE_PLAN.md](docs/assurance/MATH_ASSURANCE_PLAN.md).
Reproduction: [docs/assurance/MATH_REPRODUCIBILITY.md](docs/assurance/MATH_REPRODUCIBILITY.md).
Branch `claude/ecstatic-hamilton-m7veap`, draft PR #17, base `main` at `4307cba`. No production source,
cryptographic contract, dependency, `Cargo.lock` or repository setting was changed.

Local record: `bash scripts/math-verify.sh` at `1e00938`, with `PATH` including Lean 4.20.0: exit 0, 17 steps, 0 skipped
(`target/math-evidence/steps.tsv`, `MANIFEST.txt`). Environment: `rustc 1.97.0`, `cargo 1.97.0`, Python 3.13.18,
Kani 0.68.0 with CBMC 6.11.0, Lean 4.20.0. CI for the same commit (`1e00938`, draft PR #17): all 11 jobs succeeded, including the
`Reference models`, `Kani` and `Lean 4 proofs` jobs of the new `math-assurance.yml`, and `Verify`.

| Evidence | Command or job | Result |
|---|---|---|
| Model tests | `cargo test --locked --release` in `reference-models/nokitty-mathref` | 35 passed (7 + 9 + 6 + 13), 0 failed |
| Oracle fixtures | `python3 -I reference-models/nokitty-mathref/tools/gen_fixtures.py check` | regenerate byte-identically; `write` mode cross-checks `kyber-py` and `dilithium-py` and refuses without them |
| Mutation check | `python3 -I .../tools/mutation_check.py` | 14 of 14 mutants killed; survivors none; non-compiling none |
| Production vs model | `cargo test --locked -p nokitty-core --test math_differential` | 8 passed; 4 product mutants killed (manual) |
| Policy lemmas 2, 3, 5, 6, 7 | `... --test policy_properties` | 6 passed; 4 product mutants killed (manual) |
| Isolation | `bash scripts/check-math-isolation.sh` | passed; a source reference and a manifest reference each make it fail (negative tests, manual) |
| Lean 4 | `lake build` plus `#print axioms` for 42 theorems | build succeeded; axioms limited to `propext`, `Classical.choice`, `Quot.sound`; no `sorryAx`, no `ofReduceBool` |
| Kani | see below | |

Kani 0.68.0, harness crate `verification/nokitty-kani` (standalone workspace), `cargo kani --harness <name>`, local times:

| Harness | Bound | Result | Time |
|---|---|---|---|
| `check_sizes_is_total_and_equals_its_specification` | all `(u64, u64)` | SUCCESSFUL | 0.06 s |
| `invocation_budget_never_exceeds_its_limit` | unwind 6, 4 steps | SUCCESSFUL | 0.66 s |
| `encapsulation_key_check_rejects_lengths_0_to_40_with_wrong_length_error` | length 0..=40, unwind 5 | SUCCESSFUL | 0.83 s |
| `mlkem512_modulus_check_is_exact_and_reports_the_first_offender` | all 800-byte ML-KEM-512 keys, unwind 520 | SUCCESSFUL | 109.7 s |
| `oid_decode_is_total` | length 0..=6, unwind 8 | SUCCESSFUL (0 of 383 failed, 5 unreachable) | 83.0 s |
| `detection_check_a_defective_size_gate_is_caught` | planted off-by-one | SUCCESSFUL as expected (assertion fired) | 0.07 s |
| `detection_check_a_defective_modulus_check_is_caught` | planted two-coefficient defect | SUCCESSFUL as expected (assertion fired) | 0.16 s |
| `oid_encode_is_total_on_two_arcs` | every `u64` pair, unwind 12 | **FAILED: counterexample**, `attempt to add with overflow` at `crates/nokitty-core/src/oid.rs:59` | 13.4 s |

Counterexample: on `4307cba`, `oid::encode` overflows `arcs[0] * 40 + arcs[1]` for large second arcs (for example `[2, u64::MAX]`). This
is the defect draft PR #16 fixes. Trial merge of PR #16's head (`872f8a8`) into this branch: clean, no conflicts; on the merged tree
the same harness reports `VERIFICATION:- SUCCESSFUL` (14.9 s), `math_differential` 8 passed, `policy_properties` 6 passed, isolation passed. The
harness stays in `KNOWN_COUNTEREXAMPLES` in `scripts/math-verify.sh` (it must fail on this base) and the script prints a note when it starts to verify.
No source fix is made here, to avoid duplicating PR #16. Regression test: PR #16's `encode_rejects_what_decode_would_reject`.

Attempts that did not complete (not proofs, recorded as failures of the attempt, not weakened silently):
- `oid_decode` with the assertion "decode then encode reproduces the input": CBMC out of memory at 3-byte bound; did not finish within 30 minutes at 6 bytes; did not finish within 15 minutes at 4 bytes. The harness was reduced to totality only. Canonicality of OID decoding is therefore **not** verified by Kani; it is covered by PR #16's property and fuzz targets.
- `oid::encode` three-arc harness with an encode-then-decode assertion: CBMC out of memory (8.5 million variables). Reduced to two arcs, totality only.
- A previous CI Kani run was cancelled by a newer push (concurrency control) and one failed with a runner shutdown while running the heavy decode harness; neither is a verdict.

What Kani does not establish: unbounded inputs; the `MAX_ARC_BYTES = 9` OID path (needs 9+ content octets); atomics (modelled single-threaded);
anything outside the listed bounds. Bounded model checking is not an unrestricted proof.

| ID | Status | Basis and exact limits |
|---|---|---|
| NK-MATH-001 | `VERIFIED_LOCAL` | Baseline: `bash scripts/verify.sh` at `4307cba` exit 0 (cargo-deny not installed locally; CI ran it). Overlap with PR #16 reconciled in the plan, §1; trial merge clean. |
| NK-MATH-002 | `IMPLEMENTED` | The plan document exists. It is `PROPOSED`, authored by the implementing lane, with no independent review. |
| NK-MATH-003 | `IN_PROGRESS` | `MATH_STANDARDS_AND_ASSUMPTIONS.md` exists. Updated 2026-12-10 after the owner allowed `csrc.nist.gov` and `nvlpubs.nist.gov`: FIPS 203, FIPS 204, SP 800-227 and SP 800-38D pages and PDFs were read, cited sections confirmed, both FIPS errata spreadsheets read (file hashes in the register). Still unread or unchecked: SP 800-38D revision announcement (HTTP 503), SP 800-227 sections, FIPS 197, SP 800-57/90, RFCs, OpenSSL documentation, ASN.1 specifications. |
| NK-MATH-004 | `VERIFIED_CI` | Z_q, Compress/Decompress, Power2Round/Decompose and exact bound models. The model and its oracle share an author; independence is by language, method and two third-party libraries. |
| NK-MATH-005 | `VERIFIED_CI` | Field laws, inverses, root orders (q=3329 has no 512th root; q=8380417 has zeta=1753), parameter-confusion negative tests. NTT models for both schemes were added on 2026-12-10 (section below); their contract awaits Agent 03. |
| NK-MATH-006 | `IN_PROGRESS` | No new specification documents; properties are attached to the existing `specifications/*` and cited in harness headers. PEM, SPKI, PKCS#8 specifications are not covered by any harness. |
| NK-MATH-007 | `IN_PROGRESS` | Five harnesses proven within stated bounds and two detection checks fire (table above); one real counterexample (PR #16 fixes it); canonicality of OID decoding not verified. |
| NK-MATH-008 | `VERIFIED_CI` | Machine-checked in Lean 4.20.0 core. **Abstract-model theorems only, not the Rust code.** Trusted base: the Lean kernel and its `propext`, `Classical.choice`, `Quot.sound`. Not covered: Boole's inequality (needs a probability library). |
| NK-MATH-009 | `VERIFIED_CI` | Exact dyadic arithmetic, no floating point. Upper bound only; assumes uniform independent IVs. No Monte Carlo. |
| NK-MATH-010 | `VERIFIED_CI` (analysis) | The SP 800-38D limits `2^32` and `2^36 - 32` bytes are checked to be consistent with their stated criterion and equal the production constants (the standard fixes the limits by decree) (differential test, Lean). Runtime enforcement, persistent state and cross-process uniqueness are **not** implemented (plan §6.3); `NOT_STARTED`; ADR-0202 (PROPOSED, 2026-12-10) sets out the options and needs acceptance by Agent 03 and the owner. |
| NK-MATH-011 | `VERIFIED_CI` | Lemmas 2, 3, 5, 6, 7 on the real `Policy::evaluate`, exhaustive over the stated finite space (built-in profiles, listed providers). Composed multi-step policy updates beyond existing `PolicyStore` tests are not covered. |
| NK-MATH-012 | `IMPLEMENTED` | Methodology document only. Any dudect or timing implementation stays `BLOCKED_EXTERNAL` (Agent 03 contract, owner). |
| NK-MATH-013 | `IN_PROGRESS` | `PQ_RESEARCH_REGISTER.md` exists; rows coded K are not re-verified against primary sources. |
| NK-MATH-014 | `IN_PROGRESS` | Covered: §7.2 encapsulation-key modulus check (differential and Kani for ML-KEM-512 only), OID decode totality to 6 bytes, wrong-length rejection. Not covered: ML-KEM-768 and 1024 by Kani (the differential test covers all three), OID canonicality, PEM, SPKI, PKCS#8. |
| NK-MATH-015 | `NOT_STARTED` | No ACVP change was made; the existing ACVP subset and the owner-approved `kat-internal` path are untouched. Errata read 2026-12-10: none of the 13 entries changes a vector or a requirement NoKitty implements; the vectors were not re-run. |
| NK-MATH-016 | `VERIFIED_CI` | `check-math-isolation.sh` (workspace members, lockfile, manifests, non-test sources, CLI dependency graph), negative-tested. |
| NK-MATH-017 | `VERIFIED_LOCAL` | One entry point, `scripts/math-verify.sh`; evidence and hashes in `target/math-evidence/`. Reproduction by someone other than the author has not occurred. |
| NK-MATH-018 | `VERIFIED_CI` | `.github/workflows/math-assurance.yml` (models, Kani, Lean), actions pinned by SHA, `contents: read`, 14-day retention, free runners. Owner approval of the workflow is still open (O-M2). |
| NK-MATH-019 | `NOT_STARTED` | Identity text not changed; deferred until PR #16 merges (it rewrote the same documents). Canonical sentence is in the plan, §9. |
| NK-MATH-020 | `BLOCKED_EXTERNAL` | Needs review by Agent 03 and the owner. No review of this scope has occurred. |

Costs incurred: none. Anticipated: none (free runners, open-source tools).

### Adversarial read of the NK-MATH branch, 2026-12-09

A separate model session read the branch at `dd3fef9` without being told the author's conclusions. This is a
finding source for the author, **not** the independent review required by `GOVERNANCE.md` (NK-MATH-020 stays
`BLOCKED_EXTERNAL`). It ran the two new Rust test files (14 passed) and the model tests (35 passed); it ran no
Kani, Lean or mutation step. It found no soundness defect in the mathematics. Findings and dispositions:

| # | Finding | Disposition |
|---|---|---|
| 1 | CI installed the cross-check libraries with `pip --user`, but the scripts use `python3 -I`, so the libraries were not importable and `check` still exited 0 | Fixed: venv on `PATH`; `NOKITTY_REQUIRE_EXTERNAL=1` (set when `CI` is set) makes `check` fail without them |
| 2 | A missing `cargo-kani` or `lake` was a silent SKIPPED with exit 0 | Fixed: in CI a missing tool fails the run; explicit `--skip-*` flags still skip and are labelled |
| 3 | 35 generated files under `formal/lean/.lake` were tracked | Fixed: untracked and ignored |
| 4 | Test comment claimed a clamp the test does not observe | Fixed: test renamed and comment states the clamp is covered only by the unit test in `aead_limits.rs` |
| 5 | The "derivation" of 2^32 from a 2^-33 criterion is circular | Fixed in wording: consistency check, the standard fixes the limit by decree |
| 6 | Grant-soundness test did not assert the imported-key gate | Fixed: assertion added (not mutation-tested) |
| 7 | Kani harness name and plan text overclaimed ("every wrong length", "canonicity") | Fixed: harness renamed `encapsulation_key_check_rejects_lengths_0_to_40_with_wrong_length_error`; plan text corrected |
| 8, 9 | Plan said CI had not run; register said Lean covers d = 1..11 | Fixed |
| 10 | NK-MATH-004/005 `VERIFIED_CI` while model and oracle share an author | Kept; the limit is stated in the table. The owner or Agent 03 may downgrade it |
| 11, 12 | Kani covers ML-KEM-512 only; detection harnesses check copies of defective code, not production | Disclosed; not changed. They show the specification assertion has power, not that K01 or K03 would catch every production defect |
| 14 | `% 35` literal | Fixed |
| 16 | The Kani cache key does not rotate with the toolchain; top-level pip pins only | Open, low priority |

### NTT reference models, 2026-12-10 (owner decision 5 a and b)

The owner approved ML-KEM and ML-DSA NTT reference models on 2026-12-10. Contract:
[specifications/NTT_REFERENCE_MODEL_CONTRACT.md](specifications/NTT_REFERENCE_MODEL_CONTRACT.md), status `PROPOSED`:
the Agent 03 review the directive requires has not happened. Code is research-only
(`reference-models/nokitty-mathref/src/ntt.rs`); no production or manifest file changed.

Local record (the change after `b1175ea`; **no CI run yet for these files**, so the status is `VERIFIED_LOCAL`):

| Evidence | Command | Result |
|---|---|---|
| Model tests | `cargo test --locked --release` in `reference-models/nokitty-mathref` | 50 passed (7 + 15 + 9 + 6 + 13), 0 failed; the 15 new tests are in `tests/ntt.rs` |
| Oracle fixtures | `python3 -I .../tools/gen_fixtures.py check` | fixtures match; external cross-check applied (`kyber-py` 1.2.0, `dilithium-py` 1.5.1 agreed with the direct-evaluation oracle on all 12 inputs per scheme at generation time) |
| Mutation check | `python3 -I .../tools/mutation_check.py` | 26 of 26 mutants killed (14 earlier + 12 NTT); survivors none |
| Static checks | `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings` in the crate | clean |
| Isolation | `bash scripts/check-math-isolation.sh` | passed |

Printed appendix tables, read from the NIST PDFs (hashes in the register, §1.1) and compared with the values the model computes:
FIPS 203 Appendix A (128 zeta values and 128 gamma values) and FIPS 204 Appendix B (256 zeta values): all equal.
Limits: finite samples (12 fixed and 16 selected polynomials per scheme for direct evaluation, 24 pairs for the inverse and 16 for linearity, 6 products each); the oracle and the model
share an author; ACVP and known-answer tests exercise the provider, not this model; no vector or matrix
operations, no Montgomery form, no sampling.
