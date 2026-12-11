# Acceptance and Evidence Ledger

Last updated 2026-12-10. Every requirement in [REQUIREMENTS.md](REQUIREMENTS.md) appears here.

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
| NK-FND-012 | Authority matrix, rules, handoffs | Review | `AGENTS.md`, `docs/process/AGENT_COORDINATION.md` | IMPLEMENTED | Agent 01 |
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

## Longevity programme (NK-LONG) acceptance, 2026-12-09

Requirement text: [REQUIREMENTS.md](REQUIREMENTS.md). Classification, mapping to the existing requirement families and
work packages: [docs/roadmap/NK-LONG_TRACEABILITY.md](docs/roadmap/NK-LONG_TRACEABILITY.md). None of these is a v0.1 release
criterion. All work was produced by an AI-assisted session and no independent human review has occurred
(`NK-LONG-029`). `VERIFIED_LOCAL` below means only that the recorded command succeeded in the recorded environment, run
by its author; it is not independent reproduction and not review. A status is never raised because a requirement was
defined or a document written. A `VERIFIED_LOCAL` row holds for the revision named in the header of the evidence
record it cites; commits made after that revision are listed in the record's "Later work" line and are not covered by
the row until the record is regenerated. The references to the assignment text (its "Part" numbers, field lists and
counts) are the author's reading of text that is not stored in the repository and cannot be checked from the tree.

| ID | Acceptance condition | Verification method | Evidence location | Status | Responsible |
|---|---|---|---|---|---|
| NK-LONG-001 | Applicable research activities contain reproducible methods, assumptions, results, and limitations | One research record (recovery model) written to the research charter section 6 and to the author's reading of the 15 research-package fields in the assignment text (not stored in the repository); no second item exists; independent reproduction outstanding | `research/recovery-model/README.md`, `docs/roadmap/NK-LONG_TRACEABILITY.md` | IN_PROGRESS | Agent 01 area |
| NK-LONG-002 | Scientific and technical references are accurate, authoritative, and traceable | Internal references machine-checked by `bash scripts/check-docs.sh` and `bash scripts/check-evidence.sh`; `CITATION.cff` fields tested against the repository; primary standards and literature could not be fetched from the build host, so external references are recollection and are flagged as unverified where they appear | `tools/check_evidence.py`, `tools/tests/test_citation.py`, `CITATION.cff` | IN_PROGRESS | Agent 01 area |
| NK-LONG-003 | Selected mathematical and engineering findings can be independently reproduced | `bash research/recovery-model/tools/reproduce.sh` on a fresh clone with a cold build, by the author of the model (not independent); includes a Python re-implementation by the same author and a negative control | `docs/development/evidence/recovery-model-reproduction.txt`, `research/recovery-model/tools/reproduce.sh` | IN_PROGRESS | Agent 01 area |
| NK-LONG-004 | Applicable standardized cryptographic operations have justified independent interoperability evidence | Not started. The existing NoKitty-to-openssl check (S14 a) calls the same OpenSSL library the provider calls, so it is not independent evidence | `docs/roadmap/NK-LONG_TRACEABILITY.md` | NOT_STARTED | Agent 02 |
| NK-LONG-005 | Compatibility results identify implementations, versions, parameters, formats, and limitations | Not started; depends on NK-LONG-004 | `docs/roadmap/NK-LONG_TRACEABILITY.md` | NOT_STARTED | Agent 02 |
| NK-LONG-006 | Applicable long-term integrity, confidentiality, migration, and format-preservation requirements are established | Not started; research only, with no format, protocol or trust-anchor authorization | `docs/roadmap/NK-LONG_TRACEABILITY.md` | NOT_STARTED | Agent 03 |
| NK-LONG-007 | Authorized archival integrity models or verification utilities are implemented and tested | Blocked: a manifest format or a signed manifest needs an approved Agent 03 contract and owner authorization | `docs/roadmap/NK-LONG_TRACEABILITY.md` | BLOCKED_EXTERNAL | Agent 03 and owner |
| NK-LONG-008 | An appropriately scoped, authoritative, versioned cryptographic knowledge model is established | Not started; needs an accepted specification and primary-source access | `docs/roadmap/NK-LONG_TRACEABILITY.md` | NOT_STARTED | Agent 01 area |
| NK-LONG-009 | Knowledge records are validated and traceable to authoritative sources | Not started; depends on NK-LONG-008 | `docs/roadmap/NK-LONG_TRACEABILITY.md` | NOT_STARTED | Agent 01 area |
| NK-LONG-010 | Applicable user ownership, privacy, portability, and technological independence requirements are implemented or verified | `cargo test -p nokitty-cli --locked --test sovereignty --test plain_output -- --include-ignored` (30 tests, 0 ignored), `bash scripts/verify-offline.sh` (6 phases), `bash scripts/mutation-sovereignty.sh` (16 mutants, 0 missed) and `python3 -B -I scripts/mutation-sovereignty-scanner.py` (16 scanner mutants, 16 killed), on a fresh clone of one revision; Linux x86-64, exercised workflow, one host. Run again on the tree merged with `main` after pull request 16 reached it, at revision `dd95532` (the dependency pin was updated from 14 to 31 entries first): `bash scripts/verify.sh` exit 0 (it runs `verify-offline.sh`: all 6 phases passed), `bash scripts/mutation-sovereignty.sh` exit 0 (16 mutants, 0 missed), the scanner mutants 16 of 16 killed, and the whole workspace suite with `--include-ignored` 419 passed, 0 failed (417 passed and 2 failed before the pin update). CI then found a defect in the test that these local runs did not show: the AddressSanitizer job of the Assurance workflow failed `the_cli_binary_imports_no_socket_or_resolver_entry_points` at `c5a9cfd` (run 48652213787, job 149530357648, 16 passed and 1 failed). Its non-vacuity condition required the symbol `malloc` among the undefined dynamic symbols of the CLI binary, and a binary built with a sanitizer defines `malloc` itself; the network-import assertion was not reached, and none of the 127 names that the job printed is one of the 36 names that assertion flags. Fixed at `f8f4600` (the condition now names `EVP_DigestInit_ex` and `__libc_start_main`). At `f8f4600`: the pushed test code fails under a local AddressSanitizer build exactly as in CI (exit 101, the same panic line), the fixed test passes under that build (17 passed), the whole workspace suite with `--include-ignored` 419 passed, 0 failed, `bash scripts/verify.sh` exit 0, `bash scripts/mutation-sovereignty.sh` exit 0 and the scanner mutants 16 of 16 killed. The local sanitizer build uses the stable toolchain's bundled runtime, CI a pinned nightly. The result of CI for the fix is in the description of pull request 21, not here. Run again after pull request 17 merged into `main` and the report writer of pull request 20 was adopted, at revision `c2feef5` (the merge commit `8674146` of `main` `43acbeb`, then one commit that replaces `report.rs` and adds one name to the hostile-name list of `plain_output.rs`): the whole workspace suite with `--include-ignored` 436 passed, 0 failed (419 before, plus 14 tests of pull request 17 and 3 unit tests of the new `report.rs`), `bash scripts/verify.sh` exit 0, `bash scripts/mutation-sovereignty.sh` exit 0 (16 mutants, 24 detections, 3 documented gaps, 0 missed), the scanner mutants 16 of 16 killed, and the extended `plain_output` suite fails 3 of its 13 tests against the writer of `336b7e8` and passes all 13 against the writer of `dbe793f`. The result of CI for that revision is in the description of pull request 21, not here | `docs/development/evidence/offline-verification-openssl-3.5.10.txt`, `docs/development/evidence/post-merge-sync-20261210.txt`, `docs/development/evidence/asan-import-table-fix-20261210.txt`, `docs/development/evidence/sync-main-and-report-writer-20261210.txt`, `docs/security/DIGITAL_SOVEREIGNTY.md`, `crates/nokitty-cli/tests/sovereignty.rs`, AC-003, AC-004 | VERIFIED_LOCAL | Agent 01 area |
| NK-LONG-011 | Applicable core functionality operates without mandatory external services | Phase 1 (0 network-class system calls in 26 steps), phase 3 (26 steps identical in an empty network namespace) and phase 5 (cold offline build) of `bash scripts/verify-offline.sh`; same limits as NK-LONG-010; the same phases passed again on the merged tree at revision `dd95532` as part of `bash scripts/verify.sh` (0 network-class system calls across 26 steps, 26 steps identical in an empty network namespace), and again at `c2feef5` (the same figures) | `docs/development/evidence/offline-verification-openssl-3.5.10.txt`, `docs/development/evidence/post-merge-sync-20261210.txt`, `docs/development/evidence/sync-main-and-report-writer-20261210.txt`, `scripts/verify-offline.sh`, AC-003 | VERIFIED_LOCAL | Agent 01 area |
| NK-LONG-012 | Selected justified computer science techniques strengthen implementation assurance | Not started: this change adds no formal-methods or advanced-computer-science technique. The work exists elsewhere: on `main` since pull request 16 merged on 2026-12-10 (it contains pull request 19, NK-AMATH-002, -003, -013, and the Kani, property-test and fuzzing tooling of the assurance programme) and, since pull request 17 merged on 2026-12-10 at 23:17 UTC, on `main` too (NK-MATH: reference models, Kani harnesses, Lean 4 proofs). The dependency pin and the source scans of this change cover the two workspace members that pull request 16 added (`nokitty-amath`, `nokitty-properties`); that is a sovereignty check, not a use of their techniques | `docs/roadmap/NK-LONG_TRACEABILITY.md` | NOT_STARTED | Agent 01 area |
| NK-LONG-013 | Security-sensitive subsystems have accurate models of trust boundaries, data movement, and state transitions | Executable architectural constraints exist (reviewed dependency universe, unsafe code confined to the FFI module, native-symbol allow-list); no new model of trust boundaries or state transitions was written, and the models belong to Agent 03 | `crates/nokitty-cli/tests/sovereignty.rs`, `docs/security/DIGITAL_SOVEREIGNTY.md` | IN_PROGRESS | Agent 03 |
| NK-LONG-014 | Selected security claims are supported by explicit arguments, evidence, assumptions, and limitations | `bash scripts/check-evidence.sh` on a fresh clone: 51 unit tests, rule controls (each of the validator's 49 rules removed in turn must fail a test), the validator over six cases (five SUPPORTED, AC-006 INCOMPLETE because fuzzing is not run), and a stale-reference negative control; the same rule check against the validator as first committed reports 27 of 48 rules guarded and fails, which is the recorded finding; independent review of every case is outstanding (NK-LONG-029); the validator also ran on the merged tree at revision `dd95532` as a step of `bash scripts/verify.sh` (6 assurance cases and 30 NK-LONG requirements consistent), and again at `c2feef5` (the same result) | `docs/development/evidence/assurance-validator-run.txt`, `docs/development/evidence/post-merge-sync-20261210.txt`, `docs/development/evidence/sync-main-and-report-writer-20261210.txt`, `docs/assurance/README.md`, `tools/check_evidence.py`, `tools/check_rule_controls.py`, AC-001, AC-002, AC-003, AC-004, AC-005, AC-006 | VERIFIED_LOCAL | Agent 01 area |
| NK-LONG-015 | Applicable security claims can be traced to implementation and verification evidence | Stale or missing references fail the local check (`scripts/verify.sh` runs it; no workflow does); six cases (five SUPPORTED, one INCOMPLETE) address 8 of the 13 candidate claims listed in the assignment text (not stored in the repository, so the count is the author's reading); 5 candidates not started; every case has independent review outstanding | `docs/assurance/README.md`, `tools/check_evidence.py` | IN_PROGRESS | Agent 01 area |
| NK-LONG-016 | Selected recovery models account for shared dependencies and authorized recovery constraints | `bash research/recovery-model/tools/reproduce.sh`: 51 tests, 3000-model differential against an exhaustive oracle, five scenarios with exact rational results (one recomputes the figure that pull request 19, merged into `main` with pull request 16 on 2026-12-10, reports for NK-AMATH-009), independent Python cross-check; advisory and read-only, no recovery protocol. Verified part: shared dependencies (beta-factor common cause, named shared events, minimal cut sets) and the threshold quorum of NK-REC-001 as a k-of-n gate. Not covered: recovery constraints other than a threshold (the model is availability-only, assumption A6, and describes only arrangements the owner is authorized to operate, assumption A7); the model's own README says "partly". The reproduction also ran on the merged tree at revision `dd95532` as a step of `bash scripts/verify.sh` ("reproduce.sh: all steps passed"), and again at `c2feef5` (the same line) | `docs/development/evidence/recovery-model-reproduction.txt`, `docs/development/evidence/post-merge-sync-20261210.txt`, `docs/development/evidence/sync-main-and-report-writer-20261210.txt`, `research/recovery-model/README.md` | IN_PROGRESS | Agent 01 area |
| NK-LONG-017 | Applicable user-facing interfaces have verified non-destructive defaults and understandable failure behavior | Verified for `nokitty assess` (inspection never modifies inputs, key files are never opened) and key-file creation (exclusive, mode 0600) by tests and runtime traces; exit statuses and plain-text errors checked; other commands not reviewed; no usability evaluation | `docs/development/evidence/offline-verification-openssl-3.5.10.txt`, `crates/nokitty-cli/tests/plain_output.rs` | IN_PROGRESS | Agent 01 area |
| NK-LONG-018 | Selected defensive workflows are evaluated for correct interpretation and misuse resistance | Blocked: needs voluntary human participants and the owner's authorization; no participants were simulated or claimed | `docs/roadmap/NK-LONG_TRACEABILITY.md` | BLOCKED_EXTERNAL | Owner |
| NK-LONG-019 | Applicable accessibility requirements are implemented or explicitly scoped | Plain-text, colour-independent, escape-safe output verified by `plain_output.rs`; screen-reader behaviour, localization and conformance to an accessibility standard are not assessed and no certification is claimed | `crates/nokitty-cli/tests/plain_output.rs`, `docs/security/DIGITAL_SOVEREIGNTY.md` | IN_PROGRESS | Agent 01 area |
| NK-LONG-020 | Security-critical English and Spanish terminology is consistently managed where applicable | Not started; deferred until the contracts stabilize | `docs/roadmap/NK-LONG_TRACEABILITY.md` | NOT_STARTED | Agent 01 area |
| NK-LONG-021 | Essential build, testing, maintenance, and governance knowledge is documented and reproducible | Reproduction commands are written for the sovereignty checks, the assurance validator and the recovery model; the maintainer handbook and continuity procedures are not started (they must reconcile with `docs/process/`, which pull request 16 added to `main` on 2026-12-10) | `docs/security/DIGITAL_SOVEREIGNTY.md`, `docs/assurance/README.md`, `research/recovery-model/README.md` | IN_PROGRESS | Agent 01 area |
| NK-LONG-022 | Normal operational functionality does not depend on a particular commercial AI provider | No AI-service or network crate in any of the eight `Cargo.lock` files that `git ls-files` lists at revision `dd95532` (walk of the whole repository, with mutants M9 and M16; five files existed when the check was written, pull request 16 added `fuzz/Cargo.lock`, `verification/nokitty-bench/Cargo.lock` and `verification/nokitty-kani/Cargo.lock`, and `strace` shows the test binary opening all eight: record section 7A); at revision `c2feef5` there are ten (pull request 17 added `reference-models/nokitty-mathref/Cargo.lock` and `verification/nokitty-kani-math/Cargo.lock`), `strace` of the lock-walk tests shows all ten opened, and the tests pass (`docs/development/evidence/sync-main-and-report-writer-20261210.txt`, section 5); zero network-class system calls in the workflow; same limits as NK-LONG-010 | `docs/development/evidence/offline-verification-openssl-3.5.10.txt`, `docs/development/evidence/post-merge-sync-20261210.txt`, `docs/development/evidence/sync-main-and-report-writer-20261210.txt`, `crates/nokitty-cli/tests/sovereignty.rs`, AC-003, AC-004 | VERIFIED_LOCAL | Agent 01 area |
| NK-LONG-023 | Applicable dependency and technology retirement procedures are defined | Not started; follows a stable dependency inventory | `docs/roadmap/NK-LONG_TRACEABILITY.md` | NOT_STARTED | Agent 01 area |
| NK-LONG-024 | AI-assisted development and review limitations are accurately communicated | Policy drafted and ADR-0301 proposed; not accepted by the owner; no executable verification exists for a policy | `docs/security/AI_CONTRIBUTION_POLICY.md`, `docs/decisions/ADR-0301-longevity-programme-governance.md` | IMPLEMENTED | Agent 01 area |
| NK-LONG-025 | Qualified external contributors can inspect and reproduce selected research artifacts | Reproduction instructions and scripts exist for the recovery model; no external contributor has reproduced anything | `research/recovery-model/tools/reproduce.sh`, `research/recovery-model/README.md` | IN_PROGRESS | Agent 01 area |
| NK-LONG-026 | Applicable upstream contributions follow authorization, licensing, and disclosure requirements | Blocked: contact with upstream projects and any publication is the owner's decision; nothing was sent or published | `docs/roadmap/NK-LONG_TRACEABILITY.md` | BLOCKED_EXTERNAL | Owner |
| NK-LONG-027 | No unauthorized paid infrastructure has been introduced | Change-set checks 1, 2 and 4 on a fresh clone of revision `9c0f65e` against the base `43acbeb` (the merge commit of pull request 17 on `main`): no file deleted (75 added, 7 modified); no workflow, root manifest, toolchain or deny policy changed; every `Cargo.toml` and `Cargo.lock` that exists at the base is byte-identical (nine lock files at the base, ten at `9c0f65e`); one new standalone manifest and lock (`research/recovery-model`, no dependency, no registry package) is added. `bash scripts/verify.sh` exit 0 at `c2feef5`, from which `9c0f65e` differs in four documents and one evidence record and in no code (`git diff --stat c2feef5 9c0f65e` over the code, manifest, lock, toolchain, policy and workflow paths is empty; `docs/development/evidence/sync-main-and-report-writer-20261210.txt`, sections 5 and 8). Scope is the repository: spending outside it (accounts, hosting, compute) cannot be observed from it and is not claimed. The records of the earlier bases (`longevity-change-set-checks-20261210.txt` against `1cc83b5`, `longevity-change-set-checks.txt` against `83b8526`) stay in the repository | `docs/development/evidence/sync-main-and-report-writer-20261210.txt`, `docs/development/evidence/longevity-change-set-checks-20261210.txt`, `docs/development/evidence/post-merge-sync-20261210.txt`, `docs/development/evidence/asan-import-table-fix-20261210.txt` | VERIFIED_LOCAL | Agent 01 area |
| NK-LONG-028 | Previous engineering, mathematical, defensive, and release requirements remain intact | Change-set checks 1, 3, 5 and 6 on a fresh clone of revision `9c0f65e` against the base `43acbeb`: no file deleted; all 98 REQUIREMENTS.md and 382 ACCEPTANCE.md table lines of the base (the lines that begin with a vertical bar, header and separator lines included) and every heading (6 and 32) present verbatim with no deleted line; all 1855 function names of the base's Rust and Python files still defined. Check 6 (the code that produced the earlier records is unchanged since `dd95532`) fails by design and lists five files: `crates/nokitty-assess/src/report.rs`, `crates/nokitty-cli/tests/plain_output.rs` and `crates/nokitty-cli/tests/sovereignty.rs`, which are this branch's own changes (`git diff --stat 43acbeb 9c0f65e -- crates` lists exactly these three), and `crates/nokitty-core/tests/math_differential.rs` and `crates/nokitty-core/tests/policy_properties.rs`, which are equal to `main`'s and arrived with pull request 17. `bash scripts/verify.sh` exit 0 at `c2feef5` with its one unconditional note and no skipped step. The match is textual and does not show that the meaning of any requirement is unchanged. One product source file differs from `main`: `crates/nokitty-assess/src/report.rs` (escaping of hostile file names and PEM labels, zero-width characters and backslashes), byte-identical (equal blob id) to the version at the heads `dbe793f` and `a7f0f16` of open pull request 20, which fixes the same defect (`docs/development/evidence/sync-main-and-report-writer-20261210.txt`, sections 3 and 8). Of the other two files that differ from `main`, `sovereignty.rs` holds the repair described in NK-LONG-010 and `plain_output.rs` the extended hostile-name list | `docs/development/evidence/sync-main-and-report-writer-20261210.txt`, `docs/development/evidence/longevity-change-set-checks-20261210.txt`, `docs/development/evidence/post-merge-sync-20261210.txt`, `docs/development/evidence/asan-import-table-fix-20261210.txt`, `crates/nokitty-assess/src/report.rs` | VERIFIED_LOCAL | Agent 01 area |
| NK-LONG-029 | Required independent technical review is completed or explicitly identified as outstanding | Outstanding review is identified in every case and document (`review_status` is validator-enforced), and a reviewer name matching a fixed list of AI names is refused (a name pattern, which other names pass); completion needs a human reviewer chosen by the owner | `docs/assurance/README.md`, `docs/security/AI_CONTRIBUTION_POLICY.md` | BLOCKED_EXTERNAL | Owner |
| NK-LONG-030 | Implemented capabilities provide measurable public defensive benefit and sustainable maintenance characteristics | Capabilities and their limits are recorded; no adoption, defect-yield or benefit measurement exists, and none can be taken from a single session | `docs/roadmap/NK-LONG_TRACEABILITY.md` | IN_PROGRESS | Agent 01 area |

## Clean clone test

Executed 2026-12-04 on commit `f52cc84` (branch `claude/dreamy-cerf-22mhbs`). That commit was amended before push to record this result. The amendment changed only this file, so the code tested is identical to the pushed commit. Procedure: `git clone` of the
committed branch into an empty directory, then `cargo build --workspace --locked`, `cargo test --workspace --locked`,
`cargo run --locked -q -p nokitty-cli -- --help` and `-- --version`. Results: build exit 0; tests 8 unit and 9
integration passed; `--help` exit 0; `--version` printed `nokitty 0.1.0`; the clone had no uncommitted changes.
This verifies NK-FND-009 for the commands listed in GETTING_STARTED.md sections 3 through 6.

A later clean-clone run that covers the OpenSSL build, the provider, `nokitty assess` and the installed
binary is in "Clean-clone quickstart record (2026-12-10)" at the end of this file.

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
| S6 | IN_PROGRESS | ACVP ML-KEM keyGen 75/75 AFT cases (`acvp_mlkem_keygen_through_pkcs8_import_and_spki_export`), encapsulation 75/75 AFT cases with fixed m (`acvp_mlkem_encapsulation_with_fixed_m_through_the_provider`, kat-internal), encapsulationKeyCheck 30 cases, implicit rejection from seeds (`independent_mlkem_kat_decapsulation_and_implicit_rejection_from_seeds`); all pass on OpenSSL 3.5.10 (B9) | ACVP decapsulation with an expanded dk: blocked on an Agent 03 contract for a kat-internal expanded-key import (the product key format is seed-only). ML-KEM-512 restricted path only mock-tested |
| S7 | IN_PROGRESS | ACVP ML-DSA keyGen 75/75 AFT cases, sigVer (pure, external interface) 45 cases, post-quantum-cryptography/KAT seed import and signature checks; all pass on OpenSSL 3.5.10 (B9) | ACVP sigGen with an expanded sk: blocked on an Agent 03 contract for a kat-internal expanded-key import. Deterministic sigGen is covered only by `mldsa_kat_signatures_through_the_provider` (kat-internal) |
| S8 | IN_PROGRESS | SHA-2/SHA-3 known answers one-shot and streaming (7); RFC 5869 Appendix A.1-A.3 and Wycheproof HKDF-SHA-384/512 at the provider contract (5); McGrew-Viega AES-256-GCM 13-16 open and tamper (4); Wycheproof AES-256-GCM open, 39 valid and 27 invalid cases (66); all pass on OpenSSL 3.5.10 (B9) | AES-GCM encryption with a fixed IV: blocked on an Agent 03 contract (`Aead::seal` draws its nonce internally). ACVP-Server c719d09b ACVP-AES-GCM-1.0 holds AES-128 cases only, so AES-256 coverage comes from Wycheproof. RFC 5869 was read from the copy in OpenSSL `evpkdf_hkdf.txt` (www.rfc-editor.org refused by this environment's proxy) and cross-checked against Wycheproof field by field |
| S9 | IN_PROGRESS | 15 core invariants and 22 facade enforcement tests ported and passing | Migration and recovery tests remain in the reference model by design; port status for those is not decided here (Agent 03) |
| S10 | IN_PROGRESS | `bash scripts/check-no-research.sh` exit 0: no `oqs` crate in default `nokitty-cli` graph (H-5), no liboqs strings in release binary (H-6) | `research-oqs` wired to `nokitty-oqs` on main (`7757168`). Release CLI assertions (no `research-oqs`, no `nokitty-oqs`, no liboqs link) in `nokitty-cli/tests/release_features.rs`, run in CI and in the mandatory-test gate. `check-no-research.sh` re-run on the merged tree (`54bf40b`, default target dir): exit 0, `ok: no research strings in target/release/nokitty` |
| S11 | IN_PROGRESS | `Secret<T>` zeroize test, redaction tests, compile-fail doctests pass | "No serde or logging dependency in core crates" not checked by a command |
| S12 | IN_PROGRESS | Negative tests: wrong length, wrong context, mode-0644 key refused, SPKI/PKCS#8 truncation and trailing bytes, cross-type import, strict-PEM rejections (`openssl_e2e`, 7 passed on 4.1.1 and 3.5.10) | Level-5 suite in `VERIFICATION_STRATEGY.md` section 3 not complete; malformed-DER facade tests not written |
| S13 | IN_PROGRESS | All 10 vector files in `crates/nokitty/tests/vectors/` have a `.provenance.toml` naming source URL, source SHA-256, licence and transformation. `bash scripts/check-vector-provenance.sh` exit 0 (2026-12-06): every `derived_sha256` equals the SHA-256 of its vector file | `reviewed_by` is "Agent 03 (pending independent review)" in every manifest; source SHA-256 values not re-fetched from upstream |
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

## Assurance verification record (2026-12-06)

Environment: Linux x86-64; `rustc 1.97.0` (pinned) and `rustc 1.102.0-nightly (522d96a57 2026-12-05)`
for fuzzing, Miri and ASan; OpenSSL 3.5.10 built by `scripts/ci-build-openssl.sh` (SHA-256 and
OpenPGP verified). Every result below was produced locally on the working tree of this change. CI
results are not claimed until a run on the pushed commit exists.

| # | Command | Exit | Result |
|---|---|---|---|
| A1 | `bash scripts/verify.sh` | 0 | fmt, check, clippy `-D warnings`, doc, check-docs and vector provenance pass; 183 passed, 61 ignored (the OpenSSL-runtime tests) |
| A2 | `cargo deny --locked check advisories bans licenses sources` (cargo-deny 0.22.3) | 0 | `advisories ok, bans ok, licenses ok, sources ok`, including the new dev-dependency `proptest =1.12.0` |
| A3 | `OPENSSL_DIR=<3.5.10> bash scripts/ci-provider-openssl.sh` | 0 | `check-mandatory-tests: 230 tests passed, 0 ignored` |
| A4 | `OPENSSL_DIR=<3.5.10> bash scripts/ci-asan.sh` | 0 | AddressSanitizer, leak detection on: nokitty-core, nokitty-openssl, nokitty and nokitty-cli pass with `--include-ignored`; no ASan or LSan report |
| A5 | `cargo test -p nokitty-properties --locked` | 0 | 14 properties pass. The policy property was measured non-vacuous: per 512 cases, 512 valid policies, 66 Allow and 92 explicit-Deny decisions |
| A6 | `cargo +nightly fuzz run <target> -- -max_total_time=60`, each target | 0 | oid 14,055,366 runs; pem 5,731,521; spki 7,134,229; pkcs8 14,805,001; ek_check 7,771,515; diff_refmodel 9,505,745. No crash after the oracle correction recorded in `fuzz/README.md` |
| A7 | `bash scripts/check-no-research.sh` | 0 | `ok: no research strings in target/release/nokitty` |
| A9 | `MIRIFLAGS="-Zmiri-strict-provenance -Zmiri-disable-isolation" cargo +nightly miri test -p nokitty-core --locked` | 0 | 107 passed, 0 failed, no undefined behavior reported: unit 65, dependency_policy 4, invariants 15, refmodel_port 9, secret_zeroize 2, doctests 12 |
| A8 | `bash scripts/check-vector-provenance.sh` | 0 | 10 vector files match their provenance manifests; a tampered file and a missing manifest each exit 1 |

Defect found and fixed: `oid::encode` accepted subidentifiers that `oid::decode` rejects, and
computed the first subidentifier without overflow checking (property test, A5). Regression test:
`oid::tests::encode_rejects_what_decode_would_reject`. Details are in `fuzz/README.md`, section
"Findings".

Not done here: macOS and the new `Assurance` workflow have never run in CI. The `native-macos`
job is non-blocking until it does.

## Thread-safety verification record (2026-12-09, NK-PROV-014)

Environment: Linux x86-64; `rustc 1.97.0`; `rustc 1.102.0-nightly (61893d563 2026-12-04)`
(`nightly-2026-12-05`, LLVM 23.1.7) for the sanitizers; OpenSSL 3.5.10 built by
`scripts/ci-build-openssl.sh` (SHA-256 and OpenPGP verified), once plain and once with
`CC=clang` (Ubuntu clang 18.1.3) and `CONFIGURE_EXTRA="-fsanitize=thread -g -O1"`. Local results on the
working tree of this change; CI results are not claimed until a run on the pushed commit exists.

| # | Command | Exit | Result |
|---|---|---|---|
| B1 | `bash scripts/verify.sh` | 0 | 184 passed, 64 ignored (the OpenSSL-runtime tests); fmt, clippy `-D warnings`, doc, check-docs, provenance pass |
| B2 | `OPENSSL_DIR=<3.5.10> bash scripts/ci-provider-openssl.sh` | 0 | `check-mandatory-tests: 234 tests passed, 0 ignored`, including the three new mandatory concurrency tests |
| B3 | `NIGHTLY=nightly-2026-12-05 OPENSSL_DIR=<3.5.10> bash scripts/ci-asan.sh` | 0 | nokitty-core, nokitty-openssl, nokitty, nokitty-cli pass under ASan with leak detection. Before the T-3 fix, `worker_threads_may_exit_after_the_context_is_dropped` aborted: `SUMMARY: AddressSanitizer: 23565 byte(s) leaked in 101 allocation(s)` |
| B4 | `NIGHTLY=nightly-2026-12-05 OPENSSL_DIR=<3.5.10 TSan> bash scripts/ci-tsan.sh` | 0 | 89 passed, 0 ignored (nokitty-openssl 20, nokitty 69), std rebuilt with `-Zbuild-std`, libcrypto instrumented. `Matched 1 suppressions: 1 race:init_thread_deregister` (S-2, T-5). Earlier runs on the same tree before the fixes reported races in `ossl_prov_bio_from_dispatch` (T-4) and `CRYPTO_malloc` `allow_customize` (gone after the T-4 fix) |

Findings (details in `docs/security/UNSAFE_INVENTORY.md`):

- T-3 (defect, fixed): per-provider `OSSL_LIB_CTX` freed while worker threads lived, leaking their
  DRBGs. Regression test `worker_threads_may_exit_after_the_context_is_dropped` (mandatory).
- T-4 (defect, fixed): concurrent `default` provider loads race on libcrypto globals. Loads are now
  serialized. Regression: the parallel `ffi::tests` under `scripts/ci-tsan.sh`.
- T-5 (OpenSSL 3.5.10 defect in `crypto/initthread.c`): not reachable through the provider after T-3;
  suppressed by function name for the two unit tests that free contexts.
- T-1, T-2: two `unsafe impl` rest on general guidance in openssl-threads(7), recorded.

Not verified: OpenSSL 4.0/4.1 under TSan, any platform other than Linux x86-64, `nokitty-oqs`.

## API stability gate record (2026-12-09)

| # | Command | Exit | Result |
|---|---|---|---|
| B5 | `cargo check --workspace --all-targets --locked` with `missing_docs = "warn"` in `[workspace.lints.rust]`, counting `missing documentation` | 0 | 0 warnings. Before the docs were written: 2 (two `export_*_pem` functions), plus 5 enums that carried `#[allow(missing_docs)]` (`ErrorKind`, `Algorithm`, `migration::Kind`, `migration::Phase`, `recovery::Phase`), all now documented and the allows removed. The 35 identifiers written into `Algorithm` docs were checked against `canonical_id()`: 0 mismatches |
| B6 | `bash scripts/check-public-api.sh` (cargo-public-api 0.53.0, `nightly-2026-12-05`) | 0 | `nokitty-core matches api/nokitty-core.txt (1731 lines)`, `nokitty matches api/nokitty.txt (369 lines)` |
| B7 | Same, after appending `pub fn api_gate_probe() {}` to `nokitty-core/src/lib.rs` (reverted afterwards) | 1 | `+pub fn nokitty_core::api_gate_probe()` and `the public API of nokitty-core differs from api/nokitty-core.txt` |
| B8 | `bash scripts/verify.sh` | 0 | 184 passed, 64 ignored |

Finding (documentation, not code): `migration::Kind` has seven variants; `MIGRATION_ENGINE.md` §2 lists
five kinds, of which two (parameter change, construction change) have no variant and four variants
(`ReEncryption`, `ReSigning`, `TrustAnchorReplacement`, `ProtocolMigration`) have no row. The variant
docs say so. Reconciling them is a specification decision for Agent 03.

## ACVP and known-answer coverage record (2026-12-09, S6-S8)

New vector files, generated by `python3 -I tools/extract_vectors.py <upstream> <out>` from inputs whose
SHA-256 the extractor checks before use:

| File | Records | SHA-256 | Sources |
|---|---|---|---|
| `crates/nokitty/tests/vectors/hkdf.txt` (extended) | 5 | `f7f5347862d33d483a97e7468ba50d3a5fc0705df514709f6e009b952c61f2e0` | OpenSSL `evpkdf_hkdf.txt` @ 938b2b47 (RFC 5869 A.1-A.3); Wycheproof @ c0cfeee0 `hkdf_sha{256,384,512}_test.json` |
| `crates/nokitty/tests/vectors/wycheproof_aes256gcm.txt` (new) | 66 | `4357d06f76f14416dc7f8ae7292eb9e3ed268f60282bc8e67d9e4ada9ab3f7fd` | Wycheproof @ c0cfeee0 `aes_gcm_test.json` (`985e5ecc...dfe7`), every case with keySize 256, ivSize 96, tagSize 128 |

The extractor asserts that RFC 5869 A.2 and A.3 equal Wycheproof `hkdf_sha256` tcId 3 and tcId 2 field by
field; a mismatch aborts generation. All other committed vector files regenerate byte-identically.

| Row | Command | Exit | Result |
|---|---|---|---|
| B9 | `OPENSSL_DIR=<3.5.10> cargo test --locked -p nokitty --features openssl --test acvp -- --include-ignored` | 0 | 13 passed, 0 failed, including `hkdf_known_answers_at_the_provider_contract` (5 records) and `wycheproof_aes256gcm_open_accepts_valid_and_rejects_invalid` (39 valid, 27 invalid) |
| B10 | Same test after changing tcId 91's expected `pt` by one bit (file restored afterwards; SHA-256 rechecked) | not captured (output piped) | `test result: FAILED. 0 passed; 1 failed`, `assertion left == right failed: tcId 91` |
| B11 | `bash scripts/check-vector-provenance.sh` | 0 | `11 vector files match their provenance manifests` |
| B12 | `bash scripts/verify.sh` | 0 | 184 passed, 65 ignored (the new Wycheproof test is ignored without OpenSSL at runtime) |

## Differential oracle record (2026-12-09)

`fuzz/fuzz_targets/diff_refmodel.rs` now also compares `oid::encode` (core-accepted domain) and
`Policy::evaluate` of the default operational profile. Divergences D-1 to D-7 and finding RM-1 are in
`reference-models/nokitty-refmodel/README.md`.

| Row | Command | Exit | Result |
|---|---|---|---|
| B13 | `cd fuzz && cargo +nightly-2026-12-05 fuzz run -O diff_refmodel <scratch> corpus/diff_refmodel -- -max_total_time=300 -max_len=256` | 0 | `Done 1731561 runs in 301 second(s)`, `cov: 1598 ft: 2201`, no disagreement |
| B14 | Same target, 120 s, after inserting `if req.algorithm == Algorithm::Sha3_256 { return Deny(DenyReason::TimeRequired); }` into core `Policy::evaluate` (reverted with `git checkout`; `git diff` empty afterwards) | nonzero (output piped) | `panicked at fuzz_targets/diff_refmodel.rs:178:13` |
| B15 | `RUSTFLAGS="--cfg fuzzing" cargo clippy --locked --manifest-path fuzz/Cargo.toml --bins` | 0 | no warnings |
| B16 | `bash scripts/verify.sh` | 0 | `verify.sh: all executed steps passed` |

## Error-contract completeness record (2026-12-09)

`crates/nokitty/src/tests/error_contract.rs`: 24 of 27 `ErrorKind` variants are provoked through the public
facade API (20 by the facade or `nokitty-core` from caller input, 4 passed through from a mock provider:
`AuthenticationFailed`, `InvalidSignature`, `RandomnessFailure`, `InternalProviderFailure`). Reserved with a
reason: `UnauthorizedMigration` and `UnauthorizedRecovery` (no public migration or recovery operation; no
constructor outside `errors.rs`) and `Internal` (defect indicator; producers unreachable by construction).
The variant list is checked against the `ErrorKind` declaration, and exit codes against
`ERROR_CONTRACT.md` §2 and `GETTING_STARTED.md`.

| Row | Command | Exit | Result |
|---|---|---|---|
| B17 | `cargo test --locked -p nokitty --lib error_contract` | 0 | 3 passed |
| B18 | Same, after changing `ProviderMismatch`'s Exit cell in `ERROR_CONTRACT.md` from 9 to 8 (restored; `git diff` empty) | nonzero (output piped) | `exit_codes_match_error_contract_and_getting_started` panicked; `2 passed; 1 failed` |
| B19 | `cargo clippy --locked -p nokitty --all-targets -- -D warnings` | 0 | no warnings |
| B20 | `bash scripts/verify.sh` | 0 | 187 passed, 65 ignored |

## Benchmark record (2026-12-09)

`verification/nokitty-bench` (standalone workspace, criterion =0.8.2, own `Cargo.lock`; the root
`Cargo.lock` is unchanged). Medians and the machine description are in
`verification/nokitty-bench/RESULTS.md`.

| Row | Command | Exit | Result |
|---|---|---|---|
| B21 | `OPENSSL_DIR=<3.5.10> LD_LIBRARY_PATH=<3.5.10>/lib cargo bench --locked` (in `verification/nokitty-bench`) | 0 | 16 benchmarks measured; medians in RESULTS.md |
| B22 | Same, `-- --test` | 0 | every benchmark `Success` |
| B23 | `cargo deny --manifest-path verification/nokitty-bench/Cargo.toml --locked check licenses bans sources advisories` | 0 | `advisories ok, bans ok, licenses ok, sources ok` (first run: `bans FAILED`, wildcard path dependencies; fixed by adding `version = "0.1.0"`) |
| B24 | `cargo clippy --locked --manifest-path verification/nokitty-bench/Cargo.toml --benches -- -D warnings`; `cargo fmt --manifest-path verification/nokitty-bench/Cargo.toml --check` | 0, 0 | no warnings; formatted |
| B25 | `bash scripts/verify.sh` | 0 | `verify.sh: all executed steps passed` |

## Part 1 delivery gate (2026-12-09, at 31f01b5)

| Row | Command | Exit | Result |
|---|---|---|---|
| B26 | `cargo deny --locked check advisories bans licenses sources` | 0 | `advisories ok, bans ok, licenses ok, sources ok` |
| B27 | `OPENSSL_DIR=<3.5.10> bash scripts/ci-provider-openssl.sh` | 0 | `check-mandatory-tests: 238 tests passed, 0 ignored` |
| B28 | `bash scripts/check-public-api.sh` | 0 | both snapshots match (1731 and 369 lines) |
| B29 | `NIGHTLY=nightly-2026-12-05 OPENSSL_DIR=<3.5.10> bash scripts/ci-asan.sh` | 0 | `ci-asan.sh: all packages passed under AddressSanitizer` |
| B30 | `NIGHTLY=nightly-2026-12-05 OPENSSL_DIR=<3.5.10 TSan> bash scripts/ci-tsan.sh` | 0 | 93 passed, 0 failed, 0 ignored; `Matched 8 suppressions: 8 race:init_thread_deregister` (S-2 only; the match count varies with thread timing, B4 had 1) |

## Mutation testing record (2026-12-09, Part 2 item 1)

cargo-mutants 27.1.0 (`cargo install cargo-mutants --version 27.1.0 --locked`). Scope, scores and
the equivalent-mutant reasoning (E-1 to E-5) are in `docs/development/TESTING.md` §6.

| Row | Command | Exit | Result |
|---|---|---|---|
| C1 | `cargo mutants -p nokitty-core -j 3 --timeout 300 --cargo-arg=--locked` (before the new tests, no `.cargo/mutants.toml`) | not captured | `810 mutants tested: 104 missed, 641 caught, 65 unviable`; score 86.0 % |
| C2 | Same, after the new tests, no `.cargo/mutants.toml` | not captured | 22 missed, 723 caught, 65 unviable; score 97.0 %; the 22 are E-1 (8), E-2 (2), E-3 (11 on the two stubs), E-4 (1) |
| C3 | `cargo mutants -p nokitty -f crates/nokitty/src/{context,ops,keys}.rs -j 2 --timeout 300 --cargo-arg=--locked` (before, mock-provider tests only) | not captured | 76 caught, 42 missed, 62 unviable; score 64.4 % |
| C4 | Same with native tests (`OPENSSL_DIR=<3.5.10>`, `-- -- --include-ignored`), before | not captured | 100 caught, 18 missed, 62 unviable; score 84.7 % |
| C5 | `OPENSSL_DIR=<3.5.10> bash scripts/ci-mutants.sh <out>` (after; with `.cargo/mutants.toml`) | 2 | core: `789 mutants tested in 9m: 1 missed, 723 caught, 65 unviable` (the one missed is E-4, `keyfile.rs:52:33`, not excluded by design); facade: `179 mutants tested in 2m: 117 caught, 62 unviable`. Exit 2 is cargo-mutants' "missed mutants" status, caused by E-4. The session reported a kernel OOM kill during this run; both scopes still finished with complete counts. |
| C6 | `bash scripts/verify.sh` | 0 | `verify.sh: all executed steps passed` |

C1 to C4 exit statuses were not captured; cargo-mutants exits 2 whenever any mutant is missed, as in
C5. The C2 split is from that run's `mutants.out/missed.txt`: aead_limits 2, fips203 2, key_formats 1,
keyfile 12 (11 on the E-3 stubs plus E-4), oid 2, pem 3.

## Defensive health check (NK-DEF) evidence, 2026-12-09

Base revision `b0d4884` plus the uncommitted change set that this section ships with. Toolchain `rustc 1.97.0
(2d8144b78 2026-07-07)`, `cargo-deny 0.22.3`, Linux x86_64, OpenSSL 3.0.13 CLI (fixture generation only).
Native OpenSSL tests (`#[ignore]`d, need OpenSSL 3.5+/4.x) were **not** run here and are unaffected by this change.
No CI run existed for this change set when this section was written, so none of D1 to D3 was `VERIFIED_CI` then (written before PR #18 merged; the NK-DEF-006 row below cites later CI runs).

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
| NK-DEF-006 | Inputs bounded and negative-tested | D2 (bounds, symlink, truncation and bit-flip tests); `a_fifo_or_a_device_is_refused_without_blocking_in_open` (finding F-012 of `docs/development/MATURITY_FRAMEWORK.md`: the file type was checked after `open`, so a FIFO blocked the process; corrected, evidence in `docs/development/evidence/`). CI: https://github.com/Darth-Necro/NoKitty/actions/runs/48257496925 (push) and https://github.com/Darth-Necro/NoKitty/actions/runs/48257698085 (pull_request), both `success` for `7b3ee614249f`; job "Verify (ubuntu-24.04)": all 13 unit, 1 accuracy and 19 behavioural `nokitty-assess` tests `ok`, 236 passed and 0 failed in the job (`docs/development/evidence/nkpro-ci-on-P.txt`). The commit that records this row changes `ACCEPTANCE.md` and files under `docs/development` only. **Gaps:** no fuzz target; a path swapped for a FIFO between `lstat` and `open` can still block | VERIFIED_CI | Agent 01 area |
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
| NK-DEF-027 | Claims match evidence | Stale `SECURITY_LIMITATIONS.md` SL-1/SL-4 corrected, SL-12 added (renumbered SL-14 when merged with the assurance branch); full reconciliation of other documents not done | IN_PROGRESS | Agent 01 |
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

Kani 0.68.0, harness crate `verification/nokitty-kani-math` (standalone workspace), `cargo kani --harness <name>`, local times:

| Harness | Bound | Result | Time |
|---|---|---|---|
| `check_sizes_is_total_and_equals_its_specification` | all `(u64, u64)` | SUCCESSFUL | 0.06 s |
| `invocation_budget_never_exceeds_its_limit` | unwind 6, 4 steps | SUCCESSFUL | 0.66 s |
| `encapsulation_key_check_rejects_lengths_0_to_40_with_wrong_length_error` | length 0..=40, unwind 5 | SUCCESSFUL | 0.83 s |
| `mlkem512_modulus_check_is_exact_and_reports_the_first_offender` | all 800-byte ML-KEM-512 keys, unwind 520 | SUCCESSFUL | 109.7 s |
| `oid_decode_is_total` | length 0..=6, unwind 8 | SUCCESSFUL (0 of 383 failed, 5 unreachable) | 83.0 s |
| `detection_check_a_defective_size_gate_is_caught` | planted off-by-one | SUCCESSFUL as expected (assertion fired) | 0.07 s |
| `detection_check_a_defective_modulus_check_is_caught` | planted two-coefficient defect | SUCCESSFUL as expected (assertion fired) | 0.16 s |
| `oid_encode_is_total_on_two_arcs` | every `u64` pair, unwind 12 | **FAILED: counterexample** on base `4307cba` (`attempt to add with overflow`, `oid.rs:59`); **VERIFIED** (`VERIFICATION:- SUCCESSFUL`, local run 2026-12-10, 29.8 s wall incl. build) on `main` `1cc83b5` after PR #16's fix | see text |

Counterexample: on `4307cba`, `oid::encode` overflows `arcs[0] * 40 + arcs[1]` for large second arcs (for example `[2, u64::MAX]`). This
is the defect draft PR #16 fixes. Trial merge of PR #16's head (`872f8a8`) into this branch: clean, no conflicts; on the merged tree
the same harness reports `VERIFICATION:- SUCCESSFUL` (14.9 s), `math_differential` 8 passed, `policy_properties` 6 passed, isolation passed. The
harness was held in `KNOWN_COUNTEREXAMPLES` until PR #16 merged; it now verifies on `main` and is in `PROVEN`. The harness crate was renamed to `verification/nokitty-kani-math` on merging `main`, because PR #16 added its own `verification/nokitty-kani` (same package name). No source fix was made here, to avoid duplicating PR #16. Regression test: PR #16's `encode_rejects_what_decode_would_reject`.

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
## Continuous fuzzing and fuzz coverage record (2026-12-09, Part 2 item 3)

ClusterFuzzLite action `google/clusterfuzzlite/actions/{build_fuzzers,run_fuzzers}` pinned at
`884713a6c30a92e5e8544c39945cd7cb630abcd1` (v1). Resolved with
`git ls-remote https://github.com/google/clusterfuzzlite 'refs/tags/v1*'`: `refs/tags/v1` is an
annotated tag object `82652fb4…`, and `refs/tags/v1^{}` is commit `884713a6…`. Checked with
`git fetch --depth 1` of that commit, then `git cat-file -t` (`commit`) and
`git ls-tree FETCH_HEAD actions/` (`build_fuzzers`, `run_fuzzers`). Base image
`gcr.io/oss-fuzz-base/base-builder-rust` pinned by digest
`sha256:7fc5f87fad79a719bbc25b759cfb0db7a36b0c0425918cd084c8c854c528e07f`, which is the registry
digest of `latest` at resolution time.

| Row | Command | Exit | Result |
|---|---|---|---|
| C10 | `SRC=<tmp>/src OUT=<tmp>/out SANITIZER=address bash -eu .clusterfuzzlite/build.sh` (no Docker; `<tmp>/src/nokitty` is a link to the checkout) | 0 | `$OUT` holds the 6 target binaries and 5 `<target>_seed_corpus.zip` files (`diff_refmodel` has no seeds); `oid_seed_corpus.zip` holds 34 files before minimization |
| C11 | `bash scripts/fuzz-coverage.sh <out> <committed seeds>` (before cmin) | 0 for the coverage runs | covered/total lines: ek_check 109/1535, oid 117/1535, pem 116/1535, pkcs8 218/1535, spki 232/1535. The first run exited 127 after all reports were written, because `column` is not installed; the script now prints `summary.tsv` with `cat` |
| C12 | `cargo +nightly-2026-12-05 fuzz cmin <target> <copy of seeds>`, each seeded target | 0 each | oid 34 to 10, pem 9 to 6; spki 6, pkcs8 6, ek_check 3 unchanged |
| C13 | `bash scripts/fuzz-coverage.sh <out> <minimized seeds>` | 0 | Identical per-target totals. The `TOTAL` rows of `llvm-cov report` (regions, functions, lines) match before and after for oid and pem, and so do the per-file line counts |
| C14 | `cargo +nightly-2026-12-05 run --locked --example make_seeds` (in `fuzz/`), then `git status --short corpus` | 0 | no untracked or modified seed: the generator reproduces exactly the committed minimized set |
| C15 | `bash scripts/verify.sh` | 0 | `verify.sh: all executed steps passed` |

Not verified locally: the Docker build of `.clusterfuzzlite/Dockerfile` (no Docker daemon in this
environment), `cflite_pr.yml` and `cflite_batch.yml` themselves, and corpus persistence across runs.
`cflite_pr.yml` runs on this pull request. `cflite_batch.yml` is triggered by schedule and
`workflow_dispatch`, both of which need the workflow on the default branch, so it cannot run before
merge.

## Supply-chain hardening record (2026-12-09, Part 2 item 4)

Action pins. Each was resolved with `git ls-remote https://github.com/<owner>/<repo> refs/tags/<tag>
'refs/tags/<tag>^{}'`, then fetched by commit and checked with `git cat-file -t` (`commit`) and
`git ls-tree` for the action file. Each tag was the newest on its repository on 2026-12-09.

| Action | Tag | Tag object | Commit pinned |
|---|---|---|---|
| `ossf/scorecard-action` | v2.6.0 | `56eaeac2…` | `23f22cd43608bae7a1f1fa2603d7314dee9538a5` |
| `github/codeql-action/upload-sarif` | v4.39.5 | `e274593e…` | `915412ff23e8b7659517e607487dbeae018f2934` |

| Row | Command | Exit | Result |
|---|---|---|---|
| C20 | `bash scripts/check-reproducible.sh <work>` | 0 | both builds `1a52c2455d44851faac4fda15a6cda0954380db9769da2cf8a8ad39b7c42677a`; `check-reproducible: identical` |
| C21 | Control: the same build with `-C debuginfo=2`, run from the checkout and from the copy, first without and then with the script's `--remap-path-prefix` flags | 0 | Without remapping, the two hashes differ (`ed188e56…`, `95ef5571…`). With remapping, they are identical (`017eff81…`). Without debuginfo, the release binary embeds no build path even when unremapped (same hash `1a52c245…`). |
| C22 | `cargo tree --workspace --locked -d --target all` | 0 | `warning: nothing to print.` (no duplicate versions) |
| C23 | `cargo deny --locked check advisories bans licenses sources` with `multiple-versions = "deny"` (cargo-deny 0.22.3) | 0 | `advisories ok, bans ok, licenses ok, sources ok` |
| C24 | `bash scripts/verify.sh` | 0 | `verify.sh: all executed steps passed` |

Scorecard was not run locally. Running the downloaded Scorecard CLI (v5.7.0, archive SHA-256
`3b08ec0a…` matching the release's `scorecard_checksums.txt`) was refused by this session's permission
check. The findings come from the `Scorecard` workflow run on the pull request instead. On pull
requests, scorecard-action runs only the file-based checks, locally (`options.go`: `Local = "."` for
`pull_request`), and publishes nothing (`main.go`).

| Row | Command | Exit | Result |
|---|---|---|---|
| C25 | CI `Scorecard` run 48253124286 on `2117fae` (pull_request), results read from the SARIF printed in the job log (`gh api .../actions/jobs/<id>/logs`; the artifact host is not reachable from this environment) | success | Two results: Security-Policy score 4 (`no linked content found`) and SAST score 0 (`no SAST tool detected`). The file-based checks Dangerous-Workflow, Token-Permissions, Binary-Artifacts, Pinned-Dependencies, Fuzzing, Dependency-Update-Tool, License, Packaging and Vulnerabilities produced no result. |
| C26 | CI `Supply chain` run 48253123901 on `2117fae`, job `Reproducible CLI build` | success | both builds `1a52c2455d44851faac4fda15a6cda0954380db9769da2cf8a8ad39b7c42677a`, the same hash as the local build in C20. The local build was run on a different machine, at a different path, and before the `2117fae` commit; the CLI sources were unchanged in between. |

Fixes from C25: `codeql.yml` (CodeQL for Rust and Actions, build-mode none; `github/codeql-action`
`init` and `analyze` at the same commit as `upload-sarif`), and the private-reporting URL in
`SECURITY.md`. Settings-only items are listed in `PROJECT_STATUS.md`.

## Release pipeline record (2026-12-09, Part 2 item 6, dry run only)

Action pins, resolved with `git ls-remote https://github.com/<owner>/<repo> refs/tags/<tag>` and
checked with `git fetch --depth 1 <commit>` and `git cat-file -t` (`commit`; these three tags are
lightweight, so the tag points at the commit). Each is the newest tag of its repository on 2026-12-09.

| Action | Tag | Commit pinned |
|---|---|---|
| `sigstore/cosign-installer` | v4.1.4 | `881c63bd87e38389154debd8331404ce7ca8a3ab` (installs cosign `v3.1.6`, the newest `sigstore/cosign` tag) |
| `actions/attest-build-provenance` | v4.2.2 | `4d101475d8b20a2381f78447822ac1eab6504dd8` |
| `actions/download-artifact` | v8.0.2 | `9000827ccba6bdab643e8b6fd33ac0654aef8333` |

| Row | Command | Exit | Result |
|---|---|---|---|
| C30 | The workflow's build step run locally (`SOURCE_DATE_EPOCH`, the same `RUSTFLAGS`, `OPENSSL_DIR=<3.5.10>`, `cargo build -p nokitty-cli --release --locked --target x86_64-unknown-linux-gnu`), then the package step twice | 0 | two tarballs, both `4e023af73e03546851dd1c81a424ee72ec8528144c45840bfa705d47e9a76c2c`; the binary reports `nokitty 0.1.0` |
| C31 | `cargo tree -p nokitty-cli --locked -e features --target x86_64-unknown-linux-gnu \| grep -c kat-internal`, and the same for `-p nokitty -e features -e dev` | 0 | 0 matches for the release graph; 1 for the facade with dev edges, so the check detects `kat-internal` when it is present |
| C32 | `cargo install cargo-cyclonedx --version 0.5.10 --locked`; the workflow's SBOM step | 0 | `CycloneDX nokitty-cli`, 12 components |

## AArch64 and macOS record (2026-12-09, Part 2 item 5)

| Row | Evidence | Result |
|---|---|---|
| C35 | CI run 48253460129 (commit `116b9f8`), job 148129315116 `Native provider (Linux arm64, OpenSSL 3.5.10, non-blocking)` on `ubuntu-24.04-arm` | success. `uname -m`: `aarch64`. OpenSSL 3.5.10 was configured for `linux-aarch64` after `verified: SHA-256 and OpenPGP signature (primary key B146647E45A7B33947AB226B2A2C87D161692D40)`. `check-mandatory-tests: 280 tests passed, 0 ignored`. |
| C36 | Same run, job 148129315609 `Native provider (macOS arm64 …)` | failure, as in every earlier run of that job (148124236007, 148094507123). Cause: `the_cli_binary_does_not_link_liboqs` runs `ldd`, which macOS does not have (`run ldd: Os { code: 2, kind: NotFound }`). Fixed: the test uses `otool -L` and expects `libSystem` on macOS; on Linux it still uses `ldd` and expects `libc.so`. `cargo test -p nokitty-cli --locked --test release_features`: 3 passed. |

THREAT_MODEL R-6 and SECURITY_LIMITATIONS SL-8 were updated with C35. Both still record macOS as not
passing until the fix has a green run.

The release dry run (item 6) could not be started from this session:
`gh api -X POST repos/Darth-Necro/NoKitty/actions/workflows/release.yml/dispatches -f ref=claude/affectionate-volta-5lnhi1 -F 'inputs[dry_run]=true'`
returned `HTTP 403 Resource not accessible by integration`. The session's token cannot dispatch
workflows. GitHub also lists dispatchable workflows from the default branch, which is not `main` (B-1).
Status: BLOCKED_EXTERNAL. The owner must dispatch `Release` with `dry_run` true once the workflow is on
the default branch.

## Developer documentation and examples record (2026-12-09, Part 2 item 7)

| Row | Command | Exit | Result |
|---|---|---|---|
| C40 | `cargo clippy -p nokitty --examples --locked -- -D warnings` | 0 | no warnings (examples allow `clippy::print_stdout` only) |
| C41 | `OPENSSL_DIR=<3.5.10> LD_LIBRARY_PATH=<3.5.10>/lib cargo run -q -p nokitty --locked --example <e>`, each of the four | 0 each | `ML-DSA-65 signature of 3309 bytes verified`; `tampered message: InvalidSignature (exit code 3)`; `ML-KEM-768: 1088-byte ciphertext, shared secrets match`; `short ciphertext: InvalidInputLength`; `wrong AAD: AuthenticationFailed`; `changed tag: AuthenticationFailed`; `sign: PolicyDenied, CLI exit code 5: operation denied by policy`; `ML-DSA-87 sign and verify still allowed` |
| C42 | `cargo test -p nokitty --doc --locked` | 0 | `12 passed` (new: 9 compile-only `no_run` doctests, which need the provider, and 3 executed: `Digest::output_len`, `ContextBuilder::build`, `policy::Builtin::from_name`) plus the 11 existing compile-fail doctests |
| C43 | `RUSTDOCFLAGS="-D warnings" cargo doc -p nokitty --no-deps --locked` | 0 | crate guide renders with no warnings |

The `no_run` doctests are compiled but not executed. The behavior they show is executed by the examples
(C41) and by the existing native tests. `scripts/ci-provider-openssl.sh` now runs the four examples, so
every native CI job executes them.

## Bounded model checking record (2026-12-09, Part 2 item 2)

Tool: kani-verifier 0.68.0 (CBMC 6.11.0, bundled toolchain nightly-2026-08-21), installed with
`cargo install --locked kani-verifier --version 0.68.0` and set up with `cargo kani setup`. The local
machine has 4 cores and 15 GB. Harnesses: `verification/nokitty-kani/src/lib.rs`. Bounds and limits:
`verification/nokitty-kani/README.md`. A proof covers only inputs within its stated bound.

| Row | Command | Exit | Result |
|---|---|---|---|
| C50 | `bash scripts/ci-kani.sh <out>`, first harness list, run locally | 1 | `oid_decode_is_total` (≤ 8 bytes) SUCCESSFUL, 270 s; `pem_decode_public_key_label_is_total` (≤ 24) SUCCESSFUL, 7 s; `check_encapsulation_key_mlkem512_is_exact` (800 bytes) SUCCESSFUL, 0 of 164 failed, 98 s; `oid_encode_decode_round_trip_two_arcs` FAILED, "CBMC appears to have run out of memory", 529 s; `pem_decode_label_a_is_total` (≤ 40), `decode_spki_is_total` (≤ 24), `decode_spki_mlkem512_length_is_total` (822), `decode_pkcs8_seed_is_total` (≤ 90): TIMEOUT at 1200 s each |
| C51 | `cargo kani --harness proofs::oid_reencode_len3 --verbose` (re-encode, exactly 3 bytes) | 1 | "CBMC appears to have run out of memory", 699 s (symex 615 s, 44 972 VCCs). No counterexample was produced |
| C52 | `cargo kani --harness proofs::<h> --exact`, reduced bounds, one at a time | 124, 1, 1 | `pem_decode_label_a_is_total` (≤ 20): timeout at 1800 s; `decode_spki_is_total` (≤ 12): out of memory, 477 s; `decode_pkcs8_seed_is_total` (≤ 14): out of memory, 621 s |
| C53 | `cargo kani -Z stubbing --harness compositional::<h> --exact` | 0, 0 | `decode_spki_is_total_with_oid_stub` (≤ 12): `0 of 622 failed (20 unreachable)`, VERIFICATION SUCCESSFUL, 25 s; `decode_pkcs8_seed_is_total_with_oid_stub` (≤ 14): `0 of 825 failed (21 unreachable)`, SUCCESSFUL, 43 s |
| C54 | `cargo kani -Z stubbing --harness proofs::oid_decode_is_total_12 --exact`; then `compositional::decode_spki_822_bytes_with_oid_stub` | 0; 124 | `0 of 385 failed (5 unreachable)`, SUCCESSFUL, 527 s; the 822-byte stubbed SPKI harness timed out at 1200 s |
| C55 | CI `Assurance` run 48284640137 on `897e1e8`, job 148235925083 `Kani bounded proofs` (first list: three harnesses) | success | `oid_decode_is_total` 0 of 385 failed, 190 s; `pem_decode_public_key_label_is_total` 0 of 1094 failed, 5 s; `check_encapsulation_key_mlkem512_is_exact` 0 of 164 failed, 50 s; `ci-kani.sh: all harnesses verified`; job 4 min 34 s |
| C56 | `bash scripts/ci-kani.sh <out>`, final list of five harnesses, run locally | 0 | `oid_decode_is_total_12` 596 s; `pem_decode_public_key_label_is_total` 8 s; `check_encapsulation_key_mlkem512_is_exact` 86 s; `decode_spki_is_total_with_oid_stub` 26 s; `decode_pkcs8_seed_is_total_with_oid_stub` 46 s; each SUCCESSFUL; `ci-kani.sh: all harnesses verified` |
| C57 | `cargo test -p nokitty-properties --locked --test exhaustive_reencode` | 0 | `3 passed`, 6.0 s: all 16 843 008 OID TLVs with 1 to 3 content bytes; accepted counts 128, 32 640 and 8 339 456, equal to the X.690 §8.19 counts |
| C58 | CI `Assurance` run 48271910425 on `2f6074f`, job `Miri (nokitty-core)` | success | 09:33:30 to 10:16:21 (42 min 51 s), against a 60-minute limit. The previous run, on `2fda26f`, hit that limit (job 148136235286) because of `pem_encode_accepts_output_of_exactly_the_limit` (Item 1); fixed in `d4f10ce` |

Properties asked for and not proved by Kani: the `oid::encode`/`oid::decode` round trip, re-encode
identity for any decoder, no-panic for `pem::decode` on inputs long enough to be accepted, and no-panic
for `decode_spki` and `decode_pkcs8_seed` without the stub or on accepted inputs. CBMC ran out of memory
or exceeded the time limit in each case (C50 to C54). The OID re-encode property is checked instead by
exhaustive enumeration over a small, complete domain (C57), which is a check by execution and not by a
model checker. The other properties are covered only by property tests and fuzzing, which sample.

| Row | Command | Exit | Result |
|---|---|---|---|
| C59 | `bash scripts/verify.sh` (Kani record commit) | 0 | `verify.sh: all executed steps passed` |

## Part 2 delivery gate (2026-12-09, at 3a05246)

| Row | Command | Exit | Result |
|---|---|---|---|
| C60 | `cargo deny --locked check advisories bans licenses sources` (cargo-deny 0.22.3, `multiple-versions = "deny"`) | 0 | `advisories ok, bans ok, licenses ok, sources ok` |
| C61 | `OPENSSL_DIR=<3.5.10> bash scripts/ci-provider-openssl.sh` | 0 | 292 passed, 0 failed, 0 ignored; the four facade examples ran; `ci-provider-openssl.sh: all steps passed` |
| C62 | `NIGHTLY=nightly-2026-12-05 OPENSSL_DIR=<3.5.10> bash scripts/ci-asan.sh` | 0 | 257 passed, 0 failed; no AddressSanitizer or LeakSanitizer report; `ci-asan.sh: all packages passed under AddressSanitizer` |
| C63 | `NIGHTLY=nightly-2026-12-05 OPENSSL_DIR=<TSan-instrumented 3.5.10> bash scripts/ci-tsan.sh` | 0 | 101 passed, 0 failed; no ThreadSanitizer warning; `ci-tsan.sh: all packages passed under ThreadSanitizer` |
| C64 | `bash scripts/verify.sh` | 0 | `verify.sh: all executed steps passed` |

## Advanced mathematical assurance (NK-AMATH) record (2026-12-09)

Owner directive NK-AMATH. Plan, proofs and findings:
[docs/assurance/ADVANCED_MATH_ASSURANCE.md](docs/assurance/ADVANCED_MATH_ASSURANCE.md) (cited below as
AMA). Code: `verification/nokitty-amath`. The work was written on top of PR #16 at `09f8fa2`. PR #16's later
heads `0fbe807` (mutation testing), `2fda26f` and `d1d453c` are merged into this branch. NK-MATH (draft PR #17, inspected at
`4d427d3ee4b9`, last re-checked at `b1175eac3a64`) is not merged here; AMA §1.3 reconciles the two. NK-DEF
(PR #18) reached `main` after this work began, and this branch through PR #16's merge `229815c`; AMA §1.5
reviews it. Theorem labels C1 to C3 (AMA §5.1) are unrelated to the C-numbered evidence rows above.

| ID | Requirement (short) | Status | Evidence | Owner |
|---|---|---|---|---|
| NK-AMATH-001 | Composition specifications | IN_PROGRESS | AMA §6.2 is a proposed register over MSM §3. It becomes normative only when Agent 03 adopts it. | Agent 03 |
| NK-AMATH-002 | Formal lifecycle state models | VERIFIED_LOCAL | M4: `lifecycle_model` (6 tests) and the cell model in `cas_protocols` | Agent 01 lane |
| NK-AMATH-003 | Concurrent security invariants | VERIFIED_LOCAL | M4, M6. Bounded: up to 3 threads × 2 calls, budget limits 0 to 4 (AMA §5.3). | Agent 01 lane |
| NK-AMATH-004 | Advanced probability calculations | VERIFIED_LOCAL | M4, M5, M10, M11 | Agent 01 lane |
| NK-AMATH-005 | Numerical precision | VERIFIED_LOCAL | M4: `extreme_inputs`, `no_catastrophic_cancellation`, enclosure over 2,272 cases | Agent 01 lane |
| NK-AMATH-006 | Cryptographic safety budgets | VERIFIED_LOCAL | M4 (`aead_limits_budget`, 9 tests), M7, M8. Advisory only; no runtime limit changed. | Agent 01 lane |
| NK-AMATH-007 | Dependency graph | NOT_STARTED | Required after the inventory/CBOM schema exists (Agent 03, NK-PRO-011). AMA AM-12, D-5. | Agent 03, then Agent 01 |
| NK-AMATH-008 | Migration optimization | NOT_STARTED | Required after NK-AMATH-007 and a cost model. AMA AM-13. | Agent 03, then Agent 01 |
| NK-AMATH-009 | Recovery reliability | VERIFIED_LOCAL | M4: `recovery_reliability` (4 tests); finding F-2 | Agent 01 lane |
| NK-AMATH-010 | Evidence and uncertainty | IN_PROGRESS | NK-DEF's `nokitty-assess` (PR #18; in this stack since `229815c`) is the model; NK-AMATH builds no second one. M16 and M17: read-only review. It found six explicit classes, no numeric probability, and accuracy limits quantified in O-3 (AMA §1.5). Open, both with the NK-DEF lane: O-3's documentation change and a regression guard inside `nokitty-assess` (AM-14, OA-10). | NK-DEF lane |
| NK-AMATH-011 | Information-flow and validation properties | IN_PROGRESS | M4: the authorization boundary over 1,023,120 requests (AMA §5.5). Information flow of secret-bearing types rests on the existing compile-fail doctests and is not re-verified here. | Agent 01 lane |
| NK-AMATH-012 | Security assumptions register | IN_PROGRESS | AMA §6.1 proposes A8 to A10; §10 codes every source. Several sources are K, among them A10 (PROJECT_STATUS B-9). | Agent 03 |
| NK-AMATH-013 | Machine-checked proofs | IN_PROGRESS | The finite lifecycle system is decided completely by enumeration (M4). Theorems C1 to C3 (AMA §5.1) have written proofs and bounded checks. Theorem prover: blocked (M15, PROJECT_STATUS B-8). | Agent 01 lane |
| NK-AMATH-014 | Scientific reproducibility | VERIFIED_LOCAL | M1, M4, M5, M10: deterministic, pinned state-space sizes, byte-identical fixture regeneration. Not yet run in CI. | Agent 01 lane |
| NK-AMATH-015 | Independent technical review | NOT_STARTED | Needs Agent 03 and the owner (AMA OA-2) | Agent 03, owner |
| NK-AMATH-016 | Existing assurance integration | IN_PROGRESS | AMA §1.3 (NK-MATH) and §1.5 (NK-DEF); M10, M11, M16. PR #16's head `d1d453c` is merged in. A permanent differential test follows the PR #17 merge (OA-3). O-4 records, for the owner, that PR #16 and PR #17 both add `verification/nokitty-kani` (OA-11); this work adds no Kani code. | Agent 01 |
| NK-AMATH-017 | Research isolation | VERIFIED_LOCAL | M3; M4 (`isolation`, 2 tests) | Agent 01 lane |
| NK-AMATH-018 | Resource sustainability | VERIFIED_LOCAL | M1 (31 s for the full script); no third-party dependency (M3); $0 | Agent 01 lane |
| NK-AMATH-019 | Defensive applicability | IMPLEMENTED | AMA §2 maps each implemented package to a defensive problem. Findings F-1, F-2, O-1 and O-2 (AMA §7) are its output. No executable check applies. | Agent 01 lane |
| NK-AMATH-020 | Scientific integrity | IN_PROGRESS | Depends on NK-AMATH-015 | Agent 03, owner |

| Row | Command | Exit | Result |
|---|---|---|---|
| M1 | `bash scripts/verify.sh` on the merged tree (PR #16's `d1d453c` merged in), with cargo-deny 0.22.3 and Python 3.13.18 present | 0 | No step was skipped: `git diff --check`, fmt, check, clippy `-D warnings`, test, `cargo doc` with `-D warnings`, CLI `--help` and `--version`, check-docs, vector provenance (11 files), `collision_reference: fixture matches; theorems C1-C3 re-checked on every case`, and cargo deny (`advisories ok, bans ok, licenses ok, sources ok`). Tests: 47 `test result` lines (39 test binaries and 7 doc-test runs; the `nokitty` doc-test run reports two lines, 12 and 11), 322 passed, 0 failed, 65 ignored, this crate's 49 among them. Wall time 1m8.895s. Accounting from B20 (187 passed, the same 65 ignored): +49 from this work (M4, none ignored), +36 from `0fbe807`, +35 from PR #18 (`e4e8beb`: `nokitty-assess` unit tests 11, `assess` 17, `accuracy` 1, the CLI's `assess_cli` 6), +12 `nokitty` doctests (`e851e9e`; 11 to 23), +3 `exhaustive_reencode` (`2f6074f`). Earlier records of this row counted `test result` lines as binaries. `git diff --check d1d453c` over everything this branch adds: exit 0, no output. |
| M2 | `cargo clippy --locked -p nokitty-amath --all-targets -- -D warnings` | 0 | no warnings |
| M3 | `git diff --text d1d453c -- Cargo.lock` (against the current base); `cargo check --locked -p nokitty-amath` | 0 | Exactly one new `[[package]]`: `nokitty-amath` 0.1.0, dependencies `["nokitty-core"]`. No other line changed. The same held against `09f8fa2` and `2fda26f`. |
| M4 | `cargo test --locked -p nokitty-amath` | 0 | 49 passed, 0 failed: 15 unit tests; integration tests `aead_limits_budget` 9, `cas_protocols` 5, `collision_bounds` 7, `collision_reference` 1, `isolation` 2, `lifecycle_model` 6, `recovery_reliability` 4. Pinned sizes: budget model 30 configurations, `Stats { states: 9596, transitions: 33572, terminal_states: 151, max_depth: 16 }`; cell model 2,794 configurations, `Stats { states: 175252, transitions: 356997, terminal_states: 11294, max_depth: 17 }`. |
| M5 | `python3 verification/nokitty-amath/tools/collision_reference.py --check` (Python 3.13.18) | 0 | `collision_reference: fixture matches; theorems C1-C3 re-checked on every case` |
| M6 | Within M4: `a_non_atomic_budget_is_caught`, `a_non_atomic_lifecycle_update_resurrects_a_retired_key` | 0 | Both seeded defects are found. Shortest counterexamples: budget history `[0, 1, 1]`; state history `[Active, Retired, Retiring]`. |
| M7 | `cargo run --locked -q -p nokitty-amath --example aead_budget -- 4294967296 4294967296` | 1 | `Collision probability: at least 4.656e-10 and at most 4.657e-10`; `Verdict: exceeds-mandatory-limit.` (F-1) |
| M8 | `cargo run --locked -q -p nokitty-amath --example aead_budget -- --json 1073741824` | 0 | JSON ending in `"verdict":"within-budget"}` |
| M9 | `OPENSSL_DIR=<3.5.10> bash scripts/ci-provider-openssl.sh` on the merged tree (`d1d453c` merged in) | 0 | `check-mandatory-tests: 292 tests passed, 0 ignored`. The script now also runs the four facade examples; all four exit 0. Before this merge: 280. The 12 added are `nokitty` doctests from `e851e9e` (11 to 23). Earlier: 238 before the first merge (B27); `0fbe807` added 36 and PR #18 added 6 (`assess_cli`). |
| M10 | `cargo run --locked -q -p nokitty-amath --example nkmath_crosscheck -- <dir>`. `<dir>` holds the three fixtures from `git show 4d427d3ee4b9:reference-models/nokitty-mathref/fixtures/…` (SHA-256 `64a65075…` max_invocations, `404757d3…` collision_bounds, `3648c64d…` birthday_exact). | 0 | `max_invocations: 16 of 16 rows agree`, `collision_bounds: 9 of 9 rows agree`, `birthday_exact: 5 of 5 rows agree`. Re-run on the fixtures at `1f51a8a678e1` (PR #17's head at 07:12Z on 2026-12-09) and at `7af28fcf5dc4` (07:18Z): the same three lines, exit 0, both times. `git diff --quiet 4d427d3ee4b9 7af28fcf5dc4 -- reference-models/nokitty-mathref/fixtures` exits 0. Re-run at `b1175eac3a64` (07:43Z): the three fixtures have the same SHA-256, `git diff --quiet 4d427d3ee4b9 b1175eac3a64 -- reference-models/nokitty-mathref/fixtures` exits 0, and the cross-check prints the same three lines, exit 0. |
| M11 | Same, after changing `96 32 6074001000` to `96 32 6074001001` in a copy | 1 | `DISAGREE max_invocations: 96 32 6074001001`; `15 of 16 rows agree` |
| M12 | `cargo deny --locked check advisories bans licenses sources` (cargo-deny 0.22.3; advisory database at commit `94bf588e60c2`, dated 2026-12-09), as M1's last step | 0 | `advisories ok, bans ok, licenses ok, sources ok`, under the base's `multiple-versions = "deny"` (`deny.toml` line 50). Eight `license-not-encountered` warnings, the same allowances as L11. The workspace adds no third-party crate (M3). |
| M13 | `cargo info loom`, then `tar -xzf loom-0.7.3.crate loom-0.7.3/Cargo.toml` (archive SHA-256 `f1611ddb…77db2d2`) | 0 | `[dependencies.tracing] version = "0.1.27"` and `[dependencies.tracing-subscriber] version = "0.3.8"`, neither optional. `dependency_policy.rs` denies `tracing`. This is the evidence for rejecting Loom (AMA §9). |
| M14 | Fetching `https://doc.rust-lang.org/std/sync/atomic/index.html` and `https://eel.is/c++draft/intro.races` | failed | `getaddrinfo ENOTFOUND` for both hosts (PROJECT_STATUS B-9) |
| M15 | Downloading the Lean 4 installer | not run | Refused by the session's permission policy; not retried (PROJECT_STATUS B-8) |
| M16 | `git grep -n -i -E '\bf(32\|64)\b\|percent\|probab\|calibrat\|likelihood\|bayes' -- crates/nokitty-assess` on the merged tree, with the positive control `git grep -c -i confidence -- crates/nokitty-assess`; first run on `origin/main` at `83b8526978fa` | 1; control 0 | No match. The control lists 6 files, the same at `83b8526978fa` and on the merged tree: `src/cert.rs` 3, `src/finding.rs` 6, `src/lib.rs` 2, `src/perms.rs` 2, `src/report.rs` 4, `tests/assess.rs` 1. Correction: this row first listed 5 files, because the first run piped the control through `head -5` and the cut went unnoticed; the search itself was not piped. ADR-0201: `Status: Accepted (owner, 2026-12-09 …)`. PR #17's `ACCEPTANCE.md` contains `NK-MATH` 0 times at `1f51a8a678e1` (grep exit 1) and 24 times at `b1175eac3a64` (added by `dd3fef9`). |
| M17 | Zero-event binomial limits for AMA O-3: Python `decimal` closed form `1 - 0.05^(1/n)` at 50 digits, and an independent exact `Fraction` bisection on `(1-p)^n = 1/20` (80 halvings) | 0 | n = 15: `0.181036272522` by both methods; n = 24: `0.117346156155` by both. The documented one-liner (AMA §11) prints `0.181036272522084679108990388069` and `0.117346156154948763631114537293`. |

### Miri job timeout on the NK-MATH tests (2026-12-10)

On merged head `0b7fcaf` the `Assurance` workflow's `Miri (nokitty-core)` job was cancelled at its 60-minute limit
(every other job green). Cause, measured locally with `cargo +nightly-2026-08-21 miri test -p nokitty-core --locked`
and `MIRIFLAGS="-Zmiri-strict-provenance -Zmiri-disable-isolation"`: the NK-MATH tests added to `nokitty-core`.
`policy_properties` did not finish in over 9 minutes (it evaluates more than 10^8 requests); the full-size
`math_differential` boundary sweep did not finish in 4 minutes 40 seconds. Changes: `policy_properties.rs` is excluded
under Miri (`#![cfg(not(miri))]`; `nokitty-core` is `#![forbid(unsafe_code)]`, so Miri has no undefined behaviour to
find in it; the ordinary test job still runs the full enumeration, 6 tests passed); `math_differential.rs` keeps all 8
tests under Miri with the value sweep thinned to every 1021st value plus 3328, 3329 and 4095, and 2 instead of 60
random rounds (8 passed under Miri in 207.6 s). The full sweeps and their coverage assertions are unchanged outside Miri.
The Miri result on the new head is recorded by CI, not here.

## Preview alignment record (2026-12-10)

Scope: documentation only (`README.md`, `SECURITY.md`, `ROADMAP.md`, `PROJECT_STATUS.md`,
`SECURITY_LIMITATIONS.md` SL-13, `ASSESSMENT.md` §10, `GETTING_STARTED.md`, this file, `CHANGELOG.md`).
No source, test, workflow, manifest or lockfile changed, so no requirement changes status here.

Baseline, read on 2026-12-10:

| Item | Value |
|---|---|
| Base | `main` at `1cc83b5` (merge of pull request #16). The work branch was fast-forwarded to it from `b0d4884`. |
| Default branch | `claude/dreamy-cerf-22mhbs` at `b0d4884` (`gh api repos/Darth-Necro/NoKitty --jq .default_branch`). `git merge-base --is-ancestor b0d4884 origin/main`: exit 0. `git log origin/main..b0d4884`: empty. `git rev-list --count b0d4884..origin/main`: 44. |
| Tags, releases | None (`/tags` and `/releases`: empty lists; `git ls-remote --tags origin`: empty) |
| Branch protection | Not readable: `gh api repos/Darth-Necro/NoKitty/branches/main/protection` returned HTTP 403 "Resource not accessible by integration". `GET /branches` reports `protected: false` for every branch. |
| Private vulnerability reporting | `gh api repos/Darth-Necro/NoKitty/private-vulnerability-reporting`: `{"enabled":false}` |
| Open pull requests | #17, #20, #21 (drafts, base `main`, each branched from `83b8526`); #1 (Dependabot, base `claude/dreamy-cerf-22mhbs`) |

Local verification. Environment: Linux x86-64, 4 cores; `rustc 1.97.0 (2d8144b78 2026-07-07)`,
`cargo 1.97.0 (c980f4866 2026-06-30)`, `cargo-deny 0.22.3`; system OpenSSL 3.0.13 (build-time headers for
rows P1 to P13); OpenSSL 3.5.10 built by `scripts/ci-build-openssl.sh` with the pinned SHA-256
(`verified: SHA-256 and OpenPGP signature (primary key B146647E45A7B33947AB226B2A2C87D161692D40)`) for rows
P14 and P15. Commit tested: `eaac7a1`, the last commit before this record, with a clean work tree. The commit
that adds this record changes `ACCEPTANCE.md` and `CHANGELOG.md` only; P16 was run on it.

| # | Command | Exit | Result |
|---|---|---|---|
| P1 | `bash scripts/verify.sh` | 0 | `verify.sh: all executed steps passed`; 322 passed, 0 failed, 65 ignored (the OpenSSL-runtime tests) |
| P2 | `cargo fmt --all -- --check` | 0 | clean |
| P3 | `cargo check --workspace --all-targets --locked` | 0 | compiled |
| P4 | `cargo clippy --workspace --all-targets --locked -- -D warnings` | 0 | no warnings |
| P5 | `cargo test --workspace --locked` | 0 | 322 passed, 0 failed, 65 ignored |
| P6 | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | 0 | generated |
| P7 | `bash scripts/check-docs.sh` | 0 | `check-docs: all required files present; no broken relative links` |
| P8 | `cargo deny --locked check advisories bans licenses sources` | 0 | `advisories ok, bans ok, licenses ok, sources ok` |
| P9 | `cargo test -p nokitty-assess --locked` | 0 | 11 unit, 1 accuracy and 17 behavioural tests passed |
| P10 | `cargo test -p nokitty-cli --locked --test assess_cli` | 0 | 6 passed: `clean_certificate_exits_zero` (0), `weak_certificate_exits_twenty_and_json_is_selectable` (20), `expired_certificate_is_judged_against_the_supplied_time` (20), `unreadable_target_is_incomplete_not_clean` (21), `usage_errors_exit_two` (2), `help_lists_the_command` |
| P11 | `cargo test -p nokitty-cli --locked --test release_features` | 0 | 3 passed (the default CLI build has no research feature and does not link liboqs) |
| P12 | `bash scripts/check-no-research.sh` | 0 | `ok: no oqs crate in the default graph`; `ok: no research strings in target/release/nokitty` |
| P13 | `cargo tree -p nokitty-cli --locked -e normal --prefix none` | 0 | `libc`, `nokitty`, `nokitty-assess`, `nokitty-cli`, `nokitty-core`, `nokitty-openssl`, `openssl-sys`, `zeroize`; no `oqs` crate |
| P14 | `OPENSSL_DIR=<3.5.10> bash scripts/ci-provider-openssl.sh` | 0 | `check-mandatory-tests: 292 tests passed, 0 ignored`; the four facade examples ran; `ci-provider-openssl.sh: all steps passed` |
| P15 | `OPENSSL_DIR=<3.5.10> bash scripts/verify-install.sh` | 0 | `verify-install.sh: all steps passed` |
| P16 | `bash scripts/verify.sh` on the commit that adds this record | 0 | `verify.sh: all executed steps passed`; 322 passed, 0 failed, 65 ignored |

Observed `nokitty assess` behavior on `1cc83b5` (binary from `cargo build --workspace --locked`), recorded in
`ASSESSMENT.md` §10: exit 0 for `rsa2048-sha256.cert.pem`; 20 for `rsa1024-sha256.cert.pem` (`NKA-KEY-001`);
21 for a missing path, a directory, a symbolic link and a certificate given to `assess pubkey`; 2 for no file,
`--format xml`, `--format=json`, a repeated option, `--` and a missing subcommand. `timeout 5 nokitty assess
cert <fifo>`: exit 124, the process blocked (defect on `main`; a correction is in open pull request #20).

CI, read through the API and not re-run. `1cc83b5` is the tree these documents describe:

| Workflow | Run | Result on `1cc83b5` |
|---|---|---|
| CI (push) | https://github.com/Darth-Necro/NoKitty/actions/runs/48642823159 | success: Verify; Native providers (OpenSSL 4.1.1); Native providers (OpenSSL 3.5.10); Reference model; and the non-blocking macOS arm64, Linux arm64 and liboqs research jobs |
| Supply chain (push) | https://github.com/Darth-Necro/NoKitty/actions/runs/48642823168 | success: cargo-deny, CycloneDX SBOM, reproducible CLI build |
| CodeQL (push) | https://github.com/Darth-Necro/NoKitty/actions/runs/48642823277 | success |
| Scorecard (push) | https://github.com/Darth-Necro/NoKitty/actions/runs/48642823194 | failure: `Only the default branch claude/dreamy-cerf-22mhbs is supported.` (B-1) |
| Assurance (pull_request, `ffae96a`) | https://github.com/Darth-Necro/NoKitty/actions/runs/48637641546 | success; `git diff ffae96a 1cc83b5` is empty, so the tree is the same. Mutation testing was skipped (weekly). |

Separation of what was run where:

- Run locally in this record: everything in P1 to P16, on OpenSSL 3.0.13 (build only) and 3.5.10.
- Verified only by CI on `1cc83b5`: OpenSSL 4.1.1, macOS arm64, Linux arm64, and the liboqs research
  provider (liboqs 0.16.0 with OpenSSL 4.1.1, non-blocking job).
- Not verified here: OpenSSL 4.0.x (no local run and no CI job), liboqs locally, Windows, and CI on this
  branch's head (no run existed when this record was written).

## Clean-clone quickstart record (2026-12-10)

Procedure: `git clone --branch <work branch> /home/user/NoKitty` into an empty directory at `eaac7a1`, then
every command of the quickstart in `docs/development/GETTING_STARTED.md`, as written, with `$HOME/.local`
replaced by an empty scratch directory and the GitHub URL by the local repository. Same environment as above.
The clone had no changed or untracked files afterwards (`git status --porcelain`: empty).

| # | Command | Exit | Result |
|---|---|---|---|
| Q1 | `bash scripts/ci-build-openssl.sh 3.5.10 809c7302…c456ca03 <prefix>` | 0 | SHA-256 and OpenPGP signature verified; `OpenSSL 3.5.10 1 Dec 2026` |
| Q2 | `cargo build --workspace --locked` with `OPENSSL_DIR` and `LD_LIBRARY_PATH` set | 0 | built |
| Q3 | `./target/debug/nokitty --help`, `--version` | 0, 0 | help text; `nokitty 0.1.0` |
| Q4 | `./target/debug/nokitty providers` | 0 | `provider openssl: OpenSSL 3.5.10, class Operational, bound by policy: true` |
| Q5 | `./target/debug/nokitty assess cert --now 1796860800 crates/nokitty-assess/tests/fixtures/rsa2048-sha256.cert.pem` | 0 | `inspection=complete`; one informational finding (`NKA-PQ-001`) |
| Q6 | the same with `rsa1024-sha256.cert.pem` | 20 | `NKA-KEY-001`, `rsa_modulus_bits = 1024` |
| Q7 | `bash scripts/verify-install.sh` | 0 | `verify-install.sh: all steps passed` |
| Q8 | `cargo install --path crates/nokitty-cli --locked --root <dir>`, then `<dir>/bin/nokitty providers` | 0, 0 | installed; same provider line as Q4 |
| Q9 | Installed binary from outside the source tree: `assess pubkey <a certificate fixture>`; `assess cert` | 21, 2 | incomplete inspection; usage error |
| Q10 | Installed binary with `LD_LIBRARY_PATH` unset: `providers` | 9 | `error: cryptographic provider version not accepted: OpenSSL runtime version not accepted` (the loader found the system OpenSSL 3.0.13) |

Not run: the quickstart against OpenSSL 4.0 or 4.1, on any other platform, or with the public GitHub URL
(the commits under test were not pushed yet).

## Interoperability, installed-binary and CLI record (2026-12-10)

Commit tested: `ae6e5ba` (clean work tree), the last commit before this record. Same machine and toolchain as
the two records above. OpenSSL 3.5.10 and 4.1.1 were both built by `scripts/ci-build-openssl.sh` from the
tarballs pinned in `ci.yml` (`verified: SHA-256 and OpenPGP signature` for each).

| # | Command | Exit | Result |
|---|---|---|---|
| R1 | `bash scripts/verify.sh` | 0 | 324 passed, 0 failed, 66 ignored |
| R2 | `cargo fmt --all -- --check`; `cargo check --workspace --all-targets --locked`; `cargo clippy --workspace --all-targets --locked -- -D warnings`; `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`; `bash scripts/check-docs.sh` | 0 each | clean |
| R3 | `cargo test --workspace --locked` | 0 | 324 passed, 0 failed, 66 ignored |
| R4 | `cargo deny --locked check advisories bans licenses sources` | 0 | `advisories ok, bans ok, licenses ok, sources ok` |
| R5 | `OPENSSL_DIR=<3.5.10> bash scripts/ci-provider-openssl.sh` | 0 | `check-mandatory-tests: 295 tests passed, 0 ignored` |
| R6 | `OPENSSL_DIR=<4.1.1> bash scripts/ci-provider-openssl.sh` | 0 | `check-mandatory-tests: 295 tests passed, 0 ignored` |
| R7 | `OPENSSL_DIR=<3.5.10> bash scripts/verify-install.sh`; the same with `<4.1.1>` | 0, 0 | `verify-install.sh: all steps passed` both times |
| R8 | `bash scripts/check-no-research.sh`; `cargo test -p nokitty-cli --locked --test release_features` | 0, 0 | no `oqs` crate in the default graph, no research strings in the release binary; 3 passed |
| R9 | `bash scripts/verify.sh` on the commit that adds this record | 0 | 324 passed, 0 failed, 66 ignored |

### Interoperability inventory

Provider versions exercised: OpenSSL 3.5.10 and 4.1.1 locally (R5, R6) and in CI (run 48642823159 for
`1cc83b5`, before the new test existed). "Result" is the local result on both versions unless a row says
otherwise. liboqs is not part of this table: it is a research provider outside the default build, and its
cross-provider job is separate and non-blocking.

| Algorithm | Operation | Format | Direction | Test | Result |
|---|---|---|---|---|---|
| ML-DSA-65, -87 | Private key to public key | NoKitty seed-only PKCS#8 PEM, SPKI PEM | NoKitty → OpenSSL (`openssl pkey -pubout` reproduces our SPKI byte for byte) | `ml_dsa_65_interop`, `ml_dsa_87_interop` | pass |
| ML-DSA-65, -87 | Sign, verify with context | raw signature, SPKI PEM | NoKitty → OpenSSL (`pkeyutl -verify`); wrong context rejected by OpenSSL | same | pass |
| ML-DSA-65, -87 | Verify | OpenSSL signature, OpenSSL SPKI PEM | OpenSSL → NoKitty; wrong context exits 3 | same | pass |
| ML-DSA-65, -87 | Import private key, sign | OpenSSL seed-only PKCS#8 PEM | OpenSSL → NoKitty → OpenSSL | same | pass |
| ML-DSA-65, -87 | Import private key | OpenSSL `expandedKey` (`priv-only`) and `both` (`seed-priv`, the `genpkey` default) PKCS#8 PEM | OpenSSL → NoKitty, promised refusal: exit 7, no signature file | `openssl_keys_outside_the_seed_only_policy` (new) | pass |
| ML-DSA-65, -87 | Verify a signature over an altered message | raw signature | OpenSSL → NoKitty and NoKitty → OpenSSL | none across tools (same-tool tamper tests: `n4_signature_tamper`, `signatures_round_trip_and_reject_every_mutation`, `verify-install.sh`) | **untested** |
| ML-KEM-768, -1024 | Private key to public key | NoKitty seed-only PKCS#8 PEM, SPKI PEM | NoKitty → OpenSSL | `ml_kem_768_interop`, `ml_kem_1024_interop` | pass |
| ML-KEM-768, -1024 | Encapsulate (NoKitty key), decapsulate | raw ciphertext | NoKitty → OpenSSL (`pkeyutl -decap` with our key) | same | pass |
| ML-KEM-768, -1024 | Decapsulate | OpenSSL ciphertext to our key; OpenSSL seed-only key | OpenSSL → NoKitty | same | pass |
| ML-KEM-768, -1024 | Encapsulate to an OpenSSL-generated public key; OpenSSL decapsulates with its own private key | OpenSSL SPKI PEM, raw ciphertext | OpenSSL → NoKitty → OpenSSL | `openssl_keys_outside_the_seed_only_policy` (new) | pass |
| ML-KEM-768, -1024 | Import private key | OpenSSL `expandedKey` and `both` PKCS#8 PEM | OpenSSL → NoKitty, promised refusal: exit 7, no secret file | same (new) | pass |
| ML-KEM-512/768/1024, ML-DSA-44/65/87 | Key encodings at the provider API | seed-only PKCS#8 DER, SPKI DER | OpenSSL → NoKitty (byte equality with OpenSSL's output) and NoKitty → OpenSSL (accepted by `openssl pkey`) | `openssl_seed_only_pkcs8_and_spki_match_nokitty_encoding`, `nokitty_encodings_are_accepted_by_openssl` | pass |
| ML-KEM-512, ML-DSA-44 | Any CLI operation | any | either | none: the default policy does not allow them through the CLI | **untested** (not offered) |
| ML-KEM, ML-DSA | Encrypted PKCS#8, raw keys | PEM `ENCRYPTED PRIVATE KEY`, raw | OpenSSL → NoKitty refusal | none across tools (`malformed_der_and_pem_are_rejected_without_reaching_a_key` uses synthetic input) | **untested** |
| SHA-2, SHA-3, SHAKE | `nokitty hash` against `openssl dgst` | hex digest | either | none across tools; known answers only (`digest_known_answers_one_shot_and_streaming`, `verify-install.sh` SHA-256 of `abc`) | **untested** |
| HKDF, AES-256-GCM | any | library only; the CLI has no command | either | none across tools; known answers only | **untested** (no CLI surface) |

Known-answer and negative coverage that the table rests on (each vector file has a provenance manifest with
source URL and SHA-256, checked by `scripts/check-vector-provenance.sh` in R1):

| Source | Files in `crates/nokitty/tests/vectors/` | Tests |
|---|---|---|
| NIST ACVP-Server (`c719d09`): ML-KEM keyGen and encapDecap, ML-DSA keyGen and sigVer; 512/768/1024 and 44/65/87 | `acvp_mlkem_keygen`, `acvp_mlkem_encap`, `acvp_mlkem_ekcheck`, `acvp_mldsa_keygen`, `acvp_mldsa_sigver_pure` | `acvp_*` in `acvp.rs`, `acvp_runtime.rs`, `kat_internal.rs`; `ml_kem_acvp_keygen_from_seed`, `ml_dsa_acvp_keygen_and_roundtrip` |
| post-quantum-cryptography/KAT (`f238e34`), independent of NIST's generator | `pqkat_mlkem`, `pqkat_mldsa_pure` | `independent_mlkem_kat_decapsulation_and_implicit_rejection_from_seeds`, `independent_mldsa_kat_seed_import_and_verification`, `mldsa_kat_signatures_*` |
| OpenSSL test data (`938b2b4`) and C2SP Wycheproof (`c0cfeee`) | `digests`, `hkdf`, `aes256gcm`, `wycheproof_aes256gcm` | `digest_known_answers_one_shot_and_streaming`, `hkdf_known_answers_at_the_provider_contract`, `gcm_known_answers_open_and_tamper`, `wycheproof_aes256gcm_open_accepts_valid_and_rejects_invalid` |
| Negative suite (no external vectors) | none | `n1_*` to `n15_*` in `negative.rs`; `ml_kem_negative_suite`, `ml_dsa_negative_suite`; `openssl_e2e.rs` |

Key-format fixtures: none are stored for ML-KEM or ML-DSA. Interoperability keys are generated at run time
by the tool under test; the only stored key material is the public certificate and public-key fixtures of
`nokitty-assess`. The published seed-only example keys are embedded in `nokitty-core/src/key_formats.rs`
tests.

### Installed binary in a clean prefix

`cargo install --path crates/nokitty-cli --locked --root <empty prefix>` from a fresh clone at `ae6e5ba`,
with `OPENSSL_DIR` and `LD_LIBRARY_PATH` naming the OpenSSL 3.5.10 prefix; every command below was run with
the working directory outside the source tree.

| Item | Value |
|---|---|
| Binary SHA-256 | `a49c291ac2c42b524aac70739d2c1340adc9a083f5aba67eca0b2db375e45da3` |
| Source commit | `ae6e5ba9cbed7939d2e4d3fb6703199032fe58c3e12be9bd0a2935589464602b` |
| Environment | Linux x86-64, `rustc 1.97.0 (2d8144b78 2026-07-07)`, `cargo 1.97.0`, gcc 13.3.0, OpenSSL 3.5.10 at run time (`ldd`: `libcrypto.so.3` from the prefix) |
| `--version`; `providers` | 0; 0, `provider openssl: OpenSSL 3.5.10, class Operational, bound by policy: true` |
| `assess cert` on `rsa2048-sha256.cert.pem`; on `rsa1024-sha256.cert.pem` with `--format json`; `assess pubkey` on a certificate; `assess` alone | 0; 20; 21; 2 |
| `hash --alg sha-256` of `abc` | 0, `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` |
| `sign keygen`, `create`, `verify` (ML-DSA-65); `verify` with another context | 0, 0, 0; 3 |
| `kem keygen`, `encapsulate`, `decapsulate` (ML-KEM-768); `cmp` of the two secrets | 0, 0, 0; identical |
| liboqs in the default install | absent: `ldd <binary> \| grep -i oqs` and `strings -a <binary> \| grep -Ei 'liboqs\|OQS_KEM\|OQS_SIG\|nokitty.oqs'` both matched nothing (exit 1) |

The first-result commands at the top of `README.md` were run in the same fresh clone with no `OPENSSL_DIR`
(system OpenSSL 3.0.13): `cargo build --locked -p nokitty-cli` exit 0; the `assess` command exit 20 with the
output shown there.

### Release build twice

`cargo build --release --locked -p nokitty-cli` in two fresh clones at `ae6e5ba` in different directories,
same toolchain, `OPENSSL_DIR=<3.5.10>`: both `target/release/nokitty` have SHA-256
`a49c291ac2c42b524aac70739d2c1340adc9a083f5aba67eca0b2db375e45da3`, the same as the installed binary above.
This is one machine and one toolchain; it is not a claim about other build environments.

### CLI review

| Aspect | Observation | Disposition |
|---|---|---|
| Exit statuses | `assess`: 0, 20, 21, 2 distinguish success, findings, incomplete inspection and usage error (`assess_cli.rs`, and the installed-binary rows above). Other commands follow `ErrorKind::exit_code` (`exit_codes.rs`). | No change |
| Streams | Reports and results on standard output; errors on standard error with empty standard output. | No change |
| Non-interactive use | No command prompts or reads a terminal; `hash` reads standard input only when no file is named. | No change |
| Machine-readable output | `assess --format json` (schema version 1). `providers`, `registry`, `policy show` and `hash` are text only. | Gap recorded, not changed: a new output format is a feature |
| Help | One level: `--help` lists every command. `nokitty <command> --help` is a usage error (exit 2). | Gap recorded, not changed |
| Help order | `assess` was listed between `kem encapsulate` and `kem decapsulate`. | Fixed in `37d13b5`; `help_lists_each_command_group_contiguously` |
| Missing or unknown subcommand | `nokitty sign` answered `unexpected argument "sign"`. | Fixed in `37d13b5` (exit status unchanged); `a_missing_or_unknown_subcommand_is_named_in_the_usage_error` |
| Non-UTF-8 arguments, FIFO inputs, control characters in report text | Defects on `main`. | Not changed here: corrected by pull request #20, merged to `main` on 2026-12-10 |
