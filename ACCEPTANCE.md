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
| NK-LONG-010 | Applicable user ownership, privacy, portability, and technological independence requirements are implemented or verified | `cargo test -p nokitty-cli --locked --test sovereignty --test plain_output -- --include-ignored` (30 tests, 0 ignored), `bash scripts/verify-offline.sh` (6 phases), `bash scripts/mutation-sovereignty.sh` (16 mutants, 0 missed) and `python3 -B -I scripts/mutation-sovereignty-scanner.py` (16 scanner mutants, 16 killed), on a fresh clone of one revision; Linux x86-64, exercised workflow, one host | `docs/development/evidence/offline-verification-openssl-3.5.10.txt`, `docs/security/DIGITAL_SOVEREIGNTY.md`, `crates/nokitty-cli/tests/sovereignty.rs`, AC-003, AC-004 | VERIFIED_LOCAL | Agent 01 area |
| NK-LONG-011 | Applicable core functionality operates without mandatory external services | Phase 1 (0 network-class system calls in 26 steps), phase 3 (26 steps identical in an empty network namespace) and phase 5 (cold offline build) of `bash scripts/verify-offline.sh`; same limits as NK-LONG-010 | `docs/development/evidence/offline-verification-openssl-3.5.10.txt`, `scripts/verify-offline.sh`, AC-003 | VERIFIED_LOCAL | Agent 01 area |
| NK-LONG-012 | Selected justified computer science techniques strengthen implementation assurance | Not started; the mathematical-assurance work is on open pull request 17 (NK-MATH) and on open pull request 16, which contains the merged pull request 19 (NK-AMATH-002, -003, -013), and is not integrated | `docs/roadmap/NK-LONG_TRACEABILITY.md` | NOT_STARTED | Agent 01 area |
| NK-LONG-013 | Security-sensitive subsystems have accurate models of trust boundaries, data movement, and state transitions | Executable architectural constraints exist (reviewed dependency universe, unsafe code confined to the FFI module, native-symbol allow-list); no new model of trust boundaries or state transitions was written, and the models belong to Agent 03 | `crates/nokitty-cli/tests/sovereignty.rs`, `docs/security/DIGITAL_SOVEREIGNTY.md` | IN_PROGRESS | Agent 03 |
| NK-LONG-014 | Selected security claims are supported by explicit arguments, evidence, assumptions, and limitations | `bash scripts/check-evidence.sh` on a fresh clone: 51 unit tests, rule controls (each of the validator's 49 rules removed in turn must fail a test), the validator over six cases (five SUPPORTED, AC-006 INCOMPLETE because fuzzing is not run), and a stale-reference negative control; the same rule check against the validator as first committed reports 27 of 48 rules guarded and fails, which is the recorded finding; independent review of every case is outstanding (NK-LONG-029) | `docs/development/evidence/assurance-validator-run.txt`, `docs/assurance/README.md`, `tools/check_evidence.py`, `tools/check_rule_controls.py`, AC-001, AC-002, AC-003, AC-004, AC-005, AC-006 | VERIFIED_LOCAL | Agent 01 area |
| NK-LONG-015 | Applicable security claims can be traced to implementation and verification evidence | Stale or missing references fail the local check (`scripts/verify.sh` runs it; no workflow does); six cases (five SUPPORTED, one INCOMPLETE) address 8 of the 13 candidate claims listed in the assignment text (not stored in the repository, so the count is the author's reading); 5 candidates not started; every case has independent review outstanding | `docs/assurance/README.md`, `tools/check_evidence.py` | IN_PROGRESS | Agent 01 area |
| NK-LONG-016 | Selected recovery models account for shared dependencies and authorized recovery constraints | `bash research/recovery-model/tools/reproduce.sh`: 51 tests, 3000-model differential against an exhaustive oracle, five scenarios with exact rational results (one recomputes the figure that pull request 19, now merged into the branch of open pull request 16, reports for NK-AMATH-009), independent Python cross-check; advisory and read-only, no recovery protocol. Verified part: shared dependencies (beta-factor common cause, named shared events, minimal cut sets) and the threshold quorum of NK-REC-001 as a k-of-n gate. Not covered: recovery constraints other than a threshold (the model is availability-only, assumption A6, and describes only arrangements the owner is authorized to operate, assumption A7); the model's own README says "partly" | `docs/development/evidence/recovery-model-reproduction.txt`, `research/recovery-model/README.md` | IN_PROGRESS | Agent 01 area |
| NK-LONG-017 | Applicable user-facing interfaces have verified non-destructive defaults and understandable failure behavior | Verified for `nokitty assess` (inspection never modifies inputs, key files are never opened) and key-file creation (exclusive, mode 0600) by tests and runtime traces; exit statuses and plain-text errors checked; other commands not reviewed; no usability evaluation | `docs/development/evidence/offline-verification-openssl-3.5.10.txt`, `crates/nokitty-cli/tests/plain_output.rs` | IN_PROGRESS | Agent 01 area |
| NK-LONG-018 | Selected defensive workflows are evaluated for correct interpretation and misuse resistance | Blocked: needs voluntary human participants and the owner's authorization; no participants were simulated or claimed | `docs/roadmap/NK-LONG_TRACEABILITY.md` | BLOCKED_EXTERNAL | Owner |
| NK-LONG-019 | Applicable accessibility requirements are implemented or explicitly scoped | Plain-text, colour-independent, escape-safe output verified by `plain_output.rs`; screen-reader behaviour, localization and conformance to an accessibility standard are not assessed and no certification is claimed | `crates/nokitty-cli/tests/plain_output.rs`, `docs/security/DIGITAL_SOVEREIGNTY.md` | IN_PROGRESS | Agent 01 area |
| NK-LONG-020 | Security-critical English and Spanish terminology is consistently managed where applicable | Not started; deferred until the contracts stabilize | `docs/roadmap/NK-LONG_TRACEABILITY.md` | NOT_STARTED | Agent 01 area |
| NK-LONG-021 | Essential build, testing, maintenance, and governance knowledge is documented and reproducible | Reproduction commands are written for the sovereignty checks, the assurance validator and the recovery model; the maintainer handbook and continuity procedures are not started (they follow the process documents of open pull request 16) | `docs/security/DIGITAL_SOVEREIGNTY.md`, `docs/assurance/README.md`, `research/recovery-model/README.md` | IN_PROGRESS | Agent 01 area |
| NK-LONG-022 | Normal operational functionality does not depend on a particular commercial AI provider | No AI-service or network crate in any of the five lock files (walk of the whole repository, with mutants M9 and M16); zero network-class system calls in the workflow; same limits as NK-LONG-010 | `docs/development/evidence/offline-verification-openssl-3.5.10.txt`, `crates/nokitty-cli/tests/sovereignty.rs`, AC-003, AC-004 | VERIFIED_LOCAL | Agent 01 area |
| NK-LONG-023 | Applicable dependency and technology retirement procedures are defined | Not started; follows a stable dependency inventory | `docs/roadmap/NK-LONG_TRACEABILITY.md` | NOT_STARTED | Agent 01 area |
| NK-LONG-024 | AI-assisted development and review limitations are accurately communicated | Policy drafted and ADR-0301 proposed; not accepted by the owner; no executable verification exists for a policy | `docs/security/AI_CONTRIBUTION_POLICY.md`, `docs/decisions/ADR-0301-longevity-programme-governance.md` | IMPLEMENTED | Agent 01 area |
| NK-LONG-025 | Qualified external contributors can inspect and reproduce selected research artifacts | Reproduction instructions and scripts exist for the recovery model; no external contributor has reproduced anything | `research/recovery-model/tools/reproduce.sh`, `research/recovery-model/README.md` | IN_PROGRESS | Agent 01 area |
| NK-LONG-026 | Applicable upstream contributions follow authorization, licensing, and disclosure requirements | Blocked: contact with upstream projects and any publication is the owner's decision; nothing was sent or published | `docs/roadmap/NK-LONG_TRACEABILITY.md` | BLOCKED_EXTERNAL | Owner |
| NK-LONG-027 | No unauthorized paid infrastructure has been introduced | Change-set checks 1, 2 and 4 on a fresh clone: no file deleted; no workflow, root manifest, toolchain or deny policy changed; every `Cargo.toml` and `Cargo.lock` that exists at the base is byte-identical; one new standalone manifest and lock (`research/recovery-model`, no dependency, no registry package) is added; full `bash scripts/verify.sh` passes. Scope is the repository: spending outside it (accounts, hosting, compute) cannot be observed from it and is not claimed | `docs/development/evidence/longevity-change-set-checks.txt`, `docs/development/evidence/local-verification-run.txt` | VERIFIED_LOCAL | Agent 01 area |
| NK-LONG-028 | Previous engineering, mathematical, defensive, and release requirements remain intact | Change-set checks 1, 3, 5 and 6 on a fresh clone: no file deleted; all 76 REQUIREMENTS.md and 147 ACCEPTANCE.md table lines of the base (the lines that begin with a vertical bar, header and separator lines included) and every heading present verbatim with no deleted line; all 1342 function names of the base's Rust and Python files still defined; the code that produced the earlier records unchanged; full `bash scripts/verify.sh` exits 0 with nothing skipped. The match is textual and does not show that the meaning of any requirement is unchanged. One product source file changed relative to main: `crates/nokitty-assess/src/report.rs` (escaping of hostile file names and PEM labels; byte-identical to the version in open pull request 20, which fixes the same defect) | `docs/development/evidence/longevity-change-set-checks.txt`, `docs/development/evidence/local-verification-run.txt`, `crates/nokitty-assess/src/report.rs` | VERIFIED_LOCAL | Agent 01 area |
| NK-LONG-029 | Required independent technical review is completed or explicitly identified as outstanding | Outstanding review is identified in every case and document (`review_status` is validator-enforced), and a reviewer name matching a fixed list of AI names is refused (a name pattern, which other names pass); completion needs a human reviewer chosen by the owner | `docs/assurance/README.md`, `docs/security/AI_CONTRIBUTION_POLICY.md` | BLOCKED_EXTERNAL | Owner |
| NK-LONG-030 | Implemented capabilities provide measurable public defensive benefit and sustainable maintenance characteristics | Capabilities and their limits are recorded; no adoption, defect-yield or benefit measurement exists, and none can be taken from a single session | `docs/roadmap/NK-LONG_TRACEABILITY.md` | IN_PROGRESS | Agent 01 area |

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
