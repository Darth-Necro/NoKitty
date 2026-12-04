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
