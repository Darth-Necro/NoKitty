# Requirements Registry

Identifiers are stable. Status is tracked in [ACCEPTANCE.md](ACCEPTANCE.md), not here.

Milestone M0 (Foundation) is the only milestone with approved requirements. Future cryptographic
areas are listed in the last section as **proposed**. They are not approved, implemented, or verified.

## M0 — Foundation (approved)

| ID | Requirement |
|---|---|
| NK-FND-001 | A functional Rust Cargo workspace with a committed, locked dependency graph (`Cargo.lock`). |
| NK-FND-002 | A functional initial CLI, `nokitty`, supporting `--help` and `--version`, that performs no cryptographic operation. |
| NK-FND-003 | A controlled Rust toolchain: pinned in `rust-toolchain.toml`, edition and minimum tested version declared. |
| NK-FND-004 | Automated formatting verification (`cargo fmt --check`) in CI and locally. |
| NK-FND-005 | Automated static analysis (`cargo clippy`, warnings denied) in CI and locally. |
| NK-FND-006 | Automated test execution (unit and integration tests) in CI and locally. |
| NK-FND-007 | Dependency vulnerability auditing via cargo-deny advisories, configured and executed in CI. |
| NK-FND-008 | Dependency license verification via cargo-deny licenses policy, configured and executed in CI. |
| NK-FND-009 | Development environment documentation sufficient for a new contributor to build and test. |
| NK-FND-010 | Open-source licensing preparation: unmodified Apache-2.0 `LICENSE`, `NOTICE`, licensing analysis. |
| NK-FND-011 | Third-party attribution framework (`THIRD_PARTY_LICENSES.md`) with rules for recording new components. |
| NK-FND-012 | Agent coordination framework: authority matrix, rules, and handoff documents. |
| NK-FND-013 | Security disclosure documentation: policy, limitations, and an explicit open item for the reporting channel. |
| NK-FND-014 | Accurate project maturity declarations across README, CLI output, and governance. |
| NK-FND-015 | GitHub pull request workflow: PR template, contribution rules, and review requirements. |
| NK-FND-016 | Project status tracking: `PROJECT_STATUS.md` and `ACCEPTANCE.md`. |
| NK-FND-017 | Upstream provider readiness documentation for OpenSSL and Open Quantum Safe (liboqs), with sources. |
| NK-FND-018 | Original branding requirements, without protected third-party assets. |
| NK-FND-019 | Initial SBOM capability (CycloneDX, generated in CI), or a documented tooling blocker. |
| NK-FND-020 | Verified repository integration: identity confirmed, branch and PR state recorded. |

### Supporting requirements (M0, not separately numbered in the assignment)

These are recorded so that the M0 requirements above have an explicit testable basis.

| ID | Requirement |
|---|---|
| NK-FND-021 | Lint policy denies `unsafe` code and undocumented `unsafe` blocks, and denies panic-prone patterns in application code. |
| NK-FND-022 | Documentation link and required-file check (`scripts/check-docs.sh`) runs in CI. |
| NK-FND-023 | Architecture decision records exist for each M0 engineering decision. |

## Proposed (not approved, not implemented)

These are proposed engineering areas from the project roadmap. They are not requirements for M0 and
have no approved architectural contract.

| Proposed ID | Area | Owner of decision |
|---|---|---|
| NK-PRO-001 | Cryptographic threat model | Agent 03 |
| NK-PRO-002 | Provider contracts (OpenSSL, liboqs) | Agent 03, then Agent 02 |
| NK-PRO-003 | Security invariants and downgrade resistance | Agent 03 |
| NK-PRO-004 | Algorithm requirements and selection policy | Agent 03 |
| NK-PRO-005 | Key lifecycle interfaces | Agent 03 |
| NK-PRO-006 | Authenticated encrypted envelope format | Agent 03 |
| NK-PRO-007 | Signature operations | Agent 03 |
| NK-PRO-008 | Deterministic policy enforcement | Agent 03 |
| NK-PRO-009 | Cryptographic agility and controlled selection | Agent 03 |
| NK-PRO-010 | Dependency discovery | Agent 02 after contract approval |
| NK-PRO-011 | Cryptographic inventory (CBOM) generation | Agent 03 |
| NK-PRO-012 | Migration operations | Agent 03 |
| NK-PRO-013 | Trust recovery | Agent 03 |
| NK-PRO-014 | Research laboratory isolation | Agent 03 |
| NK-PRO-015 | Independent release verification | Project owner |
