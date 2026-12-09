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

## Defensive engineering directive (NK-DEF)

From the owner's defensive-engineering directive. Status is tracked in [ACCEPTANCE.md](ACCEPTANCE.md). Design:
[docs/development/ASSESSMENT.md](docs/development/ASSESSMENT.md), plan:
[docs/development/DEFENSIVE_PLAN.md](docs/development/DEFENSIVE_PLAN.md).

| ID | Requirement |
|---|---|
| NK-DEF-001 | Existing defensive functionality and missing capabilities are independently identified. |
| NK-DEF-002 | Defensive and open-source project identity is consistent across public documentation. |
| NK-DEF-003 | A prioritized public-benefit engineering plan exists and is technically justified. |
| NK-DEF-004 | A local, read-only cryptographic assessment capability is implemented and verified. |
| NK-DEF-005 | Assessment findings carry stable identifiers, evidence, confidence, explanations and remediation. |
| NK-DEF-006 | Assessment inputs are bounded, validated and covered by negative tests. |
| NK-DEF-007 | Privacy-sensitive information is excluded from default reports. |
| NK-DEF-008 | Post-quantum readiness methodology is standards-based and reproducible. |
| NK-DEF-009 | Authorized post-quantum assessment functionality is executable and tested. |
| NK-DEF-010 | Standardized cryptographic inventory (CBOM) architecture is evaluated and implemented when authorized. |
| NK-DEF-011 | Applicable defensive policy-enforcement properties are verified. |
| NK-DEF-012 | Practical authenticity and integrity verification workflows are tested. |
| NK-DEF-013 | Key lifecycle requirements are reconciled with the existing implementation. |
| NK-DEF-014 | Authorized migration and recovery architecture is specified without unapproved protocols. |
| NK-DEF-015 | Mathematical assurance work is integrated with existing research infrastructure. |
| NK-DEF-016 | Research functionality is isolated from normal production builds. |
| NK-DEF-017 | Assessment accuracy is evaluated against representative synthetic datasets. |
| NK-DEF-018 | Assessment privacy requirements are executable or independently verifiable. |
| NK-DEF-019 | Public-facing findings and errors are understandable and actionable. |
| NK-DEF-020 | Applicable accessibility requirements are established and tested. |
| NK-DEF-021 | An English and Spanish documentation strategy is established. |
| NK-DEF-022 | Technical examples are reproducible. |
| NK-DEF-023 | Responsible vulnerability reporting is operational, or an explicit owner blocker is recorded. |
| NK-DEF-024 | Public research and engineering evidence is reproducible. |
| NK-DEF-025 | CI integration complies with the zero-cost infrastructure target. |
| NK-DEF-026 | No unauthorized paid infrastructure has been introduced. |
| NK-DEF-027 | Security claims accurately reflect verification evidence. |
| NK-DEF-028 | Existing assurance and mathematical requirements are not weakened or abandoned. |
| NK-DEF-029 | Independent technical review is completed for the selected implementation scope. |
| NK-DEF-030 | A demonstrably useful defensive capability can be evaluated without entrusting confidential information to experimental cryptography. |

## Longevity programme (NK-LONG)

From the owner's NK-LONGEVITY directive (Part 28). Status is tracked in [ACCEPTANCE.md](ACCEPTANCE.md). Classification, mapping to the existing
requirement families and work packages: [docs/roadmap/NK-LONG_TRACEABILITY.md](docs/roadmap/NK-LONG_TRACEABILITY.md). None of these is a
v0.1 release criterion ([specifications/RELEASE_V0_1.md](specifications/RELEASE_V0_1.md)).

| ID | Requirement |
|---|---|
| NK-LONG-001 | Applicable research activities contain reproducible methods, assumptions, results, and limitations. |
| NK-LONG-002 | Scientific and technical references are accurate, authoritative, and traceable. |
| NK-LONG-003 | Selected mathematical and engineering findings can be independently reproduced. |
| NK-LONG-004 | Applicable standardized cryptographic operations have justified independent interoperability evidence. |
| NK-LONG-005 | Compatibility results identify implementations, versions, parameters, formats, and limitations. |
| NK-LONG-006 | Applicable long-term integrity, confidentiality, migration, and format-preservation requirements are established. |
| NK-LONG-007 | Authorized archival integrity models or verification utilities are implemented and tested. |
| NK-LONG-008 | An appropriately scoped, authoritative, versioned cryptographic knowledge model is established. |
| NK-LONG-009 | Knowledge records are validated and traceable to authoritative sources. |
| NK-LONG-010 | Applicable user ownership, privacy, portability, and technological independence requirements are implemented or verified. |
| NK-LONG-011 | Applicable core functionality operates without mandatory external services. |
| NK-LONG-012 | Selected justified computer science techniques strengthen implementation assurance. |
| NK-LONG-013 | Security-sensitive subsystems have accurate models of trust boundaries, data movement, and state transitions. |
| NK-LONG-014 | Selected security claims are supported by explicit arguments, evidence, assumptions, and limitations. |
| NK-LONG-015 | Applicable security claims can be traced to implementation and verification evidence. |
| NK-LONG-016 | Selected recovery models account for shared dependencies and authorized recovery constraints. |
| NK-LONG-017 | Applicable user-facing interfaces have verified non-destructive defaults and understandable failure behavior. |
| NK-LONG-018 | Selected defensive workflows are evaluated for correct interpretation and misuse resistance. |
| NK-LONG-019 | Applicable accessibility requirements are implemented or explicitly scoped. |
| NK-LONG-020 | Security-critical English and Spanish terminology is consistently managed where applicable. |
| NK-LONG-021 | Essential build, testing, maintenance, and governance knowledge is documented and reproducible. |
| NK-LONG-022 | Normal operational functionality does not depend on a particular commercial AI provider. |
| NK-LONG-023 | Applicable dependency and technology retirement procedures are defined. |
| NK-LONG-024 | AI-assisted development and review limitations are accurately communicated. |
| NK-LONG-025 | Qualified external contributors can inspect and reproduce selected research artifacts. |
| NK-LONG-026 | Applicable upstream contributions follow authorization, licensing, and disclosure requirements. |
| NK-LONG-027 | No unauthorized paid infrastructure has been introduced. |
| NK-LONG-028 | Previous engineering, mathematical, defensive, and release requirements remain intact. |
| NK-LONG-029 | Required independent technical review is completed or explicitly identified as outstanding. |
| NK-LONG-030 | Implemented capabilities provide measurable public defensive benefit and sustainable maintenance characteristics. |
