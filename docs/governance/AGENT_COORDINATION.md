# Agent Coordination

Status: effective at M0. Last reviewed 2026-12-04. Owner: Grey Hat Cartel LLC.

## Authority matrix

| Engineering area | Primary agent |
|---|---|
| Repository infrastructure | Agent 01 (Haiku) |
| GitHub Actions | Agent 01 (Haiku) |
| Development tooling | Agent 01 (Haiku) |
| Foundational documentation | Agent 01 (Haiku) |
| Dependency auditing | Agent 01 (Haiku) |
| License verification | Agent 01 (Haiku) |
| Verification infrastructure | Agent 01 (Haiku) |
| Functional cryptographic implementation | Agent 02 (Sonnet) |
| Provider implementation | Agent 02 (Sonnet) |
| Functional CLI development | Agent 02 (Sonnet) |
| Cryptographic architecture | Agent 03 (Opus) |
| Cryptographic threat model | Agent 03 (Opus) |
| Security invariants | Agent 03 (Opus) |
| Cryptographic constructions | Agent 03 (Opus) |
| Data and key formats | Agent 03 (Opus) |
| Cryptographic research | Agent 03 (Opus) |
| Final release authorization | Project owner |

## Rules

1. Agents must inspect existing work before modification.
2. Agents must operate within assigned engineering boundaries.
3. Shared interfaces require coordination before change. Coordination is recorded in an issue, an
   ADR, or the pull request description.
4. Agents must not overwrite another agent's changes.
5. Agents must not silently reinterpret approved requirements.
6. Agents communicate through repository documents, issues, commits, or pull requests.
7. Agents distinguish facts, assumptions, and proposals.
8. Agents must not declare another agent's implementation complete without supporting evidence.
9. Agents must not expand release scope without authorization.
10. Agents must not repeatedly audit completed work without evidence of regression or defect.
11. Agents must preserve valid existing functionality.
12. Agents document external blockers precisely.

Independent work proceeds without waiting on other agents. No artificial dependency is created.

## Handoffs at M0

| From | To | Handoff | Location |
|---|---|---|---|
| Agent 01 | Agent 02 | Build, test, and CI environment; CLI baseline; coding conventions | `docs/development/GETTING_STARTED.md`, `docs/decisions/` |
| Agent 01 | Agent 03 | Provider readiness facts with sources; unresolved provider questions | `docs/development/PROVIDER_READINESS.md` |
| Agent 01 | Owner | Foundation report, blockers, open items | Final report in the M0 pull request; `PROJECT_STATUS.md` |
| Agent 03 | Agent 01, Agent 02 | Approved contracts (none exist at M0) | Future ADRs marked `Accepted` |

## Open decisions awaiting Agent 03

These are listed in `PROJECT_STATUS.md` and `docs/decisions/`. None has been decided by Agent 01.

1. Whether OpenSSL is linked through a Rust binding, a thin owned FFI layer, or another mechanism.
2. The provider trait or interface shape, including error types and secret-handling rules.
3. The role, if any, of liboqs in any runtime build, versus research-only use.
4. Key serialization, envelope, and signature formats.
5. Minimum acceptable algorithm set and deprecation policy.
6. The cryptographic threat model and security invariants.
7. Whether any `unsafe` code is permitted in a cryptographic crate, and under what review.

## Escalation

An agent that cannot proceed records the blocker in `PROJECT_STATUS.md` under "Known blockers", names
the owner of the decision, and proceeds with independent work.

## Integration baseline (PROMPT CODE 004, 2026-12-04)

- **Authoritative integration branch:** `main`. It holds the README-only base (`27bc49a`) and the foundation (merge of PR #2 at `829f36d`, 2026-12-04).
  Until the owner changes the default branch, the repository default remains the session branch `claude/dreamy-cerf-22mhbs`.
  Target `main` explicitly in every pull request.
- **Current foundation commit:** `829f36d` on `main` (merge of PR #2; PR #2 head was `47b9b81`). CI green on `829f36d`.
- **Toolchain:** `rust-toolchain.toml` pins 1.97.0. Use the pinned toolchain; do not change the pin without an ADR.
- **Verification before any PR:** `bash scripts/verify.sh`. It runs formatting, check, Clippy with warnings denied, tests,
  rustdoc, the CLI smoke tests, the documentation checker, and `cargo deny`.
- **Shared files (single owner, change by pull request only):** `Cargo.toml` (workspace lints and members),
  `Cargo.lock`, `deny.toml`, `rust-toolchain.toml`, `.github/workflows/*`, `ACCEPTANCE.md`, `PROJECT_STATUS.md`.
  Agent 01 owns these. Other agents request changes through a pull request that names the file and the reason.
- **Adding a workspace member:** a pull request that adds the crate to `members` must include the crate's
  requirement ID, tests, and an entry in `docs/architecture/SUBSYSTEMS.md`. No placeholder crates.
- **Adding a dependency:** the pull request must state the crate, version, license, and reason, and must pass
  `cargo deny`. A license outside the allow-list requires an ADR and an entry in `docs/legal/LICENSING.md`.
- **Native provider dependencies (Sonnet):** proposed through an ADR that names the provider, the build requirements,
  and the license obligations. Not added to the workspace until the ADR is accepted. The provider crate must not be
  a mandatory dependency of `nokitty-cli` at M0.
- **Architecture specifications (Opus):** submitted as ADRs or documents under `docs/architecture/`. Accepted
  specifications become binding contracts. Implementation pull requests must cite the contract they satisfy.
- **CI changes:** requested through a pull request that Agent 01 reviews. Permission and trigger changes require owner
  approval.
- **Dependabot:** update pull requests are reviewed like any other change. Do not auto-merge.
