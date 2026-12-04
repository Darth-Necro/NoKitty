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
