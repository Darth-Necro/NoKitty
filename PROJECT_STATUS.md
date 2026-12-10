# Project Status

Current state of `main` as of 2026-12-06. Per-requirement evidence is in [ACCEPTANCE.md](ACCEPTANCE.md).
The PR-by-PR reconciliation history through 2026-12-05 is archived in
[docs/process/STATUS_LEDGER_2026-12-05.md](docs/process/STATUS_LEDGER_2026-12-05.md).

## Release state

| Item | State |
|---|---|
| Maturity | M-0, Experimental development ([SECURITY_CLAIMS.md](docs/security/SECURITY_CLAIMS.md)) |
| Target | v0.1, scope frozen in [specifications/RELEASE_V0_1.md](specifications/RELEASE_V0_1.md) (criteria S1 to S17) |
| v0.1 criteria met | None. Each criterion's status is in [ACCEPTANCE.md](ACCEPTANCE.md), section "v0.1 acceptance reconciliation". |
| Published releases | None |
| Architecture decisions | ADR-0001 to ADR-0006 and ADR-0101 to ADR-0111 accepted by the owner, 2026-12-04 ([index](docs/decisions/README.md)) |

## What is on `main`

- `nokitty-core`, `nokitty`, `nokitty-openssl` and `nokitty-cli` are implemented and experimental
  ([SUBSYSTEMS.md](docs/architecture/SUBSYSTEMS.md)).
- CI covers format, lint, docs, the unit and integration tests, and the native OpenSSL 4.1.1 and
  3.5.10 jobs that run all provider-dependent tests. It also covers dependency policy, SBOM
  generation, and a non-blocking liboqs research job.

## Known blockers

| ID | Blocker | Type | Action |
|---|---|---|---|
| B-1 | The GitHub default branch is `claude/dreamy-cerf-22mhbs`, not `main`. | Owner action | Settings → General → Default branch → `main`. API (admin): `gh api -X PATCH repos/Darth-Necro/NoKitty -f default_branch=main` |
| B-2 | Private vulnerability reporting is disabled. | Owner action | Settings → Code security → Private vulnerability reporting → Enable. API (admin): `gh api -X PUT repos/Darth-Necro/NoKitty/private-vulnerability-reporting` |
| B-3 | The OpenSSL release-support policy pages could not be reached from the agent environment. | Environment | Verify from a machine with unrestricted access |
| B-4 | No trademark or export-control review has been done. | Legal | Counsel review |
| B-5 | CI runs on Linux x86-64 only. A macOS job runs as non-blocking (see `.github/workflows/ci.yml`). Windows is not covered. | Scope | Promote macOS to blocking once it is consistently green |
| B-6 | The repository description and topics are not set. | Owner action | Values are in the archived ledger, section "Owner actions" |
| B-7 | `main` has no branch protection that this agent can see. | Owner action | Require the `Verify` and native-provider checks on `main` |
| B-8 | The Lean 4 toolchain could not be installed in the NK-AMATH session: its download was refused by the session's permission policy. C1 to C3 (`docs/assurance/ADVANCED_MATH_ASSURANCE.md` §5.1) have written proofs and bounded checks only. | Environment | Run NK-MATH's Lean project locally, or allow the download, then formalize C1's integer form (OA-4) |
| B-9 | `doc.rust-lang.org` and `eel.is` did not resolve from the agent environment, so the memory-model citations behind A10 remain K (model knowledge). | Environment | Verify `ADVANCED_MATH_ASSURANCE.md` §10 from an unrestricted machine (OA-5) |

## OpenSSF Scorecard items that need owner settings

`scorecard.yml` ran on pull request #16 (run 48253124286, commit `2117fae`). On pull requests,
scorecard-action runs only the checks that read files. It reported two findings:

- Security-Policy, score 4: the policy has no working contact link.
- SAST, score 0: no SAST tool detected.

SAST is addressed in code by `codeql.yml`; Scorecard counts it only once CodeQL has run on merged pull
requests. The URL for private reporting was added to `SECURITY.md`; it works only after B-2. The checks
below need the repository-wide run (push to the default branch or the schedule) and an owner action.
Their scores are not measured yet.

| Scorecard check | What it needs | Owner action |
|---|---|---|
| Security-Policy (contact, disclosure timeline) | A working private channel and stated response times | B-2; designate a security contact; decide whether to publish response times (`SECURITY.md` currently makes no commitment) |
| Branch-Protection | Protection rules on the default branch | B-7 |
| Code-Review | Approved reviews on merged changes | Require pull-request reviews on `main` |
| Signed-Releases | Signed release artifacts | Authorize a release (`GOVERNANCE.md`); `release.yml` signs with Sigstore |
| CII-Best-Practices | An OpenSSF Best Practices badge | Register the project at bestpractices.dev |
| All repository-wide checks, and publishing | scorecard-action refuses non-pull-request runs on any branch other than the default branch | B-1: with the default branch at `claude/dreamy-cerf-22mhbs`, the `push: main` and scheduled runs fail with "Only the default branch is supported" |

## Ownership

| Role | Scope |
|---|---|
| Owner | Release authority, repository settings, ADR acceptance |
| Agent 03 | Cryptographic architecture: algorithms, parameters, formats, contracts |
| Agent 02 | Provider engineering |
| Agent 01 | Foundation, CI, documentation |

The coordination protocol is in [docs/process/AGENT_COORDINATION.md](docs/process/AGENT_COORDINATION.md).
