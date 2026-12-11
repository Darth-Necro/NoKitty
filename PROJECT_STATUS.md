# Project Status

Current state of `main` as of 2026-12-10 (base commit `1cc83b5`). Per-requirement evidence is in [ACCEPTANCE.md](ACCEPTANCE.md).
The PR-by-PR reconciliation history through 2026-12-05 is archived in
[docs/process/STATUS_LEDGER_2026-12-05.md](docs/process/STATUS_LEDGER_2026-12-05.md).

## Release state

| Item | State |
|---|---|
| Maturity | M-0, Experimental development ([SECURITY_CLAIMS.md](docs/security/SECURITY_CLAIMS.md)) |
| Target | v0.1, scope frozen in [specifications/RELEASE_V0_1.md](specifications/RELEASE_V0_1.md) (criteria S1 to S17) |
| v0.1 criteria met | None. Each criterion's status is in [ACCEPTANCE.md](ACCEPTANCE.md), section "v0.1 acceptance reconciliation". |
| Published releases | None. No tag exists (`gh api repos/Darth-Necro/NoKitty/tags` and `/releases` returned empty lists on 2026-12-10). |
| Architecture decisions | ADR-0001 to ADR-0006 and ADR-0101 to ADR-0111 are recorded as accepted by the owner on 2026-12-04, and ADR-0201 on 2026-12-09 ([index](docs/decisions/README.md)). The record is the index and each ADR's status line, written by agents from the owner's statements. Pull request #6, which added ADR-0101 to ADR-0111, was merged on 2026-12-05 with no GitHub review; the merge is history, not a review. The specification documents remain PROPOSED. |
| Independent cryptographic review | None. No reviewer, date or scope exists to cite. |
| FIPS validation | None. Not sought; a provider's certificate does not transfer (`SECURITY_CLAIMS.md` §4). |
| Production support | None. No version is supported for production use (`SECURITY.md`). |

## What is on `main`

- `nokitty-core`, `nokitty`, `nokitty-openssl`, `nokitty-cli` and `nokitty-assess` are implemented and
  experimental ([SUBSYSTEMS.md](docs/architecture/SUBSYSTEMS.md)). `nokitty assess` inspects certificate,
  public-key and key files that are named on the command line; it does not validate trust
  ([ASSESSMENT.md](docs/development/ASSESSMENT.md) §10).
- `verification/nokitty-properties` and `verification/nokitty-amath` are test-only workspace members.
  The liboqs research provider `crates/nokitty-oqs` is outside the workspace and absent from the default
  build.
- `ci.yml` covers format, lint, docs, the unit and integration tests, and the native OpenSSL 4.1.1 and
  3.5.10 jobs that run all provider-dependent tests, plus non-blocking macOS arm64, Linux arm64 and liboqs
  research jobs. `supply-chain.yml` covers dependency policy and SBOM generation. `assurance.yml`,
  `codeql.yml`, `scorecard.yml` and the ClusterFuzzLite workflows cover fuzzing, Miri, sanitizers, the
  public-API snapshot, Kani and static analysis.
- `release.yml` exists and has never run. No dry run, tag or release exists.

## Known blockers

| ID | Blocker | Type | Action |
|---|---|---|---|
| B-1 | The GitHub default branch is `claude/dreamy-cerf-22mhbs` (`b0d4884`), not `main`. `main` contains that commit and 44 commits more as of `1cc83b5`, so the repository page, a plain `git clone`, scheduled workflows and `workflow_dispatch` all use the older branch. | Owner action | Settings → General → Default branch → switch to `main`. API (admin): `gh api -X PATCH repos/Darth-Necro/NoKitty -f default_branch=main`. Follow-up: see "After the default branch is switched" below. |
| B-2 | Private vulnerability reporting is disabled (`enabled: false` on 2026-12-04 and again on 2026-12-10), and no security contact is designated. No private reporting route is confirmed. | Owner action | Settings → Code security → Private vulnerability reporting → Enable. API (admin): `gh api -X PUT repos/Darth-Necro/NoKitty/private-vulnerability-reporting`. Or decide on a contact address and have it added to `SECURITY.md`. Then confirm with `gh api repos/Darth-Necro/NoKitty/private-vulnerability-reporting` (`enabled: true`) and update `SECURITY.md`, `README.md` and SL-13. |
| B-3 | The OpenSSL release-support policy pages could not be reached from the agent environment. | Environment | Verify from a machine with unrestricted access |
| B-4 | No trademark or export-control review has been done. | Legal | Counsel review |
| B-5 | CI runs on Linux x86-64 only. A macOS job runs as non-blocking (see `.github/workflows/ci.yml`). Windows is not covered. | Scope | Promote macOS to blocking once it is consistently green |
| B-6 | The repository description and topics are not set. | Owner action | Values are in the archived ledger, section "Owner actions" |
| B-7 | `main` has no branch protection that this agent can see. | Owner action | Require the `Verify` and native-provider checks on `main` |
| B-8 | The Lean 4 toolchain could not be installed in the NK-AMATH session: its download was refused by the session's permission policy. C1 to C3 (`docs/assurance/ADVANCED_MATH_ASSURANCE.md` §5.1) have written proofs and bounded checks only. | Environment | Run NK-MATH's Lean project locally, or allow the download, then formalize C1's integer form (OA-4) |
| B-9 | `doc.rust-lang.org` and `eel.is` did not resolve from the agent environment, so the memory-model citations behind A10 remain K (model knowledge). | Environment | Verify `ADVANCED_MATH_ASSURANCE.md` §10 from an unrestricted machine (OA-5) |

### After the default branch is switched (B-1)

1. `gh api repos/Darth-Necro/NoKitty --jq .default_branch` prints `main`.
   A fresh clone with no `--branch` lands on the `assess` implementation:
   `git clone https://github.com/Darth-Necro/NoKitty.git && cd NoKitty && git rev-parse --abbrev-ref HEAD`
   prints `main`, and `cargo run --locked -q -p nokitty-cli -- --help` lists `assess cert|pubkey|keyfile`.
   Then `--branch main` and its explanation can be removed from `README.md` and `GETTING_STARTED.md`.
2. Pull request #1 (Dependabot, `actions/upload-artifact`) targets `claude/dreamy-cerf-22mhbs`. Retarget
   it to `main` or close it; Dependabot opens new pull requests against the default branch.
3. Pull requests #17, #20 and #21 targeted `main` and were merged on 2026-12-10; no retargeting is needed.
4. Scheduled runs (`supply-chain.yml`, `assurance.yml`, `codeql.yml`, `scorecard.yml`,
   `cflite_batch.yml`) and manual dispatch start using the workflow files on `main`. Check that the next
   `Scorecard` run on `main` no longer fails with "Only the default branch is supported".
5. Dispatch `Release` with `dry_run` true once (`ACCEPTANCE.md`, "Release pipeline record").
6. Keep `claude/dreamy-cerf-22mhbs`; it is an ancestor of `main` and deleting it is not required.

## Experimental preview checklist

What must be true before the repository is announced as an experimental preview. This is a checklist of
state, not a release authorization; releases are owner-authorized under [GOVERNANCE.md](GOVERNANCE.md).
Evidence is in [ACCEPTANCE.md](ACCEPTANCE.md), "Preview alignment record (2026-12-10)".

| Item | State on 2026-12-10 |
|---|---|
| Canonical branch | **Outstanding (owner, B-1).** `main` holds the integrated implementation; the GitHub default is still `claude/dreamy-cerf-22mhbs`. |
| Documentation matches shipped behavior | Done for `README.md`, `SECURITY.md`, `ROADMAP.md`, this file, `GETTING_STARTED.md` and `ASSESSMENT.md` against `1cc83b5`. Becomes visible on the repository page only after B-1. |
| Clean-clone verification | Done on Linux x86-64 with OpenSSL 3.5.10 (`ACCEPTANCE.md`, "Clean-clone quickstart record"). |
| Confirmed disclosure channel | **Outstanding (owner, B-2).** No route is confirmed. |
| Assurance scope stated | Done: implemented features and their test evidence are in `README.md` and `ACCEPTANCE.md`; limits are in `SECURITY_LIMITATIONS.md`. |
| Independent cryptographic review | **Outstanding.** None has occurred. |
| FIPS validation | Not claimed and not sought. |
| Production readiness | **Outstanding.** Maturity is M-0; no v0.1 criterion is recorded as met. |
| Release | None published; `release.yml` has never run. |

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
