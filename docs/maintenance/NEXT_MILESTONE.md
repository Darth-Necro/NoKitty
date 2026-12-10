# Next milestone: experimental preview readiness

One milestone, reconciled on 2026-12-10 from [ROADMAP.md](../../ROADMAP.md),
[PROJECT_STATUS.md](../../PROJECT_STATUS.md), [ACCEPTANCE.md](../../ACCEPTANCE.md), the open pull
requests and the blockers. `main` was at `1cc83b5`. This file proposes an order of work; it does not
authorize any of it. The owner authorizes milestones and releases
([GOVERNANCE.md](../../GOVERNANCE.md)).

## 1. Why this milestone and not v0.1

`ROADMAP.md` names v0.1 (criteria S1 to S17) as the target and records that none of the 17 criteria
is met. Several of them wait on decisions that only Agent 03 or the owner can make (section 5), so
v0.1 has no date an agent can commit to. Three smaller things stand between the repository and a
state in which an outsider can find, build, check and report on it:

1. the repository's front page, clones, scheduled CI and Dependabot all follow an old branch;
2. there is no working private route for a vulnerability report;
3. four pull requests are open against `main` and overlap.

The milestone is to close those three. It needs no new feature and no cryptographic decision.

## 2. Deliverables

| ID | Deliverable | Who | State on 2026-12-10 |
|---|---|---|---|
| D1 | `main` is the GitHub default branch | Owner (B-1) | Outstanding. Default is `claude/dreamy-cerf-22mhbs` at `b0d4884`. |
| D2 | A confirmed private vulnerability-reporting route, stated in `SECURITY.md` | Owner (B-2), then a documentation change | Outstanding. `private-vulnerability-reporting` returned `enabled: false`. |
| D3 | Top-level documents describe what `main` ships | Pull request #22 | Open, checks green at `71a3c29`, base `main`. |
| D4 | Contributor path, issue templates, support matrix, dependency-update policy, provenance record, CI record | The pull request that adds this file | Open, base `main`. |
| D5 | Each of pull requests #17, #20 and #21 is merged, split or closed, with the reason recorded | Authors and owner | All three are drafts (section 3). |
| D6 | Scheduled CI has run once from `main`: `Assurance` (mutation testing), `CodeQL`, `Scorecard`, `ClusterFuzzLite batch fuzzing` | Follows D1 | Never run ([CI_AND_DEPENDENCIES.md](CI_AND_DEPENDENCIES.md), section 5). |
| D7 | One `Release` dry run (`dry_run: true`) has succeeded, and its artifacts were checked with the commands in `SECURITY.md` | Agent 01 after D1; publishes nothing | Never run. `Release` cannot be dispatched before D1. |
| D8 | The preview is announced as a commit on `main`, or as a tag, with the text in [RELEASE_NOTES_PREVIEW_DRAFT.md](RELEASE_NOTES_PREVIEW_DRAFT.md) | Owner | Not authorized. |

## 3. Open pull requests

Read from the GitHub API on 2026-12-10. All four have base `main` and GitHub reports each as mergeable.

| PR | Head | Scope | State | What it needs before merge |
|---|---|---|---|---|
| #22 | `71a3c29` | Documentation aligned with `main`; `nokitty assess` documented; Linux quickstart (9 files) | Ready for review; CI, Supply chain and Scorecard green | Review. It touches only documentation. Merge first: #17, #20 and #21 also edit `ACCEPTANCE.md` and will need to take `main` again after it. |
| #20 | `1fd6c52` | CLI and assessment corrections F-002 to F-005, F-012, F-013, F-016, F-020 (one is rated P0: lossy conversion of non-UTF-8 arguments), and a maturity framework (31 files) | Draft. `Assurance` **failed** on this head (run 48644191972): jobs `Miri (nokitty-core)` and `Coverage (report only)`. CI, CodeQL, Supply chain and ClusterFuzzLite passed | Fix or explain the two failing jobs. These are defect corrections in shipped behavior, so this is the one code change the preview should wait for. |
| #17 | `0b7fcaf` | NK-MATH mathematical assurance: reference models, Kani harnesses, Lean proofs, a new workflow (68 files, additive) | Draft. Its `Assurance` run was still in progress when read; other checks green | Its own description lists what is not done: full `math-verify.sh` run, `ACCEPTANCE.md` rows, independent review. Its description also names a `verification/nokitty-kani` crate, and `main` has had one from PR #16 since 2026-12-10; `docs/assurance/ADVANCED_MATH_ASSURANCE.md` records the two as O-4. Not a preview prerequisite. |
| #21 | `f5e6941` | NK-LONG-001 to 030: traceability annex, evidence validator, 30 new requirement rows (74 files) | Draft; mergeable state `clean`; last updated 2026-12-09, before pull requests #19 and #16 merged on 2026-12-10 | It poses eight owner questions and registers requirements. Registering requirements is a scope decision for the owner. Not a preview prerequisite. |

Dependabot pull request #1 targets the old default branch. Close it after D1.

## 4. Prerequisites and order

```text
#22 and the maintenance pull request merge  ->  D1 default branch  ->  D6 scheduled runs
                                                       |           ->  D7 release dry run
D2 disclosure route (independent of D1)                |
#20 Assurance failure resolved, then merged  ----------+-------->  D8 announcement
```

D1 and D2 are owner actions and block everything after them. D3, D4 and the work on #20 do not wait
for the owner.

## 5. Acceptance criteria

The milestone is met when every line below is true and has a command or a link as evidence.

1. `gh api repos/Darth-Necro/NoKitty --jq .default_branch` prints `main`.
2. `gh api repos/Darth-Necro/NoKitty/private-vulnerability-reporting` prints `{"enabled":true}`, or
   `SECURITY.md` names a contact the owner designated; `SECURITY.md`, `README.md` and SL-13 say so.
3. `git clone` followed by `bash scripts/verify.sh`, with no branch switch, exits 0.
4. No open pull request has a base other than `main`.
5. Pull requests #17, #20, #21 and #22 are each merged or closed, or have a comment stating what
   they wait for.
6. The Actions history shows one successful `schedule` run on `main` of `Supply chain`, `CodeQL`,
   `Scorecard` and `ClusterFuzzLite batch fuzzing`, and one `schedule` run of `Assurance` whose
   mutation report was read.
7. One `Release` run with `dry_run` true succeeded; `cosign verify-blob`, `sha256sum --check` and
   `gh attestation verify` from `SECURITY.md` succeeded on its artifacts; each archive contains
   `BUILD-INFO.txt`. No release or tag was created by it.
8. [SUPPORT_MATRIX.md](SUPPORT_MATRIX.md) has no positive row without evidence.
9. `PROJECT_STATUS.md`, "Experimental preview checklist" (added by PR #22), has no "Outstanding"
   entry other than independent review and production readiness, which the preview does not claim.

Not acceptance criteria for this milestone: any v0.1 criterion S1 to S17, independent review, FIPS
validation, Windows, promoting the macOS or AArch64 jobs to blocking.

## 6. Owner decisions

| # | Decision | Where | Blocks |
|---|---|---|---|
| 1 | Switch the default branch to `main` | Settings, General, Default branch (B-1) | D1, D6, D7 |
| 2 | Enable private vulnerability reporting, or designate a security contact | Settings, Code security (B-2) | D2, D8 |
| 3 | Preview as a commit or as a tag with signed artifacts | `GOVERNANCE.md` | D8 |
| 4 | Whether NK-LONG (PR #21) and NK-MATH (PR #17) are authorized programmes | The pull requests | D5 |
| 5 | Branch protection on `main`: required checks and reviews (B-7) | Settings, Branches | Nothing in this milestone; it is what makes "blocking" CI jobs block a merge |
| 6 | Labels `dependencies`, `rust` and `github_actions`, if Dependabot does not create them | Issues, Labels | Nothing; pull request #1 shows Dependabot applied no label when its configured labels did not exist |

## 7. After this milestone

The v0.1 work in `ROADMAP.md`, "Next engineering priorities", is unchanged: the ACVP sets that are
blocked on Agent 03 contracts (`ACCEPTANCE.md`, S6 to S8), the S14 interoperability record on OpenSSL
3.5.10, the fuzzing corpus, and promoting macOS to blocking.
