# Maturity Framework: reconciliation, dependency model, roadmap and owner-action register

| Field | Value |
|---|---|
| Status | **PROPOSED.** Written by an agent under the owner directive "NK-PRO" of 2026-12-09. Not accepted by the owner. The owner answered the decisions D-1 to D-5 and the S16 question on 2026-12-10 (6.2); that is not acceptance of this document. It contains agent review only. No independent human review exists (section 9). |
| Base revision examined | `main` at `83b8526978fa263bc3165559d702a9a384e2df2529feba4e9bbf402d13bfd192` (SHA-256 object format; PR #18 merged 2026-12-09T06:58:41Z) |
| Earlier baseline | `main` at `4307cba2fc7aa18d10df3888ad1b733eb1e2f81b352228ecfab3dec25bb0d2bc`, where the baseline verification B01 to B07 ran before PR #18 merged |
| Re-baseline of 2026-12-10 (section 1.9) | `main` at `1cc83b5f17f4ca332086c7520381cf2d7f43088f41f02f461233b259040b5247` (the merge of PR #16, which contains PR #19; 2026-12-10T20:41:17Z). Branch P merged with it at `1fd6c5290a5b9dad40fab2f22c9af369aea3e07810967d8497aa9b2672631d6d` |
| Update of 2026-12-10 from 23:17Z (section 1.10) | `main` at `43acbeb7bfa2126bcea83ccdc8efa358611d44759c5fd142298d42b6a848f619` (the merge of PR #17, lane C, 2026-12-10T23:17:43Z; its tree equals the tree of lane C's head `6385a2f62d1e`). The owner marked PR #20 ready for review at 23:19:11Z. Branch P holds the code commit `dbe793f699a3` for decision D-8 |
| Code under verification | branch `claude/lucid-cray-kcdz6x`: code commit `1669205c075b`; verification and the reproducibility experiment ran at `8dfc6af36329` (the difference is one script, section 1.3). CI ran on the head `7b3ee614249f`, which differs from the code commit in documentation only (section 1.8). After `main` was merged in, the merge commit `1fd6c5290a5b` was verified locally and in CI (section 1.9). That CI run failed two jobs because of two tests of this branch (F-027, F-028); code commit `0c35113324f4` corrects them, and the five workflow runs of the head `336b7e80d9c1`, which holds that correction, are all `success` (section 1.9). The code commit `dbe793f699a3` (report escaping, decision D-8) was verified locally; section 1.10 records that and the state of its CI when it was read |
| Snapshot time | 2026-12-09T08:01Z to 08:02Z for lane heads, trial merges, CI results of the other lanes and repository settings; 08:21Z to 08:23Z for the CI results of this branch (1.8) and for F-011. The re-baseline of 1.9 was measured 2026-12-10T20:38Z to 22:47Z; the update of 1.10 from 23:17Z on (its readings carry their own times). All of these move; the commands in section 10 re-derive them |
| Registry impact | None. This document adds no row to `REQUIREMENTS.md` or `ACCEPTANCE.md` and creates no requirement family. Proposed ledger rows are in Appendix A |
| Evidence | `docs/development/evidence/nkpro-*.txt` (index in section 10) |

## 0. Purpose, conventions and limits

This is one reconciliation of every engineering programme that exists in or around the repository at the base
revision: the M0 foundation requirements, the frozen v0.1 scope, the architecture, provider and verification
requirement families, the hardening items H-1 to H-15, the open assurance, defensive and mathematical lanes, the
review obligations and the owner-side actions. It records what exists, what is verified, what overlaps, what blocks
the first experimental release and what does not. It also records the defects found while establishing the baseline,
which of them this branch corrects, and the evidence for each correction.

Conventions:

- Status words are the vocabulary of [ACCEPTANCE.md](../../ACCEPTANCE.md) only: `NOT_STARTED`, `IN_PROGRESS`,
  `IMPLEMENTED`, `VERIFIED_LOCAL`, `VERIFIED_CI`, `BLOCKED_EXTERNAL`, `FAILED`, `NOT_APPLICABLE`. No stronger word is
  introduced. Where another document uses different words (finding F-015) they are quoted, not adopted.
- `VERIFIED_LOCAL` is used only where a command was executed in this environment and its output is recorded in an
  evidence file. `VERIFIED_CI` is used only for the code of commit `7b3ee614249f`, whose CI run is recorded in
  section 1.8, for the jobs of `1fd6c5290a5b` and of `336b7e80d9c1` that 1.9 names as `success`, and for the other lanes' results quoted in
  1.4, 1.6 and 1.9. Commits added after `336b7e80d9c1` have check runs of their own; section 1.10 records the state of those of `dbe793f699a3` when they were read, and the head that holds this file has runs that this file cannot record.
- "Lane" names a concurrent stream of work. **A**: PR #16, assurance programme (merged 2026-12-10T20:41:17Z). **B**:
  NK-DEF read-only assessment, merged as PR #18. **C**: PR #17, NK-MATH (merged 2026-12-10T23:17:43Z). **D**: PR #19, NK-AMATH, stacked on lane
  A's branch and merged into it 2026-12-10T20:14:36Z, so part of `main` since lane A merged. **E**: draft PR #21,
  NK-LONGEVITY (registers NK-LONG-001 to 030). **F**: PR #22, documentation alignment (opened 2026-12-10T20:59Z, not
  draft). **G**: draft PR #23, maintenance (Dependabot, SBOM files, release package note, support matrix; opened
  2026-12-10T21:19Z). **P**: this branch (PR #20, opened as a draft; the owner marked it ready for review at 2026-12-10T23:19:11Z).
- Files owned by another lane or by a single agent (`GOVERNANCE.md`, `AGENTS.md`, `ROADMAP.md`, `PROJECT_STATUS.md`,
  `REQUIREMENTS.md`, `SECURITY.md`, `README.md`, `specifications/*`, workflows, `deny.toml`, `scripts/verify.sh`) are not
  edited here. Changes they need are handoffs (section 8). Where this branch changed a file under another agent's
  area (`crates/nokitty-core/src/keyfile.rs`, `crates/nokitty-assess`, `ACCEPTANCE.md` row NK-DEF-006), the change
  is small, tested, and listed in section 3 so that the owner can accept or reject it per file.
- No standard is cited here as the basis of a claim, and conformance to NIST SSDF, OpenSSF, SLSA or any other
  standard is not claimed anywhere in this document. The authoritative register of standards the project uses is
  [STANDARDS_REGISTER.md](../architecture/STANDARDS_REGISTER.md).
- Statements of the form "absent" or "present" were checked with `git grep`, `git show <ref>:<path>` or a command
  whose output is recorded; the command is named in the row or in section 10.

Limits of this assessment (what was not done):

- CI-only jobs were not re-run here: native OpenSSL 4.1.1, the liboqs research job, the SBOM job and the macOS and
  arm64 jobs. Their results are quoted from the GitHub check-run API and, for this branch, from its job logs (1.8).
- Job logs: the egress proxy refused the Actions paths early in this work (HTTP 403). Later the run, job and job-log
  paths answered. The logs of this branch's jobs (1.8), of the failed job behind F-011, and of lane A's and lane D's
  macOS jobs (F-022) were read. Logs of other jobs were not.
- Lane A, C and D content was read as file lists, diffs and documents and was trial-merged. It was not built or run
  here, except that lane A's FFI diff was read line by line by a reviewer agent and its `unsafe` blocks were run under
  valgrind (section 3.5). Correctness of lanes C and D is not asserted. Neither the Kani lane nor the Lean lane was
  executed. Since lanes A and D merged (1.9), their code is part of the tree that `verify.sh`, the native provider script,
  the install script and, for F-027, the Miri step of lane A's workflow built and ran here; the fuzz, sanitizer, Kani, Lean,
  macOS and arm64 jobs were not executed here, and their results are quoted from the check-run API.
- No primary standard text was consulted. No claim here depends on one.
- Repository settings that the token cannot read (Actions permissions, secret scanning, Dependabot alerts, branch
  protection rules) are recorded as unknown, not as absent.
- This host is a single shared Linux x86-64 VM. Nothing here is evidence about other platforms.

## 1. Baseline

Sections 1.1 to 1.8 record the state of 2026-12-09, when `main` was `83b8526978fa`. Section 1.9 records the re-baseline of 2026-12-10, after PRs #16 and #19 merged. Where the two differ, 1.9 governs. The older sections are kept because evidence files and findings cite them.

### 1.1 Revision and environment

| Item | Value | Evidence |
|---|---|---|
| Source revision | `main` `83b8526978fa263bc3165559d702a9a384e2df2529feba4e9bbf402d13bfd192`; branch P is `main` plus 8 code commits (`git rev-list --left-right --count origin/main...1669205c075b` returns `0 8`) and the commits that add this document and its evidence | trial-merge record, section 10 |
| Toolchain | cargo 1.97.0 (c980f4866 2026-06-30); rustc 1.97.0 (2d8144b78 2026-07-07), LLVM 22.1.6, host `x86_64-unknown-linux-gnu`; `cc` 13.3.0; GNU ld 2.42; glibc 2.39 | V02, repro record |
| Other tools | cargo-deny 0.22.3; git 2.43.0; gh 2.89.0 | V02 |
| System OpenSSL headers | 3.0.13. The runtime gate rejects 3.0.x, so native tests need 3.5.x | V03 |
| Native OpenSSL | 3.5.10 built from source into a scratch prefix (`OPENSSL_DIR`) for every native step | V05, V06, V08 |
| Host | Linux 6.18.44, x86-64, 4 cores, 15 GB, shared VM | repro record |

### 1.2 Verification executed on `main` before PR #18 merged (nothing modified)

At `4307cba`. Recorded verbatim in `docs/development/evidence/nkpro-baseline-main-4307cba.txt`.

| Step | Command | Exit | Result |
|---|---|---|---|
| B04 | `unset OPENSSL_DIR; bash scripts/verify.sh` | 0 | diff-check, fmt, check, clippy `-D warnings`, test, doc, CLI smoke, `check-docs.sh`, `cargo deny` all passed; 25 test binaries: 168 passed, 0 failed, 61 ignored (the ignored tests are the native-runtime tests) |
| B05 | `OPENSSL_DIR=<3.5.10 prefix> bash scripts/ci-provider-openssl.sh` | 0 | 25 test binaries: 229 passed, 0 failed, 0 ignored; mandatory-test check passed |
| B06 | `OPENSSL_DIR=... bash scripts/verify-install.sh` | 0 | clean install with the committed lockfile, installed binary exercised, malformed input fails closed with exit 7 |
| B07 | `OPENSSL_DIR=... bash scripts/check-no-research.sh` | 0 | H-5 (no `oqs` crate in the default graph) and H-6 (no research strings in the release binary) |

There is no separate full run on `main` at `83b8526`: its first-party status is the CI result in section 1.4 and the
fail-before runs of section 3.2, which execute the new tests against the `83b8526` sources.

### 1.3 Verification executed on branch P

Recorded verbatim in `docs/development/evidence/nkpro-verification-P.txt`. The runs used a clean `git archive`
worktree, so no build artefact of earlier work could influence them. V01 to V10 ran at `8dfc6af36329`; the one later commit
(`1669205c075b`) changes `scripts/check-no-research.sh` and `CHANGELOG.md` only, and V07 and V10 were re-run at `1669205c075b`.

| Step | Command | Exit | Result |
|---|---|---|---|
| V04 | `unset OPENSSL_DIR; bash scripts/verify.sh` | 0 | "verify.sh: all executed steps passed". 34 test binaries: 236 passed, 0 failed, 65 ignored |
| V05 | `OPENSSL_DIR=<3.5.10> bash scripts/ci-provider-openssl.sh` | 0 | 29 test binaries: 268 passed, 0 failed, 0 ignored; "check-mandatory-tests: all mandatory tests ran and passed" |
| V06 | `OPENSSL_DIR=<3.5.10> bash scripts/verify-install.sh` | 0 | "verify-install.sh: all steps passed" |
| V07 | `CARGO_TARGET_DIR=<scratch> bash scripts/check-no-research.sh` at `8dfc6af36329` | **1** | `FAIL: target/release/nokitty not built`. This exposed finding F-020 (section 3.1). Fixed in `1669205c075b` |
| V07 re-run | `bash scripts/check-no-research.sh` at `1669205c075b`, clean worktree | 0 | "ok: no oqs crate in the default graph", "ok: no research strings in target/release/nokitty" |
| V08 | `cargo test -p nokitty-cli --locked --test output_cleanup -- --include-ignored` (native) | 0 | 4 passed. These tests make a real `RLIMIT_FSIZE` write failure happen |
| V09 | `cargo deny --locked --manifest-path <m> check advisories bans licenses sources` for all four manifests | 0 | "advisories ok, bans ok, licenses ok, sources ok" for each of `Cargo.toml`, `crates/nokitty-oqs`, `reference-models/nokitty-refmodel`, `research/provider-probes` |
| V10 | `bash scripts/check-docs.sh`; `git diff --check origin/main..HEAD` | 0, 0 | "all required files present; no broken relative links" |

Not executed here: OpenSSL 4.1.1 native jobs, the liboqs research job, the SBOM job, any fuzzing, Miri, sanitizer, Kani or
Lean run (the last five do not exist on `main`; they exist on lanes A and C and were not run). The first three ran in CI
on this branch's head (1.8).

### 1.4 CI on the `main` head (check-run API, 2026-12-09T08:02Z)

`gh api repos/Darth-Necro/NoKitty/commits/<full id of 83b8526>/check-runs` returned eight completed runs, all `success`:
Verify (ubuntu-24.04); Dependency policy (cargo-deny); CycloneDX SBOM (cargo-cyclonedx); Native providers (OpenSSL
3.5.10); Native providers (OpenSSL 4.1.1); OpenSSL provider, ignored tests (ubuntu-24.04); Reference model
(nokitty-refmodel); Research liboqs cross-provider (non-blocking).

### 1.5 Repository settings (GitHub REST API, read-only, snapshot 2026-12-09T08:02Z)

Recorded in `docs/development/evidence/nkpro-github-state.txt`.

| Setting | Observed | Consequence |
|---|---|---|
| Default branch | `claude/dreamy-cerf-22mhbs` at `b0d488473ee2`; `git rev-list --left-right --count origin/main...origin/claude/dreamy-cerf-22mhbs` returns `7 0` (the default branch is an ancestor of `main`, 7 commits behind) | OA-01. Every lane PR targets `main`. The one PR that targets the default branch is Dependabot PR #1 |
| Protection of `main` | `GET branches/main` returns `protected: false`; `GET rulesets` returns `[]`; `GET branches/main/protection` returns HTTP 403 "Resource not accessible by integration" (the token cannot read it) | The review and CI requirements of `GOVERNANCE.md` are not technically enforced (OA-02) |
| Private vulnerability reporting | `{"enabled":false}` | No functional private reporting channel exists (OA-03) |
| Dependabot alerts, Actions permissions, secret scanning | Each path returns HTTP 403 "Access to this GitHub API path is not permitted through this proxy" | **Unknown**, not "disabled" (OA-05, OA-06). `.github/dependabot.yml` exists; version updates are a separate setting from alerts |
| Description, topics | description is set; `topics` is `[]` | Partly resolves `PROJECT_STATUS.md` B-6: the description is applied, topics are not (OA-04) |
| Visibility, licence | public; `Apache-2.0` | Secret scanning, push protection and Dependabot alerts cost nothing for a public repository |
| Releases, tags | 0 and 0 | No release exists, consistent with the policy that none is authorized |
| Branches | 9: `main`, the default branch, lane A, C and D branches, two Dependabot branches, and two stale session branches (`claude/wizardly-heisenberg-2tp155`, 88 commits behind `main`, 0 ahead; `claude/zealous-ramanujan-g2gesj`, 4 behind, 0 ahead). None is protected | Informational. No branch is deleted by this work |
| Merge methods | merge, squash and rebase allowed; auto-merge off; `delete_branch_on_merge` false | Informational |

### 1.6 Branches, pull requests and lanes (snapshot 2026-12-09T08:02Z)

| Lane | Branch and head | Relation to `main` (main-only, branch-only commits) | PR, mergeability (API) | Content (from file lists, titles, ledger text) | CI on head (check-run API) |
|---|---|---|---|---|---|
| A | `claude/affectionate-volta-5lnhi1` `2fda26f7d50c` | 0, 17 | #16 draft; `mergeable: true`, state `unstable` (two runs failed, one is running); 133 files, 17 commits | Fuzz targets, property tests, Miri, ASan and TSan scripts, public-API snapshot gate, vector-provenance check, FFI thread-safety changes, differential tests against the reference model, benchmarks, CI consolidation, corrected security documents | 29 runs: 25 success, 2 failure, 1 in progress (Miri), 1 skipped. The failures are the code-scanning check "CodeQL" (two alerts, F-021) and the non-blocking job "Native provider (macOS arm64, OpenSSL 3.5.10, non-blocking)" (F-022). The fuzz, sanitizer, API-gate and Linux arm64 jobs report `success`; none was executed here. Miri is still running, so this head is not fully decided |
| B | merged: PR #18 into `main` 2026-12-09T06:58:41Z | included in `main` | #18 merged | Crate `nokitty-assess`, `nokitty assess` CLI command, ADR-0201, NK-DEF-001 to 030 | `main` 8 of 8 `success` (1.4) |
| C | `claude/ecstatic-hamilton-m7veap` `b1175eac3a64` | 0, 13 (the lane merged `main`) | #17 draft; `mergeable: true`, state `clean`; 58 files, 13 commits | `reference-models/nokitty-mathref`, `verification/nokitty-kani`, `formal/lean`, `docs/assurance/*`, a mathematical-assurance workflow, NK-MATH-001 to 020 ledger section (present at `ACCEPTANCE.md:420`) | 19 runs, all `success`, including "Kani bounded model checking", "Lean 4 proofs" and "Reference models, differential tests, mutation check". Reported by the API; not executed here |
| D | `claude/gracious-johnson-ob2jel` `b879038d3b02` | 3, 17 | #19 draft, base is lane A's branch; `mergeable: false`, state `dirty` (it conflicts with its base, 1.7); 30 files, 7 commits | `verification/nokitty-amath`, `docs/assurance/ADVANCED_MATH_ASSURANCE.md`, NK-AMATH-001 to 020 registered in its ledger | 20 runs: 17 success, 1 failure ("Native provider (macOS arm64, OpenSSL 3.5.10, non-blocking)"), 1 in progress (Miri), 1 skipped. The same test fails in this head's own job log as in lane A's (F-022) |
| P | `claude/lucid-cray-kcdz6x` `7b3ee614249f` (the head when CI was read, 08:23Z; code commit `1669205c075b`; later commits add documentation only) | 0, 9 | #20 draft; `mergeable: true`, state `clean`; 30 files, 9 commits; no review and no comment | 19 files changed before this document: sections 3.1 and 3.2 | 6 workflow runs and 16 check runs, all `success` (1.8) |
| Other | Dependabot PR #1, base is the stale default branch | | #1 open | `actions/upload-artifact` 6.0.0 to 7.0.2 | 3 runs, all `success` |

Observed movement of lane heads during this work, from successive fetches: A `09f8fa270656`, `229815c`,
`2117fae13fa1`, `116b9f85e261`, `2fda26f7d50c`; C `4d427d3ee4b9`, `1e009389936b`, `dd3fef93c270`, `b1175eac3a64`; B
`a0a133154aec`, then merged. Each move changed the trial-merge matrix below (for example, lane C's push of the ledger
section made it conflict with `main`, and its later merge of `main` removed that conflict). The matrix is perishable.

### 1.7 Trial merges (no working tree touched)

`git merge-tree --write-tree --name-only <ref1> <ref2>`, exit status captured directly, at the heads of 1.6. Recorded
in `docs/development/evidence/nkpro-trial-merges.txt`.

| Pair | Exit | Conflicting files |
|---|---|---|
| P with `main` | 0 | none |
| P with A | 1 | `CHANGELOG.md` |
| P with C | 0 | none |
| P with D | 1 | `ACCEPTANCE.md`, `CHANGELOG.md`, `Cargo.lock`, `README.md`, `docs/architecture/SUBSYSTEMS.md`, `docs/security/SECURITY_LIMITATIONS.md`, `scripts/check-docs.sh` |
| `main` with A | 0 | none |
| `main` with C | 0 | none |
| `main` with D | 1 | the same seven files as P with D |
| A with C | 1 | `ACCEPTANCE.md` |
| A with D | 1 | `ACCEPTANCE.md`, `CHANGELOG.md`, `Cargo.lock` |
| C with D | 1 | the same seven files as `main` with D |

Reading: no pair conflicts in a Rust source file. Every conflict is in a ledger, changelog, lockfile or document that
several lanes append to. P merges into `main` without conflict, and so do lanes A and C. P with A conflicts in
`CHANGELOG.md` only; A with C conflicts in `ACCEPTANCE.md` only, so whichever of the two merges second resolves an
append-append conflict. Lane D conflicts with `main` itself in seven files because it is stacked on a lane A head that
predates PR #18; it follows lane A. These facts drive the merge-order decision D-1 in section 6.

### 1.8 CI on this branch's head (Actions and check-run APIs, 2026-12-09T08:23Z)

Head `7b3ee614249f` is the commit that added this document and its evidence. It differs from the code commit
`1669205c075b` in 11 files, all under `docs/development` (`git diff --name-only 1669205c075b 7b3ee614249f`). Recorded
verbatim in `docs/development/evidence/nkpro-ci-on-P.txt`: the runs, check runs and jobs with their durations, the steps of
each job, the result line of every test added on P, the totals, the gates, and what each event checked out.

| Quantity | Observed |
|---|---|
| Workflow runs for the head | 6, all `success`, none re-attempted: `CI`, `Crypto provider` and `Supply chain`, each once for `push` and once for `pull_request` |
| Check runs | 16, all `success`: the eight job names of 1.4, each twice |
| What each event built | `push`: the branch at the head. `pull_request`: the merge commit `61ae7cc2474b` of the head into `main` (`83b8526`). Its tree is identical to the head's tree (`git fetch origin refs/pull/20/merge`, then `git rev-parse <commit>^{tree}` for both), so both events tested the same files |
| Verify job | 34 test binaries, 236 passed, 0 failed, 65 ignored: the same three numbers as V04 (1.3) |
| Each native job (OpenSSL 3.5.10 and OpenSSL 4.1.1) | 29 test binaries, 268 passed, 0 failed, 0 ignored: the same numbers as V05 for 3.5.10. "ci-provider-openssl.sh: all steps passed", "verify-install.sh: all steps passed" and "check-mandatory-tests: all mandatory tests ran and passed" |
| Ignored-test job; reference-model job | 20 passed in 5 binaries (the job's own count guard, 20, held); 86 passed in 3 binaries |
| The 37 tests added on P (none removed) | Each has an `ok` line in at least one job of each run, and none has a `FAILED` line. Verify: 33 `ok`, and the 4 `output_cleanup` tests `ignored` ("needs a supported OpenSSL at runtime"). Each native job: 33 `ok`, including those 4, which cause a real `RLIMIT_FSIZE` write failure. The 4 `nokitty-assess` tests are outside the native jobs' selection and are `ok` in Verify |
| The mandatory-test gate | `scripts/mandatory-tests.txt` names the four `output_cleanup` tests and `nk_arch_002_core_facade_and_cli_forbid_unsafe_code` (all five added on P). The gate passed in both native jobs, so those five ran and passed there. The gate fails when a named test is absent or ignored |
| Run by no workflow (12-09) | `scripts/check-no-research.sh` (F-020) and `scripts/repro-build-check.sh` (E-1): `git grep` over `.github` and `scripts` at the head finds no reference, and neither name occurs in the nine job logs read. F-016, F-020 and E-1 therefore stay `VERIFIED_LOCAL`. 12-10: since lane A merged, `ci.yml` runs `check-no-research.sh` (step "No research code in the default graph or release binary (H-5, H-6, S10)", `ci.yml` line 94), `success` at `1fd6c5290a5b` (Verify job 149501635421). No file under `.github` mentions `CARGO_TARGET_DIR` (`git grep` exit 1), so CI exercises the default path of the script and the corrected branch of F-020 stays `VERIFIED_LOCAL`. `repro-build-check.sh` is still run by no workflow; lane A's job "Reproducible CLI build" runs a different script, `check-reproducible.sh` |
| The duplicated event (F-007) | `push`: 8 jobs, 346 job-seconds. `pull_request`: 8 jobs, 320 job-seconds. 666 in all (sums of `completed_at` minus `started_at`; overlap not removed). The `Crypto provider` push run (08:04:39Z to 08:07:36Z) was still running when the `pull_request` run was created (08:05:58Z) and was not cancelled |

Reading. In the ledger's sense ("a GitHub Actions run for the same commit succeeded") the regression tests of F-002, F-003, F-004,
F-005, F-012 and F-013 are `VERIFIED_CI` at `7b3ee614249f`. The local and the CI totals agree exactly, which
is a reproduction of V04 and V05 on a second machine image, not an independent review. Fuzzing, Miri, sanitizer, Kani and
Lean jobs do not exist on this branch's workflows, so nothing here speaks to them.

### 1.9 Re-baseline of 2026-12-10 (after PRs #16 and #19 merged)

Measured 2026-12-10T20:38Z to 22:47Z. Recorded in `docs/development/evidence/nkpro-rebaseline-1210.txt`,
`nkpro-merge-1210-verification.txt`, `nkpro-github-state-1210.txt`, `nkpro-ci-on-P-1fd6c52.txt` and
`nkpro-lanes-1210-late.txt` (the readings of 22:37Z to 22:50Z; section 10). Heads move; every row names its revision.

| Lane | State at 2026-12-10T21:13Z (lane F: also at 21:27Z; lanes C, E, F, G and P: also at 22:44Z) |
|---|---|
| A | PR #16 merged by the owner at 20:41:17Z as `1cc83b5f17f4` (168 files, 36 commits) |
| D | PR #19 merged into lane A's branch at 20:14:36Z as `ffae96a61f3f`; part of `main` |
| B | merged earlier (PR #18) |
| C | PR #17 open, draft. At 22:44Z: head `6385a2f62d1e`, 18 commits, 68 files (+28514/-0), 0 commits behind `main`, state `unstable` only because its Miri job is running (33 check runs: 31 `success`, 1 `skipped`, 1 `in_progress`). Its newest commit (22:21Z) keeps its NK-MATH tests inside the Miri budget, because its Miri job on the previous head `0b7fcafb829b` was cancelled at the 60-minute limit (run 48645031753, 60 min 14 s; F-029). At 20:51Z its head was `43d06fef37e0`, 37 commits behind `main` and in conflict with it; its later push merged `main` and renamed its Kani crate to `verification/nokitty-kani-math` (F-024). It merges clean with `main` and with P; it conflicts with lane E in `docs/decisions/README.md` and with lane F in `ACCEPTANCE.md`. Merged into P in a scratch worktree (22:44Z): `verify.sh` exit 0 (52 test binaries: 369 passed, 0 failed, 69 ignored) and the native provider script exit 0 (34 binaries: 339 passed, 0 failed, 0 ignored) |
| E | PR #21 open, draft, created 2026-12-09T10:13Z. At 22:44Z: head `c0744c779f4d`, 31 commits, 81 files (+42224/-11), 0 commits behind `main` (it merged `main` at `44cb394`, 20:46Z), state `unstable` only because its Miri job is running (27 check runs: 25 `success`, 1 `skipped`, 1 `in_progress`). Registers NK-LONG-001 to 030 (annex `docs/roadmap/NK-LONG_TRACEABILITY.md`). **F-026 is resolved**: its commit `dd95532` (20:50Z) updates the dependency-universe pin for the packages that PR #16 adds, and all 17 `sovereignty` tests pass on the merge with P. At 21:13Z its head was `f5e6941109ce`, 37 commits behind `main`, with F-026 open. Merged into P in a scratch worktree (22:43Z): `verify.sh` exit 0 (61 test binaries: 437 passed, 0 failed, 70 ignored) and the native provider script exit 0 (34 binaries: 355 passed, 0 failed, 0 ignored) |
| F | PR #22 open, **not draft**, opened 20:59Z. First reading (21:13Z): head `71a3c29b46c7`, 4 commits, 9 files, documents only, `clean`, 12 of 12 check runs `success`. Second reading (21:27Z): head `154af98315a0`, 8 commits, 13 files, +832/-32, state `unstable` (29 check runs: 27 `success`, 1 `skipped`, 1 `in_progress`). Its fifth and sixth commits (21:07Z) change code, not documents: `crates/nokitty-cli/src/lib.rs` (usage-error text and help), `crates/nokitty-cli/tests/cli.rs`, a new `crates/nokitty-cli/tests/interop.rs` (146 lines) and one line of `scripts/mandatory-tests.txt`; its seventh and eighth are documents. Its description says it aligns `README.md`, `SECURITY.md`, `ROADMAP.md`, `PROJECT_STATUS.md` and `SECURITY_LIMITATIONS.md` with `main`, documents `nokitty assess` and adds a quickstart. It overlaps P in `CHANGELOG.md`, `ACCEPTANCE.md`, `ASSESSMENT.md`, `crates/nokitty-cli/src/lib.rs` and `scripts/mandatory-tests.txt`. Its diff was not reviewed here; one hunk was read, that of `SECURITY.md`, which says that no private reporting route is confirmed (OA-03). Third reading (22:44Z): head `d912bc5d1668`, 9 commits, 13 files (+834/-34), state `unstable` (29 check runs: 27 `success`, 1 `skipped`, 1 `in_progress`, its Miri job). The ninth commit (22:08Z) changes two lines each of `GETTING_STARTED.md` and `SECURITY_LIMITATIONS.md` (the macOS CI statement). Merged into P in a scratch worktree (22:40Z): `verify.sh` exit 0 (50 test binaries: 357 passed, 0 failed, 70 ignored) and the native provider script exit 0 (32 binaries: 328 passed, 0 failed, 0 ignored) |
| G | PR #23 open, draft, opened 21:19Z. At 22:44Z: head `56c8f3fa839c`, 3 commits, 14 files (+713/-22), `clean`, 15 of 15 check runs `success`, 0 commits behind `main`. A maintenance change: a monthly, grouped Dependabot configuration that adds the five standalone lockfile directories (`crates/nokitty-oqs`, `fuzz`, `research/provider-probes`, `verification/nokitty-bench`, `verification/nokitty-kani`), an SBOM job that keeps one file per workspace member, `BUILD-INFO.txt` in the release package (`release.yml`, dry run by default), a contributor path to `main`, a support matrix and `docs/maintenance/*`. It edits `dependabot.yml` and two workflow files, all owner-controlled. It supersedes the Dependabot half of handoff 8.5. It does not add the `cargo deny` loop (its `PROVENANCE.md`, section 3, records that gap) and does not mention F-023. It merges clean with every other head. Read here: the file list, the description, `dependabot.yml`, the `supply-chain.yml` diff and the `cargo deny` mentions in `docs/maintenance/`; the rest of its documents was not reviewed |
| P | PR #20 open, draft. At 22:44Z: head `336b7e80d9c1`, 13 commits, 35 files (+10432/-93), `clean`, 0 commits behind `main` (`git rev-list --left-right --count origin/main...HEAD` returns `0 13`), 0 reviews, 0 comments. `main` was merged into it at `1fd6c5290a5b` (a merge commit, pushed as a fast-forward). Since then: the correction commit `0c35113324f4` (F-027, F-028) and the documentation commit `336b7e80d9c1`; the commit that holds this update follows. Its CI is in the paragraph below the verification table |

The owner's answer to D-1 was "P, A, C, D" (6.2). Lane A, with lane D inside it, merged before P, so P is not merged and
F-002 (P0) is still open on `main`. The order P, then C, then E is compatible with the answer, with lane E's own
recommendation (its Q-4: PR #20, #16, #19, #17, then lane E last) and with PR #22 merging before or after P.

**Verification of the merge commit `1fd6c5290a5b`** (clean detached worktree, 2026-12-10T20:46Z to 20:47Z; the native
steps used OpenSSL 3.5.10 built from source in a scratch prefix; recorded in `nkpro-merge-1210-verification.txt`). The
totals cannot be compared with those of 1.3, because lane A's tests came in between.

| Step | Command | Exit | Result |
|---|---|---|---|
| V01, V02 | revision, tree state, toolchain versions | 0, 0 | `1fd6c5290a5b`, clean tree; the toolchain of 1.1 |
| V03 | `unset OPENSSL_DIR; bash scripts/verify.sh` | 0 | "verify.sh: all executed steps passed". 50 test binaries: 355 passed, 0 failed, 69 ignored (summed from the log). "check-vector-provenance: 11 vector files match their provenance manifests". `cargo deny` on the root manifest ok |
| V04 | `bash scripts/check-no-research.sh` | 0 | "ok: no research strings" in the release binary (H-5, H-6) |
| V05 | `OPENSSL_DIR=<3.5.10> bash scripts/ci-provider-openssl.sh` | 0 | 32 test binaries: 325 passed, 0 failed, 0 ignored. "check-mandatory-tests: 325 tests passed, 0 ignored" |
| V06 | `OPENSSL_DIR=<3.5.10> bash scripts/verify-install.sh` | 0 | "verify-install.sh: all steps passed" |
| V07 | `cargo test -p nokitty-cli --locked --test output_cleanup -- --include-ignored` (native) | 0 | 4 passed (a real `RLIMIT_FSIZE` write failure) |
| V08 | `cargo deny --locked --manifest-path <m> check advisories bans licenses sources` for the six manifests that CI does not run | 0 for five; **6 for `fuzz/Cargo.toml`** | five: "advisories ok, bans ok, licenses ok, sources ok". `fuzz`: "advisories ok, bans FAILED, licenses FAILED, sources ok" (F-023). The driver's own status line for V08 says `exit=0` because a shell loop returns the status of its last iteration; the per-manifest `exit=` lines are authoritative |

**CI on `main` at `1cc83b5f17f4`.** 13 check runs: 12 `success` and 1 `failure`, "Scorecard analysis" (job
149496735308). Its log line is `##[error]Only the default branch claude/dreamy-cerf-22mhbs is supported.` That follows
from OA-01: the Scorecard action accepts a `push` run only on the default branch, and the default branch is not `main`.
It is not shown to be a workflow defect; whether the job passes once `main` is the default branch was not established. The push-event runs are CI 48642823159, CodeQL 48642823277 and Supply chain 48642823168
(`success`) and Scorecard 48642823194 (`failure`). `assurance.yml` and `cflite_pr.yml` have no `push` trigger (their `on:`
blocks), so their jobs did not run on that commit; they run on pull requests whose paths match.

**CI on the merge head `1fd6c5290a5b`** (5 workflow runs, all `pull_request`: CI 48644191925, Supply chain 48644191968,
CodeQL 48644192060 and ClusterFuzzLite PR fuzzing 48644191933 `success`; Assurance 48644191972 `failure`). 28 check runs:
25 `success`, 2 `failure`, 1 `skipped` (the weekly mutation job). GitHub's code-scanning check on this head is `success`
("No new alerts in code changed by this pull request"). The two failures come from two tests that this branch added, not
from `main`'s code:

| Job | Cause, from the job log | Finding |
|---|---|---|
| Miri (nokitty-core), job 149501635486 | `keyfile::tests::a_fifo_is_refused_before_it_is_opened` starts the `mkfifo` utility; Miri stops with "unsupported operation: can't call foreign function `posix_spawnattr_init`" | F-027 |
| Coverage (report only), job 149501635567 | `tests/output_cleanup.rs` runs the instrumented CLI under `ulimit -f 1`; its coverage profile is cut to one 512-byte block and the profile merge fails with "no profile can be merged" | F-028 |

Both were reproduced here with the CI commands and corrected in `0c35113324f4` (3.1). The full command of the CI job then ran to completion here on the tree of that commit (`cargo +nightly-2026-12-05 miri test -p nokitty-core --locked`, exit statuses 0 0): 136 passed, 0 failed, 2 ignored (the two tests above), in 40 minutes. The CI result for the corrected head is next.

**CI on the corrected head `336b7e80d9c1`** (pushed 21:49Z; five workflow runs, all `pull_request`: CI 48655731542, Supply chain 48655731665, CodeQL 48655731488, ClusterFuzzLite PR fuzzing 48655731505 and Assurance 48655731651): all five `success`. 28 check runs: 27 `success` and 1 `skipped` (the weekly mutation job). `Verify (ubuntu-24.04)` (job 149542900370): all 17 steps `success`, including step 17, "No research code in the default graph or release binary (H-5, H-6, S10)". `Coverage (report only)` (job 149542900698): `success`. `Miri (nokitty-core)` (job 149542900599): `success`, 21:49:58Z to 22:37:18Z, 47 min 20 s of a limit of 60 (F-029). F-027 and F-028 are therefore corrected in CI as well as here (`nkpro-lanes-1210-late.txt`, section 2).

**Trial merges at 2026-12-10T21:12Z** (`git merge-tree --write-tree --name-only`; the pinned full ids are in
`nkpro-rebaseline-1210.txt`):

| Pair | Exit | Conflicting files |
|---|---|---|
| P with `main`; P with C; P with E; P with F | 0, 0, 0, 0 | none (P with F auto-merges `ACCEPTANCE.md`, `CHANGELOG.md` and `docs/development/ASSESSMENT.md`) |
| `main` with C; `main` with E; `main` with F | 0, 0, 0 | none |
| C with F; E with F | 0, 0 | none |
| C with E | 1 | `docs/decisions/README.md` |

At 21:27Z PR #22 had moved to `154af98315a0` (above). The four trials that involve it were repeated against that head (P here is the local head `0c35113324f4`, which holds the correction of F-027 and F-028): P with F, `main` with F, C with F and E with F, all exit 0 (`nkpro-rebaseline-1210.txt`). Because lane F now changes `crates/nokitty-cli/src/lib.rs`, the merge of F into P was also built and tested in a scratch worktree: `git merge --no-commit --no-ff` exit 0; `unset OPENSSL_DIR; bash scripts/verify.sh` exit 0 (50 test binaries: 357 passed, 0 failed, 70 ignored); `OPENSSL_DIR=<3.5.10> bash scripts/ci-provider-openssl.sh` exit 0 (32 binaries: 328 passed, 0 failed, 0 ignored; "check-mandatory-tests: 328 tests passed, 0 ignored"). The counts are P's own (355, 69; 325, 0) plus lane F's tests.

**Trial merges at 2026-12-10T22:47Z**, after lanes C, E and F had moved and PR #23 (lane G) had appeared (`git merge-tree --write-tree --name-only`; the pinned full ids are in `nkpro-lanes-1210-late.txt`, section 4). Every head is 0 commits behind `main` (P 13 ahead, C 18, E 31, F 9, G 3). Of the 15 pairs, 13 exit 0 and 2 exit 1: C with E (`docs/decisions/README.md`) and C with F (`ACCEPTANCE.md`; new, because lane C's newest commit appends a section to the ledger that lane F also edits). Every pair that includes P exits 0, and so does every pair that includes G. Each of F, E and C was then merged into P in a scratch worktree and the repository's own checks were run on the result (`nkpro-lanes-1210-late.txt`, section 5):

| Merge | `unset OPENSSL_DIR; bash scripts/verify.sh` | `OPENSSL_DIR=<3.5.10> bash scripts/ci-provider-openssl.sh` |
|---|---|---|
| P with F (`d912bc5d1668`) | exit 0; 50 test binaries: 357 passed, 0 failed, 70 ignored | exit 0; 32 binaries: 328 passed, 0 failed, 0 ignored |
| P with E (`c0744c779f4d`) | exit 0; 61 test binaries: 437 passed, 0 failed, 70 ignored; `sovereignty.rs`: 17 passed, 0 failed | exit 0; 34 binaries: 355 passed, 0 failed, 0 ignored |
| P with C (`6385a2f62d1e`) | exit 0; 52 test binaries: 369 passed, 0 failed, 69 ignored | exit 0; 34 binaries: 339 passed, 0 failed, 0 ignored |

Each row is a pairwise check against P, not a check of the lanes together. C with E and C with F conflict, so the second lane of each pair resolves a conflict that no automatic check here covers. P with G was not built: PR #23 changes no Rust source, and its own CI is 15 of 15 `success`.

At 20:51Z, with lane C's earlier head `43d06fef37e0`, P with C and `main` with C conflicted in `ACCEPTANCE.md`,
`verification/nokitty-kani/Cargo.toml` and `verification/nokitty-kani/src/lib.rs` (one crate name created twice, F-024).
Lane C's later push removed those conflicts. A clean trial merge is not a working merge: lane E merged into `main` in a
scratch worktree exits 0 and then fails two of the 17 tests of `crates/nokitty-cli/tests/sovereignty.rs` (F-026; at lane E's head `f5e6941109ce`, resolved at `c0744c779f4d`, see the trial of P with E above).

**Repository settings** (re-read 2026-12-10T20:57Z with `gh api`, read-only): default branch `claude/dreamy-cerf-22mhbs`,
which is 44 commits behind `main` and has none that `main` lacks (`git rev-list --left-right --count` returns `44 0`,
21:17Z); `main` `protected: false`; rulesets `[]`; private vulnerability reporting `{"enabled":false}`; releases 0; tags 0;
topics `[]`; Dependabot alerts, Actions permissions and secret scanning HTTP 403 (unknown); the code-scanning alert list
HTTP 403 (21:12Z). Nothing in 1.5 changed.

**Findings whose state changed since 2026-12-09** (the rows of 3.1 begin with the new state):

| Finding | State at `1fd6c5290a5b` | Evidence |
|---|---|---|
| F-001 | corrected on `main` by lane A: `grep` for the quoted statements in `SECURITY.md`, `docs/security/SECURITY_LIMITATIONS.md` and `README.md` finds none (grep exit 1); `SECURITY.md` line 14 now says that the library and CLI "perform real cryptographic operations". The ledger row for S15 still reads `NOT_STARTED` | `nkpro-rebaseline-1210.txt`, F-001 sections |
| F-006 | open and wider: CI checks the root manifest only, and `fuzz/Cargo.toml` fails (F-023). PR #23 (lane G) adds the five standalone lockfile directories to Dependabot and records the missing `cargo deny` loop in its `PROVENANCE.md`; it does not add the loop | V08; `nkpro-lanes-1210-late.txt`, section 7 |
| F-007 | resolved on `main`: `ci.yml` and `supply-chain.yml` trigger on `push` to `main` and on `pull_request`, with `concurrency` and `cancel-in-progress: true`; P's head has 5 workflow runs, all `pull_request` | the `on:` blocks; `nkpro-ci-on-P-1fd6c52.txt` |
| F-008 | partly resolved: `ROADMAP.md` rows M1 and M2 are updated and `PROJECT_STATUS.md` B-1 is accurate. B-6 still says the description and topics are unset (the description is set; topics are `[]`); M5 and M8 read "Not started". PR #22 changes both files | `nkpro-rebaseline-1210.txt` |
| F-009 | D-2 answered (6.2); lane E adds NK-LONG-001 to 030 | 6.2 |
| F-019 | corrected on `main`: `oid::encode` uses `checked_add` and a maximum arc; `oid::tests::encode_rejects_what_decode_would_reject` asserts the two probe inputs of 12-09 and is `ok` in V03 | `nkpro-rebaseline-1210.txt` |
| F-020 | the script is run by `ci.yml` since lane A merged (step 17 of the Verify job, `ci.yml` line 94), `success` at `1fd6c5290a5b`; no file under `.github` mentions `CARGO_TARGET_DIR`, so the corrected branch is exercised locally only | `git grep`; the steps of job 149501635421 |
| F-021 | not established: the flagged lines are unchanged on `main`; the alert list is unreadable (HTTP 403); D-5 answered, dismissal not done | `nkpro-rebaseline-1210.txt` |
| F-022 | resolved: `crates/nokitty-cli/tests/release_features.rs` lines 78 to 83 choose `otool -L` and `libSystem` on macOS; the macOS job is `success` on `main` (check run 149496735134) and on P's head (149501635387) | `git grep`; the check-run lists |
| F-024 | resolved by lane C's push (its crate was renamed) | the trial merges above |
| F-026 | resolved by lane E (22:44Z): its commit `dd95532` updates the pin after it merged `main`; the 17 `sovereignty` tests pass on the merge of lane E with P | `nkpro-lanes-1210-late.txt`, section 5 |
| F-027, F-028 | corrected in `0c35113324f4`; CI `success` at `336b7e80d9c1` (Miri job 149542900599, Coverage job 149542900698) | the CI paragraph above |
| F-023, F-025, F-029 | new, in 3.1 | |
| F-030 | new with `dbe793f699a3` (1.10), in 3.1 | |

### 1.10 Update of 2026-12-10 from 23:17Z (lane C merged, PR #20 ready for review, decisions D-6 to D-9)

Measured 2026-12-10T23:17Z to 23:38Z. Recorded in `docs/development/evidence/nkpro-escaping-and-lane-c-1210.txt` (section 10).
This section governs where it differs from 1.9 and the earlier sections; the lane rows of 1.9 are not edited.

| Fact | Reading |
|---|---|
| `main` | head `43acbeb7bfa2`, the merge of PR #17 (lane C) by the owner at 23:17:43Z; it had been `1cc83b5f17f4`. Its tree (`c26abdc23f63`) is the tree of lane C's head `6385a2f62d1e` |
| PR #20 (P) | the owner marked it ready for review at 23:19:11Z (issue event `ready_for_review`); at that time head `336b7e80d9c1`, `clean`, 0 reviews, 0 comments. The branch has since received `dbe793f699a3` (below), pushed before the document commit that holds this section |
| PR #21 (lane E) | `dirty` against `main`: conflict in `docs/decisions/README.md` (the pair C+E of 1.9) |
| PR #22 (lane F) | `dirty` against `main`: conflict in `ACCEPTANCE.md` (the pair C+F of 1.9) |
| PR #23 (lane G) | `clean` against `main` |

**Order.** D-1 was answered "P, A, C, D". Lane A merged before P and now lane C has too. The merge of P with `main` at
`43acbeb7bfa2` is textually clean and its merged tree passes (below), so the order did not hurt P; it moved the open
conflicts onto lanes E and F, as the pairs of 1.9 predicted. The order stays the owner's to change.

**Code commit `dbe793f699a3` (decision D-8, 6.2).** The text report of `nokitty assess` writes the six invisible format
characters U+00AD, U+200B to U+200D, U+2060 and U+FEFF as `\u{..}` escapes (JSON: `\uXXXX`) and writes a backslash as two,
so a name that holds the text `\u{1b}` and a name that holds the escape character no longer print alike and the text can
be decoded back to the exact name. Five files change (343 insertions, 19 deletions): `crates/nokitty-assess/src/report.rs`,
`crates/nokitty-assess/tests/assess.rs`, `crates/nokitty-cli/tests/assess_cli.rs`, `CHANGELOG.md` and
`docs/development/ASSESSMENT.md`. No dependency, lockfile, workflow or single-owner file changes. Six tests are new: three
unit tests (the backslash is doubled; the six characters in text and JSON, with the characters next to them left alone; a
round trip over the 30,941 strings of at most four characters from a 13-character alphabet that decodes every output back to
its input and finds no two inputs with the same output), two integration tests (an oracle written in the test, and ten
names that differ only in an invisible character or a backslash, which print ten different text reports and ten different
JSON reports) and one CLI test with files on disk. Not covered, and stated in the changelog and in `ASSESSMENT.md`: other
Unicode format characters (U+2061 to U+2064, variation selectors, tag characters), and a legitimate zero width non-joiner
or joiner (Persian, Indic scripts, emoji sequences) is shown as an escape. The six characters are the list the owner
approved; it is not a claim that every invisible character is covered.

| Step | Command | Exit | Result |
|---|---|---|---|
| fail-before | the previous `is_unsafe_char` and `plain` spliced under the new tests; `cargo test -p nokitty-assess --locked --lib`, `... --test assess`, `cargo test -p nokitty-cli --locked --test assess_cli` | 101, 101, 101 | unit tests: 13 passed, 3 failed (the three new ones); integration: 19 passed, 2 failed (the two new ones); CLI: 7 passed, 1 failed (the new one). The previous behaviour printed `a\u{1b}b` for both a name that holds the text and a name that holds the character. The file was restored and compared with `cmp` |
| pass-after | `unset OPENSSL_DIR; bash scripts/verify.sh` (fmt, check, clippy `-D warnings`, test, doc, `check-docs.sh`, vector provenance) | 0 | 50 test binaries: 361 passed, 0 failed, 69 ignored |
| native | `OPENSSL_DIR=<3.5.10 prefix> bash scripts/ci-provider-openssl.sh` | 0 | 32 binaries: 326 passed, 0 failed, 0 ignored; `check-mandatory-tests`: 326 passed, 0 ignored |
| deny | `cargo deny --locked check advisories bans licenses sources` (root manifest, cargo-deny 0.22.3) | 0 | advisories, bans, licenses, sources ok |
| merged tree | P `dbe793f699a3` merged with `main` `43acbeb7bfa2` in a scratch worktree; `verify.sh`; the native script | 0; 0; 0 | `verify.sh`: 52 binaries, 375 passed, 0 failed, 69 ignored. Native: 34 binaries, 340 passed, 0 failed, 0 ignored. Against the trial of 22:44Z (P `336b7e80d9c1` with lane C's head: 369 and 339) exactly the six new tests are added to the first and the CLI test to the second, and none is lost |

`VERIFIED_LOCAL` for D-8 on one host (this one). The change has had author testing only: no reviewer agent read it, and it
has no independent review.

**CI of `dbe793f699a3`** (read 23:34Z; the six `pull_request` workflow runs were created at 23:26:42Z on the merge ref, which
now contains lane C): CI, ClusterFuzzLite PR fuzzing, CodeQL, Math assurance (a workflow that lane C added; its result was
read, its content was not reviewed) and Supply chain are `success`; Assurance was `in_progress` (its Miri job started at
23:26:46Z). 29 check runs `success`, 1 `skipped`, 1 `in_progress`. This is the first Miri run on a merge ref that contains
lane C (F-029). The head that holds this section replaces that head, so these runs are cancelled and rerun: the final result
is in the check runs of the pull request, not in this file.

**New finding F-030: P and lane E conflict in `crates/nokitty-assess/src/report.rs`** (3.1; handoff 8.12). Lane E's commit
`adad0f5` copied this branch's file as it was at `336b7e80d9c1`, and D-8 changed the same functions. In a scratch worktree
the merge of lane E into P stops in that one file; taking P's file leaves no conflict, and the result passes `verify.sh`
(61 test binaries: 443 passed, 0 failed, 70 ignored) and the native script (34 binaries: 356 passed, 0 failed, 0 ignored).

**Trial merges at 23:31Z** (`git merge-tree --write-tree --name-only`, every head 19 commits behind the new `main`): `main`
with P, with G and the pairs P+F, P+G, E+F, E+G, F+G exit 0; `main` with E conflicts in `docs/decisions/README.md`, `main`
with F in `ACCEPTANCE.md`, and P with E in `crates/nokitty-assess/src/report.rs` (new).

**Miri durations read at 23:27Z (F-029).** Lane F `d912bc5d1668`: 51 min 35 s; lane C `6385a2f62d1e` (its tests thinned):
46 min 19 s; lane E `c0744c779f4d`: 47 min 43 s; all `success`, none at the 60-minute limit. P `336b7e80d9c1` took 47 min 20 s.

## 2. Reconciliation of existing initiatives

### 2.1 Initiative inventory

| Initiative | Defined in | ID family | Owner lane | State at the base revision |
|---|---|---|---|---|
| M0 foundation | `REQUIREMENTS.md`, `ACCEPTANCE.md` | NK-FND-001 to 023 (23) | Agent 01 | 12 rows `VERIFIED_CI`, 1 `VERIFIED_LOCAL`, 10 `IMPLEMENTED` per the ledger |
| v0.1 frozen scope | `specifications/RELEASE_V0_1.md`, ADR-0110 | S1 to S17 | all; owner authorizes | Agent 02's ledger view holds `IN_PROGRESS` rows; Agent 03's integration record adds evidence (2.4) |
| Architecture and invariants | `specifications/ARCHITECTURE_REQUIREMENTS.md`, `SECURITY_INVARIANTS.md`, `POLICY_ENGINE.md` | NK-ARCH (14), NK-INV (20), NK-CRYPTO (40 ids, 001 to 058), NK-VERIFY (9 ids, up to 060), NK-POL (14) | Agent 03 | ADR-0101 to 0111 accepted by the owner 2026-12-04. No per-requirement ledger rows |
| Provider engineering | `docs/development/PROVIDER_REQUIREMENTS.md` | NK-PROV-001 to 024 | Agent 02 | Tracked in its own table with non-canonical status words (F-015) |
| Hardening items | `docs/development/OPUS_TO_HAIKU_CONTRACT.md` | H-1 to H-15 | Agent 01 | 2.3. "GOAL 1" is cited by one script header (`scripts/verify-install.sh`, "GOAL 1 H-07") and is defined in no document of the repository on any branch; it is read here as the H-1 to H-15 programme |
| Assurance programme (lane A) | PR #16 | none of its own; cites NK-VERIFY-050, NK-PROV-014 | Agent 01 | **Merged** 2026-12-10 (PR #16, `1cc83b5f17f4`). Open on `main`: the R2 review items (3.5) and the F-021 alerts. CI on `main` is green except Scorecard (OA-01) (1.9). 12-09: open, draft; its head had two failed runs and one running (1.6) |
| Defensive assessment (lane B) | `REQUIREMENTS.md`, ADR-0201 | NK-DEF-001 to 030 | Agent 01 under Agent 02's CLI contract | **Merged** (PR #18). Ledger rows are on `main` |
| Mathematical assurance (lane C) | `docs/assurance/MATH_ASSURANCE_PLAN.md` on PR #17 | NK-MATH-001 to 020 | Agent 01 lane, Agent 03 for contracts | **Merged 2026-12-10T23:17:43Z as `43acbeb7bfa2` (1.10).** Before that: open, draft, `clean` against `main` since the lane merged `main` (head `b1175eac3a64`). The ledger section its plan cites was absent from the branch at `1e009389936b` and is present from `dd3fef93c270` on (finding F-010, resolved by the lane). 12-10: head `6385a2f62d1e` (22:44Z); the lane merged `main` and renamed its Kani crate (F-024); `clean` against `main` and P, in conflict with lane E in `docs/decisions/README.md` and with lane F in `ACCEPTANCE.md`; its Miri job was cancelled at the limit on `0b7fcafb829b` and its newest commit thins the tests under Miri (F-029) (1.9) |
| NK-AMATH (lane D) | `docs/assurance/ADVANCED_MATH_ASSURANCE.md` on PR #19 | NK-AMATH-001 to 020, registered in its ledger | Agent 01 lane, Agent 03 for review (its OA-2, OA-6, OA-7) | **Merged** 2026-12-10 into lane A's branch (PR #19, `ffae96a61f3f`) before lane A merged, so it is on `main`. It extends NK-MATH and states its own merge order (its OA-1: PR #16, then PR #19; PR #17 independent) |
| Longevity (lane E) | `docs/roadmap/NK-LONG_TRACEABILITY.md` on PR #21 | NK-LONG-001 to 030 | lane E | Open, draft, head `c0744c779f4d`, 0 commits behind `main` since 20:46Z. Its own `sovereignty` tests failed on a merge with `main` at `f5e6941109ce` (F-026); its commit `dd95532` updates the pin and the tests pass (1.9) |
| Documentation alignment (lane F) | PR #22 | none (documentation maintenance, per its description) | lane F | Open, not draft; changes top-level and assessment documents and, from its fifth commit on, CLI code and tests (1.9); its diff was not reviewed here |
| Maintenance (lane G) | PR #23 | none (maintenance, per its description) | lane G; the workflow and `dependabot.yml` edits need the owner | Open, draft, `clean`, 15 of 15 check runs `success` (1.9). Covers the Dependabot half of handoff 8.5 and the SBOM naming; no `cargo deny` loop. Only part of its diff was read here |
| Legacy "Proposed" list | `REQUIREMENTS.md`, last section | NK-PRO-001 to 015 | Agents 02, 03, owner | Proposed, never approved. Collides with the directive's NK-PRO-001 to 030 (F-009) |
| This directive | owner message of 2026-12-09 | NK-PRO-001 to 030 | owner | Defined only in the message. Written here as `NK-PRO-Dnnn` (provisional notation, 2.6) |
| Review obligations | `GOVERNANCE.md`, `docs/development/AGENT_03_REVIEW.md`, `docs/security/FFI_REVIEW.md`, ACCEPTANCE "Agent 03 integration record" | none | Agents 02, 03; owner | Agent reviews exist. No independent human review (section 9) |
| Owner-side actions | `PROJECT_STATUS.md` B-1 to B-7; lane D's OA-1 to OA-10; owner decisions in `ACCEPTANCE.md` | B-1 to B-7, OA-n | owner | Section 7 re-verifies each against the API and merges them into one register |

### 2.2 The twelve reconciliation questions of the directive

Update 2026-12-10: items 1, 4, 10 and 11 were written while F-001 was open on `main` and lane A was unmerged. F-001 is now corrected on `main` and `PROJECT_STATUS.md` B-1 is accurate (1.9). Read those items with that change.

1. **Overlaps.** Mathematical assurance appears four times: lane B's NK-DEF-015 ("integrated with existing research
   infrastructure"), lane C's NK-MATH-001 to 020, lane D's NK-AMATH-001 to 020 (which extends lane C) and the
   directive's NK-PRO-D005. Execution has one home per layer: lane C for models and proofs, lane D for exact bounds and
   safety budgets. Vulnerability reporting appears as NK-FND-013, `PROJECT_STATUS.md` B-2, NK-DEF-023 and NK-PRO-D020:
   one owner action (OA-03). Cost control appears as NK-DEF-025, NK-DEF-026 and NK-PRO-D024. Independent review appears as
   NK-DEF-029, NK-AMATH-015, NK-PRO-D019 and the review obligations of `GOVERNANCE.md`. The "lanes A and B rewrote SL-1
   differently" overlap that existed before PR #18 is now settled in lane A's favour: lane A merged `main` and `main`
   with A merges clean (1.7); `main` itself still carries the older text (F-001).
2. **Duplicates.** Legacy NK-PRO-001 to 015 duplicate the NK-ARCH, NK-INV, NK-CRYPTO and NK-POL families (Appendix B).
   `REQUIREMENTS.md` states that identifiers are stable, so the legacy list is mapped, not removed.
3. **Prerequisites.** 2.5.
4. **Release blockers.** Only a failure of a `RELEASE_V0_1.md` section 1 criterion blocks v0.1 (its section 4). 2.4 lists
   them. On `main` today, S15 is `FAILED` (F-001).
5. **Long-term research.** The deferred list of `RELEASE_V0_1.md` section 2, lane C's NTT model, timing tests, hardness
   estimates and theorem-prover work on the Rust implementation (its section 2 marks them "Not implemented",
   "Deferred" or "Rejected for now"), and the NK-AMATH items its own table marks as dependent on unmerged work or on
   owner decisions (`REQUIRED AFTER EXISTING DEPENDENCIES`, e.g. AM-23). None is a v0.1 blocker.
6. **Existing agents.** 6.1.
7. **Owner authorization.** Section 7.
8. **Already verified.** On `main`: eight green check runs (1.4); `VERIFIED_CI` rows NK-FND-001 to 008, 014, 019 to 022 per
   `ACCEPTANCE.md`. On this branch, `VERIFIED_LOCAL`: the corrections F-002 to F-005, F-012, F-013, F-016, F-020 (section 3).
9. **Lacking evidence.** H-7, H-9, H-11 and H-12 have no implementation on `main` (2.3). S13 and S14(b) are partial. The
   OpenSSL signing-key fingerprint pin is unverified against its publisher (S16). Per-requirement ledger rows do not
   exist for NK-ARCH, NK-INV, NK-CRYPTO, NK-VERIFY, NK-POL or NK-PROV (F-015).
10. **Obsolete.** `ROADMAP.md` lines 13 to 41 list M1 to M7 as "not started" although the owner merged PR #6 and PR #7. `PROJECT_STATUS.md` B-1 says `main` is `5f4788d` and identical to the default
    branch (it is `83b8526`, seven commits ahead), B-6 says the repository description is unset (it is set), and it lists
    architectural decisions that ADR-0101 to 0111 resolved. `REQUIREMENTS.md` states that M0 is the only milestone with
    approved requirements, which ADR-0110 supersedes for v0.1 (F-008).
11. **Contradictions.** `SECURITY.md` lines 13 to 14 and `SECURITY_LIMITATIONS.md` section 1 (line 8) and SL-8 (line 23)
    state that no cryptographic operation exists and no provider is a dependency, while `README.md` lines 47 to 58, SL-1
    (line 16 of the same file) and the code state the opposite (F-001). The directive's NK-PRO-001 to 030 contradict the
    legacy NK-PRO-001 to 015 (F-009). `PROJECT_STATUS.md` B-1 says Dependabot PRs #1 and #3 were retargeted to `main`;
    PR #1 reports base `claude/dreamy-cerf-22mhbs` (1.6).
12. **Unclear acceptance criteria.** S2 ("exit codes are as specified") is satisfied only for the statuses the CLI can
    produce (0, 2, 3, 5, 6, 7, 8 are provoked in `exit_codes.rs`; 4, 9, 10, 70 need fault injection). `PUBLIC_API.md`
    section 6 does not specify argument encoding, non-regular input files or output cleanup (F-018). H-13 asks for ledger
    columns "command, commit, result, evidence link" for S1 to S17; the ledger rows have "Evidence" and "Gap" columns.

### 2.3 Hardening items H-1 to H-15 on `main`

Checked by reading the `main` tree (`git show origin/main:...`, `git grep`) unless a command is given.

| Item | Requirement (short) | State on `main` | Basis |
|---|---|---|---|
| H-1 | workspace members, SUBSYSTEMS pointer | `IMPLEMENTED` | seven members at `1fd6c5290a5b` (the five of 12-09 plus `verification/nokitty-amath` and `verification/nokitty-properties`); `nokitty-oqs` and `fuzz` are excluded by design |
| H-2 | per-crate `forbid(unsafe_code)` in core, facade and CLI | **`IN_PROGRESS`**: core only | The facade, CLI library, CLI binary and `nokitty-assess` roots lacked the attribute. Corrected on P with an enforcing test (F-005, `VERIFIED_CI` at `7b3ee614249f`) |
| H-3 | pinned, signature-verified OpenSSL build | `IMPLEMENTED` | `scripts/ci-build-openssl.sh` (tarball SHA-256 and OpenPGP signature). Key fingerprint not cross-checked against the publisher (S16 gap, OA-10) |
| H-4 | non-blocking research job | `VERIFIED_CI` | check run "Research liboqs cross-provider (non-blocking)" success on `83b8526` |
| H-5 | dependency-graph assertions | `VERIFIED_CI` | `dependency_policy.rs` in `cargo test --workspace`; `check-no-research.sh` (B07, V07 re-run) |
| H-6 | release-feature assertions | `IMPLEMENTED`, run inside `cargo test` | `release_features.rs`; a separate H-6 workflow job is absent (the ledger says so). The shell check was unreliable when `CARGO_TARGET_DIR` was set (F-020, corrected on P) |
| H-7 | `expose_secret` call-site audit with committed baseline | **`NOT_STARTED`** | no script, workflow or test counts call sites (`git grep` over `scripts/`, `.github/`, `crates/*/tests/`) |
| H-8 | nightly sanitizers, fuzzing, Miri | `IMPLEMENTED` on `main` since lane A merged (12-09: `NOT_STARTED`) | `assurance.yml`, `cflite_pr.yml` and `cflite_batch.yml` exist. On P's head `1fd6c5290a5b` the six fuzz jobs, ASan, TSan and Kani are `success` and Miri failed because of P's own test (F-027, corrected). `assurance.yml` has no `push` trigger, so none of it ran on the push to `main` (1.9). Executed here: the Miri step only |
| H-9 | standards re-verification checklist in the release PR template | **`NOT_STARTED`** | `.github/pull_request_template.md` has no standards checklist |
| H-10 | reference model in CI | `VERIFIED_CI` | check run "Reference model (nokitty-refmodel)" success |
| H-11 | `deny.toml` bans for `oqs`, `oqs-sys`, `openssl-src`, `ring`, `aws-lc-rs`, `ml-kem`, `ml-dsa` | **`NOT_STARTED`** | `deny.toml` has `deny = []`. Lane A's edit keeps "No crates are banned" |
| H-12 | secret-scanner allowlist for test vectors | `NOT_STARTED` | no scanner configuration in the tree; whether secret scanning is on is unknown (1.5) |
| H-13 | ledger row per S1 to S17 | `IN_PROGRESS` | rows exist in Agent 02's view, not in the requested columns |
| H-14 | OpenSSL and liboqs attribution | `IMPLEMENTED` | rows exist in `THIRD_PARTY_LICENSES.md` ("Not incorporated"); review of wording outstanding (S17 gap) |
| H-15 | `SECURITY_LIMITATIONS.md` update | `IMPLEMENTED` on `main` since lane A merged (12-09: **`FAILED`**) | F-001 corrected: the contradicting statements are gone (1.9). An accuracy review by Agent 03 is not recorded, and the ledger row for S15 still reads `NOT_STARTED` |

Re-read at `1fd6c5290a5b` (1.9): H-7, H-9, H-11 and H-12 are still `NOT_STARTED`. H-7: `git grep -l expose_secret` over `scripts`, `.github` and `tools` finds no file (exit 1). H-9: `.github/pull_request_template.md` has no standards re-verification checklist (the one match for "standard" is the review-type box "Standard review (non-security change)"). H-11: `deny.toml` still has `deny = []`. H-12: `git ls-files` matched against gitleaks, secret, trufflehog and detect-secrets lists only source, test and specification files about secret handling and no scanner configuration. All 69 `uses:` lines in .github/workflows are pinned to 40-hex commit SHAs (13 distinct pairs).

### 2.4 The v0.1 criteria S1 to S17: evidence and gaps

`RELEASE_V0_1.md` section 1 makes all seventeen mandatory; section 4 says only a failure of one of them blocks the release;
section 5 requires the ledger evidence, Agent 03 sign-off on S3, S4 and S6 to S11, and owner authorization. Evidence below
is limited to what the ledger records, the check-run API and the executions on this branch. Rows written on 2026-12-09 that place content "on lane A" refer to content that is on `main` since 2026-12-10 (1.9).

| # | Evidence now | Remaining gap (all are release blockers unless the criterion is met) |
|---|---|---|
| S1 | Eight green check runs on `main` (1.4); `verify.sh` exit 0 on P (V04) | The criterion binds to the release commit. None is chosen |
| S2 | `verify-install.sh` exit 0 (V06). Exit statuses 0, 2, 3, 5, 6, 7, 8 are provoked by `exit_codes.rs`. P adds regression tests for the statuses 2 and 7 paths of F-002 to F-004 | `PUBLIC_API.md` section 6 amendments for the new argument, input-type and output-cleanup behaviour (F-018, handoff 8) |
| S3 | Contract equals `contract.rs`; compile-fail doctests for grants and secrets (ledger) | Agent 03 sign-off outstanding |
| S4 | Runtime version gate; native jobs on 3.5.10 and 4.1.1 green on `main`; native run V05 exit 0 | Agent 03 sign-off; ACVP breadth (lane A adds RFC 5869 and Wycheproof AES-GCM vectors, not executed here) |
| S5 | `nokitty providers`; `nk_inv_002_*` ported | CLI output not captured as a record |
| S6, S7, S8 | ACVP and KAT subsets through facade and provider (`acvp.rs`, `acvp_runtime.rs`, `kat_internal.rs`); 268 native tests pass (V05) | Full vector sets and RFC 5869 appendix A.2/A.3 are on lane A. Agent 03 sign-off |
| S9 | 15 core invariants and 22 facade enforcement tests ported | Migration and recovery tests stay in the reference model by design (Agent 03 decision) |
| S10 | `release_features.rs`; `check-no-research.sh` exit 0 (V07 re-run) | Separate H-6 CI job absent |
| S11 | `Secret<T>`, redaction and compile-fail tests; `dependency_policy.rs` (4 tests) | H-7 audit absent (2.3) |
| S12 | `negative.rs` (12 tests, N-1 to N-9, N-12, N-15), N-10, N-11, N-13, N-14 covered elsewhere | Completeness against `VERIFICATION_STRATEGY.md` section 3 is asserted by the ledger, not mechanically checked |
| S13 | `crates/nokitty/tests/vectors/*.provenance.toml`; `tools/extract_vectors.py` reproduces vector files | Mechanical provenance check is on `main` since lane A merged (`scripts/check-vector-provenance.sh`, run by `verify.sh`: "11 vector files match their provenance manifests" in V03, 12-10) |
| S14 | (a) `openssl` CLI interop: 4 ignored tests passed on 4.1.1; native jobs cover both runtimes. (b) research job green and non-blocking | Interop record not captured as an artifact |
| S15 | 12-09: `FAILED` on `main` (F-001). 12-10: the contradicting statements are gone from `SECURITY.md`, `SECURITY_LIMITATIONS.md` and `README.md` (1.9) | The ledger row still reads `NOT_STARTED`; no accuracy review by Agent 03 is recorded; no guard fails `check-docs.sh` if the statements return (`git grep` in `scripts/` finds none) |
| S16 | The written criterion (`specifications/RELEASE_V0_1.md` S16): a documented pinned OpenSSL build (version, tarball SHA-256, signature check) and a toolchain pin. Present: the pinned tarball SHA-256 and the OpenPGP signature check (H-3). Supporting evidence beyond the criterion: E-1 (3.3), and lane A's job "Reproducible CLI build" (`scripts/check-reproducible.sh`: two builds on one runner image, `success` on `main` and on P's head; its digests were not read here) | Key fingerprint cross-check against the publisher (OA-10). Owner decision 2026-12-10: keep S16 as written; bit-for-bit reproducibility is a goal, not a v0.1 claim (`docs/architecture/SUPPLY_CHAIN.md` section 4). Cross-host reproducibility not established |
| S17 | Check run "Dependency policy (cargo-deny)" success; `cargo deny` exit 0 on all four manifests (V09, 12-09). At `1fd6c5290a5b` six manifests that CI does not run were checked: five exit 0 and `fuzz/Cargo.toml` exits 6 (F-023) | Attribution wording review; CI covers one manifest (F-006, F-023) |

### 2.5 Dependency model

Layers and edges (an edge means "cannot be accepted before"):

| Layer | Content | Depends on |
|---|---|---|
| L0 Settings and decisions (owner) | default branch, protection, vulnerability reporting, ID namespace, merge order | none |
| L1 Foundation | toolchain pin, lockfile, `verify.sh`, CI baseline, docs check (NK-FND) | L0 for enforcement only |
| L2 Contracts (Agent 03) | ADR-0101 to 0111, specifications, NK-ARCH, NK-INV, NK-CRYPTO | L1 |
| L3 Implementation (Agent 02) | provider, facade, CLI (S2 to S11) | L2 |
| L4 Assurance | KAT and ACVP, negative suite, interop, mutation, fuzzing and sanitizers (lane A), mathematical checks (lanes C, D), isolation and dependency policy (S10, S11, S17), reproducibility (S16, E-1) | L3 |
| L5 Release readiness | accurate limitations (S15), CI green on one commit (S1), release signing and provenance, owner authorization, external review recorded | L4, L0 |
| L6 Practical utility (lane B, merged) | read-only assessment, later inventory, migration and recovery assessment | L1, ADR-0201; independent of L3 cryptography because it performs no cryptographic operation |
| L7 Research | NTT model, timing tests, hardness estimates, NK-AMATH extensions, hybrid constructions | L2 contracts and owner approval |

Critical path to an experimental v0.1 (12-10): L0 (OA-01 to OA-03) in parallel with L4 completion (the S16 fingerprint
check, the S17 gap of F-006 and F-023, the Agent 03 sign-offs), then one release commit with S1 to S17 evidenced, then
owner authorization. Lane A is merged; its open items are the R2 review items and the F-021 alerts. P carries the one P0
correction that is not yet on `main` (F-002). Lanes C, D and E are not on this path.

### 2.6 Identifier namespace (decision D-2 in section 6, OA-07)

`REQUIREMENTS.md` already defines NK-PRO-001 to 015 (legacy, "Proposed"; NK-PRO-010 is "Dependency discovery"). The
directive defines NK-PRO-001 to 030 with different meanings (NK-PRO-010 is "Reproducible builds"). Until the owner
decides, this document and `scripts/repro-build-check.sh` write directive items as `NK-PRO-D001` to `NK-PRO-D030` and
legacy items as `NK-PRO-0nn (legacy)`. No requirement file is changed. Decision D-2 was answered on 2026-12-10: keep the legacy items and write directive items as `NK-PRO-Dnnn` (6.2). Lane E (PR #21) registers a further family, NK-LONG-001 to 030, with its own annex (`docs/roadmap/NK-LONG_TRACEABILITY.md`); neither answer addresses it.

### 2.7 Mapping of the directive's thirty requirements

"Maps to" lists existing identifiers. "State" uses the ledger vocabulary and is a proposal, not a ledger entry.

| Item | Directive title | Maps to | State and basis |
|---|---|---|---|
| D001 | Authoritative project baseline | NK-FND-016, NK-FND-020, H-13 | `IN_PROGRESS`. Section 1 records the baseline; ledgers are stale in places (F-008) |
| D002 | Consolidated roadmap | `ROADMAP.md`, `RELEASE_V0_1.md`, sections 2 and 5 | `IN_PROGRESS`. Proposal; `ROADMAP.md` not edited |
| D003 | Architecture quality | NK-ARCH-001 to 014, ADR-0108, H-1, H-2, H-5 | `IN_PROGRESS`. NK-ARCH-002 `VERIFIED_CI` on P at `7b3ee614249f` (F-005) |
| D004 | Cryptographic standards | NK-CRYPTO-*, `STANDARDS_REGISTER.md`, H-9, S4, S6 to S8 | `IN_PROGRESS`. H-9 absent; primary standards not consulted here |
| D005 | Mathematical integrity | `MATHEMATICAL_SECURITY_MODEL.md`, reference model, NK-MATH-* (lane C), NK-AMATH-* (lane D) | `IN_PROGRESS` on lanes C and D. Both are on `main` (D since 20:41Z, C since 23:17:43Z, 1.10); the Lean, Kani and differential-test lanes were not executed here, so this document asserts no machine-checked property of `main` |
| D006 | Secure implementation | NK-INV-007, NK-ARCH-002, NK-FND-021, S11, S12 | `IN_PROGRESS`. F-002 to F-005, F-012, F-013: regression tests `ok` in CI on P at `7b3ee614249f` (`VERIFIED_CI`); F-019 corrected on `main` by lane A (12-10). F-027 and F-028 were defects of P's own tests, corrected in `0c35113324f4` |
| D007 | Public API quality | `PUBLIC_API.md`, lane A API gate | `IN_PROGRESS`. Lane A's API snapshot gate is on `main` (job "Public API snapshot (nokitty, nokitty-core)" is `success` on P's head). Specification gaps F-018 |
| D008 | Comprehensive assurance | NK-VERIFY-*, `TESTING.md`, H-8, lane A | `IN_PROGRESS`. Mutation evidence on P is manual (E-2). Lane A is merged: fuzz, Miri, sanitizer and Kani jobs exist, and 25 of 28 check runs are `success` on P's merge head, the two failures being P's own tests (F-027, F-028). The F-021 alerts are not shown to be closed |
| D009 | Supply-chain security | NK-FND-007, 008, 019; NK-VERIFY-040, 041; H-3, H-11; S16, S17 | `IN_PROGRESS`. F-006, F-023, H-11 |
| D010 | Reproducible builds | S16, `SUPPLY_CHAIN.md` section 4 | `VERIFIED_LOCAL` for the claim of E-1 only (one host); cross-host reproducibility not established. The owner kept S16 as written (6.2). Lane A's job "Reproducible CLI build" is `success` on `main` |
| D011 | Release integrity | `SUPPLY_CHAIN.md` section 5, `RELEASE_V0_1.md` section 5 | SBOM `VERIFIED_CI` (NK-FND-019). Signing and provenance `NOT_STARTED`; no release is authorized |
| D012 | Reliability | `RESOURCE_LIMITS.md`, `ERROR_CONTRACT.md` | `IN_PROGRESS`. F-003, F-004, F-012 `VERIFIED_LOCAL` |
| D013 | Privacy | NK-ARCH-010, NK-ARCH-012, NK-DEF-007, NK-DEF-018 | `IN_PROGRESS`. No executable test that the release CLI performs no network access |
| D014 | Practical usefulness | NK-DEF-004 to 009, 017, 030; S2 | `IMPLEMENTED` on `main` (lane B merged). The `Verify` job is green on `main`; the ledger rows on `main` carry their own status words (NK-DEF-006 is `VERIFIED_LOCAL` on `main`; P records `VERIFIED_CI` at `7b3ee614249f`). Defects F-012 and F-013 corrected on P |
| D015 | Scientific reproducibility | NK-DEF-022, 024; NK-MATH reproducibility document; S13 | `IN_PROGRESS` |
| D016 | Citation integrity | `STANDARDS_REGISTER.md`, NK-DEF-027 | `IN_PROGRESS`. Lanes B, C and D each record primary sources they could not read |
| D017 | Documentation consistency | NK-FND-014, 022; S15; H-15 | `IN_PROGRESS`. F-001 corrected on `main` (12-10); F-008 partly resolved |
| D018 | Community readiness | NK-FND-015; `CONTRIBUTING.md`, templates | `IMPLEMENTED`. No `CODEOWNERS`; reporting channel disabled |
| D019 | Independent review | `GOVERNANCE.md`, NK-DEF-029, NK-AMATH-015 | `BLOCKED_EXTERNAL`. No external human review exists |
| D020 | Vulnerability management | NK-FND-013, B-2, NK-DEF-023 | `BLOCKED_EXTERNAL`. `{"enabled":false}` |
| D021 | Maintainability | ADR-0108, `dependency_policy.rs` | `IN_PROGRESS`. Lanes A, C and D added crates, workspaces and lockfiles to `main` (seven workspace members before lane C merged; not re-counted since) |
| D022 | Platform accuracy | SL-8 (SL-10 in the 12-09 numbering), B-5 | `IMPLEMENTED`: claims state Linux x86-64 only (SL-8 since lane A's rewrite). The macOS and Linux arm64 jobs are non-blocking and `success` on `main` and on P's head since F-022 was corrected (1.9) |
| D023 | Accessibility | NK-DEF-019 to 021 | `NOT_STARTED`: plain-text output, no colour dependence, no tests, no Spanish. P adds control-character neutralization, which removes one terminal-injection route (F-013) |
| D024 | Financial sustainability | NK-DEF-025, 026; ADR-0003 | `IN_PROGRESS`. No cost introduced here; F-007 |
| D025 | Governance | `GOVERNANCE.md`, `AGENTS.md` | `IMPLEMENTED` as text; enforcement `BLOCKED_EXTERNAL` (no protection) |
| D026 | Completion discipline | `RELEASE_V0_1.md` section 4, section 5 here | `IN_PROGRESS` |
| D027 | Evidence integrity | `CLAUDE.md` conventions, ledger rules, section 10 | `IN_PROGRESS` |
| D028 | Defensive identity | NK-DEF-002 | `IN_PROGRESS`. Single-owner documents not edited (lane C also defers it, NK-MATH-019) |
| D029 | Open-source accessibility | NK-FND-010 | `IMPLEMENTED`. API reports `Apache-2.0`; `LICENSE` unmodified per ledger |
| D030 | Expert scrutiny readiness | composite of D001 to D029 | `IN_PROGRESS` |

None of these is declared complete.

## 3. Findings, experiments and reviews

### 3.1 Findings register

Priorities are those of the directive's Part 36 (P0 release-blocking correctness, P1 essential assurance, P2 practical
benefit, P3 maintainability, P4 research). "Disposition" says what was done; the parenthesis gives the verification state in
the ledger vocabulary. The regression tests of the corrections on P ran in CI on `7b3ee614249f` (1.8): a correction whose test is `ok` there is `VERIFIED_CI`; F-016 concerns a script that no workflow runs and stays `VERIFIED_LOCAL`; F-020's script has been run by `ci.yml` since lane A merged, but without `CARGO_TARGET_DIR`, so the corrected branch of F-020 stays `VERIFIED_LOCAL` (1.9). The identifiers F-002, F-004,
F-012 and F-013 are cited from test sources and from the ledger row of NK-DEF-006. Rows F-001, F-006 to F-009, F-019, F-021 and F-022 begin their Disposition cell with the state of 2026-12-10 (1.9); F-023 to F-028 are new. Limitation identifiers (SL-n) in rows written on 2026-12-09 use the numbering of `main` at `83b8526978fa`; lane A's rewrite renumbered them (platform scope is now SL-8, the disabled reporting channel SL-13).

| ID | Finding and evidence | Pri | Disposition | Check | Owner |
|---|---|---|---|---|---|
| F-001 | **Security statements on `main` contradict the implementation and each other.** `SECURITY.md` lines 13 to 14: "The current release implements no cryptographic operations". `docs/security/SECURITY_LIMITATIONS.md` section 1 (line 8): the executable "performs no cryptographic operation" and SL-8 (line 23): "No provider (OpenSSL, liboqs) is a dependency", while SL-1 (line 16) of the same file, `README.md` lines 47 to 58 and the code say the opposite. `RELEASE_V0_1.md` S15 and H-15 require this document to be accurate | P0 | **12-10: corrected on `main` by lane A's merge (1.9).** 12-09: open on `main` (`FAILED`). Lane A rewrites both documents (its `SECURITY.md` line 14 states that real operations exist); it was not merged then. Single-owner files, so not edited here. The replacement text of handoff 8.1 was not needed | none feasible beyond review; handoff 8.1 proposes a `check-docs.sh` guard | owner, Agent 03 |
| F-002 | **The CLI rewrote non-UTF-8 arguments.** The binary converted its arguments with a lossy conversion that replaces each invalid byte with U+FFFD, so a command could read or create a file other than the one named, and two different names collapsed into one. Reproduced on the baseline by the failing tests of E-2 (FB-C1) | P0 | Corrected in `a736517`: `collect_args` refuses such an argument with exit status 2 and shows it escaped. File names that are not valid UTF-8 are therefore unsupported (documented limitation, not a fix). (`VERIFIED_CI`: the regression tests are `ok` in the run for `7b3ee614249f`, 1.8) | `crates/nokitty-cli/tests/argv_encoding.rs` (drives the real binary), unit tests in `lib.rs`; after-run `nkpro-defect-reproductions.txt` | Agent 02 (CLI contract) |
| F-003 | **A FIFO could block the process inside `open(2)`**, in the private-key reader (`keyfile`), the CLI input readers and `--pub`, `--key` paths. A path that is a FIFO with no writer hangs the command indefinitely | P1 | Corrected in `74965b2` (`keyfile`: `lstat` type check before opening) and `de70eb9` (CLI readers). A path swapped for a FIFO between the `lstat` and the `open` can still block; stated in the `fileio` header. (`VERIFIED_CI`: the regression tests are `ok` in the run for `7b3ee614249f`, 1.8) | `keyfile::tests::a_fifo_is_refused_before_it_is_opened`, `commands::fileio::tests::a_fifo_is_refused_without_blocking_in_open`; mutants M-keyfile-type and M-fileio-input (E-2); after-run: exit 7 within the 5 s limit | Agent 02, Agent 03 (`nokitty-core` file) |
| F-004 | **A failed command left orphan or partial outputs and misreported cleanup.** (a) `sign keygen` created the secret key before the public key; if `--out-pub` existed it failed with `orphan.pem` left behind. (b) `kem encapsulate` with an existing `--out-secret` left the public output behind. (c) A write that failed part-way left a truncated file while the message said "the partial file was removed" even when the removal itself failed (`let _ = remove_file(..)`). (d) Errors that surface only at flush were reported as success | P1 | Corrected in `74965b2` and `de70eb9`: public output first, secret last, the public output removed if the secret cannot be created, the real removal outcome reported, output flushed and synced. Not covered: a killed process (stated in the `fileio` header). (`VERIFIED_CI`: the regression tests are `ok` in the run for `7b3ee614249f`, 1.8) | unit tests with injected failures; 4 native tests with a real `RLIMIT_FSIZE` failure (`tests/output_cleanup.rs`, V08); mutants M-fileio-order, M-fileio-claim, M-fileio-flush, M-keyfile-claim; fail-before FB-C3-native | Agent 02 |
| F-005 | **NK-ARCH-002 was not enforced.** `#![forbid(unsafe_code)]` was missing from the roots of the facade `nokitty`, `nokitty-cli` (library and binary) and `nokitty-assess` (H-2 `IN_PROGRESS`) | P1 | Corrected in `41c58f3`: the attribute added to every root, and a test that fails when a root loses it or hides it in a comment, a nested module or after other code. `research-oqs` builds need liboqs and were not compiled under the new attribute; `git grep unsafe crates/nokitty` finds nothing. (`VERIFIED_CI`: the regression tests are `ok` in the run for `7b3ee614249f`, 1.8) | `tests/architecture_policy.rs` (3 tests), added to `scripts/mandatory-tests.txt`; fail-before FB-C4; mutant M-forbid-facade | Agent 03 (invariant), Agent 01 |
| F-006 | **CI runs cargo-deny for the root workspace only.** `.github/workflows/supply-chain.yml` lines 42 to 43 run `cargo deny --locked check advisories bans licenses sources` once. Three further lockfiles (`crates/nokitty-oqs`, `reference-models/nokitty-refmodel`, `research/provider-probes`) are outside it, and `.github/dependabot.yml` lists the `cargo` ecosystem for the directory `/` only | P1 | **12-10: open and wider (F-023).** The four-manifest run passed locally (V09, 12-09); at `1fd6c5290a5b` six manifests that CI does not run were checked and one fails (1.9). Workflow edits need owner approval: handoff 8.5. PR #23 (lane G) covers the Dependabot half of that handoff and not the loop. **12-10: the owner authorized one draft PR after #20 merges that adds the loop (D-7, WP-18)** | V09 | owner (CI), Agent 01 |
| F-007 | **Workflows start twice per push to a PR branch.** `ci.yml`, `crypto-provider.yml` and `supply-chain.yml` trigger on `push` to `main`, `claude/**` and `haiku/**` and on `pull_request`. A push to a `claude/**` branch with an open PR starts each workflow for both events. Counted on PR #20 (1.8): the head `7b3ee614249f` has 6 workflow runs (3 workflows, 2 events each) and 16 check runs for 8 job names, 346 job-seconds for `push` and 320 for `pull_request`. The two events do not share a concurrency group (`github.ref` is `refs/heads/...` for one and `refs/pull/20/merge` for the other): the `Crypto provider` push run was still running when the `pull_request` run started, and was not cancelled | P3 | **12-10: resolved on `main` by lane A's merge (1.9).** 12-09: open. Options D-4 in section 6; workflow edits need owner approval | `nkpro-ci-on-P.txt`, sections 2 to 5 | owner |
| F-008 | **Stale status documents.** `ROADMAP.md` lines 13 to 41 list M1 to M7 as "not started". `PROJECT_STATUS.md` B-1 names `main` as `5f4788d` and identical to the default branch, B-6 says the description is unset, line 83 says PRs #1 and #3 were retargeted to `main` while PR #1 reports base `claude/dreamy-cerf-22mhbs` | P3 | **12-10: partly resolved (1.9).** 12-09: open; single-owner files. Handoff 8.2 | none | owner |
| F-009 | **Identifier collision.** `REQUIREMENTS.md` defines NK-PRO-001 to 015 (legacy, "Proposed"); the directive defines NK-PRO-001 to 030 with different meanings | P3 | **12-10: D-2 answered (keep legacy; directive items `NK-PRO-Dnnn`); lane E adds NK-LONG-001 to 030 (1.9).** 12-09: open; decision D-2. This document uses `NK-PRO-Dnnn` meanwhile | none | owner |
| F-010 | **Lane C's plan cited an evidence ledger that was absent from the branch.** `MATH_ASSURANCE_PLAN.md` line 8 names the ACCEPTANCE.md section "Mathematical assurance (NK-MATH)". At `1e009389936b` the file held no NK-MATH text (`git show 1e009389936b:ACCEPTANCE.md \| grep -c NK-MATH` printed 0) | P3 | **Resolved by the lane**: from `dd3fef93c270` the section exists (`ACCEPTANCE.md:365` there, `:420` at `b1175eac3a64`) | the same two commands | lane C |
| F-011 | **A CI job failed on lane B's earlier head.** "OpenSSL provider, ignored tests (ubuntu-24.04)" failed on `a0a133154aec`. Run 48241970326, job 148090975123. Cause, from the job log: after all 20 tests passed, the job's own count guard printed `expected 13 passed tests including ignored ones, got 20`. The workflow file at that head set `EXPECTED_IGNORED_RUN: "13"`. Commit `8090cce` (2026-12-05) had already corrected it to `"20"` on `main`; lane B's branch did not contain `8090cce` | P1 | Explained and closed. Not a product defect: the tests passed and the branch's guard was stale. The guard is `"20"` on `main`, and the job passed on `main` at `83b8526` and on this branch at `7b3ee614249f` (20 passed). The local re-run of `ci-provider-openssl.sh` exited 0 because that script does not contain the guard, which sits in the workflow step | `nkpro-lane-b-ci-repro.txt`, parts 1 and 2 | Agent 01 |
| F-012 | **`nokitty assess cert\|pubkey` checked the file type after `open`**, so a FIFO with no writer blocked the process (timeout after 5 s, status 124) | P1 | Corrected in `3d5140b`: refused before opening, reported as `not-a-regular-file` (exit 21, not completely inspected). (`VERIFIED_CI`: the regression tests are `ok` in the run for `7b3ee614249f`, 1.8) | `a_fifo_or_a_device_is_refused_without_blocking_in_open` (library and CLI); mutant M-assess-input; fail-before FB-C5; `nkpro-defect-reproductions.txt` | Agent 01 (lane B code) |
| F-013 | **Assessment reports echoed attacker-chosen text unescaped.** File names and PEM labels reached the text and JSON reports verbatim, so a file named with `ESC [2K ESC [3A` or a newline plus a forged `[CRITICAL]` header could rewrite the terminal or forge a finding line | P1 | Corrected in `3d5140b`: control, bidirectional-format, DEL and C1 characters are written as escapes in text and JSON; ordinary names are unchanged. (`VERIFIED_CI`: the regression tests are `ok` in the run for `7b3ee614249f`, 1.8). **12-10: extended by decision D-8 (`dbe793f699a3`, 1.10):** the six invisible format characters are escaped and the text report writes a backslash as two, so the output is injective; `VERIFIED_LOCAL`; CI in 1.10; other Unicode format characters stay unescaped | `reports_cannot_carry_terminal_control_sequences_or_forged_lines`, `a_hostile_file_name_cannot_inject_terminal_control_sequences`, `report::tests::*`; mutant M-assess-escape; FB-C5; for D-8: `invisible_characters_and_backslashes_are_written_out_in_both_report_formats`, `two_names_that_differ_only_in_an_invisible_character_or_a_backslash_print_differently`, `invisible_characters_and_backslashes_in_a_file_name_are_written_as_escapes`, `report::tests::text_escaping_can_be_undone_so_two_names_never_print_alike`; `nkpro-escaping-and-lane-c-1210.txt` (section 2) | Agent 01 |
| F-014 | **Observation, no defect asserted.** `nokitty assess pubkey` on a file that holds only a private key reports `objects=0 inspection=complete`, one informational NKA-INPUT-002 finding ("not decoded or inspected") and exits 0. `ASSESSMENT.md` section 3.4 defines exit 21 as "at least one target was not completely inspected". Whether a refused private key counts as incomplete is a design decision | P4 | Open question for lane B's owner | reproduction in this session, output not preserved | Agent 01, Agent 02 |
| F-015 | **Status words outside the vocabulary.** `docs/development/PROVIDER_REQUIREMENTS.md` uses "VERIFIED", "DOCUMENTED" and "VERIFIED (preliminary)" for NK-PROV rows; the ledger vocabulary has no such words | P3 | Open; handoff 8.4 | none | Agent 02 |
| F-016 | **The reproducibility script misreported its inputs.** It printed the system `pkg-config` OpenSSL version beside `OPENSSL_DIR`, so a 3.5.10 run read as "3.0.13" | P3 | Corrected before commit (`8dfc6af`): the header version is read from `$OPENSSL_DIR/include/openssl/opensslv.h`. (`VERIFIED_LOCAL`; no workflow runs this script, 1.8) | `nkpro-reproducibility.txt` header lines | Agent 01 |
| F-017 | **Observation.** Lane C's Kani harnesses are bounded: `kani::unwind` values from 5 to 520, and two harnesses assume `len <= 40` and `len <= 6` (`verification/nokitty-kani/src/harnesses.rs`, lines 41 to 155). Its plan labels them bounded model checking. Nothing here asserts unrestricted correctness, and none of it was run here | P4 | No action; recorded so that the bounds travel with any citation of the result | `git grep` on lane C | lane C |
| F-018 | **`PUBLIC_API.md` section 6 is silent** on argument encoding (F-002), non-regular input files (F-003) and output cleanup (F-004). The behaviour now exists and is documented only in code headers and `CHANGELOG.md` | P3 | Open; handoff 8.3 | none | Agent 02 |
| F-019 | **`oid::encode` is not total.** `nokitty_core::oid::encode(&[2, u64::MAX])` panics with "attempt to add with overflow" at `crates/nokitty-core/src/oid.rs:59:10` (dev profile; release behaviour not run). `encode(&[2, 0, 1 << 63])` returns bytes that `decode` rejects with `ArcTooLarge`. The in-tree callers pass registry constants, so no untrusted-input path was found | P2 | **12-10: corrected on `main` by lane A's merge (1.9).** 12-09: open on `main`. Lane A's `oid.rs` uses `checked_add` and a maximum arc of 2^63 - 1 (reviewer R2 read it and ran its boundary and 14 property tests). Not duplicated on P, to avoid a conflicting second change. Merge order decides: D-1 | `nkpro-defect-reproductions.txt` (probe, dev profile) | Agent 03 (core), lane A |
| F-020 | **`check-no-research.sh` inspected `target/release/nokitty` regardless of `CARGO_TARGET_DIR`.** With the variable set it failed with "not built" in a clean checkout, and with a stale or decoy file at the default path it judged that file, not the build. A decoy containing `liboqs OQS_KEM` made it fail while the real binary was clean | P2 | Corrected in `1669205`: the script inspects `${CARGO_TARGET_DIR:-target}/release/nokitty`. A target directory set in `.cargo/config.toml` is still not detected (stated in the script). (`VERIFIED_LOCAL`; no workflow runs this script, 1.8) | decoy experiment (before exit 1, after exit 0, default directory exit 0) in `nkpro-defect-reproductions.txt`; V07 re-run | Agent 01 |
| F-021 | **Lane A's code-scanning check fails with two critical "Hard-coded cryptographic value" alerts.** The check run "CodeQL" on `2fda26f7d50c` (app `github-advanced-security`) reports "2 new alerts including 2 critical severity security vulnerabilities", annotated at `crates/nokitty-openssl/src/lib.rs:640` (five flows, "used as a nonce") and `crates/nokitty/src/tests.rs:256` (three flows). Reading the code: line 640 is `let mut nonce = [0u8; 12];`, line 641 is `ffi::random_bytes(&self.lib, &mut nonce)?`, and `random_bytes` calls `RAND_bytes_ex` and returns an error unless it returns 1, so the nonce handed to `gcm_seal` at line 643 is always the generator's output. The second location is the output of a mock provider in a `#[cfg(test)]` module (`lib.rs` lines 19 to 20). Lines 640 to 643 are identical on `main`; the alerts appear because lane A adds `codeql.yml`, which `main` does not have. The check output does not say why the flow is reported, and the alert list is not readable with this token (HTTP 403), so the rule identifier is unknown | P1 | **12-10: lane A merged. D-5 answered (dismiss with reasons), not done. Whether the alerts are open on `main` is not established, because the alert list is unreadable (HTTP 403) (1.9).** 12-09: open on lane A. **My classification, from reading the source and not from running CodeQL: both look like false positives** (a zero-initialised buffer overwritten by the generator before use; test code). That is a judgement, not a proof; the lane's maintainers and Agent 03 must make it. Options: D-5 | `nkpro-lane-a-ci-details.txt` sections 1a to 1d; `nkpro-github-state.txt` (annotations) | lane A (Agent 01), Agent 03 (nonce handling), owner (dismissal) |
| F-022 | **The CLI test `the_cli_binary_does_not_link_liboqs` runs `ldd` and requires the text "libc.so", so it cannot pass where `ldd` does not exist.** On macOS it panics at `crates/nokitty-cli/tests/release_features.rs:83` with `run ldd: Os { code: 2, kind: NotFound }`, and lane A's non-blocking job "Native provider (macOS arm64, OpenSSL 3.5.10, non-blocking)" ends red (exit code 101), as does lane D's, which is stacked on it. In lane A's job OpenSSL 3.5.10 was built from the pinned tarball and 26 `test result: ok` lines totalling 277 passed tests (`--include-ignored` for the provider, facade and CLI) precede this binary. Cargo stops at the first failing test binary: the log shows no test binary and no `check-mandatory-tests` output after it. The test file is identical on `main`, lane A and lane D | P3 | **12-10: resolved; the macOS job is `success` on `main` and on P's head (1.9).** 12-09: open; lane A owns the job. Not changed on P: macOS is outside the claimed platform (SL-10 in the 12-09 numbering, SL-8 now) and a change could not be run here. Handoff 8.7 states the change. The defect is in the test, not in the CLI or the provider on Linux x86-64, where `ldd` exists | `nkpro-lane-a-ci-details.txt` sections 2a to 2d | lane A (Agent 01), Agent 02 (CLI tests) |
| F-023 | **`cargo deny` fails on `fuzz/Cargo.toml`, a manifest that CI does not check.** At `1fd6c5290a5b` (`main` has the same file) `cargo deny --locked --manifest-path fuzz/Cargo.toml check advisories bans licenses sources` exits 6. Advisories and sources are ok. Bans FAILED for two wildcard path dependencies, `nokitty-core` and `nokitty-refmodel` (`fuzz/Cargo.toml` lines 17 and 19). Licenses FAILED because `libfuzzer-sys 0.4.13` is `(MIT OR Apache-2.0) AND NCSA` and NCSA is not in the allow list of `deny.toml`. The five other manifests that CI does not run pass (V08). This extends F-006: the supply-chain job runs the root manifest only | P1 | Open. Two corrections were tried in a scratch worktree and not committed; both left the root manifest passing: (1) `deny.toml` only, with `"NCSA"` added to the allowed licences and `allow-wildcard-paths = true` in `[bans]`; (2) versions on the two path dependencies (`version = "0.1.0"` for `nokitty-core` and `"0.0.0"` for `nokitty-refmodel`, the versions the crates have) and `"NCSA"` in `deny.toml`. `deny.toml`, the fuzz manifest and the workflow are owner-controlled: handoff 8.9. **12-10: the owner authorized one draft PR after #20 merges with correction (2) and the loop (D-7, WP-18)** | `nkpro-merge-1210-verification.txt` (V08 and the F-023 sections) | owner, Agent 01 |
| F-024 | **Lane A and lane C created the crate `verification/nokitty-kani` twice with different content.** On `main` (lane A): `README.md` and a 210-line `src/lib.rs` with 12 `#[kani::proof]`. Lane C at `43d06fef37e0`: `src/harnesses.rs` (222 lines), a 14-line `lib.rs`, 8 proofs. A trial merge of `main` or P with that head reported add/add conflicts in `verification/nokitty-kani/Cargo.toml` and `src/lib.rs` and a content conflict in `ACCEPTANCE.md` | P3 | **Resolved by lane C**: its head `0b7fcafb829b` merges `main` and renames its crate to `verification/nokitty-kani-math`; the trial merges with `main` and with P exit 0 (1.9) | the Kani record and the trial matrices in `nkpro-rebaseline-1210.txt` | lane C |
| F-025 | **76 of the 136 commits reachable from `main` carry a model identifier in their message**, which `CLAUDE.md` forbids ("Do not include model identifiers in commit messages"). Lane A's commits end with a `Co-Authored-By` trailer that names a model. None of P's commits carries one (0 of 11 at the count of 20:52Z). History cannot be rewritten (no force-push). The attribution guidance that the Claude Code platform supplies asks for a trailer of this kind, which conflicts with the rule; P follows `CLAUDE.md` | P3 | **Decided 12-10 (D-9): the rule stands**; `CLAUDE.md` is not changed and history is not rewritten. Remaining: the owner tells the other lanes' sessions to omit the trailer (OA-17) | the counts in `nkpro-rebaseline-1210.txt` (the identifier itself is not reproduced in this file) | owner |
| F-026 | **Lane E (PR #21) merges into `main` without a textual conflict and then fails two of its own tests.** In a scratch worktree (`main` `1cc83b5f17f4` with `f5e6941109ce`): `git merge` exit 0, then `cargo test -p nokitty-cli --locked --test sovereignty` fails 2 of 17: `every_reviewed_workspace_crate_is_source_scanned` ("nokitty-amath is a workspace member but not in the reviewed universe", `sovereignty.rs:715`) and `the_resolved_dependency_universe_is_exactly_the_reviewed_set` ("Cargo.lock no longer matches the reviewed dependency universe", `:243`). GitHub reports PR #21 as `clean`, so merging it as it stands would turn the `Verify` job on `main` red. The lane's own description anticipates the edit | P1 | **Resolved by lane E (22:44Z).** Its commit `dd95532` (20:50Z), made after it merged `main` (`44cb394`), edits `crates/nokitty-cli/tests/sovereignty.rs` (19 lines), the assurance case `AC-004` and `DIGITAL_SOVEREIGNTY.md`. At its head `c0744c779f4d`, merged into P in a scratch worktree, `verify.sh` exit 0 and `sovereignty.rs` passes 17 of 17, including the two tests that failed. Handoff 8.10 is closed. Not edited here | `nkpro-rebaseline-1210.txt` (lane E trial), `nkpro-lanes-1210-late.txt` (section 5) | lane E, owner |
| F-027 | **Miri fails on a test that P added.** The job "Miri (nokitty-core)" (job 149501635486) fails at `keyfile::tests::a_fifo_is_refused_before_it_is_opened`: the test starts `mkfifo` through `std::process::Command`, and Miri stops with "unsupported operation: can't call foreign function `posix_spawnattr_init`". Reproduced here with the pinned nightly (`nightly-2026-12-05`) and the CI command. Miri stops at the first failure, so a second local run found the next one: `directories_and_sockets_are_refused_as_not_regular_files` binds a Unix socket and fails with "socket: domain 0x1 is unsupported, only AF_INET and AF_INET6 are allowed" | P1 | Corrected in `0c35113324f4`: both tests carry `#[cfg_attr(miri, ignore = "<reason>")]` and a comment that states why. They run in every ordinary `cargo test` (9 of 9 `keyfile` tests `ok`, none ignored). No coverage of the code under test is lost under Miri: the branch that refuses a non-regular file is reached with a directory by `non_regular_and_missing_paths_are_refused`, which Miri runs. The full command of the CI job then ran to completion here on the tree of that commit (`cargo +nightly-2026-12-05 miri test -p nokitty-core --locked`, exit statuses 0 0): 136 passed, 0 failed, 2 ignored (the two tests above), in 40 minutes. CI on the pushed head `336b7e80d9c1`: `Miri (nokitty-core)` job 149542900599 `success` (47 min 20 s). | `nkpro-ci-on-P-1fd6c52.txt` (the job-log lines, the local runs before and after), `nkpro-lanes-1210-late.txt` (section 2) | Agent 03 (`keyfile.rs`) |
| F-028 | **The Coverage job fails because of four tests that P added.** "Coverage (report only)" (job 149501635567) ends with four corrupt `.profraw` files and "error: no profile can be merged". `tests/output_cleanup.rs` runs the CLI under `ulimit -f 1` (one 512-byte block) to force a real write failure. Under `cargo llvm-cov` the instrumented binary inherits the limit, so its coverage profile is cut short and corrupt | P1 | Corrected in `0c35113324f4`: the helper that starts the limited child sets `LLVM_PROFILE_FILE=/dev/null` for that child only. The size limit, the write failure and the assertions are unchanged, and the variable has no effect outside instrumented builds. Reproduced here with cargo-llvm-cov 0.9.4 on `-p nokitty-cli --test output_cleanup`: before, exit 1 with four 512-byte profiles and "no profile can be merged"; after, exit 0 and a report. CI on the pushed head `336b7e80d9c1`: `Coverage (report only)` job 149542900698 `success` | `nkpro-ci-on-P-1fd6c52.txt`, `nkpro-lanes-1210-late.txt` (section 2) | Agent 02 (CLI tests) |
| F-029 | **The Miri job has little headroom against its 60-minute limit, and two heads have been cancelled at it.** `assurance.yml` sets `timeout-minutes: 60` for "Miri (nokitty-core)". Its runs on lane A's branch took 17 min 15 s, 28 min 45 s, 31 min 3 s, 42 min 51 s and 49 min 33 s (`success`), and one run ended `cancelled` at 60 min 15 s, that is at the limit (head `2fda26f7d50c`; the other `cancelled` runs lasted under 15 minutes). Lane C's job on `0b7fcafb829b` was cancelled at 60 min 14 s; its ledger records that. The same test code, lockfile, toolchain pin and workflow ran for 31 min 3 s on lane A's head `ffae96a61f3f` (run 48637641546) and for 47 min 50 s on lane F's head `154af98315a0` (run 48648896120): `git diff --stat` of `crates/nokitty-core`, `Cargo.lock`, `Cargo.toml`, `rust-toolchain.toml` and `assurance.yml` is empty between `main` and lane F and between `ffae96a61f3f` and `main`, so the code does not explain the 54% difference. It lies in the `Miri` step itself (30 min 30 s against 47 min 19 s), not in the toolchain installation (23 s to 27 s in the three jobs read); runner speed is the remaining candidate and was not isolated. P's job, whose `nokitty-core` differs from `main` in `keyfile.rs` only, took 47 min 20 s (its `Miri` step 46 min 51 s). A job cancelled at the limit gives no verdict. Once `Assurance` is a required check (OA-02), an unlucky runner blocks a merge. Lane C measured two of its own test binaries under Miri at more than 9 minutes and more than 4 min 40 s without finishing, and thinned them; the thinned `math_differential` took 207.6 s locally, so merging lane C adds an estimated 3 to 6 minutes (an estimate from one local figure, not measured in CI) | P1 | Open. The workflow is owner-controlled: handoff 8.11 gives four options; decision OA-18. **12-10 23:27Z: three more heads ended `success` without reaching the limit** (lane F `d912bc5d1668` 51 min 35 s, lane C `6385a2f62d1e` with thinned tests 46 min 19 s, lane E `c0744c779f4d` 47 min 43 s). **Decided (D-6): raise the limit to 120**; the edit goes in the CI-configuration PR of D-7 after #20 merges (WP-18). The first Miri run on a merge ref that contains lane C is that of `dbe793f699a3` (1.10) | `nkpro-lanes-1210-late.txt` (section 3), `nkpro-escaping-and-lane-c-1210.txt` (section 6) | owner (CI), Agent 01 |
| F-030 | **P and lane E conflict in `crates/nokitty-assess/src/report.rs` since `dbe793f699a3`.** Lane E's commit `adad0f5` ("adopt PR #20's report writer") copied this branch's file as it was at `336b7e80d9c1`: the two blobs are equal (`d983ac64f0c8`). Decision D-8 changed the same functions, so `git merge-tree` of the two heads exits 1 with that one path; before `dbe793f699a3` the pair merged clean. Lane E changes nothing else in the assess crate | P3 | Open; the resolution was tried. In a scratch worktree, merging lane E into P and taking P's file leaves no other conflict, and the result passes `verify.sh` (61 test binaries: 443 passed, 0 failed, 70 ignored) and the native provider script (34 binaries: 356 passed, 0 failed, 0 ignored). Whoever merges second takes P's file (handoff 8.12) | `nkpro-escaping-and-lane-c-1210.txt` (sections 3 and 5) | lane E, owner |

### 3.2 Experiment E-2: do the new tests detect the defects?

A test that passes before and after a change proves nothing. Two methods, both recorded in
`docs/development/evidence/nkpro-fail-before.txt`:

1. **Fail-before.** The tests introduced by commit N run against the sources of commit N-1 (for `a736517`, the sources of
   `main`). A test that detects its defect must fail there.
2. **Scripted mutants.** A text edit reintroduces the defect into the final sources, and the tests must fail.

| Check | Run | Exit | Tests that failed |
|---|---|---|---|
| FB-C1 | `argv_encoding` tests on the sources of `main` | 101 | `a_non_utf8_argument_is_refused_wherever_it_appears`, `a_non_utf8_output_path_is_refused_and_no_file_is_created` |
| FB-C3-native | `output_cleanup` native tests before `de70eb9`, real `RLIMIT_FSIZE` failure | 101 | `a_ciphertext_that_cannot_be_written_means_no_shared_secret_file`, `a_public_key_that_cannot_be_written_leaves_neither_key_file`, `a_secret_key_that_cannot_be_created_removes_the_public_key`, `a_signature_that_cannot_be_written_is_not_left_behind` |
| FB-C4 | `architecture_policy` before `41c58f3` | 101 | `nk_arch_002_core_facade_and_cli_forbid_unsafe_code` |
| FB-C5 | `assess`, `assess_cli` tests before `3d5140b` | 101 | `a_fifo_or_a_device_is_refused_without_blocking_in_open`, `a_hostile_file_name_cannot_inject_terminal_control_sequences`, `reports_cannot_carry_terminal_control_sequences_or_forged_lines` |
| M-keyfile-type | `lstat` type check removed from `keyfile` | 101 | 2 tests (FIFO and non-regular kinds) |
| M-keyfile-claim | removal outcome no longer checked | 101 | 2 tests |
| M-argv | lossy conversion restored | 101 | 4 tests |
| M-fileio-input | pre-open regular-file check removed | 101 | 2 tests |
| M-fileio-order | secret created first, no cleanup | 101 | 4 tests |
| M-fileio-claim | partial output not removed, message still claims removal | 101 | 3 tests |
| M-fileio-flush | flush and sync result ignored | 101 | 1 test |
| M-forbid-facade | facade root loses `forbid(unsafe_code)` | 101 | the architecture test |
| M-assess-input | assess `lstat` check removed | 101 | 1 test |
| M-assess-escape | nothing treated as unsafe | 101 | 5 tests |

Result: 14 of 14 checks fail as they should (`detects=yes` for each). This shows that each listed test is sensitive to the
reintroduction of the listed defect. It does not show that the test set is complete. Review R1 found that the original
series left two cases unguarded (`write_new` wiring and a weak attribute scan); both were corrected (3.5).

### 3.3 Experiment E-1: reproducibility of the release CLI binary (S16, NK-PRO-D010)

Question: does `cargo build --release --locked -p nokitty-cli` from one revision give a bit-identical `nokitty` when the
checkout directory, target directory, cargo home (so the registry source paths) and `SOURCE_DATE_EPOCH` differ?
Script `scripts/repro-build-check.sh`: `git archive` into independent clean directories, a fresh target directory per
build, nine builds, SHA-256 and byte comparison. Revision `8dfc6af36329` (full id in the record), `Cargo.lock` SHA-256
`df0d16043f6c328a18333373cd8304274879a32ad4e82df8cf9fef5774505c5d`, rustc 1.97.0, LLVM 22.1.6, gcc 13.3.0, ld 2.42,
glibc 2.39, x86-64 Linux 6.18.44. Two environments were run, each with its own digest:

| Environment | Release profile, no remapping (P1 to P3) | With `--remap-path-prefix` (R1, R2) | Sensitivity control (builds that keep DWARF) |
|---|---|---|---|
| System OpenSSL 3.0.13 headers | `a87a947f15a31b42...90b6b9`, 885744 bytes, identical across P1, P2, P3 | identical to P1 | D1 vs D2 differ in 2138127 bytes (`.debug_info`, build-id); D3 vs D4 (remapped) identical |
| `OPENSSL_DIR` = OpenSSL 3.5.10 | `b4e1d3ccf06ef9c1...19cea0`, 885744 bytes, identical across P1, P2, P3 | identical to P1 | D1 vs D2 differ; D3 vs D4 (remapped) identical |

Reading: on this host, the shipped release profile (no DWARF) is bit-identical across directories, cargo homes and
epochs, and the control shows the comparison would have seen embedded paths (D1 vs D2 differ in the registry and checkout
paths of `zeroize`). The two digests differ because the two builds use different OpenSSL headers and library paths (the cause of the byte
differences was not analysed); each is reproducible. **Not established:** reproducibility across hosts, toolchain builds, C compilers, or the CI runner image;
reproducibility of anything other than the CLI binary; a release procedure that records and checks these inputs. The written bar is lower than this
experiment: `specifications/RELEASE_V0_1.md` S16 asks for a documented pinned OpenSSL build (version, tarball SHA-256,
signature check) and a toolchain pin, and `docs/architecture/SUPPLY_CHAIN.md` section 4 calls bit-for-bit reproducibility a goal
that v0.1 does not claim. The 12-09 text of this document wrongly treated the bar as unstated. The owner answered on
2026-12-10 to keep S16 as written (6.2), so E-1 is supporting evidence, not a v0.1 claim. The remaining S16 work is the
cross-check of the OpenSSL signing-key fingerprint against the publisher (OA-10), which needs a network path that this
environment lacks. Lane A's merge added `scripts/check-reproducible.sh` and the job "Reproducible CLI build" (two builds
from empty target directories on one runner image, compared by SHA-256; `success` on `main`); it does not show that another
host gets the same bytes.

### 3.4 Other recorded probes

Recorded in `docs/development/evidence/nkpro-defect-reproductions.txt`:

- F-002, F-003, F-004: the CLI after-run (`nokitty` built from `8dfc6af36329`) with a non-UTF-8 `--out-key` (exit 2, no file), two
  distinct non-UTF-8 names (each refused), a FIFO at `--key` and at `--pub` (exit 7, not blocked), an existing `--out-pub`
  (no orphan key), an existing `--out-secret` (the public output removed).
- F-012, F-013: the assess before-run (hang with exit 124; unescaped escapes and forged line) and after-run (exit 21 with a
  report; zero ESC bytes in stdout; zero forged lines; ordinary names unchanged).
- F-019: the `oid::encode` probe on `main` (a scratch worktree only; the probe is not in the repository).
- F-020: the decoy experiment before and after.

### 3.5 Reviews of this work and of lane A (agent reviews, not independent human reviews)

Two reviewer agents ran with instructions to find defects, not to confirm. Their full reports are in
`docs/development/evidence/nkpro-agent-reviews.txt`. They are not an audit (section 9).

**R1: this branch's fixes, original series (`4307cba..5aefdb0`).** No critical, high or medium defect; ten low or nit
findings. All behavioural scenarios the reviewer ran were correct (FIFO, symlink, directory, `/dev/zero`, output order and
cleanup variants, regressions). Dispositions in the rebuilt series on `main` `83b8526`:

| R1 | Finding (short) | Disposition |
|---|---|---|
| 1 | `write_new` cleanup unguarded; the claim "each defect detected by a mutant" was false for it | Corrected: `write_new` calls `write_or_remove` (`fileio.rs:109`); native tests with a real `RLIMIT_FSIZE` failure; mutant M-fileio-claim |
| 2 | the attribute scan accepted a comment or a nested module | Corrected: the scan reads only the leading inner attributes (`architecture_policy.rs:48`); fixtures for a block comment and other forms (`:136`) |
| 3 | a needless `#![allow(clippy::...)]` in a test | Removed |
| 4 | the key-file reader reported "removed" unconditionally | Corrected: the real removal outcome is reported (`keyfile.rs:134`, `:136`; test at `:390`) |
| 5 | a test left a socket behind on failure | Corrected: drop guard and unlink before bind (`keyfile.rs:287`, `:297`) |
| 6 | `main.rs` and `lib.rs` headers described the old structure | Corrected (`main.rs` header) |
| 7 | overclaims in headers and a commit message | Headers corrected (`fileio.rs` now lists what has no test). **Not corrected in `a736517`'s message**, which says "so no replacement character is printed": the CLI substitutes none, but an argument that itself contains U+FFFD is echoed as typed (observed: bytes `ef bf bd` appear in the message). Not amended, because evidence cites commit ids; this sentence is the correction |
| 8 | `CHANGELOG.md` not updated; "F-002" defined nowhere; a wrong test count | Corrected: `CHANGELOG.md` "Fixed" (5 bullets plus the script fix); F-002 and the other cited ids are defined in 3.1; counts removed from messages |
| 9 | public output not synced, deferred write errors unreported | Corrected: `sync_all` at `fileio.rs:89`, error test at `:400` |
| 10 | on non-Unix the order creates then deletes the public output before failing | Not changed; documented as a limitation in the `fileio.rs` header. That platform is not built in CI |

R1 could not verify: non-Unix compilation, macOS/BSD runs, non-root runs and the `research-oqs` build.

**R2: lane A's FFI diff (`nokitty-openssl`), reviewed at an earlier lane A head.** No critical, high or medium defect: the
61 `unsafe` blocks, 5 `unsafe impl` and 8 hand-declared externs held up; valgrind memcheck over the provider and unit tests
reported 0 errors on the branch, and reproduced lane A's leak fix (main-based build: 320 bytes definitely and 23,245 bytes
indirectly lost; branch: none). Seven low or nit findings. They belong to lane A (Agent 02 area) and are handoff 8.7. This
branch does not change them. A re-check by `git grep` at lane A's head `116b9f85e261` (the head before `2fda26f7d50c`; the later head was not re-checked) found the constructs of R2-1 to
R2-5 still present; R2-6 and R2-7 were not re-checked:

| R2 | Finding (short) | At `116b9f85e261` |
|---|---|---|
| 1 | SAFETY and doc comments untrue as written (context also passed to `RAND_bytes_ex` and `EVP_Digest*Init_ex`; "strength 0 selects the default"; `EVP_MD` is shared, not solely owned; T-4 scope; getter path not exercised under TSan) | the comment at `ffi/mod.rs:113` is unchanged |
| 2 | `Digest::finish_fixed` is a safe function with an unchecked output size (`lib.rs` hard-codes 32, 48, 64, 32, 64) | no `EVP_MAX_MD_SIZE` or `EVP_MD_get_size` use found |
| 3 | long-term AES-256 key and GCM nonce drawn from the public DRBG (`RAND_bytes_ex`), not `RAND_priv_bytes_ex`; hardening, not a break | `RAND_bytes_ex` only |
| 4 | randomness and fork assumptions missing from SL-6 (a host `RAND_METHOD`, PID-based DRBG fork detection, a lock held across `OSSL_LIB_CTX_new` with no atfork handler) | no `RAND_get_rand_method` check found |
| 5 | the T-3 regression test passes on `main`'s sources in a plain run; only LSan or valgrind sees the leak | no `ptr_eq` test found |
| 6 | a decapsulate failure is reported as `InvalidInputLength` | not re-checked |
| 7 | stray doc lines in `ops.rs`; `FFI_REVIEW.md` still says `LibCtx` is "Freed exactly once" | not re-checked |

Re-check in the merged code of `1fd6c5290a5b` (`git grep` on 2026-12-10, in `nkpro-rebaseline-1210.txt`; presence of constructs, not a re-review): R2-1: the comment "Strength 0 selects the default." is still at `crates/nokitty-openssl/src/ffi/mod.rs:243`. R2-2: no `EVP_MAX_MD_SIZE` or `EVP_MD_get_size` use. R2-3: only `RAND_bytes_ex` (`ffi/mod.rs:30` and `:244`). R2-4: no `RAND_get_rand_method` or atfork handling. R2-5: no `ptr_eq` test. R2-7: `docs/security/FFI_REVIEW.md:131` still matched the search for "Freed exactly once". R2-6 was not re-checked. Lane A is merged, so these are open items on `main` (handoff 8.7).

R2 could not verify the sanitizer claims (ACCEPTANCE A4, B3, B4, B30: no nightly toolchain or TSan-instrumented libcrypto
here), thread-safety of `Pkey` and `Digest` beyond reading the source, OpenSSL 4.x and non-Linux behaviour.

## 4. Gap analysis across the thirty domains

One row per domain of the directive's Part 7. "Evidence" cites files, commands or records. Where evidence could not be
obtained the cell says so. No score or percentage is assigned. Implications for security and maintenance are in the
"Gap" column. Agents are those of `GOVERNANCE.md`; "owner" means an action only the repository owner can take.

Written 2026-12-09. Cells that call lane A, C or D unmerged, or that call F-001, F-007, F-019, F-021 or F-022 open on `main`, are superseded by 1.9 and 3.1. Cells that cite SL-n use the numbering of `main` at `83b8526978fa`, except where changed below.

| # | Domain | Existing capability and evidence | Gap, implication, finding | Correction; responsible; authorization | Acceptance criterion |
|---|---|---|---|---|---|
| 1 | Architecture | ADR-0101 to 0111 accepted; five workspace members; `nokitty-core` dependency closure is {`nokitty-core`, `zeroize`} and asserted by `dependency_policy.rs`; research crates are excluded from the workspace (`nokitty-oqs`) | NK-ARCH-002 was enforced for the core only (F-005). Lanes A, C and D add crates, workspaces and lockfiles, which raises the maintenance load (D021) | Merge P (Agent 01); decide the admission rule for new workspaces (owner, ADR) | `architecture_policy` passes in CI on the merged commit; each new workspace has an ADR or ledger line stating why it exists |
| 2 | Cryptographic design | Providers only; no in-tree primitive; policy-enforcing facade; `ALGORITHM_REGISTRY.md`, `KEY_FORMATS.md`, `POLICY_ENGINE.md`; ML-KEM-768/1024, ML-DSA-65/87, SHA-2, SHA-3, HKDF, AES-256-GCM through OpenSSL (README lines 47 to 58) | No independent cryptographic review (SL-1). Randomness and fork assumptions incomplete (R2-3, R2-4). No file-encryption command or envelope format exists, by decision | Agent 03: close R2-3, R2-4 or record acceptance; owner: commission external review | Agent 03 sign-off on S3, S4, S6 to S11 recorded in the ledger; external human review status recorded as outstanding until it occurs |
| 3 | Mathematical correctness | `reference-models/nokitty-refmodel` (CI job green on `main`); lane C `nokitty-mathref`; lane D `nokitty-amath` | Lanes C and D are on `main` (since 23:17:43Z and 20:41Z) and were not executed here (lane C's CI jobs are reported green, 1.6; the `Math assurance` workflow that lane C added was `success` on P's merge ref at 23:34Z, content not reviewed); model and oracle share an author (lane C's own ledger says so) | Agent 03 reviews NK-AMATH-015 and lane C's assumptions; merge order D-1 | Each mathematical claim lists definition, preconditions, assumptions, domain, method, result, limitation and relation to the implementation (Part 10), checked by Agent 03 |
| 4 | Formal verification | Lane C: Kani 0.68.0 harnesses, Lean 4.20.0 core library only. Lane D: written proofs and bounded checks | No proof is on `main`. Kani harnesses are bounded (F-017). Lane D could not install Lean (its B-8) | Lane C and D; owner provides a Lean toolchain or a session policy that allows its download (lane D OA-4) | For every proof: property, function, domain, bounds, tool version, exact command, result, preserved counterexamples; no timeout counted as success |
| 5 | Software correctness | 236 passed / 0 failed / 65 ignored (V04); 268 native passed (V05); KAT and ACVP subsets; negative suite N-1 to N-15 | F-002, F-003, F-004, F-012, F-013 existed on `main` (corrected on P); F-019 open | Merge P (corrections); D-1 for F-019 | No open P0 or P1 finding on the release commit; native jobs green on 3.5.10 and 4.1.1 |
| 6 | Secure coding | `unsafe_code = "deny"` workspace lint; clippy pedantic with `-D warnings`; `Secret<T>` with redaction; `docs/security/UNSAFE_INVENTORY.md` | `forbid` missing outside the core (F-005, corrected on P). H-7 call-site audit absent. R2-2: a safe function in lane A with an unchecked output size | Agent 01 (H-7); lane A (R2-2) | H-7 baseline committed and checked in CI; R2-2 closed or accepted in the ledger |
| 7 | Memory safety | Safe Rust except the provider FFI; lane A reviewed: 61 `unsafe` blocks, 5 `unsafe impl`, 8 externs held up, valgrind 0 errors (R2) | At `2fda26f7d50c` the check-run API reports the ASan, TSan and fuzz jobs `success` and Miri still running (1.6); none was executed here, so the sanitizer claims are not verified here. Code scanning reports two alerts (F-021) | Lane A; Agent 02 | Sanitizer and Miri jobs green on the merged commit; R2-1 to R2-5 and F-021 dispositioned |
| 8 | Concurrency safety | Lane A: shared library context (T-3, T-4, T-5), TSan job, concurrency tests; `main`: not covered | R2-5: the T-3 regression test passes without the fix in a plain run; thread-safety of `Pkey` and `Digest` is source-read only | Lane A (add the deterministic test) | A test that fails when `LibCtx::shared()` is reverted, plus the TSan job green |
| 9 | Input validation | Strict DER, SPKI, seed-only PKCS#8, PEM; bounded readers with `take(limit + 1)`; F-002, F-003, F-012 corrected on P; lane A fuzz targets (`pem`, `pkcs8`, `spki`, `oid`, `ek_check`) | A path swapped for a FIFO between `lstat` and `open` can still block (stated, not closed). No fuzz target for `nokitty assess` (ledger NK-DEF-006 gap) | Agent 01: fuzz target for assess; Agent 02: `O_NONBLOCK` open if `std` allows it | Fuzz jobs green for each parser including assess; the TOCTOU limitation stays in the documents until closed |
| 10 | Error handling | `ERROR_CONTRACT.md`; exit statuses 0, 2, 3, 5, 6, 7, 8 provoked by `exit_codes.rs`; F-004 reports real cleanup outcome | Statuses 4, 9, 10, 70 have no test (S2); R2-6: a decapsulate failure uses the wrong class | Agent 02: fault-injection tests | Each documented exit status has a test that provokes it |
| 11 | Dependency management | `Cargo.lock` committed, `--locked` everywhere, `rust-toolchain.toml` pin, `cargo-deny` 0.22.3, `deny.toml`; four manifests pass locally (V09); Dependabot version updates | CI checks one manifest (F-006); Dependabot lists `/` only; H-11 bans absent; Dependabot alerts unknown (OA-05); PR #1 open against a stale base | Agent 01 (script and workflow edit, approval needed); owner (alerts) | One CI step per manifest; `dependabot.yml` covers each directory with a lockfile; alerts status recorded |
| 12 | Software supply chain | All 18 `uses:` in the workflows are pinned to full commit SHAs with version comments (`grep` of `.github/workflows`); tools installed at pinned versions with `--locked`; CycloneDX SBOM job green; OpenSSL tarball SHA-256 and OpenPGP check (H-3) | One checkout pin is `v6.0.3`, the others `v7.0.1` (Dependabot PR #1 and the `checkout-7.0.1` branch address this). Signing and provenance not started. OpenSSL key fingerprint not cross-checked (OA-10). No SLSA level is claimed | Agent 01; owner (OA-10, OA-13) | Fingerprint cross-check recorded; no SLSA level claimed until each requirement of that level is evidenced |
| 13 | Build reproducibility | E-1 (3.3): release CLI binary bit-identical across clean directories, cargo homes and epochs on this host; script committed | One host, one toolchain; not CI; no recorded procedure for a release build | Agent 01: run the script in CI on the runner image and record both digests (lane A's job "Reproducible CLI build" now builds twice on one image; its digests were not read here). S16's bar is written, and the owner kept it as written (6.2) | Two independent hosts produce one digest, or the limitation is recorded in the release notes |
| 14 | Release integrity | SBOM job; `SUPPLY_CHAIN.md` section 5; no tag, release or crate publication exists (1.5) | Checksums, signatures, provenance not started; no release is authorized | Agent 01 builds dry-run infrastructure only; owner authorizes any release (OA-14) | A dry run produces source revision, checksums, SBOM and a verification procedure that a second person executes |
| 15 | Platform portability | CI: Ubuntu 24.04 x86-64; claims state Linux x86-64 only (SL-8 since lane A's rewrite) | Lane A's Linux arm64 job reports `success`; its macOS job and lane D's fail at one CLI test that calls `ldd` (F-022); both are non-blocking; non-Unix code paths are not built (R1-10) | Owner decides scope (OA-12) | No platform is claimed without a build and a test run on it |
| 16 | Performance | Lane A benchmarks; NK-PROV-020 preliminary baseline | No budgets, no baseline tracked over time; lane A not executed here | Agent 01 after lane A merges | A benchmark record with hardware, versions, sample count and variance, no claim beyond it |
| 17 | Resource consumption | `RESOURCE_LIMITS.md`; bounded readers; assessment bounds (NK-DEF-006) | No measured peak memory or time bound for the CLI; no fuzz of assess | Agent 01, Agent 02 | A recorded limit test per reader at its documented maximum |
| 18 | Privacy | No telemetry; `ASSESSMENT_PRIVACY.md`; private keys are refused by the assessor and not echoed (NKA-INPUT-002); the default CLI graph has three external crates besides the workspace crates (`libc`, `openssl-sys`, `zeroize`; `cargo tree -p nokitty-cli --locked --offline -e normal`) and `git grep` for common networking identifiers in `crates/*/src` finds none | No executable test that the release CLI makes no network access (D013) | Agent 01: assert that no networking crate is in the default graph, and run the CLI under a network-less namespace where available | The test is part of `verify.sh` |
| 19 | User safety | `O_EXCL` outputs (never overwritten or followed); F-004 cleanup; no bulk-encryption command; no original-file deletion | Killed process can leave a public output or a partial 0600 file (stated); non-Unix order (R1-10) | Agent 02: document in `PUBLIC_API.md` (handoff 8.3) | The behaviour is specified, and each statement has a test or is marked untested |
| 20 | Accessibility | Plain-text output; NK-DEF-019 to 021 exist as requirements; F-013 removes terminal-injection routes | `NOT_STARTED`: no color-independence test, no machine-readable output test, no Spanish documentation | Agent 01 after P merges | Tests that the text output has no escape sequences and the JSON output parses; translation tracked as a task, not claimed |
| 21 | Documentation | `check-docs.sh` (links, required files; V10 exit 0); ADRs; specifications | F-001 (contradiction), F-008 (stale), F-018 (gaps), F-015. Links resolve but statements are not checked against the code | Owner (single-owner files, handoffs 8.1 to 8.4) | A guard that fails when `SECURITY.md` or `SECURITY_LIMITATIONS.md` states "no cryptographic operation" while the facade exports one |
| 22 | Scientific reproducibility | E-1, E-2 scripts and records; lane C reproducibility document; vector provenance manifests | The mutants of E-2 are a script in the session, not a committed tool; lane A has the mechanical provenance check | Agent 01: commit a mutant runner (script, no new dependency) after review | Another person runs the script and obtains the same pass and fail lists |
| 23 | Research integrity | `STANDARDS_REGISTER.md`; lane C codes each source E, S or K; lanes B, C and D record sources they could not read | Primary NIST and OpenSSL pages are unreadable from the sandbox (B-3); thresholds in `ASSESSMENT.md` are "cited from the author's knowledge" | Owner: verify citations from an unrestricted machine (lane D OA-5, `ASSESSMENT.md` reviewer action) | Each K row is upgraded to E or removed |
| 24 | Governance | `GOVERNANCE.md`, `AGENTS.md`, `AGENT_COORDINATION.md`; this work obeys the single-owner rule | `main` is unprotected, rulesets `[]`; no `CODEOWNERS` | Owner (OA-02, OA-13) | `GET branches/main` returns `protected: true` with the seven required checks of OA-02 |
| 25 | Maintenance | Dependabot version updates; one open Dependabot PR (#1); two stale session branches (88 and 4 commits behind) | PR #1 targets the stale default branch; nothing owns triage of stale branches | Owner (OA-01) | Default branch is `main`; PR #1 rebased or closed |
| 26 | Vulnerability response | `SECURITY.md` describes reporting; SL-13 says private reporting is disabled | `{"enabled":false}`: no functional private channel (D020) | Owner (OA-03) | `GET private-vulnerability-reporting` returns `{"enabled":true}` and `SECURITY.md` names it |
| 27 | Contribution process | `CONTRIBUTING.md`, issue and PR templates, `CODE_OF_CONDUCT.md` | H-9 checklist absent; no `CODEOWNERS`; contributions to single-owner files have no routing rule | Owner decides; Agent 01 drafts | Template contains the H-9 checklist; routing rule written |
| 28 | Public usefulness | `nokitty assess cert\|pubkey\|keyfile` merged; read-only, local, no network (ADR-0201) | F-012, F-013 existed (corrected on P); F-014 open question; accuracy corpus is small and synthetic (NK-DEF-017) | Merge P; lane B owner decides F-014 | Assessment accuracy numbers are reported with sample size and limits, never as a score |
| 29 | Financial sustainability | No paid service; hosted free runners; public repository; this work adds no dependency, workflow or cost (`Cargo.toml` and `Cargo.lock` unchanged: `git diff --stat origin/main HEAD` lists neither) | F-007 (duplicate runs); lane A adds many jobs including macOS and arm64 runners (free for a public repository, not verified here) | Owner decides trigger policy (D-4) | Recurring cost stays $0; any paid runner needs owner approval first |
| 30 | Independent review | Agent reviews R1 and R2 (3.5); Agent 03 integration record in `ACCEPTANCE.md` | No independent human review; no external audit; no academic review | Owner (OA-09) | Each review records revision, scope, findings, severity, evidence, resolution and remaining limits; none is called an audit unless a qualified human performed it |

## 5. Consolidated roadmap

One roadmap, not a competing one: it re-sorts the existing items (section 2) into the directive's stages and adds only the
work packages that the findings of section 3 require. Every item keeps its identifier. A stage is finished when its
definition of done is met; no stage is finished because this document says so. The "State now" column is the state of 2026-12-09. The changes of 2026-12-10 are in 1.9: lanes A and D are merged (stages 2 and 3 in part) and S15 of stage 4 is corrected on `main`. The open items are in 5.1.

| Stage | Content (existing identifiers) | State now | On the v0.1 path? | Finite definition of done |
|---|---|---|---|---|
| 0 Foundation | NK-FND-001 to 023, H-1, H-3, toolchain, CI baseline, governance documents, docs check | Rows `VERIFIED_CI` or `IMPLEMENTED` on `main`; enforcement of review and CI is not technical (no protection) | yes | Default branch is `main`; `main` protected with the seven required checks of OA-02; `check-docs.sh` exit 0 on the merged commit |
| 1 Functional implementation | S2 to S11; provider, facade, CLI, key formats, policy | `IMPLEMENTED` on `main`; corrections F-002 to F-005 on P | yes | P merged with CI green; Agent 03 sign-off on S3, S4, S6 to S11 recorded; no open P0 or P1 finding |
| 2 Engineering assurance | KAT and ACVP, negative suite, interop, fuzzing, sanitizers, Miri, mutation, API gate, per-manifest dependency checks, H-7, H-8, H-11 | Lane A (CI: two failed runs and Miri running, 1.6); H-7 and H-11 not started; F-006 open | yes (S4, S6 to S8, S12, S13, S17) | Lane A merged with every job green at the merged commit; R2-1 to R2-7, F-021 and F-022 dispositioned in the ledger; F-006 closed; H-7 baseline committed |
| 3 Mathematical assurance | NK-MATH-001 to 020; NK-AMATH-001 to 020; reference model | Lanes C and D open; not executed here | no | Lanes C and D merged; Kani and Lean jobs green with the bounds stated; Agent 03 reviews NK-AMATH-015; every claim carries the Part 10 fields |
| 4 Experimental release readiness | S1, S15, S16, S17; signing and provenance dry run; private vulnerability reporting; recorded reviews | S15 `FAILED` on `main`; S16 partial (E-1); reporting disabled; signing not started | yes | S1 to S17 each evidenced on one release commit; F-001 corrected; OA-03 and OA-10 done; the owner authorizes (OA-14). No release is made by this work |
| 5 Practical defensive utility | NK-DEF-004 to 012, 017 to 021 | `nokitty assess` merged; F-012 and F-013 corrected on P; F-014 open; accessibility `NOT_STARTED` | no | Assessment fuzz target green; accessibility tests (listed below the table); accuracy reported with sample size, never as a score |
| 6 Advanced defensive resilience | Migration planning, dependency analysis, recovery assessment (NK-DEF-010, 013, 014; NK-AMATH-007 to 009; NK-PRO-012, 013 legacy) | specifications exist; no implementation | no | Each item has an approved contract (Agent 03) before any code; read-only first; no information-protection command until independently reviewed |
| 7 Long-term research and community | Advanced mathematics, external review, academic collaboration, additional platforms, translations | none claimed | no | Not a blocker for anything. No partnership or endorsement is stated until it exists |

Accessibility tests for stage 5: text output contains no escape sequences (extends F-013), warnings do not depend on colour,
JSON output parses, and a Spanish translation exists only as a tracked task.

### 5.1 Priorities of the open items

| Priority | Open on `main` (2026-12-10) | Corrected on P, awaiting integration |
|---|---|---|
| P0 | none found at the re-baseline | F-002 (CI `success` at `7b3ee614249f`, 1.8; the Verify and native jobs are `success` again at `1fd6c5290a5b`, 1.9) |
| P1 | F-006 with F-023; the OpenSSL fingerprint check (S16); Agent 03 sign-offs; the F-021 dismissal; F-029 | F-003, F-004, F-005, F-012, F-013; F-027 and F-028 (defects of P's own tests, absent from `main`; CI `success` at `336b7e80d9c1`) |
| P2 | none | F-020 |
| P3 | F-008 (part), F-009, F-015, F-018, F-025 | F-016 |
| P4 | F-014, F-017 | none |

The items of the second column are defects of `main` until P merges (F-027 and F-028 excepted). Resolved without action on P: F-010 (lane C pushed the ledger), F-011 (a stale count guard in lane B's branch; explained in 3.1). Resolved by other lanes since 12-09: F-001, F-007, F-019 and F-022 (lane A's merge) and F-024 (lane C's push).

## 6. Ownership allocation and decisions

### 6.1 Work packages

Assignments follow `GOVERNANCE.md` and `docs/governance/AGENT_COORDINATION.md`. Nothing is redistributed.

| WP | Work package | Responsible | Needs | Blocked by |
|---|---|---|---|---|
| WP-01 | Review and integrate P, file by file | Agent 02 (CLI files), Agent 03 (`keyfile.rs`), Agent 01 (assess, scripts, docs); owner merges | owner authorization (OA-08); CI on the final head (`success` at `7b3ee614249f`, 1.8; at `1fd6c5290a5b` 25 of 28 check runs, the two failures corrected in `0c35113324f4`) | OA-08 |
| WP-02 | Correct F-001 (handoff 8.1) | owner or Agent 03 (single-owner files) | decision D-3 | done by lane A's merge (1.9); only the stale ledger row S15 remains |
| WP-03 | Lane A (merged): dispositions for R2-1 to R2-7 and for the F-021 alerts (D-5: dismiss with reasons, which needs Agent 03 and a maintainer, OA-16). The `ldd` test of F-022 and the CI decision were settled by the merge | Agent 02 and 03; a maintainer for the dismissal | OA-09, OA-16 | none |
| WP-04 | Per-manifest deny and Dependabot directories (F-006), and the `fuzz/Cargo.toml` failure (F-023: `deny.toml` or the manifest) | Agent 01 | owner approval for workflow, `deny.toml` and manifest edits (OA-13) | OA-13 |
| WP-05 | Repository settings | owner | OA-01 to OA-06 | none |
| WP-06 | S16: the bar is written and the owner kept it as written (6.2); a CI reproducibility run on the runner image exists (lane A's job); the OpenSSL fingerprint check remains | Agent 01; owner | OA-10; a network path to the publisher | a network path to the publisher |
| WP-07 | Lane C: **merged 2026-12-10T23:17:43Z** (PR #17). Its conflicts with `main` had been removed by its own push (F-024); Agent 03's review of its assumptions is open | lane C; Agent 03 | order D-1 | none |
| WP-08 | Lane D (merged): Agent 03 review of its sections 5 to 7 | Agent 03 | none | none |
| WP-09 | H-7: committed baseline of `expose_secret` call sites and a check | Agent 01 | wiring into `verify.sh` is single-owner (OA-13) | none for the script |
| WP-10 | H-9 checklist in the PR template; H-11 `deny.toml` bans | owner (files); Agent 01 drafts | OA-13 | none |
| WP-11 | Commit a mutant runner so that E-2 is repeatable by others | Agent 01 | none | after WP-01 |
| WP-12 | Assessment fuzz target; decide the exit status of F-014 | Agent 01; Agent 02 for the contract | none | none |
| WP-13 | Fault-injection tests for the exit statuses 4, 9, 10, 70 (S2) | Agent 02 | none | none |
| WP-14 | `PUBLIC_API.md` section 6 and `THREAT_MODEL.md` residual-risk additions (handoffs 8.3, 8.8) | Agent 02, Agent 03 | single-owner files | none |
| WP-15 | Lane E: merge last. The lane updated its reviewed dependency universe and pins itself (F-026, `dd95532`); the merge with P was built and its tests pass (1.9). Lane C has merged (23:17:43Z), so lane E now conflicts with `main` in `docs/decisions/README.md`; since `dbe793f699a3` it also conflicts with P in `crates/nokitty-assess/src/report.rs` (F-030, handoff 8.12). The second of E and P to merge resolves both | lane E, owner merges | order D-1 (E after C and P) | none |
| WP-16 | PR #22 and P both change `CHANGELOG.md`, `ACCEPTANCE.md`, `ASSESSMENT.md`, `crates/nokitty-cli/src/lib.rs` and `scripts/mandatory-tests.txt`; the trial merge is clean and the merged tree passes `verify.sh` and the native provider script (1.9); whichever merges second re-runs `check-docs.sh` and the tests | owner merges | none | none |
| WP-17 | The Miri job limit (F-029): **decided 2026-12-10 (D-6): option 1, raise to 120**. The edit of `assurance.yml` is part of WP-18 | owner (workflow), Agent 01 | OA-18 | none |
| WP-18 | The CI-configuration draft PR that D-7 and D-6 authorize: versions on the two path dependencies of `fuzz/Cargo.toml` (`nokitty-core` `0.1.0`, `nokitty-refmodel` `0.0.0`; F-023), `"NCSA"` in `deny.toml` (the wildcard-path ban stays), a `cargo deny` loop over every lockfile manifest in `supply-chain.yml` (F-006) and `timeout-minutes: 120` in `assurance.yml` (F-029). One PR, draft, on a new `claude/` branch | Agent 01 prepares; the owner reviews and merges | D-6, D-7 | PR #20 is not merged yet; nothing is prepared before it is. The merge of its loop with PR #23's SBOM edit (different hunks) was not tried |

### 6.2 Decisions

Each decision has four options with the logic and the evidence that bears on it. The recommendation is mine; the choice is
the owner's.

**D-1. Merge order of P, A, C, D** (evidence: 1.6 and 1.7).

| Option | Order | Logic | Cost and risk |
|---|---|---|---|
| 1 (recommended) | P, then A, then C, then D | P merges into `main` with no conflict, was the smallest (19 files of code and tests when written; 31 files in PR #20 at `1fd6c5290a5b`, which includes this document and its evidence; 0 new dependencies) and corrects F-002 to F-005, F-012 and F-013 with fail-before evidence. A follows: `main` with A is clean, P with A conflicts only in `CHANGELOG.md`. C is clean against `main` and P, and conflicts only with A in `ACCEPTANCE.md`, so the second of A and C resolves one append-append conflict. D is stacked on A and conflicts with `main` in seven files until A is merged and D is rebased onto it | F-001 and F-019 stay on `main` until A merges; A's review (R2-1 to R2-5) and the disposition of F-021 gate it |
| 2 | A, then P, then C, then D | A corrects F-001 and F-019 first | 133 files, two failed runs (F-021, F-022) and one run still going gate the P0 fix of F-002; P then conflicts in `CHANGELOG.md` |
| 3 | C, then P, then A, then D | C is clean against `main` and independent of the others in code | A then inherits the `ACCEPTANCE.md` conflict with C instead of C inheriting it from A; nothing is gained, and C's results are the least reviewed (not executed here, no Agent 03 review). Not recommended |
| 4 | One integration branch assembled by the owner (merge all four, test once) | one CI cycle | The first conflicting set is seven files, one of them the lockfile; it overwrites no one's work only if each lane agrees; an integration failure has four possible causes. Not recommended |

**D-1 answered 2026-12-10: option 1 (P, A, C, D).** What followed: lane A, with lane D inside it, was merged by the owner at 20:41Z, before P. P is therefore unmerged and F-002 (P0) is open on `main`. The open lanes are P, C and E, and the independent pull requests #22 (lane F) and #23 (lane G). The order P, then C, then E is compatible with the answer and with lane E's own Q-4. Lane C needs no Kani reconciliation any more (F-024). Lane E made its pin edit itself (F-026, `dd95532`). PR #22 changes documents and, since its fifth commit, CLI code and tests; it merges clean with P and the merged tree passes `verify.sh` and the native provider script (1.9). Lane C conflicts with lane E in `docs/decisions/README.md` and with lane F in `ACCEPTANCE.md`: whichever of each pair merges second resolves that file.

**D-2. Identifier namespace** (evidence: F-009, 2.6, Appendix B).

| Option | Description | Logic | Risk |
|---|---|---|---|
| 1 (recommended now) | Keep legacy NK-PRO-001 to 015; write directive items as `NK-PRO-Dnnn` | zero file churn; `REQUIREMENTS.md` says identifiers are stable; already used by `scripts/repro-build-check.sh` and this document | the directive's own names are not canonical |
| 2 | Renumber the legacy items (for example to NK-LEG-nnn) | frees the directive's names | breaks the stability rule; every citation changes |
| 3 | Adopt the directive's NK-PRO-001 to 030 and retire the legacy 001 to 015 with the Appendix B mapping | the owner's names are canonical | the legacy ids are removed from the registry; allowed only with the mapping kept, so nothing is silently dropped |
| 4 | A new family for the directive (for example NK-MAT-001 to 030) | no collision, no retirement | a third NK-PRO-like family to remember |

**D-2 answered 2026-12-10: option 1 (keep the legacy ids; directive items written `NK-PRO-Dnnn`).** This document already follows it; no file changes. Lane E's family NK-LONG-001 to 030 is not addressed by the answer (default below).

**D-3. How to correct F-001** (evidence: F-001, handoff 8.1).

| Option | Route | Logic | Risk |
|---|---|---|---|
| 1 (recommended) | A small owner or Agent 03 PR with the replacement text of handoff 8.1 | immediate; S15 is a release blocker; three statements | the same sentences are rewritten again when lane A merges (identical text merges cleanly if unchanged) |
| 2 | Merge lane A | A already holds corrected documents | S15 waits for A's review and CI |
| 3 | Cherry-pick lane A's two documents into a separate PR | reuses reviewed text | the cherry-pick needs the owner's authorization for single-owner files, and A's later merge conflicts if the text differs |
| 4 | Defer to the release PR | no work now | `main` keeps stating that no cryptographic operation exists; S15 stays `FAILED` |

**D-3 answered 2026-12-10: option 1 (a small PR with the text of handoff 8.1).** Overtaken: lane A's merge (option 2's route) replaced the statements on `main` before any PR was opened, so no PR was made and handoff 8.1 is closed (1.9). The same route stays available for the one text defect that remains, the stale ledger row S15.

**D-4. Workflow trigger policy** (evidence: F-007, counted on PR #20: one push gave 6 runs and 666 job-seconds, 320 of them for the second event; cost today $0 on public-repository runners).

| Option | Policy | Logic | Risk |
|---|---|---|---|
| 1 | Keep `push` on `claude/**` and `pull_request` | most signal | two runs per push to a PR branch |
| 2 (recommended, with 3) | `push` on `main` only, `pull_request` for the rest | one run per PR update | a branch without a PR gets no CI |
| 3 | Add `concurrency` with cancel-in-progress | cancels superseded runs of one event | the push and pull_request runs have different group keys unless normalized, so it does not remove the duplicate by itself (observed: the `Crypto provider` push run was not cancelled by the `pull_request` run that started while it ran) |
| 4 | Path filters for the heavy jobs | fewer runs for documentation-only pushes | a required check that is skipped can block a merge once `main` is protected |

**D-4 answered 2026-12-10: options 2, 3 and 4 (`push` on `main` only; cancel superseded runs; path filters for heavy jobs).** A decision only: this branch edits no workflow. Lane A's merge already put it in place. `ci.yml` and `supply-chain.yml` trigger on `push` to `main` and on `pull_request`, with `concurrency` and `cancel-in-progress: true`, and P's head has 5 workflow runs, all `pull_request`. Consequence for OA-02: `assurance.yml`, `cflite_pr.yml`, `codeql.yml` (on pull requests) and `scorecard.yml` (on pull requests) are path-filtered, so none of them can be a required check, because a skipped required check can block a merge.

**D-5. Disposition of lane A's two code-scanning alerts** (evidence: F-021; the alert list itself is not readable with this
token, so the rule identifier is not known).

| Option | Action | Logic | Risk |
|---|---|---|---|
| 1 (recommended) | After Agent 03 confirms the reading of F-021, dismiss both alerts in the code-scanning interface with a written reason (production line: false positive, because the buffer is overwritten by `RAND_bytes_ex` before use and an error returns first; test line: used in tests) and record the reason in the ledger | it matches the code as read; the query stays active for every other file; reviewed FFI code is not touched | a dismissal is a recorded human judgement, not a machine result, and needs a maintainer who may dismiss alerts (this work changed no repository setting) |
| 2 | Change the production code so that one function returns the filled nonce (for example `fresh_nonce(&LibCtx) -> Result<[u8; 12], Error>`) | the pattern disappears for every reader | whether the alert disappears cannot be known without running CodeQL, which was not possible here; the test-code alert remains; it edits reviewed FFI code |
| 3 | Exclude the query that raised the alert in the CodeQL configuration (the check output gives its title, "Hard-coded cryptographic value", not its identifier) | no alert | disables a rule that looks for real hard-coded keys and nonces in every file; a configuration change needs owner approval. Not recommended |
| 4 | Leave both alerts open | no work | the check stays red and the alerts stay on the repository's list; once OA-02 requires checks, a required code-scanning check would block the merge. Not recommended |

**D-5 answered 2026-12-10: option 1 (dismiss with reasons).** Not done. It needs Agent 03's confirmation of the reading in F-021 and a maintainer who may dismiss code-scanning alerts. The alert list is unreadable with this token (HTTP 403), so the alert numbers are not known here. It is OA-16. In the web interface: Security, Code scanning, open each alert, Dismiss alert, choose a reason, write the comment. Nothing was run.

**S16 bar (OA-10). Answered 2026-12-10: keep S16 as written.** The bar is the one in `specifications/RELEASE_V0_1.md` S16 and `docs/architecture/SUPPLY_CHAIN.md` section 4. The 12-09 text of 3.3, WP-06 and OA-10 treated it as unstated; that was wrong and is corrected here.

**D-6. The Miri job limit** (evidence: F-029; handoff 8.11).

| Option | Action | Logic | Risk |
|---|---|---|---|
| 1 (recommended) | Raise `timeout-minutes` from 60 to 120 | one line; every test stays under Miri; the check name is unchanged; $0 on public-repository runners; re-evaluate if a successful run passes 75 minutes | a hung job can run two hours before it ends |
| 2 | Shard by test binary (unit tests 1421 s locally, `mutation_kills` 962 s, the rest about 30 s) | shortest wall time and 60 minutes of margin per shard | the check names change (the required-check list of OA-02 must follow) and the workflow gets longer |
| 3 | Keep 60, exclude or thin tests under Miri | no workflow change | less Miri coverage, and the next added test can recreate the problem |
| 4 | Leave as is | no work | cancelled runs without a verdict stay possible |

**D-6 answered 2026-12-10: option 1 (raise to 120).** A decision only. The owner then answered where the one-line edit goes: with the
CI-configuration PR of D-7, after #20 merges. `assurance.yml` is not edited by PR #20. It is WP-18.

**D-7. The `cargo deny` loop, the fuzz manifest and `deny.toml`** (evidence: F-006, F-023; handoffs 8.5 and 8.9).

| Option | Action | Logic | Risk |
|---|---|---|---|
| 1 (recommended) | One draft PR after #20 merges: versions on the two path dependencies of `fuzz/Cargo.toml`, `"NCSA"` in `deny.toml` (the wildcard-path ban stays), a deny loop over every lockfile manifest in `supply-chain.yml` | in a scratch worktree this made `fuzz/Cargo.toml` pass and left the root manifest passing; the wildcard ban stays in force for every other manifest | needs a new `claude/` branch name because this branch's PR will have merged; the loop and PR #23's SBOM edit are in different hunks, their merge was not tried |
| 2 | `"NCSA"` plus `allow-wildcard-paths = true` in `deny.toml`, no fuzz manifest edit, plus the loop | smaller diff | the wildcard-path ban is relaxed for every manifest |
| 3 | The owner applies it by hand | no PR from the agent | handoffs 8.5 and 8.9 hold the exact text |
| 4 | Defer | no work | F-006 and F-023 stay open; CI keeps checking the root manifest only |

**D-7 answered 2026-12-10: option 1.** The answer is the go-ahead for the three owner-controlled files (`deny.toml`, `fuzz/Cargo.toml`,
`supply-chain.yml`) in one draft PR, and, by the answer to D-6, for `assurance.yml` line 144. Nothing is prepared yet: it waits for PR #20
to merge (WP-18).

**D-8. Escaping in the text report of `nokitty assess`** (evidence: F-013; lane E's open question Q-8). The report wrote control
characters, DEL, C1, line and paragraph separators and bidirectional formatting characters as `\u{..}`. Not escaped: the invisible
format characters U+200B to U+200D, U+2060, U+FEFF and U+00AD, and the backslash itself, so a file named with the literal text `\u{1b}`
printed the same as a file whose name holds the escape character. The JSON writer escaped the invisible characters, not the text report.

| Option | Behaviour | Logic | Risk |
|---|---|---|---|
| 1 (recommended) | Also escape the six invisible characters and write a backslash as two | the text output is injective, and zero width lookalike names become visible | a legitimate zero width non-joiner or joiner is shown as an escape; other format characters stay unescaped |
| 2 | Escape the invisible characters only (lane E's implementation) | lookalike names become visible | the output stays ambiguous for names that hold a literal `\u{..}` |
| 3 | Accept as is (lane E's recommendation) | no change | the two gaps stay documented |
| 4 | Refuse such names | no unsafe name is printed | hides findings. Not recommended |

**D-8 answered 2026-12-10: option 1.** Implemented in `dbe793f699a3` with six tests and fail-before evidence (1.10). It makes F-030.

**D-9. The rule against model identifiers in commit messages** (evidence: F-025; OA-17). `CLAUDE.md` forbids them; 76 of the 136 commits
reachable from `main` carry one, as a `Co-Authored-By` trailer that the platform supplies, and the attribution guidance of the Claude
Code session asks for the same trailer. This branch omits it (0 of its commits carry one; every commit keeps the `Claude-Session`
trailer, which discloses AI authorship without naming a model).

| Option | Action | Logic | Risk |
|---|---|---|---|
| 1 (recommended) | The rule stands | no change to `CLAUDE.md`; the owner tells the other lanes' sessions to omit the trailer | history cannot be rewritten without a force-push, so the 76 commits stay |
| 2 | Allow the platform's trailer and nothing else | matches 76 of 136 commits already on `main` | `CLAUDE.md` is amended |
| 3 | The rule stands plus a CI guard on new commits only | enforcement | a workflow edit (owner-controlled); it fails the next push of every lane that still adds the trailer |
| 4 | Drop the rule | no conflict between the rule and the platform | model names would be allowed in commit messages, pull request text, code comments and repository files |

**D-9 answered 2026-12-10: option 1 (the rule stands).** No change to `CLAUDE.md`. What remains is the owner's: telling the other lanes'
sessions to omit the trailer (OA-17).

**Default applied unless the owner objects.** This document is the dependency model, the findings register, the roadmap and the owner-action register. Lane E's annex `docs/roadmap/NK-LONG_TRACEABILITY.md` is the traceability home of NK-LONG-001 to 030. Neither redefines the other's identifiers. Silence is not taken as an answer to any open question.

## 7. Owner-action register

Everything here is owner-controlled (repository settings, authorizations, decisions) or needs an environment that this
work did not have. Ordinary engineering is not listed: it is in 6.1. The register also absorbs `PROJECT_STATUS.md` B-1 to B-7
and lane D's OA-1 to OA-10 (mapping at the end of this section). **No command below was run here**; settings are not changed by
this work. The verification commands are read-only requests, and the answers quoted in the "Now" column are the observed
values at 2026-12-09T08:02Z (`docs/development/evidence/nkpro-github-state.txt`). They were re-read on 2026-12-10T20:57Z (`nkpro-github-state-1210.txt`) and are unchanged except where a row says otherwise.

| ID | Action | Reason and evidence | Urgency, blocked by | Verify; now | Cost |
|---|---|---|---|---|---|
| OA-01 | Make `main` the default branch | Default is `claude/dreamy-cerf-22mhbs`, 44 commits behind `main` (12-10). Dependabot PR #1 targets it (B-1). Observed 2026-12-10: the Scorecard job on `main` fails with "Only the default branch claude/dreamy-cerf-22mhbs is supported." (1.9) | high; none | `gh api repos/Darth-Necro/NoKitty --jq .default_branch`; now `claude/dreamy-cerf-22mhbs` | $0 |
| OA-02 | Protect `main` with a branch ruleset | `protected: false`, `rulesets: []`; `GOVERNANCE.md` review and CI rules are not enforced (D025) | high; OA-01 | `gh api repos/Darth-Necro/NoKitty/branches/main --jq .protected`; now `false` | $0 |
| OA-03 | Enable private vulnerability reporting, then name the channel in `SECURITY.md` | `{"enabled":false}`; SL-13 states that private reporting is disabled (B-2, NK-FND-013, D020). the `SECURITY.md` hunk of PR #22 (the one part of its diff read here) states that no private reporting route is confirmed, with `enabled: false` on 2026-12-10 | high; none | `gh api repos/Darth-Necro/NoKitty/private-vulnerability-reporting`; now `{"enabled":false}` | $0 |
| OA-04 | Set repository topics | `topics: []` (B-6; the description is already set) | low; none | `gh api repos/Darth-Necro/NoKitty --jq .topics`; now `[]` | $0 |
| OA-05 | Enable Dependabot alerts | The state is unknown here: the path is refused through the proxy. Version updates are configured in `.github/dependabot.yml`; alerts are a separate setting | medium; none | UI: Settings, Code security; now unknown | $0 for a public repository |
| OA-06 | Review Actions permissions; enable secret scanning and push protection | Unknown here (paths refused); H-12 needs a scanner allowlist for test vectors once scanning is on | medium; none | UI: Settings, Actions, General; Settings, Code security; now unknown | $0 for a public repository |
| OA-07 | Decide the identifier namespace (D-2). **Decided 2026-12-10: keep legacy; directive items `NK-PRO-Dnnn`** | F-009; this document uses `NK-PRO-Dnnn`. Lane E's NK-LONG family is not covered by the answer | done; none | no `REQUIREMENTS.md` change is needed for the answer | $0 |
| OA-08 | Authorize integration of P (including its changes to Agent 02's CLI files and Agent 03's `keyfile.rs`), then lane C, then lane E. Order D-1 was answered 2026-12-10; lanes A and D merged (20:41Z, 20:14Z) and lane C merged (23:17:43Z, before P); the owner marked PR #20 ready for review at 23:19:11Z; lanes E and F then merge `main` and resolve their conflicts (1.10, handoff 8.12) | Trial merges (1.9); F-002 (P0) stays open on `main` until P merges | high; CI on P: `success` at `7b3ee614249f` (1.8); at `1fd6c5290a5b` 25 of 28 check runs, the two failures corrected in `0c35113324f4` | PR #20 merges | $0 |
| OA-09 | Assign reviews: Agent 03 on NK-AMATH-015 and lane A's FFI (R2); sign-offs on S3, S4, S6 to S11; commission independent human review | `RELEASE_V0_1.md` section 5; sections 3.5 and 9; self-review is not independent review | medium; none | review records exist with revision, scope, findings, resolution | owner's choice; none assumed |
| OA-10 | Cross-check the pinned OpenSSL signing-key fingerprint against the publisher from an unrestricted machine; the S16 bar was stated 2026-12-10: keep as written (6.2) | S16; E-1 (3.3); B-3 (`openssl-library.org` refused by the proxy) | medium; a network path | fingerprint comparison recorded in the ledger | $0 |
| OA-11 | Trademark and export-control review | B-4 (legal) | low; counsel | review record | outside this work's scope; none assumed |
| OA-12 | Decide platform scope (Windows, macOS, arm64) | B-5; lane A's and D's non-blocking jobs (the macOS job fails at one test, F-022); non-Unix paths not built (R1-10) | low; none | scope recorded in `SECURITY_LIMITATIONS.md` SL-8 | $0 on public-repository runners; confirm before adding any |
| OA-13 | Approve workflow and single-owner file changes: per-manifest `cargo deny` and Dependabot directories (F-006), the `fuzz/Cargo.toml` licence and wildcard failures (F-023: `deny.toml` or the manifest), trigger policy (D-4), a separate H-6 job, the H-7 check wired into `verify.sh`, `deny.toml` bans (H-11), the H-9 PR-template checklist, a `CODEOWNERS` file, lane D's Python fixture check (its OA-8) | `AGENT_COORDINATION.md`: CI and single-owner files | medium; none | each change appears as a reviewed PR | $0 |
| OA-14 | Release authorization | None requested. No tag, release or crate publication was made, and none will be made by this work. S1 to S17 and the sign-offs of `RELEASE_V0_1.md` section 5 come first | n/a; OA-03, OA-08, OA-09, OA-10 | n/a | n/a |
| OA-15 | Verify, from an unrestricted machine, the citations this work and the lanes could not read, and provide a Lean toolchain | B-3, B-7; `ASSESSMENT.md` ("reviewer action": thresholds cited from knowledge); lane D's B-8, B-9, OA-4, OA-5 | medium; a network path | the K-coded rows in the lane documents change to E or are removed | $0 |

| OA-16 | Dismiss the two code-scanning alerts of F-021 with written reasons, after Agent 03 confirms the reading | F-021; D-5 answered 2026-12-10 | medium; Agent 03 | UI: Security, Code scanning; the alert list is unreadable with this token (HTTP 403), now unknown | $0 |
| OA-17 | **Decided 2026-12-10 (D-9): the rule stands.** Remaining: tell the other lanes' sessions to omit the model-naming trailer from their commits (`CLAUDE.md` is unchanged). The original ask was to decide whether the `CLAUDE.md` rule against model identifiers in commit messages stands | F-025: 76 of 136 commits on `main` carry one; a platform-supplied attribution trailer conflicts with the rule | low; none | the rule or the trailer guidance changes in `CLAUDE.md`; history is not rewritten | $0 |
| OA-18 | **Decided 2026-12-10 (D-6): raise to 120; the edit goes with the CI-configuration PR of D-7 after #20 merges (WP-18).** The original ask was to decide what to do about the Miri job's 60-minute limit, then authorize the edit of `assurance.yml` (handoff 8.11) | F-029: successful runs took 17 to 50 minutes, two heads of two lanes ended at the limit | medium; none | `gh api 'repos/Darth-Necro/NoKitty/actions/workflows/assurance.yml/runs?branch=<branch>'`, then `.../actions/runs/<id>/jobs`; now: the last successful runs took 31 min 3 s to 49 min 33 s | $0 on public-repository runners |

Mapping of earlier identifiers: B-1 to OA-01; B-2 to OA-03; B-3 and B-7 to OA-15; B-4 to OA-11; B-5 to OA-12; B-6 to OA-04;
lane D OA-1 to OA-08; OA-2, OA-6 and OA-7 to OA-09; OA-3 to Agent 01 after lane C merges; OA-4 and OA-5 to OA-15; OA-8 to
OA-13; OA-9 needs nothing; OA-10 (calibration of the assessor's `Confidence`) to the lane B owner, with F-014.

Commands for the owner to run (read the output before relying on it; these were not run here):

```bash
# OA-01
gh api -X PATCH repos/Darth-Necro/NoKitty -f default_branch=main

# OA-03
gh api -X PUT repos/Darth-Necro/NoKitty/private-vulnerability-reporting

# OA-04
gh api -X PUT repos/Darth-Necro/NoKitty/topics -f 'names[]=post-quantum-cryptography' -f 'names[]=rust' -f 'names[]=cryptography' -f 'names[]=defensive-security'

# OA-05
gh api -X PUT repos/Darth-Necro/NoKitty/vulnerability-alerts

# OA-06
gh api -X PATCH repos/Darth-Necro/NoKitty -f 'security_and_analysis[secret_scanning][status]=enabled' -f 'security_and_analysis[secret_scanning_push_protection][status]=enabled'
gh api -X PUT repos/Darth-Necro/NoKitty/actions/permissions/workflow -f default_workflow_permissions=read -F can_approve_pull_request_reviews=false
```

OA-02 in the web interface: Settings, Rules, Rulesets, New branch ruleset, target `main`. Enable: restrict deletions, block
force pushes, require a pull request before merging, require status checks to pass with "require branches to be up to date".
Required checks (the seven that are green on `main` today, by exact name): `Verify (ubuntu-24.04)`, `Dependency policy
(cargo-deny)`, `CycloneDX SBOM (cargo-cyclonedx)`, `Native providers (OpenSSL 3.5.10)`, `Native providers (OpenSSL 4.1.1)`,
`Reference model (nokitty-refmodel)`, `Reproducible CLI build` (re-read 2026-12-10 at `1cc83b5f17f4`; all seven are `success` there).
The 12-09 list named `OpenSSL provider, ignored tests (ubuntu-24.04)`: lane A's merge removed `crypto-provider.yml`, that job no
longer exists, and a ruleset that required it would block every merge. Do not require "Research liboqs cross-provider
(non-blocking)" or the arm64 and macOS jobs: they are non-blocking by design. Do not require a check of `assurance.yml`,
`cflite_pr.yml`, `codeql.yml` or `scorecard.yml` while their pull-request triggers are path-filtered (6.2, D-4), and not Scorecard
until OA-01 is done.

## 8. Handoffs: changes that other owners' files need

Files named here were not edited by this branch. Texts are proposals for the file's owner to accept, change or reject.

**8.1 F-001: `SECURITY.md` lines 13 to 14, `docs/security/SECURITY_LIMITATIONS.md` section 1 and SL-8 (owner, Agent 03).** **Closed 2026-12-10 by lane A's merge** (the quoted statements no longer exist on `main`, 1.9); the text below is the 12-09 proposal, kept for the record. The proposed `check-docs.sh` guard was not added (`git grep` in `scripts/` finds none).
Replace "The current release implements no cryptographic operations. Its CLI reports identity and maturity only." with
"The `nokitty` library and CLI perform experimental cryptographic operations through OpenSSL (ML-KEM, ML-DSA, hashing,
HKDF, AES-256-GCM). They have not been independently reviewed. Do not use them to protect sensitive data." Replace the
body of section 1 with "The `nokitty` executable performs the experimental cryptographic operations described in SL-1 and
provides the read-only assessment command `nokitty assess`. The `nokitty` crates contain no network access. It
writes files only where a command is given an output path; each output is created exclusively and is never overwritten."
Replace SL-8 with "Dependency policy covers the crate graph of each manifest that CI checks (see F-006 in
`docs/development/MATURITY_FRAMEWORK.md`). OpenSSL is a run-time dependency of the provider crate and is version-gated at
run time; liboqs is not part of the release build." A guard that fails `check-docs.sh` when either file says "no
cryptographic operation" while the facade exports one is proposed with it.

**8.2 F-008: `ROADMAP.md`, `PROJECT_STATUS.md` (owner).** Partly done on `main` (1.9); PR #22 changes both files (its diff was not reviewed here). Update the milestone states (M1 and M2 are merged work), B-1 (`main`
is `83b8526` and not the default branch), B-6 (description applied, topics open), and the retargeting statement of line 83.

**8.3 F-018: `specifications/PUBLIC_API.md` section 6 (Agent 02).** Specify: (a) an argument that is not valid UTF-8 is refused
with exit status 2 and file names that are not valid UTF-8 are unsupported; (b) an input path that is not a regular file
is refused with exit status 7 before it is opened (assessment: exit 21, `not-a-regular-file`); a path replaced between the
check and the open can still block; (c) outputs are created exclusively; the public output is created first and the secret
last; after a returned error no secret file and no unpaired output exists; cleanup is best effort and the message says when
it failed; a killed process can leave a public output or a partial mode-0600 file.

**8.4 F-015: `docs/development/PROVIDER_REQUIREMENTS.md` (Agent 02).** Map "VERIFIED", "DOCUMENTED" and "VERIFIED
(preliminary)" to the ledger vocabulary, or add a per-requirement ledger row.

**8.5 F-006: `.github/workflows/supply-chain.yml`, `.github/dependabot.yml` (owner).** **Authorized 2026-12-10 (D-7): Agent 01 prepares the loop in one draft PR after #20 merges (WP-18); PR #23 covers the Dependabot half.** Replace the single `cargo deny` step
with a loop, and add a `cargo` Dependabot entry for each directory that holds a lockfile. On 2026-12-10 seven manifests are checked by V03 and V08 together (the root and six more; lane C adds further ones when it merges), and `fuzz/Cargo.toml` fails until handoff 8.9 is applied:

```yaml
      - name: Run cargo-deny (advisories, licenses, bans, sources) for every manifest with a lockfile
        run: |
          for m in Cargo.toml crates/nokitty-oqs/Cargo.toml reference-models/nokitty-refmodel/Cargo.toml research/provider-probes/Cargo.toml verification/nokitty-bench/Cargo.toml verification/nokitty-kani/Cargo.toml fuzz/Cargo.toml; do
            cargo deny --locked --manifest-path "$m" check advisories bans licenses sources
          done
```

**8.6 H-9 and H-11 (owner).** A standards re-verification checklist in `.github/pull_request_template.md`; `deny.toml` bans
for `oqs`, `oqs-sys`, `openssl-src`, `ring`, `aws-lc-rs`, `ml-kem`, `ml-dsa` (H-11). Checked here: none of the four lockfiles
contains a package named `oqs`, `oqs-sys`, `ring`, `openssl-src`, `aws-lc-rs`, `ml-kem` or `ml-dsa` (`grep -c '^name = "<name>"'`
returned 0 for each), so these bans fail no lockfile today.

**8.7 Lane A (merged; Agent 02, Agent 03, lane A).** R2-1 to R2-7 (3.5) are open items on `main`. F-021: the disposition of the
two code-scanning alerts (D-5, OA-16). F-019 and F-022 are corrected on `main` (1.9): `release_features.rs` now selects `otool -L`
and `libSystem` on macOS and `ldd` and `libc.so` elsewhere (lines 78 to 83), which is the change that the 12-09 version of this
handoff proposed. Lane C and lane D need no action from this handoff.

**8.8 `THREAT_MODEL.md` section 8 (Agent 03).** Add two residual risks that the corrections state but do not close: a path
replaced by a FIFO between the type check and the open can block the process; a killed process can leave a public output
or a partial secret file that blocks a retry.

**8.9 F-023: `fuzz/Cargo.toml`, `deny.toml`, `.github/workflows/supply-chain.yml` (owner).** **Authorized 2026-12-10 (D-7): correction (2) below, in the same draft PR (WP-18).** Either correction below was tried in a scratch worktree at `1fd6c5290a5b`. Each made `cargo deny --locked --manifest-path fuzz/Cargo.toml check bans licenses` exit 0 and left the root manifest passing (`nkpro-merge-1210-verification.txt`). Neither is committed. (1) In `deny.toml`, add `"NCSA"` to the allowed licences and `allow-wildcard-paths = true` to `[bans]`. (2) In `fuzz/Cargo.toml`, give the two path dependencies their versions (`nokitty-core = { path = "../crates/nokitty-core", version = "0.1.0" }` and `nokitty-refmodel = { path = "../reference-models/nokitty-refmodel", version = "0.0.0" }`) and add `"NCSA"` to the allowed licences; the fuzz lockfile did not change. Option (2) keeps the wildcard ban in force for every other manifest. The justification that `deny.toml` requires for a new licence entry (`docs/legal/LICENSING.md`) is for whoever adds it to write. Then add `fuzz/Cargo.toml` to the loop of 8.5.

**8.10 F-026: lane E (PR #21). Closed 2026-12-10 22:44Z:** lane E made this edit in its commit `dd95532` and the 17 `sovereignty` tests pass on its merge with P (1.9). The request as made at 21:13Z follows. Before merging, update the reviewed dependency universe and pins in `crates/nokitty-cli/tests/sovereignty.rs` so that `nokitty-amath` (named by the first failure) and every other package that `Cargo.lock` now holds are reviewed, then run `cargo test -p nokitty-cli --locked --test sovereignty` on a merge with current `main`. The failing test names the review that this needs (`docs/security/DIGITAL_SOVEREIGNTY.md` section 4: each added package checked for network, telemetry and service capability); it is the lane's review, not a mechanical edit.

**8.11 F-029: `.github/workflows/assurance.yml`, job `Miri (nokitty-core)` (owner).** **Decided 2026-12-10 (D-6): option (1); the edit is part of the draft PR of WP-18, after #20 merges.** The job has `timeout-minutes: 60` (line 144 on `main`). Four options. (1) Raise the limit to 120: one line, every test stays under Miri, the check name is unchanged, $0 on public-repository runners; a hung job then runs up to two hours before it ends. (2) Split the job into a matrix by test binary (the unit tests, `mutation_kills` and the rest; they took 1421 s, 962 s and about 30 s locally): the shortest wall time and 60 minutes of margin per shard, but the check names change (the required-check list of OA-02 must follow) and the workflow gets longer. (3) Keep 60 minutes and exclude or thin tests under Miri, as lane C did for its own: no workflow change, less Miri coverage, and the next test that is added can cause the same failure. (4) Leave it. Recommendation: (1) now and (2) if a successful run passes 75 minutes. Neither was run here; a full Miri run takes about 40 minutes on this machine (1.9).

**8.12 F-030: lane E (PR #21), `crates/nokitty-assess/src/report.rs`.** Lane E's copy of this file is byte-equal to P's file before `dbe793f699a3` (blob `d983ac64f0c8`), so taking P's version loses nothing of lane E: after merging `main` (once P is in it), run `git checkout origin/main -- crates/nokitty-assess/src/report.rs` and `git add` it; before P merges, `git checkout origin/claude/lucid-cray-kcdz6x -- crates/nokitty-assess/src/report.rs`. Then run `bash scripts/verify.sh` and `cargo test -p nokitty-cli --locked --test sovereignty`. The trial of 1.10 did this on a merge of the two heads: no other path conflicts, `verify.sh` exit 0 (443 passed, 0 failed, 70 ignored) and the native script exit 0 (356 passed, 0 failed). Lane E also conflicts with `main` in `docs/decisions/README.md` since lane C merged; that file needs a hand merge and was not trialled here.

## 9. Review status

The directive separates kinds of review. They are not interchangeable, and only the first three exist for this work.

| Kind | Exists? | Subject and revision | Findings | Resolution | Limits |
|---|---|---|---|---|---|
| Author testing | yes | P: tests in 3.1 and 3.2, run at `8dfc6af36329`; the six tests of D-8, run at `dbe793f699a3` (1.10) | none | n/a | the author wrote the tests and the fixes. The change of `dbe793f699a3` has not been read by a reviewer agent |
| Automated testing | yes, local and CI for P | V04 to V10 (1.3); CI on `main` (1.4); CI on P (1.8); V01 to V08 at `1fd6c5290a5b`, CI on `main` at `1cc83b5f17f4` and on P's merge head (1.9) | F-020 (found by V07); F-023 (found by V08); F-027 and F-028 (found by CI on the merge head) | F-020, F-027 and F-028 corrected; F-023 open | no workflow runs `check-no-research.sh` or `repro-build-check.sh`; the OpenSSL 4.1.1, liboqs and SBOM jobs ran in CI on P but not here; the macOS and arm64 jobs exist only on lanes A and D |
| Independent agent review | yes | R1: this branch's original series `4307cba..5aefdb0`. R2: lane A's FFI diff at an earlier head | R1: 0 critical, high or medium; 6 low, 4 nit. R2: 0 critical, high or medium; 5 low, 2 nit, 2 further nits | R1: dispositions in 3.5, checked by the author, **not re-reviewed** by the reviewer on the rebuilt series. R2: open, handoff 8.7 | A reviewer agent can share blind spots with the author agent. Neither report is an audit |
| Independent human review | **no** | none | none | OA-09 | outstanding |
| Professional cryptographic audit | **no** | none | none | OA-09 | outstanding; the corrections here are not cryptographic |
| Academic peer review | **no** | none | none | none claimed | outstanding |
| Regulatory validation | **no** | none | none | none claimed | outstanding |

Agent 03's integration record in `ACCEPTANCE.md` is also an agent review; the sign-offs that `RELEASE_V0_1.md` section 5
requires (S3, S4, S6 to S11) are not recorded as given (re-checked at `1fd6c5290a5b` in `ACCEPTANCE.md`: no sign-off text found, grep exit 1). Nothing in this document is called audited, certified or
independently verified. Lane A's FFI code, the subject of R2, has been on `main` since 2026-12-10T20:41Z; R2-1 to R2-7 are open there (3.5).

P's changes touch files in other agents' areas (`crates/nokitty-cli`, `crates/nokitty-core/src/keyfile.rs`,
`crates/nokitty-assess`, one ledger row). Each of those changes needs the owning agent's acceptance (OA-08, WP-01) before it
counts as reviewed.

## 10. Evidence index

Flat files under `docs/development/evidence/`. Each begins with the commands it records; outputs are verbatim, except that
trailing whitespace is removed, that `nkpro-fail-before.txt` keeps the summary line and the failing-test lines of each run, not the full cargo
output, and that CI log lines in `nkpro-lane-a-ci-details.txt`, `nkpro-lane-b-ci-repro.txt` (part 2) and `nkpro-ci-on-P.txt` have the byte-order mark, the timestamps and the colour sequences removed. Absolute paths in them are scratch directories of the working session.

| File | Content | Produced by |
|---|---|---|
| `nkpro-baseline-main-4307cba.txt` | B01 to B07, the verification of `main` before PR #18 merged | `bash` driver, commands inline |
| `nkpro-verification-P.txt` | V01 to V10 at `8dfc6af36329`; the V07 and V10 re-run at `1669205c075b` | `bash` driver, commands inline |
| `nkpro-fail-before.txt` | E-2: fail-before runs and mutants (3.2) | `git archive` of the parent commits; scripted text mutants |
| `nkpro-reproducibility.txt` | E-1, both environments (3.3) | `bash scripts/repro-build-check.sh` |
| `nkpro-defect-reproductions.txt` | CLI and assessment reproductions, the `oid::encode` probe, the F-020 decoy experiment (3.4) | scripts and scratch worktrees, commands inline |
| `nkpro-github-state.txt` | repository settings, branches, pull requests, check runs (1.4 to 1.6), and the output, annotations and job steps of every non-successful run | `gh api` (read-only), commands inline |
| `nkpro-lane-a-ci-details.txt` | F-021 and F-022: the code each result points at on lane A and on `main`, the macOS job definition, the failing part of the job logs of lanes A and D | `git show`, `git grep`, `gh api .../actions/jobs/<id>/logs` |
| `nkpro-trial-merges.txt` | the matrix of 1.7 | `git merge-tree --write-tree --name-only` |
| `nkpro-lane-b-ci-repro.txt` | F-011: the local re-run of lane B's CI job script (part 1) and the cause found in the failed job's log, the guard in the workflow file and the commit that corrected it (part 2) | `bash scripts/ci-provider-openssl.sh` at `a0a133154aec`; `gh api .../actions/jobs/<id>/logs`; `git show`, `git log -S` |
| `nkpro-ci-on-P.txt` | 1.8 and F-007: the runs, check runs and jobs of the head with durations, the steps of each job, the result line of every test added on P, the totals, the gates, and what each event checked out | `gh api` (read-only), `git`, `grep` on the job logs; commands inline |
| `nkpro-agent-reviews.txt` | the reports of R1 and R2, verbatim | reviewer agents |
| `nkpro-merge-1210-verification.txt` | V01 to V08 at `1fd6c5290a5b`, the F-023 failure in detail and the two corrections tried (1.9) | `bash` driver, commands inline |
| `nkpro-rebaseline-1210.txt` | the pull requests, the trial merges of 12-10, the re-checks of earlier findings, the lane E trial, the model-identifier count and `main`'s CI (1.9) | `gh api`, `git merge-tree`, `git grep`; commands inline |
| `nkpro-github-state-1210.txt` | repository settings, branches, pull requests and check runs of 2026-12-10 | `gh api` (read-only), commands inline |
| `nkpro-ci-on-P-1fd6c52.txt` | CI on the merge head, the failing lines of the Miri and Coverage logs, and the local reproductions and re-runs for F-027 and F-028 | `gh api`, `cargo +nightly-2026-12-05 miri`, `cargo llvm-cov`; commands inline |
| `nkpro-lanes-1210-late.txt` | the readings of 22:37Z to 22:50Z: the open pull requests, the CI of the head `336b7e80d9c1`, the Miri job durations of every lane (F-029), all pairs of trial merges, the merged-tree trials of P with lanes F, E and C, lane E's pin fix and lane G's files | `gh api` (read-only), `git`, `bash scripts/verify.sh`; the scripts are quoted in the file |
| `nkpro-escaping-and-lane-c-1210.txt` | the readings of 23:17Z on (1.10): the state of `main` and the pull requests (lane C merged, PR #20 ready for review), D-8 fail-before and pass-after, the pairs of trial merges at the new `main`, the merged-tree trial of P with `main`, the conflict of P and lane E and its resolution trial, the Miri job durations, the CI of `dbe793f699a3` | `gh api`, `git merge-tree`, `cargo test`, `bash scripts/verify.sh`; commands inline |

To re-derive the perishable parts: `git fetch origin`, then `git merge-tree --write-tree --name-only <ref1> <ref2>` for the
pairs of 1.7, `gh api repos/Darth-Necro/NoKitty/pulls/<n>` and `.../commits/<id>/check-runs` for 1.6, and
`gh api repos/Darth-Necro/NoKitty` for 1.5. For 1.8: `gh api 'repos/Darth-Necro/NoKitty/actions/runs?head_sha=<full id>'`, `.../actions/runs/<run id>/jobs` and
`.../actions/jobs/<job id>/logs`; the merge commit of a `pull_request` run is `git fetch origin refs/pull/<n>/merge`, valid only
while the head has not moved. For F-021 and F-022: `gh api repos/Darth-Necro/NoKitty/check-runs/<id>/annotations`
and `gh api repos/Darth-Necro/NoKitty/actions/jobs/<id>/logs` (for an Actions job the job id equals the check-run id). To re-run the verification: `unset OPENSSL_DIR; bash scripts/verify.sh`; with a
native OpenSSL 3.5.x in `OPENSSL_DIR`, `bash scripts/ci-provider-openssl.sh` and `bash scripts/verify-install.sh`; for the
four manifests, the loop of handoff 8.5. For 1.9: `git fetch origin`, `bash` the trial-merge pairs as in `nkpro-rebaseline-1210.txt`, `gh api repos/Darth-Necro/NoKitty/pulls/<n>` for each pull request, and `gh api repos/Darth-Necro/NoKitty/commits/<full id>/check-runs`. For F-027: `MIRIFLAGS="-Zmiri-strict-provenance -Zmiri-disable-isolation" cargo +nightly-2026-12-05 miri test -p nokitty-core --locked`. For F-028: `cargo llvm-cov -p nokitty-cli --locked --test output_cleanup --lcov --output-path <file> -- --include-ignored` with `OPENSSL_DIR` set to a native 3.5.x prefix.

## Appendix A. Proposed ledger rows (not applied)

`ACCEPTANCE.md` is a ledger that three other lanes also append to (1.7). Adding a section here would add a further
conflict, so these rows are proposals for whoever integrates. Statuses use the ledger vocabulary.

| Identifier | Proposed status | Record | Gap |
|---|---|---|---|
| NK-ARCH-002, H-2 | `VERIFIED_CI` at `7b3ee614249f`; `VERIFIED_LOCAL` at `1fd6c5290a5b` (V03 and V05 show the test `ok`); the native jobs are `success` at `1fd6c5290a5b`, so the mandatory-test gate that names it passed there | `architecture_policy.rs` (3 tests `ok` in Verify and in both native jobs; the native gate names `nk_arch_002_core_facade_and_cli_forbid_unsafe_code`); FB-C4; V04 | `research-oqs` build not compiled under the attribute |
| NK-DEF-006 | `VERIFIED_CI` (the one ledger row edited on P: its evidence text in `3d5140b`, its status and the run references in the follow-up commit) | F-012, F-013 tests; FB-C5; the 13 unit, 1 accuracy and 19 behavioural `nokitty-assess` tests `ok` in Verify at `7b3ee614249f` | no fuzz target; the check-to-open window |
| H-5, H-6 | `VERIFIED_CI` for H-5; H-6 `IMPLEMENTED` | V07 re-run exit 0 (local); `ci.yml` has run `check-no-research.sh` since lane A merged, without `CARGO_TARGET_DIR` (12-10); `release_features.rs` ran in CI (3 tests `ok` in each native job) | a separate H-6 CI job is absent |
| S2 (statuses 2 and 7) | `IN_PROGRESS` | `argv_encoding.rs`, `output_cleanup.rs` | statuses 4, 9, 10, 70; `PUBLIC_API.md` (8.3) |
| S15, H-15 | 12-09: `FAILED` on `main`. 12-10: `IMPLEMENTED` is proposed, since lane A's merge corrected the statements; an accuracy review by Agent 03 is outstanding | F-001; 1.9 | the ledger row for S15 reads `NOT_STARTED`; no `check-docs.sh` guard |
| S16 | `IN_PROGRESS` | the pinned build, the tarball checksum and the signature check; E-1 and lane A's job are supporting evidence | the bar is the written one (kept 2026-12-10); the OpenSSL fingerprint cross-check (OA-10) |
| S17 | `IN_PROGRESS` | V09 (12-09), V03 and V08 (12-10) | CI covers one manifest (F-006); `fuzz/Cargo.toml` fails (F-023) |
| H-7, H-9, H-11, H-12 | `NOT_STARTED` | 2.3 | WP-09, WP-10 |
| NK-PRO-D001 to D030 | per 2.7 | 2.7 | the owner decides the namespace (D-2) before any row is added |

## Appendix B. Legacy NK-PRO-001 to 015 and the consolidated requirements

`REQUIREMENTS.md` says identifiers are stable. Nothing is removed: each legacy item is mapped to the requirements and
documents that now carry its content. States use the ledger vocabulary and are proposals.

| Legacy | Title in `REQUIREMENTS.md` | Consolidated into | State |
|---|---|---|---|
| NK-PRO-001 | Cryptographic threat model | `THREAT_MODEL.md`, `specifications/SECURITY_INVARIANTS.md` | `IMPLEMENTED` (documents; agent review only) |
| NK-PRO-002 | Provider contracts (OpenSSL, liboqs) | `specifications/PROVIDER_CONTRACT.md`, NK-PROV-001 to 024 | `IMPLEMENTED` for OpenSSL; liboqs research-only |
| NK-PRO-003 | Security invariants and downgrade resistance | `SECURITY_INVARIANTS.md`, `specifications/DOWNGRADE_RESISTANCE.md`, NK-INV-001 to 020 | `IMPLEMENTED`; invariant tests in `nokitty-core` |
| NK-PRO-004 | Algorithm requirements and selection policy | `ALGORITHM_REGISTRY.md`, `POLICY_ENGINE.md`, NK-POL-001 to 014 | `IMPLEMENTED` |
| NK-PRO-005 | Key lifecycle interfaces | `specifications/KEY_LIFECYCLE.md`, `STATE_MODELS.md` | `IN_PROGRESS`; migration and recovery tests are in the reference model |
| NK-PRO-006 | Authenticated encrypted envelope format | `AUTHENTICATED_ENCRYPTION.md`, `ENCRYPTED_DATA_FORMATS.md` | `NOT_STARTED` as an implementation; no envelope format exists by decision (SL-1) |
| NK-PRO-007 | Signature operations | `DIGITAL_SIGNATURES.md`, S6 to S8 | `IMPLEMENTED`; ML-DSA through the facade; Agent 03 sign-off outstanding |
| NK-PRO-008 | Deterministic policy enforcement | `POLICY_ENGINE.md`, NK-POL-*, S9 | `IMPLEMENTED`; enforcement tests ported |
| NK-PRO-009 | Cryptographic agility and controlled selection | `CRYPTO_AGILITY.md`, ADR-0109 | `IN_PROGRESS` |
| NK-PRO-010 | Dependency discovery | `DISCOVERY_AND_INVENTORY.md`, NK-DEF-004, NK-AMATH-007 | `IN_PROGRESS`: the assessor reads the files a user names (merged); dependency discovery proper is not implemented; the graph model is on lane D |
| NK-PRO-011 | Cryptographic inventory (CBOM) generation | `DISCOVERY_AND_INVENTORY.md`, NK-DEF-010 | `NOT_STARTED` as an implementation; architecture evaluation pending Agent 03 (lane D OA-7) |
| NK-PRO-012 | Migration operations | `MIGRATION_ENGINE.md`, NK-AMATH-008, NK-DEF-014 | `NOT_STARTED` as an implementation |
| NK-PRO-013 | Trust recovery | `RECOVERY_ENGINE.md`, `TRUST_MANAGEMENT.md`, NK-AMATH-009, NK-DEF-014 | `NOT_STARTED` as an implementation |
| NK-PRO-014 | Research laboratory isolation | `AI_RESEARCH_BOUNDARY.md`, ADR-0111, H-5, H-6, NK-DEF-016 | `VERIFIED_CI` for H-5; H-6 `IMPLEMENTED` |
| NK-PRO-015 | Independent release verification | `docs/architecture/SUPPLY_CHAIN.md` section 5, S16, NK-PRO-D011 | `IN_PROGRESS`; E-1 supports one claim; signing and provenance `NOT_STARTED` |

Previous identifiers of the earlier initiatives are unchanged and are not renumbered: NK-FND, NK-ARCH, NK-INV, NK-CRYPTO,
NK-VERIFY, NK-POL, NK-PROV, NK-DEF, NK-MATH, NK-AMATH, H-1 to H-15, S1 to S17. "GOAL 1" maps to the H-1 to H-15 programme
(2.1).
