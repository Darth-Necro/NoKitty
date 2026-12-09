# Maturity Framework: reconciliation, dependency model, roadmap and owner-action register

| Field | Value |
|---|---|
| Status | **PROPOSED.** Written by an agent under the owner directive "NK-PRO" of 2026-12-09. Not accepted by the owner. It contains agent review only. No independent human review exists (section 9). |
| Base revision examined | `main` at `83b8526978fa263bc3165559d702a9a384e2df2529feba4e9bbf402d13bfd192` (SHA-256 object format; PR #18 merged 2026-12-09T06:58:41Z) |
| Earlier baseline | `main` at `4307cba2fc7aa18d10df3888ad1b733eb1e2f81b352228ecfab3dec25bb0d2bc`, where the baseline verification B01 to B07 ran before PR #18 merged |
| Code under verification | branch `claude/lucid-cray-kcdz6x`: code commit `1669205c075b`; verification and the reproducibility experiment ran at `8dfc6af36329` (the difference is one script, section 1.3). CI ran on the head `7b3ee614249f`, which differs from the code commit in documentation only (section 1.8) |
| Snapshot time | 2026-12-09T08:01Z to 08:02Z for lane heads, trial merges, CI results of the other lanes and repository settings; 08:21Z to 08:23Z for the CI results of this branch (1.8) and for F-011. All of these move; the commands in section 10 re-derive them |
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
  section 1.8, and for the other lanes' results quoted in 1.4 and 1.6. Commits added after `7b3ee614249f` have check
  runs of their own, which this file cannot record.
- "Lane" names a concurrent stream of work. **A**: draft PR #16, assurance programme. **B**: NK-DEF read-only assessment,
  merged as PR #18. **C**: draft PR #17, NK-MATH. **D**: draft PR #19, NK-AMATH, stacked on lane A's branch. **P**: this
  branch.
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
  executed.
- No primary standard text was consulted. No claim here depends on one.
- Repository settings that the token cannot read (Actions permissions, secret scanning, Dependabot alerts, branch
  protection rules) are recorded as unknown, not as absent.
- This host is a single shared Linux x86-64 VM. Nothing here is evidence about other platforms.

## 1. Baseline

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
| Run by no workflow | `scripts/check-no-research.sh` (F-020) and `scripts/repro-build-check.sh` (E-1): `git grep` over `.github` and `scripts` at the head finds no reference, and neither name occurs in the nine job logs read. F-016, F-020 and E-1 therefore stay `VERIFIED_LOCAL` |
| The duplicated event (F-007) | `push`: 8 jobs, 346 job-seconds. `pull_request`: 8 jobs, 320 job-seconds. 666 in all (sums of `completed_at` minus `started_at`; overlap not removed). The `Crypto provider` push run (08:04:39Z to 08:07:36Z) was still running when the `pull_request` run was created (08:05:58Z) and was not cancelled |

Reading. In the ledger's sense ("a GitHub Actions run for the same commit succeeded") the regression tests of F-002, F-003, F-004,
F-005, F-012 and F-013 are `VERIFIED_CI` at `7b3ee614249f`. The local and the CI totals agree exactly, which
is a reproduction of V04 and V05 on a second machine image, not an independent review. Fuzzing, Miri, sanitizer, Kani and
Lean jobs do not exist on this branch's workflows, so nothing here speaks to them.

## 2. Reconciliation of existing initiatives

### 2.1 Initiative inventory

| Initiative | Defined in | ID family | Owner lane | State at the base revision |
|---|---|---|---|---|
| M0 foundation | `REQUIREMENTS.md`, `ACCEPTANCE.md` | NK-FND-001 to 023 (23) | Agent 01 | 12 rows `VERIFIED_CI`, 1 `VERIFIED_LOCAL`, 10 `IMPLEMENTED` per the ledger |
| v0.1 frozen scope | `specifications/RELEASE_V0_1.md`, ADR-0110 | S1 to S17 | all; owner authorizes | Agent 02's ledger view holds `IN_PROGRESS` rows; Agent 03's integration record adds evidence (2.4) |
| Architecture and invariants | `specifications/ARCHITECTURE_REQUIREMENTS.md`, `SECURITY_INVARIANTS.md`, `POLICY_ENGINE.md` | NK-ARCH (14), NK-INV (20), NK-CRYPTO (40 ids, 001 to 058), NK-VERIFY (9 ids, up to 060), NK-POL (14) | Agent 03 | ADR-0101 to 0111 accepted by the owner 2026-12-04. No per-requirement ledger rows |
| Provider engineering | `docs/development/PROVIDER_REQUIREMENTS.md` | NK-PROV-001 to 024 | Agent 02 | Tracked in its own table with non-canonical status words (F-015) |
| Hardening items | `docs/development/OPUS_TO_HAIKU_CONTRACT.md` | H-1 to H-15 | Agent 01 | 2.3. "GOAL 1" is cited by one script header (`scripts/verify-install.sh`, "GOAL 1 H-07") and is defined in no document of the repository on any branch; it is read here as the H-1 to H-15 programme |
| Assurance programme (lane A) | PR #16 | none of its own; cites NK-VERIFY-050, NK-PROV-014 | Agent 01 | Open, draft; its head has two failed runs and one running (1.6, F-021, F-022) |
| Defensive assessment (lane B) | `REQUIREMENTS.md`, ADR-0201 | NK-DEF-001 to 030 | Agent 01 under Agent 02's CLI contract | **Merged** (PR #18). Ledger rows are on `main` |
| Mathematical assurance (lane C) | `docs/assurance/MATH_ASSURANCE_PLAN.md` on PR #17 | NK-MATH-001 to 020 | Agent 01 lane, Agent 03 for contracts | Open, draft, `clean` against `main` since the lane merged `main` (head `b1175eac3a64`). The ledger section its plan cites was absent from the branch at `1e009389936b` and is present from `dd3fef93c270` on (finding F-010, resolved by the lane) |
| NK-AMATH (lane D) | `docs/assurance/ADVANCED_MATH_ASSURANCE.md` on PR #19 | NK-AMATH-001 to 020, registered in its ledger | Agent 01 lane, Agent 03 for review (its OA-2, OA-6, OA-7) | Open, draft, stacked on lane A. It extends NK-MATH and states its own merge order (its OA-1: PR #16, then PR #19; PR #17 independent) |
| Legacy "Proposed" list | `REQUIREMENTS.md`, last section | NK-PRO-001 to 015 | Agents 02, 03, owner | Proposed, never approved. Collides with the directive's NK-PRO-001 to 030 (F-009) |
| This directive | owner message of 2026-12-09 | NK-PRO-001 to 030 | owner | Defined only in the message. Written here as `NK-PRO-Dnnn` (provisional notation, 2.6) |
| Review obligations | `GOVERNANCE.md`, `docs/development/AGENT_03_REVIEW.md`, `docs/security/FFI_REVIEW.md`, ACCEPTANCE "Agent 03 integration record" | none | Agents 02, 03; owner | Agent reviews exist. No independent human review (section 9) |
| Owner-side actions | `PROJECT_STATUS.md` B-1 to B-7; lane D's OA-1 to OA-10; owner decisions in `ACCEPTANCE.md` | B-1 to B-7, OA-n | owner | Section 7 re-verifies each against the API and merges them into one register |

### 2.2 The twelve reconciliation questions of the directive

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
| H-1 | workspace members, SUBSYSTEMS pointer | `IMPLEMENTED` | five members in `Cargo.toml` (`nokitty`, `nokitty-cli`, `nokitty-assess`, `nokitty-core`, `nokitty-openssl`); `nokitty-oqs` excluded by design |
| H-2 | per-crate `forbid(unsafe_code)` in core, facade and CLI | **`IN_PROGRESS`**: core only | The facade, CLI library, CLI binary and `nokitty-assess` roots lacked the attribute. Corrected on P with an enforcing test (F-005, `VERIFIED_CI` at `7b3ee614249f`) |
| H-3 | pinned, signature-verified OpenSSL build | `IMPLEMENTED` | `scripts/ci-build-openssl.sh` (tarball SHA-256 and OpenPGP signature). Key fingerprint not cross-checked against the publisher (S16 gap, OA-10) |
| H-4 | non-blocking research job | `VERIFIED_CI` | check run "Research liboqs cross-provider (non-blocking)" success on `83b8526` |
| H-5 | dependency-graph assertions | `VERIFIED_CI` | `dependency_policy.rs` in `cargo test --workspace`; `check-no-research.sh` (B07, V07 re-run) |
| H-6 | release-feature assertions | `IMPLEMENTED`, run inside `cargo test` | `release_features.rs`; a separate H-6 workflow job is absent (the ledger says so). The shell check was unreliable when `CARGO_TARGET_DIR` was set (F-020, corrected on P) |
| H-7 | `expose_secret` call-site audit with committed baseline | **`NOT_STARTED`** | no script, workflow or test counts call sites (`git grep` over `scripts/`, `.github/`, `crates/*/tests/`) |
| H-8 | nightly sanitizers, fuzzing, Miri | `NOT_STARTED` on `main` | present on lane A; not executed here |
| H-9 | standards re-verification checklist in the release PR template | **`NOT_STARTED`** | `.github/pull_request_template.md` has no standards checklist |
| H-10 | reference model in CI | `VERIFIED_CI` | check run "Reference model (nokitty-refmodel)" success |
| H-11 | `deny.toml` bans for `oqs`, `oqs-sys`, `openssl-src`, `ring`, `aws-lc-rs`, `ml-kem`, `ml-dsa` | **`NOT_STARTED`** | `deny.toml` has `deny = []`. Lane A's edit keeps "No crates are banned" |
| H-12 | secret-scanner allowlist for test vectors | `NOT_STARTED` | no scanner configuration in the tree; whether secret scanning is on is unknown (1.5) |
| H-13 | ledger row per S1 to S17 | `IN_PROGRESS` | rows exist in Agent 02's view, not in the requested columns |
| H-14 | OpenSSL and liboqs attribution | `IMPLEMENTED` | rows exist in `THIRD_PARTY_LICENSES.md` ("Not incorporated"); review of wording outstanding (S17 gap) |
| H-15 | `SECURITY_LIMITATIONS.md` update | **`FAILED`** on `main` | F-001: the document contradicts the implementation and itself. Corrected on lane A (not merged) |

### 2.4 The v0.1 criteria S1 to S17: evidence and gaps

`RELEASE_V0_1.md` section 1 makes all seventeen mandatory; section 4 says only a failure of one of them blocks the release;
section 5 requires the ledger evidence, Agent 03 sign-off on S3, S4 and S6 to S11, and owner authorization. Evidence below
is limited to what the ledger records, the check-run API and the executions on this branch.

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
| S13 | `crates/nokitty/tests/vectors/*.provenance.toml`; `tools/extract_vectors.py` reproduces vector files | Mechanical provenance check is on lane A (`check-vector-provenance.sh`) |
| S14 | (a) `openssl` CLI interop: 4 ignored tests passed on 4.1.1; native jobs cover both runtimes. (b) research job green and non-blocking | Interop record not captured as an artifact |
| S15 | `FAILED` on `main` (F-001) | **Blocker.** Merge lane A's corrected `SECURITY_LIMITATIONS.md` and `SECURITY.md`, or apply the minimal correction of handoff 8.1 |
| S16 | Pinned tarball SHA-256 and OpenPGP signature check. Experiment E-1 (3.3): the release CLI binary is bit-identical across two clean builds in different directories, cargo homes and `SOURCE_DATE_EPOCH` values on this host | Key fingerprint cross-check against the publisher (OA-10). Cross-host reproducibility not established |
| S17 | Check run "Dependency policy (cargo-deny)" success; `cargo deny` exit 0 on all four manifests (V09) | Attribution wording review; CI covers one manifest only (F-006) |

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

Critical path to an experimental v0.1: L0 (OA-01 to OA-03) in parallel with L4 completion (S15, S16, S17 gaps), then one
release commit with S1 to S17 evidenced, then owner authorization. Lanes C and D are not on this path. Lane A is on it
through S4, S6 to S8, S13, S15 and H-8.

### 2.6 Identifier namespace (decision D-2 in section 6, OA-07)

`REQUIREMENTS.md` already defines NK-PRO-001 to 015 (legacy, "Proposed"; NK-PRO-010 is "Dependency discovery"). The
directive defines NK-PRO-001 to 030 with different meanings (NK-PRO-010 is "Reproducible builds"). Until the owner
decides, this document and `scripts/repro-build-check.sh` write directive items as `NK-PRO-D001` to `NK-PRO-D030` and
legacy items as `NK-PRO-0nn (legacy)`. No requirement file is changed.

### 2.7 Mapping of the directive's thirty requirements

"Maps to" lists existing identifiers. "State" uses the ledger vocabulary and is a proposal, not a ledger entry.

| Item | Directive title | Maps to | State and basis |
|---|---|---|---|
| D001 | Authoritative project baseline | NK-FND-016, NK-FND-020, H-13 | `IN_PROGRESS`. Section 1 records the baseline; ledgers are stale in places (F-008) |
| D002 | Consolidated roadmap | `ROADMAP.md`, `RELEASE_V0_1.md`, sections 2 and 5 | `IN_PROGRESS`. Proposal; `ROADMAP.md` not edited |
| D003 | Architecture quality | NK-ARCH-001 to 014, ADR-0108, H-1, H-2, H-5 | `IN_PROGRESS`. NK-ARCH-002 `VERIFIED_CI` on P at `7b3ee614249f` (F-005) |
| D004 | Cryptographic standards | NK-CRYPTO-*, `STANDARDS_REGISTER.md`, H-9, S4, S6 to S8 | `IN_PROGRESS`. H-9 absent; primary standards not consulted here |
| D005 | Mathematical integrity | `MATHEMATICAL_SECURITY_MODEL.md`, reference model, NK-MATH-* (lane C), NK-AMATH-* (lane D) | `IN_PROGRESS` on lanes C and D; nothing machine-checked on `main`; neither lane executed here |
| D006 | Secure implementation | NK-INV-007, NK-ARCH-002, NK-FND-021, S11, S12 | `IN_PROGRESS`. F-002 to F-005, F-012, F-013: regression tests `ok` in CI on P at `7b3ee614249f` (`VERIFIED_CI`); F-019 open on `main` |
| D007 | Public API quality | `PUBLIC_API.md`, lane A API gate | `IN_PROGRESS`. Specification gaps F-018 |
| D008 | Comprehensive assurance | NK-VERIFY-*, `TESTING.md`, H-8, lane A | `IN_PROGRESS`. Mutation evidence on P is manual (E-2); lane A: F-021 open |
| D009 | Supply-chain security | NK-FND-007, 008, 019; NK-VERIFY-040, 041; H-3, H-11; S16, S17 | `IN_PROGRESS`. F-006, H-11 |
| D010 | Reproducible builds | S16, `SUPPLY_CHAIN.md` section 4 | `VERIFIED_LOCAL` for the claim of E-1 only (one host); cross-host reproducibility not established |
| D011 | Release integrity | `SUPPLY_CHAIN.md` section 5, `RELEASE_V0_1.md` section 5 | SBOM `VERIFIED_CI` (NK-FND-019). Signing and provenance `NOT_STARTED`; no release is authorized |
| D012 | Reliability | `RESOURCE_LIMITS.md`, `ERROR_CONTRACT.md` | `IN_PROGRESS`. F-003, F-004, F-012 `VERIFIED_LOCAL` |
| D013 | Privacy | NK-ARCH-010, NK-ARCH-012, NK-DEF-007, NK-DEF-018 | `IN_PROGRESS`. No executable test that the release CLI performs no network access |
| D014 | Practical usefulness | NK-DEF-004 to 009, 017, 030; S2 | `IMPLEMENTED` on `main` (lane B merged). The `Verify` job is green on `main`; the ledger rows on `main` carry their own status words (NK-DEF-006 is `VERIFIED_LOCAL` on `main`; P records `VERIFIED_CI` at `7b3ee614249f`). Defects F-012 and F-013 corrected on P |
| D015 | Scientific reproducibility | NK-DEF-022, 024; NK-MATH reproducibility document; S13 | `IN_PROGRESS` |
| D016 | Citation integrity | `STANDARDS_REGISTER.md`, NK-DEF-027 | `IN_PROGRESS`. Lanes B, C and D each record primary sources they could not read |
| D017 | Documentation consistency | NK-FND-014, 022; S15; H-15 | `IN_PROGRESS`. F-001, F-008 |
| D018 | Community readiness | NK-FND-015; `CONTRIBUTING.md`, templates | `IMPLEMENTED`. No `CODEOWNERS`; reporting channel disabled |
| D019 | Independent review | `GOVERNANCE.md`, NK-DEF-029, NK-AMATH-015 | `BLOCKED_EXTERNAL`. No external human review exists |
| D020 | Vulnerability management | NK-FND-013, B-2, NK-DEF-023 | `BLOCKED_EXTERNAL`. `{"enabled":false}` |
| D021 | Maintainability | ADR-0108, `dependency_policy.rs` | `IN_PROGRESS`. Lanes A, C and D add new crates or workspaces and further lockfiles |
| D022 | Platform accuracy | SL-10, B-5 | `IMPLEMENTED`: claims state Linux x86-64 only. The macOS jobs of lanes A and D are non-blocking and both fail at one CLI test that calls `ldd` (F-022) |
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
the ledger vocabulary. The regression tests of the corrections on P ran in CI on `7b3ee614249f` (1.8): a correction whose test is `ok` there is `VERIFIED_CI`; F-016 and F-020 concern scripts that no workflow runs and stay `VERIFIED_LOCAL`. The identifiers F-002, F-004,
F-012 and F-013 are cited from test sources and from the ledger row of NK-DEF-006.

| ID | Finding and evidence | Pri | Disposition | Check | Owner |
|---|---|---|---|---|---|
| F-001 | **Security statements on `main` contradict the implementation and each other.** `SECURITY.md` lines 13 to 14: "The current release implements no cryptographic operations". `docs/security/SECURITY_LIMITATIONS.md` section 1 (line 8): the executable "performs no cryptographic operation" and SL-8 (line 23): "No provider (OpenSSL, liboqs) is a dependency", while SL-1 (line 16) of the same file, `README.md` lines 47 to 58 and the code say the opposite. `RELEASE_V0_1.md` S15 and H-15 require this document to be accurate | P0 | Open on `main` (`FAILED`). Lane A rewrites both documents (its `SECURITY.md` line 14 states that real operations exist); not merged. Single-owner files, so not edited here. Exact replacement text: handoff 8.1 | none feasible beyond review; handoff 8.1 proposes a `check-docs.sh` guard | owner, Agent 03 |
| F-002 | **The CLI rewrote non-UTF-8 arguments.** The binary converted its arguments with a lossy conversion that replaces each invalid byte with U+FFFD, so a command could read or create a file other than the one named, and two different names collapsed into one. Reproduced on the baseline by the failing tests of E-2 (FB-C1) | P0 | Corrected in `a736517`: `collect_args` refuses such an argument with exit status 2 and shows it escaped. File names that are not valid UTF-8 are therefore unsupported (documented limitation, not a fix). (`VERIFIED_CI`: the regression tests are `ok` in the run for `7b3ee614249f`, 1.8) | `crates/nokitty-cli/tests/argv_encoding.rs` (drives the real binary), unit tests in `lib.rs`; after-run `nkpro-defect-reproductions.txt` | Agent 02 (CLI contract) |
| F-003 | **A FIFO could block the process inside `open(2)`**, in the private-key reader (`keyfile`), the CLI input readers and `--pub`, `--key` paths. A path that is a FIFO with no writer hangs the command indefinitely | P1 | Corrected in `74965b2` (`keyfile`: `lstat` type check before opening) and `de70eb9` (CLI readers). A path swapped for a FIFO between the `lstat` and the `open` can still block; stated in the `fileio` header. (`VERIFIED_CI`: the regression tests are `ok` in the run for `7b3ee614249f`, 1.8) | `keyfile::tests::a_fifo_is_refused_before_it_is_opened`, `commands::fileio::tests::a_fifo_is_refused_without_blocking_in_open`; mutants M-keyfile-type and M-fileio-input (E-2); after-run: exit 7 within the 5 s limit | Agent 02, Agent 03 (`nokitty-core` file) |
| F-004 | **A failed command left orphan or partial outputs and misreported cleanup.** (a) `sign keygen` created the secret key before the public key; if `--out-pub` existed it failed with `orphan.pem` left behind. (b) `kem encapsulate` with an existing `--out-secret` left the public output behind. (c) A write that failed part-way left a truncated file while the message said "the partial file was removed" even when the removal itself failed (`let _ = remove_file(..)`). (d) Errors that surface only at flush were reported as success | P1 | Corrected in `74965b2` and `de70eb9`: public output first, secret last, the public output removed if the secret cannot be created, the real removal outcome reported, output flushed and synced. Not covered: a killed process (stated in the `fileio` header). (`VERIFIED_CI`: the regression tests are `ok` in the run for `7b3ee614249f`, 1.8) | unit tests with injected failures; 4 native tests with a real `RLIMIT_FSIZE` failure (`tests/output_cleanup.rs`, V08); mutants M-fileio-order, M-fileio-claim, M-fileio-flush, M-keyfile-claim; fail-before FB-C3-native | Agent 02 |
| F-005 | **NK-ARCH-002 was not enforced.** `#![forbid(unsafe_code)]` was missing from the roots of the facade `nokitty`, `nokitty-cli` (library and binary) and `nokitty-assess` (H-2 `IN_PROGRESS`) | P1 | Corrected in `41c58f3`: the attribute added to every root, and a test that fails when a root loses it or hides it in a comment, a nested module or after other code. `research-oqs` builds need liboqs and were not compiled under the new attribute; `git grep unsafe crates/nokitty` finds nothing. (`VERIFIED_CI`: the regression tests are `ok` in the run for `7b3ee614249f`, 1.8) | `tests/architecture_policy.rs` (3 tests), added to `scripts/mandatory-tests.txt`; fail-before FB-C4; mutant M-forbid-facade | Agent 03 (invariant), Agent 01 |
| F-006 | **CI runs cargo-deny for the root workspace only.** `.github/workflows/supply-chain.yml` lines 42 to 43 run `cargo deny --locked check advisories bans licenses sources` once. Three further lockfiles (`crates/nokitty-oqs`, `reference-models/nokitty-refmodel`, `research/provider-probes`) are outside it, and `.github/dependabot.yml` lists the `cargo` ecosystem for the directory `/` only | P1 | Open. The four-manifest run passes locally (V09). Workflow edits need owner approval: handoff 8.5 | V09 | owner (CI), Agent 01 |
| F-007 | **Workflows start twice per push to a PR branch.** `ci.yml`, `crypto-provider.yml` and `supply-chain.yml` trigger on `push` to `main`, `claude/**` and `haiku/**` and on `pull_request`. A push to a `claude/**` branch with an open PR starts each workflow for both events. Counted on PR #20 (1.8): the head `7b3ee614249f` has 6 workflow runs (3 workflows, 2 events each) and 16 check runs for 8 job names, 346 job-seconds for `push` and 320 for `pull_request`. The two events do not share a concurrency group (`github.ref` is `refs/heads/...` for one and `refs/pull/20/merge` for the other): the `Crypto provider` push run was still running when the `pull_request` run started, and was not cancelled | P3 | Open. Options D-4 in section 6; workflow edits need owner approval | `nkpro-ci-on-P.txt`, sections 2 to 5 | owner |
| F-008 | **Stale status documents.** `ROADMAP.md` lines 13 to 41 list M1 to M7 as "not started". `PROJECT_STATUS.md` B-1 names `main` as `5f4788d` and identical to the default branch, B-6 says the description is unset, line 83 says PRs #1 and #3 were retargeted to `main` while PR #1 reports base `claude/dreamy-cerf-22mhbs` | P3 | Open; single-owner files. Handoff 8.2 | none | owner |
| F-009 | **Identifier collision.** `REQUIREMENTS.md` defines NK-PRO-001 to 015 (legacy, "Proposed"); the directive defines NK-PRO-001 to 030 with different meanings | P3 | Open; decision D-2. This document uses `NK-PRO-Dnnn` meanwhile | none | owner |
| F-010 | **Lane C's plan cited an evidence ledger that was absent from the branch.** `MATH_ASSURANCE_PLAN.md` line 8 names the ACCEPTANCE.md section "Mathematical assurance (NK-MATH)". At `1e009389936b` the file held no NK-MATH text (`git show 1e009389936b:ACCEPTANCE.md \| grep -c NK-MATH` printed 0) | P3 | **Resolved by the lane**: from `dd3fef93c270` the section exists (`ACCEPTANCE.md:365` there, `:420` at `b1175eac3a64`) | the same two commands | lane C |
| F-011 | **A CI job failed on lane B's earlier head.** "OpenSSL provider, ignored tests (ubuntu-24.04)" failed on `a0a133154aec`. Run 48241970326, job 148090975123. Cause, from the job log: after all 20 tests passed, the job's own count guard printed `expected 13 passed tests including ignored ones, got 20`. The workflow file at that head set `EXPECTED_IGNORED_RUN: "13"`. Commit `8090cce` (2026-12-05) had already corrected it to `"20"` on `main`; lane B's branch did not contain `8090cce` | P1 | Explained and closed. Not a product defect: the tests passed and the branch's guard was stale. The guard is `"20"` on `main`, and the job passed on `main` at `83b8526` and on this branch at `7b3ee614249f` (20 passed). The local re-run of `ci-provider-openssl.sh` exited 0 because that script does not contain the guard, which sits in the workflow step | `nkpro-lane-b-ci-repro.txt`, parts 1 and 2 | Agent 01 |
| F-012 | **`nokitty assess cert\|pubkey` checked the file type after `open`**, so a FIFO with no writer blocked the process (timeout after 5 s, status 124) | P1 | Corrected in `3d5140b`: refused before opening, reported as `not-a-regular-file` (exit 21, not completely inspected). (`VERIFIED_CI`: the regression tests are `ok` in the run for `7b3ee614249f`, 1.8) | `a_fifo_or_a_device_is_refused_without_blocking_in_open` (library and CLI); mutant M-assess-input; fail-before FB-C5; `nkpro-defect-reproductions.txt` | Agent 01 (lane B code) |
| F-013 | **Assessment reports echoed attacker-chosen text unescaped.** File names and PEM labels reached the text and JSON reports verbatim, so a file named with `ESC [2K ESC [3A` or a newline plus a forged `[CRITICAL]` header could rewrite the terminal or forge a finding line | P1 | Corrected in `3d5140b`: control, bidirectional-format, DEL and C1 characters are written as escapes in text and JSON; ordinary names are unchanged. (`VERIFIED_CI`: the regression tests are `ok` in the run for `7b3ee614249f`, 1.8) | `reports_cannot_carry_terminal_control_sequences_or_forged_lines`, `a_hostile_file_name_cannot_inject_terminal_control_sequences`, `report::tests::*`; mutant M-assess-escape; FB-C5 | Agent 01 |
| F-014 | **Observation, no defect asserted.** `nokitty assess pubkey` on a file that holds only a private key reports `objects=0 inspection=complete`, one informational NKA-INPUT-002 finding ("not decoded or inspected") and exits 0. `ASSESSMENT.md` section 3.4 defines exit 21 as "at least one target was not completely inspected". Whether a refused private key counts as incomplete is a design decision | P4 | Open question for lane B's owner | reproduction in this session, output not preserved | Agent 01, Agent 02 |
| F-015 | **Status words outside the vocabulary.** `docs/development/PROVIDER_REQUIREMENTS.md` uses "VERIFIED", "DOCUMENTED" and "VERIFIED (preliminary)" for NK-PROV rows; the ledger vocabulary has no such words | P3 | Open; handoff 8.4 | none | Agent 02 |
| F-016 | **The reproducibility script misreported its inputs.** It printed the system `pkg-config` OpenSSL version beside `OPENSSL_DIR`, so a 3.5.10 run read as "3.0.13" | P3 | Corrected before commit (`8dfc6af`): the header version is read from `$OPENSSL_DIR/include/openssl/opensslv.h`. (`VERIFIED_LOCAL`; no workflow runs this script, 1.8) | `nkpro-reproducibility.txt` header lines | Agent 01 |
| F-017 | **Observation.** Lane C's Kani harnesses are bounded: `kani::unwind` values from 5 to 520, and two harnesses assume `len <= 40` and `len <= 6` (`verification/nokitty-kani/src/harnesses.rs`, lines 41 to 155). Its plan labels them bounded model checking. Nothing here asserts unrestricted correctness, and none of it was run here | P4 | No action; recorded so that the bounds travel with any citation of the result | `git grep` on lane C | lane C |
| F-018 | **`PUBLIC_API.md` section 6 is silent** on argument encoding (F-002), non-regular input files (F-003) and output cleanup (F-004). The behaviour now exists and is documented only in code headers and `CHANGELOG.md` | P3 | Open; handoff 8.3 | none | Agent 02 |
| F-019 | **`oid::encode` is not total.** `nokitty_core::oid::encode(&[2, u64::MAX])` panics with "attempt to add with overflow" at `crates/nokitty-core/src/oid.rs:59:10` (dev profile; release behaviour not run). `encode(&[2, 0, 1 << 63])` returns bytes that `decode` rejects with `ArcTooLarge`. The in-tree callers pass registry constants, so no untrusted-input path was found | P2 | Open on `main`. Lane A's `oid.rs` uses `checked_add` and a maximum arc of 2^63 - 1 (reviewer R2 read it and ran its boundary and 14 property tests). Not duplicated on P, to avoid a conflicting second change. Merge order decides: D-1 | `nkpro-defect-reproductions.txt` (probe, dev profile) | Agent 03 (core), lane A |
| F-020 | **`check-no-research.sh` inspected `target/release/nokitty` regardless of `CARGO_TARGET_DIR`.** With the variable set it failed with "not built" in a clean checkout, and with a stale or decoy file at the default path it judged that file, not the build. A decoy containing `liboqs OQS_KEM` made it fail while the real binary was clean | P2 | Corrected in `1669205`: the script inspects `${CARGO_TARGET_DIR:-target}/release/nokitty`. A target directory set in `.cargo/config.toml` is still not detected (stated in the script). (`VERIFIED_LOCAL`; no workflow runs this script, 1.8) | decoy experiment (before exit 1, after exit 0, default directory exit 0) in `nkpro-defect-reproductions.txt`; V07 re-run | Agent 01 |
| F-021 | **Lane A's code-scanning check fails with two critical "Hard-coded cryptographic value" alerts.** The check run "CodeQL" on `2fda26f7d50c` (app `github-advanced-security`) reports "2 new alerts including 2 critical severity security vulnerabilities", annotated at `crates/nokitty-openssl/src/lib.rs:640` (five flows, "used as a nonce") and `crates/nokitty/src/tests.rs:256` (three flows). Reading the code: line 640 is `let mut nonce = [0u8; 12];`, line 641 is `ffi::random_bytes(&self.lib, &mut nonce)?`, and `random_bytes` calls `RAND_bytes_ex` and returns an error unless it returns 1, so the nonce handed to `gcm_seal` at line 643 is always the generator's output. The second location is the output of a mock provider in a `#[cfg(test)]` module (`lib.rs` lines 19 to 20). Lines 640 to 643 are identical on `main`; the alerts appear because lane A adds `codeql.yml`, which `main` does not have. The check output does not say why the flow is reported, and the alert list is not readable with this token (HTTP 403), so the rule identifier is unknown | P1 | Open on lane A. **My classification, from reading the source and not from running CodeQL: both look like false positives** (a zero-initialised buffer overwritten by the generator before use; test code). That is a judgement, not a proof; the lane's maintainers and Agent 03 must make it. Options: D-5 | `nkpro-lane-a-ci-details.txt` sections 1a to 1d; `nkpro-github-state.txt` (annotations) | lane A (Agent 01), Agent 03 (nonce handling), owner (dismissal) |
| F-022 | **The CLI test `the_cli_binary_does_not_link_liboqs` runs `ldd` and requires the text "libc.so", so it cannot pass where `ldd` does not exist.** On macOS it panics at `crates/nokitty-cli/tests/release_features.rs:83` with `run ldd: Os { code: 2, kind: NotFound }`, and lane A's non-blocking job "Native provider (macOS arm64, OpenSSL 3.5.10, non-blocking)" ends red (exit code 101), as does lane D's, which is stacked on it. In lane A's job OpenSSL 3.5.10 was built from the pinned tarball and 26 `test result: ok` lines totalling 277 passed tests (`--include-ignored` for the provider, facade and CLI) precede this binary. Cargo stops at the first failing test binary: the log shows no test binary and no `check-mandatory-tests` output after it. The test file is identical on `main`, lane A and lane D | P3 | Open; lane A owns the job. Not changed on P: macOS is outside the claimed platform (SL-10) and a change could not be run here. Handoff 8.7 states the change. The defect is in the test, not in the CLI or the provider on Linux x86-64, where `ldd` exists | `nkpro-lane-a-ci-details.txt` sections 2a to 2d | lane A (Agent 01), Agent 02 (CLI tests) |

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
reproducibility of anything other than the CLI binary; a release procedure that records and checks these inputs. S16 stays
open until the owner decides what it requires (OA-10).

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

R2 could not verify the sanitizer claims (ACCEPTANCE A4, B3, B4, B30: no nightly toolchain or TSan-instrumented libcrypto
here), thread-safety of `Pkey` and `Digest` beyond reading the source, OpenSSL 4.x and non-Linux behaviour.

## 4. Gap analysis across the thirty domains

One row per domain of the directive's Part 7. "Evidence" cites files, commands or records. Where evidence could not be
obtained the cell says so. No score or percentage is assigned. Implications for security and maintenance are in the
"Gap" column. Agents are those of `GOVERNANCE.md`; "owner" means an action only the repository owner can take.

| # | Domain | Existing capability and evidence | Gap, implication, finding | Correction; responsible; authorization | Acceptance criterion |
|---|---|---|---|---|---|
| 1 | Architecture | ADR-0101 to 0111 accepted; five workspace members; `nokitty-core` dependency closure is {`nokitty-core`, `zeroize`} and asserted by `dependency_policy.rs`; research crates are excluded from the workspace (`nokitty-oqs`) | NK-ARCH-002 was enforced for the core only (F-005). Lanes A, C and D add crates, workspaces and lockfiles, which raises the maintenance load (D021) | Merge P (Agent 01); decide the admission rule for new workspaces (owner, ADR) | `architecture_policy` passes in CI on the merged commit; each new workspace has an ADR or ledger line stating why it exists |
| 2 | Cryptographic design | Providers only; no in-tree primitive; policy-enforcing facade; `ALGORITHM_REGISTRY.md`, `KEY_FORMATS.md`, `POLICY_ENGINE.md`; ML-KEM-768/1024, ML-DSA-65/87, SHA-2, SHA-3, HKDF, AES-256-GCM through OpenSSL (README lines 47 to 58) | No independent cryptographic review (SL-1). Randomness and fork assumptions incomplete (R2-3, R2-4). No file-encryption command or envelope format exists, by decision | Agent 03: close R2-3, R2-4 or record acceptance; owner: commission external review | Agent 03 sign-off on S3, S4, S6 to S11 recorded in the ledger; external human review status recorded as outstanding until it occurs |
| 3 | Mathematical correctness | `reference-models/nokitty-refmodel` (CI job green on `main`); lane C `nokitty-mathref`; lane D `nokitty-amath` | Nothing machine-checked on `main`; lanes C and D not executed here (lane C's CI jobs are reported green, 1.6); model and oracle share an author (lane C's own ledger says so) | Agent 03 reviews NK-AMATH-015 and lane C's assumptions; merge order D-1 | Each mathematical claim lists definition, preconditions, assumptions, domain, method, result, limitation and relation to the implementation (Part 10), checked by Agent 03 |
| 4 | Formal verification | Lane C: Kani 0.68.0 harnesses, Lean 4.20.0 core library only. Lane D: written proofs and bounded checks | No proof is on `main`. Kani harnesses are bounded (F-017). Lane D could not install Lean (its B-8) | Lane C and D; owner provides a Lean toolchain or a session policy that allows its download (lane D OA-4) | For every proof: property, function, domain, bounds, tool version, exact command, result, preserved counterexamples; no timeout counted as success |
| 5 | Software correctness | 236 passed / 0 failed / 65 ignored (V04); 268 native passed (V05); KAT and ACVP subsets; negative suite N-1 to N-15 | F-002, F-003, F-004, F-012, F-013 existed on `main` (corrected on P); F-019 open | Merge P (corrections); D-1 for F-019 | No open P0 or P1 finding on the release commit; native jobs green on 3.5.10 and 4.1.1 |
| 6 | Secure coding | `unsafe_code = "deny"` workspace lint; clippy pedantic with `-D warnings`; `Secret<T>` with redaction; `docs/security/UNSAFE_INVENTORY.md` | `forbid` missing outside the core (F-005, corrected on P). H-7 call-site audit absent. R2-2: a safe function in lane A with an unchecked output size | Agent 01 (H-7); lane A (R2-2) | H-7 baseline committed and checked in CI; R2-2 closed or accepted in the ledger |
| 7 | Memory safety | Safe Rust except the provider FFI; lane A reviewed: 61 `unsafe` blocks, 5 `unsafe impl`, 8 externs held up, valgrind 0 errors (R2) | At `2fda26f7d50c` the check-run API reports the ASan, TSan and fuzz jobs `success` and Miri still running (1.6); none was executed here, so the sanitizer claims are not verified here. Code scanning reports two alerts (F-021) | Lane A; Agent 02 | Sanitizer and Miri jobs green on the merged commit; R2-1 to R2-5 and F-021 dispositioned |
| 8 | Concurrency safety | Lane A: shared library context (T-3, T-4, T-5), TSan job, concurrency tests; `main`: not covered | R2-5: the T-3 regression test passes without the fix in a plain run; thread-safety of `Pkey` and `Digest` is source-read only | Lane A (add the deterministic test) | A test that fails when `LibCtx::shared()` is reverted, plus the TSan job green |
| 9 | Input validation | Strict DER, SPKI, seed-only PKCS#8, PEM; bounded readers with `take(limit + 1)`; F-002, F-003, F-012 corrected on P; lane A fuzz targets (`pem`, `pkcs8`, `spki`, `oid`, `ek_check`) | A path swapped for a FIFO between `lstat` and `open` can still block (stated, not closed). No fuzz target for `nokitty assess` (ledger NK-DEF-006 gap) | Agent 01: fuzz target for assess; Agent 02: `O_NONBLOCK` open if `std` allows it | Fuzz jobs green for each parser including assess; the TOCTOU limitation stays in the documents until closed |
| 10 | Error handling | `ERROR_CONTRACT.md`; exit statuses 0, 2, 3, 5, 6, 7, 8 provoked by `exit_codes.rs`; F-004 reports real cleanup outcome | Statuses 4, 9, 10, 70 have no test (S2); R2-6: a decapsulate failure uses the wrong class | Agent 02: fault-injection tests | Each documented exit status has a test that provokes it |
| 11 | Dependency management | `Cargo.lock` committed, `--locked` everywhere, `rust-toolchain.toml` pin, `cargo-deny` 0.22.3, `deny.toml`; four manifests pass locally (V09); Dependabot version updates | CI checks one manifest (F-006); Dependabot lists `/` only; H-11 bans absent; Dependabot alerts unknown (OA-05); PR #1 open against a stale base | Agent 01 (script and workflow edit, approval needed); owner (alerts) | One CI step per manifest; `dependabot.yml` covers each directory with a lockfile; alerts status recorded |
| 12 | Software supply chain | All 18 `uses:` in the workflows are pinned to full commit SHAs with version comments (`grep` of `.github/workflows`); tools installed at pinned versions with `--locked`; CycloneDX SBOM job green; OpenSSL tarball SHA-256 and OpenPGP check (H-3) | One checkout pin is `v6.0.3`, the others `v7.0.1` (Dependabot PR #1 and the `checkout-7.0.1` branch address this). Signing and provenance not started. OpenSSL key fingerprint not cross-checked (OA-10). No SLSA level is claimed | Agent 01; owner (OA-10, OA-13) | Fingerprint cross-check recorded; no SLSA level claimed until each requirement of that level is evidenced |
| 13 | Build reproducibility | E-1 (3.3): release CLI binary bit-identical across clean directories, cargo homes and epochs on this host; script committed | One host, one toolchain; not CI; no recorded procedure for a release build | Agent 01: run the script in CI on the runner image and record both digests; owner decides S16's bar | Two independent hosts produce one digest, or the limitation is recorded in the release notes |
| 14 | Release integrity | SBOM job; `SUPPLY_CHAIN.md` section 5; no tag, release or crate publication exists (1.5) | Checksums, signatures, provenance not started; no release is authorized | Agent 01 builds dry-run infrastructure only; owner authorizes any release (OA-14) | A dry run produces source revision, checksums, SBOM and a verification procedure that a second person executes |
| 15 | Platform portability | CI: Ubuntu 24.04 x86-64; claims state Linux x86-64 only (SL-10) | Lane A's Linux arm64 job reports `success`; its macOS job and lane D's fail at one CLI test that calls `ldd` (F-022); both are non-blocking; non-Unix code paths are not built (R1-10) | Owner decides scope (OA-12) | No platform is claimed without a build and a test run on it |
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
| 26 | Vulnerability response | `SECURITY.md` describes reporting; SL-9 says the channel is not configured | `{"enabled":false}`: no functional private channel (D020) | Owner (OA-03) | `GET private-vulnerability-reporting` returns `{"enabled":true}` and `SECURITY.md` names it |
| 27 | Contribution process | `CONTRIBUTING.md`, issue and PR templates, `CODE_OF_CONDUCT.md` | H-9 checklist absent; no `CODEOWNERS`; contributions to single-owner files have no routing rule | Owner decides; Agent 01 drafts | Template contains the H-9 checklist; routing rule written |
| 28 | Public usefulness | `nokitty assess cert\|pubkey\|keyfile` merged; read-only, local, no network (ADR-0201) | F-012, F-013 existed (corrected on P); F-014 open question; accuracy corpus is small and synthetic (NK-DEF-017) | Merge P; lane B owner decides F-014 | Assessment accuracy numbers are reported with sample size and limits, never as a score |
| 29 | Financial sustainability | No paid service; hosted free runners; public repository; this work adds no dependency, workflow or cost (`Cargo.toml` and `Cargo.lock` unchanged: `git diff --stat origin/main HEAD` lists neither) | F-007 (duplicate runs); lane A adds many jobs including macOS and arm64 runners (free for a public repository, not verified here) | Owner decides trigger policy (D-4) | Recurring cost stays $0; any paid runner needs owner approval first |
| 30 | Independent review | Agent reviews R1 and R2 (3.5); Agent 03 integration record in `ACCEPTANCE.md` | No independent human review; no external audit; no academic review | Owner (OA-09) | Each review records revision, scope, findings, severity, evidence, resolution and remaining limits; none is called an audit unless a qualified human performed it |

## 5. Consolidated roadmap

One roadmap, not a competing one: it re-sorts the existing items (section 2) into the directive's stages and adds only the
work packages that the findings of section 3 require. Every item keeps its identifier. A stage is finished when its
definition of done is met; no stage is finished because this document says so.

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

| Priority | Open on `main` | Corrected on P, awaiting integration (CI `success` at `7b3ee614249f`, 1.8) |
|---|---|---|
| P0 | F-001 (S15) | F-002 |
| P1 | F-006; S16 decision; Agent 03 sign-offs; lane A CI decision (F-021) | F-003, F-004, F-005, F-012, F-013 |
| P2 | F-019 | F-020 |
| P3 | F-007, F-008, F-009, F-015, F-018, F-022 | F-016 |
| P4 | F-014, F-017 | none |

Resolved without action on P: F-010 (lane C pushed the ledger), F-011 (a stale count guard in lane B's branch; explained in 3.1).

## 6. Ownership allocation and decisions

### 6.1 Work packages

Assignments follow `GOVERNANCE.md` and `docs/governance/AGENT_COORDINATION.md`. Nothing is redistributed.

| WP | Work package | Responsible | Needs | Blocked by |
|---|---|---|---|---|
| WP-01 | Review and integrate P, file by file | Agent 02 (CLI files), Agent 03 (`keyfile.rs`), Agent 01 (assess, scripts, docs); owner merges | owner authorization (OA-08); CI on the final head (`success` at `7b3ee614249f`, 1.8) | OA-08 |
| WP-02 | Correct F-001 (handoff 8.1) | owner or Agent 03 (single-owner files) | decision D-3 | none |
| WP-03 | Lane A: dispositions for R2-1 to R2-7 and F-021, the `ldd` test of F-022, CI decision, merge | lane A (Agent 01), Agent 02 and 03 review | OA-08, OA-09; decision D-5 | Miri still running (1.6) |
| WP-04 | Per-manifest deny and Dependabot directories (F-006) | Agent 01 | owner approval for workflow edits (OA-13) | OA-13 |
| WP-05 | Repository settings | owner | OA-01 to OA-06 | none |
| WP-06 | S16: owner states the bar; CI reproducibility run on the runner image; OpenSSL fingerprint check | Agent 01; owner | OA-10; a network path to the publisher | OA-10 |
| WP-07 | Lane C: resolve the `ACCEPTANCE.md` overlap with lane A when the second of the two merges; Agent 03 reviews its assumptions | lane C; Agent 03 | order D-1 | none |
| WP-08 | Lane D: rebase onto merged lane A; Agent 03 review of its sections 5 to 7 | lane D; Agent 03 | order D-1 | WP-03 |
| WP-09 | H-7: committed baseline of `expose_secret` call sites and a check | Agent 01 | wiring into `verify.sh` is single-owner (OA-13) | none for the script |
| WP-10 | H-9 checklist in the PR template; H-11 `deny.toml` bans | owner (files); Agent 01 drafts | OA-13 | none |
| WP-11 | Commit a mutant runner so that E-2 is repeatable by others | Agent 01 | none | after WP-01 |
| WP-12 | Assessment fuzz target; decide the exit status of F-014 | Agent 01; Agent 02 for the contract | none | none |
| WP-13 | Fault-injection tests for the exit statuses 4, 9, 10, 70 (S2) | Agent 02 | none | none |
| WP-14 | `PUBLIC_API.md` section 6 and `THREAT_MODEL.md` residual-risk additions (handoffs 8.3, 8.8) | Agent 02, Agent 03 | single-owner files | none |

### 6.2 Decisions

Each decision has four options with the logic and the evidence that bears on it. The recommendation is mine; the choice is
the owner's.

**D-1. Merge order of P, A, C, D** (evidence: 1.6 and 1.7).

| Option | Order | Logic | Cost and risk |
|---|---|---|---|
| 1 (recommended) | P, then A, then C, then D | P merges into `main` with no conflict, is the smallest (19 files, 0 new dependencies) and corrects F-002 to F-005, F-012 and F-013 with fail-before evidence. A follows: `main` with A is clean, P with A conflicts only in `CHANGELOG.md`. C is clean against `main` and P, and conflicts only with A in `ACCEPTANCE.md`, so the second of A and C resolves one append-append conflict. D is stacked on A and conflicts with `main` in seven files until A is merged and D is rebased onto it | F-001 and F-019 stay on `main` until A merges; A's review (R2-1 to R2-5) and the disposition of F-021 gate it |
| 2 | A, then P, then C, then D | A corrects F-001 and F-019 first | 133 files, two failed runs (F-021, F-022) and one run still going gate the P0 fix of F-002; P then conflicts in `CHANGELOG.md` |
| 3 | C, then P, then A, then D | C is clean against `main` and independent of the others in code | A then inherits the `ACCEPTANCE.md` conflict with C instead of C inheriting it from A; nothing is gained, and C's results are the least reviewed (not executed here, no Agent 03 review). Not recommended |
| 4 | One integration branch assembled by the owner (merge all four, test once) | one CI cycle | The first conflicting set is seven files, one of them the lockfile; it overwrites no one's work only if each lane agrees; an integration failure has four possible causes. Not recommended |

**D-2. Identifier namespace** (evidence: F-009, 2.6, Appendix B).

| Option | Description | Logic | Risk |
|---|---|---|---|
| 1 (recommended now) | Keep legacy NK-PRO-001 to 015; write directive items as `NK-PRO-Dnnn` | zero file churn; `REQUIREMENTS.md` says identifiers are stable; already used by `scripts/repro-build-check.sh` and this document | the directive's own names are not canonical |
| 2 | Renumber the legacy items (for example to NK-LEG-nnn) | frees the directive's names | breaks the stability rule; every citation changes |
| 3 | Adopt the directive's NK-PRO-001 to 030 and retire the legacy 001 to 015 with the Appendix B mapping | the owner's names are canonical | the legacy ids are removed from the registry; allowed only with the mapping kept, so nothing is silently dropped |
| 4 | A new family for the directive (for example NK-MAT-001 to 030) | no collision, no retirement | a third NK-PRO-like family to remember |

**D-3. How to correct F-001** (evidence: F-001, handoff 8.1).

| Option | Route | Logic | Risk |
|---|---|---|---|
| 1 (recommended) | A small owner or Agent 03 PR with the replacement text of handoff 8.1 | immediate; S15 is a release blocker; three statements | the same sentences are rewritten again when lane A merges (identical text merges cleanly if unchanged) |
| 2 | Merge lane A | A already holds corrected documents | S15 waits for A's review and CI |
| 3 | Cherry-pick lane A's two documents into a separate PR | reuses reviewed text | the cherry-pick needs the owner's authorization for single-owner files, and A's later merge conflicts if the text differs |
| 4 | Defer to the release PR | no work now | `main` keeps stating that no cryptographic operation exists; S15 stays `FAILED` |

**D-4. Workflow trigger policy** (evidence: F-007, counted on PR #20: one push gave 6 runs and 666 job-seconds, 320 of them for the second event; cost today $0 on public-repository runners).

| Option | Policy | Logic | Risk |
|---|---|---|---|
| 1 | Keep `push` on `claude/**` and `pull_request` | most signal | two runs per push to a PR branch |
| 2 (recommended, with 3) | `push` on `main` only, `pull_request` for the rest | one run per PR update | a branch without a PR gets no CI |
| 3 | Add `concurrency` with cancel-in-progress | cancels superseded runs of one event | the push and pull_request runs have different group keys unless normalized, so it does not remove the duplicate by itself (observed: the `Crypto provider` push run was not cancelled by the `pull_request` run that started while it ran) |
| 4 | Path filters for the heavy jobs | fewer runs for documentation-only pushes | a required check that is skipped can block a merge once `main` is protected |

**D-5. Disposition of lane A's two code-scanning alerts** (evidence: F-021; the alert list itself is not readable with this
token, so the rule identifier is not known).

| Option | Action | Logic | Risk |
|---|---|---|---|
| 1 (recommended) | After Agent 03 confirms the reading of F-021, dismiss both alerts in the code-scanning interface with a written reason (production line: false positive, because the buffer is overwritten by `RAND_bytes_ex` before use and an error returns first; test line: used in tests) and record the reason in the ledger | it matches the code as read; the query stays active for every other file; reviewed FFI code is not touched | a dismissal is a recorded human judgement, not a machine result, and needs a maintainer who may dismiss alerts (this work changed no repository setting) |
| 2 | Change the production code so that one function returns the filled nonce (for example `fresh_nonce(&LibCtx) -> Result<[u8; 12], Error>`) | the pattern disappears for every reader | whether the alert disappears cannot be known without running CodeQL, which was not possible here; the test-code alert remains; it edits reviewed FFI code |
| 3 | Exclude the query that raised the alert in the CodeQL configuration (the check output gives its title, "Hard-coded cryptographic value", not its identifier) | no alert | disables a rule that looks for real hard-coded keys and nonces in every file; a configuration change needs owner approval. Not recommended |
| 4 | Leave both alerts open | no work | the check stays red and the alerts stay on the repository's list; once OA-02 requires checks, a required code-scanning check would block the merge. Not recommended |

## 7. Owner-action register

Everything here is owner-controlled (repository settings, authorizations, decisions) or needs an environment that this
work did not have. Ordinary engineering is not listed: it is in 6.1. The register also absorbs `PROJECT_STATUS.md` B-1 to B-7
and lane D's OA-1 to OA-10 (mapping at the end of this section). **No command below was run here**; settings are not changed by
this work. The verification commands are read-only requests, and the answers quoted in the "Now" column are the observed
values at 2026-12-09T08:02Z (`docs/development/evidence/nkpro-github-state.txt`).

| ID | Action | Reason and evidence | Urgency, blocked by | Verify; now | Cost |
|---|---|---|---|---|---|
| OA-01 | Make `main` the default branch | Default is `claude/dreamy-cerf-22mhbs`, seven commits behind `main`. Dependabot PR #1 targets it (B-1) | high; none | `gh api repos/Darth-Necro/NoKitty --jq .default_branch`; now `claude/dreamy-cerf-22mhbs` | $0 |
| OA-02 | Protect `main` with a branch ruleset | `protected: false`, `rulesets: []`; `GOVERNANCE.md` review and CI rules are not enforced (D025) | high; OA-01 | `gh api repos/Darth-Necro/NoKitty/branches/main --jq .protected`; now `false` | $0 |
| OA-03 | Enable private vulnerability reporting, then name the channel in `SECURITY.md` | `{"enabled":false}`; SL-9 admits the channel is not configured (B-2, NK-FND-013, D020) | high; none | `gh api repos/Darth-Necro/NoKitty/private-vulnerability-reporting`; now `{"enabled":false}` | $0 |
| OA-04 | Set repository topics | `topics: []` (B-6; the description is already set) | low; none | `gh api repos/Darth-Necro/NoKitty --jq .topics`; now `[]` | $0 |
| OA-05 | Enable Dependabot alerts | The state is unknown here: the path is refused through the proxy. Version updates are configured in `.github/dependabot.yml`; alerts are a separate setting | medium; none | UI: Settings, Code security; now unknown | $0 for a public repository |
| OA-06 | Review Actions permissions; enable secret scanning and push protection | Unknown here (paths refused); H-12 needs a scanner allowlist for test vectors once scanning is on | medium; none | UI: Settings, Actions, General; Settings, Code security; now unknown | $0 for a public repository |
| OA-07 | Decide the identifier namespace (D-2) | F-009; this document uses `NK-PRO-Dnnn` meanwhile | medium; none | the chosen option appears in `REQUIREMENTS.md` | $0 |
| OA-08 | Decide the merge order (D-1) and authorize integration: P (including its changes to Agent 02's CLI files and Agent 03's `keyfile.rs`), then lanes A, C and D; decide the disposition of lane A's two code-scanning alerts (D-5) | Trial merges (1.7); lane D's OA-1 states a compatible order; F-021 | high; CI on P: `success` at `7b3ee614249f` (1.8) | the PRs merge in the chosen order | $0 |
| OA-09 | Assign reviews: Agent 03 on NK-AMATH-015 and lane A's FFI (R2); sign-offs on S3, S4, S6 to S11; commission independent human review | `RELEASE_V0_1.md` section 5; sections 3.5 and 9; self-review is not independent review | medium; none | review records exist with revision, scope, findings, resolution | owner's choice; none assumed |
| OA-10 | Cross-check the pinned OpenSSL signing-key fingerprint against the publisher from an unrestricted machine; state the reproducibility bar for S16 | S16; E-1 (3.3); B-3 (`openssl-library.org` refused by the proxy) | medium; a network path | fingerprint comparison recorded in the ledger | $0 |
| OA-11 | Trademark and export-control review | B-4 (legal) | low; counsel | review record | outside this work's scope; none assumed |
| OA-12 | Decide platform scope (Windows, macOS, arm64) | B-5; lane A's and D's non-blocking jobs (the macOS job fails at one test, F-022); non-Unix paths not built (R1-10) | low; none | scope recorded in `SECURITY_LIMITATIONS.md` SL-10 | $0 on public-repository runners; confirm before adding any |
| OA-13 | Approve workflow and single-owner file changes: per-manifest `cargo deny` and Dependabot directories (F-006), trigger policy (D-4), a separate H-6 job, the H-7 check wired into `verify.sh`, `deny.toml` bans (H-11), the H-9 PR-template checklist, a `CODEOWNERS` file, lane D's Python fixture check (its OA-8) | `AGENT_COORDINATION.md`: CI and single-owner files | medium; none | each change appears as a reviewed PR | $0 |
| OA-14 | Release authorization | None requested. No tag, release or crate publication was made, and none will be made by this work. S1 to S17 and the sign-offs of `RELEASE_V0_1.md` section 5 come first | n/a; OA-03, OA-08, OA-09, OA-10 | n/a | n/a |
| OA-15 | Verify, from an unrestricted machine, the citations this work and the lanes could not read, and provide a Lean toolchain | B-3, B-7; `ASSESSMENT.md` ("reviewer action": thresholds cited from knowledge); lane D's B-8, B-9, OA-4, OA-5 | medium; a network path | the K-coded rows in the lane documents change to E or are removed | $0 |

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
`OpenSSL provider, ignored tests (ubuntu-24.04)`, `Reference model (nokitty-refmodel)`. Do not require "Research liboqs
cross-provider (non-blocking)": H-4 makes it non-blocking by design. Re-read the names after lane A merges, because its CI
consolidation may rename jobs.

## 8. Handoffs: changes that other owners' files need

Files named here were not edited by this branch. Texts are proposals for the file's owner to accept, change or reject.

**8.1 F-001: `SECURITY.md` lines 13 to 14, `docs/security/SECURITY_LIMITATIONS.md` section 1 and SL-8 (owner, Agent 03).**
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

**8.2 F-008: `ROADMAP.md`, `PROJECT_STATUS.md` (owner).** Update the milestone states (M1 and M2 are merged work), B-1 (`main`
is `83b8526` and not the default branch), B-6 (description applied, topics open), and the retargeting statement of line 83.

**8.3 F-018: `specifications/PUBLIC_API.md` section 6 (Agent 02).** Specify: (a) an argument that is not valid UTF-8 is refused
with exit status 2 and file names that are not valid UTF-8 are unsupported; (b) an input path that is not a regular file
is refused with exit status 7 before it is opened (assessment: exit 21, `not-a-regular-file`); a path replaced between the
check and the open can still block; (c) outputs are created exclusively; the public output is created first and the secret
last; after a returned error no secret file and no unpaired output exists; cleanup is best effort and the message says when
it failed; a killed process can leave a public output or a partial mode-0600 file.

**8.4 F-015: `docs/development/PROVIDER_REQUIREMENTS.md` (Agent 02).** Map "VERIFIED", "DOCUMENTED" and "VERIFIED
(preliminary)" to the ledger vocabulary, or add a per-requirement ledger row.

**8.5 F-006: `.github/workflows/supply-chain.yml`, `.github/dependabot.yml` (owner).** Replace the single `cargo deny` step
with the loop that V09 ran, and add a `cargo` Dependabot entry for each directory that holds a lockfile:

```yaml
      - name: Run cargo-deny (advisories, licenses, bans, sources) for every manifest with a lockfile
        run: |
          for m in Cargo.toml crates/nokitty-oqs/Cargo.toml reference-models/nokitty-refmodel/Cargo.toml research/provider-probes/Cargo.toml; do
            cargo deny --locked --manifest-path "$m" check advisories bans licenses sources
          done
```

**8.6 H-9 and H-11 (owner).** A standards re-verification checklist in `.github/pull_request_template.md`; `deny.toml` bans
for `oqs`, `oqs-sys`, `openssl-src`, `ring`, `aws-lc-rs`, `ml-kem`, `ml-dsa` (H-11). Checked here: none of the four lockfiles
contains a package named `oqs`, `oqs-sys`, `ring`, `openssl-src`, `aws-lc-rs`, `ml-kem` or `ml-dsa` (`grep -c '^name = "<name>"'`
returned 0 for each), so these bans fail no lockfile today.

**8.7 Lane A (Agent 02, Agent 03, lane A).** R2-1 to R2-7 (3.5), and the F-019 correction which it already contains.
F-021: the disposition of the two code-scanning alerts (D-5). F-022: make `the_cli_binary_does_not_link_liboqs`
(`crates/nokitty-cli/tests/release_features.rs`, lines 78 to 95) portable. On macOS run `otool -L` instead of `ldd` and accept
`libSystem` (expected in that output; not verified here) in place of `libc.so`; keep the Linux branch unchanged and keep both
assertions (the command succeeds; the output names no `liboqs`). Only lane A's macOS job can verify the change. Lane C merged
`main` into its branch (`b1175eac3a64`): no action. Lane D: rebase onto lane A after it merges (its PR is `dirty`, 1.6).

**8.8 `THREAT_MODEL.md` section 8 (Agent 03).** Add two residual risks that the corrections state but do not close: a path
replaced by a FIFO between the type check and the open can block the process; a killed process can leave a public output
or a partial secret file that blocks a retry.

## 9. Review status

The directive separates kinds of review. They are not interchangeable, and only the first three exist for this work.

| Kind | Exists? | Subject and revision | Findings | Resolution | Limits |
|---|---|---|---|---|---|
| Author testing | yes | P: tests in 3.1 and 3.2, run at `8dfc6af36329` | none | n/a | the author wrote the tests and the fixes |
| Automated testing | yes, local and CI for P | V04 to V10 (1.3); CI on `main` (1.4); CI on P (1.8) | F-020 (found by V07) | corrected | no workflow runs `check-no-research.sh` or `repro-build-check.sh`; the OpenSSL 4.1.1, liboqs and SBOM jobs ran in CI on P but not here; the macOS and arm64 jobs exist only on lanes A and D |
| Independent agent review | yes | R1: this branch's original series `4307cba..5aefdb0`. R2: lane A's FFI diff at an earlier head | R1: 0 critical, high or medium; 6 low, 4 nit. R2: 0 critical, high or medium; 5 low, 2 nit, 2 further nits | R1: dispositions in 3.5, checked by the author, **not re-reviewed** by the reviewer on the rebuilt series. R2: open, handoff 8.7 | A reviewer agent can share blind spots with the author agent. Neither report is an audit |
| Independent human review | **no** | none | none | OA-09 | outstanding |
| Professional cryptographic audit | **no** | none | none | OA-09 | outstanding; the corrections here are not cryptographic |
| Academic peer review | **no** | none | none | none claimed | outstanding |
| Regulatory validation | **no** | none | none | none claimed | outstanding |

Agent 03's integration record in `ACCEPTANCE.md` is also an agent review; the sign-offs that `RELEASE_V0_1.md` section 5
requires (S3, S4, S6 to S11) are not recorded as given. Nothing in this document is called audited, certified or
independently verified.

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

To re-derive the perishable parts: `git fetch origin`, then `git merge-tree --write-tree --name-only <ref1> <ref2>` for the
pairs of 1.7, `gh api repos/Darth-Necro/NoKitty/pulls/<n>` and `.../commits/<id>/check-runs` for 1.6, and
`gh api repos/Darth-Necro/NoKitty` for 1.5. For 1.8: `gh api 'repos/Darth-Necro/NoKitty/actions/runs?head_sha=<full id>'`, `.../actions/runs/<run id>/jobs` and
`.../actions/jobs/<job id>/logs`; the merge commit of a `pull_request` run is `git fetch origin refs/pull/<n>/merge`, valid only
while the head has not moved. For F-021 and F-022: `gh api repos/Darth-Necro/NoKitty/check-runs/<id>/annotations`
and `gh api repos/Darth-Necro/NoKitty/actions/jobs/<id>/logs` (for an Actions job the job id equals the check-run id). To re-run the verification: `unset OPENSSL_DIR; bash scripts/verify.sh`; with a
native OpenSSL 3.5.x in `OPENSSL_DIR`, `bash scripts/ci-provider-openssl.sh` and `bash scripts/verify-install.sh`; for the
four manifests, the loop of handoff 8.5.

## Appendix A. Proposed ledger rows (not applied)

`ACCEPTANCE.md` is a ledger that three other lanes also append to (1.7). Adding a section here would add a further
conflict, so these rows are proposals for whoever integrates. Statuses use the ledger vocabulary.

| Identifier | Proposed status | Record | Gap |
|---|---|---|---|
| NK-ARCH-002, H-2 | `VERIFIED_CI` at `7b3ee614249f` | `architecture_policy.rs` (3 tests `ok` in Verify and in both native jobs; the native gate names `nk_arch_002_core_facade_and_cli_forbid_unsafe_code`); FB-C4; V04 | `research-oqs` build not compiled under the attribute |
| NK-DEF-006 | `VERIFIED_CI` (the one ledger row edited on P: its evidence text in `3d5140b`, its status and the run references in the follow-up commit) | F-012, F-013 tests; FB-C5; the 13 unit, 1 accuracy and 19 behavioural `nokitty-assess` tests `ok` in Verify at `7b3ee614249f` | no fuzz target; the check-to-open window |
| H-5, H-6 | `VERIFIED_CI` for H-5; H-6 `IMPLEMENTED` | V07 re-run exit 0 (local; no workflow runs `check-no-research.sh`); `release_features.rs` ran in CI (3 tests `ok` in each native job) | a separate H-6 CI job is absent |
| S2 (statuses 2 and 7) | `IN_PROGRESS` | `argv_encoding.rs`, `output_cleanup.rs` | statuses 4, 9, 10, 70; `PUBLIC_API.md` (8.3) |
| S15, H-15 | `FAILED` on `main` | F-001 | handoff 8.1 |
| S16 | `IN_PROGRESS` | E-1 | one host; the owner's bar (OA-10); fingerprint check |
| S17 | `IN_PROGRESS` | V09 | CI covers one manifest (F-006) |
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
