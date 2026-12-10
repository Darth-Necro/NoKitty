# NK-LONG: longevity programme, consolidated roadmap and traceability annex

| Field | Value |
|---|---|
| Status | **PROPOSED** (pending owner acceptance). Not an approved contract. |
| Date | 2026-12-09; sections 2, 2.1, 3, 4, 5, 8 and 10 refreshed 2026-12-10, first after PR #19 merged into the branch of PR #16 and then after PR #16 merged into `main` |
| Basis | `main` at `1cc83b5` (PR #16, which contains PR #19, merged on 2026-12-10 at 20:41:17 UTC), merged into this branch at commit `44cb394`, plus this branch. Until then the base was `main` at `83b8526` (PR #18 merged); measurements made against that base stay in the tree as history. |
| Open pull requests examined | Draft PRs #17 (`0b7fcaf`) and #20 (`1fd6c52`); the heads for the trials were resolved on 2026-12-10 at 20:54 UTC and the merge-tree matrix was computed at 21:15 UTC, with the same heads. PR #16 was merged into `main` on 2026-12-10 at 20:41:17 UTC (merge commit `1cc83b5`, parents `83b8526` and `ffae96a`; its tree equals the tree of its head `ffae96a`) and contains PR #19, which was merged into the branch of #16 at 20:14:36 UTC (merge commit `ffae96a`). Earlier measurements were made at earlier heads: #16 `2f6074f` (2026-12-09) and `ffae96a`; #17 `b1175ea`; #19 `5350ec1` (2026-12-09, stacked on `2fda26f`, an earlier head of #16); #20 `09d6db6`. Measured overlap: section 2.1. |
| Author | AI-assisted engineering session working in the Agent 01 area. **No human has reviewed this document.** AI analysis is not independent review. |
| Source | Owner directive "NK-LONGEVITY" (Parts 1 to 36). The directive text is not stored in the repository: every reference below to its Parts, field lists, counts and quotations is the author's reading of text that cannot be checked from the tree. |
| Machine-checked | `tools/check_evidence.py` checks that the same 30 identifiers exist in `REQUIREMENTS.md`, `ACCEPTANCE.md` and the matrix of section 6, that each acceptance condition repeats the requirement text, that disciplines, classifications and statuses are in their vocabularies, and that cited paths and assurance cases exist. It does not check the mapping, work-package or gate columns, or that a cited record concerns the row that cites it. It checks consistency, not truth. |
| Does not authorize | Any item in section 8 (cryptographic design, external publication, accounts, paid services, repository settings, releases). |

## 1. Rules of this annex

1. **One backlog.** This is the only place the directive is reconciled with the repository. Every work package maps to an existing
   requirement family or says that it is new and states its gate. No second backlog, no renumbering of existing identifiers.
2. **Status lives in one place.** Statuses are recorded only in [ACCEPTANCE.md](../../ACCEPTANCE.md), using its vocabulary
   (`NOT_STARTED`, `IN_PROGRESS`, `IMPLEMENTED`, `VERIFIED_LOCAL`, `VERIFIED_CI`, `BLOCKED_EXTERNAL`, `FAILED`, `NOT_APPLICABLE`).
   A requirement that is merely defined is `NOT_STARTED`. This annex records **classification**, not status.
3. **Release is not gated by this annex.** The v0.1 gate is [RELEASE_V0_1.md](../../specifications/RELEASE_V0_1.md) section 5.
   No NK-LONG requirement is a release criterion. Under the freeze rule (section 4 of that document) moving one into the release
   needs a written justification, acceptance criteria in the section 1 form, the affected identifiers and owner authorization.
4. **Disciplines are labels.** NK-SCI, NK-INTEROP, NK-PRESERVE, NK-SOV, NK-ASSURE, NK-HUMAN and NK-SUSTAIN classify work. They
   create no repository, team or backlog.
5. **Nothing here weakens an existing criterion.** `NK-LONG-028` is verified by diff against the base (see ACCEPTANCE.md).
6. **Maturity does not change.** NoKitty stays at M-0, experimental development ([SECURITY_CLAIMS.md](../security/SECURITY_CLAIMS.md) section 2).

## 2. Reconciliation with existing programmes

| Programme | Where it is defined | State found | Treatment here |
|---|---|---|---|
| GOAL 1 (v0.1 hardening) | Text not in the repository. `scripts/verify-install.sh` cites "GOAL 1 H-07"; the Agent 03 contract uses a different H-numbering ([OPUS_TO_HAIKU_CONTRACT.md](../development/OPUS_TO_HAIKU_CONTRACT.md) H-1 to H-15) | Item-by-item reconciliation with GOAL 1 is **not possible**; open owner question Q-2 | The H-1 to H-15 items that exist are left untouched. The sovereignty checks reuse the H-5 design (graph assertions) and add runtime evidence. |
| v0.1 acceptance S1 to S17 | [RELEASE_V0_1.md](../../specifications/RELEASE_V0_1.md); rows in ACCEPTANCE.md "v0.1 acceptance reconciliation" | Owned by Agents 01, 02 and 03; not re-adjudicated here | Unchanged. `NK-LONG-028` records a diff check that no S-row, no NK-FND row and no NK-DEF row changed. |
| NK-FND-001 to 023 | [REQUIREMENTS.md](../../REQUIREMENTS.md) | Implemented, mostly `VERIFIED_CI` | Unchanged. |
| NK-PRO-001 to 015 | REQUIREMENTS.md, "Proposed" | Proposals owned by Agent 03 or the owner | Referenced as mapping targets only. |
| NK-ARCH, NK-INV, NK-CRYPTO, NK-POL, NK-REC, NK-MIG, NK-KEY, NK-VERIFY | [specifications/](../../specifications/ARCHITECTURE_REQUIREMENTS.md) | Agent 03 contracts, ADR-0101 to ADR-0111 accepted by the owner (2026-12-04) | Referenced, never altered. NK-ARCH-010 (no network) now has executable runtime evidence. NK-ARCH-014 (no AI in the crypto path) keeps its "Review" verification: the sovereignty checks show no network system call and no AI-service crate in any lock file, not the absence of a local AI component from a decision path. |
| NK-DEF-001 to 030 | REQUIREMENTS.md; ACCEPTANCE.md "Defensive health check (NK-DEF) evidence"; [DEFENSIVE_PLAN.md](../development/DEFENSIVE_PLAN.md) | Merged by PR #18. Mixed statuses. | Extended, not duplicated. WP-L3 verifies at system-call level the claims behind NK-DEF-004 and NK-DEF-018 (read-only, no network, key-file contents never opened). It found a defect in the merged code (terminal-escape injection through file names and PEM labels in `nokitty assess` output), now fixed with regression tests. |
| NK-MATH-001 to 020 | Open draft PR #17 (`claude/ecstatic-hamilton-m7veap`, head `0b7fcaf` of 2026-12-10 20:53 UTC; `b1175ea` at the first measurement) | **Not on `main`.** 68 files and 17 commits at `0b7fcaf` (GitHub API `changed_files` and `commits`); that head merged `main` (PRs #16 and #19) and renamed the NK-MATH Kani crate to `verification/nokitty-kani-math` (commit message of `0b7fcaf`). The contents below were read at `b1175ea` and not re-derived: 58 files (56 added, 2 modified: `.gitignore`, `ACCEPTANCE.md`): the standalone crates `reference-models/nokitty-mathref` and the Kani crate (each with its own lock file), Lean sources under `formal/lean`, two `nokitty-core` integration tests, five documents under `docs/assurance/`, two scripts and the workflow `math-assurance.yml`. | Not edited, not linked (files do not exist on `main`). Measured (section 2.1): one textual conflict with this branch, in `docs/decisions/README.md` (both sides append a row; one hunk), and none with `main` or with PR #20. The add/add conflict with PR #16's `verification/nokitty-kani/` that stopped the three-way trial before PR #16 merged no longer arises. `NK-LONG-012` integrates after PR #17 merges; no parallel infrastructure is built. |
| NK-AMATH-001 to 020 | PR #19 (`claude/gracious-johnson-ob2jel`, head `c180257`), **merged on 2026-12-10 at 20:14:36 UTC into the branch of PR #16** (`claude/affectionate-volta-5lnhi1`; merge commit `ffae96a`; GitHub API `merged: true`, base the branch of PR #16, not `main`), and so into `main` with PR #16 at 20:41:17 UTC. It holds `REQUIREMENTS.md`, `ACCEPTANCE.md` record, `docs/assurance/ADVANCED_MATH_ASSURANCE.md`, crate `verification/nokitty-amath`. First defining commit `736e7d5` (2026-12-09 07:11:57 UTC). | **On `main` since 2026-12-10 at 20:41:17 UTC, with PR #16.** Its own changes are 30 files (20 added, 10 modified; GitHub API at head `c180257`: +5575/-1). On `main` (`ACCEPTANCE.md` at `1cc83b5`) the 20 NK-AMATH rows are: 9 `VERIFIED_LOCAL`, 1 `IMPLEMENTED`, 7 `IN_PROGRESS`, 3 `NOT_STARTED`, none `VERIFIED_CI` (the same counts as at the earlier heads `5350ec1` and `ffae96a`). | Not edited. Earlier revisions of this annex (to `9eb4532`) recorded NK-AMATH as defined nowhere; that statement is withdrawn. The recovery-model record (WP-L4) does not duplicate NK-AMATH-009: PR #19 analyses the production k-of-n `authorize`, WP-L4 is a generic fault-tree engine with an exhaustive oracle. The scenario `shared-registrar-quorum` restates the case PR #19 reports and recomputes its figure with a second program (an agreement check, not independent review). Two statements written on 2026-12-09 still call PR #19 "open": `research/recovery-model/README.md` (ownership note) and a comment in `research/recovery-model/scenarios/shared-registrar-quorum.txt`. They are not edited, because that directory is held unchanged since `d0bca5f`, the revision of its reproduction record (`git diff --stat d0bca5f f965989 -- research/recovery-model` is empty, and check 6 of `docs/development/evidence/longevity-change-set-checks-20261210.txt` covers the directory since `dd95532`); read them with this row. |
| Assurance programme (fuzzing, sanitizers, API gate, ACVP subset); release, signing and supply-chain workflows | PR #16 (`claude/affectionate-volta-5lnhi1`, head `ffae96a`; `2f6074f` at the first measurement), **merged into `main` on 2026-12-10 at 20:41:17 UTC** by the repository owner's account (GitHub API `merged_by` `Darth-Necro`; merge commit `1cc83b5`, parents `83b8526` and `ffae96a`, tree equal to the tree of `ffae96a`) | **On `main`.** Its head had moved (`2f6074f` on 2026-12-09, `ffae96a` on 2026-12-10, which contains PR #19). 168 files (111 added, 52 modified, 3 renamed, 2 deleted; +15270/-645 from `git diff --shortstat 83b8526 1cc83b5`; the GitHub API reports `changed_files` 168, `commits` 36, `additions` 16056 and `deletions` 645 for the pull request; the list before the merge came from `git diff --name-status -M origin/main...<head>`, in [trial-merges-open-prs-20261210.txt](../development/evidence/trial-merges-open-prs-20261210.txt)). That includes PR #19's changes (30 files of its own, among them `verification/nokitty-amath` and `docs/assurance/ADVANCED_MATH_ASSURANCE.md`). The description of the other files that follows was read at `2f6074f` and has not been re-derived for `ffae96a`. Adds `release.yml` (Sigstore keyless signing, SLSA build provenance, `dry_run` defaulting to true), `scorecard.yml`, `codeql.yml`, ClusterFuzzLite and `assurance.yml` workflows, `scripts/check-reproducible.sh` (two release builds at different paths, compared by SHA-256), `scripts/check-public-api.sh` with the `api/` snapshots, ASan, TSan, mutation and Kani scripts, the `fuzz/` crate, `verification/nokitty-bench`, `verification/nokitty-properties`, `verification/nokitty-kani` and `reference-models/nokitty-refmodel`. It also moves three documents (`AGENT_COORDINATION.md`, `AGENT_03_REVIEW.md`, `SONNET_HANDOFF.md`) to `docs/process/`, deletes `.github/workflows/crypto-provider.yml` and `scripts/build-openssl.sh`, and edits `ACCEPTANCE.md`, `ROADMAP.md`, `CHANGELOG.md`, `Cargo.toml`, `Cargo.lock`, `deny.toml`, workflows, `CLAUDE.md`, `AGENTS.md` and `README.md`. | Not edited. This branch builds none of the release, signing, Scorecard or reproducible-build machinery that PR #16 added (WP-L9 and the service table in section 4 say so). This branch links to none of the moved or deleted files (the documentation check on a merged tree found two links to a moved file; fixed, section 2.2). Merging it into this branch required one repair, the dependency pin (section 2.2 row 9). Fuzzing evidence for decoder safety stays outstanding in assurance case AC-006: the harnesses are in the tree now and have not been run (section 2.2 row 10). Textual overlap and trial results: section 2.1. |
| Maturity framework and CLI and assessment corrections | Open draft PR #20 (`claude/lucid-cray-kcdz6x`, head `1fd6c52`, 31 files and 11 commits; `09d6db6` at the first measurement; its head merged `main` on 2026-12-10 at 20:45:44 UTC): `docs/development/MATURITY_FRAMEWORK.md` (PROPOSED; findings F-001 to F-022, decisions D-1 to D-5, owner actions OA-01 to OA-15) and corrections in `nokitty-cli`, `nokitty-core/src/keyfile.rs`, `nokitty-assess`. | **Not on `main`.** | Not edited. Its F-013 (terminal-escape injection through names in `nokitty assess` reports) is a defect this branch found and fixed independently; this branch now carries PR #20's `crates/nokitty-assess/src/report.rs` byte for byte (`git diff` of that file against the head `1fd6c52` is empty), so the two merge without conflict in either order. Section 2.2 records what differs and why. |
| ADRs | [docs/decisions/README.md](../decisions/README.md) | ADR-0001 to ADR-0006, ADR-0101 to ADR-0111, ADR-0201 accepted | ADR-0301 is added as **Proposed**. |
| Owner instructions and agent assignments | `docs/process/AGENT_COORDINATION.md` (moved there from `docs/governance/` by PR #16), `CLAUDE.md`, `AGENTS.md` | In force | Followed. No work is reassigned. See section 8. |

### 2.1 Measured overlap with `main` and with the open pull requests

Method. Textual conflicts: `git merge-tree --write-tree` of this branch with each head, and of each pair of heads. Compatibility: for each head, and for the combinations that merge mechanically, a scratch clone of this branch merged with the head or heads, then `cargo test --workspace --locked --no-fail-fast -- --include-ignored` with native OpenSSL 3.5.10 and `bash scripts/verify.sh`. The current measurements are in [post-merge-sync-20261210.txt](../development/evidence/post-merge-sync-20261210.txt): the merge-tree matrix in its section 1, the merge of `main` in sections 2 and 3, the trials in section 9. The measurements made before PR #16 merged stay in the tree as history: [trial-merges-open-prs-20261210.txt](../development/evidence/trial-merges-open-prs-20261210.txt) and [integration-trials-20261210.txt](../development/evidence/integration-trials-20261210.txt) (2026-12-10, revision `f5e6941`, heads #16 `ffae96a`, #17 `b1175ea`, #20 `09d6db6`) and, from 2026-12-09 (revision `0c281e3`), [trial-merges-open-prs.txt](../development/evidence/trial-merges-open-prs.txt), [integration-trials-open-prs.txt](../development/evidence/integration-trials-open-prs.txt) and [integration-trial-pr20.txt](../development/evidence/integration-trial-pr20.txt). Heads are named by commit id and a result holds for those ids only. A conflict in a combination is resolved by one mechanical rule (keep the lines of both sides, `git merge-file --union`); a conflict without a common ancestor stops the trial. A textually clean merge is not a compatible merge, and a mechanically resolved conflict is not a correct resolution: section 2.2 lists defects of this branch that only a merged tree exposed.

**`main`.** The last trial against the earlier base predicted what PR #16 would do (trial n16 of [integration-trials-20261210.txt](../development/evidence/integration-trials-20261210.txt): `cargo test` 417 passed and 2 failed, then 419 passed after a pin update). The merge itself reproduced that prediction. `main` was merged into this branch (commit `44cb394`; `git merge-tree` of its two parents reports no conflicted path). On that merged tree `cargo test --workspace --locked --no-fail-fast -- --include-ignored` exited 101 with 417 passed and 2 failed: `every_reviewed_workspace_crate_is_source_scanned` and `the_resolved_dependency_universe_is_exactly_the_reviewed_set` (record section 3). After the pin update, commit `dd95532`, it exited 0 with 419 passed and 0 failed (record section 6).

Results for revision `dd95532` of this branch at the heads of 2026-12-10 (`main` `1cc83b5`, #17 `0b7fcaf`, #20 `1fd6c52`; the trials used the heads resolved at 20:54 UTC and the heads at 21:15 UTC, when the record was assembled, were the same). Merged with one head:

| Head tried | Textual conflict with this branch | Merged tree: `cargo test`, then `verify.sh` | Merge-time action |
|---|---|---|---|
| `main` `1cc83b5` | none: `main` is an ancestor of this branch | exit 0 (419 passed, 0 failed); `verify.sh` exit 0 | none: the pin update is in this branch |
| #20 `1fd6c52` | none | exit 0 (454 passed, 0 failed); `verify.sh` exit 0 | none |
| #17 `0b7fcaf` | `docs/decisions/README.md`: 1 hunk, both sides append a row | resolved by keeping both sides: exit 0 (433 passed, 0 failed); `verify.sh` exit 0 | resolve the one hunk |

Combination, merged in the order named:

| Combination | Conflicts resolved by keeping both sides | Merged tree |
|---|---|---|
| #20, then #17 | `docs/decisions/README.md` (1 hunk) | exit 0 (468 passed, 0 failed); `verify.sh` exit 0 |

The dependency pin passes in all three trials, so neither head adds a package to the root `Cargo.lock`.

**The heads no longer conflict with `main` or with each other.** Measured by `git merge-tree` at 2026-12-10 21:15 UTC (record section 1): this branch with `main` and with #20 in nothing, and with #17 in `docs/decisions/README.md` only; #17 with #20, `main` with #17 and `main` with #20 in nothing. The conflicts that stopped the three-way trial before PR #16 merged (#20 with #16 in `CHANGELOG.md` and `crates/nokitty/src/lib.rs`; #17 with #16 in `ACCEPTANCE.md` and in the two files of `verification/nokitty-kani/`) are gone, because the heads of #20 (`1fd6c52`, 20:45:44 UTC) and #17 (`0b7fcaf`, 20:53:00 UTC) merged `main` and #17 renamed its Kani crate. Of the shared documents, #17 edits `ACCEPTANCE.md` and `docs/decisions/README.md` relative to `main`, and #20 edits `ACCEPTANCE.md` and `CHANGELOG.md`; neither edits `ROADMAP.md`, `PROJECT_STATUS.md`, `README.md` or `REQUIREMENTS.md` (record section 1). A mechanically resolved combination that compiles and passes its tests shows that nothing breaks in that tree; it does not show that the resolution is the one the lanes want. The only resolution that these combinations need is one appended index row. PR #20's decision D-1 predates the merge of PR #16 and the head `2f6074f`; it was not re-read for this refresh.

The tables state results from the recorded runs at the revision and heads named in each record. Heads move: they moved several times on 2026-12-10. Re-measure before relying on them (section 11).

**The dependency pin (done in this branch).** `the_resolved_dependency_universe_is_exactly_the_reviewed_set` (`crates/nokitty-cli/tests/sovereignty.rs`) pins the set of package names in the root `Cargo.lock` and fails on any addition or removal. That is its purpose: a package enters the build only after a review. The workspace-member control `every_reviewed_workspace_crate_is_source_scanned` failed for the same reason (the new members `nokitty-properties` and `nokitty-amath` were not yet in the reviewed universe). Merging PR #16 added 17 names: the workspace members `nokitty-properties` and `nokitty-amath` (the latter from PR #19) and 15 registry packages (`autocfg`, `bitflags`, `cfg-if`, `chacha20`, `core_detect`, `cpufeatures`, `getrandom`, `num-traits`, `proptest`, `r-efi`, `rand`, `rand_core`, `rand_xorshift`, `regex-syntax`, `unarray`); the pin went from 14 to 31 entries in commit `dd95532`. The pin was not weakened and no conditional entry was added. The edit was made by running `python3 -B -I tools/review_lock_additions.py` on the merged tree, reading its output (record section 4), and adding only the names for which the tool printed a review section; the script that does this mechanically (appendix B of [integration-trials-20261210.txt](../development/evidence/integration-trials-20261210.txt)) produced, on a scratch clone, a file byte-identical to the committed one (record section 5). The rationale table in [DIGITAL_SOVEREIGNTY.md](../security/DIGITAL_SOVEREIGNTY.md) section 4 gained 17 rows with counts taken from the tool's output, and the figure that assurance case AC-004 quotes (evidence E7) changed from 14 to 31 packages.

What the review of the 15 registry packages shows (`docs/development/evidence/dependency-review-open-prs.txt`): none depends on a network, telemetry or AI-service package; none uses a socket, name-resolution or connection API; `proptest` names `std::net` types to generate values; `proptest` creates directories and opens files for failure persistence and replay; `getrandom` reads the operating system's random source; `cpufeatures` reads CPU feature registers; `autocfg`, a build-time dependency of `num-traits`, starts `rustc` during the build; `r-efi` (UEFI definitions, including network protocol structures) is a dependency of `getrandom` 0.4.3 only under `cfg(all(target_os = "uefi", getrandom_backend = "efi_rng"))` (its `Cargo.toml`, line 103), so it is locked but not compiled on Linux. The tool is a pattern-based reading aid, not a proof of absence: it does not see macros or generated code. The effective control for the paths that run is `scripts/verify-offline.sh`. On the merged tree the tool lists the same 17 names, and the bodies of its 17 sections are identical to its first invocation recorded in that file (the `diff` is empty; section 4 of [post-merge-sync-20261210.txt](../development/evidence/post-merge-sync-20261210.txt) holds the output in full). The review therefore stands for the same package versions; it was not repeated by hand. Reachability (section 7 of that record): `cargo tree --locked --workspace --edges normal,build` lists none of the 15 registry packages; they are the dev-dependency closure of `proptest`, a dev-dependency of `nokitty-properties`, with `autocfg` a build-dependency of `num-traits` and `r-efi` absent on Linux.

### 2.2 What this branch changed because of the open pull requests

Each row is a defect or an overlap in this branch's own work, found by reading the open pull requests, by running a merged tree, or (row 11) by continuous integration.

| # | Finding | How found | Resolution |
|---|---|---|---|
| 1 | This branch and PR #20 both fix terminal-escape injection through names in `nokitty assess` reports (PR #20's F-013), in `crates/nokitty-assess/src/report.rs`, with different rules: this branch also escaped zero-width characters and doubled backslashes, PR #20 does not | Reading PR #20's diff; merged-tree trial | This branch adopts PR #20's `report.rs` byte for byte (`git diff` against PR #20's head is empty). The two behaviours that PR #20's version lacks are open question Q-8; the implementation is preserved at commit `abda17d` |
| 2 | `plain_output.rs` asserted lossy decoding of non-UTF-8 arguments, which PR #20's F-002 replaces with a refusal | Merged-tree trial (test failed) | The test asserts only what holds under both behaviours: no panic, nothing unsafe reaches a terminal |
| 3 | The source scan of `sovereignty.rs` flagged `Command::new("mkfifo")` in PR #20's unit tests, which would turn the verification red after merge | Merged-tree trial (test failed) | The scans skip inline test modules, recognised by a small parser with controls and by mutants S1 to S14 |
| 4 | The workspace-member control assumed `crates/<name>`; PR #16's and PR #19's members live in `verification/`, so the documented pin update would have failed it | Merged-tree trial at the pre-fix commit `bc304c5` (it fails with "nokitty-amath is in the reviewed universe but its sources are not scanned") | The control reads member manifests and compares them with the lock's path packages; mutants S15 and S16 |
| 5 | This annex linked `docs/governance/AGENT_COORDINATION.md`, which PR #16 moves | `scripts/check-docs.sh` on the merged tree (2 broken links) | The links are removed |
| 6 | The AI contribution policy sat in `docs/governance/`, a directory PR #16 empties by moving a file; new files there collided with git's directory-rename handling (a measured "file location" conflict) | Trial merge of an earlier revision | The policy lives in `docs/security/` |
| 7 | The three step blocks this branch inserted into `scripts/verify.sh` sat at the same place as one block of PR #19. The textual merge reports one conflict; resolving it by keeping both sides wrote one closing `fi` where two were needed (git writes lines that both sides end with once), so the merged `scripts/verify.sh` failed with a syntax error and exit status 2 | Combined merged-tree trial at `969c3ae`, replayed from the same object ids, with a minimal reproduction ([trial-combined-969c3ae-verify-failure.txt](../development/evidence/trial-combined-969c3ae-verify-failure.txt)) | The blocks were moved to a place at which no open head inserts (commit `313a253`) instead of relying on a resolution rule. This is not a fault of PR #19: both insertions were at one anchor |
| 8 | The new line in `scripts/mandatory-tests.txt` was the last line of the file, next to the line PR #16 appends: one conflicting hunk | The same trial (merge 2 in Part 1a of the same record) | The line sits directly after `the_release_cli_does_not_resolve_kat_internal`, with an unchanged line between it and the lines others append (commit `313a253`) |
| 9 | After PR #16 merged, the dependency pin (`REVIEWED_UNIVERSE`, 14 entries), its rationale table in `docs/security/DIGITAL_SOVEREIGNTY.md` section 4 and the figure in assurance case AC-004 (evidence E7, "resolves exactly 14 packages") were out of date: two tests failed (417 passed, 2 failed). Four statements that counted lock files (ledger row `NK-LONG-022`, AC-003, AC-004 and `DIGITAL_SOVEREIGNTY.md` section 4) said five; `git ls-files` lists eight | The real merge of `main` (commit `44cb394`), as trial n16 had predicted; the count by `git ls-files` and by `strace` of the sovereignty tests (record sections 3 and 7A) | Pin, table rows and E7 updated to 31 packages (commit `dd95532`); the four lock-file statements now say eight. The test code was not changed: `KNOWN_LOCK_FILES` still names five files, which proves only that the walk is not vacuous, and `strace` shows that the walk opens all eight |
| 10 | Assurance cases AC-001 (evidence E10) and AC-006 (context, one unresolved item and evidence E6) said that the public-API snapshot tooling and the fuzz harnesses "exist only on open pull request 16" | Reading the merged tree after PR #16 merged | Reworded: `scripts/check-public-api.sh`, the `api/` snapshots and the `fuzz/` crate are in the tree. They were not run: the environment has neither `cargo-public-api` 0.53.0 with `nightly-2026-12-05` nor a nightly toolchain with `cargo-fuzz`, so they remain uncounted evidence and AC-006 stays INCOMPLETE |
| 11 | The AddressSanitizer job of the Assurance workflow failed `the_cli_binary_imports_no_socket_or_resolver_entry_points` on the pushed head `c5a9cfd` (16 passed, 1 failed). The test's non-vacuity condition required `malloc` among the undefined dynamic symbols of the CLI binary, and a binary built with a sanitizer defines `malloc` itself, so the test failed before its security assertion; none of the 127 imported names the job printed is one of the 36 that assertion flags. The Assurance workflow first ran on this branch after PR #16 merged, and no local step builds the CLI with a sanitizer | CI results of the first push after the merge (run 48652213787, job 149530357648); reproduced locally with the stable toolchain's bundled sanitizer runtime | Fixed at `f8f4600` (one test file, 34 insertions and 6 deletions); record [asan-import-table-fix-20261210.txt](../development/evidence/asan-import-table-fix-20261210.txt). The result of CI for the fix is in the description of pull request 21. The fix changes the "code unchanged since `dd95532`" statement of the ledger rows `NK-LONG-027` and `NK-LONG-028`: check 6 of the change-set checks fails by design at `f8f4600` and lists exactly this file |

## 3. Existing capability assessment (directive Part 35-A)

Evidence is a path that is on `main` (at `83b8526`, the base when this annex was written, or since PR #16 merged at `1cc83b5`), except where a row names a work package of this branch as addressing the gap. "Gap" is what the directive asks for that `main` does not contain.

| Directive part | Exists | Evidence in the tree | Gap |
|---|---|---|---|
| 4 Scientific validation framework | Research rules; two worked research records | [RESEARCH_CHARTER.md](../../research/RESEARCH_CHARTER.md) RC-1 to RC-6; `research/provider-probes/` (README plus `evidence/`); `reference-models/nokitty-refmodel/` | No template carrying the 15 fields of Part 4; no independent reproduction of any record |
| 5 Publication and archival | Nothing | no `CITATION.cff`; no archival configuration | Citation metadata (WP-L5). Any external publication needs the owner (WP-L13). |
| 6 Interoperability laboratory | Partial | `crates/nokitty-cli/tests/interop.rs` (OpenSSL CLI, native); `crates/nokitty-openssl/tests/der_interop.rs`; `crates/nokitty/tests/acvp.rs` with `vectors/*.provenance.toml`; `research/provider-probes/` (OpenSSL and liboqs); [PROVIDER_COMPATIBILITY.md](../development/PROVIDER_COMPATIBILITY.md) | No matrix that records implementation versions per case; no Botan, Bouncy Castle, RustCrypto or libcrux comparison. Agent 02 domain. |
| 7 Information preservation | Models only | `crates/nokitty-core/src/migration.rs`, `recovery.rs`, `key_lifecycle.rs`; [MIGRATION_ENGINE.md](../../specifications/MIGRATION_ENGINE.md); [RECOVERY_ENGINE.md](../../specifications/RECOVERY_ENGINE.md); [ENCRYPTED_DATA_FORMATS.md](../../specifications/ENCRYPTED_DATA_FORMATS.md) (deferred, [RELEASE_V0_1.md](../../specifications/RELEASE_V0_1.md) section 2) | No archival integrity model, no manifest verification, no long-term-confidentiality analysis |
| 8 Cryptographic knowledge base | Compiled registry; prose register | `crates/nokitty-core/src/registry.rs`; [ALGORITHM_REGISTRY.md](../../specifications/ALGORITHM_REGISTRY.md); [STANDARDS_REGISTER.md](../architecture/STANDARDS_REGISTER.md) (with re-verification checklist H-9); [CRYPTOGRAPHIC_INTELLIGENCE.md](../../specifications/CRYPTOGRAPHIC_INTELLIGENCE.md) ("Later") | No machine-readable record with source, revision and verification date. Primary standards hosts are unreachable from the build environment, so verification dates cannot be honestly produced here. |
| 9 Digital sovereignty | Requirement existed; verification was thin | NK-ARCH-010 and H-5 (`scripts/check-no-research.sh`, `crates/nokitty-core/tests/dependency_policy.rs`) | **Addressed by WP-L3** (NK-LONG-010, NK-LONG-011: `VERIFIED_LOCAL`, Linux x86-64, one host): `crates/nokitty-cli/tests/sovereignty.rs`, `scripts/verify-offline.sh`, `scripts/mutation-sovereignty.sh`, [DIGITAL_SOVEREIGNTY.md](../security/DIGITAL_SOVEREIGNTY.md) |
| 10 Advanced computer science | State-machine reference models and differential ports | `reference-models/nokitty-refmodel/`; `crates/nokitty-core/tests/refmodel_port.rs`; [STATE_MODELS.md](../../specifications/STATE_MODELS.md); R-E in the research charter (Kani) | Property tests (`verification/nokitty-properties`) and a Kani crate (`verification/nokitty-kani`) arrived on `main` with PR #16; the NK-MATH reference models, Lean sources and Kani harnesses exist only on open PR #17. No concurrency work beyond what PR #16 added. |
| 11 Security architecture modeling | Prose models with some executable constraints | [THREAT_MODEL.md](../../THREAT_MODEL.md); [CRATE_ARCHITECTURE.md](../architecture/CRATE_ARCHITECTURE.md); [FFI_REVIEW.md](../security/FFI_REVIEW.md); [UNSAFE_INVENTORY.md](../security/UNSAFE_INVENTORY.md); `crates/nokitty-cli/tests/release_features.rs` | Trust boundaries for the assessment command are in [ASSESSMENT_PRIVACY.md](../security/ASSESSMENT_PRIVACY.md); no single data-flow model across subsystems |
| 12 Structured assurance cases | Claim and evidence rules, no cases | [SECURITY_CLAIMS.md](../security/SECURITY_CLAIMS.md) sections 3 and 4 | **Addressed for six claims by WP-L2, with review outstanding:** `tools/check_evidence.py`, `docs/assurance/cases/` |
| 13 Disaster-recovery research | Quorum state machine, no reliability mathematics | `crates/nokitty-core/src/recovery.rs`; NK-REC-001 to 004; NK-INV-012 | Fault-tree and common-cause analysis (WP-L4) |
| 14 Usable security | Exit-code contract and plain output are tested | `crates/nokitty-cli/tests/exit_codes.rs`; `plain_output.rs`; [ERROR_CONTRACT.md](../../specifications/ERROR_CONTRACT.md); findings carry explanation and remediation (NK-DEF-005) | No usability evaluation of any kind |
| 15 Accessibility and internationalization | Plain text and JSON, no colour dependence, tested | `crates/nokitty-cli/tests/plain_output.rs`; NK-DEF-020 (`IN_PROGRESS`) | No Spanish; no screen-reader or readability assessment |
| 16 Professional usability validation | Nothing | none | Needs voluntary participants and owner authorization (WP-L11) |
| 17 to 19 Maintainability, handbook, continuity | Contribution and governance documents | [CONTRIBUTING.md](../../CONTRIBUTING.md); [GOVERNANCE.md](../../GOVERNANCE.md); [GETTING_STARTED.md](../development/GETTING_STARTED.md); [TESTING.md](../development/TESTING.md); [SECURITY.md](../../SECURITY.md) | No consolidated maintainer handbook or succession record. `docs/process/README.md`, added by PR #16, indexes four agent-process documents (coordination, two handoffs, an archived status ledger) and says that reviewers of the code do not need them; WP-L10 starts from it and does not duplicate it. |
| 20 AI contribution transparency | Rules for agents | [AGENTS.md](../../AGENTS.md); `CLAUDE.md`; `docs/process/AGENT_COORDINATION.md` (moved there by PR #16) | No contributor-facing policy (WP-L5) |
| 21 Dependency and technology retirement | Policy gates | `deny.toml`; [SUPPLY_CHAIN.md](../architecture/SUPPLY_CHAIN.md); `.github/dependabot.yml`; `tools/audit_dependency_sources.py` | No written retirement procedure (WP-L10) |
| 22 and 23 Standards contributions and collaboration | One upstream finding handled | [SECURITY_CLAIMS.md](../security/SECURITY_CLAIMS.md) section 6 (F1, fixed upstream before filing) | No collaboration process; any outreach needs the owner (WP-L13) |
| 24 Free infrastructure | Baseline chosen | ADR-0003, ADR-0004; CycloneDX job in `.github/workflows/supply-chain.yml` | Zenodo and Pages not adopted. Scorecard, Sigstore signing, SLSA provenance and a reproducible-build check arrived on `main` with PR #16 (`scorecard.yml`, `release.yml`, `scripts/check-reproducible.sh` run by `supply-chain.yml`); this change observed none of their runs; section 4 evaluates the rest |
| 25 Public knowledge | Command examples for the assessment | [ASSESSMENT.md](../development/ASSESSMENT.md) section 6 | No educational series; deferred |

## 4. Independent technical evaluation (directive Part 35-B)

**High value now.** Each item closes a gap that makes an existing claim stronger and costs nothing recurring.

1. **Runtime sovereignty verification (WP-L3).** NK-ARCH-010 ("no network access by any v0.1 crate") was verified only by a dependency-graph
   check. A graph says what could be linked, not what a process does. Observing system calls closes that. It also found a real defect in merged code
   (section 2, NK-DEF row).
2. **Evidence-reference validation (WP-L2).** Documentation drift (a cited test is renamed, a claim outlives its evidence) is the usual way
   assurance documents become false. A single standard-library validator script turns that into a failure of the local check (`scripts/verify.sh` runs it; no CI workflow does yet, open question Q-5). No platform is needed.
3. **Exact recovery-reliability model (WP-L4).** Small, deterministic and checkable against an exhaustive oracle. It supports honest advice about shared
   recovery dependencies without touching any cryptographic mechanism.

**Valuable but dependent.** Interoperability matrix (needs Agent 02's providers and native OpenSSL), knowledge records (needs the intelligence
specification accepted and primary-source access), maintainer handbook (starts from `docs/process/`, which PR #16 added), rebuild evidence from a second environment (the script and the CI job are on `main` since PR #16; none is built here).

**Unnecessary or harmful as proposed.** Recorded as rejected, with reasons, in section 9.

**Why not adopt more free services.** Free services still add dependencies, privacy exposure and maintenance. Evaluation against the ten points the author read in directive Part 24:

| Resource | Purpose | Cost | Privacy and dependency | Decision |
|---|---|---|---|---|
| `CITATION.cff` | Attribution metadata, read by GitHub | none | none, file in repository | **Adopt** (WP-L5), authors limited to the organization |
| GitHub Discussions, Pages | Community, rendered docs | none | Hosts content with a third party; settings are owner-controlled | Owner decision (WP-L13) |
| Zenodo | DOI and archive | none | Account and upload are external publication | Owner decision (WP-L13) |
| OpenSSF Scorecard | Third-party assessment signals | none | `scorecard.yml` (added by PR #16, on `main` since 2026-12-10) uploads SARIF to code scanning and, on the default branch and on a schedule, publishes results to the Scorecard API with an OIDC token (`id-token: write`, `security-events: write`) | **Not built by this change.** The owner merged it with PR #16. This change observed no run of it; `PROJECT_STATUS.md` (on `main`) lists what it needs from the owner, among them B-1. This branch makes no claim that its local checks substitute for it. |
| OpenSSF Best Practices badge | Self-attested practice checklist | none | Needs an external account and the maintainers' attestation (the author's recollection; the programme's terms were not fetched) | Owner decision (WP-L13); not started |
| Sigstore signing, SLSA build provenance | Signed release artifacts, build provenance | none | `release.yml` (added by PR #16) runs `cosign sign-blob` with keyless signing and `actions/attest-build-provenance`; it builds and signs on a `v*` tag or on a manual dispatch with `dry_run` true, and creates only a draft release, on a tag push or a dispatch with `dry_run` false | **Not built by this change.** On `main` since PR #16; a tag, a non-dry run and the publication of a release are the owner's actions (`GOVERNANCE.md`). |
| Reproducible Builds | Rebuild evidence | none | `scripts/check-reproducible.sh` (added by PR #16) builds `nokitty-cli` twice at different paths and compares SHA-256 digests; the `Supply chain` workflow runs it | **Not built by this change.** WP-L9 is limited to what that script does not provide: a second, independent environment's result. |
| SPDX | SBOM format | none | A format, not a service | Defer; the CycloneDX SBOM job in `.github/workflows/supply-chain.yml` exists |
| OSV | Advisory database | none | `cargo-deny` already consumes RustSec advisories | Reject as duplicate |

## 5. Consolidated roadmap (directive Part 35-C)

The directive's phases A to G are overlaid on the existing milestones. Existing milestones M0 to M8 ([ROADMAP.md](../../ROADMAP.md)) are unchanged;
a pointer from `ROADMAP.md` to this annex is **not added** by this change. The conflict that deferred it on 2026-12-09 is gone (PR #16, which edited that file, merged on 2026-12-10, and no open head edits it), but this change leaves the roadmap, README and governance documents alone (check 2 of [longevity-change-set-checks-20261210.txt](../development/evidence/longevity-change-set-checks-20261210.txt) verifies that they are unchanged), and what the roadmap links is the owner's decision.
One suggested line for the owner at merge time: "NK-LONG programme: see docs/roadmap/NK-LONG_TRACEABILITY.md".
`CHANGELOG.md` is not edited either, although CONTRIBUTING.md asks for an entry for every user-visible change: PR #16 rewrote `[Unreleased]` (it is on `main`) and open PR #20 inserts there the entry for the same `nokitty assess` output fix (this branch carries PR #20's `report.rs`), so an edit here would conflict with #20. If this change merges before PR #20, the owner adds one line under "Fixed": "`nokitty assess` text and JSON reports write control, bidirectional-formatting, DEL and C1 characters in file names and PEM labels as escapes."
`PROJECT_STATUS.md` is not edited either; it is the owner's status record. Suggested wording for the owner at merge time, for three places in that file (nothing here has been applied; the headings of the file on `main` at `1cc83b5` are Release state, What is on `main`, Known blockers, OpenSSF Scorecard items that need owner settings and Ownership, so two headings that an earlier version of this suggestion named no longer exist):

1. "What is on `main`", one more bullet: "NK-LONG-001 to 030 (longevity programme) are registered. Per-requirement status is in ACCEPTANCE.md; classification, work packages and owner questions are in docs/roadmap/NK-LONG_TRACEABILITY.md. None is a v0.1 release criterion."
2. "Known blockers", at B-3: "B-3 also prevents checking the standards cited by NK-LONG-002, 008 and 009 against primary sources (annex section 10, Q-3)."
3. The file has no section for pending merges; if the owner wants one line: "Merge order of the open pull requests 17, 20 and 21 (annex section 10.2, Q-4)." The default-branch item, blocker B-1 in that file, also bears on `CITATION.cff` (annex section 10, note on B-1; the GitHub behaviour is from recollection and unverified).

| Phase | Anchor in existing plans | Content | Work packages | State in this change |
|---|---|---|---|---|
| A Existing project completion | v0.1 gate (RELEASE_V0_1.md section 5); owner blockers B-1 to B-9 (PROJECT_STATUS.md); PR #16 (which contains #19) merged on 2026-12-10, PRs #17 and #20 awaiting owner review (section 2.1) | Complete S1 to S17; resolve overlaps | none of this annex's | Out of scope by design; preserved (`NK-LONG-028`) |
| B Scientific and security credibility | NK-VERIFY-020, NK-DEF-024, SECURITY_CLAIMS section 3 | Reproducibility, citation integrity, assurance cases, evidence traceability, interoperability | WP-L2, WP-L4, WP-L6 | WP-L2 and WP-L4 done; WP-L6 waits for Agent 02 |
| C Practical defensive benefit | NK-DEF-004 to 012, NK-ARCH-010 | Read-only assessment hardening, sovereignty checks, knowledge model | WP-L3, WP-L7 | WP-L3 done; WP-L7 waits for the intelligence specification |
| D Information preservation | NK-PRO-012, NK-PRO-013, NK-REC, NK-MIG | Archival models, recovery dependency models | WP-L4, WP-L8 | WP-L4 done (model only); WP-L8 research |
| E Maintainability and continuity | NK-FND-009, NK-FND-012 | Handbook, retirement procedure, AI-contribution policy, reproducible builds | WP-L5, WP-L9, WP-L10 | WP-L5 drafted; handbook and retirement (WP-L10) not started: PR #16 added `docs/process/`, which they start from. WP-L9 adds only a second environment's rebuild result to what PR #16 provided |
| F Scientific collaboration | RESEARCH_CHARTER section 6 | Citation metadata, reproduction packages, outreach | WP-L5, WP-L13 | `CITATION.cff` drafted; outreach needs the owner |
| G Independent closeout | NK-DEF-029, NK-PRO-015, SECURITY_CLAIMS M-2 | External review, findings closed | WP-L13 | **Not possible by an agent** (`NK-LONG-029`) |

Finite boundary: this change set is complete when the work packages marked done in section 7 meet their acceptance criteria (recorded in
ACCEPTANCE.md). It does not wait for any research package.

## 6. Requirement matrix (machine-checked)

Columns: identifier, discipline, classification, mapping to existing requirements, work package, gate. The requirement text is in
[REQUIREMENTS.md](../../REQUIREMENTS.md) and the status in [ACCEPTANCE.md](../../ACCEPTANCE.md). `tools/check_evidence.py` fails when a row is missing,
when the discipline or classification is outside the vocabulary, when the three documents disagree about which identifiers exist, or when an
acceptance condition does not repeat the requirement text. It does not read the mapping, work-package or gate columns.

| ID | Discipline | Classification | Maps to (existing) | Work package | Gate |
|---|---|---|---|---|---|
| NK-LONG-001 | NK-SCI | LONG-TERM RESEARCH | NK-DEF-024; research charter section 6; NK-VERIFY-020 | WP-L4 (first instance), WP-L8 | Every research item carries the 15 fields of directive Part 4. Independent reproduction outstanding. |
| NK-LONG-002 | NK-SCI | REQUIRED NOW | SECURITY_CLAIMS sections 3 and 4; STANDARDS_REGISTER; NK-DEF-027 | WP-L2 | Internal references machine-checked. Primary standards text cannot be fetched from the build environment. |
| NK-LONG-003 | NK-SCI | REQUIRED NOW | NK-DEF-022; NK-DEF-024; ACCEPTANCE "Clean clone test" | WP-L3, WP-L4 | Recorded clean-clone reproduction of the selected results |
| NK-LONG-004 | NK-INTEROP | REQUIRED AFTER EXISTING DEPENDENCIES | NK-VERIFY-030; S14; PROVIDER_COMPATIBILITY | WP-L6 | Agent 02 provider work; native OpenSSL 3.5 or later |
| NK-LONG-005 | NK-INTEROP | REQUIRED AFTER EXISTING DEPENDENCIES | NK-VERIFY-030; `crates/nokitty-cli/tests/interop.rs`; `research/provider-probes/` | WP-L6 | Same as NK-LONG-004 |
| NK-LONG-006 | NK-PRESERVE | LONG-TERM RESEARCH | NK-PRO-012; NK-MIG-001 to 005; MIGRATION_ENGINE; ENCRYPTED_DATA_FORMATS | WP-L8 | Research only. No format, protocol or trust-anchor authorization. |
| NK-LONG-007 | NK-PRESERVE | AUTHORIZATION REQUIRED | NK-PRO-011 to 013; NK-DEF-014 | WP-L8 | Manifest format and any signed manifest need an Agent 03 contract and the owner |
| NK-LONG-008 | NK-SCI | REQUIRED AFTER EXISTING DEPENDENCIES | CRYPTOGRAPHIC_INTELLIGENCE; ALGORITHM_REGISTRY; STANDARDS_REGISTER | WP-L7 | Specification accepted; primary-source access |
| NK-LONG-009 | NK-SCI | REQUIRED AFTER EXISTING DEPENDENCIES | NK-VERIFY-020 (vector provenance); STANDARDS_REGISTER | WP-L7 | Same as NK-LONG-008 |
| NK-LONG-010 | NK-SOV | REQUIRED NOW | NK-ARCH-010; NK-ARCH-012; NK-DEF-007; NK-DEF-018; H-5 | WP-L3 | Static and runtime checks with positive controls and mutants |
| NK-LONG-011 | NK-SOV | REQUIRED NOW | NK-ARCH-010; NK-DEF-030 | WP-L3 | Observed system calls under an empty network namespace |
| NK-LONG-012 | NK-ASSURE | LONG-TERM RESEARCH | NK-DEF-011; NK-DEF-015; research charter R-E | WP-L14 | After PR #17 merges (PR #16 merged on 2026-12-10). No parallel infrastructure. |
| NK-LONG-013 | NK-ASSURE | REQUIRED AFTER EXISTING DEPENDENCIES | THREAT_MODEL; STATE_MODELS; NK-ARCH-001 to 014; CRATE_ARCHITECTURE | WP-L2, WP-L3 | Models are Agent 03's; executable constraints added where they exist |
| NK-LONG-014 | NK-ASSURE | REQUIRED NOW | SECURITY_CLAIMS section 3 | WP-L2 | Six cases, validator, negative controls |
| NK-LONG-015 | NK-ASSURE | REQUIRED NOW | NK-DEF-027; NK-VERIFY-020; H-13 | WP-L2 | Stale and missing references fail the local check |
| NK-LONG-016 | NK-PRESERVE | LONG-TERM RESEARCH | NK-REC-001 to 004; NK-INV-012; NK-PRO-013; NK-DEF-014 | WP-L4 | Advisory, read-only. Cryptographic recovery design needs Agent 03. |
| NK-LONG-017 | NK-HUMAN | REQUIRED NOW | NK-DEF-004; NK-DEF-019; ERROR_CONTRACT; NK-INV-018 | WP-L3 | Non-destructive defaults for the commands in scope; no usability study |
| NK-LONG-018 | NK-HUMAN | AUTHORIZATION REQUIRED | NK-DEF-019 | WP-L11 | Human participants need the owner's authorization |
| NK-LONG-019 | NK-HUMAN | REQUIRED NOW | NK-DEF-020 | WP-L3 | Implemented items tested; the rest scoped in [DIGITAL_SOVEREIGNTY.md](../security/DIGITAL_SOVEREIGNTY.md) section 7. No accessibility certification. |
| NK-LONG-020 | NK-HUMAN | DEFERRED | NK-DEF-021 | WP-L12 | After contracts stabilize (DEFENSIVE_PLAN WP-7) |
| NK-LONG-021 | NK-SUSTAIN | REQUIRED AFTER EXISTING DEPENDENCIES | NK-FND-009; NK-FND-012; CONTRIBUTING; GOVERNANCE | WP-L9, WP-L10 | Start from `docs/process/` (on `main` since PR #16) |
| NK-LONG-022 | NK-SOV | REQUIRED NOW | NK-ARCH-014; AI_RESEARCH_BOUNDARY | WP-L3 | No AI or network service crate anywhere in the lock universe; no runtime dependency |
| NK-LONG-023 | NK-SUSTAIN | REQUIRED AFTER EXISTING DEPENDENCIES | NK-FND-007; NK-FND-008; NK-VERIFY-041; SUPPLY_CHAIN | WP-L10 | Retirement procedure after the dependency inventory is stable |
| NK-LONG-024 | NK-SCI | REQUIRED NOW | NK-DEF-027; AGENTS.md; CLAUDE.md | WP-L5 | Policy proposed; owner acceptance required |
| NK-LONG-025 | NK-SCI | REQUIRED AFTER EXISTING DEPENDENCIES | NK-DEF-022; NK-DEF-024 | WP-L4, WP-L5 | Reproduction instructions exist; actual external reproduction outstanding |
| NK-LONG-026 | NK-SCI | AUTHORIZATION REQUIRED | RESEARCH_CHARTER section 5; SECURITY.md | WP-L13 | Upstream contact and publication are the owner's decision |
| NK-LONG-027 | NK-SUSTAIN | REQUIRED NOW | NK-DEF-025; NK-DEF-026; ADR-0003 | WP-L1 | Diff checks over the change set of WP-L1 to WP-L5: no workflow, no registry dependency, no service added |
| NK-LONG-028 | NK-ASSURE | REQUIRED NOW | NK-DEF-028; NK-FND-001 to 023; S1 to S17 | WP-L1 | Diff checks against the base |
| NK-LONG-029 | NK-ASSURE | AUTHORIZATION REQUIRED | NK-DEF-029; NK-PRO-015; SECURITY_CLAIMS section 2 (M-2) | WP-L13 | Outstanding. An agent cannot review its own work as independent. |
| NK-LONG-030 | NK-SUSTAIN | LONG-TERM RESEARCH | NK-DEF-003; NK-DEF-030 | none | Measured only over time; no status above `IN_PROGRESS` is meaningful now |

## 7. Work packages (directive Parts 27 and 35-D)

Classification vocabulary: REQUIRED NOW, REQUIRED AFTER EXISTING DEPENDENCIES, LONG-TERM RESEARCH, AUTHORIZATION REQUIRED, DEFERRED, REJECTED.

| WP | Title | Discipline | Classification | Requirements | Agent | Authorization | This change |
|---|---|---|---|---|---|---|---|
| WP-L1 | Consolidated annex, ledger registration | NK-ASSURE | REQUIRED NOW | 027, 028 | 01 | none (documentation) | Done |
| WP-L2 | Evidence-reference validator and six assurance cases | NK-ASSURE | REQUIRED NOW | 002, 013 to 015 | 01 | none | Done |
| WP-L3 | Digital-sovereignty and offline verification; assess hardening | NK-SOV | REQUIRED NOW | 003, 010, 011, 013, 017, 019, 022 | 01 | none | Done |
| WP-L4 | Recovery-reliability model (research record) | NK-PRESERVE | LONG-TERM RESEARCH | 001, 003, 016, 025 | 01 (model); 03 for any cryptographic use | none for the advisory model | Done (model only) |
| WP-L5 | `CITATION.cff`, AI contribution policy, ADR-0301 | NK-SCI | REQUIRED NOW | 024, 025 | 01 | Policy and ADR need owner acceptance | Drafted (proposed) |
| WP-L6 | Interoperability matrix generator and independent-implementation comparison | NK-INTEROP | REQUIRED AFTER EXISTING DEPENDENCIES | 004, 005 | 02 | none beyond Agent 02's contract | Not started: Agent 02 domain and needs native providers |
| WP-L7 | Knowledge-record schema and validator | NK-SCI | REQUIRED AFTER EXISTING DEPENDENCIES | 008, 009 | 01 | CRYPTOGRAPHIC_INTELLIGENCE accepted | Not started: primary sources unreachable, so verification dates cannot be produced honestly |
| WP-L8 | Archival-integrity and migration research | NK-PRESERVE | LONG-TERM RESEARCH (signed manifests and renewal: AUTHORIZATION REQUIRED) | 001, 006, 007 | 03 | Agent 03 contract, owner | Not started |
| WP-L9 | Rebuild result from a second environment (script and CI job are PR #16's) | NK-SUSTAIN | REQUIRED AFTER EXISTING DEPENDENCIES | 021 | 01 | none (PR #16, which holds the script and the CI job, merged on 2026-12-10); a local run needs nothing further | Not started; no parallel script is written |
| WP-L10 | Maintainer handbook, retirement procedure | NK-SUSTAIN | REQUIRED AFTER EXISTING DEPENDENCIES | 021, 023 | 01 | none | Not started; its dependency (PR #16) is satisfied and it starts from `docs/process/` |
| WP-L11 | Usability protocol and human study | NK-HUMAN | AUTHORIZATION REQUIRED | 018 | owner | Participants, privacy | Not started; nothing simulated and called a study |
| WP-L12 | English and Spanish glossary and translations | NK-HUMAN | DEFERRED | 020 | 01 | none | Not started |
| WP-L13 | External publication, accounts, upstream contact, independent review | NK-SCI | AUTHORIZATION REQUIRED | 026, 029 | owner | Owner only | Not started |
| WP-L14 | Further formal methods (Kani, Lean, automata, concurrency) | NK-ASSURE | LONG-TERM RESEARCH | 012 | 03 | PR #17 merged (PR #16 merged on 2026-12-10) | Not started; covered by those PRs |

### 7.1 Work-package records (directive Part 27)

Fields not listed for a package do not apply. "Maintenance burden" is an estimate by the author, not a measurement.

**WP-L2: evidence-reference validator and assurance cases.**

| Field | Value |
|---|---|
| Defensive problem | Security claims decay silently when the tests or documents they cite change. |
| Beneficiaries | Maintainers, reviewers and external researchers who must decide what a claim rests on. |
| Existing | Claim types and required evidence in SECURITY_CLAIMS.md section 3; no cases; no checker. |
| Missing | A structured claim, argument, evidence, assumption, limitation and review record, and a tool that detects stale references. |
| Architecture | Cases are TOML files (`docs/assurance/cases/AC-NNN-*.toml`) read by one standard-library Python script. No database, no service. |
| Foundations | Goal-structured argument (claim, argument, context, evidence, assumptions, limitations); evidence kinds follow SECURITY_CLAIMS section 3. |
| Standards | Goal Structuring Notation (community standard) as the model. The file format is NoKitty's own, defined by the validator. |
| Dependencies | Python 3.11 or later (`tomllib`). No third-party package. |
| Paths | `tools/check_evidence.py`, `tools/check_rule_controls.py`, `tools/tests/`, `docs/assurance/`, `scripts/check-evidence.sh` |
| Privacy, security | Reads repository files only; rejects absolute paths and paths that escape the repository. |
| Computation | Milliseconds. |
| Verification | 36 validator unit tests and 5 harness tests; each of the validator's 49 rules removed in turn must fail a test (`tools/check_rule_controls.py`); run on the repository; stale-evidence negative control on a temporary copy. |
| Negative tests | Missing file, renamed test, changed pin, status overclaim, AI reviewer, missing limitations, ledger mismatch (each is a unit test). |
| Maintenance | One script and one directory of case files. |
| Cost | None. |
| Acceptance | Validator passes on the tree; each negative control fails with the expected message; every case lists limitations and an outstanding review. |
| What it cannot show | That evidence is true or sufficient. That needs re-running the cited commands and human review. |

**WP-L3: sovereignty and offline verification.**

| Field | Value |
|---|---|
| Defensive problem | "No network, no telemetry, no hidden state" was asserted and graph-checked but never observed at run time. |
| Beneficiaries | Users who need local-only operation (the premise of NK-ARCH-010 and of the assessment command's privacy design). |
| Existing | H-5 graph checks; `release_features.rs`; ASSESSMENT_PRIVACY.md. |
| Missing | Observation of what the binary does; coverage of every workspace crate; verification that detectors work. |
| Architecture | Two layers. Static: lock-universe pin, source scanners, FFI symbol allow-list, `unsafe` confinement, binary import and link inspection. Runtime: `strace` traces of network, program-launch and file calls, an empty network namespace, an empty home directory, a cold `--offline` build. Every detector has positive controls and a mutation campaign. |
| Standards | None (engineering verification). |
| Dependencies | `strace`, `readelf`, `nm`; `unshare` (optionally via `sudo -n`). A phase that cannot run is reported as skipped and exits 77; it is never counted as passed. |
| Paths | `crates/nokitty-cli/tests/sovereignty.rs`, `plain_output.rs`, `scripts/verify-offline.sh`, `scripts/mutation-sovereignty.sh`, `docs/security/DIGITAL_SOVEREIGNTY.md`, `crates/nokitty-assess/src/report.rs` |
| Privacy | Runs against synthetic fixtures and placeholder key files only. |
| Verification | See ACCEPTANCE.md and the evidence record named there. |
| Negative tests | Sixteen mutants (M1 to M16); each is expected to be caught by a stated layer. Three static gaps (M3, M4, M11) are documented, and each is caught at run time. |
| Maintenance | Moderate. The universe pin changes whenever a dependency changes, by design. |
| Cost | None. |
| Limits | Linux x86-64 only; exercised paths only; trusted environment (loader variables, `OPENSSL_CONF`); an adversary that detects the observer is out of scope; textual scanners miss aliased imports. |

**WP-L4: recovery-reliability model.**

| Field | Value |
|---|---|
| Research question | For a recovery arrangement with shared dependencies, what is the exact probability that authorized recovery is unavailable, and which minimal sets of failures cause it? |
| Beneficiaries | Individuals and small organizations planning recovery readiness. |
| Existing | Quorum rule NK-REC-001 and NK-INV-012; reference-model state machines. |
| Missing | Probability and cut-set analysis with common-cause failures. |
| Architecture | Standalone research crate `research/recovery-model/` (RC-3), no dependencies, exact rational arithmetic, minimal-cut-set enumeration, beta-factor common-cause model, k-of-n gates, an exhaustive oracle. |
| Standards | Fault-tree analysis (IEC 61025) and the beta-factor model are cited as background; the exact text of the standard was not read, so the record says so. |
| Paths | `research/recovery-model/` |
| Security | Advisory and read-only. It performs no cryptographic operation and recovers nothing. |
| Negative results | Recorded in the research README, including the cases where the model refuses input. |
| Verification | The model equals the exhaustive oracle on 3000 generated trees of 2 to 9 events (cut sets on all 3000, probabilities and importances on 2934); clean-clone reproduction recorded under `docs/development/evidence/`. |
| Cost | None. |
| Limits | Independent-failure and beta-factor assumptions are stated; probabilities are inputs, not measurements. |

## 8. Authorization boundaries (directive Part 35-E)

| Boundary | Source | Consequence for NK-LONG |
|---|---|---|
| New cryptographic algorithms, protocols, parameters, key or envelope formats, trust anchors | `CLAUDE.md` Boundaries; AGENT_COORDINATION authority matrix; NK-PRO-001 to 015 name Agent 03 as decision owner | Nothing here defines any. Signed manifests, signature renewal, timestamping, signed knowledge updates and encrypted archival formats stay unimplemented until an Agent 03 contract is approved. |
| Provider and native integration | Agent 02 authority | WP-L6 waits for Agent 02. |
| Workflow edits | AGENT_COORDINATION: CI changes by pull request reviewed by Agent 01; permission or trigger changes need the owner | No workflow is edited. The existing CI already runs `cargo test --workspace --locked` (so the new Rust tests), `scripts/check-docs.sh` (the new documents) and `scripts/ci-provider-openssl.sh`, whose mandatory-test gate reads `scripts/mandatory-tests.txt`; this change adds one line to that list (`provider_dependent_commands_are_plain_text`), so CI will then require that test. The new shell and Python checks (`scripts/verify-offline.sh`, `scripts/check-evidence.sh`, the recovery-model reproduction) run in no workflow; wiring them is an owner-approved follow-up (open question Q-5). Observed at the pushed head `f5e6941` (2026-12-09, against the base `83b8526`, which had three workflows): the three workflows ran on both events and all 16 check runs succeeded; `cargo test --workspace --locked` printed 33 `test result` lines with 234 passed, 0 failed and 62 ignored in total, the ignored test `provider_dependent_commands_are_plain_text` ran and passed in both native-provider jobs, and `scripts/check-mandatory-tests.sh` reported that every mandatory test ran. No `VERIFIED_CI` status follows, because no workflow runs the checks that verify the `VERIFIED_LOCAL` rows. Record, with the run and job identifiers and the skipped steps: [ci-observation-f5e6941.txt](../development/evidence/ci-observation-f5e6941.txt). `main` now has eight workflows (`assurance.yml`, `cflite_batch.yml`, `cflite_pr.yml`, `ci.yml`, `codeql.yml`, `release.yml`, `scorecard.yml`, `supply-chain.yml`; PR #16 deleted `crypto-provider.yml`), so a run of this branch now executes a larger suite than the one observed; that result is not recorded in this annex. |
| Repository settings, branch protection, secrets | `CLAUDE.md` | Untouched. |
| External publication, accounts, Zenodo, DOI, upstream contact, institutional claims | Directive Parts 5, 22 and 23; owner authority | Nothing published. `CITATION.cff` is a file in the repository only. |
| Governance documents (AI contribution policy, ADR-0301) | `docs/decisions/README.md`: an agent does not accept its own ADR | Both are **Proposed**. |
| Human usability study | Directive Part 16 | Needs authorized voluntary participants. Not started. |
| Independent review | NK-DEF-029; SECURITY_CLAIMS section 4 item 4 | Outstanding. No review is claimed anywhere. |
| Merging, tags, releases | Owner | None performed. |
| Open PRs #17 and #20; merged PRs #16 and #19 | Owner | #17 and #20 are not merged, not edited, not commented on by this change. PR #19 was merged into the branch of PR #16 on 2026-12-10 at 20:14:36 UTC and PR #16 into `main` at 20:41:17 UTC (GitHub API `merged: true`); neither merge is an action of this change. The one merge that this change performs is of `main` into its own branch (commit `44cb394`). Measured overlap: section 2.1. The merge order of the remaining pull requests is question Q-4. |

## 9. Rejected proposals

| Proposal | Why rejected | Evidence |
|---|---|---|
| One repository or crate per discipline | ADR-0108 fixes the crate architecture; directive Part 26 itself says the disciplines are labels | ADR-0108; `docs/decisions/README.md` |
| New database or service for the knowledge base | Violates NK-ARCH-010 and the zero-cost target; a few hundred records fit in version-controlled text | Directive Part 8 ("avoid unnecessary databases") |
| A graphical interface | No backend contract justifies it; DEFENSIVE_PLAN already rejects it | DEFENSIVE_PLAN section 2 |
| Distributed trust, replication or timestamping network | Needs a protocol (Agent 03) and network infrastructure, which NK-ARCH-010 excludes for v0.1 | NK-ARCH-010 (`specifications/ARCHITECTURE_REQUIREMENTS.md`); RELEASE_V0_1.md section 2 defers network services in general |
| A commercial assurance-case platform | Adds cost and a vendor; a validated text format is enough | Directive Part 12 |
| Describing the AI analysis as peer review | [AI_CONTRIBUTION_POLICY.md](../security/AI_CONTRIBUTION_POLICY.md) section 2: review by an AI agent never qualifies as independent review; SECURITY_CLAIMS.md section 4 item 4 forbids "reviewed" without a named reviewer, date and scope | AI_CONTRIBUTION_POLICY.md; SECURITY_CLAIMS.md |
| Automatic translation of cryptographic terms | Risks changing security-critical meaning | Directive Part 15 |
| A numeric "quantum readiness score" | No defensible method | DEFENSIVE_PLAN section 2 |
| A second backlog or a restart of the programme | Directive Part 3 | This annex |

## 10. Open owner questions

"PR #20 item" names the related decision or owner action in `docs/development/MATURITY_FRAMEWORK.md` on open PR #20. Nothing here changes that document.

| ID | Question | Why it matters | PR #20 item |
|---|---|---|---|
| Q-1 | NK-AMATH is defined by PR #19 and has been on `main` since PR #16 merged (2026-12-10). Where should the recovery-model record (WP-L4, `research/recovery-model/`) live now? Options: section 10.1. | NK-LONG-016 and NK-AMATH-009 overlap in subject, not in code. | OA-09 (review of NK-AMATH-015) |
| Q-2 | Where is the text of GOAL 1? Its H-numbering differs from the Agent 03 contract. | Item-by-item reconciliation needs it. | none |
| Q-3 | Which hosts may the build environment reach to read primary standards? On 2026-12-09 the egress proxy answered `CONNECT` with HTTP 403 for `csrc.nist.gov`, `datatracker.ietf.org`, `www.rfc-editor.org`, `docs.openssl.org`, `openssl-library.org`, `eprint.iacr.org`, `arxiv.org` and `zenodo.org`, and opened the tunnel to `api.github.com` (probe and output: [egress-probe.txt](../development/evidence/egress-probe.txt)). Blocker B-3 in `PROJECT_STATUS.md` records the same failure for the OpenSSL release-support policy pages, and B-9 records that `doc.rust-lang.org` and `eel.is` did not resolve. | NK-LONG-002, 008 and 009 cannot be verified against primary sources otherwise. Every standard cited in this change is cited from the author's recollection and is marked unverified. | OA-10, OA-15 |
| Q-4 | In which order do PR #17, PR #20 and this change merge? (PR #16 was merged first, on 2026-12-10, by the repository owner's account, which settled the rest of the question as first asked; the two-crate `nokitty-kani` conflict no longer arises.) Options: section 10.2. | This change conflicts with `main` and with #20 in nothing and with #17 in one appended row of `docs/decisions/README.md`; #17 and #20 conflict with nothing (section 2.1). The semantic overlap with this change is the dependency pin. | OA-08, D-1 (D-1 predates the merge of PR #16) |
| Q-5 | May `scripts/verify-offline.sh` and `scripts/check-evidence.sh` be added to CI, and the research crate built there? | Workflow changes need the owner. Local verification is the only evidence until then. | OA-13 |
| Q-6 | Accept, change or reject ADR-0301, the AI contribution policy and the `CITATION.cff` authorship. | Governance is the owner's. | none |
| Q-7 | Who performs independent review, and of which scope? | NK-LONG-029 and M-2. | OA-09 |
| Q-8 | Should `nokitty assess` also escape zero-width characters and double the backslash, as an earlier revision of this branch did? Options: section 10.3. | PR #20's writer closes the terminal-control class (F-013) but leaves two display ambiguities (section 2.2 row 1). | none (F-013 is closed there) |

An existing owner blocker that this change touches is not repeated as a question: **B-1** in `PROJECT_STATUS.md` (change the default branch to `main`; the steps and the API call are given there). Observed on 2026-12-10 through the GitHub REST API: `default_branch` is `claude/dreamy-cerf-22mhbs`; `main` is 44 commits ahead of it (7 before PR #16 merged; observed again at 21:20 UTC) and it is 0 commits ahead of `main` (`compare/claude/dreamy-cerf-22mhbs...main`: `ahead_by` 44, `behind_by` 0); that branch is not protected; the open Dependabot pull request #1 has it as its base, where `PROJECT_STATUS.md` records the base as `main` on 2026-12-04. This change adds `CITATION.cff`. As far as the author recalls, GitHub's repository-level citation display and the running of scheduled workflows follow the default branch; that is **not verified here** (`docs.github.com` was refused by the egress proxy with HTTP 403 on 2026-12-10; see Q-3). `PROJECT_STATUS.md` on `main` lists the consequences of B-1 for the workflows of PR #16. The decision is the owner's; this change does not touch repository settings. No option block is given because B-1 already carries the steps.

Each option block gives the logic and the proof that can be re-run. The recommendation is mine; the decision is the owner's. Nothing below has been decided.

### 10.1 Q-1: where the recovery-model record lives

| Option | Action | Logic | Proof | Cost or risk |
|---|---|---|---|---|
| 1 | Keep `research/recovery-model/` standalone, as now | Nothing in PR #19's area is touched. The engine is generic (any fault tree, `atleast` gates, beta-factor common cause, exhaustive oracle); PR #19 describes `reliability.rs` as the minimal cut sets of the production k-of-n `authorize` | The crate's lock holds one package, itself; it imports nothing from the workspace; no textual overlap with PR #19; scenario `shared-registrar-quorum` reproduces PR #19's reported case (P = 5004876047/500000000000, one cut set of order 1, ten of order 3) | Two reliability code bases; the overlap is documented, not enforced |
| 2 | Move it under `verification/` beside `nokitty-amath` and cite it as supporting evidence for NK-AMATH-009 | One verification area and one index | Possible now: `verification/nokitty-amath/` has been on `main` since PR #16 merged; needs Agent 03's agreement on the evidence list | Touches the NK-AMATH lane; one more workspace-excluded crate with its own lock |
| 3 | Keep only the scenario inside PR #19's lane as a cross-check and drop the engine | Least code to maintain | The engine's value is the exhaustive oracle, the independent Python re-implementation and the refusal tests, all of which would go | Loses coverage of non-k-of-n structures (copies, decoders, sites: scenario `archive-with-shared-site`) |
| 4 | Retire WP-L4 now that PR #16 (with PR #19) is on `main` and point NK-LONG-016 at NK-AMATH-009 | No duplication | NK-LONG-016 is `IN_PROGRESS` on this record (shared dependencies and a threshold quorum are verified, other recovery constraints are not); changing that is a ledger decision. NK-AMATH-009 is `VERIFIED_LOCAL` on `main` (`ACCEPTANCE.md` at `1cc83b5`) for k-of-n only | Archive-style models lose their only evidence |

Recommendation: option 1 for now. PR #16 has merged, so option 2 is possible; the owner decides with Agent 03 whether the move is wanted. There is no release dependency.

### 10.2 Q-4: merge order

Measured facts that bound the choice (section 2.1; heads `main` `1cc83b5`, #17 `0b7fcaf`, #20 `1fd6c52`, this change `dd95532`): this change conflicts with `main` in nothing (`main` is its ancestor) and with #20 in nothing, and with #17 in one appended row of `docs/decisions/README.md`; #17 and #20 conflict with each other and with `main` in nothing; the three trials that exist all pass (this change with #20: 454 passed, `verify.sh` exit 0; with #17: 433 passed, `verify.sh` exit 0; with both: 468 passed, `verify.sh` exit 0) and the dependency pin passes in all of them, so neither head adds a package to the root `Cargo.lock`. The orders recommended earlier ("#20, #16, #19, #17, then this change" on 2026-12-09, then "#20, #16, #17, then this change") were overtaken: PR #16 merged first, and the heads of #17 and #20 then merged `main`, which removed the `nokitty-kani` add/add conflict and the conflicts of #16 with #20 and with #17. Four orders remain.

| Option | Order | Logic | Proof | Cost or risk |
|---|---|---|---|---|
| 1 | This change, then #20, then #17 | The only head that merges into `main` today with no conflict at all, and it was tested on the tree that contains PR #16. The pin then guards the two later lanes: a package that either adds to the root `Cargo.lock` fails a test until it has been reviewed. The one resolution (an appended row in `docs/decisions/README.md`) falls to #17, the lane that merges last | Merge-tree matrix (record section 1); `cargo test` and `verify.sh` on this change at `dd95532` (record sections 3 to 8); trials 9.1 (this change with #20), 9.2 (with #17, one hunk kept on both sides) and 9.3 (with both) | #20 and #17 each merge a `main` that has changed under them; their heads moved several times on 2026-12-10, so each trial result holds for its heads only. This annex does not record the result of the expanded CI that PR #16 added on this change |
| 2 | #20, then this change, then #17 | #20 carries the same `report.rs` byte for byte and edits `CHANGELOG.md`, which this change leaves alone; merging #20 first removes the CHANGELOG suggestion of section 5. The same single README resolution falls to #17 | Merge-tree: #20 and `main` conflict in nothing; trial 9.1 shows this change merged with #20 passes (454 passed, `verify.sh` exit 0) | This change merges a `main` that has changed under it once more, and the pin guards #17 only |
| 3 | #17, then #20, then this change | Both other lanes land first, so neither is rebased against this change | Merge-tree: #17 with `main` and with #20 in nothing; trial 9.3 | This change absorbs the README conflict with a fresh sync and a further CI cycle, and the pin guards neither lane |
| 4 | One integration branch holding all three, reviewed and merged once | One review unit and one verification run | Trial 9.3: this change with #20 and #17 passes (468 passed, `verify.sh` exit 0), with one hunk resolved | The largest review. Nothing conflicts but one appended index row, so it adds a review unit without removing a conflict |

Recommendation: option 1, because this change then needs no resolution and no further synchronisation, and the dependency pin is in place before the two lanes that could still add packages. If the owner would rather not have this change land first, option 3 costs it one further synchronisation (one conflict hunk) and one more CI cycle. Whatever the order, re-run the combination trial at the merge heads (section 11): the heads of #17 and #20 moved several times while this change was written.

### 10.3 Q-8: zero-width characters and backslash in assessment output

| Option | Action | Logic | Proof | Cost or risk |
|---|---|---|---|---|
| 1 | Accept PR #20's writer as it is and keep the stated residue | It closes the exploitable class (control, DEL, C1, bidirectional-format characters become escapes). The residue is ambiguity, not injection | `plain_output.rs` passes on it; the residue is stated in `docs/security/DIGITAL_SOVEREIGNTY.md` section 3 | A name with a zero-width character renders like the same name without it; a name that contains the text `\u{1b}` renders like one that contains ESC |
| 2 | Also write zero-width and other invisible format characters as escapes | Two different names can no longer look identical | Implemented at commit `abda17d` in this branch's history, with probes | Changes PR #20's file, so PR #20's owner must take it |
| 3 | Option 2 and double the backslash, so that the text escaping is injective | A report is then unambiguous | Same commit | Every path containing a backslash changes in the text report (the JSON writer already escapes it at the JSON level) |
| 4 | Refuse to report a name that contains an unsafe character | Strictest: no report line ever contains one | none run | An assessor loses sight of exactly the hostile names a defensive tool should show; a breaking change to NK-DEF-006 behaviour |

Recommendation: option 1 now, option 3 as a follow-up in PR #20's lane if the owner wants an injective report. Option 4 is not recommended.

## 11. Maintaining this annex

1. Add or change a requirement in `REQUIREMENTS.md`, `ACCEPTANCE.md` and the section 6 matrix together. `python3 -B -I tools/check_evidence.py` fails when the identifiers, the vocabularies or the acceptance condition text disagree.
2. Change a status only in ACCEPTANCE.md and only with a recorded command, its result and an existing evidence file under `docs/development/evidence/`.
3. A cited test, path or pinned file that changes makes the validator fail. Fix the reference or the claim; do not edit the checker to pass.
4. Do not add a requirement that is not in the directive, and do not rewrite the directive's wording.
5. Heads of open pull requests move. Re-run the measurements of section 2.1 (`git merge-tree`, then the trial scripts recorded in the evidence files) before a merge decision, and correct this annex if they differ.
