# NK-LONG: longevity programme, consolidated roadmap and traceability annex

| Field | Value |
|---|---|
| Status | **PROPOSED** (pending owner acceptance). Not an approved contract. |
| Date | 2026-12-09; sections 2, 2.1, 5, 8 and 10 refreshed 2026-12-10 after PR #19 merged into the branch of PR #16 |
| Basis | `main` at `83b8526` (PR #18 merged) plus this branch |
| Open pull requests examined | Draft PRs #16 (`ffae96a`), #17 (`b1175ea`) and #20 (`09d6db6`); heads resolved 2026-12-10 20:19 UTC (merge matrix 20:15 UTC). PR #19 was merged into the branch of #16 on 2026-12-10 at 20:14:36 UTC (merge commit `ffae96a`): it is part of #16 now, and it is not on `main`. At the first measurement (2026-12-09 09:35 UTC) the heads were #16 `2f6074f`, #17 `b1175ea`, #19 `5350ec1` (stacked on `2fda26f`, an earlier head of #16) and #20 `09d6db6`; the head of #16 has moved since (it was `d1d453c`, the first parent of the merge commit, before PR #19 was merged, and is `ffae96a` now). Measured overlap: section 2.1. |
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
| NK-MATH-001 to 020 | Open draft PR #17 (`claude/ecstatic-hamilton-m7veap`, head `b1175ea`) | **Not on `main`.** 58 files (56 added, 2 modified: `.gitignore`, `ACCEPTANCE.md`): the standalone crates `reference-models/nokitty-mathref` and `verification/nokitty-kani` (each with its own lock file), Lean sources under `formal/lean`, two `nokitty-core` integration tests, five documents under `docs/assurance/`, two scripts and the workflow `math-assurance.yml`. | Not edited, not linked (files do not exist on `main`). Measured (section 2.1): no textual conflict with this branch. It does conflict with PR #16, whose newest head also adds `verification/nokitty-kani/` (section 2.1). `NK-LONG-012` integrates after PR #17 merges; no parallel infrastructure is built. |
| NK-AMATH-001 to 020 | PR #19 (`claude/gracious-johnson-ob2jel`, head `c180257`), **merged on 2026-12-10 at 20:14:36 UTC into the branch of PR #16** (`claude/affectionate-volta-5lnhi1`; merge commit `ffae96a`; GitHub API `merged: true`, base the branch of PR #16, not `main`). It holds `REQUIREMENTS.md`, `ACCEPTANCE.md` record, `docs/assurance/ADVANCED_MATH_ASSURANCE.md`, crate `verification/nokitty-amath`. First defining commit `736e7d5` (2026-12-09 07:11:57 UTC). | **Not on `main`; it reaches `main` only with PR #16.** Its own changes are 30 files (20 added, 10 modified; GitHub API at head `c180257`: +5575/-1). On the head of PR #16 (`ACCEPTANCE.md` at `ffae96a`) the 20 NK-AMATH rows are: 9 `VERIFIED_LOCAL`, 1 `IMPLEMENTED`, 7 `IN_PROGRESS`, 3 `NOT_STARTED`, none `VERIFIED_CI` (the same counts as at the earlier head `5350ec1`). | Not edited. Earlier revisions of this annex (to `9eb4532`) recorded NK-AMATH as defined nowhere; that statement is withdrawn. Overlapping requirements are mapped in section 2.1. The recovery-model record (WP-L4) does not duplicate NK-AMATH-009: PR #19 analyses the production k-of-n `authorize`, WP-L4 is a generic fault-tree engine with an exhaustive oracle. The scenario `shared-registrar-quorum` restates the case PR #19 reports and recomputes its figure with a second program (an agreement check, not independent review). Two statements written on 2026-12-09 still call PR #19 "open": `research/recovery-model/README.md` (ownership note) and a comment in `research/recovery-model/scenarios/shared-registrar-quorum.txt`. They are not edited, because that directory is held unchanged since `d0bca5f`, the revision of its reproduction record (change-set check 6, `docs/development/evidence/longevity-change-set-checks.txt`); read them with this row. |
| Assurance programme (fuzzing, sanitizers, API gate, ACVP subset); release, signing and supply-chain workflows | Open draft PR #16 (`claude/affectionate-volta-5lnhi1`, head `ffae96a`; `2f6074f` at the first measurement) | **Not on `main`; its head moves** (`2f6074f` on 2026-12-09, `ffae96a` on 2026-12-10, which contains PR #19). 168 files (111 added, 52 modified, 3 renamed, 2 deleted; +15270/-645; from `git diff --name-status -M origin/main...<head>` and `--shortstat`, full list in [trial-merges-open-prs-20261210.txt](../development/evidence/trial-merges-open-prs-20261210.txt)). That includes PR #19's changes (30 files of its own, among them `verification/nokitty-amath` and `docs/assurance/ADVANCED_MATH_ASSURANCE.md`). The description of the other files that follows was read at `2f6074f` and has not been re-derived for `ffae96a`. Adds `release.yml` (Sigstore keyless signing, SLSA build provenance, `dry_run` defaulting to true), `scorecard.yml`, `codeql.yml`, ClusterFuzzLite and `assurance.yml` workflows, `scripts/check-reproducible.sh` (two release builds at different paths, compared by SHA-256), `scripts/check-public-api.sh` with the `api/` snapshots, ASan, TSan, mutation and Kani scripts, the `fuzz/` crate, `verification/nokitty-bench`, `verification/nokitty-properties`, `verification/nokitty-kani` and `reference-models/nokitty-refmodel`. It also moves three documents (`AGENT_COORDINATION.md`, `AGENT_03_REVIEW.md`, `SONNET_HANDOFF.md`) to `docs/process/`, deletes `.github/workflows/crypto-provider.yml` and `scripts/build-openssl.sh`, and edits `ACCEPTANCE.md`, `ROADMAP.md`, `CHANGELOG.md`, `Cargo.toml`, `Cargo.lock`, `deny.toml`, workflows, `CLAUDE.md`, `AGENTS.md` and `README.md`. | Not edited. This branch builds none of the release, signing, Scorecard or reproducible-build machinery (WP-L9 and the service table in section 4 say so). This branch links to none of the moved or deleted files (the documentation check on a merged tree found two links to a moved file; fixed, section 2.2). Fuzzing evidence for decoder safety stays outstanding in assurance case AC-006. Textual overlap and trial results: section 2.1. |
| Maturity framework and CLI and assessment corrections | Open draft PR #20 (`claude/lucid-cray-kcdz6x`, head `09d6db6`, 31 files): `docs/development/MATURITY_FRAMEWORK.md` (PROPOSED; findings F-001 to F-022, decisions D-1 to D-5, owner actions OA-01 to OA-15) and corrections in `nokitty-cli`, `nokitty-core/src/keyfile.rs`, `nokitty-assess`. | **Not on `main`.** | Not edited. Its F-013 (terminal-escape injection through names in `nokitty assess` reports) is a defect this branch found and fixed independently; this branch now carries PR #20's `crates/nokitty-assess/src/report.rs` byte for byte, so the two merge without conflict in either order. Section 2.2 records what differs and why. |
| ADRs | [docs/decisions/README.md](../decisions/README.md) | ADR-0001 to ADR-0006, ADR-0101 to ADR-0111, ADR-0201 accepted | ADR-0301 is added as **Proposed**. |
| Owner instructions and agent assignments | `AGENT_COORDINATION.md` (`docs/governance/` on `main`, `docs/process/` after PR #16; not linked for that reason), `CLAUDE.md`, `AGENTS.md` | In force | Followed. No work is reassigned. See section 8. |

### 2.1 Measured overlap with the open pull requests

Method. Textual conflicts: `git merge-tree --write-tree` of this branch with each head, and of each pair of heads ([trial-merges-open-prs-20261210.txt](../development/evidence/trial-merges-open-prs-20261210.txt)). Compatibility: for each head, and for the combinations that merge mechanically, a scratch clone of this branch merged with the head or heads, then `cargo test --workspace --locked --no-fail-fast -- --include-ignored` with native OpenSSL 3.5.10 and `bash scripts/verify.sh` ([integration-trials-20261210.txt](../development/evidence/integration-trials-20261210.txt)). The measurements of 2026-12-09, made at revision `0c281e3` of this branch and at the heads before PR #19 merged into PR #16, stay in the tree as history ([trial-merges-open-prs.txt](../development/evidence/trial-merges-open-prs.txt), [integration-trials-open-prs.txt](../development/evidence/integration-trials-open-prs.txt), [integration-trial-pr20.txt](../development/evidence/integration-trial-pr20.txt)); the tables below state the current ones. Heads are named by commit id and a result holds for those ids only. A conflict in a combination is resolved by one mechanical rule (keep the lines of both sides, `git merge-file --union`); a conflict without a common ancestor stops the trial. A textually clean merge is not a compatible merge, and a mechanically resolved conflict is not a correct resolution: section 2.2 lists defects of this branch that only a merged tree exposed.

Results for revision `f5e6941` of this branch at the heads resolved on 2026-12-10 (main `83b8526`, #16 `ffae96a`, #17 `b1175ea`, #20 `09d6db6`; every head and every count below is in the records named in the method paragraph, and the four heads were unchanged when the trial record was assembled). No head conflicts textually with this branch: `git merge-tree` reports zero conflicted paths for `main`, for each of the three heads and for the merged PR #19 branch head `c180257`. Merged with one head:

| Head tried | Textual conflict with this branch | Merged tree: `cargo test`, then `verify.sh` | Merge-time action |
|---|---|---|---|
| #20 `09d6db6` | none | exit 0 (331 passed, 0 failed); `verify.sh` exit 0 | none |
| #17 `b1175ea` | none | exit 0 (310 passed, 0 failed); `verify.sh` exit 0 | none |
| #16 `ffae96a` (contains PR #19) | none | exit 101 (417 passed, 2 failed: the dependency pin and the workspace-member control) until the pin is updated with 17 names; then exit 0 (419 passed); `verify.sh` exit 0 | update the pin |

Combinations, merged in the order named. The conflicts listed are conflicts among the heads, resolved by keeping both sides (this branch adds none of them).

| Combination | Conflicts resolved by keeping both sides | Merged tree |
|---|---|---|
| #20, #16 | #16 into #20: `CHANGELOG.md`, `crates/nokitty/src/lib.rs` | exit 101 (452 passed, the same 2 failed) until the pin update with 17 names; then exit 0 (454 passed); `verify.sh` exit 0 |
| #20, #17 | none | exit 0 (345 passed, 0 failed); `verify.sh` exit 0 |
| #20, #16, #17 | #16 into #20 as above. #17 next: `ACCEPTANCE.md`, and an add/add conflict in `verification/nokitty-kani/Cargo.toml` and `verification/nokitty-kani/src/lib.rs` | The trial stops at the add/add conflict: no tests, no `verify.sh` |

At the heads of 2026-12-09 (revision `0c281e3`; PR #16 `2f6074f`, PR #19 `5350ec1` as a separate head) the same kinds of trial gave: #16 alone 368 passed and 2 failed, then 370 passed after a pin update with 16 names; #19 alone 402 and 2 failed, then 404 after 17 names; #20, #16, #19 452 and 2 failed, then 454; #20, #17, #19 451 and 2 failed, then 453; and a stop at the same add/add conflict. They are in the three older records named in the method paragraph.

**The open pull requests conflict with each other, and one conflict cannot be resolved mechanically.** Measured by `git merge-tree` over each pair of heads at 2026-12-10 20:15 UTC: #20 with #16 in `CHANGELOG.md` and `crates/nokitty/src/lib.rs`; #17 with #16 in `ACCEPTANCE.md` and, because the head of #16 also adds the crate `verification/nokitty-kani`, in `verification/nokitty-kani/Cargo.toml` and `verification/nokitty-kani/src/lib.rs` (add/add); #20 with #17 in nothing. The conflicts that the pairs with #19 showed on 2026-12-09 (#16 with #19 in `ACCEPTANCE.md` and `CHANGELOG.md`; #20 with #19 in `CHANGELOG.md`; #17 with #19 in `ACCEPTANCE.md`) no longer arise as separate items: #19 is inside #16, `git merge-tree` of #16 with the head of #19 now reports none, and the conflicts of #20 and of #17 with #16 listed above are the ones that remain. This branch touches none of the paths that conflict except `ACCEPTANCE.md`, where it adds its own rows and conflicts with no head. PR #20's decision D-1 records an earlier measurement ("P with A conflicts only in `CHANGELOG.md`", C with A only in `ACCEPTANCE.md`); it predates the head `2f6074f` of #16. A mechanically resolved combination that compiles and passes its tests shows that nothing breaks in that tree; it does not show that the resolution is the one the lanes want, and the two-crate conflict needs a decision by their authors and the owner (Q-4).

The tables state results from the recorded runs at the revision and heads named in each record. Heads move: re-measure before relying on them (section 11).

**Merge-time action for PR #16, which now contains PR #19: the dependency pin.** `the_resolved_dependency_universe_is_exactly_the_reviewed_set` (`crates/nokitty-cli/tests/sovereignty.rs`) pins the set of package names in the root `Cargo.lock` and fails on any addition or removal. That is its purpose: a package enters the build only after a review. The workspace-member control `every_reviewed_workspace_crate_is_source_scanned` fails for the same reason (the new members `nokitty-properties` and `nokitty-amath` are not yet in the reviewed universe) and passes after the same edit. Merging PR #16 adds 17 names: the workspace members `nokitty-properties` and `nokitty-amath` (the latter from PR #19) and 15 registry packages (`autocfg`, `bitflags`, `cfg-if`, `chacha20`, `core_detect`, `cpufeatures`, `getrandom`, `num-traits`, `proptest`, `r-efi`, `rand`, `rand_core`, `rand_xorshift`, `regex-syntax`, `unarray`); the pin goes from 14 to 31 entries (trials 1 and 2 of [integration-trials-20261210.txt](../development/evidence/integration-trials-20261210.txt)). The pin is not weakened and no conditional entry is added. The action is: run `python3 -B -I tools/review_lock_additions.py` on the merged tree, read its output, then add the names to `REVIEWED_UNIVERSE` and set its length. The trial applies exactly that edit mechanically, and only to names for which the tool printed a review section.

What the review of the 15 registry packages shows (`docs/development/evidence/dependency-review-open-prs.txt`): none depends on a network, telemetry or AI-service package; none uses a socket, name-resolution or connection API; `proptest` names `std::net` types to generate values; `proptest` creates directories and opens files for failure persistence and replay; `getrandom` reads the operating system's random source; `cpufeatures` reads CPU feature registers; `autocfg`, a build-time dependency of `num-traits`, starts `rustc` during the build; `r-efi` (UEFI definitions, including network protocol structures) is a dependency of `getrandom` 0.4.3 only under `cfg(all(target_os = "uefi", getrandom_backend = "efi_rng"))` (its `Cargo.toml`, line 103), so it is locked but not compiled on Linux. The tool is a pattern-based reading aid, not a proof of absence: it does not see macros or generated code. The effective control for the paths that run is `scripts/verify-offline.sh`. At the heads of 2026-12-10 the tool lists the same 17 names, and its `== package` header lines (name, version, source) are identical to those of that record (the `diff` of the two sorted sets of 17 lines is empty on 2026-12-10); its output for the new head is record 1c of [integration-trials-20261210.txt](../development/evidence/integration-trials-20261210.txt). The review therefore stands for the same package versions; it was not repeated by hand.

### 2.2 What this branch changed because of the open pull requests

Each row is a defect or an overlap in this branch's own work, found by reading the open pull requests or by running a merged tree.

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

## 3. Existing capability assessment (directive Part 35-A)

Evidence is a path that exists at `main` 83b8526, the base of this branch, except where a row names a work package of this branch as addressing the gap. "Gap" is what the directive asks for that `main` does not contain.

| Directive part | Exists | Evidence in the tree | Gap |
|---|---|---|---|
| 4 Scientific validation framework | Research rules; two worked research records | [RESEARCH_CHARTER.md](../../research/RESEARCH_CHARTER.md) RC-1 to RC-6; `research/provider-probes/` (README plus `evidence/`); `reference-models/nokitty-refmodel/` | No template carrying the 15 fields of Part 4; no independent reproduction of any record |
| 5 Publication and archival | Nothing | no `CITATION.cff`; no archival configuration | Citation metadata (WP-L5). Any external publication needs the owner (WP-L13). |
| 6 Interoperability laboratory | Partial | `crates/nokitty-cli/tests/interop.rs` (OpenSSL CLI, native); `crates/nokitty-openssl/tests/der_interop.rs`; `crates/nokitty/tests/acvp.rs` with `vectors/*.provenance.toml`; `research/provider-probes/` (OpenSSL and liboqs); [PROVIDER_COMPATIBILITY.md](../development/PROVIDER_COMPATIBILITY.md) | No matrix that records implementation versions per case; no Botan, Bouncy Castle, RustCrypto or libcrux comparison. Agent 02 domain. |
| 7 Information preservation | Models only | `crates/nokitty-core/src/migration.rs`, `recovery.rs`, `key_lifecycle.rs`; [MIGRATION_ENGINE.md](../../specifications/MIGRATION_ENGINE.md); [RECOVERY_ENGINE.md](../../specifications/RECOVERY_ENGINE.md); [ENCRYPTED_DATA_FORMATS.md](../../specifications/ENCRYPTED_DATA_FORMATS.md) (deferred, [RELEASE_V0_1.md](../../specifications/RELEASE_V0_1.md) section 2) | No archival integrity model, no manifest verification, no long-term-confidentiality analysis |
| 8 Cryptographic knowledge base | Compiled registry; prose register | `crates/nokitty-core/src/registry.rs`; [ALGORITHM_REGISTRY.md](../../specifications/ALGORITHM_REGISTRY.md); [STANDARDS_REGISTER.md](../architecture/STANDARDS_REGISTER.md) (with re-verification checklist H-9); [CRYPTOGRAPHIC_INTELLIGENCE.md](../../specifications/CRYPTOGRAPHIC_INTELLIGENCE.md) ("Later") | No machine-readable record with source, revision and verification date. Primary standards hosts are unreachable from the build environment, so verification dates cannot be honestly produced here. |
| 9 Digital sovereignty | Requirement existed; verification was thin | NK-ARCH-010 and H-5 (`scripts/check-no-research.sh`, `crates/nokitty-core/tests/dependency_policy.rs`) | **Addressed by WP-L3** (NK-LONG-010, NK-LONG-011: `VERIFIED_LOCAL`, Linux x86-64, one host): `crates/nokitty-cli/tests/sovereignty.rs`, `scripts/verify-offline.sh`, `scripts/mutation-sovereignty.sh`, [DIGITAL_SOVEREIGNTY.md](../security/DIGITAL_SOVEREIGNTY.md) |
| 10 Advanced computer science | State-machine reference models and differential ports | `reference-models/nokitty-refmodel/`; `crates/nokitty-core/tests/refmodel_port.rs`; [STATE_MODELS.md](../../specifications/STATE_MODELS.md); R-E in the research charter (Kani) | Kani, Lean and property tests exist only on open PR #17. No concurrency work beyond what PR #16 adds. |
| 11 Security architecture modeling | Prose models with some executable constraints | [THREAT_MODEL.md](../../THREAT_MODEL.md); [CRATE_ARCHITECTURE.md](../architecture/CRATE_ARCHITECTURE.md); [FFI_REVIEW.md](../security/FFI_REVIEW.md); [UNSAFE_INVENTORY.md](../security/UNSAFE_INVENTORY.md); `crates/nokitty-cli/tests/release_features.rs` | Trust boundaries for the assessment command are in [ASSESSMENT_PRIVACY.md](../security/ASSESSMENT_PRIVACY.md); no single data-flow model across subsystems |
| 12 Structured assurance cases | Claim and evidence rules, no cases | [SECURITY_CLAIMS.md](../security/SECURITY_CLAIMS.md) sections 3 and 4 | **Addressed for six claims by WP-L2, with review outstanding:** `tools/check_evidence.py`, `docs/assurance/cases/` |
| 13 Disaster-recovery research | Quorum state machine, no reliability mathematics | `crates/nokitty-core/src/recovery.rs`; NK-REC-001 to 004; NK-INV-012 | Fault-tree and common-cause analysis (WP-L4) |
| 14 Usable security | Exit-code contract and plain output are tested | `crates/nokitty-cli/tests/exit_codes.rs`; `plain_output.rs`; [ERROR_CONTRACT.md](../../specifications/ERROR_CONTRACT.md); findings carry explanation and remediation (NK-DEF-005) | No usability evaluation of any kind |
| 15 Accessibility and internationalization | Plain text and JSON, no colour dependence, tested | `crates/nokitty-cli/tests/plain_output.rs`; NK-DEF-020 (`IN_PROGRESS`) | No Spanish; no screen-reader or readability assessment |
| 16 Professional usability validation | Nothing | none | Needs voluntary participants and owner authorization (WP-L11) |
| 17 to 19 Maintainability, handbook, continuity | Contribution and governance documents | [CONTRIBUTING.md](../../CONTRIBUTING.md); [GOVERNANCE.md](../../GOVERNANCE.md); [GETTING_STARTED.md](../development/GETTING_STARTED.md); [TESTING.md](../development/TESTING.md); [SECURITY.md](../../SECURITY.md) | No consolidated maintainer handbook or succession record. Open PR #16 adds `docs/process/README.md`; building a second one now would duplicate it (WP-L10). |
| 20 AI contribution transparency | Rules for agents | [AGENTS.md](../../AGENTS.md); `CLAUDE.md`; `AGENT_COORDINATION.md` (not linked: PR #16 moves it) | No contributor-facing policy (WP-L5) |
| 21 Dependency and technology retirement | Policy gates | `deny.toml`; [SUPPLY_CHAIN.md](../architecture/SUPPLY_CHAIN.md); `.github/dependabot.yml`; `tools/audit_dependency_sources.py` | No written retirement procedure (WP-L10) |
| 22 and 23 Standards contributions and collaboration | One upstream finding handled | [SECURITY_CLAIMS.md](../security/SECURITY_CLAIMS.md) section 6 (F1, fixed upstream before filing) | No collaboration process; any outreach needs the owner (WP-L13) |
| 24 Free infrastructure | Baseline chosen | ADR-0003, ADR-0004; CycloneDX job in `.github/workflows/supply-chain.yml` | Zenodo and Pages not adopted. Scorecard, Sigstore signing, SLSA provenance and a reproducible-build check exist only in open PR #16, not on `main`; section 4 evaluates the rest |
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
specification accepted and primary-source access), maintainer handbook (should follow PR #16), rebuild evidence from a second environment (the script and the CI job are PR #16's; none is built here).

**Unnecessary or harmful as proposed.** Recorded as rejected, with reasons, in section 9.

**Why not adopt more free services.** Free services still add dependencies, privacy exposure and maintenance. Evaluation against the ten points the author read in directive Part 24:

| Resource | Purpose | Cost | Privacy and dependency | Decision |
|---|---|---|---|---|
| `CITATION.cff` | Attribution metadata, read by GitHub | none | none, file in repository | **Adopt** (WP-L5), authors limited to the organization |
| GitHub Discussions, Pages | Community, rendered docs | none | Hosts content with a third party; settings are owner-controlled | Owner decision (WP-L13) |
| Zenodo | DOI and archive | none | Account and upload are external publication | Owner decision (WP-L13) |
| OpenSSF Scorecard | Third-party assessment signals | none | PR #16's `scorecard.yml` uploads SARIF to code scanning and, on the default branch and on a schedule, publishes results to the Scorecard API with an OIDC token (`id-token: write`, `security-events: write`) | **Not built here.** It is PR #16's; merging it is the owner's decision on that pull request (Q-4). This branch makes no claim that its local checks substitute for it. |
| OpenSSF Best Practices badge | Self-attested practice checklist | none | Needs an external account and the maintainers' attestation (the author's recollection; the programme's terms were not fetched) | Owner decision (WP-L13); not started |
| Sigstore signing, SLSA build provenance | Signed release artifacts, build provenance | none | PR #16's `release.yml` runs `cosign sign-blob` with keyless signing and `actions/attest-build-provenance`; it builds and signs on a `v*` tag or on a manual dispatch with `dry_run` true, and creates only a draft release, on a tag push or a dispatch with `dry_run` false | **Not built here.** In PR #16; a tag, a non-dry run and the publication of a release are the owner's actions (`GOVERNANCE.md`). |
| Reproducible Builds | Rebuild evidence | none | PR #16's `scripts/check-reproducible.sh` builds `nokitty-cli` twice at different paths and compares SHA-256 digests; its `Supply chain` workflow runs it | **Not built here.** WP-L9 is limited to what PR #16 does not provide: a second, independent environment's result. |
| SPDX | SBOM format | none | A format, not a service | Defer; the CycloneDX SBOM job in `.github/workflows/supply-chain.yml` exists |
| OSV | Advisory database | none | `cargo-deny` already consumes RustSec advisories | Reject as duplicate |

## 5. Consolidated roadmap (directive Part 35-C)

The directive's phases A to G are overlaid on the existing milestones. Existing milestones M0 to M8 ([ROADMAP.md](../../ROADMAP.md)) are unchanged;
a pointer from `ROADMAP.md` to this annex is **deferred** because open PR #16 edits that file (adding it now would create a merge conflict).
One suggested line for the owner at merge time: "NK-LONG programme: see docs/roadmap/NK-LONG_TRACEABILITY.md".
`CHANGELOG.md` is not edited either, although CONTRIBUTING.md asks for an entry for every user-visible change: open PR #16 rewrites `[Unreleased]` and open PR #20 inserts there the entry for the same `nokitty assess` output fix (this branch carries PR #20's `report.rs`). If this change merges before PR #20, the owner adds one line under "Fixed": "`nokitty assess` text and JSON reports write control, bidirectional-formatting, DEL and C1 characters in file names and PEM labels as escapes."
`PROJECT_STATUS.md` is not edited either, for the same reason: open PR #16 edits it. Suggested wording for the owner at merge time, for three places in that file (the file's own section names; nothing here has been applied):

1. "Pending requirements": "NK-LONG-001 to 030 (longevity programme) are registered. Per-requirement status is in ACCEPTANCE.md; classification, work packages and owner questions are in docs/roadmap/NK-LONG_TRACEABILITY.md. None is a v0.1 release criterion."
2. "Known blockers", at B-3: "B-3 also prevents checking the standards cited by NK-LONG-002, 008 and 009 against primary sources (annex section 10, Q-3)."
3. "Next integration dependencies": "Merge order of the open pull requests 16, 17, 20 and 21 (annex section 10.2, Q-4)." The default-branch item, owner action B-1 in that file, also bears on `CITATION.cff` (annex section 10, note on B-1; the GitHub behaviour is from recollection and unverified).

| Phase | Anchor in existing plans | Content | Work packages | State in this change |
|---|---|---|---|---|
| A Existing project completion | v0.1 gate (RELEASE_V0_1.md section 5); owner blockers B-1 to B-7 (PROJECT_STATUS.md); PRs #16 (which now contains #19), #17 and #20 awaiting owner review (section 2.1) | Complete S1 to S17; resolve overlaps | none of this annex's | Out of scope by design; preserved (`NK-LONG-028`) |
| B Scientific and security credibility | NK-VERIFY-020, NK-DEF-024, SECURITY_CLAIMS section 3 | Reproducibility, citation integrity, assurance cases, evidence traceability, interoperability | WP-L2, WP-L4, WP-L6 | WP-L2 and WP-L4 done; WP-L6 waits for Agent 02 |
| C Practical defensive benefit | NK-DEF-004 to 012, NK-ARCH-010 | Read-only assessment hardening, sovereignty checks, knowledge model | WP-L3, WP-L7 | WP-L3 done; WP-L7 waits for the intelligence specification |
| D Information preservation | NK-PRO-012, NK-PRO-013, NK-REC, NK-MIG | Archival models, recovery dependency models | WP-L4, WP-L8 | WP-L4 done (model only); WP-L8 research |
| E Maintainability and continuity | NK-FND-009, NK-FND-012 | Handbook, retirement procedure, AI-contribution policy, reproducible builds | WP-L5, WP-L9, WP-L10 | WP-L5 drafted; others wait for PR #16 (handbook, retirement). WP-L9 adds only a second environment's rebuild result to what PR #16 provides |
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
| NK-LONG-012 | NK-ASSURE | LONG-TERM RESEARCH | NK-DEF-011; NK-DEF-015; research charter R-E | WP-L14 | After PR #16 and PR #17 merge. No parallel infrastructure. |
| NK-LONG-013 | NK-ASSURE | REQUIRED AFTER EXISTING DEPENDENCIES | THREAT_MODEL; STATE_MODELS; NK-ARCH-001 to 014; CRATE_ARCHITECTURE | WP-L2, WP-L3 | Models are Agent 03's; executable constraints added where they exist |
| NK-LONG-014 | NK-ASSURE | REQUIRED NOW | SECURITY_CLAIMS section 3 | WP-L2 | Six cases, validator, negative controls |
| NK-LONG-015 | NK-ASSURE | REQUIRED NOW | NK-DEF-027; NK-VERIFY-020; H-13 | WP-L2 | Stale and missing references fail the local check |
| NK-LONG-016 | NK-PRESERVE | LONG-TERM RESEARCH | NK-REC-001 to 004; NK-INV-012; NK-PRO-013; NK-DEF-014 | WP-L4 | Advisory, read-only. Cryptographic recovery design needs Agent 03. |
| NK-LONG-017 | NK-HUMAN | REQUIRED NOW | NK-DEF-004; NK-DEF-019; ERROR_CONTRACT; NK-INV-018 | WP-L3 | Non-destructive defaults for the commands in scope; no usability study |
| NK-LONG-018 | NK-HUMAN | AUTHORIZATION REQUIRED | NK-DEF-019 | WP-L11 | Human participants need the owner's authorization |
| NK-LONG-019 | NK-HUMAN | REQUIRED NOW | NK-DEF-020 | WP-L3 | Implemented items tested; the rest scoped in [DIGITAL_SOVEREIGNTY.md](../security/DIGITAL_SOVEREIGNTY.md) section 7. No accessibility certification. |
| NK-LONG-020 | NK-HUMAN | DEFERRED | NK-DEF-021 | WP-L12 | After contracts stabilize (DEFENSIVE_PLAN WP-7) |
| NK-LONG-021 | NK-SUSTAIN | REQUIRED AFTER EXISTING DEPENDENCIES | NK-FND-009; NK-FND-012; CONTRIBUTING; GOVERNANCE | WP-L9, WP-L10 | After PR #16 (`docs/process/`) |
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
| WP-L9 | Rebuild result from a second environment (script and CI job are PR #16's) | NK-SUSTAIN | REQUIRED AFTER EXISTING DEPENDENCIES | 021 | 01 | PR #16 merged; a local run needs nothing further | Not started; no parallel script is written |
| WP-L10 | Maintainer handbook, retirement procedure | NK-SUSTAIN | REQUIRED AFTER EXISTING DEPENDENCIES | 021, 023 | 01 | none | Deferred until PR #16 merges |
| WP-L11 | Usability protocol and human study | NK-HUMAN | AUTHORIZATION REQUIRED | 018 | owner | Participants, privacy | Not started; nothing simulated and called a study |
| WP-L12 | English and Spanish glossary and translations | NK-HUMAN | DEFERRED | 020 | 01 | none | Not started |
| WP-L13 | External publication, accounts, upstream contact, independent review | NK-SCI | AUTHORIZATION REQUIRED | 026, 029 | owner | Owner only | Not started |
| WP-L14 | Further formal methods (Kani, Lean, automata, concurrency) | NK-ASSURE | LONG-TERM RESEARCH | 012 | 03 | PR #16 and PR #17 merged | Not started; covered by those PRs |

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
| Workflow edits | AGENT_COORDINATION: CI changes by pull request reviewed by Agent 01; permission or trigger changes need the owner | No workflow is edited. The existing CI already runs `cargo test --workspace --locked` (so the new Rust tests), `scripts/check-docs.sh` (the new documents) and `scripts/ci-provider-openssl.sh`, whose mandatory-test gate reads `scripts/mandatory-tests.txt`; this change adds one line to that list (`provider_dependent_commands_are_plain_text`), so CI will then require that test. The new shell and Python checks (`scripts/verify-offline.sh`, `scripts/check-evidence.sh`, the recovery-model reproduction) run in no workflow; wiring them is an owner-approved follow-up (open question Q-5). Observed at the pushed head `f5e6941` (2026-12-09): the three workflows ran on both events and all 16 check runs succeeded; `cargo test --workspace --locked` printed 33 `test result` lines with 234 passed, 0 failed and 62 ignored in total, the ignored test `provider_dependent_commands_are_plain_text` ran and passed in both native-provider jobs, and `scripts/check-mandatory-tests.sh` reported that every mandatory test ran. No `VERIFIED_CI` status follows, because no workflow runs the checks that verify the `VERIFIED_LOCAL` rows. Record, with the run and job identifiers and the skipped steps: [ci-observation-f5e6941.txt](../development/evidence/ci-observation-f5e6941.txt). |
| Repository settings, branch protection, secrets | `CLAUDE.md` | Untouched. |
| External publication, accounts, Zenodo, DOI, upstream contact, institutional claims | Directive Parts 5, 22 and 23; owner authority | Nothing published. `CITATION.cff` is a file in the repository only. |
| Governance documents (AI contribution policy, ADR-0301) | `docs/decisions/README.md`: an agent does not accept its own ADR | Both are **Proposed**. |
| Human usability study | Directive Part 16 | Needs authorized voluntary participants. Not started. |
| Independent review | NK-DEF-029; SECURITY_CLAIMS section 4 item 4 | Outstanding. No review is claimed anywhere. |
| Merging, tags, releases | Owner | None performed. |
| Open PRs #16, #17 and #20; PR #19 | Owner | Not merged, not edited, not commented on by this change. PR #19 was merged into the branch of PR #16 on 2026-12-10 at 20:14:36 UTC (GitHub API `merged: true`); that merge is not an action of this change. Measured overlap: section 2.1. The merge order is question Q-4. |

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
| Q-1 | NK-AMATH is defined by PR #19, which is merged into the branch of PR #16 and so reaches `main` with PR #16. Where should the recovery-model record (WP-L4, `research/recovery-model/`) live once PR #16 merges? Options: section 10.1. | NK-LONG-016 and NK-AMATH-009 overlap in subject, not in code. | OA-09 (review of NK-AMATH-015) |
| Q-2 | Where is the text of GOAL 1? Its H-numbering differs from the Agent 03 contract. | Item-by-item reconciliation needs it. | none |
| Q-3 | Which hosts may the build environment reach to read primary standards? On 2026-12-09 the egress proxy answered `CONNECT` with HTTP 403 for `csrc.nist.gov`, `datatracker.ietf.org`, `www.rfc-editor.org`, `docs.openssl.org`, `openssl-library.org`, `eprint.iacr.org`, `arxiv.org` and `zenodo.org`, and opened the tunnel to `api.github.com` (probe and output: [egress-probe.txt](../development/evidence/egress-probe.txt)). Blocker B-3 in `PROJECT_STATUS.md` lists two of these. | NK-LONG-002, 008 and 009 cannot be verified against primary sources otherwise. Every standard cited in this change is cited from the author's recollection and is marked unverified. | OA-10, OA-15 |
| Q-4 | In which order do PR #16 (which now contains PR #19), PR #17, PR #20 and this change merge, and who reconciles the two crates that PR #16 and PR #17 both add at `verification/nokitty-kani/`? Options: section 10.2. | This change conflicts with no head. The heads conflict with each other (section 2.1), and the semantic overlap with this change is the dependency pin. | OA-08, D-1 (D-1 predates the head `2f6074f` of PR #16) |
| Q-5 | May `scripts/verify-offline.sh` and `scripts/check-evidence.sh` be added to CI, and the research crate built there? | Workflow changes need the owner. Local verification is the only evidence until then. | OA-13 |
| Q-6 | Accept, change or reject ADR-0301, the AI contribution policy and the `CITATION.cff` authorship. | Governance is the owner's. | none |
| Q-7 | Who performs independent review, and of which scope? | NK-LONG-029 and M-2. | OA-09 |
| Q-8 | Should `nokitty assess` also escape zero-width characters and double the backslash, as an earlier revision of this branch did? Options: section 10.3. | PR #20's writer closes the terminal-control class (F-013) but leaves two display ambiguities (section 2.2 row 1). | none (F-013 is closed there) |

An existing owner blocker that this change touches is not repeated as a question: **B-1** in `PROJECT_STATUS.md` (change the default branch to `main`; the steps and the API call are given there). Observed on 2026-12-10 through the GitHub REST API: `default_branch` is `claude/dreamy-cerf-22mhbs`; `main` is 7 commits ahead of it and it is 0 commits ahead of `main` (`compare/claude/dreamy-cerf-22mhbs...main`: `ahead_by` 7, `behind_by` 0); that branch is not protected; the open Dependabot pull request #1 has it as its base, where `PROJECT_STATUS.md` records the base as `main` on 2026-12-04. This change adds `CITATION.cff`. As far as the author recalls, GitHub's repository-level citation display and the running of scheduled workflows follow the default branch; that is **not verified here** (`docs.github.com` was refused by the egress proxy with HTTP 403 on 2026-12-10; see Q-3). PR #16's own `PROJECT_STATUS.md` lists the consequences of B-1 for its workflows. The decision is the owner's; this change does not touch repository settings. No option block is given because B-1 already carries the steps.

Each option block gives the logic and the proof that can be re-run. The recommendation is mine; the decision is the owner's. Nothing below has been decided.

### 10.1 Q-1: where the recovery-model record lives

| Option | Action | Logic | Proof | Cost or risk |
|---|---|---|---|---|
| 1 | Keep `research/recovery-model/` standalone, as now | Nothing in PR #19's area is touched. The engine is generic (any fault tree, `atleast` gates, beta-factor common cause, exhaustive oracle); PR #19 describes `reliability.rs` as the minimal cut sets of the production k-of-n `authorize` | The crate's lock holds one package, itself; it imports nothing from the workspace; no textual overlap with PR #19; scenario `shared-registrar-quorum` reproduces PR #19's reported case (P = 5004876047/500000000000, one cut set of order 1, ten of order 3) | Two reliability code bases; the overlap is documented, not enforced |
| 2 | Move it under `verification/` beside `nokitty-amath` and cite it as supporting evidence for NK-AMATH-009 | One verification area and one index | Possible only once PR #16, which holds `verification/nokitty-amath/` since PR #19 merged into it, is on `main` (the directory exists nowhere else); needs Agent 03's agreement on the evidence list | Touches the NK-AMATH lane; one more workspace-excluded crate with its own lock |
| 3 | Keep only the scenario inside PR #19's lane as a cross-check and drop the engine | Least code to maintain | The engine's value is the exhaustive oracle, the independent Python re-implementation and the refusal tests, all of which would go | Loses coverage of non-k-of-n structures (copies, decoders, sites: scenario `archive-with-shared-site`) |
| 4 | Retire WP-L4 when PR #16 (with PR #19) merges and point NK-LONG-016 at NK-AMATH-009 | No duplication | NK-LONG-016 is `IN_PROGRESS` on this record (shared dependencies and a threshold quorum are verified, other recovery constraints are not); changing that is a ledger decision. NK-AMATH-009 is `VERIFIED_LOCAL` on the head of PR #16 (`ACCEPTANCE.md` at `ffae96a`) for k-of-n only | Archive-style models lose their only evidence |

Recommendation: option 1 until PR #16 merges, then revisit with Agent 03. There is no release dependency.

### 10.2 Q-4: merge order

Measured facts that bound the choice (section 2.1; heads `ffae96a`, `b1175ea`, `09d6db6`): this change conflicts textually with none of the heads; the heads conflict with each other (#20 with #16 in `CHANGELOG.md` and `crates/nokitty/src/lib.rs`; #17 with #16 in `ACCEPTANCE.md` and in the two files of `verification/nokitty-kani/`); PR #16 and PR #17 both add `verification/nokitty-kani/`, which no mechanical rule resolves; PR #19 has no position of its own any more, because it is inside #16 (its document, `docs/assurance/ADVANCED_MATH_ASSURANCE.md`, OA-1, stated: "PR #16 first (this branch is stacked on it), then this work. PR #17 is independent."); the pin edit is needed once PR #16 merges (17 names). The option numbers changed with the merge of PR #19: the order recommended on 2026-12-09, "#20, #16, #19, #17, then this change", is option 1 below with #19 removed.

| Option | Order | Logic | Proof | Cost or risk |
|---|---|---|---|---|
| 1 | #20, #16, #17, then this change | The order PR #20's D-1 recommends for the lanes (its section 6.2), read without #19, which is inside #16, and with this change last. The lanes need no change for the pin: this change absorbs the 17-name edit once. The one conflict that needs a decision (`nokitty-kani`) falls to #17's lane alone | D-1; trial 2 of [integration-trials-20261210.txt](../development/evidence/integration-trials-20261210.txt) (#20, then #16: exit 0 after the pin edit, 454 passed, `verify.sh` exit 0; conflicts in `CHANGELOG.md` and `crates/nokitty/src/lib.rs` resolved by keeping both sides, which proves that the tree builds and passes, not that the resolution is wanted). The third merge cannot be tried: trial 6 stops at the `nokitty-kani` conflict | #17 meets the `nokitty-kani` and `ACCEPTANCE.md` conflicts immediately after #16, and is rebased onto a tree that has changed under it. The 17 packages enter the build before the pin exists; their review is recorded afterwards, in this change |
| 2 | This change first, then #20, #16, #17 | The pin guards the lanes: the lane of #16 adds the 17 reviewed names in its own pull request | Matrix: zero conflicts with `main`; trial 1 (#16 alone) fails two tests until the edit and passes after it (419 passed) | #16 edits `crates/nokitty-cli/tests/sovereignty.rs` and runs one more verification cycle, and its head moves; the `nokitty-kani` conflict still falls to the lane that merges second |
| 3 | #20, #17, #16, then this change | #17 (58 files, its own lock files, no dependency on the others: "PR #17 is independent" in #19's document) lands first, so it is not rebased against a head that keeps moving | Trial 5 (#20, then #17: exit 0, 345 passed, `verify.sh` exit 0). The merge of #16 onto that tree meets the same `nokitty-kani` conflict (pair #17 with #16 in the matrix; the trial was not run in this order), which therefore falls to #16's lane | #16 is the largest lane and its head moves, and it would carry the reconciliation; the pin edit is still needed once #16 merges |
| 4 | One integration branch holding all four (#20, #16, #17 and this change), reviewed and merged once | One review and one verification run; the two crates called `nokitty-kani` are reconciled once, by hand | None can be run now: the combination of all three heads stops at the add/add conflict (trial 6) | The largest review unit; four hand resolutions (`CHANGELOG.md`, `ACCEPTANCE.md`, `crates/nokitty/src/lib.rs`, `verification/nokitty-kani/`); the head of PR #16 moves, so the branch goes stale |

Recommendation: option 1, because its first two merges are the combination that was actually run, it asks nothing of the lane of #16 beyond what is mechanical, and it leaves the one decision that only the authors of the two `nokitty-kani` crates can take with the lane that merges last. If the owner wants the dependency pin to guard the lanes, option 2. Whatever the order, re-run the combination trial at the merge heads (section 11): the head of PR #16 moved while this change was written.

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
