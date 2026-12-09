# NK-LONG: longevity programme, consolidated roadmap and traceability annex

| Field | Value |
|---|---|
| Status | **PROPOSED** (pending owner acceptance). Not an approved contract. |
| Date | 2026-12-09 |
| Basis | `main` at `83b8526` (PR #18 merged) plus this branch |
| Author | AI-assisted engineering session working in the Agent 01 area. **No human has reviewed this document.** AI analysis is not independent review. |
| Source | Owner directive "NK-LONGEVITY" (Parts 1 to 36). The directive text is not stored in the repository; Part numbers below refer to it. |
| Machine-checked | `tools/check_evidence.py` verifies the requirement matrix in section 6 against `REQUIREMENTS.md` and `ACCEPTANCE.md`. It checks consistency, not truth. |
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
| NK-ARCH, NK-INV, NK-CRYPTO, NK-POL, NK-REC, NK-MIG, NK-KEY, NK-VERIFY | [specifications/](../../specifications/ARCHITECTURE_REQUIREMENTS.md) | Agent 03 contracts, ADR-0101 to ADR-0111 accepted by the owner (2026-12-04) | Referenced, never altered. NK-ARCH-010 (no network) and NK-ARCH-014 (no AI in the crypto path) now have executable runtime evidence. |
| NK-DEF-001 to 030 | REQUIREMENTS.md; ACCEPTANCE.md "Defensive health check (NK-DEF) evidence"; [DEFENSIVE_PLAN.md](../development/DEFENSIVE_PLAN.md) | Merged by PR #18. Mixed statuses. | Extended, not duplicated. WP-L3 verifies at system-call level the claims behind NK-DEF-004 and NK-DEF-018 (read-only, no network, key-file contents never opened). It found a defect in the merged code (terminal-escape injection through file names and PEM labels in `nokitty assess` output), now fixed with regression tests. |
| NK-MATH-001 to 020 | Open draft PR #17 (`claude/ecstatic-hamilton-m7veap`) | **Not on `main`.** Reference models, Kani and Lean harnesses, workflow. | Not edited, not linked (files do not exist on `main`). `NK-LONG-012` integrates after PR #17 merges; no parallel infrastructure is built. |
| NK-AMATH | **Defined nowhere.** `git grep NK-AMATH` over all ten remote branches (two are Dependabot branches) matched no file. | Cannot be reconciled; open owner question Q-1 | The recovery model (WP-L4) is a standalone research record that can be re-homed if NK-AMATH is defined. No NK-AMATH requirement is invented. |
| Assurance programme (fuzzing, sanitizers, API gate, ACVP subset) | Open draft PR #16 (`claude/affectionate-volta-5lnhi1`) | **Not on `main`.** It also moves `docs/governance/AGENT_COORDINATION.md` to `docs/process/` and edits `ACCEPTANCE.md`, `ROADMAP.md`, `Cargo.toml`, workflows and `CLAUDE.md`. | Not edited. This branch avoids the files PR #16 rewrites, links to nothing PR #16 moves, and inserts its ledger rows in a region of `ACCEPTANCE.md` that PR #16 does not touch. Fuzzing evidence for decoder safety is recorded as outstanding in assurance case AC-006. |
| ADRs | [docs/decisions/README.md](../decisions/README.md) | ADR-0001 to ADR-0006, ADR-0101 to ADR-0111, ADR-0201 accepted | ADR-0301 is added as **Proposed**. |
| Owner instructions and agent assignments | [AGENT_COORDINATION.md](../governance/AGENT_COORDINATION.md), `CLAUDE.md`, `AGENTS.md` | In force | Followed. No work is reassigned. See section 8. |

## 3. Existing capability assessment (directive Part 35-A)

Evidence is a path that exists in this tree. "Gap" is what the directive asks for that the tree does not contain.

| Directive part | Exists | Evidence in the tree | Gap |
|---|---|---|---|
| 4 Scientific validation framework | Research rules; two worked research records | [RESEARCH_CHARTER.md](../../research/RESEARCH_CHARTER.md) RC-1 to RC-6; `research/provider-probes/` (README plus `evidence/`); `reference-models/nokitty-refmodel/` | No template carrying the 15 fields of Part 4; no independent reproduction of any record |
| 5 Publication and archival | Nothing | no `CITATION.cff`; no archival configuration | Citation metadata (WP-L5). Any external publication needs the owner (WP-L13). |
| 6 Interoperability laboratory | Partial | `crates/nokitty-cli/tests/interop.rs` (OpenSSL CLI, native); `crates/nokitty-openssl/tests/der_interop.rs`; `crates/nokitty/tests/acvp.rs` with `vectors/*.provenance.toml`; `research/provider-probes/` (OpenSSL and liboqs); [PROVIDER_COMPATIBILITY.md](../development/PROVIDER_COMPATIBILITY.md) | No matrix that records implementation versions per case; no Botan, Bouncy Castle, RustCrypto or libcrux comparison. Agent 02 domain. |
| 7 Information preservation | Models only | `crates/nokitty-core/src/migration.rs`, `recovery.rs`, `key_lifecycle.rs`; [MIGRATION_ENGINE.md](../../specifications/MIGRATION_ENGINE.md); [RECOVERY_ENGINE.md](../../specifications/RECOVERY_ENGINE.md); [ENCRYPTED_DATA_FORMATS.md](../../specifications/ENCRYPTED_DATA_FORMATS.md) (deferred, [RELEASE_V0_1.md](../../specifications/RELEASE_V0_1.md) section 2) | No archival integrity model, no manifest verification, no long-term-confidentiality analysis |
| 8 Cryptographic knowledge base | Compiled registry; prose register | `crates/nokitty-core/src/registry.rs`; [ALGORITHM_REGISTRY.md](../../specifications/ALGORITHM_REGISTRY.md); [STANDARDS_REGISTER.md](../architecture/STANDARDS_REGISTER.md) (with re-verification checklist H-9); [CRYPTOGRAPHIC_INTELLIGENCE.md](../../specifications/CRYPTOGRAPHIC_INTELLIGENCE.md) ("Later") | No machine-readable record with source, revision and verification date. Primary standards hosts are unreachable from the build environment, so verification dates cannot be honestly produced here. |
| 9 Digital sovereignty | Requirement existed; verification was thin | NK-ARCH-010 and H-5 (`scripts/check-no-research.sh`, `crates/nokitty-core/tests/dependency_policy.rs`) | **Closed by WP-L3:** `crates/nokitty-cli/tests/sovereignty.rs`, `scripts/verify-offline.sh`, `scripts/mutation-sovereignty.sh`, [DIGITAL_SOVEREIGNTY.md](../security/DIGITAL_SOVEREIGNTY.md) |
| 10 Advanced computer science | State-machine reference models and differential ports | `reference-models/nokitty-refmodel/`; `crates/nokitty-core/tests/refmodel_port.rs`; [STATE_MODELS.md](../../specifications/STATE_MODELS.md); R-E in the research charter (Kani) | Kani, Lean and property tests exist only on open PR #17. No concurrency work beyond what PR #16 adds. |
| 11 Security architecture modeling | Prose models with some executable constraints | [THREAT_MODEL.md](../../THREAT_MODEL.md); [CRATE_ARCHITECTURE.md](../architecture/CRATE_ARCHITECTURE.md); [FFI_REVIEW.md](../security/FFI_REVIEW.md); [UNSAFE_INVENTORY.md](../security/UNSAFE_INVENTORY.md); `crates/nokitty-cli/tests/release_features.rs` | Trust boundaries for the assessment command are in [ASSESSMENT_PRIVACY.md](../security/ASSESSMENT_PRIVACY.md); no single data-flow model across subsystems |
| 12 Structured assurance cases | Claim and evidence rules, no cases | [SECURITY_CLAIMS.md](../security/SECURITY_CLAIMS.md) sections 3 and 4 | **Closed for six claims by WP-L2:** `tools/check_evidence.py`, `docs/assurance/cases/` |
| 13 Disaster-recovery research | Quorum state machine, no reliability mathematics | `crates/nokitty-core/src/recovery.rs`; NK-REC-001 to 004; NK-INV-012 | Fault-tree and common-cause analysis (WP-L4) |
| 14 Usable security | Exit-code contract and plain output are tested | `crates/nokitty-cli/tests/exit_codes.rs`; `plain_output.rs`; [ERROR_CONTRACT.md](../../specifications/ERROR_CONTRACT.md); findings carry explanation and remediation (NK-DEF-005) | No usability evaluation of any kind |
| 15 Accessibility and internationalization | Plain text and JSON, no colour dependence, tested | `crates/nokitty-cli/tests/plain_output.rs`; NK-DEF-020 (`IN_PROGRESS`) | No Spanish; no screen-reader or readability assessment |
| 16 Professional usability validation | Nothing | none | Needs voluntary participants and owner authorization (WP-L11) |
| 17 to 19 Maintainability, handbook, continuity | Contribution and governance documents | [CONTRIBUTING.md](../../CONTRIBUTING.md); [GOVERNANCE.md](../../GOVERNANCE.md); [GETTING_STARTED.md](../development/GETTING_STARTED.md); [TESTING.md](../development/TESTING.md); [SECURITY.md](../../SECURITY.md) | No consolidated maintainer handbook or succession record. Open PR #16 adds `docs/process/README.md`; building a second one now would duplicate it (WP-L10). |
| 20 AI contribution transparency | Rules for agents | [AGENTS.md](../../AGENTS.md); `CLAUDE.md`; [AGENT_COORDINATION.md](../governance/AGENT_COORDINATION.md) | No contributor-facing policy (WP-L5) |
| 21 Dependency and technology retirement | Policy gates | `deny.toml`; [SUPPLY_CHAIN.md](../architecture/SUPPLY_CHAIN.md); `.github/dependabot.yml`; `tools/audit_dependency_sources.py` | No written retirement procedure (WP-L10) |
| 22 and 23 Standards contributions and collaboration | One upstream finding handled | [SECURITY_CLAIMS.md](../security/SECURITY_CLAIMS.md) section 6 (F1, fixed upstream before filing) | No collaboration process; any outreach needs the owner (WP-L13) |
| 24 Free infrastructure | Baseline chosen | ADR-0003, ADR-0004; CycloneDX job in `.github/workflows/supply-chain.yml` | Scorecard, Sigstore, Zenodo, Pages not adopted; section 4 evaluates them |
| 25 Public knowledge | Command examples for the assessment | [ASSESSMENT.md](../development/ASSESSMENT.md) section 6 | No educational series; deferred |

## 4. Independent technical evaluation (directive Part 35-B)

**High value now.** Each item closes a gap that makes an existing claim stronger and costs nothing recurring.

1. **Runtime sovereignty verification (WP-L3).** NK-ARCH-010 ("no network access by any v0.1 crate") was verified only by a dependency-graph
   check. A graph says what could be linked, not what a process does. Observing system calls closes that. It also found a real defect in merged code
   (section 2, NK-DEF row).
2. **Evidence-reference validation (WP-L2).** Documentation drift (a cited test is renamed, a claim outlives its evidence) is the usual way
   assurance documents become false. A single standard-library validator script turns that into a build failure. No platform is needed.
3. **Exact recovery-reliability model (WP-L4).** Small, deterministic and checkable against an exhaustive oracle. It supports honest advice about shared
   recovery dependencies without touching any cryptographic mechanism.

**Valuable but dependent.** Interoperability matrix (needs Agent 02's providers and native OpenSSL), knowledge records (needs the intelligence
specification accepted and primary-source access), maintainer handbook (should follow PR #16), reproducible-build experiment (needs the release workflow).

**Unnecessary or harmful as proposed.** Recorded as rejected, with reasons, in section 9.

**Why not adopt more free services.** Free services still add dependencies, privacy exposure and maintenance. Evaluation against the ten criteria of directive Part 24:

| Resource | Purpose | Cost | Privacy and dependency | Decision |
|---|---|---|---|---|
| `CITATION.cff` | Attribution metadata, read by GitHub | none | none, file in repository | **Adopt** (WP-L5), authors limited to the organization |
| GitHub Discussions, Pages | Community, rendered docs | none | Hosts content with a third party; settings are owner-controlled | Owner decision (WP-L13) |
| Zenodo | DOI and archive | none | Account and upload are external publication | Owner decision (WP-L13) |
| OpenSSF Scorecard, Best Practices | Third-party assessment signals | none | Adds a workflow or an account; Scorecard's own action requires permissions | Defer; the local checks give the same signal without a service |
| Sigstore, Reproducible Builds, SPDX | Signed release artifacts, rebuild evidence, SBOM formats | none | Release-time; needs a release workflow and owner authorization | Defer to WP-L9; CycloneDX SBOM already exists |
| OSV | Advisory database | none | `cargo-deny` already consumes RustSec advisories | Reject as duplicate |

## 5. Consolidated roadmap (directive Part 35-C)

The directive's phases A to G are overlaid on the existing milestones. Existing milestones M0 to M8 ([ROADMAP.md](../../ROADMAP.md)) are unchanged;
a pointer from `ROADMAP.md` to this annex is **deferred** because open PR #16 edits that file (adding it now would create a merge conflict).
One suggested line for the owner at merge time: "NK-LONG programme: see docs/roadmap/NK-LONG_TRACEABILITY.md".

| Phase | Anchor in existing plans | Content | Work packages | State in this change |
|---|---|---|---|---|
| A Existing project completion | v0.1 gate (RELEASE_V0_1.md section 5); owner blockers B-1 to B-7 (PROJECT_STATUS.md); PRs #16 and #17 awaiting owner review | Complete S1 to S17; resolve overlaps | none of this annex's | Out of scope by design; preserved (`NK-LONG-028`) |
| B Scientific and security credibility | NK-VERIFY-020, NK-DEF-024, SECURITY_CLAIMS section 3 | Reproducibility, citation integrity, assurance cases, evidence traceability, interoperability | WP-L2, WP-L4, WP-L6 | WP-L2 and WP-L4 done; WP-L6 waits for Agent 02 |
| C Practical defensive benefit | NK-DEF-004 to 012, NK-ARCH-010 | Read-only assessment hardening, sovereignty checks, knowledge model | WP-L3, WP-L7 | WP-L3 done; WP-L7 waits for the intelligence specification |
| D Information preservation | NK-PRO-012, NK-PRO-013, NK-REC, NK-MIG | Archival models, recovery dependency models | WP-L4, WP-L8 | WP-L4 done (model only); WP-L8 research |
| E Maintainability and continuity | NK-FND-009, NK-FND-012 | Handbook, retirement procedure, AI-contribution policy, reproducible builds | WP-L5, WP-L9, WP-L10 | WP-L5 drafted; others wait for PR #16 and the release workflow |
| F Scientific collaboration | RESEARCH_CHARTER section 6 | Citation metadata, reproduction packages, outreach | WP-L5, WP-L13 | `CITATION.cff` drafted; outreach needs the owner |
| G Independent closeout | NK-DEF-029, NK-PRO-015, SECURITY_CLAIMS M-2 | External review, findings closed | WP-L13 | **Not possible by an agent** (`NK-LONG-029`) |

Finite boundary: this change set is complete when the work packages marked done in section 7 meet their acceptance criteria (recorded in
ACCEPTANCE.md). It does not wait for any research package.

## 6. Requirement matrix (machine-checked)

Columns: identifier, discipline, classification, mapping to existing requirements, work package, gate. The requirement text is in
[REQUIREMENTS.md](../../REQUIREMENTS.md) and the status in [ACCEPTANCE.md](../../ACCEPTANCE.md). `tools/check_evidence.py` fails when a row is missing,
when the discipline or classification is outside the vocabulary, or when the three documents disagree about which identifiers exist.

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
| NK-LONG-015 | NK-ASSURE | REQUIRED NOW | NK-DEF-027; NK-VERIFY-020; H-13 | WP-L2 | Stale and missing references fail the build |
| NK-LONG-016 | NK-PRESERVE | LONG-TERM RESEARCH | NK-REC-001 to 004; NK-INV-012; NK-PRO-013; NK-DEF-014 | WP-L4 | Advisory, read-only. Cryptographic recovery design needs Agent 03. |
| NK-LONG-017 | NK-HUMAN | REQUIRED NOW | NK-DEF-004; NK-DEF-019; ERROR_CONTRACT; NK-INV-018 | WP-L3 | Non-destructive defaults for the commands in scope; no usability study |
| NK-LONG-018 | NK-HUMAN | AUTHORIZATION REQUIRED | NK-DEF-019 | WP-L11 | Human participants need the owner's authorization |
| NK-LONG-019 | NK-HUMAN | REQUIRED NOW | NK-DEF-020 | WP-L3 | Implemented items tested; the rest scoped in section 7. No accessibility certification. |
| NK-LONG-020 | NK-HUMAN | DEFERRED | NK-DEF-021 | WP-L12 | After contracts stabilize (DEFENSIVE_PLAN WP-7) |
| NK-LONG-021 | NK-SUSTAIN | REQUIRED AFTER EXISTING DEPENDENCIES | NK-FND-009; NK-FND-012; CONTRIBUTING; GOVERNANCE | WP-L10 | After PR #16 (`docs/process/`) |
| NK-LONG-022 | NK-SOV | REQUIRED NOW | NK-ARCH-014; AI_RESEARCH_BOUNDARY | WP-L3 | No AI or network service crate anywhere in the lock universe; no runtime dependency |
| NK-LONG-023 | NK-SUSTAIN | REQUIRED AFTER EXISTING DEPENDENCIES | NK-FND-007; NK-FND-008; NK-VERIFY-041; SUPPLY_CHAIN | WP-L10 | Retirement procedure after the dependency inventory is stable |
| NK-LONG-024 | NK-SCI | REQUIRED NOW | NK-DEF-027; AGENTS.md; CLAUDE.md | WP-L5 | Policy proposed; owner acceptance required |
| NK-LONG-025 | NK-SCI | REQUIRED AFTER EXISTING DEPENDENCIES | NK-DEF-022; NK-DEF-024 | WP-L4, WP-L5 | Reproduction instructions exist; actual external reproduction outstanding |
| NK-LONG-026 | NK-SCI | AUTHORIZATION REQUIRED | RESEARCH_CHARTER section 5; SECURITY.md | WP-L13 | Upstream contact and publication are the owner's decision |
| NK-LONG-027 | NK-SUSTAIN | REQUIRED NOW | NK-DEF-025; NK-DEF-026; ADR-0003 | WP-L1 to WP-L5 | Diff checks: no workflow, no dependency, no service added |
| NK-LONG-028 | NK-ASSURE | REQUIRED NOW | NK-DEF-028; NK-FND-001 to 023; S1 to S17 | WP-L1 | Diff checks against the base |
| NK-LONG-029 | NK-ASSURE | AUTHORIZATION REQUIRED | NK-DEF-029; NK-PRO-015; SECURITY_CLAIMS section 2 (M-2) | WP-L13 | Outstanding. An agent cannot review its own work as independent. |
| NK-LONG-030 | NK-SUSTAIN | LONG-TERM RESEARCH | NK-DEF-003; NK-DEF-030 | none | Measured only over time; no status above `IN_PROGRESS` is meaningful now |

## 7. Work packages (directive Parts 27 and 35-D)

Classification vocabulary: REQUIRED NOW, REQUIRED AFTER EXISTING DEPENDENCIES, LONG-TERM RESEARCH, AUTHORIZATION REQUIRED, DEFERRED, REJECTED.

| WP | Title | Discipline | Classification | Requirements | Agent | Authorization | This change |
|---|---|---|---|---|---|---|---|
| WP-L1 | Consolidated annex, ledger registration | NK-ASSURE | REQUIRED NOW | 027, 028 | 01 | none (documentation) | Done |
| WP-L2 | Evidence-reference validator and six assurance cases | NK-ASSURE | REQUIRED NOW | 002, 013 to 015 | 01 | none | Done |
| WP-L3 | Digital-sovereignty and offline verification; assess hardening | NK-SOV | REQUIRED NOW | 003, 010, 011, 017, 019, 022 | 01 | none | Done |
| WP-L4 | Recovery-reliability model (research record) | NK-PRESERVE | LONG-TERM RESEARCH | 001, 003, 016, 025 | 01 (model); 03 for any cryptographic use | none for the advisory model | Done (model only) |
| WP-L5 | `CITATION.cff`, AI contribution policy, ADR-0301 | NK-SCI | REQUIRED NOW | 024, 025 | 01 | Policy and ADR need owner acceptance | Drafted (proposed) |
| WP-L6 | Interoperability matrix generator and independent-implementation comparison | NK-INTEROP | REQUIRED AFTER EXISTING DEPENDENCIES | 004, 005 | 02 | none beyond Agent 02's contract | Not started: Agent 02 domain and needs native providers |
| WP-L7 | Knowledge-record schema and validator | NK-SCI | REQUIRED AFTER EXISTING DEPENDENCIES | 008, 009 | 01 | CRYPTOGRAPHIC_INTELLIGENCE accepted | Not started: primary sources unreachable, so verification dates cannot be produced honestly |
| WP-L8 | Archival-integrity and migration research | NK-PRESERVE | LONG-TERM RESEARCH (signed manifests and renewal: AUTHORIZATION REQUIRED) | 006, 007 | 03 | Agent 03 contract, owner | Not started |
| WP-L9 | Reproducible-build experiment | NK-SUSTAIN | REQUIRED AFTER EXISTING DEPENDENCIES | 021 | 01 | Release workflow approval | Not started |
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
| Verification | 35 validator unit tests and 5 harness tests; each of the validator's 48 rules removed in turn must fail a test (`tools/check_rule_controls.py`); run on the repository; stale-evidence negative control on a temporary copy. |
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
| Verification | Model equals oracle on exhaustive small instances; clean-clone reproduction recorded under `docs/development/evidence/`. |
| Cost | None. |
| Limits | Independent-failure and beta-factor assumptions are stated; probabilities are inputs, not measurements. |

## 8. Authorization boundaries (directive Part 35-E)

| Boundary | Source | Consequence for NK-LONG |
|---|---|---|
| New cryptographic algorithms, protocols, parameters, key or envelope formats, trust anchors | `CLAUDE.md` Boundaries; AGENT_COORDINATION authority matrix; NK-PRO-001 to 015 name Agent 03 as decision owner | Nothing here defines any. Signed manifests, signature renewal, timestamping, signed knowledge updates and encrypted archival formats stay unimplemented until an Agent 03 contract is approved. |
| Provider and native integration | Agent 02 authority | WP-L6 waits for Agent 02. |
| Workflow edits | AGENT_COORDINATION: CI changes by pull request reviewed by Agent 01; permission or trigger changes need the owner | No workflow is edited. Wiring `scripts/verify-offline.sh` and `scripts/check-evidence.sh` into CI is an owner-approved follow-up (open question Q-5). |
| Repository settings, branch protection, secrets | `CLAUDE.md` | Untouched. |
| External publication, accounts, Zenodo, DOI, upstream contact, institutional claims | Directive Parts 5, 22 and 23; owner authority | Nothing published. `CITATION.cff` is a file in the repository only. |
| Governance documents (AI contribution policy, ADR-0301) | `docs/decisions/README.md`: an agent does not accept its own ADR | Both are **Proposed**. |
| Human usability study | Directive Part 16 | Needs authorized voluntary participants. Not started. |
| Independent review | NK-DEF-029; SECURITY_CLAIMS section 4 item 4 | Outstanding. No review is claimed anywhere. |
| Merging, tags, releases | Owner | None performed. |
| Open PRs #16 and #17 | Owner | Not merged, not edited. Their overlap with this change is limited to `ACCEPTANCE.md` (disjoint regions) and the documentation checker. |

## 9. Rejected proposals

| Proposal | Why rejected | Evidence |
|---|---|---|
| One repository or crate per discipline | ADR-0108 fixes the crate architecture; directive Part 26 itself says the disciplines are labels | ADR-0108; `docs/decisions/README.md` |
| New database or service for the knowledge base | Violates NK-ARCH-010 and the zero-cost target; a few hundred records fit in version-controlled text | Directive Part 8 ("avoid unnecessary databases") |
| A graphical interface | No backend contract justifies it; DEFENSIVE_PLAN already rejects it | DEFENSIVE_PLAN section 2 |
| Distributed trust, replication or timestamping network | Needs a protocol (Agent 03) and network infrastructure (NK-ARCH-010) | RELEASE_V0_1.md section 2 |
| A commercial assurance-case platform | Adds cost and a vendor; a validated text format is enough | Directive Part 12 |
| Describing the AI analysis as peer review | False under SECURITY_CLAIMS section 4 item 4 | SECURITY_CLAIMS.md |
| Automatic translation of cryptographic terms | Risks changing security-critical meaning | Directive Part 15 |
| A numeric "quantum readiness score" | No defensible method | DEFENSIVE_PLAN section 2 |
| A second backlog or a restart of the programme | Directive Part 3 | This annex |

## 10. Open owner questions

| ID | Question | Why it matters |
|---|---|---|
| Q-1 | What is NK-AMATH? It appears in no file on any branch. | Requirements cannot be reconciled with an undefined programme. |
| Q-2 | Where is the text of GOAL 1? Its H-numbering differs from the Agent 03 contract. | Item-by-item reconciliation needs it. |
| Q-3 | Which hosts may the build environment reach to read primary standards? On 2026-12-09 the egress proxy answered `CONNECT` with HTTP 403 for `csrc.nist.gov`, `datatracker.ietf.org`, `www.rfc-editor.org`, `docs.openssl.org`, `openssl-library.org`, `eprint.iacr.org`, `arxiv.org` and `zenodo.org`; `api.github.com` answered 200. Blocker B-3 lists two of these. | NK-LONG-002, 008 and 009 cannot be verified against primary sources otherwise. Every standard cited in this change is cited from the author's recollection and is marked unverified. |
| Q-4 | Merge order for PR #16, PR #17 and this change. | All three edit `ACCEPTANCE.md` or related files. |
| Q-5 | May `scripts/verify-offline.sh` and `scripts/check-evidence.sh` be added to CI, and the research crate built there? | Workflow changes need the owner. Local verification is the only evidence until then. |
| Q-6 | Accept, change or reject ADR-0301, the AI contribution policy and the `CITATION.cff` authorship. | Governance is the owner's. |
| Q-7 | Who performs independent review, and of which scope? | NK-LONG-029 and M-2. |

## 11. Maintaining this annex

1. Add or change a requirement in `REQUIREMENTS.md`, `ACCEPTANCE.md` and the section 6 matrix together. `python3 -B -I tools/check_evidence.py` fails when they disagree.
2. Change a status only in ACCEPTANCE.md and only with a recorded command, its result and an existing evidence file under `docs/development/evidence/`.
3. A cited test, path or pinned file that changes makes the validator fail. Fix the reference or the claim; do not edit the checker to pass.
4. Do not add a requirement that is not in the directive, and do not rewrite the directive's wording.
