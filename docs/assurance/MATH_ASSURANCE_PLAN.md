# Mathematical Assurance Plan, Gap Analysis and Architecture

| Field | Value |
|---|---|
| Requirements | NK-MATH-001, NK-MATH-002, NK-MATH-016 |
| Status | PROPOSED. Authored by the Agent 01 lane of the NoKitty team under the owner directive of 2026-12-09. Contains no independent review. |
| Base | `main` at `4307cba` (default branch `claude/dreamy-cerf-22mhbs` is an ancestor). Branch `claude/ecstatic-hamilton-m7veap`. |
| Evidence ledger | [ACCEPTANCE.md](../../ACCEPTANCE.md), section "Mathematical assurance (NK-MATH)" |

This is an extension of the existing NoKitty completion work. It does not replace the provider architecture,
the reference model, the ACVP work or the open assurance programme in draft PR #16.

## 1. Reconciliation: what existed

Observed in this session (commands in ACCEPTANCE.md):

| Area | Existing state at `4307cba` | Owner |
|---|---|---|
| Governing documents | `CLAUDE.md`, `AGENTS.md`, `GOVERNANCE.md`, `PROJECT_STATUS.md`, `SECURITY.md`, `THREAT_MODEL.md`, `docs/security/SECURITY_LIMITATIONS.md`, ADR-0001 to ADR-0111 (accepted by the owner 2026-12-04), `docs/governance/AGENT_COORDINATION.md` | Agents 01/03, owner |
| Mathematical model | `specifications/MATHEMATICAL_SECURITY_MODEL.md`: security notions, Lemmas 1-9 (KDF `info` injectivity, policy determinism, default deny, deny-overrides, restriction monotonicity, research separation, grant soundness, downgrade preorder, lifecycle monotonicity), nonce-collision bound `q(q-1)/2^97` | Agent 03 |
| Executable models | `reference-models/nokitty-refmodel` (no cryptography; policy, lifecycle, migration, recovery, size and codec models, 68+ tests) and its port `crates/nokitty-core/tests/refmodel_port.rs` | Agent 03 |
| Tests | `nokitty-core` invariants, ACVP/KAT subsets through the facade (ML-KEM keyGen/encap/ekCheck, ML-DSA keyGen/sigVer, AES-GCM, digests, HKDF), `kat-internal` fixed-randomness path (owner-approved), negative suite N-1..N-15, `dependency_policy`, release-feature checks, manual mutation records in ACCEPTANCE.md | Agents 02/03 |
| Verification entry | `scripts/verify.sh` (fmt, check, clippy `-D warnings`, test, doc, CLI smoke, `check-docs.sh`, `cargo deny` if installed), `scripts/check-no-research.sh`, `scripts/check-mandatory-tests.sh` | Agent 01 |
| Baseline result | `bash scripts/verify.sh` at `4307cba`: exit 0 (cargo-deny not installed in this environment, so the dependency policy was **not** verified locally by that run) | this session |
| Kani | None on `main`. `VERIFICATION_STRATEGY.md` §2.6 proposes harnesses for `check_grant`, `oid::decode`, `InvocationBudget`. | proposed |
| Property tests, fuzzing, Miri, ASan | Not on `main`. Draft PR #16 (`claude/affectionate-volta-5lnhi1`, head `872f8a8`, one commit, base `main`) adds `verification/nokitty-properties` (proptest), six `cargo fuzz` targets, ASan/Miri scripts, a vector-provenance check, an `oid::encode` fix, `assurance.yml`, and removes `crypto-provider.yml`. Its description lists Kani, mutation testing and ClusterFuzzLite as later parts. | other agent |
| Mathematical gaps | No Z_q model, no Compress/Decompress or rounding model, no probability or usage-limit calculator, no theorem prover, no executable check of Lemma 5, no Kani | none |

### Coordination with PR #16

PR #16 is unmerged and still accumulating. This branch therefore:

- adds only new paths (`reference-models/nokitty-mathref/`, `verification/nokitty-kani/`, `formal/`,
  `docs/assurance/`, two new test files, two new scripts, one new workflow), plus one appended section in
  `ACCEPTANCE.md`;
- does **not** touch `oid.rs`, `verify.sh`, `README.md`, `check-docs.sh` or any workflow PR #16 edits;
- puts Kani harnesses in a standalone crate, so PR #16's later Kani work can reuse or supersede them without a
  merge conflict. If PR #16's owner prefers a different Kani layout, moving `verification/nokitty-kani/` is mechanical;
- records, rather than silently fixes, the `oid::encode` overflow that PR #16 already fixes (§8).

A trial merge of the PR #16 head into this branch is recorded in ACCEPTANCE.md.

## 2. Capability and gap analysis

| Capability | Exists | Defensive value | Home | Needs Agent 03 contract | Needs owner | Decision |
|---|---|---|---|---|---|---|
| Independent Z_q arithmetic and root-of-unity facts | No | Moderate: checks the standard's arithmetic and documents why the ML-KEM NTT is incomplete; guards future code | research/verification only | No (no NTT) | No | **Implemented** (`nokitty-mathref::zq`) |
| FIPS 203 Compress/Decompress, FIPS 204 Power2Round/Decompose | No | Moderate: transcribes the standards' lossy and rounding functions, cross-checked against two third-party implementations | research/verification only | Scope approval for any use beyond tests | No | **Implemented** |
| Exact collision and usage-limit calculators | Constants only | High: checks that the SP 800-38D limits are consistent with their stated collision criterion; exposes fleet-level risk | verification only; production keeps the standard's constants | Required before any runtime change | Before runtime change | **Implemented**, production unchanged |
| Differential tests, production vs model | No | High for `fips203` (the one production function that does Z_q arithmetic) and `aead_limits` | test-only (`#[path]` into test binaries) | No | No | **Implemented** |
| Policy lemma checks (monotonicity, default deny, grant soundness, research separation) | Prose proofs plus selected tests | High: the decision function is the authorization boundary | tests in `nokitty-core` | No | No | **Implemented**, exhaustive over a stated finite space |
| Kani on parsers, limits, budget | No | High for public-data parsers | standalone crate | No | No | **Implemented**, bounded |
| Machine-checked proof of arithmetic facts | No | Moderate: closes the gap between exhaustive tests and "for all n" for the limit arithmetic and packing bijection | `formal/lean` | No for arithmetic about models | No | **Implemented** (Lean 4, core only) |
| NTT reference model | No | Lower than the above; checks the printed zeta tables and butterflies against the algebraic definition | research | **Yes (Part 9)**: scope approved by the owner 2026-12-10; contract `PROPOSED`, Agent 03 review open | Scope: done | **Implemented** (`nokitty-mathref::ntt`, ML-KEM and ML-DSA, no production use); see `specifications/NTT_REFERENCE_MODEL_CONTRACT.md` |
| Proofs about the Rust implementation in a theorem prover (hax, Aeneas, Creusot) | No | Potentially high, large dependency and learning cost | research | Yes | Yes (toolchain) | **Rejected for now** (§5) |
| Runtime nonce-uniqueness across processes | No | High if achievable | production | **Yes** | **Yes** | **Not implemented**: needs durable state; see §6.3 |
| dudect / timing tests | No | High | research | **Yes (existing prohibition)** | **Yes** | **Not started**; methodology only |
| Concrete hardness estimates (lattice estimator) | No | Low for engineering | research | Yes | No | **Deferred** |
| Monte Carlo for negligible probabilities | No | None | n/a | n/a | n/a | **Rejected**: cannot estimate `2^-33`-scale events |

## 3. Disagreements with the directive, and alternatives

Recorded, not silently applied:

| # | Directive text | Position taken | Reason |
|---|---|---|---|
| D1 | Proposed layout `research/{mathematics,reference-models,probability,...}`, `formal/{specifications,kani,theorems,evidence}`, `fuzz/` | Adapted. Reused existing `reference-models/` and `specifications/`; `verification/` (the name draft PR #16 already uses) for harness crates; `formal/lean` only for the Lean project; evidence under `target/math-evidence/` and `docs/assurance/` | The layout was marked proposed. Empty or duplicate directories are forbidden by the directive itself, and PR #16 already claims `fuzz/` and `verification/`. |
| D2 | Specifications for 12 items (OID, PEM, SPKI, ... secret handling) | Not rewritten. `specifications/` already contains `KEY_FORMATS.md`, `POLICY_ENGINE.md`, `PUBLIC_API.md`, `SECRET_HANDLING.md`, `RESOURCE_LIMITS.md`, `STATE_MODELS.md`. This work attaches machine-checked properties to them (Kani, Lean, exhaustive tests) and cites the document in each harness comment | The directive: do not duplicate completed work, do not invent specifications. |
| D3 | Kani "integrate with current work" | Added a standalone crate; PR #16 had no Kani yet | See §1. |
| D4 | Update README, SECURITY, GOVERNANCE, CONTRIBUTING identity text | **Deferred** (NK-MATH-019 `IN_PROGRESS`). Canonical sentence recorded in §9. | PR #16 rewrote those documents; concurrent edits would manufacture conflicts, and repository description/topics are owner-controlled (B-6). |
| D5 | Independent technical review | Cannot be supplied by the implementing agent. An adversarial read by a separate session is recorded in §8 as a *finding source*, not as the governance review. Review by Agent 03 and the owner remains open. | `GOVERNANCE.md`: authors do not approve their own security-sensitive work. |
| D6 | NTT reference model "where proposed" | Not implemented at first; implemented on 2026-12-10 after the owner approved scope for both ML-KEM and ML-DSA. | Directive Part 9 also requires Agent 03 to approve the contract. That review is open, so the contract is `PROPOSED` and the model has no production use. |
| D7 | Statistical assurance | Methodology only. | Existing prohibition stays. |
| D8 | `Z_q` model "provides value" | Honest limit: no production code except `fips203` does Z_q arithmetic, so the model's value is verifying the one parser, deriving limits, and preventing parameter confusion in future code. Not a claim that NoKitty is "more secure". | Avoid sophistication theatre. |

## 4. Work packages

Resource estimates are measured on this environment (4 cores) unless marked "est.".

| ID | Objective and mathematical foundation | Implementation and paths | Dependencies | Verification | Negative tests | Limitations | Completion criterion | Agent | Resources |
|---|---|---|---|---|---|---|---|---|---|
| WP-01 NK-MATH-001/002 | Baseline and architecture; reconciliation | this document; ACCEPTANCE section | none | `verify.sh` exit 0 at base; trial merge with PR #16 | n/a | Review pending | Documents exist and reflect executed commands | 01 | trivial |
| WP-02 NK-MATH-003 | Standards and assumptions register | `docs/assurance/MATH_STANDARDS_AND_ASSUMPTIONS.md` | WP-01 | Links checked by `check-docs.sh`; facts coded E carry commands | n/a | Primary NIST site unreachable; most rows coded K/S | Register exists with honest codes | 01/03 | trivial |
| WP-03 NK-MATH-004/005 | Z_q (ML-KEM q=3329, ML-DSA q=8380417) field axioms, inverses, roots of unity; Compress/Decompress (FIPS 203 §4.2.1); Power2Round/Decompose (FIPS 204 Algs. 35-36) | `reference-models/nokitty-mathref/{src,tests,fixtures,tools}` | none | 35 tests; fixtures from an independent exact-rational oracle cross-checked with `kyber-py` and `dilithium-py`; fixtures regenerate byte-identically | non-canonical operands, zero inverse, bad widths, KEM/DSA parameter confusion, out-of-domain inputs | Same author wrote model and oracle; independence is by language, method and third-party libraries, not by person | 35/35 tests, 14/14 mutants killed, oracle `check` passes | 01 | seconds; mutation check about 17 s; fixtures 35 s |
| WP-04 NK-MATH-009/010 | Exact bound `B(q,b)=q(q-1)/2^(b+1)`; largest q with `B<=2^-t`; fleet union bound; GCM limits from structure | `probability.rs`, `fixtures/{collision_bounds,max_invocations,birthday_exact}.txt` | none | Oracle via `math.isqrt`; exact-probability grid proves bound >= exact | bad bit widths, overflow, boundary equality | Uniform independent IV assumption (A-M3); upper bound only | tests pass; production constants equal values consistent with the criterion (the standard fixes 2^32 by decree; 2^-33 is the pair-bound criterion that reproduces it) | 01 (analysis), 03 (any runtime use) | seconds |
| WP-05 NK-MATH-014/015 | Production vs model: §7.2 modulus check equals the standard's `ByteEncode12(ByteDecode12(.))` fixed-point criterion; limits constants equal derived values | `crates/nokitty-core/tests/math_differential.rs` | WP-03, WP-04 | 8 tests, ~480k exhaustive-boundary cases; 4 product mutants killed | out-of-range coefficients at 6 positions per parameter set, every 12-bit value | Exhaustive on coefficient pairs at selected positions; universal statement is Kani K03 (ML-KEM-512) | pass; mutants killed | 01/02 | 7 s debug |
| WP-06 NK-MATH-011 | Lemmas 2, 3, 5, 6, 7 of the security model checked against `Policy::evaluate` | `crates/nokitty-core/tests/policy_properties.rs` | none | 6 tests over 4 providers x 35 algorithms x 14 operations x 10 key contexts x 8 times, for both built-in profiles and about 100 single-step restrictions each | detection test: a widening policy is flagged; 4 product mutants killed | Covers built-in profiles and listed providers only; no composed multi-step policy changes beyond `PolicyStore` tests already present | pass | 01/03 | 2 s |
| WP-07 NK-MATH-006/007 | Bounded model checking of the actual Rust: size gate, invocation budget, wrong-length handling for lengths 0..=40, §7.2 check on all 800-byte keys, OID decode totality (canonicity was attempted and is not verified, see ACCEPTANCE.md) | `verification/nokitty-kani/` | Kani 0.68.0 | `scripts/math-verify.sh` | planted-defect detection harnesses (`should_panic`) | Bounded: see each harness header. Atomics modelled single-threaded. | all proven harnesses succeed; detection harnesses fire; known counterexample reproduced | 01 | see ACCEPTANCE (seconds to minutes) |
| WP-08 NK-MATH-008 | Machine-checked theorems about the arithmetic (Z_3329 facts, Compress round-trip bounds, exact SP 800-38D limit, 12-bit packing bijection) | `formal/lean/` | Lean 4.20.0 | `lake build`; `#print axioms` for every theorem; no `sorry`/`admit`/`native_decide`/`axiom` | n/a (proofs) | Abstract-model proofs only (§5) | Build succeeds; allowed axioms only | 01 | about 4 min, memory-bound (see note in Compress.lean) |
| WP-09 NK-MATH-012 | Statistical methodology | `STATISTICAL_ASSURANCE_METHODOLOGY.md` | Agent 03 contract for implementation | n/a | n/a | Blocked by existing prohibition | Methodology recorded; implementation `NOT_STARTED` | 03/owner | none |
| WP-10 NK-MATH-013 | PQ research register | `PQ_RESEARCH_REGISTER.md` | none | Source codes per row | n/a | Rows coded K are unverified; errata spreadsheet unread | Register exists | 03 | none |
| WP-11 NK-MATH-016/017/018 | Isolation proof; reproducibility; zero-cost CI | `scripts/check-math-isolation.sh`, `scripts/math-verify.sh`, `.github/workflows/math-assurance.yml`, `MATH_REPRODUCIBILITY.md` | WP-03..08 | isolation script negative-tested (3 cases); full run recorded | detection of planted references | CI jobs ran green on `1e00938` (see ACCEPTANCE.md); owner approval of the workflow is open | script passes locally; CI result recorded when it exists | 01 | CI estimate: models 5 min, Kani 10-20 min, Lean 5 min on a free runner |
| WP-12 NK-MATH-019/020 | Identity text; independent review | §9, §8 | PR #16 merge; Agent 03 | n/a | n/a | Deferred | Not complete | 01/03/owner | none |

## 5. Theorem-prover evaluation (Part 12)

| Criterion | Lean 4 (core) | Rocq | F* | hax (Rust to F*/Rocq/Lean) |
|---|---|---|---|---|
| Rust integration | None directly | None directly (Aeneas/RustHornBelt are separate projects) | Via hax | Direct, for a Rust subset |
| Expressiveness for these statements | Sufficient: `Nat` arithmetic, `omega`, kernel evaluation | Sufficient | Sufficient, SMT-heavy | Depends on target prover |
| Learning curve | Moderate | Moderate to high | High | High |
| Dependency footprint | One 364 MB tarball, no downloads at build with core only | Opam ecosystem | OCaml, Z3, F* | hax toolchain on a pinned nightly, plus a prover |
| Reproducibility | Release tarball with pinned SHA-256 | Pinned opam switch needed | Pinned | Pinned, fragile |
| Existing crypto use | Growing (e.g. verified libraries in Lean) (K) | CompCert/Fiat-Crypto lineage (K) | HACL* (K) | libcrux, hax-verified code (K) |

**Choice: Lean 4, core library only.** Reason: smallest toolchain that proves the statements that add value
beyond exhaustive tests (statements for *all* naturals: the exact SP 800-38D limit, the packing bijection),
with one pinned artifact and zero build-time network access. **Not chosen: hax and similar**, because verifying
Rust code in a prover needs a pinned compiler-plugin toolchain and a model of Rust semantics that this team
cannot yet maintain; Kani already gives bounded guarantees about the real code. Revisit if Agent 03 wants unbounded
guarantees about a specific codec.

The Lean proofs are about the *abstract definitions*; the `.lean` definitions equal the Rust model's by
construction and by the exhaustive comparison in `nokitty-mathref`. They are not proofs about the Rust.

## 6. Probabilistic and usage-limit analysis

### 6.1 Model

`q` independent uniform samples from a set of `N = 2^b`. Boole's inequality over `q(q-1)/2` pairs gives
`P(collision) <= q(q-1)/(2N) = q(q-1)/2^(b+1)`. This is exact arithmetic in `nokitty-mathref::probability`
(no floating point). It is an upper bound: it overstates the true probability by a factor approaching 1 only for
`q << sqrt(N)`. For `N=16, q=16` the oracle records the exact value `1 - 16!/16^16` and the test checks the
bound dominates it.

### 6.2 Results

| Quantity | Value | Evidence |
|---|---|---|
| Largest q with `B(q,96) <= 2^-33` | exactly `2^32` | Rust test, Python `isqrt` oracle, Lean `gcm_iv_limit_exact` (all naturals) |
| `B(2^32, 96)` | `(2^64-2^32)/2^97`, strictly below `2^-33` | exact fraction in fixtures |
| SP 800-38D maximum plaintext | `16(2^32-2) = 2^36-32` bytes `= 2^39-256` bits | Rust, Lean |
| Production constants | `SP800_38D_RANDOM_IV_LIMIT = 2^32`, `SP800_38D_MAX_PLAINTEXT = 2^36-32` equal the checked values | `math_differential.rs`; mutating either fails it |
| Fleet bound | `k` keys each used `2^32` times: `k * B`; `k=2^20` gives about `2^-13`, i.e. above `2^-14` | Rust and Lean `fleet_bound_exceeds_2_pow_neg_14` |

The standard fixes the limit; this derivation supplements it. The "pair bound `<= 2^-33`" criterion is this
document's reading of why `2^32` is the exact boundary; the standard's own criterion (collision probability
no greater than `2^-32`) is what binds.

### 6.3 What is not claimed

- **Per-key limits do not bound fleet risk.** An operator generating many keys at the limit accumulates risk
  linearly (above). NoKitty enforces a per-key budget in memory (`InvocationBudget`).
- **No cross-process or cross-restart uniqueness.** `InvocationBudget` is process-local, resets on restart, and
  a cloned process or restored snapshot duplicates its state. Making the claim true would require durable
  per-key state with: ownership (one writer per key), atomic increment before use, crash safety (write before
  nonce emission, rounding up on recovery), reset only by key replacement, protection against rollback of the
  state store, and multi-process arbitration. That is a design decision for Agent 03 and the owner; a PROPOSED ADR with five options and a recommendation is [ADR-0202](../decisions/ADR-0202-cross-process-aead-key-use-accounting.md) (drafted 2026-12-10 at the owner's request, not accepted);
  nothing here implements it. The existing docs (`AUTHENTICATED_ENCRYPTION.md` §5) already restrict imported keys for this reason.
- **No Monte Carlo** is used for any tail probability.
- **Zero observed failures** is never used as evidence of zero probability.

## 7. Deferred work and authorization dependencies

| Item | Blocked on | Note |
|---|---|---|
| NTT over vectors and matrices, Montgomery form, `Sample*` functions | Separate Agent 03 contracts (the scalar NTT model is implemented; its contract review is open) | ML-KEM uses an incomplete NTT over 128 quadratic factors (F4); ML-DSA uses a complete 256-point transform with zeta=1753. They must not share code or parameters. |
| Runtime enforcement changes (budgets, size limits, persistence) | Agent 03 contract, owner approval, ADR | §6.3 |
| Reconcile with SP 800-227 (final 2025-09-18) | Agent 03 | |
| Re-run ACVP vectors against the corrected FIPS 203/204 editions when published | NIST publication; Agent 03 | NK-MATH-015. Errata read 2026-12-10: no effect on NoKitty (register §1.2) |
| ML-KEM `delta` recomputation (noise-convolution) | Agent 03 | PQ register R6 |
| Boole's inequality / birthday bound formalization in Lean | Needs a measure or finite-probability library (Mathlib: large dependency) | Not worth the footprint for a textbook inequality; revisit with Agent 03 |
| Dudect / timing statistics | Existing prohibition; owner hardware | Methodology document |
| ACVP encapsulation with fixed `m`, ML-DSA sigGen, expanded-key and fixed-IV interfaces | Already handled through the owner-approved `kat-internal` hook for encapsulation and ML-DSA KAT signatures; **no new test interface was added here** | Preserved |
| README, SECURITY, GOVERNANCE, CONTRIBUTING identity updates | PR #16 merge, then a small PR | §9 |
| Independent review | Agent 03 and owner | §8 |

## 8. Findings

### 8.1 Counterexample: `oid::encode` arithmetic overflow (base `4307cba`)

Kani harness `oid_encode_is_total_on_two_arcs` finds that `oid::encode(&[2, u64::MAX])` overflows in
`arcs[0] * 40 + arcs[1]`. This is the same defect draft PR #16 fixes (its `encode_rejects_what_decode_would_reject`
regression test). The harness is kept on `KNOWN_COUNTEREXAMPLES` in `scripts/math-verify.sh`: it must keep failing
with an overflow report on this base, and the script prints a loud note when it begins to verify, so it can be
promoted to the proven list after PR #16 merges. No source change was made here to avoid duplicating that fix.

### 8.2 Independent adversarial read

See ACCEPTANCE.md, "Mathematical assurance" section, for the reviewer's findings and their disposition.
It is a review by a separate model session of the produced code, not the governance-required independent review.

## 9. Isolation architecture (NK-MATH-016) and project identity (NK-MATH-019)

- **Reference models** live in standalone Cargo workspaces (`reference-models/nokitty-mathref`,
  `verification/nokitty-kani`), each with its own `[workspace]` table and lockfile. Neither is a member of
  the product workspace, neither appears in `Cargo.lock`, and no product manifest names them.
- **Test-only inclusion.** `crates/nokitty-core/tests/math_differential.rs` compiles two reference source files
  into a test binary with `#[path]`. Integration tests are not part of any library, binary or release artifact.
- **Harnesses are `#[cfg(kani)]`.** An ordinary build of `nokitty-kani` is an empty library.
- **No test-only hooks were added to production code.** `kat-internal` is untouched.
- **Enforcement.** `scripts/check-math-isolation.sh` (negative-tested: a source mention and a manifest mention each
  make it fail) checks workspace members, `Cargo.lock`, manifests, non-test sources, and the default CLI dependency graph.

Canonical project description (for owner action B-6 and the later documentation PR):
"NoKitty is a free, open-source defensive cryptographic research and engineering project focused on
post-quantum cryptography, mathematical assurance, cryptographic resilience, and independently reproducible
security verification." It adds no licence restriction; Apache-2.0 is unchanged.

## 10. Owner-action register

| ID | Action | Why |
|---|---|---|
| O-M1 | Review and merge draft PR #16 first, or tell this lane to rebase onto it | Overlap; §1 |
| O-M2 | Approve the zero-cost CI job set in `math-assurance.yml` (new workflow; pinned actions, `contents: read`) | `AGENT_COORDINATION.md`: CI changes need Agent 01 review and owner approval for triggers |
| O-M3 | Decide whether Agent 03 should author the runtime-limit ADR (§6.3) | No runtime change without it |
| O-M4 | Done 2026-12-10: `csrc.nist.gov` and `nvlpubs.nist.gov` were added to the session environment's allowed hosts (owner-approved) | Errata and standards PDFs now read |
| O-M5 | Assign independent review of this scope to Agent 03 | NK-MATH-020 |
| O-M6 | Repository description and topics (existing B-6) | Owner-controlled settings |
| O-M7 | No expenditure was incurred or is anticipated | Free runners and open-source tools only |
