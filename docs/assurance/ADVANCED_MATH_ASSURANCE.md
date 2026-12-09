# Advanced Mathematical Assurance (NK-AMATH)

| Field | Value |
|---|---|
| Requirements | NK-AMATH-001 to NK-AMATH-020 ([REQUIREMENTS.md](../../REQUIREMENTS.md)). Status is tracked in [ACCEPTANCE.md](../../ACCEPTANCE.md), section "Advanced mathematical assurance (NK-AMATH)". |
| Status | PROPOSED. Written by the implementing lane under the owner directive NK-AMATH of 2026-12-09. Not independently reviewed (NK-AMATH-015). |
| Base | Branch `claude/gracious-johnson-ob2jel`, stacked on draft PR #16 (`claude/affectionate-volta-5lnhi1`). Written against `09f8fa2`. PR #16's later heads are merged in: `0fbe807` (mutation testing; its code changes are test-only) and `2fda26f`, which contains `main` with PR #18 (PR #16's merge `229815c`) and PR #16's fuzzing, supply-chain and release-workflow commits; and `d1d453c`, which adds PR #16's Kani crate (O-4), facade examples and doctests, and PR #16's fixes for the macOS linkage test and the Miri time limit. |
| Extends | Draft PR #17, NK-MATH (`claude/ecstatic-hamilton-m7veap`), unmerged. Inspected at `4d427d3ee4b9…7848`; re-checked at `1f51a8a678e1…a4c9`, `7af28fcf5dc4…1ba3` and `b1175eac3a64…35cf`. This repository uses SHA-256 object IDs. See §1.3. |
| Code | [`verification/nokitty-amath`](../../verification/nokitty-amath/): verification only. No product crate depends on it. |

The verification codes P, S, G, C, K and U are those of
[STANDARDS_REGISTER.md](../architecture/STANDARDS_REGISTER.md) §0. Code **E** means "executed in this session":
the command is in §11 and the result in ACCEPTANCE.md.

## 1. Scope and reconciliation

### 1.1 What this work is

The directive asks which advanced mathematics gives NoKitty a measurable defensive benefit. §2 answers that
discipline by discipline. One verification crate implements the parts that are authorized now. No
production code changes. No cryptographic algorithm, parameter, limit, format, protocol or runtime
behaviour is added or changed.

Everything implemented analyses NoKitty's own decision procedures, and the production code is the object
of analysis:

- `KeyState::permits`, `is_edge`, `transition`, `Policy::evaluate` and `recovery::Config::authorize` are
  executed on every element of finite domains.
- The two compare-and-swap loops are modelled statement by statement. A test pins the model to their
  source text (§5.3).

No second specification has to be kept in step with the code, so there is no refinement gap between model
and implementation, except where §5.3 states one.

### 1.2 Baseline (what existed at `09f8fa2`)

| Area | State before this work | Owner | NK-AMATH action |
|---|---|---|---|
| Security model | [MATHEMATICAL_SECURITY_MODEL.md](../../specifications/MATHEMATICAL_SECURITY_MODEL.md) (MSM): notions (§3), decision function and Lemmas 1 to 8 (§4, §5), lifecycle Lemma 9 (§6), threshold recovery (§7), nonce bound `q(q-1)/2^97` (§3.4) | Agent 03 | Used as the specification. Lemma 9 is machine-checked against the code (§5.4). The nonce bound is sharpened to a two-sided enclosure (§5.1). |
| Threat model | [THREAT_MODEL.md](../../THREAT_MODEL.md) assumptions A1 to A7 | Agent 03 | Delta A8 to A10 proposed in §6. The file itself is not edited. |
| Executable models | `reference-models/nokitty-refmodel`, its port, exhaustive state × operation × algorithm tests | Agent 03 | Not duplicated |
| Adversarial and empirical testing (PR #16) | Property tests, fuzzing, Miri, ASan, TSan, public-API snapshot, ACVP and KAT subsets. The `diff_refmodel` oracle compares `Policy::evaluate` with the reference model. | Agents 01, 02 | Not duplicated. TSan covers the FFI boundary empirically; §5.3 covers the two CAS loops exhaustively within bounds. |
| Concurrency evidence for `InvocationBudget` | An 8-thread contention test ([AUTHENTICATED_ENCRYPTION.md](../../specifications/AUTHENTICATED_ENCRYPTION.md) §2 item 2) | Agent 02 | Extended to every interleaving within bounds under a weak-memory abstraction (§5.3) |
| Kani, Lean, models of Z_q, Compress and rounding, union-bound and usage-limit calculator, policy-lemma checks | Not on this base. Present in draft PR #17 (NK-MATH). PR #16 later added a second Kani crate at the same path (`2f6074f`; in this stack since `d1d453c`; O-4). | Agent 01 lane | Not duplicated by this work (§1.3) |
| Evidence-confidence classes | Not on this base. NK-DEF's crate `nokitty-assess` has them. It reached `main` through PR #18 at 2026-12-09T06:58:41Z (merge commit `83b8526978fa…d192`), after this work began, and this branch through PR #16's merge `229815c`. | NK-DEF lane | Reviewed read-only (§1.5, O-3). A regression guard is the NK-DEF lane's to add (AM-14, OA-10). |
| CBOM, inventory, operational migration and recovery | Specifications only ([SUBSYSTEMS.md](../architecture/SUBSYSTEMS.md)) | Agent 03 | Graph and optimization deferred (AM-12, AM-13) |

### 1.3 Relationship to NK-MATH (draft PR #17)

PR #17 was opened at 2026-12-09T06:32Z, after this work's first repository inspection. It was found
during reconciliation, and this work was then re-scoped:

- the crate was renamed from `nokitty-math` to `nokitty-amath`;
- this document was placed under `docs/assurance/`, beside NK-MATH's documents;
- capabilities that NK-MATH already provides were left out, or are kept for the reason stated below.

The two pull requests touch disjoint paths except `ACCEPTANCE.md`, which PR #17 began to append to at
`dd3fef9`; both append. (An earlier version of this sentence also named `CHANGELOG.md`. PR #17 has never
changed it.)

| Topic | NK-MATH (PR #17 at `4d427d3`) | NK-AMATH (this work) | Resolution |
|---|---|---|---|
| Collision probability | `B(q,b) = q(q-1)/2^(b+1)` for `N = 2^b`, as a `u128` dyadic rational. An upper bound only (its plan §6.1). | A two-sided enclosure for every `N >= 1`: union bound C1, lower bounds C2, approximation error C3, and the exact value when affordable. Arbitrary precision. | Complementary. A lower bound is what makes "provably exceeds" verdicts possible, including F-1's violation claim. The shared formula is kept as an N-version check: NK-AMATH reproduced all 30 rows of NK-MATH's `max_invocations.txt` (16), `collision_bounds.txt` (9) and `birthday_exact.txt` (5) exactly, and rejected a row altered by one (ACCEPTANCE.md rows M10, M11). `examples/nkmath_crosscheck.rs` reproduces the check. A permanent differential test belongs in the first change after both merge (OA-3). |
| Usage limits | Largest `q` with `B <= 2^-t`. Fleet bound `k * B` for `k` keys. | Advisory calculator: four separated bases, verdict precedence (the mandatory limit first), several holders of one key (F-1), JSON and text output. | Different questions: many keys (NK-MATH) against many holders of one key (NK-AMATH). |
| `InvocationBudget` | Kani harness K02, single-threaded ("the concurrent bound is covered by the module's thread test") | Every interleaving of up to 3 threads × 2 calls, with stale reads and spurious CAS failure | Complementary. This is the concurrent half. |
| Policy | NK-MATH-011: Lemmas 2, 3, 5, 6 and 7 over the built-in profiles and their single-step restrictions | `evaluate` allows exactly when gates G0 to G7 all hold, in both directions, composed with every lifecycle state, origin and key-algorithm match, under 6 policies | Complementary. NK-MATH checks lemma properties. This checks functional equivalence with [POLICY_ENGINE.md](../../specifications/POLICY_ENGINE.md) §5, including the converse: no spurious denial. |
| Lifecycle | none | Lemma 9 with the documented height function; specification tables equal to the code; maximal paths; temporal properties; observation O-1 | New |
| Recovery | none | Minimal cut sets of the production `authorize`; finding F-2 | New |
| Theorem prover | Lean 4.20.0, core library only (`formal/lean`) | None added; Lean is blocked in this session (§9) | Extend NK-MATH's project, not a second one. The integer form of C1 (§5.1) needs no probability library, so NK-MATH's stated reason for deferring a birthday-bound proof (its plan §7) does not apply to it (OA-4). |
| Standards, PQ and statistics registers | `docs/assurance/MATH_STANDARDS_AND_ASSUMPTIONS.md`, `PQ_RESEARCH_REGISTER.md`, `STATISTICAL_ASSURANCE_METHODOLOGY.md` | Not duplicated. §8 adds only rows those registers lack. | Reuse |

Re-check at PR #17's head `1f51a8a678e1` (2026-12-09T07:12Z). Its two newer commits only narrow Kani harness
bounds: `verification/nokitty-kani/src/harnesses.rs`, `scripts/math-verify.sh` and `MATH_ASSURANCE_PLAN.md`.
The three fixtures are byte-identical to those at `4d427d3`, and the cross-check still agrees on all 30 rows
(ACCEPTANCE.md row M10). The next commit, `7af28fcf5dc4` (07:18Z), changes only `harnesses.rs`. The fixtures
are still identical, and the cross-check gives the same result.

Re-check at `b1175eac3a64` (07:43Z), which merges `main` into PR #17. Its three new commits:

- `1e00938` adds Kani results, among them a counterexample: `oid::encode` overflows at `oid.rs:59`
  (`push(arcs[0] * 40 + arcs[1])` on `main`). PR #17's ledger says that PR #16 fixes it. This branch's
  base has the fix: at `2fda26f`, `encode` forms that sum with `checked_add` and rejects every
  subidentifier above `MAX_ARC_VALUE`.
- `dd3fef9` records NK-MATH-001 to NK-MATH-020 in PR #17's `ACCEPTANCE.md`.
- `64e82d6` stops tracking Lean build output and, in its own words, corrects overclaims.

The fixtures are byte-identical to those at `4d427d3`, and the cross-check again agrees on all 30 rows
(M10). The table above still holds at this head: K02 is single-threaded, NK-MATH-009 is an upper bound
only, and the Lean project uses Lean 4.20.0 core.

PR #16 has since added its own Kani crate (`2f6074f` at 09:29Z, completed in `3a05246`; in this stack since
`d1d453c`). It sits at NK-MATH's path, `verification/nokitty-kani`, under the same package name, and its
harnesses overlap NK-MATH's. This work adds no Kani code. The collision is recorded as O-4 for the owner.

Observation on PR #17 at `4d427d3`, still true at `1f51a8a`: its plan cites an ACCEPTANCE.md section
"Mathematical assurance (NK-MATH)" (header and §8.2), but its diff does not modify ACCEPTANCE.md. NK-MATH's
evidence was therefore not in the ledger. `dd3fef9` resolved this.

### 1.4 Where this work departs from the directive

| # | Directive | Position taken | Reason |
|---|---|---|---|
| D-1 | Conceptual layout `research/{mathematics, probability, graph-theory, ...}`, `formal/{...}` | One crate, `verification/nokitty-amath`. No new top-level directories. | The directive forbids empty directories. Disciplines are not components. PR #16 and PR #17 already define `verification/`, `reference-models/` and `formal/`. |
| D-2 | Evaluate TLA+/TLC and Alloy for temporal properties | Not adopted for these models (§9) | The production functions run inside the checker, so there is no specification-to-code gap to bridge. The state spaces are small (§5.3, §5.4). A JVM toolchain would add maintenance with no added coverage. |
| D-3 | Loom "where technically justified" | Rejected (§9) | `loom` 0.7.3 depends unconditionally on `tracing`, which the workspace dependency policy forbids. Loom also needs `cfg(loom)` substitutes in production code. |
| D-4 | Bayesian inference for assessments | Not implemented | No calibration data exists. The directive itself says to use explicit classes first; NK-DEF owns those, and PR #18 implements them (§1.5). |
| D-5 | Dependency-graph and migration-optimization models | Deferred (AM-12, AM-13) | Their benefit lies in analysing real inventories, and the inventory schema is an Agent 03 contract that does not exist yet. Algorithms over a synthetic schema would fix a data model that nobody approved. The algorithms themselves are standard (Tarjan 1972; Kahn 1962) and cheap to add once the schema exists. |
| D-6 | Machine-checked theorem proofs | Written proofs (§5.1), plus exhaustive checks on bounded domains, plus complete enumeration of the finite lifecycle system | Lean could not be installed in this session (§9). A proof file that was never checked would be a placeholder, which the directive forbids. |

### 1.5 Relationship to NK-DEF (PR #18)

PR #18 (`nokitty assess`; ADR-0201, accepted by the owner) was merged into `main` after this branch's base
was taken. It entered this stack when PR #16 took in `main` (`229815c`). Its finding model already
implements the explicit classifications that directive Part 14 asks for first, so NK-AMATH does not build a
second one. It was reviewed read-only at `main` `83b8526978fa` and re-checked at PR #16's `2fda26f`. The
crate differs between the two only in a lint allowance in `tests/common.rs` (ACCEPTANCE.md rows M16 and M17):

| Directive requirement (Parts 14, 18) | `nokitty-assess` | Reading |
|---|---|---|
| Explicit classes before any probability | `Classification` in `src/finding.rs` has six variants: confirmed weakness, potential weakness, informational, unsupported configuration, unknown, incomplete inspection | Met. "Incomplete inspection" says that no findings there means nothing, which is the directive's "a missing observation does not establish absence". |
| No invented probabilities or readiness percentages | The crate has no floating-point type and no probability, percentage, calibration, likelihood or Bayes term. The search exits 1, and a positive control matches 6 files. | Met |
| A heuristic confidence is not a calibrated probability | `Confidence` is an ordinal: low, medium, high | Met in the code. The documentation does not say that the scale is uncalibrated (O-3). |
| No claim of perfect detection from limited data | ASSESSMENT.md §7: 15 true positives, 0 false positives and 0 false negatives on 24 synthetic cases, with the statement that this is not an accuracy measurement | Met. O-3 quantifies how little the result can support. |

## 2. Work-package register

Classes are the directive's: REQUIRED NOW, REQUIRED AFTER EXISTING DEPENDENCIES, AUTHORIZATION REQUIRED,
RESEARCH ONLY, DEFERRED, REJECTED AS UNNECESSARY.

| ID | Discipline (directive part) | Defensive problem in NoKitty | Already covered by | Class | Result or reason |
|---|---|---|---|---|---|
| AM-01 | Computational algebra, number theory (5.1, 5.2) | Checking the standards' arithmetic | NK-MATH WP-03 (Z_q, Compress, rounding) | REJECTED AS UNNECESSARY | Duplicate |
| AM-02 | Geometry of numbers (5.3) | Understanding lattice assumptions A1 and A2 | MSM §2–3; NK-MATH PQ register R2, R5 | RESEARCH ONLY | No attack or estimator tooling (directive restriction) |
| AM-03 | Probability: collision enclosure (5.4, 9) | Two-sided, rigorous nonce-collision probabilities. A pure upper bound cannot prove that a usage pattern is unsafe. | NK-MATH: upper bound only | REQUIRED NOW | Implemented (§5.1) |
| AM-04 | Numerical analysis (5.5) | No security verdict may rest on floating point | — | REQUIRED NOW | Implemented (§4) |
| AM-05 | Safety-budget calculator (10) | Explaining SP 800-38D limits and multi-holder use (F-1) | — | REQUIRED NOW | Implemented (§5.2) |
| AM-06 | Temporal logic, state transitions (5.7, 7) | Lifecycle safety and liveness against the specification | MSM §6 prose proof; refmodel tests | REQUIRED NOW | Implemented (§5.4) |
| AM-07 | Concurrency (8) | Lost updates in the budget; resurrection of retired keys | 8-thread test; TSan (FFI) | REQUIRED NOW | Implemented (§5.3) |
| AM-08 | Logic: policy and lifecycle composition (5.6, 15) | The authorization boundary admits exactly the specified requests | NK-MATH-011 (lemmas); `diff_refmodel` (sampled) | REQUIRED NOW | Implemented (§5.5) |
| AM-09 | Reliability theory (5.11, 13) | Hidden single points of failure in threshold recovery | — | REQUIRED NOW | Implemented (§5.6) |
| AM-10 | Composition and assumptions register (6) | Stating which primitive assumptions each NoKitty obligation rests on | MSM §3, THREAT_MODEL A1–A7 | REQUIRED NOW, as a proposal | §6. Normative adoption is AUTHORIZATION REQUIRED (Agent 03). |
| AM-11 | Type theory (5.8) | Invalid key states, forged grants | Rust types: `Grant` and `Secret` cannot be forged (compile-fail doctests, MSM Lemma 7) | REJECTED AS UNNECESSARY | No new mechanism needed |
| AM-12 | Graph theory (5.9, 11) | Dependency and migration impact | — | REQUIRED AFTER EXISTING DEPENDENCIES | Inventory/CBOM schema (Agent 03, NK-PRO-011) |
| AM-13 | Optimization (5.10, 12) | Affordable migration ordering | — | REQUIRED AFTER EXISTING DEPENDENCIES | AM-12 plus a cost model. Exhaustive enumeration will be the oracle for small instances. |
| AM-14 | Decision theory, Bayesian statistics (5.12, 14) | Uncertainty in assessments | NK-DEF `nokitty-assess` (PR #18; in this stack since `229815c`) | REQUIRED AFTER EXISTING DEPENDENCIES | Explicit classes first: met by PR #18 (§1.5). Probabilities only after calibration data exists. A guard against numeric probabilities belongs in `nokitty-assess`, next to the code it constrains, and is the NK-DEF lane's to add (OA-10). Placed in this crate, it would fail another lane's later, calibrated change. |
| AM-15 | Information theory (5.13, 16) | Correct reading of entropy claims | [RANDOMNESS.md](../../specifications/RANDOMNESS.md) (no SP 800-90C claim) | RESEARCH ONLY | No production RNG work. Statistical tests are not proof of unpredictability. |
| AM-16 | Complexity theory (5.14) | Meaning of security categories | MSM §2 | RESEARCH ONLY | No code |
| AM-17 | Stochastic processes (5.15) | Time-dependent risk | — | REJECTED AS UNNECESSARY | No justified transition rates exist. A Markov model would invent them. |
| AM-18 | Statistical learning (5.16) | Classifier error rates | — | REJECTED AS UNNECESSARY | No machine learning; the rules are deterministic |
| AM-19 | Abstract interpretation, semantics (15) | Validation bypass, secret flows | Rust ownership and types, `forbid(unsafe_code)` outside `ffi/`, compile-fail doctests | DEFERRED | No defect hypothesis that the type system leaves open. Revisit when FFI or format parsers grow. |
| AM-20 | Quantum information (17) | Threat timing for migration | NK-MATH PQ register R4, R7, R8 | RESEARCH ONLY | §8.1 |
| AM-21 | Experimental design (18) | Benchmark and leakage statistics | NK-MATH statistical methodology | REJECTED AS UNNECESSARY | Duplicate. The dudect prohibition stays. |
| AM-22 | Advanced cryptographic mathematics (19) | Future mechanisms | — | RESEARCH ONLY | §8.2 |
| AM-23 | Theorem proving (20) | Unbounded versions of §5.1 | NK-MATH Lean project | REQUIRED AFTER EXISTING DEPENDENCIES | PR #17 merge; a Lean toolchain where the session policy allows it (OA-4) |
| AM-24 | Reproducibility (24) | Independent re-execution | — | REQUIRED NOW | Implemented (§11) |
| AM-25 | Isolation and cost (22, 26) | Keep research out of the product | `check-no-research.sh`, dependency-policy test | REQUIRED NOW | Implemented (§3.2, §12) |

### 2.1 Work-package details

The fields that the directive's Part 4 requires, for the implemented packages. "Paths" are relative to
`verification/nokitty-amath/`.

| Field | AM-03/04 Collision enclosure, numerics | AM-05 Safety budget | AM-07 Concurrency |
|---|---|---|---|
| Objective | Exact or rigorously enclosed `P(collision)` for any `N`, `n` | Read-only verdicts on AES-GCM nonce budgets | Correctness of both CAS loops under every interleaving |
| Formal definition | §5.1 | §5.2 | §5.3 |
| Assumptions | A8: uniform, independent samples | A8, A9 | A10 (single-location coherence and RMW atomicity) |
| Standards | — | SP 800-38D §8, §8.3, §5.2.1.1 (S) | C++20 [intro.races], [atomics.order] (K) |
| Literature | Birthday problem; Boole's inequality (textbook, K) | MSM §3.4 references | Herlihy and Wing 1990; Lahav et al. 2017 (K) |
| Implementation, paths | `src/{nat,ratio,collision}.rs`; `tools/collision_reference.py` | `src/budget.rs`, `examples/aead_budget.rs` | `src/explore.rs`, `tests/cas_protocols.rs` |
| Dependencies | `std` only | `nokitty-core` (constant) | `nokitty-core`; production source text through `include_str!` |
| Input and output domains | `N >= 1`, `n >= 0`, both unbounded naturals; output an exact rational | Holders 1 or more; nonce bits 1 to 256; targets in `(0, 1]` | ≤ 3 threads, ≤ 2 calls each, limits 0 to 4, every target state |
| Precision | Exact. Displayed decimals are rounded outward. | Exact | Not applicable |
| Verification | §5.1 proofs; exhaustive checks; independent Python reference (E) | 9 tests (E) | 5 tests; pinned state-space sizes (E) |
| Negative tests | `N = 0`, cost bound exceeded, outside C3's domain | No holders, bad nonce lengths, missing or loose targets | Seeded non-atomic variants, which must be found |
| Failure conditions | Errors, never numbers, outside the domain | `BudgetError` | `Violated` or `BoundExceeded` both fail the test |
| Security limitations | A8 is an assumption about the DRBG (A4) | Advisory; changes no limit | Bounded; source pinning, not compiler semantics |
| Performance and resources | 0.41 s (bounds) and 0.05 s (reference), debug build | 0.01 s | 1.43 s, 184,848 states in total |
| Cost | $0 | $0 | $0 |
| Agent and review | Agent 01 lane; review by Agent 03 | same | same, plus Agent 02 for the code correspondence |
| Acceptance | NK-AMATH-004, -005 | NK-AMATH-006 | NK-AMATH-003 |

| Field | AM-06 Lifecycle | AM-08 Policy composition | AM-09 Recovery reliability |
|---|---|---|---|
| Objective | Lemma 9 and temporal properties hold for the code | `evaluate` allows exactly the conjunction of G0 to G7 | Minimal cut sets and exact failure probability of threshold recovery |
| Formal definition | §5.4 | §5.5 | §5.6 |
| Assumptions | None beyond the code | The enumerated policies and providers | Compromise probabilities are inputs, not measurements |
| Standards | SP 800-57 Part 1 states (S, informative) | POLICY_ENGINE §5 (normative, internal) | RECOVERY_ENGINE §3 |
| Literature | Model checking (Baier and Katoen 2008, K) | — | Fault trees, coherent systems (Barlow and Proschan 1975; NUREG-0492, K) |
| Implementation, paths | `tests/lifecycle_model.rs` | `tests/lifecycle_model.rs` | `src/reliability.rs`, `tests/recovery_reliability.rs` |
| Dependencies | `nokitty-core` | `nokitty-core` | `nokitty-core` |
| Input and output domains | All 7 states, 4 actors, 14 operations | 1,023,120 requests | Up to 20 components (2^20 subsets) |
| Precision | Not applicable | Not applicable | Exact rationals |
| Verification | 6 tests (E) | 1 test (E) | 4 tests (E) |
| Negative tests | Spec tables are parsed, so a document edit is detected | Mismatch in either direction fails | Invalid configurations; more than 20 components refused |
| Failure conditions | Assertion with the offending edge or path | Assertion with the request | `AssessError` |
| Security limitations | Lifecycle function only; no storage | Six policies, four providers | Structural; organizational independence is not visible |
| Performance and resources | 0.49 s for the file | Included | < 0.01 s |
| Cost | $0 | $0 | $0 |
| Agent and review | Agent 01 lane; Agent 03 | same | same |
| Acceptance | NK-AMATH-002, -013 | NK-AMATH-011 | NK-AMATH-009 |

## 3. Implementation

### 3.1 Crate layout

| Module or file | Content |
|---|---|
| `src/nat.rs` | Arbitrary-precision natural numbers (32-bit limbs): long division, integer square root (Newton), binary GCD, decimal I/O |
| `src/ratio.rs` | Exact non-negative rationals: field operations, order by cross-multiplication, exact `floor(log2)`, outward-rounded scientific notation |
| `src/collision.rs` | §5.1: union bound, lower bounds, approximation error, exact value under a cost bound, enclosure, largest admissible sample count, `e^-x` bounds |
| `src/budget.rs` | §5.2: the advisory calculator, its JSON and text output |
| `src/explore.rs` | Breadth-first explicit-state checker: state invariant, step invariant, terminal condition, `AG EF terminal`, shortest counterexample, hard state bound |
| `src/reliability.rs` | §5.6: monotonicity check, minimal cut sets, exact failure probability, binomial tail, recovery assessment |
| `examples/aead_budget.rs` | Command-line front end to the calculator: exit 0 within budget, 1 for any other verdict, 2 for usage errors |
| `examples/nkmath_crosscheck.rs` | Reproduces the NK-MATH fixture cross-check of §1.3 from a directory of PR #17's fixtures |
| `tools/collision_reference.py` | Independent reference (Python standard library only) and the generator of `tests/fixtures/collision_reference.txt` |
| `tests/*.rs` | 34 integration tests; with 15 unit tests, 49 in all |

### 3.2 Isolation

`tests/isolation.rs` parses the committed `Cargo.lock` and asserts two things:

- no package depends on `nokitty-amath`;
- `nokitty-amath` depends on nothing but `nokitty-core`, so it adds no third-party code.

The crate is a workspace member, like `verification/nokitty-properties`, so that `cargo test --workspace`
and the existing CI job run it. Membership adds one `[[package]]` entry to `Cargo.lock` and nothing else
(ACCEPTANCE.md row M3). It is not a dependency of the CLI or the facade, so `check-no-research.sh` and the
release graph are unaffected.

## 4. Numerical policy (NK-AMATH-005)

### 4.1 Rule

No security verdict depends on floating point. Every number that enters a comparison is an exact
rational. Decimal output is for people only and is rounded outward: the lower end down, the upper end up.

### 4.2 Exact arithmetic and its bounds

- **Representation.** `Nat` has no fixed width, so there is no overflow. `Ratio` keeps numerator and
  denominator, so there is no underflow: `union_bound(2, 2^4096) = 2^-4096` exactly, and its `floor(log2)`
  is computed exactly (test `extreme_inputs`).
- **Cancellation.** `1 - prod(1 - k/N)` is evaluated as `(N^n - ff(N,n)) / N^n` on integers, so the
  difference is exact. For `N = 2^96` and `n = 2` the result is exactly `2^-96`, where binary64 gives
  `1 - (1 - 2^-96) = 0` (test `no_catastrophic_cancellation`).
- **Cost bound.** The exact value needs about `n log2 N` bits. It is computed only below
  `DEFAULT_EXACT_LIMIT_BITS = 2^16`. Above that the result is the enclosure `[L, min(mu, 1)]`, which C1
  and C2 make rigorous, and an error says so where an exact value was requested. Nothing is silently
  approximated.
- **Domain errors.** `N = 0` is an error in every function. A target outside `(0, 1]` is an error. C3
  outside its domain returns "no bound", not a number.
- **Independent agreement.** The fixture comes from Python's own big integers and `Fraction`. They use a
  different algorithm for the exact value (a product of `1 - k/N`) and binary search instead of the closed
  form for `n_max`. The Rust results equal the fixture as rationals (25 probability rows, 18 of them exact;
  7 target rows), and the generator reproduces the committed fixture byte for byte (§11).

## 5. Formal statements, proofs and checked results

### 5.1 Collision probability (NK-AMATH-004)

**Model.** `n` values are drawn independently and uniformly from a set of size `N >= 1` (assumption A8).
Let `ff(N, n) = N(N-1)...(N-n+1)`, which is zero for `n > N`. Then

```text
P(N, n) = 1 - ff(N,n)/N^n,   mu = n(n-1)/(2N),   nu = n(n-1)(2n-1)/(6N^2).
```

**C1 (union bound).** `P <= mu`.

*Proof (integer form).* Let `D_n = N^n - ff(N,n)`, the number of `n`-tuples with a repeated value. An
`(n+1)`-tuple has a repeat exactly when either:

- its first `n` entries do (`D_n * N` tuples), or
- they are distinct and the last entry equals one of them (`ff(N,n) * n` tuples).

So `D_{n+1} = N D_n + n ff(N,n)`. Claim: `2 D_n <= n(n-1) N^(n-1)` for `n >= 1`.

- Base: `D_1 = 0`.
- Step: `2 D_{n+1} = N (2 D_n) + 2n ff(N,n) <= n(n-1) N^n + 2n N^n = (n+1) n N^n`, using `ff(N,n) <= N^n`.

Dividing by `N^n` gives `P <= mu`. ∎ Only natural-number arithmetic is used; no probability theory.
Checked for every `1 <= N <= 40` and `0 <= n <= N+2` (940 cases, including the recurrence against the
definition).

**C2 (lower bounds).** `P >= 1 - e^-mu >= L := (mu + mu^2/2) / (1 + mu + mu^2/2)`, and `P = 1` if `n > N`.

*Proof.* For `n > N` the pigeonhole principle gives `P = 1`. Otherwise:

- `1 - x <= e^-x` gives `prod(1 - k/N) <= exp(-sum k/N) = e^-mu`.
- `e^mu >= 1 + mu + mu^2/2` for `mu >= 0` (the Taylor series has non-negative terms), so
  `e^-mu <= 1/(1 + mu + mu^2/2) = 1 - L`. ∎

**C3 (approximation error).** If `2(n-1) <= N`, then `0 <= P - (1 - e^-mu) <= nu`.

*Proof.* Let `x_k = k/N <= (n-1)/N <= 1/2`.

1. `g(x) = ln(1-x) + x + x^2` has `g(0) = 0` and `g'(x) = x(1-2x)/(1-x) >= 0` on `[0, 1/2]`, so
   `ln(1 - x) >= -x - x^2` there.
2. Hence `prod(1 - x_k) >= e^-mu * e^-s` with `s = sum k^2/N^2 = (n-1)n(2n-1)/(6N^2) = nu`.
3. So `e^-mu - prod(1 - x_k) <= e^-mu (1 - e^-nu) <= nu`.

The lower inequality is C2. ∎

**Admissible sample count.** The largest `n` with `mu(n) <= t` is `n_max = floor((1 + isqrt(4K+1)) / 2)`
with `K = floor(2Nt)`.

*Derivation.* `n(n-1)` is an integer, so `mu <= t` holds exactly when `n(n-1) <= K`, that is when
`(2n-1)^2 = 4n(n-1) + 1 <= 4K + 1`, that is when `2n - 1 <= isqrt(4K+1)`. `mu` is non-decreasing in `n`,
so the admissible set is `{0, ..., n_max}`.

**Bounds on `e^-x`.** For `0 <= x <= 1` the terms `x^i/i!` do not increase, so consecutive partial sums of
the alternating Taylor series bracket `e^-x` (Leibniz criterion).

**Checked results (E).** Every test below holds; ACCEPTANCE.md rows M4 and M5 record the runs.

| Test | Domain | What it checks |
|---|---|---|
| `union_bound_induction_statement_holds_for_all_small_cases` | `1 <= N <= 40`, `0 <= n <= N+2` | C1 integer form and the recurrence |
| `enclosure_contains_the_exact_value_on_the_whole_small_domain` | `1 <= N <= 64`, `0 <= n <= N+2` (2,272 cases) | `L <= P <= min(mu, 1)` |
| `approximation_error_bound_holds` | `N` in {2, 3, 10, 64, 365, 1000, 4096}, every `n` with `mu <= 1` (190 cases) | C2 and C3 with rational bounds on `e^-mu` |
| `probability_is_monotone_in_samples` | `N` in {5, 50, 365} | `P` non-decreasing in `n`, reaching 1 |
| `admissible_sample_count_is_tight` | `N` in {1, 365, 2^64, 2^96, 2^255}, 6 targets | `mu(n_max) <= t < mu(n_max + 1)` |
| `extreme_inputs`, `no_catastrophic_cancellation` | `N = 2^4096`; `n > N`; `n` beyond `u64`; `N = 0` | No overflow, underflow or silent result |
| `every_reference_value_is_reproduced_exactly` | 25 + 7 fixture rows | Exact equality with the independent reference |

### 5.2 Safety-budget calculator (NK-AMATH-006)

**Bases.** Every number in an assessment carries one of four bases, and they are never mixed:

| Basis | Meaning | Example |
|---|---|---|
| `standard-mandatory` | A "shall" of a standard | SP 800-38D §8.3: at most 2^32 invocations per key with random IVs |
| `mathematical-bound` | Proven here, computed exactly | The enclosure of §5.1 |
| `implementation-policy` | Chosen by NoKitty or the operator | Equal per-holder share `floor(2^32/m)` |
| `user-assumption` | Asserted by the user | A target for a non-standard nonce scheme |

**Verdict precedence.**

1. `exceeds-mandatory-limit` if the total over all holders exceeds 2^32. This is decided before any
   probability is considered.
2. `exceeds-probability-target` if the proven lower bound exceeds the target.
3. `within-budget` if the proven upper bound is at most the target.
4. `indeterminate` otherwise. The calculator never rounds an enclosure into a verdict.

A user target may be stricter than SP 800-38D §8's 2^-32, never looser.

**Results for AES-GCM with random 96-bit IVs (E).**

| Statement | Value |
|---|---|
| Enclosure at `q = 2^32` | `2^-33 (1 - 2^-31) < P <= 2^-33 (1 - 2^-32)` |
| Margin | Twice the upper bound is still below the 2^-32 target. AE.md §2's "about 2^-33" is confirmed as a rigorous enclosure. |
| Union-bound capacity for the 2^-32 target | `n_max = 6,074,001,000 > 2^32`. The mandatory limit binds, not the probability target. |
| Precedence | `2^32 + 1` invocations: `exceeds-mandatory-limit`, although `P` is still about `2^-33` |
| Two holders of one key at `2^32` each | `exceeds-mandatory-limit`. The proven lower bound is above `2^-32` (`floor(log2 L) = -32`), so §8 is violated as well. This is F-1 quantified. |
| Remedy | Equal share `floor(2^32/m)` per holder: `within-budget` for every `m` from 1 to 64; one more invocation per holder breaks §8.3 |
| 64-bit random nonces, 2^-32 target | `n_max = 92,682` |

### 5.3 Concurrency: the two CAS loops (NK-AMATH-003)

**Objects.**

- `InvocationBudget::reserve` (`nokitty-core/src/aead_limits.rs`): a `Relaxed` load, then a
  `compare_exchange_weak` (`AcqRel`/`Relaxed`) loop that increments the counter if it is below the limit.
- `StateCell::transition` (`nokitty/src/keys.rs`): an `Acquire` load, then `transition(from, to,
  Actor::Owner)`, then a `compare_exchange_weak` (`AcqRel`/`Acquire`) loop on the state byte.

**Memory-model abstraction (assumption A10).** Each loop accesses exactly one atomic location; everything
else it reads is thread-local or immutable (the budget's limit). For one location, the C++20 model that Rust's atomics follow (K, §10)
imposes three things, whatever the memory ordering, `Relaxed` included:

1. a total modification order (MO) of the writes;
2. coherence: along a thread's program order, the MO position observed never moves backwards, and a
   thread's write is MO-later than anything the thread observed before it;
3. RMW atomicity: a successful compare-exchange reads the MO entry immediately before its own write.

`compare_exchange_weak` may also fail spuriously.

**Model.** The state is the MO history built so far, plus per thread a program counter, a local copy and a
*floor* (the MO index of the newest entry the thread has read or written).

- A load or a failed CAS returns any entry at or after the floor, stale ones included, and raises the
  floor to it.
- A successful CAS requires the newest entry to equal the expected value; it appends the new value.
- A spurious failure is a failed CAS that returned the expected value.

**Soundness.** Every real execution is among the explored runs. Give each event a position: for a write
its MO index, for a read the MO index of the write it read.

- Rules 1 to 3 make positions non-decreasing along program order (strictly increasing into a write),
  along reads-from, along MO, and from a read to every MO-later write.
- So the relation of program order, reads-from, MO and from-reads on the location is acyclic. Any cycle
  would have constant position; it could then contain no write-entering edge, and program order on reads
  alone is acyclic.
- A linear extension of that relation is an interleaving in which every read returns the newest entry at
  its point.
- The model allows exactly that choice at every read and explores every scheduling, so it contains the
  execution.
- The stale reads it also allows are extra behaviours. They make the check more demanding, never less
  sound.

**Properties checked.**

| Loop | Property |
|---|---|
| Budget | B1: the history is `0, 1, 2, ...` (no lost or duplicated update) |
| Budget | B2: the counter never exceeds the limit |
| Budget | B3: the granted values are exactly `{1, ..., counter}` (each distinct, each increment granted) |
| Budget | B4: the history is never rewritten (a step invariant) |
| Budget | B5: at termination no thread is blocked, `min(limit, attempts)` reservations succeeded, and a refusal occurred only once the counter reached the limit |
| Cell | S1: every step of the history is an owner-allowed edge, so no key is resurrected |
| Cell | S2, S3: every `Ok` wrote `transition(previous, target)` on the entry it replaced; every `Err` is justified by an entry it read |
| Cell | Terminal: some sequential order consistent with each thread's program order reproduces every result. This is sequential consistency of the object; successful calls linearize at their CAS. |
| Both | `AG EF terminal`: from every reachable state a terminal state remains reachable, so there is no livelock trap. This is not a termination guarantee: an unfair scheduler can repeat spurious failures forever. |

**Bounds and sizes (E, deterministic and pinned in the tests).**

| Model | Configurations | States | Transitions | Terminal states | Max depth |
|---|---|---|---|---|---|
| Budget | 30 (1 to 3 threads × 1 or 2 calls × limits 0 to 4) | 9,596 | 33,572 | 151 | 16 |
| Cell | 2,794 (every pair and triple of single calls, every pair of two-call programs over all 7 targets, one 3-thread two-call race) | 175,252 | 356,997 | 11,294 | 17 |

**Non-vacuity.**

- Budget: replacing the CAS by load, test and plain store is caught. The shortest counterexample has
  history `[0, 1, 1]`, a lost update.
- Cell: the same change produces `Active -> Retired -> Retiring`. Retiring permits `Seal` again, so this
  is the resurrection the CAS prevents.

**Code correspondence.** `source_matches_the_model` compares the whitespace-normalized source of both loops,
the state encoding (`KeyState::ALL` order) and the absence of any other writer (`store`, `swap`,
`fetch_*`). Editing either loop fails the test until the model is reviewed.

**Limitations.** The bounds above. The correspondence is textual, not compiler semantics. The memory-model
rules are cited from model knowledge (K): `doc.rust-lang.org` and `eel.is` did not resolve from this
environment (OA-5). Per-holder budgets of *different* objects are not coordinated (F-1).

### 5.4 Lifecycle as a finite transition system (NK-AMATH-002, -013)

The system has the 7 states of `KeyState::ALL`, 4 actors, and edges given by `transition`. It is finite and
fully enumerated, so these results are complete for it, not bounded.

| Test | Result |
|---|---|
| `lemma_9_holds_for_the_documented_height_function` | MSM §6's height function, parsed from the document's table, strictly increases on every implemented edge. Consequence (2), NK-INV-014, also holds. |
| `specification_tables_match_the_code` | The edge tables of MSM §6 and [STATE_MODELS.md](../../specifications/STATE_MODELS.md) §5 equal `is_edge`. The actor table of STATE_MODELS.md §5 equals `transition`. The permission table of [KEY_LIFECYCLE.md](../../specifications/KEY_LIFECYCLE.md) §3 equals `permits` on all 7 × 14 pairs. The tables are parsed from the documents, so editing either side fails the test. |
| `every_maximal_lifecycle_ends_in_destroyed` | 16 maximal paths from Generated (longest 6 transitions) and 14 from Active (longest 5). All end in Destroyed. |
| `temporal_properties_of_the_actor_labelled_system` | From every state, `AG EF Destroyed` holds for the owner alone. Nothing reachable after Compromised permits a producing operation. Authorities can only restrict an Active key (`{Active, Revoked, Compromised}` for the trust authority, `{Active, Compromised}` for the recovery authority). |
| `permission_enlarging_edges_are_exactly_activation_and_early_compromise` | Observation O-1 (§7) |

### 5.5 Policy and lifecycle composition (NK-AMATH-011)

`expected_allow` restates POLICY_ENGINE §5, gates G0 to G7, as one conjunction. The test evaluates
`Policy::evaluate` on:

- 6 policies: both built-in profiles, and four permissive policies that vary the mode, the imported-key
  seal opt-in and `not_after`;
- 4 providers: accepted, accepted without capabilities, rejected version, research class;
- all 35 algorithms and 14 operations;
- 29 key variants: no key, or each of the 7 states × 2 origins × a matching or mismatching key algorithm;
- 3 clock values.

That is 1,023,120 requests. It asserts:

- `Allow` exactly when the conjunction holds;
- every grant covers what was asked and names the policy's id and version;
- an allowed key's state permits the operation, and a producing operation needs Active or Retiring;
- Destroyed keys are never used, and every other state occurs in some allowed request.

### 5.6 Recovery reliability (NK-AMATH-009)

The *components* are the authority keys and the keys that registered authorities. A set `S` of compromised
components is a *cut* if recovery is impossible even when every authority approves. The structure function
is the production `Config::authorize`; nothing is re-implemented. Monotonicity (a superset of a cut is a
cut) is checked exhaustively before cut sets are computed.

**R1.** Take `n` authorities with distinct keys and no registrars, and threshold `t`. The minimal cuts are
exactly the `(n - t + 1)`-subsets of the authority keys.

*Proof.* By RECOVERY_ENGINE R-5 and R-6, recovery succeeds exactly when the eligible (uncompromised)
authorities number at least `t`, that is when `|S| <= n - t`. ∎ Checked for `2 <= t <= n <= 7` (21
configurations).

**Exact probability.** With independent compromise probability `p` per component, `P(fail)` is computed by
enumerating all `2^m` compromise patterns through `authorize`. For R1 it equals the binomial tail
`P(Bin(n, p) >= n - t + 1)`, and the two computations agree exactly.

## 6. Assumptions and composition register (NK-AMATH-001, -012)

### 6.1 Proposed additions to THREAT_MODEL.md (Agent 03 to decide)

| ID | Assumption | Used by | If false |
|---|---|---|---|
| A8 | AES-GCM IVs are uniform and independent 96-bit values. This is a consequence of A4 that the mathematics needs stated on its own. | §5.1, §5.2 | The collision bounds do not apply. A biased DRBG can make collisions far likelier. |
| A9 | Every use of a set of AES key bytes is counted by one budget. This holds for generated keys (AE.md §2 item 3). For imported keys and keys derived by decapsulation it is the caller's obligation, under the opt-in. | §5.2 | §8.3 and §8 can both be violated (F-1) |
| A10 | Rust atomics on one location obey C++20 coherence and RMW atomicity, and the compiler implements them | §5.3 | The concurrency results do not transfer to the binary |

### 6.2 Composition register (v0.1 mechanisms)

The security notions and their published proofs are MSM's (§3). This table adds two things:

- the obligation NoKitty must discharge for each notion to apply;
- the evidence that it does, and what remains unestablished.

| Mechanism | Notion (MSM) | Assumptions | Composition dependency | NoKitty obligation and evidence | Not established |
|---|---|---|---|---|---|
| ML-KEM-768/1024 | IND-CCA2 (§3.1) | A1, A3, A4 | The shared secret feeds HKDF as a PRF (§3.3). The AEAD key is one-time only in a future format (§3.5). | Encapsulation-key modulus check, ACVP/KAT subsets (TESTING.md). A key derived from decapsulation is `Imported`, so sealing with it needs the opt-in (`ops.rs`, `derive_aead_key`). | Provider correctness (A3), side channels (R-3) |
| ML-DSA-65/87 | SUF-CMA (§3.2) | A2, A3 | The FIPS 204 context is bound into `M'` | Non-empty context by default ([DIGITAL_SIGNATURES.md](../../specifications/DIGITAL_SIGNATURES.md)); KAT; negative tests | as above |
| HKDF-SHA-256/384 | Extractor and PRF (§3.3) | A5 | Domain separation through `info` (MSM Lemma 1) | `info` encoding with length binding ([KEY_DERIVATION.md](../../specifications/KEY_DERIVATION.md)) | Quantum security beyond generic speed-ups (MSM §8) |
| AES-256-GCM | IND-CPA and INT-CTXT, nonce-respecting (§3.4) | A3, A4, A5, A8, A9 | The per-key bound needs every holder of the key bytes counted (A9) | Internal IVs; the budget's CAS loop verified (§5.3); imported-key sealing denied by default; calculator (§5.2) | Uniqueness across processes or restarts (AE.md §2 item 5; NK-MATH plan §6.3); multi-holder enforcement (F-1) |
| Policy and lifecycle gate | Decision function (§4), Lemmas 2–7 and 9 | A7 | Every provider call needs a grant | §5.4, §5.5; NK-MATH-011 | Policies outside the enumerated set (§5.5) |
| Threshold recovery | §7 (no reduction claimed) | Identity distinctness only | Approval authenticity is future work (v0.4) | §5.6, F-2 | Organizational independence (RECOVERY_ENGINE §4) |

## 7. Findings

| ID | Severity | Finding | Evidence | Recommendation (owner) |
|---|---|---|---|---|
| F-1 | Low; reachable only under the opt-in `allow_seal_with_imported_symmetric_key` | The caller is responsible for the global 2^32 bound for imported keys (AE.md §2 item 4). Yet each imported or decapsulation-derived `AeadKey` gets a fresh full 2^32 budget, and the facade offers no way to set a lower one: `generate_key_with_limit` exists, but there is no counterpart for import or derivation. Two holders at their budgets violate §8.3 and, provably, §8. | §5.2; `f1_evidence_in_this_revision` pins the code facts | Agents 02 and 03: either add `import_key_with_limit` and `derive_aead_key_with_limit`, or narrow AE.md §2 item 3 ("one budget covers every use") to generated keys and point opt-in callers to the per-holder share. Until then, the calculator states the share. |
| F-2 | Medium for v0.4 deployments; no operational recovery exists in v0.1 | `Config::new` accepts authorities that one key registered. With 5 authorities, `t = 3`, and one common registrar, the minimum cut falls from 3 to 1: the registrar is a single point of failure. RECOVERY_ENGINE §4 records that only identity is checked, but this particular dependence is visible in the configuration data and costs one pass to detect. Assuming independence then understates the failure probability about 1016-fold at `p = 1/100` (exactly `p + (1-p) P(Bin(5,p) >= 3)` against `P(Bin(5,p) >= 3)`). | `f2_a_shared_registrar_is_an_undetected_single_point_of_failure`, `exact_failure_probability_and_the_cost_of_assuming_independence` | Agent 03: decide whether `Config::new` should reject, or report, a registrar whose compromise leaves fewer than `t` eligible authorities. `assess_recovery` computes exactly that set. |
| O-1 | Documentation precision | Two edges enlarge the set of permitted operations, not one. Generated → Active is the documented activation. Generated → Compromised, which any trusted actor may take, adds Decapsulate and Open (both consuming) and drops both exports. The phrase "the only permissive edge" (`key_lifecycle.rs` line 120, STATE_MODELS.md line 104) is true of *producing* operations only. It is benign in v0.1 because the facade creates keys in Active. | `permission_enlarging_edges_are_exactly_activation_and_early_compromise` | Agent 03: qualify the wording |
| O-2 | Informational | Each facade operation reads the key state once (`key_context()`, an `Acquire` load) and linearizes there. A seal authorized while Active can finish after another thread revokes the key. Revocation applies to operations whose state read follows the revocation's CAS: at most one in-flight operation per concurrent thread. | Code reading of `ops.rs` `seal` (state read, then `authorize`, `reserve`, provider call); not model-checked | Agent 03: state the linearization point in KEY_LIFECYCLE.md if that is the intended semantics |
| O-3 | Informational (NK-DEF lane) | PR #18's accuracy result cannot support a low error rate, even under the most favorable sampling assumption. Suppose the 15 expected weakness findings were independent draws from real inputs; they are not, since the corpus is synthetic and written by the checks' author. After 0 misses in 15, the exact one-sided 95% Clopper–Pearson upper limit on the miss rate would be `1 - 0.05^(1/15) = 0.1810`. For the 24 completeness classifications it would be `1 - 0.05^(1/24) = 0.1173`. No limit exists for false positives, because the corpus does not define how many wrong findings could have been emitted. | ACCEPTANCE.md M16, M17; ASSESSMENT.md §7; `src/finding.rs` | State in ASSESSMENT.md that `Confidence` is an uncalibrated ordinal that must never be mapped to a percentage. Report any future real-world evaluation with exact binomial limits, not point estimates. |
| O-4 | Informational (coordination: Agent 01 and NK-MATH lanes) | PR #16 and PR #17 each add a standalone crate named `nokitty-kani` at `verification/nokitty-kani`, with different contents. NK-MATH's came first (`e879d59`, 06:32Z); PR #16's followed (`2f6074f`, 09:29Z; completed in `3a05246`). Three paths are added on both sides: `Cargo.toml`, `Cargo.lock` and `src/lib.rs`. The harnesses overlap: both check OID decode totality (both call the harness `oid_decode_is_total`), an OID encode property on two arcs, and the exactness of the ML-KEM-512 encapsulation-key modulus check. Each has its own CI job: `kani` in `assurance.yml` through `scripts/ci-kani.sh` (PR #16), and `kani` in `math-assurance.yml` through `scripts/math-verify.sh` (PR #17). Whichever pull request merges second will conflict on those paths; merged without reconciliation, the proofs would be duplicated. | `git log --diff-filter=A --format='%h %ad %s' <branch> -- verification/nokitty-kani/Cargo.toml` and `git ls-tree -r --name-only <branch> -- verification/nokitty-kani` on both branches; the two workflows | Owner: OA-11 |

## 8. Research registers (RESEARCH ONLY; no code)

### 8.1 Quantum information (directive Part 17)

NK-MATH's PQ research register already holds the defensive facts: R4, no known polynomial-time quantum
algorithm for structured-lattice LWE or SIS; R7, harvest now, decrypt later; R8, Grover's generic
speed-up. Two rows it lacks:

| Statement | Class | Code | NoKitty consequence |
|---|---|---|---|
| Shor's algorithm factors and computes discrete logarithms in polynomial time on a fault-tolerant quantum computer (Shor, FOCS 1994; SIAM J. Comput. 1997) | Theorem about a computational model | K | Motivates migration away from RSA and elliptic-curve key establishment. It says nothing about when hardware will exist. |
| Published resource estimates for breaking RSA-2048 have fallen several times since 2019. One example is Gidney and Ekerå, "How to factor 2048 bit RSA integers in 8 hours using 20 million noisy qubits", Quantum 5 (2021) 433. | Estimate, revised over time | K | Migration urgency is a date-sensitive estimate. Re-verify before citing any number. |

No quantum simulation framework is adopted: no NoKitty decision depends on simulating a circuit.

### 8.2 Advanced cryptographic mathematics (directive Part 19)

| Topic | Possible defensive use in NoKitty | Decision | Reason |
|---|---|---|---|
| Error-correcting codes, coding theory | Code-based KEMs as algorithm-diversity backup | RESEARCH ONLY | NIST announced HQC for standardization in March 2025 (K). No standard text yet, so nothing to implement. |
| Finite-field arithmetic | Checking standard arithmetic | REJECTED AS UNNECESSARY | NK-MATH WP-03 |
| Multivariate algebra | Signature diversity | REJECTED AS UNNECESSARY | No NIST standard (K) |
| Combinatorial designs | — | REJECTED AS UNNECESSARY | No problem in scope |
| Secret sharing, threshold cryptography | Threshold recovery approvals (MSM §7, v0.4) | RESEARCH ONLY | Needs an Agent 03 protocol contract. Shamir 1979 (K) is the baseline. |
| Zero-knowledge proofs, polynomial commitments, verifiable computation | — | REJECTED AS UNNECESSARY | No defensive problem in scope; large implementation risk |
| Merkle trees, authenticated data structures | Transparency of trust-anchor and policy history; SLH-DSA (v0.2) uses hash trees | RESEARCH ONLY | TRUST_MANAGEMENT is deferred (SUBSYSTEMS.md) |
| Differential privacy | — | REJECTED AS UNNECESSARY | NoKitty collects no data (no telemetry) |
| Accumulators | — | REJECTED AS UNNECESSARY | No revocation-set problem in v0.1 |
| Distributed trust models | Recovery and trust-anchor governance | RESEARCH ONLY | Organizational, RECOVERY_ENGINE §4 |

## 9. Tool evaluation (directive Parts 7, 20, 21)

| Tool | Decision | Evidence or reason |
|---|---|---|
| Explicit-state checker in Rust (`src/explore.rs`, 344 lines) | Adopted | Runs the production functions. Deterministic, so state-space sizes are pinned. Shortest counterexamples. No dependency. |
| Kani | Not used here; NK-MATH and PR #16 each have a Kani crate (O-4) | NK-MATH's harness K02 is single-threaded. Kani is not used for thread interleavings (K). |
| Loom | Rejected | The crate archive `loom-0.7.3.crate` (SHA-256 `f1611ddb…77db2d2`), read in this session (C), declares `tracing` 0.1.27 and `tracing-subscriber` 0.3.8 as non-optional dependencies. `crates/nokitty-core/tests/dependency_policy.rs` fails if `tracing` appears in the workspace `Cargo.lock`. Loom also requires `cfg(loom)` substitutes in the production atomics. |
| TLA+/TLC, Alloy | Not adopted | No refinement gap to cover (§1.1). The JVM toolchain would be new. Revisit for message-passing protocols (migration and recovery operations) whose state spaces outgrow explicit enumeration. |
| Lean 4 | Blocked here; extend NK-MATH's project | Downloading the Lean installer was refused by this session's permission policy. Not retried (PROJECT_STATUS.md B-8). |
| Z3, Rocq, F*, hax | Not adopted | No obligation needs an SMT solver. NK-MATH's evaluation of hax and the others stands. |
| SageMath, SymPy, NumPy, SciPy | Not adopted | `int` and `fractions.Fraction` from the Python standard library give exact references. Floating-point libraries would add rounding without benefit. |
| NetworkX, LP and MIP solvers | Deferred with AM-12 and AM-13 | — |

## 10. Sources

| Source | Used for | Code | Note |
|---|---|---|---|
| NIST SP 800-38D (2007), §5.2.1.1, §8, §8.2.2, §8.3 | §5.2 limits and target | S | As recorded in STANDARDS_REGISTER.md and AE.md. Not re-fetched: STANDARDS_REGISTER.md §0 records `csrc.nist.gov` as unreachable through the session proxy. |
| NIST SP 800-227 (final, 2025-09-18) | KEM usage, composition | S | Not read; reconciliation remains with Agent 03 (NK-MATH plan §7) |
| ISO/IEC 14882:2020 (C++20), [intro.races], [atomics.order], [atomics.types.operations] | A10, §5.3 | K | Fetch of `eel.is` failed (host not resolvable, 2026-12-09; PROJECT_STATUS.md B-9) |
| Rust standard library, `std::sync::atomic` module documentation, 1.97.0 | A10 | K | Fetch of `doc.rust-lang.org` failed (same cause). `rust-docs` and `rust-src` are not installed locally. |
| `loom` 0.7.3 manifest | §9 | C | Read from the crate archive downloaded by `cargo info loom` |
| MATHEMATICAL_SECURITY_MODEL.md, THREAT_MODEL.md, AUTHENTICATED_ENCRYPTION.md, POLICY_ENGINE.md, RECOVERY_ENGINE.md, STATE_MODELS.md, KEY_LIFECYCLE.md | Specifications under analysis | P | Read in this session (repository) |
| NK-MATH, PR #17 at `4d427d3`, `1f51a8a`, `7af28fc` and `b1175ea`: `MATH_ASSURANCE_PLAN.md`, `PQ_RESEARCH_REGISTER.md`, fixtures, `ACCEPTANCE.md`, commit `1e00938` | §1.3 | G | Read from the fetched branch. Fixtures compared by SHA-256 at the first two heads and by `git diff --quiet` against `4d427d3` at the later two. |
| NK-DEF, PR #18, in `main` at `83b8526978fa`: `crates/nokitty-assess` (`src/finding.rs`, `tests/accuracy.rs`), `docs/development/ASSESSMENT.md` §3 and §7 | §1.5, O-3 | G | Read from `origin/main`. In this branch since `229815c`; re-checked at `2fda26f`, where only `tests/common.rs` differs (a lint allowance). |
| M. Herlihy, J. Wing, "Linearizability: A Correctness Condition for Concurrent Objects", ACM TOPLAS 12(3), 1990 | §5.3 terminology | K | |
| O. Lahav, V. Vafeiadis, J. Kang, C.-K. Hur, D. Dreyer, "Repairing Sequential Consistency in C/C++11", PLDI 2017 | §5.3 (coherence implies SC per location) | K | |
| C. Baier, J.-P. Katoen, *Principles of Model Checking*, MIT Press, 2008 | CTL notation | K | |
| C. J. Clopper, E. S. Pearson, "The use of confidence or fiducial limits illustrated in the case of the binomial", Biometrika 26(4), 404–413, 1934 | O-3 | K | For 0 events in `n` trials, the closed form `1 - alpha^(1/n)` follows from the definition. It was computed two independent ways (M17). |
| R. Barlow, F. Proschan, *Statistical Theory of Reliability and Life Testing*, 1975; W. Vesely et al., *Fault Tree Handbook*, NUREG-0492, 1981 | §5.6 terminology | K | |
| R. Tarjan, "Depth-First Search and Linear Graph Algorithms", SIAM J. Comput. 1(2), 1972; A. Kahn, "Topological Sorting of Large Networks", CACM 5(11), 1962 | D-5 | K | |
| P. Shor (FOCS 1994; SIAM J. Comput. 26(5), 1997); C. Gidney, M. Ekerå (Quantum 5, 433, 2021); A. Shamir, "How to Share a Secret", CACM 22(11), 1979 | §8 | K | |

All K entries are unverified in this session and must be checked before anything relies on them.

## 11. Reproduction

From the repository root, with the pinned toolchain:

```bash
cargo test --locked -p nokitty-amath
cargo clippy --locked -p nokitty-amath --all-targets -- -D warnings
python3 verification/nokitty-amath/tools/collision_reference.py --check
cargo run --locked -q -p nokitty-amath --example aead_budget -- 4294967296 4294967296
cargo run --locked -q -p nokitty-amath --example aead_budget -- --json 1073741824
git fetch origin claude/ecstatic-hamilton-m7veap
mkdir -p /tmp/nkmath && for f in max_invocations collision_bounds birthday_exact; do
  git show 4d427d3ee4b9:reference-models/nokitty-mathref/fixtures/$f.txt > /tmp/nkmath/$f.txt; done
cargo run --locked -q -p nokitty-amath --example nkmath_crosscheck -- /tmp/nkmath
git grep -n -i -E '\bf(32|64)\b|percent|probab|calibrat|likelihood|bayes' -- crates/nokitty-assess
git grep -c -i confidence -- crates/nokitty-assess
python3 -c "from decimal import Decimal as D, getcontext as g; g().prec = 30; [print(n, 1 - (D('0.05').ln() / n).exp()) for n in (15, 24)]"
```

Expected results:

- the tests pass, and state-space sizes that differ from §5.3 fail them;
- the generator reproduces the fixture byte for byte;
- the first example prints `Verdict: exceeds-mandatory-limit.` and exits 1;
- the second prints JSON ending in `"verdict":"within-budget"}` and exits 0;
- the cross-check reports 16, 9 and 5 agreeing rows and exits 0;
- the first `git grep` prints nothing and exits 1, and the second lists 6 files (as at `2fda26f`; the count
  changes if the crate does);
- the last command prints `0.181036272522…` for 15 and `0.117346156154…` for 24.

Every check is deterministic: no randomness, no clock, no network. The ACCEPTANCE.md record lists the
commands, exit statuses and outputs of this session.

## 12. Resources and cost (NK-AMATH-018)

| Item | Value |
|---|---|
| New third-party dependencies | None (`tests/isolation.rs`) |
| Test time | About 3 s of test execution in a debug build on this environment. The largest part is the cell model, 1.43 s. |
| CI | Runs inside the existing `cargo test --workspace` step. One added step runs the Python check (well under a second). No new action, no permission change. |
| Expenditure | $0 incurred; $0 recurring |

## 13. Owner-action register

| ID | Action | Why |
|---|---|---|
| OA-1 | Merge order: PR #16 first (this branch is stacked on it), then this work. PR #17 is independent. PR #16 took in `main`, and with it PR #18, at `229815c`; this branch took in PR #16's head `2fda26f`. | §1.3, §1.5 |
| OA-2 | Assign Agent 03 to review §5 to §7 (NK-AMATH-015) and to decide F-1, F-2, O-1 and O-2 | Self-review is not independent review |
| OA-3 | After PR #17 merges: make the NK-MATH fixture cross-check permanent (Agent 01) | §1.3 |
| OA-4 | Provide a Lean toolchain (local run or a session policy that allows the download). Then formalize C1's integer form in NK-MATH's `formal/lean`. | AM-23 |
| OA-5 | Allow `doc.rust-lang.org` and a C++ standard source, or verify §10's K rows locally | Upgrade A10's citations from K |
| OA-6 | Agent 03: accept, change or reject A8 to A10 for THREAT_MODEL.md | §6.1 |
| OA-7 | Agent 03: inventory and CBOM schema | Unblocks AM-12 and AM-13 |
| OA-8 | Approve one CI step in `ci.yml` (Python fixture check) | `AGENT_COORDINATION.md`: CI changes |
| OA-9 | None needed for cost: no expenditure | §12 |
| OA-10 | NK-DEF lane: decide O-3. Say that `Confidence` is uncalibrated, and use exact binomial limits for any real-world evaluation. Consider a test in `nokitty-assess` that fails if a floating-point type or a probability term enters the crate before calibration data exists. | §1.5, AM-14 |
| OA-11 | Owner: assign `verification/nokitty-kani` to one lane, and fold the other lane's distinct harnesses into it, before PR #16 or PR #17 merges | O-4 |

## 14. What is not established

- Unbounded concurrency: more threads, more calls or larger budgets than §5.3's bounds. The argument in
  §5.3 makes the bounds the only gap in the model's coverage, not a proof beyond them.
- Compiler and hardware correctness (A7, A10).
- Any property of the OpenSSL provider, or of process-external key use.
- C1 to C3 in a theorem prover. They are proven on paper and checked on bounded domains.
- Independence of recovery authorities beyond what the configuration records.
- Any probability input. All are assumptions.
- The real-world accuracy of `nokitty-assess` (§1.5, O-3). Neither its corpus nor this review measures it.
