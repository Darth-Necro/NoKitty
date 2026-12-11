# recovery-model: an exact fault-tree model of recovery readiness

**Research record. Advisory. Not operational.** This crate performs no cryptographic operation, reads no
key material, recovers nothing and contacts nothing. It computes properties of a *described* recovery
arrangement from failure probabilities that the analyst supplies. Those probabilities are inputs, not
measurements, and every result is conditional on the assumptions in section 5.

| Field | Value |
|---|---|
| Record class | Internal engineering research record. It is not a working paper, a preprint, a peer-reviewed publication or an independently reproduced result. |
| Status | PROPOSED; experimental |
| Date | 2026-12-09 |
| Author | AI-assisted engineering (NK-LONGEVITY work package WP-L4, Agent 01 responsibility area). No human has reviewed this record. |
| Review status | None. Outstanding. Analysis performed by an AI agent is not independent review. |
| Evidence categories (RC-6) | self-consistency, KAT (hand-derived by the author, not third-party vectors), negative, observation, capability |
| Charter | [research/RESEARCH_CHARTER.md](../RESEARCH_CHARTER.md), RC-1 to RC-6 |
| Requirements | NK-LONG-016 (partly), NK-LONG-003 and NK-LONG-001 in [REQUIREMENTS.md](../../REQUIREMENTS.md). Status is recorded only in [ACCEPTANCE.md](../../ACCEPTANCE.md). |
| Source revision of the recorded runs | Recorded in `docs/development/evidence/recovery-model-reproduction.txt` |
| Ownership note | Reliability models belong to the programme the directive calls NK-AMATH. On `main` that programme is undefined; open draft PR #19 defines it (NK-AMATH-001 to 020; NK-AMATH-009 is the recovery-reliability requirement and its code is `verification/nokitty-amath/src/reliability.rs`). This directory is a standalone research record, not an NK-AMATH deliverable, and does not touch PR #19's files. Ownership is pending the owner's answer to question Q-1 in [docs/roadmap/NK-LONG_TRACEABILITY.md](../../docs/roadmap/NK-LONG_TRACEABILITY.md). |

No novelty is claimed. Every technique here is textbook. What this directory offers is a small,
dependency-free, exactly evaluated reference implementation with defined refusal behaviour, an exhaustive
oracle, an independent re-implementation, and an honest account of what was found wrong along the way.

## 1. Research question

Given a described recovery arrangement (custodians, archive copies, key holders, decoders, shared
providers) and a failure probability for each basic component over a mission period:

1. What is the exact probability that authorized recovery is unavailable?
2. Which minimal combinations of failures cause that?
3. Which components are single points of failure, and which are shared dependencies that defeat nominal
   redundancy?

A secondary question is methodological: can this be answered by a program small enough to audit, whose
results are exact (no floating-point rounding), whose behaviour on inputs it cannot handle is to refuse,
and whose correctness can be checked against an independent oracle and an independent re-implementation?

## 2. Technical motivation

* NK-LONG-016 asks for recovery models that account for shared dependencies and authorized-recovery
  constraints. The directive's disaster-recovery work package lists fault-tree analysis, common-cause
  failure analysis and minimal cut sets as candidate mathematics.
* The repository specifies a threshold quorum for recovery (NK-REC-001: threshold t >= 2, t <= n, no duplicate
  authorities, in [specifications/ARCHITECTURE_REQUIREMENTS.md](../../specifications/ARCHITECTURE_REQUIREMENTS.md);
  NK-INV-012 in [specifications/SECURITY_INVARIANTS.md](../../specifications/SECURITY_INVARIANTS.md);
  [specifications/RECOVERY_ENGINE.md](../../specifications/RECOVERY_ENGINE.md)). A quorum looks robust until
  several custodians turn out to depend on the same provider, site or operator. Scenario 4 below shows
  such a quorum losing more than three times as often as its nominal figure.
* Multiplying "independent" redundancy is the usual planning error. A model that names the shared event
  makes the error visible, and an exact model lets a reviewer check the arithmetic by hand.

This record models *availability* only. It does not model an adversary. Compromise of custodians (the
subject of NK-INV-012's independence requirement) is not a random failure and is outside this model.

## 3. Prior work

The literature below is cited from the author's recollection. **None of it was fetched or verified in the
authoring environment (outbound access to publishers and standards bodies is blocked), so bibliographic
details may be wrong and must be checked before this record is cited.** No claim in this record depends on
a citation for its validity: every mathematical statement is defined, derived or checked in the text.

* Fault trees and cut sets: Vesely, Goldberg, Roberts and Haasl, *Fault Tree Handbook*, NUREG-0492, U.S.
  Nuclear Regulatory Commission, 1981. IEC 61025, *Fault tree analysis*. Fussell and Vesely, "A new
  methodology for obtaining cut sets for fault trees", *Transactions of the American Nuclear Society* 15,
  1972 (the top-down expansion called MOCUS, which section 6 follows).
* Exact evaluation by binary decision diagrams: Rauzy, "New algorithms for fault trees analysis",
  *Reliability Engineering and System Safety* 40, 1993. Not implemented here (section 6, decision D1).
* Common-cause failure and the beta factor: Fleming, "A reliability model for common mode failure in
  redundant safety systems", General Atomic report GA-A13284, 1974. Mosleh and others, *Procedures for
  Treating Common-Cause Failures in Safety and Reliability Studies*, NUREG/CR-4780, 1988 to 1989.
* Component importance: Birnbaum, "On the importance of different components in a multicomponent system",
  in *Multivariate Analysis II*, Academic Press, 1969.
* Textbook treatment of the above: Rausand and Hoyland, *System Reliability Theory*, 2nd edition, Wiley, 2004.

Established tools (for example SAPHIRE and XFTA) implement all of this at far greater scale. This crate
does not compete with them. It exists because the project needs a small reference whose every line can be
reviewed, and test fixtures whose expected values were derived independently.

## Model and definitions

**Structure.** A *coherent fault tree* has basic events e_1 ... e_n (n <= 22) and gates. A gate is AND, OR
or AtLeast(k) over a non-empty set of distinct inputs (events or earlier gates) with 1 <= k <= number of
inputs. Gates can only name nodes defined before them, so the structure is acyclic by construction. Because
AND, OR and k-of-n are monotone, the top event is a monotone Boolean function phi of the state
x in {0,1}^n: if x <= y componentwise then phi(x) <= phi(y). A failure can never help recovery.

**Cut sets.** A cut set is a set C of basic events with phi(1_C) = 1. It is *minimal* if no proper subset
is a cut set. For monotone phi, phi(x) = OR over minimal cut sets C of (AND over i in C of x_i).

**Probability.** Assume the basic events are independent with P(x_i = 1) = p_i (assumption A1). Then
P(top) is the probability of a union of intersections, so by inclusion-exclusion

    P(top) = sum over non-empty subsets S of MCS of (-1)^(|S|+1) * product over i in union(S) of p_i.

**Exact arithmetic.** Write p_i = a_i / b_i in lowest terms and D = product of the b_i. Every term above,
scaled by D, is an integer not larger than D (a product of a_i and b_i factors with a_i <= b_i). The model
refuses any input with D > 2^96. At most 22 cut sets are accepted, so at most 2^22 terms are summed, and a
sum is at most 2^22 * D <= 2^118, which fits in the 128 bits used. All operations are additionally checked,
so a violated bound would surface as a refusal, never as wrong output. The final fraction is reduced.

**k-of-n quorum.** Recovery needs any t of n custodians. It is unavailable exactly when at least n - t + 1
custodians are unavailable, which is the gate AtLeast(n - t + 1) over the custodian-failure events. With
t = 3 and n = 5 the gate is AtLeast(3).

**Beta-factor common cause.** A group of members each with total failure probability p and common-cause
fraction beta becomes one shared event `GROUP.ccf` with probability beta * p, one independent event
`MEMBER.ind` per member with probability (1 - beta) * p, and a gate `MEMBER = OR(MEMBER.ind, GROUP.ccf)`.
The marginal probability that one member fails is therefore

    1 - (1 - (1-beta)p)(1 - beta p) = p - beta (1 - beta) p^2,

slightly below p. This is the usual first-order decomposition. The model does not rescale it (hand
derivation 3 below checks the number).

**Birnbaum importance.** Because P(top) is multilinear in the p_i, the importance of event i is
I_i = dP/dp_i = P(top | x_i = 1) - P(top | x_i = 0), computed exactly by conditioning. For a coherent
tree it is never negative.

**Structural indicators.** A *single point of failure* is an event e with {e} a minimal cut set. A *shared
dependency* is a node used as an input by at least two gates. The second is a structural hint, not a
quantification: two gates that never fail together do not create a common-cause risk.

## 5. Explicit assumptions

| ID | Assumption | If it fails |
|---|---|---|
| A1 | Basic events are statistically independent, except through the explicit beta groups and explicitly named shared events. | Results can be wrong in either direction. Correlated failures are the reason shared events exist; unnamed correlation is not modelled. |
| A2 | Each probability is the probability that the component is failed at the moment recovery is attempted, or over one stated mission period. There is no time dependence, repair, ageing, inspection interval or latent-failure detection. | The numbers do not describe a process that evolves. |
| A3 | The logic is coherent: only AND, OR and k-of-n. No NOT and no XOR. | An arrangement where one failure *enables* recovery cannot be expressed. |
| A4 | Probabilities are supplied by the analyst. The tool contains no failure-rate data and offers no estimate of any probability. | Outputs inherit every error in the inputs. |
| A5 | Beta groups give every member the same total probability p. | Heterogeneous members need explicit shared events instead. |
| A6 | Availability only. Compromise, coercion, theft and collusion are not random failures. | Using the output as a security claim is a misuse. |
| A7 | The model describes a recovery arrangement that the owner is authorized to operate. It is not a tool for defeating protection. | Out of scope. |

## 6. Methodology

**Pipeline.** The scenario text is parsed and validated into a model. The *primary method* finds the minimal
cut sets by top-down expansion: an AND gate widens a row, an OR gate splits it, an AtLeast(k) gate splits it
once per k-subset of its inputs, and absorption then removes every row that contains another. Exact
probability follows from inclusion-exclusion. The *oracle* enumerates all 2^n states, sums the exact
probability of every state in which the top event occurs, and finds minimal cut sets as failing states
with no failing proper sub-state, by exhaustive submask search that assumes nothing about gate types.

**Refusal.** Every input the exact method cannot handle is refused with a named error and no number: more
than 22 events, a denominator product above 2^96, more than 22 minimal cut sets, more than two million
intermediate rows, malformed text, an unused node, a missing top. The tool never rounds to make an answer
fit.

### Design decisions, with the alternatives that were rejected

**D1. How to compute the exact probability.**

| Option | Behaviour | Why it was or was not chosen |
|---|---|---|
| 1. Inclusion-exclusion over minimal cut sets (chosen) | Exact. Limited to 22 cut sets (2^22 terms). | Shortest exact method to audit. An obviously correct oracle exists at this size, so the method can be checked end to end. |
| 2. Binary decision diagram | Exact, scales to far larger trees. | Roughly an order of magnitude more code, variable-ordering heuristics and harder review. Recovery arrangements have a handful of components. Deferred; revisit if models outgrow 22 cut sets. |
| 3. Monte Carlo simulation | Scales to any structure. | An estimate with sampling error, not an exact value, and poor for rare events without variance reduction. Cannot be compared with a hand-derived fraction. Rejected. |
| 4. Rare-event or min-cut upper bound | Trivial to compute and conservative. | Hides the exact value that a hand check needs, and the error grows with the probabilities. Rejected as the primary result. |

**D2. How to represent numbers.**

| Option | Behaviour | Why it was or was not chosen |
|---|---|---|
| 1. Rationals over 128-bit integers with checked operations and refusal (chosen) | Exact. No dependency. | Results compare for equality with hand-derived fractions. The refusal bound (2^96) is stated and tested. |
| 2. Arbitrary-precision rationals | Removes the size limit. | Needs a dependency or substantial own code. Not needed at this scale. Deferred. |
| 3. IEEE-754 double precision | Fast. | Inexact (1/10 is not representable), and rounding is invisible. Cannot be compared exactly with hand values. Rejected. |
| 4. Decimal fixed point | Exact for decimal inputs. | Inexact for 1/3 and needs a rounding rule that silently discards information. Rejected. |

**D3. How to model common cause.**

| Option | Behaviour | Why it was or was not chosen |
|---|---|---|
| 1. Beta factor (provided) | One parameter, widely used, first order. | Simple to explain and verify. Limits: identical members, no partial-group failures. |
| 2. Alpha factor or multiple Greek letter | Handles partial groups. | Needs parameters analysts rarely have. More code. Deferred. |
| 3. Explicit shared events (always available) | Fully general and transparent. | Needs no extra code. The analyst names each shared cause, which is the point (scenarios 2 and 4). |
| 4. Ignore common cause | Simplest. | Demonstrably misleading in all three scenarios that contain a shared cause. Rejected. |

## 7. Input domain

One scenario per text file.

    # comment (to the end of the line)
    event NAME num/den             basic event and its failure probability
    gate  NAME and|or INPUT...     inputs are events or gates defined on earlier lines
    gate  NAME atleast K INPUT...  true when at least K inputs are true
    beta  GROUP BETA P MEMBER...   beta-factor group; BETA and P are num/den
    top   NAME                     exactly one

| Limit | Value | Enforced by |
|---|---|---|
| Names | 1 to 48 bytes of `A-Z a-z 0-9 . _ -`, unique | `Model::add_event`, `Model::add_gate` |
| Basic events | at most 22 | `Error::TooManyEvents` |
| Product of event denominators | at most 2^96 | `Error::Overflow` |
| Minimal cut sets for the exact method | at most 22 | `Error::TooLarge` |
| Intermediate rows while expanding | at most 2,000,000 | `Error::TooLarge` |
| Cut sets for the oracle's enumeration (`oracle_minimal_cut_sets`) | at most 14 events | `Error::TooLarge` |
| Scenario size | 64 KiB, 2000 lines, 512 bytes per line | `parse` |
| Numbers | 1 to 30 decimal digits | `parse` |
| Cut sets listed in a report | 40, then a count of the rest | `render` |

Command line: `recovery-model [--check] SCENARIO`. `--check` also recomputes the probability by exhaustive
enumeration and compares. Exit status: 0 report printed, 2 usage, 3 unreadable or invalid scenario, 4 the
exact answer was refused, 5 oracle disagreement. The program reads one file, writes nothing and opens no
network connection. It prints only the sanitized file name, never a path.

## 8. Test dataset

All data is synthetic and was written by the author for this record. No user data, keys or real failure
statistics are involved.

| Dataset | Content |
|---|---|
| `scenarios/three-of-five-custodians.txt` | A 3-of-5 quorum, each custodian unavailable with probability 1/10. |
| `scenarios/archive-with-shared-site.txt` | Two archive copies in one building, two key holders, two decoders. One event (the site) defeats the copy redundancy. |
| `scenarios/beta-factor-pair.txt` | Two redundant copies with a beta-factor common cause (beta = 1/5, p = 1/10). |
| `scenarios/quorum-with-shared-provider.txt` | A 3-of-5 quorum in which three custodians use one provider. |
| `scenarios/shared-registrar-quorum.txt` | A 3-of-5 authorization quorum in which one registrar key is shared by all five authorities; the structure and figure reported for NK-AMATH-009 in open PR #19, recomputed here. |
| `scenarios/*.report.txt` | The report the program prints for each scenario, committed as a regression baseline. A baseline is not evidence of correctness. |
| Generated models | 3000 pseudo-random coherent trees (seeds 0 to 2999, xorshift generator in `tests/differential.rs`): 2 to 9 events, probabilities with denominators 2, 3, 4, 5, 10, 20, 100, 1 to 7 inner gates and a top gate. The test also asserts that each gate kind occurs more than 1000 times and that more than 1000 trees have more than two gates. |
| Negative inputs | Malformed probabilities, names, gates, scenarios, oversize inputs, hostile characters. |

## 9. Verification methodology

| Layer | Check | Shares with the implementation | Can miss |
|---|---|---|---|
| L1 | Cut-set method against the exhaustive oracle, on every generated model (`tests/differential.rs`). | Data structures, the exact-arithmetic type, validation. | A shared misreading of the gate semantics; an arithmetic defect common to both paths. |
| L2 | Hand-derived known answers (`tests/known_answers.rs`, section 11). | Nothing mechanical; the author's understanding of the model. | A misconception held by the author. |
| L3 | Independent Python re-implementation by exhaustive enumeration with `fractions.Fraction` (`tools/crosscheck.py`), compared with the committed reports and with the live binary. | Nothing mechanical; the written specification and the author. | A specification error. |
| L4 | Negative tests, command-line tests, local-only scans (`tests/negative.rs`, `tests/cli.rs`, `tests/local_only.rs`). | The code under test. | Anything outside the cases enumerated. |
| L5 | A negative control for L3: the reproduction script tampers with a committed report and requires `crosscheck.py` to reject it for the expected reason. `crosscheck.py` also corrupts a report nine ways in memory and requires each corruption to be detected. | | Corruptions not listed. |
| L6 | External review. | | **Not performed.** |

No machine-checked proof exists. The Rust code is tested, not proven.

## 10. Results

### 10.1 Scenarios (category: KAT, hand-derived, and self-consistency)

For every row the cut-set method, the oracle (`--check`), the independent Python enumeration and the hand
derivation in section 11 give the identical exact fraction.

| Scenario | Events / gates | P(top) exact | Decimal (truncated, 12 places) | Minimal cut sets | Single points of failure |
|---|---|---|---|---|---|
| three-of-five-custodians | 5 / 1 | 107/12500 | 0.008560000000 | 10, all of order 3 | none |
| archive-with-shared-site | 7 / 6 | 1417903/25000000 | 0.056716120000 | 4: one of order 1, three of order 2 | site_disaster |
| beta-factor-pair | 3 / 3 | 821/31250 | 0.026272000000 | 2: one of order 1, one of order 2 | copies.ccf |
| quorum-with-shared-provider | 6 / 4 | 17743/625000 | 0.028388800000 | 11: one of order 1, ten of order 3 | provider_outage |
| shared-registrar-quorum | 6 / 2 | 5004876047/500000000000 | 0.010009752094 | 11: one of order 1, ten of order 3 | registrar_key |

What the numbers show (observations, each a direct consequence of the table):

* Scenario 3: the common cause raises the probability that both copies are lost from 1/100 (independent
  members) to 821/31250 = 0.026272, a factor of 2.6272.
* Scenario 4: the shared provider raises the probability that the 3-of-5 quorum is unavailable from
  107/12500 = 0.00856 (scenario 1) to 17743/625000 = 0.0283888, a factor of 17743/5350, about 3.32. One
  event with probability 1/50 is a cut set of order 1, so it dominates.
* Scenario 5: with one registrar key shared by all five authorities, the probability that a 3-of-5
  authorization quorum is unavailable rises from 49253/5000000000 (= 9.8506e-6, five independent
  authorities at 1/100) to 5004876047/500000000000 (about 0.0100098), a factor of 5004876047/4925300000
  = 1016.157 to three decimals, as PR #19 reports for NK-AMATH-009 ("about 1016"). The minimum cut size falls
  from 3 to 1. Agreement of two programs written for the same author-written specification is not
  independent review (section 9).
* Scenario 2: the redundancy of the two archive copies is defeated by one site event of probability
  1/200. Its Birnbaum importance is 118503/125000 = 0.948, far above any other event.

### 10.2 Differential run (category: self-consistency)

Output of `cargo test --locked --offline --test differential -- --nocapture` as recorded in the evidence file:

    differential: models=3000 ie_checked=2934 ie_skipped_over_16_cut_sets=66 largest_cut_set_count=91
    largest_event_count=9 max_exact_cut_sets=22

On all 3000 models the minimal cut sets equal the oracle's, every cut set causes the top event and is
minimal, the structure is monotone, and the all-certain and all-impossible boundary values are exact. On the
2934 models with at most 16 cut sets the exact probability and the Birnbaum importance of every event also
equal the oracle's. The other 66 were checked on the cut-set identity only (debug-build run time) and, where
they exceed 22 cut sets, were required to be refused.

### 10.3 Test inventory

| Where | Tests | Content |
|---|---|---|
| `src/ratio.rs`, `src/analysis.rs` | 7 | exact arithmetic, overflow refusal, 256-bit ordering, decimal truncation, combination enumeration |
| `tests/known_answers.rs` | 15 | binomial formulas, shared dependency, beta factor, importance, the five scenarios |
| `tests/differential.rs` | 2 | 3000 generated models against the oracle; generator coverage |
| `tests/negative.rs` | 13 | refusals and malformed input |
| `tests/cli.rs` | 10 | exit statuses, golden reports, hostile names, read-only operation, regression guards |
| `tests/local_only.rs` | 4 | no dependencies, standalone workspace, no network, process, write or unsafe tokens |
| Total | 51 | |

## 11. Hand derivations

Derived by hand by the author. `tools/crosscheck.py` records the five scenario values of P(top) (derivations
1, 2, 3, 4 and 6) as constants and checks them against its own enumeration. The 4-of-8 value of derivation 5
appears only as a comment in `tests/negative.rs`, and the importances quoted here appear only in this README and
in the reports the program prints. The order in which the derivations and the expected values were written is
not recorded: the crate entered the repository in one commit (3658d21), code and tests together.

1. **3 of 5, p = 1/10.** P(at least 3 failures) = 10 p^3 q^2 + 5 p^4 q + p^5 with q = 9/10
   = (10 * 81 + 5 * 9 + 1) / 10^5 = 856 / 10^5 = 107/12500.
   Birnbaum importance of one custodian: P(at least 2 of the other 4) - P(at least 3 of the other 4)
   = 0.0523 - 0.0037 = 0.0486 = 243/5000.
2. **Archive.** Let S be the site (1/200), A and B the media failures (1/20 each), P and V the key holders
   (1/10 each), Da and Db the decoders (1/5 each). Each copy is lost by its media or the site, so the
   archive is lost with S OR (A AND B): 1 - (199/200)(1 - 1/400) = 599/80000. The key is unavailable with
   P AND V: 1/100. The decoder is unavailable with Da AND Db: 1/25. The three groups share no event, so
   P(top) = 1 - (79401/80000)(99/100)(24/25) = 1 - 47164194/50000000 = 1417903/25000000.
3. **Beta pair, beta = 1/5, p = 1/10.** The common event has probability 1/50, each independent event
   (4/5)(1/10) = 2/25. P(both lost) = 1/50 + (49/50)(2/25)^2 = 625/31250 + 196/31250 = 821/31250.
   Member marginal: 1 - (23/25)(49/50) = 123/1250 = p - beta(1-beta)p^2, below 1/10 as stated in the
   definitions.
4. **Shared provider.** Condition on the provider outage Q (probability 1/50). If it occurs, custodians 1 to 3
   are all down, so the quorum is lost with certainty. Otherwise all five failures are independent with
   probability 1/10, which is derivation 1. P(top) = 1/50 + (49/50)(107/12500) = 12500/625000 +
   5243/625000 = 17743/625000. Importance of Q: 1 - 107/12500 = 12393/12500.
5. **4 of 8, p = 1/10 (refusal test).** P(at least 4) = (70*6561 + 56*729 + 28*81 + 8*9 + 1) / 10^8
   = 502435 / 10^8 = 100487/20000000. This model has C(8,4) = 70 minimal cut sets, so the exact method
   refuses it while the oracle answers.
6. **Shared registrar, 3 of 5 at p = 1/100.** Without the registrar: P(at least 3) = 10 p^3 q^2 + 5 p^4 q + p^5
   with q = 99/100 = (10 * 9801 + 5 * 99 + 1) / 10^10 = 98506/10^10 = 49253/5000000000. The registrar key is
   one more independent event of probability 1/100 that loses the quorum by itself, so
   P(top) = 1 - (99/100)(4999950747/5000000000) = 1 - 494995123953/500000000000 = 5004876047/500000000000.
   Minimal cut sets: {registrar_key} and the C(5,3) = 10 triples of authorities, so one cut of order 1 and ten
   of order 3.

## 12. Negative results and defects

These are the author's account of defects and surprises met during this work. They are recorded because the
research charter requires negative results to be published and because they show where the checking layers
earned their place. The crate entered the repository in one commit (3658d21), code and tests together, so no
earlier state and no failing run is recorded and the account cannot be checked against the history. What can
be checked is that the regression tests and guards named in the resolutions exist and pass (the evidence
record of section 14).

| ID | Category | What happened | How it was found | Resolution |
|---|---|---|---|---|
| N1 | observation | The first hand derivation of 3-of-6 at p = 1/10 was 3269/2000000. It slipped a factor of ten in the first two binomial terms. | The cut-set method and the oracle agreed with each other on 317/20000 and disagreed with the hand value. A third computation (Python `fractions`) gave 317/20000, and a careful re-derivation (20 p^3 q^3 + 15 p^4 q^2 + 6 p^5 q + p^6 = 0.01585) confirmed it. | Test expectation corrected, with a comment in `tests/known_answers.rs`. Lesson: hand values are an error source too, and a disagreement needs a third computation. |
| N2 | negative (defect in this tool) | The first version of the binary decided exit status 5 (oracle disagreement) by searching the report text for the word `DISAGREES`. A scenario file named `DISAGREES.txt`, or an event named `DISAGREES`, made it exit 5 although the oracle agreed. | Found by reading `main.rs` while fixing a lint, not by the original tests (author's account). Two regression tests now cover it; the author reports that they failed against the old code (exit 5 where 0 was correct), and no failing run is recorded. | `render` now returns a structured `OracleCheck`; `main` uses the value, never the text. Both regression tests pass. |
| N3 | observation | Six further test expectations written during development did not match the implementation: a decimal-expansion case expected to overflow that did not; a muddled first beta-marginal test (replaced by a construction whose top event is exactly "member a lost", plus a separate "either member lost" test); a 30-digit denominator expected to give an out-of-range parse error when it parses and is refused later by the model; the safe label of a file name containing ESC and `[` (it is `a__31mred_.txt`); a hostile-gate-name test whose input never reached the hostile name because the event it referenced was undefined; and an overflow scenario expected to exit 4 that exits 3 because validation refuses it first. | The first was a failing test run; the rest by re-reading the code against the tests before the first run. | Tests corrected before commit, and the exit-4 path is now covered by a separate 4-of-8 scenario. None of these reached a recorded result. |
| N4 | observation | The self-test inside `crosscheck.py` reported its own "shared dependencies altered" mutation as undetected on the 3-of-5 scenario, because that scenario already had no shared dependencies and the mutation changed nothing. | The self-test's own guard that every mutation must change the report. | Mutation changed so that it always alters the line. The guard stays. |
| N5 | negative (by design) | Refusals are tested, not merely implemented: 4-of-8 (70 cut sets), five events of probability 1/1,000,000 (denominator product 10^30 > 2^96), a 23rd event, 31-digit numbers, oversize scenarios, unused and unreachable nodes. | `tests/negative.rs`, `tests/cli.rs`. | Behaving as specified. |
| N6 | limitation | Exit status 5 (a real oracle disagreement) cannot be exercised end to end, because producing a disagreement needs a defect. Only its plumbing (a value, not text) is tested. | By construction. | Documented. Removing the plumbing test would require fault injection, which was rejected as added attack surface. |

## 13. Known limitations

1. Assumptions A1 to A7 (section 5) limit what any output means. A correct computation on wrong inputs is
   still wrong.
2. Exact method limits: 22 events, 22 minimal cut sets, a denominator product of 2^96. Larger inputs are
   refused, not approximated.
3. Run time is not bounded by the input. The oracle evaluates every gate for each of 2^n states of n events,
   so an input at the limit of 22 events and many gates takes far longer than the recorded scenarios. No timing
   measurement of such an input is recorded in an evidence record, and none is claimed.
4. The Rust code is not formally verified. No Kani, Lean or other proof exists for it.
5. The verification layers are not independent of the author (section 9). The Python re-implementation
   shares the written specification and the author's understanding.
6. The decimal expansion in a report is `None`, and the ratio alone is printed, when the long division would
   overflow 128 bits. With the supported denominators this does not occur in the recorded scenarios.
7. `shared_references` reports structural sharing, not common-cause risk.
8. Only Linux on x86-64 was exercised.
9. The local-only scans are textual and can be evaded by aliasing an import.
10. `tools/crosscheck.py` parses the current report format with regular expressions. A format change requires
    updating both.
11. No human, external or independent review exists. External review is recorded as outstanding.

## 14. Independent reproducibility procedure (field 13)

Needs the Rust toolchain pinned by the repository's `rust-toolchain.toml` and Python 3. No network, no
dependencies, no environment variables.

```bash
git clone https://github.com/Darth-Necro/NoKitty.git
cd NoKitty/research/recovery-model
bash tools/reproduce.sh
```

Until this directory is merged to the default branch, check out the revision named in the evidence file
first.

`tools/reproduce.sh` prints the toolchain versions and the source revision, builds with `--locked --offline`,
runs all 51 tests, prints the differential statistics, runs clippy with warnings denied and the format
check, compares every scenario report byte for byte with its committed baseline, runs `tools/crosscheck.py`
against the committed reports and the live binary, and finally tampers with a copy of a report and requires
the cross-check to reject it. It exits 0 only when every step passed, and 77 when the Python steps could not
run, which is not a pass. The recorded run, from a cold build, took under a minute (the started and
finished lines of the evidence record give the exact times).

Individual commands:

```bash
cargo test --locked --offline
cargo run --locked --offline -q -- --check scenarios/quorum-with-shared-provider.txt
python3 -B -I tools/crosscheck.py --binary ./target/debug/recovery-model
```

A reviewer who wants an independent check of the arithmetic should recompute section 11 by hand, not by
running this program.

## 15. Review status and what a reviewer should challenge (field 14)

Review status: **none**. The following are the points where an external reviewer would add the most value.

1. Is restricting the logic to coherent gates (A3) adequate for recovery readiness, or do real arrangements
   need negation (for example "restore succeeds only if the primary is *not* corrupted")?
2. Is the independence assumption (A1) acceptable for the intended scenarios, and is the beta-factor model
   (A5, D3) the right minimal treatment of correlation?
3. Is the bound in "Exact arithmetic" correct, in particular that every term is at most D and at most 2^22
   terms are added? (`src/model.rs`, `src/analysis.rs::include_exclude`.)
4. Do the hand derivations in section 11 contain a slip of their own?
5. Is a shared dependency (used by two gates) the right structural warning, given that it over- and
   under-reports common-cause exposure?
6. Is the refusal-first design the right behaviour for an advisory tool, compared with returning a bound?

## 16. Relationship to defensive public benefit (field 15)

The intended beneficiaries are people and organizations planning authorized recovery of their own
information: custodians of threshold arrangements, archives with redundant copies, and maintainers who have
to explain why a "3-of-5" arrangement is weaker than it looks. The benefit is making shared dependencies and
single points of failure visible and the arithmetic checkable. The tool is advisory and read-only. It
introduces no recovery mechanism, no key handling, no escrow and no network function, and it cannot be used
to defeat any protection (assumption A7).

## 17. Directory layout

| Path | Purpose |
|---|---|
| `src/` | The library (`ratio`, `model`, `analysis`, `scenario`, `report`, `error`) and the `recovery-model` binary. `unsafe` is forbidden. |
| `tests/` | The test suites in section 10.3. |
| `scenarios/` | Synthetic scenarios and their baseline reports. |
| `tools/crosscheck.py` | Independent Python cross-check with its own self-test. |
| `tools/reproduce.sh` | Clean-checkout reproduction, including the negative control. |
| `Cargo.toml`, `Cargo.lock` | Standalone workspace root (research charter RC-3), no dependencies. |

## 18. References

All entries are from recollection and unverified (section 3). Verify before citing.

1. W. E. Vesely, F. F. Goldberg, N. H. Roberts, D. F. Haasl, *Fault Tree Handbook*, NUREG-0492, U.S. Nuclear
   Regulatory Commission, 1981.
2. IEC 61025, *Fault tree analysis (FTA)*.
3. J. B. Fussell, W. E. Vesely, "A new methodology for obtaining cut sets for fault trees", *Transactions of
   the American Nuclear Society* 15, 1972.
4. A. Rauzy, "New algorithms for fault trees analysis", *Reliability Engineering and System Safety* 40, 1993.
5. K. N. Fleming, "A reliability model for common mode failure in redundant safety systems", General Atomic
   report GA-A13284, 1974.
6. A. Mosleh and others, *Procedures for Treating Common-Cause Failures in Safety and Reliability Studies*,
   NUREG/CR-4780, 1988 to 1989.
7. Z. W. Birnbaum, "On the importance of different components in a multicomponent system", in P. R.
   Krishnaiah (ed.), *Multivariate Analysis II*, Academic Press, 1969.
8. M. Rausand, A. Hoyland, *System Reliability Theory: Models, Statistical Methods, and Applications*, 2nd
   edition, Wiley, 2004.
