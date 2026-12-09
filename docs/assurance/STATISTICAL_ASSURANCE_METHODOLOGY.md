# Statistical Assurance Methodology

| Field | Value |
|---|---|
| Requirement | NK-MATH-012 |
| Status | PROPOSED methodology. **No statistical test is implemented.** |
| Date | 2026-12-09 |
| Authorization state | `specifications/VERIFICATION_STRATEGY.md` §2.7 and §2 level 8 forbid starting dudect-style or other constant-time timing-test implementation until Agent 03 supplies the contracts and the owner authorizes it. This document prepares the mathematics only. Renaming the work does not lift the restriction. |

## 1. What a statistical test can and cannot establish

1. A test of H0 "the two input classes produce the same timing distribution" that fails to reject H0 shows
   only that this experiment, at this sample size, on this machine, did not detect a difference. It is not
   a proof of constant-time execution and must never be reported as one.
2. Rejecting H0 is evidence of a data dependence under the stated conditions, subject to the false-positive
   rate below.
3. Randomness tests (NIST SP 800-22 style batteries) cannot establish cryptographic unpredictability: a
   deterministic generator with a secret seed passes them. They detect gross defects only. NoKitty obtains
   randomness from the provider's DRBG and does not test its output statistically as a security argument.

## 2. Design requirements for any future experiment

| Topic | Requirement |
|---|---|
| Hypotheses | State H0, H1, the statistic and the one- or two-sided alternative before collecting data. |
| Error rates | Fix the significance level `alpha` per test. With `m` simultaneous tests the family-wise rate is at most `m*alpha` (Bonferroni); report the corrected threshold, not the per-test one. |
| Power | Choose the sample size `n` from a stated minimum effect size `delta` and target power `1 - beta`. Report the smallest detectable effect at the achieved `n`. "No difference found" is meaningless without it. |
| Interval estimates | Report the effect estimate with a confidence interval (bootstrap or t-based, stated), never only a p-value. |
| Measurement | Raw cycle counts only; fixed CPU frequency where possible; pinned core; warm-up discarded; outlier handling declared in advance (cropping percentiles are a pre-registered choice, not tuned after seeing data). |
| Randomized ordering | Interleave the compared classes in a randomized order drawn from a seeded PRNG used for scheduling only. The seed is recorded. It must never be reused as key material, nonce or any cryptographic input. |
| Confounders | Record CPU model and microcode, kernel, governor, SMT state, co-tenant load, compiler flags, provider build. A result transfers only to the recorded environment. Shared CI runners are weak evidence and must be labelled so. |
| Variance | Report between-run and within-run variance; repeat on independent boots. |
| Reproducibility | Commit the raw samples (or their hash and a retrievable copy), the analysis script, versions and the exact command. |
| Negative control | Every harness ships with a deliberately leaky function that it must flag, and a constant function that it must not flag at the stated false-positive rate. A harness without both controls is not evidence. |
| Interpretation | Result vocabulary: "leakage detected", "no leakage detected at effect size >= delta, power P". Never "constant time". |

## 3. Candidate statistics (for Agent 03 selection)

- Welch's t-test on (optionally cropped) timing samples, as in dudect. Sensitive to mean shifts only.
- Kolmogorov-Smirnov or Mann-Whitney U for distributional differences.
- A permutation test for the mean difference: exact under exchangeability, no normality assumption.

Each has blind spots (e.g. equal means, differing tails). Using several raises the multiple-testing burden
(§2, error rates). The choice, and the thresholds, are Agent 03 decisions.

## 4. Prerequisites before implementation (blockers)

| # | Prerequisite | Owner |
|---|---|---|
| 1 | Agent 03 contract naming the operations under test, the secret-dependent inputs and the input classes | Agent 03 |
| 2 | Owner authorization of the workstream | Owner |
| 3 | A fixed measurement environment on owner hardware (not shared CI) | Owner |
| 4 | Decision on which provider builds are in scope | Agent 03 |

## 5. Relation to formal methods

Statistical timing evidence and Kani/Lean evidence are different categories. Kani results in this
repository concern functional properties of public-data parsing code. Nothing in `docs/assurance/` makes any
claim about timing.
