//! Exact probability and usage-limit calculators against the independent oracle (NK-MATH-009, NK-MATH-010).
mod support;
use nokitty_mathref::probability::{
    Dyadic, ProbError, aggregate_bound, collision_bound, gcm_max_plaintext_bytes,
    gcm_random_iv_limit, max_invocations,
};
use support::data_lines;

#[test]
fn collision_bounds_match_the_oracle_exactly() {
    let mut n = 0;
    for l in data_lines(support::BOUNDS) {
        let f: Vec<&str> = l.split(' ').collect();
        let (q, bits): (u64, u32) = (f[1].parse().unwrap(), f[2].parse().unwrap());
        assert_eq!(
            collision_bound(q, bits).unwrap().to_fraction_string(),
            f[3],
            "{}",
            f[0]
        );
        n += 1;
    }
    assert_eq!(n, 9);
}

#[test]
fn max_invocations_match_the_oracle_and_are_exactly_tight() {
    let mut n = 0;
    for l in data_lines(support::MAXQ) {
        let f: Vec<u64> = l.split(' ').map(|t| t.parse().unwrap()).collect();
        let (bits, te, expect) = (f[0] as u32, f[1] as u32, f[2]);
        let got = max_invocations(bits, te).unwrap();
        assert_eq!(got, expect, "bits={bits} target=2^-{te}");
        // Tightness, in exact arithmetic: the bound holds at `got` and fails at `got + 1`.
        assert!(
            collision_bound(got, bits)
                .unwrap()
                .at_most_pow2_neg(te)
                .unwrap()
        );
        assert!(
            !collision_bound(got + 1, bits)
                .unwrap()
                .at_most_pow2_neg(te)
                .unwrap()
        );
        n += 1;
    }
    assert!(n >= 14);
}

#[test]
fn gcm_limits_are_derived_from_their_criteria() {
    assert_eq!(gcm_random_iv_limit(), Ok(1 << 32));
    assert_eq!(gcm_max_plaintext_bytes(), (1 << 36) - 32);
    assert_eq!(gcm_max_plaintext_bytes() * 8, (1 << 39) - 256);
    // The pair bound at the limit is strictly below 2^-33, and one more invocation crosses it.
    assert!(
        collision_bound(1 << 32, 96)
            .unwrap()
            .less_than_pow2_neg(33)
            .unwrap()
    );
    assert!(
        !collision_bound((1 << 32) + 1, 96)
            .unwrap()
            .at_most_pow2_neg(33)
            .unwrap()
    );
}

#[test]
fn per_key_limit_does_not_bound_fleet_risk() {
    // 2^20 independent keys, each used 2^32 times: the union bound is 2^20 times the per-key bound.
    let one = collision_bound(1 << 32, 96).unwrap();
    let fleet = aggregate_bound(1 << 20, 1 << 32, 96).unwrap();
    assert!(one.less_than_pow2_neg(33).unwrap());
    assert!(
        !fleet.at_most_pow2_neg(14).unwrap(),
        "fleet bound exceeds 2^-14"
    );
    assert!(fleet.less_than_pow2_neg(13).unwrap(), "and is below 2^-13");
    // One key and one fleet member coincide.
    assert_eq!(aggregate_bound(1, 1 << 32, 96).unwrap(), one);
    assert_eq!(aggregate_bound(0, 1 << 32, 96).unwrap().numerator(), 0);
}

#[test]
fn small_cases_by_hand() {
    assert_eq!(collision_bound(0, 8).unwrap().to_fraction_string(), "0/1");
    assert_eq!(collision_bound(1, 8).unwrap().to_fraction_string(), "0/1");
    assert_eq!(collision_bound(2, 8).unwrap().to_fraction_string(), "1/256"); // 2*1/2^9
    assert_eq!(collision_bound(3, 1).unwrap().to_fraction_string(), "3/2"); // a bound may exceed 1: it is only a bound
    assert_eq!(max_invocations(8, 1), Ok(16)); // q(q-1) <= 2^8: 16*15 = 240 passes, 17*16 = 272 does not
    assert_eq!(max_invocations(8, 8), Ok(2)); // q(q-1) <= 2: only q = 2
}

/// Lowest terms of `num / 2^k`-style fractions whose denominator is a power of two.
fn reduce_dyadic(mut num: u128, mut den: u128) -> (u128, u128) {
    while den > 1 && num.is_multiple_of(2) {
        num /= 2;
        den /= 2;
    }
    if num == 0 { (0, 1) } else { (num, den) }
}

/// Exact `P(collision) = 1 - prod_{i<q}(N-i)/N` with `N = 2^bits`, in lowest terms; `None` if `u128` overflows.
fn exact_collision(bits: u32, q: u32) -> Option<(u128, u128)> {
    let n = 1_u128 << bits;
    let den = n.checked_pow(q)?;
    let mut none = 1_u128;
    for i in 0..u128::from(q) {
        none = none.checked_mul(n.checked_sub(i)?)?; // q > N would make a factor negative: probability is 1
    }
    Some(reduce_dyadic(den - none, den))
}

#[test]
fn exact_probabilities_in_the_oracle_match_an_independent_exact_computation() {
    let mut rows = 0;
    for l in data_lines(support::BIRTHDAY) {
        let f: Vec<&str> = l.split(' ').collect();
        let (n, q): (u128, u32) = (f[0].parse().unwrap(), f[1].parse().unwrap());
        let (num, den) = f[2].split_once('/').unwrap();
        let oracle: (u128, u128) = (num.parse().unwrap(), den.parse().unwrap());
        assert_eq!(
            exact_collision(n.trailing_zeros(), q),
            Some(oracle),
            "n={n} q={q}"
        );
        rows += 1;
    }
    assert_eq!(rows, 5);
}

#[test]
fn the_union_bound_dominates_the_exact_probability_on_a_grid() {
    // For every (N, q) whose exact value fits u128: bound >= exact, i.e. Boole's inequality, on the nose.
    let mut checked = 0;
    for bits in [4_u32, 6, 8, 10] {
        for q in 0..=60_u32 {
            let Some((en, ed)) = exact_collision(bits, q) else {
                continue;
            };
            let b = collision_bound(u64::from(q), bits).unwrap();
            let (bn, bd) = (b.numerator(), b.denominator());
            // bn/bd >= en/ed  <=>  bn * ed >= en * bd; both sides are exact products or the case is skipped loudly.
            let (l, r) = (bn.checked_mul(ed), en.checked_mul(bd));
            let (Some(l), Some(r)) = (l, r) else { continue };
            assert!(l >= r, "bits={bits} q={q}: bound below exact probability");
            checked += 1;
        }
    }
    assert!(checked >= 60, "grid too small to mean anything: {checked}");
}

#[test]
fn domain_errors_and_overflow() {
    assert_eq!(collision_bound(5, 0), Err(ProbError::BadBits));
    assert_eq!(collision_bound(5, 127), Err(ProbError::BadBits));
    assert_eq!(max_invocations(0, 1), Err(ProbError::BadBits));
    assert_eq!(max_invocations(96, 128), Err(ProbError::BadExponent));
    // Largest exponent the calculator accepts: q(q-1) <= 2^127. The answer is still a u64.
    let big = max_invocations(126, 0).unwrap();
    assert!(u128::from(big) * u128::from(big - 1) <= 1_u128 << 127);
    assert!(u128::from(big + 1) * u128::from(big) > 1_u128 << 127);
    assert_eq!(
        aggregate_bound(u64::MAX, u64::MAX, 96),
        Err(ProbError::Overflow)
    );
    assert_eq!(Dyadic::new(1, 128), Err(ProbError::BadExponent));
    assert_eq!(Dyadic::new(8, 3).unwrap().to_fraction_string(), "1/1");
    assert_eq!(Dyadic::new(0, 99).unwrap().to_fraction_string(), "0/1");
    assert_eq!(
        Dyadic::new(1, 3).unwrap().at_most_pow2_neg(128),
        Err(ProbError::BadExponent)
    );
    assert_eq!(max_invocations(8, 20), Ok(1)); // target tighter than 2^-(bits+1): only a single value is safe
}

#[test]
fn threshold_comparisons_are_exact_at_the_boundary() {
    let d = Dyadic::new(1, 33).unwrap(); // exactly 2^-33
    assert!(d.at_most_pow2_neg(33).unwrap());
    assert!(!d.less_than_pow2_neg(33).unwrap());
    assert!(d.less_than_pow2_neg(32).unwrap());
    assert!(!d.at_most_pow2_neg(34).unwrap());
    let z = Dyadic::new(0, 5).unwrap();
    assert!(z.at_most_pow2_neg(127).unwrap() && z.less_than_pow2_neg(127).unwrap());
}
