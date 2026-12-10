//! NK-AMATH-004 / 005: theorems C1 to C3 (`ADVANCED_MATH_ASSURANCE.md` §5.1) checked exhaustively on bounded
//! domains with exact arithmetic, plus extreme inputs.
//!
//! These checks do not replace the general proofs in §5.1; they test the proofs' statements, and this
//! crate's arithmetic, on every case of the stated domains.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a failed assertion is the test result"
)]

use nokitty_amath::collision::{
    CollisionError, DEFAULT_EXACT_LIMIT_BITS, approximation_error_bound, enclose, exact,
    exp_neg_bounds, lower_bound, max_samples_within, union_bound, upper_bound,
};
use nokitty_amath::nat::Nat;
use nokitty_amath::ratio::Ratio;

fn nat(v: u64) -> Nat {
    Nat::from(v)
}

/// The integer form of C1 proved by induction in §5.1: with `D_n = N^n - N(N-1)...(N-n+1)` (number of
/// n-tuples with a repeat), `D_{n+1} = N D_n + n ff_n` and `2 D_n <= n(n-1) N^(n-1)`.
#[test]
fn union_bound_induction_statement_holds_for_all_small_cases() {
    for space in 1u64..=40 {
        let big_n = nat(space);
        let mut power = Nat::one(); // N^n
        let mut falling = Nat::one(); // ff_n = N(N-1)...(N-n+1), zero once n > N
        let mut repeats = Nat::zero(); // D_n
        for n in 0u64..=space + 2 {
            assert_eq!(
                &power,
                &(&repeats + &falling),
                "N^n = D_n + ff_n (N={space}, n={n})"
            );
            // 2 D_n N <= n(n-1) N^n, the form that avoids N^(n-1) for n = 0.
            let lhs = (&repeats * &big_n).mul_u32(2);
            let rhs = &(&nat(n) * &nat(n.saturating_sub(1))) * &power;
            assert!(lhs <= rhs, "C1 integer form fails at N={space}, n={n}");
            // Step to n + 1 using the recurrence, and check it against the direct definition.
            let next_repeats = &(&big_n * &repeats) + &(&nat(n) * &falling);
            power = &power * &big_n;
            falling = &falling * &big_n.checked_sub(&nat(n)).unwrap_or_default();
            repeats = next_repeats;
        }
    }
}

/// C1 and C2 against the exact probability, for every `1 <= N <= 64` and `0 <= n <= N + 2`.
#[test]
fn enclosure_contains_the_exact_value_on_the_whole_small_domain() {
    let mut cases = 0;
    for space in 1u64..=64 {
        for n in 0..=space + 2 {
            let (s, sp) = (nat(n), nat(space));
            let p = exact(n, &sp, DEFAULT_EXACT_LIMIT_BITS).unwrap();
            let low = lower_bound(&s, &sp).unwrap();
            let up = upper_bound(&s, &sp).unwrap();
            assert!(low <= p && p <= up, "N={space} n={n}: {low} <= {p} <= {up}");
            assert!(p <= union_bound(&s, &sp).unwrap() || n > space);
            cases += 1;
        }
    }
    assert_eq!(cases, (1..=64u64).map(|s| s + 3).sum::<u64>());
}

/// C2 and C3 with rigorous bounds on `e^-mu`: `1 - e^-mu <= P <= 1 - e^-mu + nu` where `nu` is defined.
#[test]
fn approximation_error_bound_holds() {
    let mut checked = 0;
    for space in [2u64, 3, 10, 64, 365, 1000, 4096] {
        for n in 0..=space {
            let (s, sp) = (nat(n), nat(space));
            let mu = union_bound(&s, &sp).unwrap();
            if mu > Ratio::one() {
                continue; // exp_neg_bounds' series domain; the Python reference covers mu > 1 by squaring
            }
            let p = exact(n, &sp, DEFAULT_EXACT_LIMIT_BITS).unwrap();
            let (e_low, e_high) = exp_neg_bounds(&mu, 10).unwrap();
            let one_minus_p = Ratio::one().checked_sub(&p).unwrap();
            assert!(
                one_minus_p <= e_low,
                "C2 (P >= 1 - e^-mu) at N={space} n={n}"
            );
            if let Some(nu) = approximation_error_bound(&s, &sp).unwrap() {
                assert!(e_high <= &nu + &one_minus_p, "C3 at N={space} n={n}");
                checked += 1;
            }
        }
    }
    // Every n with mu <= 1 in these spaces (3 + 3 + 6 + 12 + 28 + 46 + 92): nothing silently skipped.
    assert_eq!(checked, 190);
}

#[test]
fn probability_is_monotone_in_samples() {
    for space in [5u64, 50, 365] {
        let mut previous = Ratio::zero();
        for n in 0..=space + 1 {
            let p = exact(n, &nat(space), DEFAULT_EXACT_LIMIT_BITS).unwrap();
            assert!(p >= previous, "P decreased at N={space} n={n}");
            previous = p;
        }
        assert_eq!(previous, Ratio::one());
    }
}

/// `max_samples_within` returns exactly the largest `n` whose union bound meets the target.
#[test]
fn admissible_sample_count_is_tight() {
    let targets = [
        Ratio::pow2(-32),
        Ratio::pow2(-64),
        Ratio::from_u64s(1, 3).unwrap(),
        Ratio::one(),
        Ratio::zero(),
    ];
    for space in [
        nat(1),
        nat(365),
        Nat::pow2(64),
        Nat::pow2(96),
        Nat::pow2(255),
    ] {
        for t in &targets {
            let n = max_samples_within(&space, t).unwrap();
            let next = &n + &Nat::one();
            assert!(union_bound(&n, &space).unwrap() <= *t);
            assert!(union_bound(&next, &space).unwrap() > *t);
        }
    }
}

/// Extreme and invalid inputs: huge spaces and sample counts never overflow, underflow or lose
/// precision, and impossible inputs are errors rather than numbers.
#[test]
fn extreme_inputs() {
    // Huge space, tiny probability: no underflow to zero.
    let space = Nat::pow2(4096);
    let p = union_bound(&nat(2), &space).unwrap();
    assert_eq!(p.floor_log2(), Some(-4096));
    assert!(lower_bound(&nat(2), &space).unwrap() > Ratio::zero());
    // Sample count far above the space: exactly one, no overflow.
    let n = Nat::pow2(200);
    assert_eq!(lower_bound(&n, &Nat::pow2(100)).unwrap(), Ratio::one());
    assert_eq!(upper_bound(&n, &Nat::pow2(100)).unwrap(), Ratio::one());
    // A sample count beyond u64 still gets a rigorous enclosure.
    let e = enclose(&Nat::pow2(70), &Nat::pow2(256), DEFAULT_EXACT_LIMIT_BITS).unwrap();
    assert!(e.exact.is_none() && e.lower <= e.upper);
    // Empty space is an error everywhere.
    assert_eq!(
        enclose(&nat(1), &Nat::zero(), 0),
        Err(CollisionError::EmptySpace)
    );
    assert_eq!(
        lower_bound(&nat(1), &Nat::zero()),
        Err(CollisionError::EmptySpace)
    );
    assert_eq!(
        approximation_error_bound(&nat(1), &Nat::zero()),
        Err(CollisionError::EmptySpace)
    );
    // Outside C3's domain (2(n-1) > N) no error bound is claimed.
    assert_eq!(approximation_error_bound(&nat(10), &nat(17)).unwrap(), None);
    assert!(
        approximation_error_bound(&nat(10), &nat(18))
            .unwrap()
            .is_some()
    );
}

/// The cancellation-prone form `1 - prod(1 - k/N)` is evaluated exactly, so a probability of 2^-96
/// does not vanish (in binary64, 1 - (1 - 2^-96) is 0).
#[test]
fn no_catastrophic_cancellation() {
    let p = exact(2, &Nat::pow2(96), DEFAULT_EXACT_LIMIT_BITS).unwrap();
    assert_eq!(p, Ratio::pow2(-96));
}
