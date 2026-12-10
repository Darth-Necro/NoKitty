//! NK-AMATH-009: reliability of threshold recovery, computed with the production
//! `recovery::Config::authorize` as the structure function. Finding F-2 (`ADVANCED_MATH_ASSURANCE.md` §7).
//!
//! Probabilities here are illustrative inputs (independent compromise with probability 1/100 per
//! component), not measurements; the structural results (cut sets) do not depend on them.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a failed assertion is the test result"
)]

use nokitty_amath::nat::Nat;
use nokitty_amath::ratio::Ratio;
use nokitty_amath::reliability::{
    AssessError, MAX_COMPONENTS, assess_recovery, binomial_upper_tail, recovery_failure_probability,
};
use nokitty_core::recovery::{Authority, Config, RecoveryError};

fn independent(n: u32) -> Vec<Authority> {
    (0..n)
        .map(|i| Authority {
            id: i,
            key: 100 + u64::from(i),
            registered_by: None,
        })
        .collect()
}

fn registered_by(n: u32, registrar: impl Fn(u32) -> u64) -> Vec<Authority> {
    (0..n)
        .map(|i| Authority {
            id: i,
            key: 100 + u64::from(i),
            registered_by: Some(registrar(i)),
        })
        .collect()
}

fn binomial(n: u64, k: u64) -> u64 {
    (0..k).fold(1, |acc, i| acc * (n - i) / (i + 1))
}

/// With independent registrations, recovery fails exactly when more than n - t authority keys are
/// compromised: every minimal cut set has n - t + 1 keys, and there are C(n, n - t + 1) of them.
#[test]
fn independent_authorities_need_n_minus_t_plus_one_compromises() {
    for n in 2u32..=7 {
        for t in 2..=n as usize {
            let a = assess_recovery(&independent(n), t).unwrap();
            let k = n as usize + 1 - t;
            assert_eq!(
                (a.min_cut_size, a.independent_min_cut_size),
                (k, k),
                "n={n} t={t}"
            );
            assert!(a.minimal_cut_sets.iter().all(|c| c.len() == k));
            assert_eq!(
                a.minimal_cut_sets.len() as u64,
                binomial(u64::from(n), k as u64)
            );
            // t = n leaves no redundancy: every authority key is then a single point of failure.
            assert_eq!(
                a.single_points_of_failure.len(),
                if k == 1 { n as usize } else { 0 }
            );
        }
    }
}

/// F-2: `Config::new` accepts five authorities that one key registered, with threshold 3, because it
/// checks only identity distinctness. That key's compromise alone makes recovery impossible: the
/// minimum cut falls from 3 to 1.
#[test]
fn f2_a_shared_registrar_is_an_undetected_single_point_of_failure() {
    const REGISTRAR: u64 = 7;
    let shared = registered_by(5, |_| REGISTRAR);
    assert!(
        Config::new(shared.clone(), 3).is_ok(),
        "the configuration is accepted"
    );
    let a = assess_recovery(&shared, 3).unwrap();
    assert_eq!(a.independent_min_cut_size, 3);
    assert_eq!(a.min_cut_size, 1);
    assert_eq!(a.single_points_of_failure, vec![REGISTRAR]);
    // The other minimal cuts are the expected 3-of-5 authority-key sets.
    assert_eq!(a.minimal_cut_sets.len(), 1 + 10);

    // Partly shared: one registrar for three authorities, another for two. The first is a single
    // point of failure (it leaves 2 < 3 eligible); the second is not (it leaves 3).
    let partial = registered_by(5, |i| if i < 3 { 1 } else { 2 });
    let a = assess_recovery(&partial, 3).unwrap();
    assert_eq!(a.single_points_of_failure, vec![1]);
    assert!(a.minimal_cut_sets.iter().any(|c| c == &vec![2, 100]));

    // A chain: authority 1 registered by authority 0's key. Compromising key 100 removes both.
    let chain = vec![
        Authority {
            id: 0,
            key: 100,
            registered_by: None,
        },
        Authority {
            id: 1,
            key: 101,
            registered_by: Some(100),
        },
        Authority {
            id: 2,
            key: 102,
            registered_by: None,
        },
    ];
    let a = assess_recovery(&chain, 2).unwrap();
    assert_eq!(a.components, vec![100, 101, 102]);
    assert_eq!(a.single_points_of_failure, vec![100]);
    assert_eq!(a.independent_min_cut_size, 2);
}

/// Two independent computations of the same probability agree exactly: enumeration of all 2^m
/// compromise patterns through `Config::authorize`, and the binomial tail in closed form. Hiding the
/// shared registrar behind an independence assumption understates the failure probability more than
/// a thousandfold at p = 1/100.
#[test]
fn exact_failure_probability_and_the_cost_of_assuming_independence() {
    let p = Ratio::from_u64s(1, 100).unwrap();
    let naive = binomial_upper_tail(5, 3, &p).unwrap();
    let independent_exact = recovery_failure_probability(&independent(5), 3, &p)
        .unwrap()
        .unwrap();
    assert_eq!(independent_exact, naive);

    let shared = recovery_failure_probability(&registered_by(5, |_| 7), 3, &p)
        .unwrap()
        .unwrap();
    // P(shared) = p_R + (1 - p_R) * P(Bin(5, p) >= 3).
    let expected = &p + &(&Ratio::one().checked_sub(&p).unwrap() * &naive);
    assert_eq!(shared, expected);
    let ratio = shared.checked_div(&naive).unwrap();
    assert!(ratio > Ratio::integer(Nat::from(1000u64)), "ratio {ratio}");
    assert!(ratio < Ratio::integer(Nat::from(1100u64)), "ratio {ratio}");
}

#[test]
fn invalid_and_oversized_inputs_are_refused() {
    assert_eq!(
        assess_recovery(&independent(3), 1),
        Err(AssessError::Config(RecoveryError::ThresholdTooLow))
    );
    assert_eq!(
        assess_recovery(&independent(3), 4),
        Err(AssessError::Config(RecoveryError::ThresholdUnreachable))
    );
    let too_many = registered_by(11, |i| 1000 + u64::from(i));
    assert_eq!(
        assess_recovery(&too_many, 2),
        Err(AssessError::TooManyComponents(22))
    );
    assert_eq!(MAX_COMPONENTS, 20);
}
