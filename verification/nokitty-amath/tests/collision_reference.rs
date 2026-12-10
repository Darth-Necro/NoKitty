//! NK-AMATH-004 / 014: the Rust collision functions agree exactly with an independent reference.
//!
//! `tests/fixtures/collision_reference.txt` is produced by `tools/collision_reference.py`, which uses
//! Python's own big integers and `fractions.Fraction`, a different algorithm for the exact value
//! (a product of `1 - k/N` instead of a falling factorial over `N^n`), and binary search instead of the
//! closed form for the largest admissible sample count. Agreement is checked by exact rational
//! equality. `python3 tools/collision_reference.py --check` (run by `scripts/verify.sh`) confirms that
//! the committed fixture is what the generator produces.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a failed assertion is the test result"
)]

use nokitty_amath::collision::{
    self, approximation_error_bound, lower_bound, max_samples_within, union_bound,
};
use nokitty_amath::nat::Nat;
use nokitty_amath::ratio::Ratio;

const FIXTURE: &str = include_str!("fixtures/collision_reference.txt");

fn rational(field: &str) -> Option<Ratio> {
    if field == "-" {
        return None;
    }
    let (n, d) = field.split_once('/').expect("num/den");
    Some(
        Ratio::new(
            n.parse().expect("numerator"),
            d.parse().expect("denominator"),
        )
        .expect("den > 0"),
    )
}

#[test]
fn every_reference_value_is_reproduced_exactly() {
    let mut probability_rows = 0;
    let mut exact_rows = 0;
    let mut target_rows = 0;
    for line in FIXTURE.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split_whitespace().collect();
        match f.as_slice() {
            ["P", space, samples, exact, mu, low, nu] => {
                let space: Nat = space.parse().unwrap();
                let samples: Nat = samples.parse().unwrap();
                assert_eq!(
                    Some(union_bound(&samples, &space).unwrap()),
                    rational(mu),
                    "mu {line}"
                );
                assert_eq!(
                    Some(lower_bound(&samples, &space).unwrap()),
                    rational(low),
                    "L {line}"
                );
                assert_eq!(
                    approximation_error_bound(&samples, &space).unwrap(),
                    rational(nu),
                    "nu {line}"
                );
                let rust_exact = samples.to_u64().and_then(|n| {
                    collision::exact(n, &space, collision::DEFAULT_EXACT_LIMIT_BITS).ok()
                });
                assert_eq!(rust_exact, rational(exact), "exact {line}");
                exact_rows += usize::from(rust_exact.is_some());
                probability_rows += 1;
            }
            ["M", space, target, n_max] => {
                let space: Nat = space.parse().unwrap();
                let target = rational(target).unwrap();
                assert_eq!(
                    max_samples_within(&space, &target).unwrap(),
                    n_max.parse::<Nat>().unwrap(),
                    "n_max {line}"
                );
                target_rows += 1;
            }
            _ => panic!("malformed fixture line: {line}"),
        }
    }
    // The fixture is not silently empty or truncated.
    assert_eq!((probability_rows, exact_rows, target_rows), (25, 18, 7));
}
