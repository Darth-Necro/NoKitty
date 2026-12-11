//! FIPS 204 `Power2Round` / Decompose against the independent oracle (NK-MATH-004, NK-MATH-005).
mod support;
use nokitty_mathref::rounding::{D, Q, RoundingError, decompose, mod_pm, power2round};
use support::{FNV_OFFSET, data_lines, fnv1a64_update};

const GAMMA2: [u32; 2] = [95_232, 261_888];

fn stream_checksum(f: impl Fn(u32) -> (u32, i32)) -> u64 {
    let mut h = FNV_OFFSET;
    for r in 0..Q {
        let (r1, r0) = f(r);
        fnv1a64_update(&mut h, &r1.to_le_bytes());
        fnv1a64_update(&mut h, &r0.to_le_bytes());
    }
    h
}

fn oracle_checksum(name: &str) -> u64 {
    for l in data_lines(support::ROUNDING) {
        if let Some((k, v)) = l.split_once(' ')
            && k == name
        {
            return u64::from_str_radix(v, 16).unwrap();
        }
    }
    panic!("no oracle checksum {name}");
}

#[test]
fn power2round_over_all_of_zq_matches_the_oracle_and_the_definition() {
    let sum = stream_checksum(|r| power2round(r, D).unwrap());
    assert_eq!(sum, oracle_checksum("power2round_d13"));
    for r in 0..Q {
        let (r1, r0) = power2round(r, D).unwrap();
        assert_eq!(
            i64::from(r1) * (1 << D) + i64::from(r0),
            i64::from(r),
            "r = r1*2^d + r0"
        );
        assert!(
            -(1 << (D - 1)) < r0 && r0 <= (1 << (D - 1)),
            "r0 in (-2^(d-1), 2^(d-1)]"
        );
        assert!(r1 <= (Q - 1) >> D);
    }
}

#[test]
fn decompose_over_all_of_zq_matches_the_oracle_and_the_definition() {
    for g2 in GAMMA2 {
        let alpha = 2 * g2;
        let sum = stream_checksum(|r| decompose(r, alpha).unwrap());
        assert_eq!(
            sum,
            oracle_checksum(&format!("decompose_gamma2_{g2}")),
            "gamma2={g2}"
        );
        let m = (Q - 1) / alpha;
        for r in 0..Q {
            let (r1, r0) = decompose(r, alpha).unwrap();
            // r = r1*alpha + r0 (mod q); r1 in [0, m-1]; r0 within one alpha/2 of zero (the wrap case reaches -alpha/2 - 1... see below).
            assert_eq!(
                (i64::from(r1) * i64::from(alpha) + i64::from(r0) - i64::from(r))
                    .rem_euclid(i64::from(Q)),
                0
            );
            assert!(r1 < m, "r1={r1} must be < (q-1)/alpha = {m}");
            let half = i64::from(alpha / 2);
            let r0 = i64::from(r0);
            assert!(
                (-half..=half).contains(&r0),
                "|r0| <= alpha/2, r={r} r0={r0}"
            );
        }
    }
}

#[test]
fn oracle_spot_vectors() {
    let mut n = 0;
    for l in data_lines(support::ROUNDING) {
        let f: Vec<&str> = l.split(' ').collect();
        let get = |k: &str| -> i64 {
            f.iter()
                .find_map(|t| t.strip_prefix(k))
                .unwrap()
                .parse()
                .unwrap()
        };
        match f[0] {
            "p2r" => {
                assert_eq!(
                    power2round(get("r=") as u32, D).unwrap(),
                    (get("r1=") as u32, get("r0=") as i32)
                );
                n += 1;
            }
            "dec" => {
                let a = 2 * get("g2=") as u32;
                assert_eq!(
                    decompose(get("r=") as u32, a).unwrap(),
                    (get("r1=") as u32, get("r0=") as i32)
                );
                n += 1;
            }
            _ => {}
        }
    }
    assert_eq!(n, 13 * 3);
}

#[test]
fn the_wraparound_case_is_exercised() {
    // r - r0 = q - 1 is the one input class that triggers the special case; find it independently.
    for g2 in GAMMA2 {
        let alpha = 2 * g2;
        let wrap: Vec<u32> = (0..Q)
            .filter(|&r| i64::from(r) - i64::from(mod_pm(r, alpha).unwrap()) == i64::from(Q) - 1)
            .collect();
        assert!(
            !wrap.is_empty(),
            "gamma2={g2}: the wrap-around branch is reachable"
        );
        for r in wrap {
            let (r1, r0) = decompose(r, alpha).unwrap();
            assert_eq!(r1, 0);
            assert_eq!(i64::from(r0), i64::from(mod_pm(r, alpha).unwrap()) - 1);
        }
    }
}

#[test]
fn domain_errors() {
    assert_eq!(power2round(Q, D), Err(RoundingError::NotCanonical));
    assert_eq!(power2round(0, 0), Err(RoundingError::BadWidth));
    assert_eq!(power2round(0, 31), Err(RoundingError::BadWidth));
    assert_eq!(decompose(Q, 2 * 95_232), Err(RoundingError::NotCanonical));
    assert_eq!(decompose(0, 0), Err(RoundingError::BadAlpha));
    assert_eq!(decompose(0, 7), Err(RoundingError::BadAlpha)); // odd
    assert_eq!(decompose(0, 2 * 95_233), Err(RoundingError::BadAlpha)); // even, does not divide q-1
    assert_eq!(mod_pm(5, 0), Err(RoundingError::BadAlpha));
    assert_eq!(mod_pm(5, u32::MAX), Err(RoundingError::BadAlpha));
}

#[test]
fn mlkem_style_parameters_are_refused() {
    // 3329 is not a divisor of q-1 for ML-DSA, and ML-KEM has no Decompose. A KEM-sized alpha is rejected.
    assert_eq!(decompose(1, 3328), Err(RoundingError::BadAlpha));
}
