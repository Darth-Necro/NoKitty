//! Algebraic properties of `Z_3329` and `Z_8380417` (NK-MATH-005).
mod support;
use nokitty_mathref::zq::{MLDSA, MLDSA_ZETA, MLKEM, MLKEM_ZETA, Modulus, ZqError};
use support::{Lcg, data_lines, fact};

fn all_residues(m: Modulus) -> impl Iterator<Item = u32> {
    0..m.value()
}

#[test]
fn moduli_are_the_standardised_primes_and_have_the_stated_forms() {
    assert_eq!(MLKEM.value(), 3329);
    assert_eq!(MLDSA.value(), 8_380_417);
    assert_eq!(MLDSA.value(), (1 << 23) - (1 << 13) + 1);
    assert!(MLKEM.is_prime() && MLDSA.is_prime());
    assert_ne!(MLKEM.name(), MLDSA.name());
}

#[test]
fn structural_facts_match_the_independent_oracle() {
    assert_eq!(fact("q_mlkem").parse::<u32>().unwrap(), MLKEM.value());
    assert_eq!(fact("q_mldsa").parse::<u32>().unwrap(), MLDSA.value());
    assert_eq!(fact("zeta_mlkem").parse::<u32>().unwrap(), MLKEM_ZETA);
    assert_eq!(fact("zeta_mldsa").parse::<u32>().unwrap(), MLDSA_ZETA);
    assert_eq!(
        MLKEM.order(MLKEM_ZETA),
        Ok(fact("zeta_mlkem_order").parse().unwrap())
    );
    assert_eq!(
        MLDSA.order(MLDSA_ZETA),
        Ok(fact("zeta_mldsa_order").parse().unwrap())
    );
    // The exact statements the NTT definitions depend on.
    assert_eq!(MLKEM.pow(MLKEM_ZETA, 128), Ok(MLKEM.value() - 1)); // zeta^128 = -1, so zeta is a primitive 256th root
    assert_eq!(MLDSA.pow(MLDSA_ZETA, 256), Ok(MLDSA.value() - 1)); // zeta^256 = -1, so zeta is a primitive 512th root
}

#[test]
fn mlkem_has_no_element_of_order_512_so_its_ntt_is_incomplete() {
    // q - 1 = 2^8 * 13, so by Lagrange no element has order 512: a full 256-point negacyclic NTT does not exist
    // in Z_3329. (FIPS 203 §4.3 uses 128 degree-2 factors instead.) Exhaustive over all 3328 units.
    let mut max_two_power = 1_u32;
    for a in 1..MLKEM.value() {
        let ord = MLKEM.order(a).unwrap();
        assert_eq!(3328 % ord, 0, "order must divide q-1 (Lagrange), a={a}");
        assert_ne!(ord % 512, 0);
        max_two_power = max_two_power.max(ord & ord.wrapping_neg());
    }
    assert_eq!(max_two_power, 256);
}

#[test]
fn fermat_holds_for_every_unit_of_mlkem() {
    for a in 1..MLKEM.value() {
        assert_eq!(MLKEM.pow(a, u64::from(MLKEM.value() - 1)), Ok(1));
    }
}

#[test]
fn field_axioms_exhaustive_over_mlkem_for_pairs() {
    let q = MLKEM.value();
    for a in all_residues(MLKEM) {
        assert_eq!(MLKEM.add(a, 0), Ok(a));
        assert_eq!(MLKEM.mul(a, 1), Ok(a));
        assert_eq!(MLKEM.add(a, MLKEM.neg(a).unwrap()), Ok(0));
        for b in all_residues(MLKEM) {
            let s = MLKEM.add(a, b).unwrap();
            assert!(s < q);
            assert_eq!(s, (a + b) % q);
            assert_eq!(MLKEM.sub(s, b), Ok(a));
            assert_eq!(MLKEM.add(a, b), MLKEM.add(b, a));
            assert_eq!(MLKEM.mul(a, b), MLKEM.mul(b, a));
            assert_eq!(
                MLKEM.mul(a, b).unwrap(),
                ((u64::from(a) * u64::from(b)) % u64::from(q)) as u32
            );
        }
    }
}

#[test]
fn distributive_and_associative_over_mlkem_for_edge_third_operands() {
    let q = MLKEM.value();
    for c in [0, 1, 2, 17, 1664, 1665, q - 2, q - 1] {
        for a in all_residues(MLKEM) {
            for b in [0, 1, 2, 1664, q - 1, a, MLKEM.neg(a).unwrap()] {
                let lhs = MLKEM.mul(a, MLKEM.add(b, c).unwrap()).unwrap();
                let rhs = MLKEM
                    .add(MLKEM.mul(a, b).unwrap(), MLKEM.mul(a, c).unwrap())
                    .unwrap();
                assert_eq!(lhs, rhs, "distributivity a={a} b={b} c={c}");
                let l2 = MLKEM.mul(MLKEM.mul(a, b).unwrap(), c).unwrap();
                let r2 = MLKEM.mul(a, MLKEM.mul(b, c).unwrap()).unwrap();
                assert_eq!(l2, r2, "associativity a={a} b={b} c={c}");
            }
        }
    }
}

#[test]
fn inverses_match_the_oracle_and_fermat_for_all_of_mlkem() {
    let table: Vec<u32> = data_lines(support::INV_MLKEM)
        .map(|l| l.parse().unwrap())
        .collect();
    assert_eq!(table.len(), 3328);
    for a in 1..MLKEM.value() {
        let inv = MLKEM.inv(a).unwrap();
        assert_eq!(inv, table[(a - 1) as usize], "a={a}");
        assert_eq!(MLKEM.mul(a, inv), Ok(1));
        // Euclid and Fermat are independent routes to the same value.
        assert_eq!(MLKEM.pow(a, u64::from(MLKEM.value() - 2)), Ok(inv));
    }
}

#[test]
fn inverses_in_mldsa_match_the_oracle_sample() {
    let mut n = 0;
    for l in data_lines(support::INV_MLDSA) {
        let (a, b) = l.split_once(' ').unwrap();
        let (a, b): (u32, u32) = (a.parse().unwrap(), b.parse().unwrap());
        assert_eq!(MLDSA.inv(a), Ok(b), "a={a}");
        assert_eq!(MLDSA.mul(a, b), Ok(1));
        n += 1;
    }
    assert_eq!(n, 8 + 256);
}

#[test]
fn mldsa_axioms_on_a_deterministic_sample_and_edges() {
    let q = u64::from(MLDSA.value());
    let mut g = Lcg(0xD5A_C0FFEE);
    let mut vals: Vec<u32> = vec![
        0,
        1,
        2,
        4095,
        4096,
        8191,
        8192,
        (q / 2) as u32,
        (q - 2) as u32,
        (q - 1) as u32,
    ];
    vals.extend((0..400).map(|_| (g.next() % q) as u32));
    for &a in &vals {
        assert_eq!(MLDSA.add(a, MLDSA.neg(a).unwrap()), Ok(0));
        for &b in &vals {
            assert_eq!(
                MLDSA.add(a, b).unwrap(),
                ((u64::from(a) + u64::from(b)) % q) as u32
            );
            assert_eq!(MLDSA.sub(MLDSA.add(a, b).unwrap(), b), Ok(a));
            assert_eq!(
                MLDSA.mul(a, b).unwrap(),
                ((u64::from(a) * u64::from(b)) % q) as u32
            );
            for &c in &vals[..12] {
                let lhs = MLDSA.mul(a, MLDSA.add(b, c).unwrap()).unwrap();
                let rhs = MLDSA
                    .add(MLDSA.mul(a, b).unwrap(), MLDSA.mul(a, c).unwrap())
                    .unwrap();
                assert_eq!(lhs, rhs);
            }
        }
    }
}

#[test]
fn centered_representatives_are_in_range_and_congruent() {
    for m in [MLKEM, MLDSA] {
        let half = (m.value() - 1) / 2;
        let stride = if m == MLKEM { 1 } else { 997 };
        let mut a = 0;
        while a < m.value() {
            let c = m.centered(a).unwrap();
            assert!(c.unsigned_abs() <= half);
            assert_eq!(
                m.reduce(i64::from(c).rem_euclid(i64::from(m.value())) as u64),
                a
            );
            a += stride;
        }
        assert_eq!(m.centered(m.value() - 1), Ok(-1));
        assert_eq!(m.centered(half), Ok(half as i32));
        assert_eq!(m.centered(half + 1), Ok(-(half as i32)));
    }
}

#[test]
fn reduction_is_total_and_canonical_across_the_u64_range() {
    for m in [MLKEM, MLDSA] {
        for x in [
            0_u64,
            1,
            u64::from(m.value()) - 1,
            u64::from(m.value()),
            u64::from(m.value()) + 1,
            u64::MAX,
            u64::MAX - 1,
            1 << 63,
        ] {
            let r = m.reduce(x);
            assert!(m.is_canonical(r));
            assert_eq!(u128::from(r), u128::from(x) % u128::from(m.value()));
        }
    }
}

#[test]
fn non_canonical_and_zero_operands_are_rejected_not_reduced() {
    for m in [MLKEM, MLDSA] {
        let q = m.value();
        for bad in [q, q + 1, u32::MAX] {
            assert_eq!(m.add(bad, 0), Err(ZqError::NotCanonical));
            assert_eq!(m.add(0, bad), Err(ZqError::NotCanonical));
            assert_eq!(m.sub(bad, 0), Err(ZqError::NotCanonical));
            assert_eq!(m.mul(1, bad), Err(ZqError::NotCanonical));
            assert_eq!(m.inv(bad), Err(ZqError::NotCanonical));
            assert_eq!(m.pow(bad, 3), Err(ZqError::NotCanonical));
            assert_eq!(m.centered(bad), Err(ZqError::NotCanonical));
            assert_eq!(m.order(bad), Err(ZqError::NotCanonical));
        }
        assert_eq!(m.inv(0), Err(ZqError::ZeroHasNoInverse));
        assert_eq!(m.order(0), Err(ZqError::ZeroHasNoInverse));
    }
}

#[test]
fn moduli_are_not_interchangeable() {
    // 3329 <= x < 8380417 is a perfectly good ML-DSA residue and an invalid ML-KEM one. Using one
    // algorithm's modulus for the other must be visible as an error, not a silent wrong answer.
    let x = 5000;
    assert!(MLDSA.is_canonical(x));
    assert_eq!(MLKEM.add(x, 0), Err(ZqError::NotCanonical));
    // And ML-KEM's zeta is not a root of unity of the right order in Z_8380417.
    assert_ne!(MLDSA.order(MLKEM_ZETA), Ok(256));
    assert_ne!(MLKEM.order(MLDSA_ZETA % 3329), Ok(512));
}
