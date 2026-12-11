//! NTT reference-model tests (NK-MATH-004/005, work package WP-NTT).
//!
//! Expected values come from three sources the model does not control: (1) `tools/gen_fixtures.py`, which
//! computes each transform by direct polynomial evaluation (a different algorithm from the printed
//! butterflies) and cross-checks `kyber-py` and `dilithium-py`; (2) the zeta tables printed in the
//! standards' appendices (`tools/extract_appendix_tables.py`); (3) a direct-evaluation oracle written in
//! this file for pseudo-randomly selected inputs. The generator below only SELECTS inputs.

// Index loops below mirror the standards' pseudocode and the oracle's definitions on purpose.
#![allow(clippy::needless_range_loop)]

mod support;

use nokitty_mathref::ntt::{self, N, NttError, bit_reverse, mldsa, mlkem};
use nokitty_mathref::zq::{MLDSA, MLKEM, MLKEM_ZETA};
use support::{Lcg, appendix_list, ntt_rows, poly};

const QK: u32 = 3329;
const QD: u32 = 8_380_417;

// ---- printed appendix tables ------------------------------------------------------------------------------

#[test]
fn mlkem_appendix_a_tables_equal_the_computed_powers() {
    let z = appendix_list(support::APPENDIX_MLKEM, "zeta_bitrev7");
    let g = appendix_list(support::APPENDIX_MLKEM, "gamma");
    assert_eq!((z.len(), g.len()), (128, 128));
    for i in 0..128 {
        assert_eq!(
            i64::from(mlkem::zeta_bitrev7(i).unwrap()),
            z[i],
            "zeta table, i = {i}"
        );
        // The printed gamma table shows odd entries as negatives; compare modulo q.
        assert_eq!(
            i64::from(mlkem::gamma(i).unwrap()),
            g[i].rem_euclid(i64::from(QK)),
            "gamma table, i = {i}"
        );
    }
    // Structure of the printed gamma table: entry 2m+1 is the negative of entry 2m (gamma_{2m+1} = -gamma_{2m}).
    for m in 0..64 {
        assert_eq!(g[2 * m + 1], -g[2 * m]);
        assert_eq!(
            (mlkem::gamma(2 * m).unwrap() + mlkem::gamma(2 * m + 1).unwrap()) % QK,
            0
        );
    }
}

#[test]
fn mldsa_appendix_b_zetas_equal_the_computed_powers() {
    let z = appendix_list(support::APPENDIX_MLDSA, "zetas");
    assert_eq!(z.len(), 256);
    assert_eq!(z[0], 0, "the printed zetas[0] is a placeholder 0");
    for m in 0..256 {
        assert_eq!(i64::from(mldsa::zetas(m).unwrap()), z[m], "zetas[{m}]");
    }
    // zeta^BitRev8(1) = zeta^128 = sqrt(-1): the printed zetas[1] squares to -1 mod q.
    let z1 = u64::try_from(z[1]).unwrap();
    assert_eq!(z1 * z1 % u64::from(QD), u64::from(QD) - 1);
}

#[test]
fn table_index_ranges_are_enforced() {
    assert_eq!(mlkem::zeta_bitrev7(128), Err(NttError::IndexOutOfRange));
    assert_eq!(mlkem::gamma(128), Err(NttError::IndexOutOfRange));
    assert_eq!(mldsa::zetas(256), Err(NttError::IndexOutOfRange));
    assert_eq!(bit_reverse(1, 7), 64);
    assert_eq!(bit_reverse(1, 8), 128);
    assert_eq!(bit_reverse(0b0000_0110, 8), 0b0110_0000);
}

// ---- transforms against direct evaluation -----------------------------------------------------------------

#[test]
fn mlkem_ntt_equals_the_independent_direct_evaluation_vectors() {
    let rows = ntt_rows(support::NTT_MLKEM);
    let mut seen_inputs = 0;
    for r in rows.iter().filter(|r| r.len() == 3) {
        let (f, expected) = (poly(r[1]), poly(r[2]));
        assert_eq!(mlkem::ntt(&f).unwrap(), expected, "NTT, vector {}", r[0]);
        assert_eq!(
            mlkem::ntt_inv(&expected).unwrap(),
            f,
            "NTT^-1, vector {}",
            r[0]
        );
        seen_inputs += 1;
    }
    assert_eq!(seen_inputs, 12);
}

#[test]
fn mldsa_ntt_equals_the_independent_direct_evaluation_vectors() {
    let rows = ntt_rows(support::NTT_MLDSA);
    let mut seen_inputs = 0;
    for r in rows.iter().filter(|r| r.len() == 3) {
        let (w, expected) = (poly(r[1]), poly(r[2]));
        assert_eq!(mldsa::ntt(&w).unwrap(), expected, "NTT, vector {}", r[0]);
        assert_eq!(
            mldsa::ntt_inv(&expected).unwrap(),
            w,
            "NTT^-1, vector {}",
            r[0]
        );
        seen_inputs += 1;
    }
    assert_eq!(seen_inputs, 12);
}

/// Direct evaluation written independently of the butterflies (ML-KEM): coordinate `i` is `f mod (X^2 - gamma_i)`.
fn mlkem_direct(f: &[u32; N]) -> [u32; N] {
    let mut out = [0_u32; N];
    for i in 0..128 {
        let gamma = u64::from(mlkem::gamma(i).unwrap());
        let (mut gp, mut e, mut o) = (1_u64, 0_u64, 0_u64);
        for k in 0..128 {
            e = (e + u64::from(f[2 * k]) * gp) % u64::from(QK);
            o = (o + u64::from(f[2 * k + 1]) * gp) % u64::from(QK);
            gp = gp * gamma % u64::from(QK);
        }
        out[2 * i] = e as u32;
        out[2 * i + 1] = o as u32;
    }
    out
}

/// Direct evaluation (ML-DSA): coordinate k is w at zeta^(2*BitRev8(k)+1).
fn mldsa_direct(w: &[u32; N]) -> [u32; N] {
    let mut out = [0_u32; N];
    for k in 0..N {
        let z = u64::from(
            MLDSA
                .pow(1753, u64::from(2 * bit_reverse(k as u32, 8) + 1))
                .unwrap(),
        );
        let (mut zp, mut acc) = (1_u64, 0_u64);
        for j in 0..N {
            acc = (acc + u64::from(w[j]) * zp) % u64::from(QD);
            zp = zp * z % u64::from(QD);
        }
        out[k] = acc as u32;
    }
    out
}

fn random_poly(rng: &mut Lcg, q: u32) -> [u32; N] {
    let mut p = [0_u32; N];
    for c in &mut p {
        *c = (rng.next() % u64::from(q)) as u32;
    }
    p
}

#[test]
fn butterflies_agree_with_direct_evaluation_on_selected_inputs() {
    let mut rng = Lcg(0x5EED_0001);
    for _ in 0..16 {
        let f = random_poly(&mut rng, QK);
        assert_eq!(mlkem::ntt(&f).unwrap(), mlkem_direct(&f));
        let w = random_poly(&mut rng, QD);
        assert_eq!(mldsa::ntt(&w).unwrap(), mldsa_direct(&w));
    }
}

#[test]
fn transforms_are_mutually_inverse_in_both_directions() {
    let mut rng = Lcg(0x5EED_0002);
    for _ in 0..24 {
        let f = random_poly(&mut rng, QK);
        assert_eq!(mlkem::ntt_inv(&mlkem::ntt(&f).unwrap()).unwrap(), f);
        // Every element of T_q is the NTT of some polynomial: ntt(ntt_inv(x)) = x.
        let x = random_poly(&mut rng, QK);
        assert_eq!(mlkem::ntt(&mlkem::ntt_inv(&x).unwrap()).unwrap(), x);
        let w = random_poly(&mut rng, QD);
        assert_eq!(mldsa::ntt_inv(&mldsa::ntt(&w).unwrap()).unwrap(), w);
        let y = random_poly(&mut rng, QD);
        assert_eq!(mldsa::ntt(&mldsa::ntt_inv(&y).unwrap()).unwrap(), y);
    }
}

#[test]
fn transforms_are_linear() {
    let mut rng = Lcg(0x5EED_0003);
    for _ in 0..16 {
        let (a, b) = (random_poly(&mut rng, QK), random_poly(&mut rng, QK));
        let mut sum = [0_u32; N];
        for i in 0..N {
            sum[i] = (a[i] + b[i]) % QK;
        }
        let (na, nb, ns) = (
            mlkem::ntt(&a).unwrap(),
            mlkem::ntt(&b).unwrap(),
            mlkem::ntt(&sum).unwrap(),
        );
        for i in 0..N {
            assert_eq!(ns[i], (na[i] + nb[i]) % QK);
        }
        let (a, b) = (random_poly(&mut rng, QD), random_poly(&mut rng, QD));
        let mut sum = [0_u32; N];
        for i in 0..N {
            sum[i] = (a[i] + b[i]) % QD;
        }
        let (na, nb, ns) = (
            mldsa::ntt(&a).unwrap(),
            mldsa::ntt(&b).unwrap(),
            mldsa::ntt(&sum).unwrap(),
        );
        for i in 0..N {
            assert_eq!(ns[i], (na[i] + nb[i]) % QD);
        }
    }
}

// ---- multiplication ---------------------------------------------------------------------------------------

#[test]
fn ntt_domain_multiplication_equals_the_schoolbook_negacyclic_product() {
    for r in ntt_rows(support::NTT_MLKEM).iter().filter(|r| r.len() == 4) {
        let (f, g, h) = (poly(r[1]), poly(r[2]), poly(r[3]));
        let prod =
            mlkem::multiply_ntts(&mlkem::ntt(&f).unwrap(), &mlkem::ntt(&g).unwrap()).unwrap();
        assert_eq!(mlkem::ntt_inv(&prod).unwrap(), h, "ML-KEM product {}", r[0]);
    }
    for r in ntt_rows(support::NTT_MLDSA).iter().filter(|r| r.len() == 4) {
        let (f, g, h) = (poly(r[1]), poly(r[2]), poly(r[3]));
        let prod =
            mldsa::pointwise_multiply(&mldsa::ntt(&f).unwrap(), &mldsa::ntt(&g).unwrap()).unwrap();
        assert_eq!(mldsa::ntt_inv(&prod).unwrap(), h, "ML-DSA product {}", r[0]);
    }
}

#[test]
fn the_ring_has_the_expected_identity_and_x_to_the_256_is_minus_one() {
    // X * X^255 = X^256 = -1 in Z_q[X]/(X^256 + 1): the product of the vectors "x" and "x255".
    let (mut x, mut x255) = ([0_u32; N], [0_u32; N]);
    x[1] = 1;
    x255[255] = 1;
    let p = mlkem::ntt_inv(
        &mlkem::multiply_ntts(&mlkem::ntt(&x).unwrap(), &mlkem::ntt(&x255).unwrap()).unwrap(),
    )
    .unwrap();
    let mut minus_one = [0_u32; N];
    minus_one[0] = QK - 1;
    assert_eq!(p, minus_one);
    let p = mldsa::ntt_inv(
        &mldsa::pointwise_multiply(&mldsa::ntt(&x).unwrap(), &mldsa::ntt(&x255).unwrap()).unwrap(),
    )
    .unwrap();
    minus_one[0] = QD - 1;
    assert_eq!(p, minus_one);
    // 1 is the multiplicative identity.
    let mut one = [0_u32; N];
    one[0] = 1;
    let f = random_poly(&mut Lcg(0x5EED_0004), QK);
    let prod = mlkem::multiply_ntts(&mlkem::ntt(&f).unwrap(), &mlkem::ntt(&one).unwrap()).unwrap();
    assert_eq!(mlkem::ntt_inv(&prod).unwrap(), f);
}

// ---- constants and structure -----------------------------------------------------------------------------

#[test]
fn printed_normalisation_constants_are_the_inverses_of_the_standards_text() {
    assert_eq!(MLKEM.mul(mlkem::INV_128, 128).unwrap(), 1);
    assert_eq!(MLKEM.inv(128).unwrap(), mlkem::INV_128);
    assert_eq!(MLDSA.mul(mldsa::INV_256, 256).unwrap(), 1);
    assert_eq!(MLDSA.inv(256).unwrap(), mldsa::INV_256);
}

#[test]
fn ml_kem_cannot_have_a_complete_transform() {
    // A complete 256-point negacyclic NTT needs a primitive 512th root of unity: 512 | q - 1.
    assert_ne!((QK - 1) % 512, 0);
    assert_eq!((QD - 1) % 512, 0);
    for a in 1..QK {
        assert_ne!(
            MLKEM.order(a).unwrap(),
            512,
            "no element of Z_3329 has order 512 (a = {a})"
        );
    }
    assert_eq!(MLKEM.order(MLKEM_ZETA).unwrap(), 256);
    // The ML-KEM root does not give an ML-DSA transform: 17 is not a 512th root of unity mod 8380417.
    assert_ne!(MLDSA.order(17).unwrap(), 512);
}

// ---- domain and parameter-confusion negatives -------------------------------------------------------------

#[test]
fn non_canonical_coefficients_are_rejected_not_reduced() {
    let mut f = [0_u32; N];
    f[7] = QK; // q itself is not a canonical residue
    assert_eq!(
        mlkem::ntt(&f),
        Err(NttError::NonCanonical {
            index: 7,
            value: QK
        })
    );
    assert_eq!(
        mlkem::ntt_inv(&f),
        Err(NttError::NonCanonical {
            index: 7,
            value: QK
        })
    );
    assert_eq!(
        mlkem::multiply_ntts(&f, &[0; N]),
        Err(NttError::NonCanonical {
            index: 7,
            value: QK
        })
    );
    f[7] = QD;
    assert_eq!(
        mldsa::ntt(&f),
        Err(NttError::NonCanonical {
            index: 7,
            value: QD
        })
    );
    assert_eq!(
        mldsa::ntt_inv(&f),
        Err(NttError::NonCanonical {
            index: 7,
            value: QD
        })
    );
    assert_eq!(
        mldsa::pointwise_multiply(&[0; N], &f),
        Err(NttError::NonCanonical {
            index: 7,
            value: QD
        })
    );
}

#[test]
fn a_value_valid_for_ml_dsa_is_refused_by_ml_kem() {
    let mut f = [0_u32; N];
    f[100] = 4000; // canonical mod 8380417, not mod 3329
    assert!(mldsa::ntt(&f).is_ok());
    assert_eq!(
        mlkem::ntt(&f),
        Err(NttError::NonCanonical {
            index: 100,
            value: 4000
        })
    );
}

#[test]
fn the_first_offending_index_is_reported() {
    let mut f = [0_u32; N];
    f[200] = QK + 5;
    f[3] = QK;
    assert_eq!(
        mlkem::ntt(&f),
        Err(NttError::NonCanonical {
            index: 3,
            value: QK
        })
    );
}

// keep the module path alive for the doc table
#[allow(dead_code)]
fn _uses() {
    let _ = ntt::N;
}
