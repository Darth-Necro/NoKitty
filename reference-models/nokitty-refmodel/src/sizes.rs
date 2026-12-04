//! Object sizes for FIPS 203 / 204 / 205 parameter sets, cross-checked against
//! the closed-form expressions in the standards (tests below). These sizes are
//! the basis for exact-length validation and parser limits (`RESOURCE_LIMITS.md`).

use crate::ids::Algorithm;

/// FIPS 203 Table 2 parameters (k, eta1, eta2, du, dv).
#[must_use]
pub const fn mlkem_params(a: Algorithm) -> Option<(usize, usize, usize, usize, usize)> {
    match a {
        Algorithm::MlKem512 => Some((2, 3, 2, 10, 4)),
        Algorithm::MlKem768 => Some((3, 2, 2, 10, 4)),
        Algorithm::MlKem1024 => Some((4, 2, 2, 11, 5)),
        _ => None,
    }
}

/// FIPS 203 Table 3: (encapsulation key, decapsulation key, ciphertext, shared secret).
#[must_use]
pub const fn mlkem_sizes(a: Algorithm) -> Option<(usize, usize, usize, usize)> {
    match a {
        Algorithm::MlKem512 => Some((800, 1632, 768, 32)),
        Algorithm::MlKem768 => Some((1184, 2400, 1088, 32)),
        Algorithm::MlKem1024 => Some((1568, 3168, 1568, 32)),
        _ => None,
    }
}

/// FIPS 204 Table 1 parameters (k, l, eta, `gamma1_log2`, omega, lambda).
#[must_use]
pub const fn mldsa_params(a: Algorithm) -> Option<(usize, usize, usize, usize, usize, usize)> {
    match a {
        Algorithm::MlDsa44 => Some((4, 4, 2, 17, 80, 128)),
        Algorithm::MlDsa65 => Some((6, 5, 4, 19, 55, 192)),
        Algorithm::MlDsa87 => Some((8, 7, 2, 19, 75, 256)),
        _ => None,
    }
}

/// FIPS 204 Table 2: (public key, private key, signature).
#[must_use]
pub const fn mldsa_sizes(a: Algorithm) -> Option<(usize, usize, usize)> {
    match a {
        Algorithm::MlDsa44 => Some((1312, 2560, 2420)),
        Algorithm::MlDsa65 => Some((1952, 4032, 3309)),
        Algorithm::MlDsa87 => Some((2592, 4896, 4627)),
        _ => None,
    }
}

/// FIPS 205 Table 2 parameters (n, h, d, a, k) for the "s"/"f" sets; `lg_w` = 4.
#[must_use]
pub const fn slhdsa_params(a: Algorithm) -> Option<(usize, usize, usize, usize, usize)> {
    use Algorithm::{
        SlhDsaSha2_128f, SlhDsaSha2_128s, SlhDsaSha2_192f, SlhDsaSha2_192s, SlhDsaSha2_256f,
        SlhDsaSha2_256s, SlhDsaShake128f, SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake192s,
        SlhDsaShake256f, SlhDsaShake256s,
    };
    match a {
        SlhDsaSha2_128s | SlhDsaShake128s => Some((16, 63, 7, 12, 14)),
        SlhDsaSha2_128f | SlhDsaShake128f => Some((16, 66, 22, 6, 33)),
        SlhDsaSha2_192s | SlhDsaShake192s => Some((24, 63, 7, 14, 17)),
        SlhDsaSha2_192f | SlhDsaShake192f => Some((24, 66, 22, 8, 33)),
        SlhDsaSha2_256s | SlhDsaShake256s => Some((32, 64, 8, 14, 22)),
        SlhDsaSha2_256f | SlhDsaShake256f => Some((32, 68, 17, 9, 35)),
        _ => None,
    }
}

/// FIPS 205 Table 2: (public key, private key, signature).
#[must_use]
pub const fn slhdsa_sizes(a: Algorithm) -> Option<(usize, usize, usize)> {
    use Algorithm::{
        SlhDsaSha2_128f, SlhDsaSha2_128s, SlhDsaSha2_192f, SlhDsaSha2_192s, SlhDsaSha2_256f,
        SlhDsaSha2_256s, SlhDsaShake128f, SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake192s,
        SlhDsaShake256f, SlhDsaShake256s,
    };
    match a {
        SlhDsaSha2_128s | SlhDsaShake128s => Some((32, 64, 7856)),
        SlhDsaSha2_128f | SlhDsaShake128f => Some((32, 64, 17088)),
        SlhDsaSha2_192s | SlhDsaShake192s => Some((48, 96, 16224)),
        SlhDsaSha2_192f | SlhDsaShake192f => Some((48, 96, 35664)),
        SlhDsaSha2_256s | SlhDsaShake256s => Some((64, 128, 29792)),
        SlhDsaSha2_256f | SlhDsaShake256f => Some((64, 128, 49856)),
        _ => None,
    }
}

/// Exact signature length for fixed-length signature schemes.
#[must_use]
pub const fn signature_len(a: Algorithm) -> Option<usize> {
    if let Some((_, _, s)) = mldsa_sizes(a) {
        return Some(s);
    }
    if let Some((_, _, s)) = slhdsa_sizes(a) {
        return Some(s);
    }
    match a {
        Algorithm::Ed25519 => Some(64),
        _ => None,
    }
}

/// Largest fixed-size object any v0.1-registered asymmetric algorithm can
/// produce or consume (SLH-DSA-*-256f signature). Upper bound for parsers.
pub const MAX_ASYMMETRIC_OBJECT: usize = 49856;

#[cfg(test)]
const fn bitlen(x: usize) -> usize {
    (usize::BITS - x.leading_zeros()) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mlkem_sizes_match_fips203_formulas() {
        for a in [
            Algorithm::MlKem512,
            Algorithm::MlKem768,
            Algorithm::MlKem1024,
        ] {
            let (k, _, _, du, dv) = mlkem_params(a).unwrap();
            let (ek, dk, ct, ss) = mlkem_sizes(a).unwrap();
            assert_eq!(ek, 384 * k + 32, "{a:?} ek");
            assert_eq!(dk, 768 * k + 96, "{a:?} dk");
            assert_eq!(ct, 32 * (du * k + dv), "{a:?} ct");
            assert_eq!(ss, 32);
        }
    }

    #[test]
    fn mldsa_sizes_match_fips204_formulas() {
        const D: usize = 13; // dropped bits from t
        const Q: usize = 8_380_417;
        for a in [Algorithm::MlDsa44, Algorithm::MlDsa65, Algorithm::MlDsa87] {
            let (k, l, eta, g1, omega, lambda) = mldsa_params(a).unwrap();
            let (pk, sk, sig) = mldsa_sizes(a).unwrap();
            assert_eq!(pk, 32 + 32 * k * (bitlen(Q - 1) - D), "{a:?} pk");
            assert_eq!(
                sk,
                128 + 32 * ((l + k) * bitlen(2 * eta) + D * k),
                "{a:?} sk"
            );
            let gamma1 = 1usize << g1;
            assert_eq!(
                sig,
                lambda / 4 + l * 32 * (1 + bitlen(gamma1 - 1)) + omega + k,
                "{a:?} sig"
            );
        }
    }

    #[test]
    fn slhdsa_sizes_match_fips205_formulas() {
        for a in Algorithm::ALL {
            let Some((n, h, d, aa, k)) = slhdsa_params(a) else {
                continue;
            };
            let (pk, sk, sig) = slhdsa_sizes(a).unwrap();
            // len = len1 + len2 with lg_w = 4 (FIPS 205 §5, Eq. 5.1-5.3)
            let len1 = 2 * n;
            let len2 = (bitlen(len1 * 15) - 1) / 4 + 1;
            let len = len1 + len2;
            assert_eq!(h % d, 0);
            assert_eq!(pk, 2 * n);
            assert_eq!(sk, 4 * n);
            assert_eq!(sig, n * (1 + k * (aa + 1) + h + d * len), "{a:?} sig");
        }
    }

    #[test]
    fn max_object_is_the_true_maximum() {
        let mut m = 0;
        for a in Algorithm::ALL {
            if let Some((x, y, z, _)) = mlkem_sizes(a) {
                m = m.max(x).max(y).max(z);
            }
            if let Some((x, y, z)) = mldsa_sizes(a) {
                m = m.max(x).max(y).max(z);
            }
            if let Some((x, y, z)) = slhdsa_sizes(a) {
                m = m.max(x).max(y).max(z);
            }
        }
        assert_eq!(m, MAX_ASYMMETRIC_OBJECT);
    }
}
