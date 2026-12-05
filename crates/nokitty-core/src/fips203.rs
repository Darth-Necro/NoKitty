//! FIPS 203 §7.2 encapsulation-key input check (type check + modulus check).
//!
//! This is an input-validation routine, not cryptography: it decodes the
//! 12-bit packed coefficients of the k polynomials in `ek[0..384k]` and checks
//! each is < q = 3329. It is equivalent to the standard's formulation
//! `ByteEncode12(ByteDecode12(ek[0:384k])) == ek[0:384k]`, because
//! `ByteDecode12` reduces mod q, so the round trip changes exactly the 12-bit
//! values that are >= q. `NoKitty` runs this check itself before handing an
//! imported key to any provider (defense in depth; `KEY_ESTABLISHMENT.md` §4).

use crate::ids::Algorithm;
use crate::sizes::{mlkem_params, mlkem_sizes};

/// ML-KEM modulus.
pub const Q: u16 = 3329;

/// Encapsulation-key check failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EkCheckError {
    /// Not an ML-KEM algorithm.
    NotMlKem,
    /// Type check: wrong length.
    WrongLength {
        /// Required length.
        expected: usize,
        /// Supplied length.
        actual: usize,
    },
    /// Modulus check: coefficient out of range (index of first offender).
    CoefficientOutOfRange(usize),
}

/// FIPS 203 §7.2 checks 1 (type) and 2 (modulus).
///
/// # Errors
///
/// `NotMlKem`, a length mismatch, or `CoefficientOutOfRange` for a coefficient of 3329 or more.
pub fn check_encapsulation_key(alg: Algorithm, ek: &[u8]) -> Result<(), EkCheckError> {
    let (k, ..) = mlkem_params(alg).ok_or(EkCheckError::NotMlKem)?;
    let (ek_len, ..) = mlkem_sizes(alg).ok_or(EkCheckError::NotMlKem)?;
    if ek.len() != ek_len {
        return Err(EkCheckError::WrongLength {
            expected: ek_len,
            actual: ek.len(),
        });
    }
    let packed = &ek[..384 * k];
    // Every 3 bytes carry two 12-bit little-endian coefficients.
    let mut bad: Option<usize> = None;
    for (i, c) in packed.chunks_exact(3).enumerate() {
        let c0 = u16::from(c[0]) | (u16::from(c[1] & 0x0f) << 8);
        let c1 = u16::from(c[1] >> 4) | (u16::from(c[2]) << 4);
        // Accumulate without early exit: the check touches only public data,
        // but a uniform loop keeps timing independent of the position anyway.
        if bad.is_none() {
            if c0 >= Q {
                bad = Some(2 * i);
            } else if c1 >= Q {
                bad = Some(2 * i + 1);
            }
        }
    }
    match bad {
        Some(i) => Err(EkCheckError::CoefficientOutOfRange(i)),
        None => Ok(()),
    }
}

/// Pack coefficients (each < 4096) into `ByteEncode12` form. Test helper only.
#[cfg(test)]
#[allow(clippy::cast_possible_truncation)] // inputs < 4096 by contract: every cast is exact
fn pack12(coeffs: &[u16]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in coeffs.chunks_exact(2) {
        out.push((p[0] & 0xff) as u8);
        out.push(((p[0] >> 8) as u8) | (((p[1] & 0x0f) as u8) << 4));
        out.push((p[1] >> 4) as u8);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ek_with(alg: Algorithm, idx: usize, val: u16) -> Vec<u8> {
        let (k, ..) = mlkem_params(alg).unwrap();
        let mut coeffs = vec![0u16; 256 * k];
        coeffs[idx] = val;
        let mut ek = pack12(&coeffs);
        ek.extend_from_slice(&[0xA5; 32]); // rho: arbitrary 32 bytes, unchecked
        ek
    }

    #[test]
    fn pack12_is_little_endian_bit_order() {
        // FIPS 203 Alg. 5: coefficient i occupies bits 12i..12i+11, LSB first.
        assert_eq!(pack12(&[0x0ABC, 0x0123]), vec![0xBC, 0x3A, 0x12]);
    }

    #[test]
    fn boundary_values() {
        for alg in [
            Algorithm::MlKem512,
            Algorithm::MlKem768,
            Algorithm::MlKem1024,
        ] {
            let (k, ..) = mlkem_params(alg).unwrap();
            let last = 256 * k - 1;
            for idx in [0, 1, 2, 3, 255, 256, last] {
                assert_eq!(
                    check_encapsulation_key(alg, &ek_with(alg, idx, 3328)),
                    Ok(())
                );
                assert_eq!(
                    check_encapsulation_key(alg, &ek_with(alg, idx, 3329)),
                    Err(EkCheckError::CoefficientOutOfRange(idx))
                );
                assert_eq!(
                    check_encapsulation_key(alg, &ek_with(alg, idx, 4095)),
                    Err(EkCheckError::CoefficientOutOfRange(idx))
                );
            }
        }
    }

    #[test]
    fn all_ff_rho_is_not_checked() {
        let alg = Algorithm::MlKem768;
        let mut ek = ek_with(alg, 0, 1);
        let n = ek.len();
        for b in &mut ek[n - 32..] {
            *b = 0xff;
        }
        assert_eq!(check_encapsulation_key(alg, &ek), Ok(()));
    }

    #[test]
    fn type_check_rejects_every_wrong_length() {
        let alg = Algorithm::MlKem768;
        for len in [0, 1, 1183, 1185, 1568, 800, 2400] {
            assert!(matches!(
                check_encapsulation_key(alg, &vec![0u8; len]),
                Err(EkCheckError::WrongLength { expected: 1184, .. })
            ));
        }
    }

    #[test]
    fn non_mlkem_rejected() {
        assert_eq!(
            check_encapsulation_key(Algorithm::MlDsa65, &[0; 1184]),
            Err(EkCheckError::NotMlKem)
        );
    }
}
