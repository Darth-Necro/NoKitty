//! Number Theoretic Transform reference models for ML-KEM (FIPS 203 Algs. 9-12) and ML-DSA
//! (FIPS 204 Algs. 41-42).
//!
//! **Research and verification code only. Not a cryptographic implementation.** It performs no
//! sampling, hashing or encoding, handles no secret, makes no attempt at constant-time execution
//! (`u64` multiplications and `%` are used freely), and must never be linked into a product crate.
//! Its purpose is to be an independent, readable transcription of the standards' printed algorithms
//! that tests compare with (a) direct polynomial evaluation computed by a different program and
//! (b) the tables printed in the standards' appendices.
//!
//! The two transforms are structurally different and share no code:
//!
//! | | ML-KEM ([`mlkem`]) | ML-DSA ([`mldsa`]) |
//! |---|---|---|
//! | modulus `q` | 3329 | 8380417 |
//! | root `ζ` | 17, order 256 | 1753, order 512 |
//! | transform | *incomplete*: 7 layers, 128 degree-one residues | *complete*: 8 layers, 256 evaluations |
//! | table | `ζ^BitRev7(i)`, `i = 1..127` | `ζ^BitRev8(m)`, `m = 1..255` |
//! | `NTT⁻¹` scale | `128⁻¹ = 3303` | `256⁻¹ = 8347681` |
//! | multiplication | `BaseCaseMultiply` on pairs (Alg. 11-12) | coordinate-wise |
//!
//! ML-KEM's `q - 1 = 2^8 · 13` has no 512th root of unity, which is why its NTT stops one layer early.
//!
//! Domain: every coefficient must be a canonical residue `0 <= x < q`; anything else is an error,
//! never silently reduced (see [`crate::zq`]).

use crate::zq::{MLDSA, MLDSA_ZETA, MLKEM, MLKEM_ZETA, Modulus, ZqError};

/// Number of coefficients of a polynomial in either ring.
pub const N: usize = 256;

/// Errors of the transform models.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NttError {
    /// A coefficient was not a canonical residue for the ring's modulus.
    NonCanonical {
        /// Index of the first offending coefficient.
        index: usize,
        /// Its value.
        value: u32,
    },
    /// An index outside the table's range was requested.
    IndexOutOfRange,
}

impl From<ZqError> for NttError {
    fn from(_: ZqError) -> Self {
        // Only reachable through a non-canonical operand; callers add the index via `check_poly`.
        NttError::NonCanonical { index: 0, value: 0 }
    }
}

/// Reverse the low `bits` bits of `i` (FIPS 203 `BitRev7`, FIPS 204 Alg. 43 `BitRev8`).
#[must_use]
pub fn bit_reverse(i: u32, bits: u32) -> u32 {
    let mut r = 0;
    for b in 0..bits {
        r |= ((i >> b) & 1) << (bits - 1 - b);
    }
    r
}

fn check_poly(m: Modulus, f: &[u32; N]) -> Result<(), NttError> {
    match f.iter().position(|&x| !m.is_canonical(x)) {
        Some(index) => Err(NttError::NonCanonical {
            index,
            value: f[index],
        }),
        None => Ok(()),
    }
}

/// ML-KEM (FIPS 203): `q = 3329`, `ζ = 17`.
pub mod mlkem {
    use super::{MLKEM, MLKEM_ZETA, N, NttError, bit_reverse, check_poly};

    /// `ζ^BitRev7(i) mod q` for `i` in `0..128` (Appendix A, first table; the value for `i = 0` is 1).
    pub fn zeta_bitrev7(i: usize) -> Result<u32, NttError> {
        if i >= 128 {
            return Err(NttError::IndexOutOfRange);
        }
        Ok(MLKEM.pow(MLKEM_ZETA, u64::from(bit_reverse(i as u32, 7)))?)
    }

    /// `γ_i = ζ^(2·BitRev7(i)+1) mod q` for `i` in `0..128` (Appendix A, second table), the modulus
    /// `X² - γ_i` of coordinate `i` in `T_q`.
    pub fn gamma(i: usize) -> Result<u32, NttError> {
        if i >= 128 {
            return Err(NttError::IndexOutOfRange);
        }
        Ok(MLKEM.pow(MLKEM_ZETA, u64::from(2 * bit_reverse(i as u32, 7) + 1))?)
    }

    /// Algorithm 9: `NTT(f)`.
    pub fn ntt(f: &[u32; N]) -> Result<[u32; N], NttError> {
        check_poly(MLKEM, f)?;
        let mut fh = *f;
        let mut i = 1_usize;
        let mut len = 128;
        while len >= 2 {
            let mut start = 0;
            while start < N {
                let zeta = zeta_bitrev7(i)?;
                i += 1;
                for j in start..start + len {
                    let t = MLKEM.mul(zeta, fh[j + len])?;
                    fh[j + len] = MLKEM.sub(fh[j], t)?;
                    fh[j] = MLKEM.add(fh[j], t)?;
                }
                start += 2 * len;
            }
            len /= 2;
        }
        Ok(fh)
    }

    /// Algorithm 10: `NTT⁻¹(f̂)`, ending with the multiplication by `3303 = 128⁻¹ mod q`.
    pub fn ntt_inv(fh: &[u32; N]) -> Result<[u32; N], NttError> {
        check_poly(MLKEM, fh)?;
        let mut f = *fh;
        let mut i = 127_usize;
        let mut len = 2;
        while len <= 128 {
            let mut start = 0;
            while start < N {
                let zeta = zeta_bitrev7(i)?;
                i -= 1; // 127 blocks in total: i runs 127 ..= 1 and ends at 0
                for j in start..start + len {
                    let t = f[j];
                    f[j] = MLKEM.add(t, f[j + len])?;
                    f[j + len] = MLKEM.mul(zeta, MLKEM.sub(f[j + len], t)?)?;
                }
                start += 2 * len;
            }
            len *= 2;
        }
        for c in &mut f {
            *c = MLKEM.mul(*c, INV_128)?;
        }
        Ok(f)
    }

    /// `128⁻¹ mod 3329` as printed in Algorithm 10, step 14.
    pub const INV_128: u32 = 3303;

    /// Algorithm 12: `BaseCaseMultiply(a0, a1, b0, b1, γ)`, the product of `a0 + a1 X` and `b0 + b1 X`
    /// modulo `X² - γ`.
    pub fn base_case_multiply(
        a0: u32,
        a1: u32,
        b0: u32,
        b1: u32,
        gamma: u32,
    ) -> Result<(u32, u32), NttError> {
        let c0 = MLKEM.add(MLKEM.mul(a0, b0)?, MLKEM.mul(MLKEM.mul(a1, b1)?, gamma)?)?;
        let c1 = MLKEM.add(MLKEM.mul(a0, b1)?, MLKEM.mul(a1, b0)?)?;
        Ok((c0, c1))
    }

    /// Algorithm 11: `MultiplyNTTs(f̂, ĝ)`.
    pub fn multiply_ntts(fh: &[u32; N], gh: &[u32; N]) -> Result<[u32; N], NttError> {
        check_poly(MLKEM, fh)?;
        check_poly(MLKEM, gh)?;
        let mut h = [0_u32; N];
        for i in 0..128 {
            let (c0, c1) = base_case_multiply(
                fh[2 * i],
                fh[2 * i + 1],
                gh[2 * i],
                gh[2 * i + 1],
                gamma(i)?,
            )?;
            h[2 * i] = c0;
            h[2 * i + 1] = c1;
        }
        Ok(h)
    }
}

/// ML-DSA (FIPS 204): `q = 8380417`, `ζ = 1753`.
pub mod mldsa {
    use super::{MLDSA, MLDSA_ZETA, N, NttError, bit_reverse, check_poly};

    /// `zetas[m] = ζ^BitRev8(m) mod q` for `m` in `0..256` (Appendix B; the printed `zetas[0]` is 0,
    /// a placeholder that Algorithms 41 and 42 never read, so it is returned as 0 here).
    pub fn zetas(m: usize) -> Result<u32, NttError> {
        if m >= 256 {
            return Err(NttError::IndexOutOfRange);
        }
        if m == 0 {
            return Ok(0);
        }
        Ok(MLDSA.pow(MLDSA_ZETA, u64::from(bit_reverse(m as u32, 8)))?)
    }

    /// `256⁻¹ mod 8380417` as printed in Algorithm 42, step 21.
    pub const INV_256: u32 = 8_347_681;

    /// Algorithm 41: `NTT(w)`.
    pub fn ntt(w: &[u32; N]) -> Result<[u32; N], NttError> {
        check_poly(MLDSA, w)?;
        let mut wh = *w;
        let mut m = 0_usize;
        let mut len = 128;
        while len >= 1 {
            let mut start = 0;
            while start < N {
                m += 1;
                let z = zetas(m)?;
                for j in start..start + len {
                    let t = MLDSA.mul(z, wh[j + len])?;
                    wh[j + len] = MLDSA.sub(wh[j], t)?;
                    wh[j] = MLDSA.add(wh[j], t)?;
                }
                start += 2 * len;
            }
            len /= 2;
        }
        Ok(wh)
    }

    /// Algorithm 42: `NTT⁻¹(ŵ)`, ending with the multiplication by `256⁻¹`.
    pub fn ntt_inv(wh: &[u32; N]) -> Result<[u32; N], NttError> {
        check_poly(MLDSA, wh)?;
        let mut w = *wh;
        let mut m = 256_usize;
        let mut len = 1;
        while len < N {
            let mut start = 0;
            while start < N {
                m -= 1;
                let z = MLDSA.neg(zetas(m)?)?;
                for j in start..start + len {
                    let t = w[j];
                    w[j] = MLDSA.add(t, w[j + len])?;
                    w[j + len] = MLDSA.sub(t, w[j + len])?;
                    w[j + len] = MLDSA.mul(z, w[j + len])?;
                }
                start += 2 * len;
            }
            len *= 2;
        }
        for c in &mut w {
            *c = MLDSA.mul(*c, INV_256)?;
        }
        Ok(w)
    }

    /// Multiplication in `T_q`: coordinate-wise (FIPS 204 §2.5).
    pub fn pointwise_multiply(a: &[u32; N], b: &[u32; N]) -> Result<[u32; N], NttError> {
        check_poly(MLDSA, a)?;
        check_poly(MLDSA, b)?;
        let mut h = [0_u32; N];
        for k in 0..N {
            h[k] = MLDSA.mul(a[k], b[k])?;
        }
        Ok(h)
    }
}
