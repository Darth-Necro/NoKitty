//! FIPS 204 rounding functions (§2.3 and §7.4, Algorithms 35 and 36), ML-DSA only (`q = 8380417`).
//!
//! These are defined over `Z_q` for the ML-DSA modulus and are **not** valid for ML-KEM's modulus:
//! every function checks its operand against [`Q`].

/// ML-DSA modulus.
pub const Q: u32 = 8_380_417;
/// `d`, the number of dropped bits of `t` (FIPS 204 Table 1; the same for all three parameter sets).
pub const D: u32 = 13;

/// Domain violations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoundingError {
    /// `r >= q`.
    NotCanonical,
    /// `alpha` is not an even divisor of `q - 1` (FIPS 204 §7.4 requires `alpha | q-1`, `alpha` even).
    BadAlpha,
    /// `d` is `0` or `>= 31`.
    BadWidth,
}

/// `r mod± alpha` in `(-alpha/2, alpha/2]` for even `alpha` (FIPS 204 §2.3).
pub fn mod_pm(r: u32, alpha: u32) -> Result<i32, RoundingError> {
    if alpha == 0 || !alpha.is_multiple_of(2) || alpha > (1 << 30) {
        return Err(RoundingError::BadAlpha);
    }
    let r0 = r % alpha;
    Ok(if r0 > alpha / 2 {
        r0 as i32 - alpha as i32
    } else {
        r0 as i32
    }) // alpha <= 2^30: casts exact
}

/// `Power2Round_q(r, d)` = `(r1, r0)` with `r = r1·2^d + r0`, `r0 = r mod± 2^d` (Algorithm 35).
pub fn power2round(r: u32, d: u32) -> Result<(u32, i32), RoundingError> {
    if r >= Q {
        return Err(RoundingError::NotCanonical);
    }
    if d == 0 || d >= 31 {
        return Err(RoundingError::BadWidth);
    }
    let r0 = mod_pm(r, 1 << d)?;
    let r1 = ((i64::from(r) - i64::from(r0)) >> d) as u32; // exact division; result in 0..=q>>d
    Ok((r1, r0))
}

/// `Decompose_q(r, alpha)` = `(r1, r0)` (Algorithm 36), with `alpha = 2·gamma2`.
///
/// The case `r - r0 = q - 1` is the wrap-around the standard handles explicitly.
pub fn decompose(r: u32, alpha: u32) -> Result<(u32, i32), RoundingError> {
    if r >= Q {
        return Err(RoundingError::NotCanonical);
    }
    if alpha < 2 || !alpha.is_multiple_of(2) || !(Q - 1).is_multiple_of(alpha) {
        return Err(RoundingError::BadAlpha);
    }
    let r0 = mod_pm(r, alpha)?;
    let diff = i64::from(r) - i64::from(r0);
    if diff == i64::from(Q) - 1 {
        Ok((0, r0 - 1))
    } else {
        Ok(((diff / i64::from(alpha)) as u32, r0)) // 0 <= diff < q-1, so the quotient is non-negative
    }
}
