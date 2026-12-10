//! FIPS 203 `Compress_d` and `Decompress_d` (§4.2.1, eq. (4.7) and (4.8)), ML-KEM only (`q = 3329`).
//!
//! ```text
//! Compress_d(x)   = round( (2^d / q) · x )  mod 2^d      x in Z_q,    1 <= d < 12
//! Decompress_d(y) = round( (q / 2^d) · y )               y in Z_{2^d}
//! ```
//!
//! `round` is round-half-up (FIPS 203 §2.3). Both are computed here with integer arithmetic only:
//! `floor(a/b + 1/2) = floor((2a + b) / 2b)`. The Python oracle uses exact rationals instead.
//!
//! ML-DSA does not use these functions and has different rounding ([`crate::rounding`]).

/// `q` for ML-KEM.
pub const Q: u32 = 3329;

/// Domain violations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompressError {
    /// `d` outside `1..=11` (`d < ⌈log2 q⌉ = 12`, FIPS 203 §4.2.1).
    BadWidth,
    /// Input outside `Z_q` (compress) or `Z_{2^d}` (decompress).
    OutOfDomain,
}

fn check_d(d: u32) -> Result<(), CompressError> {
    if (1..=11).contains(&d) {
        Ok(())
    } else {
        Err(CompressError::BadWidth)
    }
}

/// `Compress_d(x)` for `x` in `0..q`.
pub fn compress(x: u32, d: u32) -> Result<u32, CompressError> {
    check_d(d)?;
    if x >= Q {
        return Err(CompressError::OutOfDomain);
    }
    // round(2^d x / q) = floor((2·2^d·x + q) / (2q)); 2^12 · 2 · 3329 < 2^25, so u64 is ample.
    let num = (u64::from(x) << (d + 1)) + u64::from(Q);
    Ok(((num / (2 * u64::from(Q))) % (1 << d)) as u32) // < 2^d <= 2^11
}

/// `Decompress_d(y)` for `y` in `0..2^d`.
pub fn decompress(y: u32, d: u32) -> Result<u32, CompressError> {
    check_d(d)?;
    if y >= (1 << d) {
        return Err(CompressError::OutOfDomain);
    }
    // round(q y / 2^d) = floor((2 q y + 2^d) / 2^(d+1))
    let num = 2 * u64::from(Q) * u64::from(y) + (1_u64 << d);
    Ok((num >> (d + 1)) as u32) // <= q * (2^d - 1) / 2^d + 1 <= q
}

/// The standard's error bound `round(q / 2^(d+1))` (FIPS 203 eq. (4.9)).
pub fn roundtrip_error_bound(d: u32) -> Result<u32, CompressError> {
    check_d(d)?;
    Ok((Q + (1 << d)) >> (d + 1)) // floor(q/2^(d+1) + 1/2)
}

/// Distance between two residues on the cycle `Z_q`: `min(|a-b|, q-|a-b|)`.
pub fn cyclic_distance(a: u32, b: u32) -> Result<u32, CompressError> {
    if a >= Q || b >= Q {
        return Err(CompressError::OutOfDomain);
    }
    let diff = a.abs_diff(b);
    Ok(diff.min(Q - diff))
}
