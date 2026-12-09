use crate::Error;
use std::cmp::Ordering;
use std::fmt;

/// A non-negative rational number in lowest terms with a denominator of at least one.
///
/// All arithmetic is checked: an operation whose exact result does not fit in 128 bits returns
/// [`Error::Overflow`] instead of wrapping or rounding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ratio {
    num: u128,
    den: u128,
}

pub(crate) fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

/// Full 256-bit product of two 128-bit numbers as `(high, low)`.
pub(crate) fn mul_wide(a: u128, b: u128) -> (u128, u128) {
    const MASK: u128 = (1 << 64) - 1;
    let (a1, a0) = (a >> 64, a & MASK);
    let (b1, b0) = (b >> 64, b & MASK);
    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;
    let mid = (p00 >> 64) + (p01 & MASK) + (p10 & MASK);
    let low = (p00 & MASK) | ((mid & MASK) << 64);
    let high = p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64);
    (high, low)
}

impl Ratio {
    /// Zero.
    pub const ZERO: Ratio = Ratio { num: 0, den: 1 };
    /// One.
    pub const ONE: Ratio = Ratio { num: 1, den: 1 };

    /// Builds `num / den` in lowest terms. A zero denominator is refused.
    ///
    /// # Errors
    /// [`Error::BadProbability`] when `den` is zero.
    pub fn new(num: u128, den: u128) -> Result<Ratio, Error> {
        if den == 0 {
            return Err(Error::BadProbability);
        }
        let g = gcd(num, den);
        Ok(Ratio {
            num: num / g,
            den: den / g,
        })
    }

    /// Numerator in lowest terms.
    #[must_use]
    pub fn num(self) -> u128 {
        self.num
    }

    /// Denominator in lowest terms.
    #[must_use]
    pub fn den(self) -> u128 {
        self.den
    }

    /// Exact product.
    ///
    /// # Errors
    /// [`Error::Overflow`] when the reduced product does not fit in 128 bits.
    pub fn checked_mul(self, other: Ratio) -> Result<Ratio, Error> {
        // Cross-reduce first so that representable results are not refused needlessly.
        let g1 = gcd(self.num, other.den).max(1);
        let g2 = gcd(other.num, self.den).max(1);
        let num = (self.num / g1)
            .checked_mul(other.num / g2)
            .ok_or(Error::Overflow)?;
        let den = (self.den / g2)
            .checked_mul(other.den / g1)
            .ok_or(Error::Overflow)?;
        Ratio::new(num, den)
    }

    /// Exact sum.
    ///
    /// # Errors
    /// [`Error::Overflow`] when the result does not fit in 128 bits.
    pub fn checked_add(self, other: Ratio) -> Result<Ratio, Error> {
        let g = gcd(self.den, other.den);
        let lhs = self.num.checked_mul(other.den / g).ok_or(Error::Overflow)?;
        let rhs = other.num.checked_mul(self.den / g).ok_or(Error::Overflow)?;
        let den = (self.den / g)
            .checked_mul(other.den)
            .ok_or(Error::Overflow)?;
        Ratio::new(lhs.checked_add(rhs).ok_or(Error::Overflow)?, den)
    }

    /// Exact difference.
    ///
    /// # Errors
    /// [`Error::Negative`] when `other` is larger, [`Error::Overflow`] when the result does not fit.
    pub fn checked_sub(self, other: Ratio) -> Result<Ratio, Error> {
        if self < other {
            return Err(Error::Negative);
        }
        let g = gcd(self.den, other.den);
        let lhs = self.num.checked_mul(other.den / g).ok_or(Error::Overflow)?;
        let rhs = other.num.checked_mul(self.den / g).ok_or(Error::Overflow)?;
        let den = (self.den / g)
            .checked_mul(other.den)
            .ok_or(Error::Overflow)?;
        Ratio::new(lhs - rhs, den)
    }

    /// `1 - self` for a value not above one.
    ///
    /// # Errors
    /// [`Error::Negative`] when `self` is above one.
    pub fn complement(self) -> Result<Ratio, Error> {
        Ratio::ONE.checked_sub(self)
    }

    /// Decimal expansion truncated (not rounded) to `digits` places, computed by exact long division.
    /// Returns `None` when an intermediate remainder would overflow 128 bits.
    #[must_use]
    pub fn to_decimal(self, digits: usize) -> Option<String> {
        let mut out = (self.num / self.den).to_string();
        let mut rem = self.num % self.den;
        if digits > 0 {
            out.push('.');
        }
        for _ in 0..digits {
            rem = rem.checked_mul(10)?;
            out.push(char::from(b'0' + u8::try_from(rem / self.den).ok()?));
            rem %= self.den;
        }
        Some(out)
    }
}

impl PartialOrd for Ratio {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Ratio {
    fn cmp(&self, other: &Self) -> Ordering {
        // a/b < c/d  <=>  a*d < c*b, compared in 256 bits so that no input is refused.
        mul_wide(self.num, other.den).cmp(&mul_wide(other.num, self.den))
    }
}

impl fmt::Display for Ratio {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.den == 1 {
            write!(f, "{}", self.num)
        } else {
            write!(f, "{}/{}", self.num, self.den)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reduces_and_rejects_a_zero_denominator() {
        let r = Ratio::new(50, 100).unwrap();
        assert_eq!((r.num(), r.den()), (1, 2));
        assert_eq!(Ratio::new(0, 7).unwrap(), Ratio::ZERO);
        assert_eq!(Ratio::new(1, 0), Err(Error::BadProbability));
    }

    #[test]
    fn arithmetic_is_exact() {
        let a = Ratio::new(1, 3).unwrap();
        let b = Ratio::new(1, 6).unwrap();
        assert_eq!(a.checked_add(b).unwrap(), Ratio::new(1, 2).unwrap());
        assert_eq!(a.checked_sub(b).unwrap(), b);
        assert_eq!(a.checked_mul(b).unwrap(), Ratio::new(1, 18).unwrap());
        assert_eq!(a.complement().unwrap(), Ratio::new(2, 3).unwrap());
        assert_eq!(b.checked_sub(a), Err(Error::Negative));
    }

    #[test]
    fn overflow_is_reported_not_wrapped() {
        let big = Ratio::new(1, u128::MAX).unwrap();
        assert_eq!(big.checked_mul(big), Err(Error::Overflow));
        let a = Ratio::new(1, u128::MAX).unwrap();
        let b = Ratio::new(1, u128::MAX - 1).unwrap();
        assert_eq!(a.checked_add(b), Err(Error::Overflow));
    }

    #[test]
    fn wide_multiplication_matches_known_values() {
        assert_eq!(mul_wide(0, u128::MAX), (0, 0));
        assert_eq!(mul_wide(1, u128::MAX), (0, u128::MAX));
        // (2^128 - 1)^2 = 2^256 - 2^129 + 1
        assert_eq!(mul_wide(u128::MAX, u128::MAX), (u128::MAX - 1, 1));
        assert_eq!(mul_wide(1 << 64, 1 << 64), (1, 0));
        assert_eq!(mul_wide((1 << 64) + 1, (1 << 64) + 1), (1, (2 << 64) + 1));
    }

    #[test]
    fn ordering_never_overflows() {
        let a = Ratio::new(u128::MAX - 1, u128::MAX).unwrap();
        let b = Ratio::new(u128::MAX - 2, u128::MAX - 1).unwrap();
        assert!(b < a);
        assert!(Ratio::ZERO < Ratio::ONE);
        assert_eq!(a.cmp(&a), Ordering::Equal);
    }

    #[test]
    fn decimal_expansion_truncates() {
        assert_eq!(
            Ratio::new(107, 12500).unwrap().to_decimal(8).unwrap(),
            "0.00856000"
        );
        assert_eq!(Ratio::new(2, 3).unwrap().to_decimal(4).unwrap(), "0.6666");
        assert_eq!(Ratio::new(7, 1).unwrap().to_decimal(0).unwrap(), "7");
        // A remainder close to the denominator cannot be multiplied by ten in 128 bits.
        assert!(
            Ratio::new(u128::MAX - 1, u128::MAX)
                .unwrap()
                .to_decimal(3)
                .is_none()
        );
    }
}
