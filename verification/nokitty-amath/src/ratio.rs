//! Exact non-negative rational numbers.
//!
//! Comparison is by cross-multiplication (`a/b < c/d` iff `a*d < c*b`, with `b, d > 0`), so it is exact
//! for every representable value. Arithmetic does not reduce automatically; [`Ratio::reduced`] does, for
//! output and to keep long computations small.

use crate::nat::Nat;
use std::cmp::Ordering;
use std::fmt;
use std::ops::{Add, Mul};

/// `num / den` with `den > 0`.
#[derive(Clone, Debug)]
pub struct Ratio {
    num: Nat,
    den: Nat,
}

fn to_i64(x: usize) -> i64 {
    i64::try_from(x).unwrap_or(i64::MAX)
}

impl Ratio {
    /// `num / den`; `None` when `den` is zero.
    #[must_use]
    pub fn new(num: Nat, den: Nat) -> Option<Ratio> {
        (!den.is_zero()).then_some(Ratio { num, den })
    }

    /// The integer `n`.
    #[must_use]
    pub fn integer(n: Nat) -> Ratio {
        Ratio {
            num: n,
            den: Nat::one(),
        }
    }

    /// `num / den` from machine integers; `None` when `den` is zero.
    #[must_use]
    pub fn from_u64s(num: u64, den: u64) -> Option<Ratio> {
        Ratio::new(Nat::from(num), Nat::from(den))
    }

    /// Zero.
    #[must_use]
    pub fn zero() -> Ratio {
        Ratio::integer(Nat::zero())
    }

    /// One.
    #[must_use]
    pub fn one() -> Ratio {
        Ratio::integer(Nat::one())
    }

    /// `2^k` for any integer `k`.
    #[must_use]
    pub fn pow2(k: i32) -> Ratio {
        let p = Nat::pow2(k.unsigned_abs() as usize);
        if k >= 0 {
            Ratio::integer(p)
        } else {
            Ratio {
                num: Nat::one(),
                den: p,
            }
        }
    }

    /// Numerator (not necessarily in lowest terms).
    #[must_use]
    pub fn numer(&self) -> &Nat {
        &self.num
    }

    /// Denominator (not necessarily in lowest terms; never zero).
    #[must_use]
    pub fn denom(&self) -> &Nat {
        &self.den
    }

    /// Whether the value is zero.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.num.is_zero()
    }

    /// `self - other`, or `None` if negative.
    #[must_use]
    pub fn checked_sub(&self, other: &Ratio) -> Option<Ratio> {
        let left = &self.num * &other.den;
        let right = &other.num * &self.den;
        Some(Ratio {
            num: left.checked_sub(&right)?,
            den: &self.den * &other.den,
        })
    }

    /// `self / other`, or `None` if `other` is zero.
    #[must_use]
    pub fn checked_div(&self, other: &Ratio) -> Option<Ratio> {
        Ratio::new(&self.num * &other.den, &self.den * &other.num)
    }

    /// The same value in lowest terms.
    #[must_use]
    pub fn reduced(&self) -> Ratio {
        let g = self.num.gcd(&self.den);
        match (self.num.divrem(&g), self.den.divrem(&g)) {
            (Some((n, _)), Some((d, _))) => Ratio { num: n, den: d },
            // g == 0 only if num == den == 0, which `new` excludes.
            _ => self.clone(),
        }
    }

    /// `floor(self)`.
    #[must_use]
    pub fn floor(&self) -> Nat {
        self.num
            .divrem(&self.den)
            .map(|(q, _)| q)
            .unwrap_or_default()
    }

    /// The largest integer `k` with `2^k <= self`; `None` for zero.
    #[must_use]
    pub fn floor_log2(&self) -> Option<i64> {
        if self.is_zero() {
            return None;
        }
        // 2^(bn-1) <= num < 2^bn and 2^(bd-1) <= den < 2^bd, so k is bn-bd or bn-bd-1.
        let k = to_i64(self.num.bits()) - to_i64(self.den.bits());
        let at_least_2k = if k >= 0 {
            self.num >= &self.den << usize::try_from(k).ok()?
        } else {
            &self.num << usize::try_from(-k).ok()? >= self.den
        };
        Some(if at_least_2k { k } else { k - 1 })
    }

    /// A decimal enclosure with `digits` significant digits: the result `s` satisfies
    /// `s.mantissa * 10^s.exponent <= self < (s.mantissa + 1) * 10^s.exponent`.
    /// `None` for zero or for `digits` outside `1..=60`.
    #[must_use]
    pub fn scientific(&self, digits: u32) -> Option<Scientific> {
        if self.is_zero() || !(1..=60).contains(&digits) {
            return None;
        }
        let lo = Nat::from(10u32).pow(digits - 1);
        let hi = Nat::from(10u32).pow(digits);
        // Start from floor(log10 self) estimated from floor(log2 self); log10(2) ~ 0.30103.
        let k = self.floor_log2()?;
        let mut e = (k * 30_103).div_euclid(100_000) - i64::from(digits - 1);
        for _ in 0..8 {
            let m = self.scaled_floor(e)?;
            if m >= hi {
                e += 1;
            } else if m < lo {
                e -= 1;
            } else {
                return Some(Scientific {
                    mantissa: m,
                    exponent: e,
                });
            }
        }
        None
    }

    /// `floor(self * 10^-e)`.
    fn scaled_floor(&self, e: i64) -> Option<Nat> {
        let ten = Nat::from(10u32);
        let (num, den) = if e <= 0 {
            (
                &self.num * &ten.pow(u32::try_from(-e).ok()?),
                self.den.clone(),
            )
        } else {
            (
                self.num.clone(),
                &self.den * &ten.pow(u32::try_from(e).ok()?),
            )
        };
        num.divrem(&den).map(|(q, _)| q)
    }
}

/// A decimal enclosure `[mantissa * 10^exponent, (mantissa + 1) * 10^exponent)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scientific {
    /// Significant digits, as an integer.
    pub mantissa: Nat,
    /// Power of ten applied to the mantissa.
    pub exponent: i64,
}

fn format_sci(m: &Nat, e: i64) -> String {
    let s = m.to_string();
    let (head, tail) = s.split_at(1);
    let exp10 = e + to_i64(s.len()) - 1;
    if tail.is_empty() {
        format!("{head}e{exp10}")
    } else {
        format!("{head}.{tail}e{exp10}")
    }
}

impl Scientific {
    /// The lower end in scientific notation, for example `1.164153218e-10`.
    #[must_use]
    pub fn lower(&self) -> String {
        format_sci(&self.mantissa, self.exponent)
    }

    /// The upper end in scientific notation.
    #[must_use]
    pub fn upper(&self) -> String {
        format_sci(&(&self.mantissa + &Nat::one()), self.exponent)
    }
}

impl PartialEq for Ratio {
    fn eq(&self, other: &Ratio) -> bool {
        &self.num * &other.den == &other.num * &self.den
    }
}

impl Eq for Ratio {}

impl Ord for Ratio {
    fn cmp(&self, other: &Ratio) -> Ordering {
        (&self.num * &other.den).cmp(&(&other.num * &self.den))
    }
}

impl PartialOrd for Ratio {
    fn partial_cmp(&self, other: &Ratio) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Add<&Ratio> for &Ratio {
    type Output = Ratio;

    fn add(self, other: &Ratio) -> Ratio {
        if self.den == other.den {
            return Ratio {
                num: &self.num + &other.num,
                den: self.den.clone(),
            };
        }
        Ratio {
            num: &(&self.num * &other.den) + &(&other.num * &self.den),
            den: &self.den * &other.den,
        }
    }
}

impl Mul<&Ratio> for &Ratio {
    type Output = Ratio;

    fn mul(self, other: &Ratio) -> Ratio {
        Ratio {
            num: &self.num * &other.num,
            den: &self.den * &other.den,
        }
    }
}

impl fmt::Display for Ratio {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let r = self.reduced();
        write!(f, "{}/{}", r.num, r.den)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(n: u64, d: u64) -> Ratio {
        Ratio::from_u64s(n, d).unwrap()
    }

    #[test]
    fn field_operations_and_order() {
        assert_eq!(&r(1, 3) + &r(1, 6), r(1, 2));
        assert_eq!(&r(2, 3) * &r(9, 4), r(3, 2));
        assert_eq!(r(1, 2).checked_sub(&r(1, 3)), Some(r(1, 6)));
        assert_eq!(r(1, 3).checked_sub(&r(1, 2)), None);
        assert_eq!(r(1, 2).checked_div(&r(1, 4)), Some(r(2, 1)));
        assert_eq!(r(1, 2).checked_div(&Ratio::zero()), None);
        assert!(r(1, 3) < r(1, 2));
        assert_eq!(r(6, 4).reduced().numer(), &Nat::from(3u64));
        assert_eq!(r(6, 4).to_string(), "3/2");
        assert_eq!(Ratio::from_u64s(1, 0), None);
        assert_eq!(r(7, 2).floor(), Nat::from(3u64));
    }

    #[test]
    fn floor_log2_is_exact() {
        for k in -200i32..=200 {
            let p = Ratio::pow2(k);
            assert_eq!(p.floor_log2(), Some(i64::from(k)));
            // Just below 2^k: (2^k)(1 - 2^-300).
            let below = &p * &Ratio::one().checked_sub(&Ratio::pow2(-300)).unwrap();
            assert_eq!(below.floor_log2(), Some(i64::from(k) - 1));
        }
        assert_eq!(Ratio::zero().floor_log2(), None);
        assert_eq!(r(3, 1).floor_log2(), Some(1));
        assert_eq!(r(1, 3).floor_log2(), Some(-2));
    }

    #[test]
    fn scientific_enclosure_is_sound() {
        let cases = [
            (r(1, 3), "3.333333333e-1", "3.333333334e-1"),
            (Ratio::pow2(-33), "1.164153218e-10", "1.164153219e-10"),
            (r(1_000_000, 1), "1.000000000e6", "1.000000001e6"),
            (r(9_999_999_999, 1), "9.999999999e9", "1.0000000000e10"),
        ];
        for (x, lo, hi) in cases {
            let s = x.scientific(10).unwrap();
            assert_eq!((s.lower().as_str(), s.upper().as_str()), (lo, hi), "{x}");
        }
        // Soundness on a sweep: m * 10^e <= x < (m + 1) * 10^e, checked exactly.
        for n in [1u64, 2, 7, 999, 1_000, 123_456_789] {
            for d in [1u64, 3, 7, 1 << 40, 999_999_937] {
                let x = r(n, d);
                for digits in [1u32, 5, 17] {
                    let s = x.scientific(digits).unwrap();
                    let ten_e = if s.exponent >= 0 {
                        Ratio::integer(Nat::from(10u32).pow(u32::try_from(s.exponent).unwrap()))
                    } else {
                        Ratio::new(
                            Nat::one(),
                            Nat::from(10u32).pow(u32::try_from(-s.exponent).unwrap()),
                        )
                        .unwrap()
                    };
                    let low = &Ratio::integer(s.mantissa.clone()) * &ten_e;
                    let high = &Ratio::integer(&s.mantissa + &Nat::one()) * &ten_e;
                    assert!(low <= x && x < high, "{x} digits {digits}");
                    assert_eq!(s.mantissa.to_string().len(), digits as usize);
                }
            }
        }
        assert_eq!(Ratio::zero().scientific(5), None);
        assert_eq!(r(1, 3).scientific(0), None);
    }
}
