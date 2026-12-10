//! Arbitrary-precision natural numbers.
//!
//! Every number that a verdict in this crate depends on is an exact integer or an exact ratio of
//! integers. There is no floating point anywhere in the crate: a probability that is compared with a
//! security target is compared exactly, so rounding cannot turn a violation into a pass
//! (`ADVANCED_MATH_ASSURANCE.md` §4.2, NK-AMATH-005).
//!
//! The representation is a little-endian vector of 32-bit limbs with no high zero limb, so that two
//! equal numbers have equal representations and the derived `PartialEq` and `Hash` are correct.

use std::cmp::Ordering;
use std::fmt::{self, Write as _};
use std::ops::{Add, Mul, Shl, Shr};
use std::str::FromStr;

/// A natural number of unbounded size.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Nat {
    /// Little-endian limbs; empty for zero; the last limb is never zero.
    limbs: Vec<u32>,
}

/// Low 32 bits of a 64-bit value.
#[allow(
    clippy::cast_possible_truncation,
    reason = "the mask keeps exactly the low 32 bits, so the cast cannot lose information"
)]
const fn low32(x: u64) -> u32 {
    (x & 0xFFFF_FFFF) as u32
}

fn trim(limbs: &mut Vec<u32>) {
    while limbs.last() == Some(&0) {
        limbs.pop();
    }
}

impl Nat {
    /// Zero.
    #[must_use]
    pub fn zero() -> Self {
        Nat { limbs: Vec::new() }
    }

    /// One.
    #[must_use]
    pub fn one() -> Self {
        Nat { limbs: vec![1] }
    }

    /// `2^k`.
    #[must_use]
    pub fn pow2(k: usize) -> Self {
        let mut limbs = vec![0u32; k / 32 + 1];
        limbs[k / 32] = 1u32 << (k % 32);
        Nat { limbs }
    }

    /// Whether the value is zero.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    /// Number of significant bits (`0` for zero). For `n > 0`: `2^(bits-1) <= n < 2^bits`.
    #[must_use]
    pub fn bits(&self) -> usize {
        match self.limbs.last() {
            None => 0,
            Some(&top) => (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize),
        }
    }

    /// Bit `i` (bit 0 is the least significant).
    #[must_use]
    pub fn bit(&self, i: usize) -> bool {
        self.limbs
            .get(i / 32)
            .is_some_and(|&w| (w >> (i % 32)) & 1 == 1)
    }

    /// Number of trailing zero bits (`0` for zero).
    #[must_use]
    pub fn trailing_zeros(&self) -> usize {
        for (i, &w) in self.limbs.iter().enumerate() {
            if w != 0 {
                return i * 32 + w.trailing_zeros() as usize;
            }
        }
        0
    }

    /// The value as a `u64`, if it fits.
    #[must_use]
    pub fn to_u64(&self) -> Option<u64> {
        match self.limbs.as_slice() {
            [] => Some(0),
            [a] => Some(u64::from(*a)),
            [a, b] => Some(u64::from(*a) | (u64::from(*b) << 32)),
            _ => None,
        }
    }

    /// `self - other`, or `None` if the result would be negative.
    #[must_use]
    pub fn checked_sub(&self, other: &Nat) -> Option<Nat> {
        if *self < *other {
            return None;
        }
        let mut out = Vec::with_capacity(self.limbs.len());
        let mut borrow = 0u64;
        for (i, &a) in self.limbs.iter().enumerate() {
            let b = u64::from(other.limbs.get(i).copied().unwrap_or(0));
            // a, b < 2^32 and borrow <= 1, so d lies in [0, 2^33 - 1]: no underflow, no overflow.
            let d = (1u64 << 32) + u64::from(a) - b - borrow;
            out.push(low32(d));
            borrow = 1 - (d >> 32);
        }
        trim(&mut out);
        Some(Nat { limbs: out })
    }

    /// `self * m` for a 32-bit multiplier.
    #[must_use]
    pub fn mul_u32(&self, m: u32) -> Nat {
        let mut out = Vec::with_capacity(self.limbs.len() + 1);
        let mut carry = 0u64;
        for &a in &self.limbs {
            let t = u64::from(a) * u64::from(m) + carry;
            out.push(low32(t));
            carry = t >> 32;
        }
        out.push(low32(carry));
        trim(&mut out);
        Nat { limbs: out }
    }

    /// `self^e`.
    #[must_use]
    pub fn pow(&self, mut e: u32) -> Nat {
        let mut base = self.clone();
        let mut acc = Nat::one();
        while e > 0 {
            if e & 1 == 1 {
                acc = &acc * &base;
            }
            e >>= 1;
            if e > 0 {
                base = &base * &base;
            }
        }
        acc
    }

    /// Quotient and remainder by a 32-bit divisor; `None` for division by zero.
    #[must_use]
    pub fn divrem_u32(&self, d: u32) -> Option<(Nat, u32)> {
        if d == 0 {
            return None;
        }
        let d = u64::from(d);
        let mut q = vec![0u32; self.limbs.len()];
        let mut r = 0u64;
        for i in (0..self.limbs.len()).rev() {
            // r < d <= 2^32 - 1, so cur < 2^32 * d and cur / d < 2^32.
            let cur = (r << 32) | u64::from(self.limbs[i]);
            q[i] = low32(cur / d);
            r = cur % d;
        }
        trim(&mut q);
        Some((Nat { limbs: q }, low32(r)))
    }

    /// Quotient and remainder (binary long division); `None` for division by zero.
    ///
    /// Postcondition (tested): `q * d + r == self` and `r < d`.
    #[must_use]
    pub fn divrem(&self, d: &Nat) -> Option<(Nat, Nat)> {
        if d.is_zero() {
            return None;
        }
        if *self < *d {
            return Some((Nat::zero(), self.clone()));
        }
        if let [single] = d.limbs.as_slice() {
            let (q, r) = self.divrem_u32(*single)?;
            return Some((q, Nat::from(r)));
        }
        let mut q = vec![0u32; self.limbs.len()];
        let mut r = Nat::zero();
        for i in (0..self.bits()).rev() {
            r.shift_in(self.bit(i));
            if r >= *d {
                r = r.checked_sub(d)?;
                q[i / 32] |= 1u32 << (i % 32);
            }
        }
        trim(&mut q);
        Some((Nat { limbs: q }, r))
    }

    /// `self = 2 * self + bit`.
    fn shift_in(&mut self, bit: bool) {
        let mut carry = u32::from(bit);
        for w in &mut self.limbs {
            let next = *w >> 31;
            *w = (*w << 1) | carry;
            carry = next;
        }
        if carry != 0 {
            self.limbs.push(carry);
        }
    }

    /// Floor of the square root (Newton's iteration from an upper starting point).
    ///
    /// Postcondition (tested): `r^2 <= self < (r + 1)^2`.
    #[must_use]
    pub fn isqrt(&self) -> Nat {
        if self.is_zero() {
            return Nat::zero();
        }
        // x0 = 2^ceil(bits/2) > sqrt(self). The iteration x -> (x + self/x) / 2 decreases strictly
        // while x > isqrt(self) and never drops below it, so it stops exactly at isqrt(self).
        let mut x = Nat::pow2(self.bits().div_ceil(2));
        loop {
            let Some((q, _)) = self.divrem(&x) else {
                return x;
            };
            let y = &(&x + &q) >> 1;
            if y >= x {
                return x;
            }
            x = y;
        }
    }

    /// Greatest common divisor (binary GCD: shifts and subtractions only). `gcd(0, 0) = 0`.
    #[must_use]
    pub fn gcd(&self, other: &Nat) -> Nat {
        if self.is_zero() {
            return other.clone();
        }
        if other.is_zero() {
            return self.clone();
        }
        let shift = self.trailing_zeros().min(other.trailing_zeros());
        let mut a = self >> self.trailing_zeros();
        let mut b = other >> other.trailing_zeros();
        // Invariant: a and b are odd, and gcd(a, b) * 2^shift is the answer.
        while a != b {
            if a > b {
                std::mem::swap(&mut a, &mut b);
            }
            // b > a, both odd: b - a is even and non-zero.
            let Some(diff) = b.checked_sub(&a) else {
                break;
            };
            b = &diff >> diff.trailing_zeros();
        }
        &a << shift
    }
}

impl From<u64> for Nat {
    fn from(v: u64) -> Nat {
        let mut limbs = vec![low32(v), low32(v >> 32)];
        trim(&mut limbs);
        Nat { limbs }
    }
}

impl From<u32> for Nat {
    fn from(v: u32) -> Nat {
        Nat::from(u64::from(v))
    }
}

impl Ord for Nat {
    fn cmp(&self, other: &Self) -> Ordering {
        self.limbs
            .len()
            .cmp(&other.limbs.len())
            .then_with(|| self.limbs.iter().rev().cmp(other.limbs.iter().rev()))
    }
}

impl PartialOrd for Nat {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Add<&Nat> for &Nat {
    type Output = Nat;

    fn add(self, other: &Nat) -> Nat {
        let (long, short) = if self.limbs.len() >= other.limbs.len() {
            (&self.limbs, &other.limbs)
        } else {
            (&other.limbs, &self.limbs)
        };
        let mut out = Vec::with_capacity(long.len() + 1);
        let mut carry = 0u64;
        for (i, &a) in long.iter().enumerate() {
            let s = u64::from(a) + u64::from(short.get(i).copied().unwrap_or(0)) + carry;
            out.push(low32(s));
            carry = s >> 32;
        }
        out.push(low32(carry));
        trim(&mut out);
        Nat { limbs: out }
    }
}

impl Mul<&Nat> for &Nat {
    type Output = Nat;

    fn mul(self, other: &Nat) -> Nat {
        if self.is_zero() || other.is_zero() {
            return Nat::zero();
        }
        let mut out = vec![0u32; self.limbs.len() + other.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry = 0u64;
            for (j, &b) in other.limbs.iter().enumerate() {
                // (2^32-1)^2 + 2 (2^32-1) = 2^64 - 1: no overflow.
                let t = u64::from(a) * u64::from(b) + u64::from(out[i + j]) + carry;
                out[i + j] = low32(t);
                carry = t >> 32;
            }
            // The full product fits in len(a) + len(b) limbs, so the carry never runs off the end.
            let mut k = i + other.limbs.len();
            while carry != 0 {
                let t = u64::from(out[k]) + carry;
                out[k] = low32(t);
                carry = t >> 32;
                k += 1;
            }
        }
        trim(&mut out);
        Nat { limbs: out }
    }
}

impl Shl<usize> for &Nat {
    type Output = Nat;

    fn shl(self, k: usize) -> Nat {
        if self.is_zero() {
            return Nat::zero();
        }
        let (whole, part) = (k / 32, k % 32);
        let mut out = vec![0u32; whole];
        out.reserve(self.limbs.len() + 1);
        if part == 0 {
            out.extend_from_slice(&self.limbs);
        } else {
            let mut carry = 0u32;
            for &w in &self.limbs {
                out.push((w << part) | carry);
                carry = w >> (32 - part);
            }
            out.push(carry);
        }
        trim(&mut out);
        Nat { limbs: out }
    }
}

impl Shr<usize> for &Nat {
    type Output = Nat;

    fn shr(self, k: usize) -> Nat {
        let (whole, part) = (k / 32, k % 32);
        let Some(src) = self.limbs.get(whole..) else {
            return Nat::zero();
        };
        let mut out = Vec::with_capacity(src.len());
        for (i, &w) in src.iter().enumerate() {
            if part == 0 {
                out.push(w);
            } else {
                let high = src.get(i + 1).map_or(0, |&h| h << (32 - part));
                out.push((w >> part) | high);
            }
        }
        trim(&mut out);
        Nat { limbs: out }
    }
}

impl fmt::Display for Nat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_zero() {
            return f.pad("0");
        }
        let mut chunks = Vec::new();
        let mut n = self.clone();
        while !n.is_zero() {
            let Some((q, r)) = n.divrem_u32(1_000_000_000) else {
                return Err(fmt::Error);
            };
            chunks.push(r);
            n = q;
        }
        let mut s = String::new();
        if let Some((most, rest)) = chunks.split_last() {
            write!(s, "{most}")?;
            for c in rest.iter().rev() {
                write!(s, "{c:09}")?;
            }
        }
        f.pad(&s)
    }
}

/// A string that is not a non-empty sequence of ASCII decimal digits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseNatError;

impl fmt::Display for ParseNatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a decimal natural number")
    }
}

impl std::error::Error for ParseNatError {}

impl FromStr for Nat {
    type Err = ParseNatError;

    fn from_str(s: &str) -> Result<Nat, ParseNatError> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ParseNatError);
        }
        let mut n = Nat::zero();
        for b in s.bytes() {
            n = &n.mul_u32(10) + &Nat::from(u32::from(b - b'0'));
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic sample of u64 values: small values, powers of two and their neighbours, and an
    /// LCG sequence. Fixed, so a failure reproduces exactly.
    fn samples() -> Vec<u64> {
        let mut v: Vec<u64> = (0..=40).collect();
        for k in 0..64 {
            let p = 1u64 << k;
            v.extend([p - 1, p, p.wrapping_add(1)]);
        }
        v.push(u64::MAX);
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..200 {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            v.push(x >> (x % 61));
        }
        v
    }

    fn big(v: u128) -> Nat {
        let hi = Nat::from(u64::try_from(v >> 64).unwrap());
        let lo = Nat::from(u64::try_from(v & u128::from(u64::MAX)).unwrap());
        &(&hi << 64) + &lo
    }

    fn to_u128(n: &Nat) -> u128 {
        assert!(n.limbs.len() <= 4, "value exceeds u128");
        n.limbs
            .iter()
            .rev()
            .fold(0u128, |acc, &w| (acc << 32) | u128::from(w))
    }

    #[test]
    fn arithmetic_matches_u128_reference() {
        let s = samples();
        for &a in s.iter().step_by(2) {
            for &b in s.iter().step_by(3) {
                let (na, nb) = (Nat::from(a), Nat::from(b));
                assert_eq!(to_u128(&(&na + &nb)), u128::from(a) + u128::from(b));
                assert_eq!(to_u128(&(&na * &nb)), u128::from(a) * u128::from(b));
                assert_eq!(na.cmp(&nb), a.cmp(&b));
                assert_eq!(
                    na.checked_sub(&nb).map(|d| to_u128(&d)),
                    a.checked_sub(b).map(u128::from)
                );
                if let (Some(qq), Some(rr)) = (a.checked_div(b), a.checked_rem(b)) {
                    let (q, r) = na.divrem(&nb).unwrap();
                    assert_eq!((to_u128(&q), to_u128(&r)), (u128::from(qq), u128::from(rr)));
                }
                assert_eq!(to_u128(&na.gcd(&nb)), u128::from(gcd_ref(a, b)));
            }
        }
    }

    fn gcd_ref(mut a: u64, mut b: u64) -> u64 {
        while b != 0 {
            (a, b) = (b, a % b);
        }
        a
    }

    #[test]
    fn wide_division_identity_and_bounds() {
        let s = samples();
        for &a in s.iter().step_by(9) {
            for &b in s.iter().step_by(17) {
                let x = big((u128::from(a) << 64) | u128::from(b));
                for &d in s.iter().step_by(19).filter(|&&d| d != 0) {
                    for shift in [0usize, 31, 64, 90] {
                        let dd = &Nat::from(d) << shift;
                        let (q, r) = x.divrem(&dd).unwrap();
                        assert!(r < dd);
                        assert_eq!(&(&q * &dd) + &r, x);
                    }
                }
            }
        }
        assert_eq!(Nat::from(5u64).divrem(&Nat::zero()), None);
        assert_eq!(Nat::from(5u64).divrem_u32(0), None);
    }

    #[test]
    fn shifts_bits_and_powers() {
        for k in 0..300 {
            let p = Nat::pow2(k);
            assert_eq!(p.bits(), k + 1);
            assert_eq!(p.trailing_zeros(), k);
            assert_eq!(&(&p >> k), &Nat::one());
            assert_eq!(&Nat::one() << k, p);
            assert_eq!(Nat::from(2u64).pow(u32::try_from(k).unwrap()), p);
        }
        assert_eq!(Nat::zero().bits(), 0);
        assert_eq!(&Nat::from(0xFFFF_FFFF_u64) >> 40, Nat::zero());
    }

    #[test]
    fn isqrt_is_exact_floor() {
        let s = samples();
        for &a in &s {
            for shift in [0usize, 33, 64, 127] {
                let n = &Nat::from(a) << shift;
                let r = n.isqrt();
                let r1 = &r + &Nat::one();
                assert!(&r * &r <= n, "r^2 > n for n = {n}");
                assert!(&r1 * &r1 > n, "(r+1)^2 <= n for n = {n}");
            }
        }
    }

    #[test]
    fn decimal_round_trip() {
        for &a in &samples() {
            let n = &Nat::from(a) << 77;
            let text = n.to_string();
            assert_eq!(text.parse::<Nat>().unwrap(), n);
        }
        assert_eq!(Nat::zero().to_string(), "0");
        assert_eq!(
            Nat::pow2(128).to_string(),
            "340282366920938463463374607431768211456"
        );
        assert_eq!("".parse::<Nat>(), Err(ParseNatError));
        assert_eq!("12a".parse::<Nat>(), Err(ParseNatError));
        assert_eq!("-1".parse::<Nat>(), Err(ParseNatError));
        assert_eq!("007".parse::<Nat>().unwrap(), Nat::from(7u64));
    }
}
