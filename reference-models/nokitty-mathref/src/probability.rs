//! Exact collision bounds and usage-limit calculators.
//!
//! ## Model and assumptions (all of them)
//!
//! `q` values are drawn independently and uniformly from a set of `N = 2^bits` values. By Boole's
//! inequality over the `q(q-1)/2` unordered pairs, the probability that any two coincide is at most
//!
//! ```text
//!     B(q, bits) = q (q - 1) / 2^(bits + 1)
//! ```
//!
//! This is an **upper bound**, exact only to first order (the exact probability is `1 - Π (1 - i/N)`; for
//! `q << sqrt(N)` the two agree to relative error about `q / N`). It is a statement about *uniform,
//! independent, honestly generated* values. It says nothing about a defective or biased random source, a
//! cloned VM state, a restarted process, or values that were not generated at random: see
//! `docs/assurance/MATH_ASSURANCE_PLAN.md` §6. Results here supplement, and never override, the limits
//! the standards fix.
//!
//! Everything is exact integer arithmetic. A value is a [`Dyadic`] rational `num / 2^exp`; there is no
//! floating point anywhere, so there is no rounding to document.

/// Failure modes of the calculators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbError {
    /// `bits` outside `1..=126` (keeps `2^(bits+1)` inside `u128`).
    BadBits,
    /// An intermediate exceeded `u128`.
    Overflow,
    /// An exponent argument is out of range.
    BadExponent,
}

/// A non-negative rational `num / 2^exp`, kept in lowest terms (`num` odd, or `num = 0` and `exp = 0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dyadic {
    num: u128,
    exp: u32,
}

impl Dyadic {
    /// `num / 2^exp`, normalised. `exp` must be at most 127 so that the denominator fits `u128`.
    pub fn new(mut num: u128, mut exp: u32) -> Result<Self, ProbError> {
        if exp > 127 {
            return Err(ProbError::BadExponent);
        }
        if num == 0 {
            return Ok(Dyadic { num: 0, exp: 0 });
        }
        while exp > 0 && num.is_multiple_of(2) {
            num /= 2;
            exp -= 1;
        }
        Ok(Dyadic { num, exp })
    }

    /// Numerator in lowest terms.
    pub fn numerator(self) -> u128 {
        self.num
    }

    /// Denominator in lowest terms, `2^exp`.
    pub fn denominator(self) -> u128 {
        1_u128 << self.exp
    }

    /// `"numerator/denominator"` in lowest terms (the fixture format).
    pub fn to_fraction_string(self) -> String {
        format!("{}/{}", self.num, self.denominator())
    }

    /// Whether `self <= 2^-k`, for `k` in `0..=127`.
    pub fn at_most_pow2_neg(self, k: u32) -> Result<bool, ProbError> {
        if k > 127 {
            return Err(ProbError::BadExponent);
        }
        // num / 2^exp <= 1 / 2^k  <=>  num * 2^k <= 2^exp
        Ok(match self.exp.checked_sub(k) {
            Some(shift) => self.num <= (1_u128 << shift),
            // exp < k: num * 2^(k - exp) >= 2 for any num >= 1, so only zero qualifies.
            None => self.num == 0,
        })
    }

    /// Whether `self < 2^-k`, for `k` in `0..=127`.
    pub fn less_than_pow2_neg(self, k: u32) -> Result<bool, ProbError> {
        if k > 127 {
            return Err(ProbError::BadExponent);
        }
        Ok(match self.exp.checked_sub(k) {
            Some(shift) => self.num < (1_u128 << shift),
            None => self.num == 0,
        })
    }
}

fn check_bits(bits: u32) -> Result<(), ProbError> {
    if (1..=126).contains(&bits) {
        Ok(())
    } else {
        Err(ProbError::BadBits)
    }
}

/// `B(q, bits) = q(q-1) / 2^(bits+1)`. `q(q-1) < 2^128` for every `u64`, so this never overflows.
pub fn collision_bound(q: u64, bits: u32) -> Result<Dyadic, ProbError> {
    check_bits(bits)?;
    let pairs2 = u128::from(q) * u128::from(q.saturating_sub(1)); // = q(q-1); q = 0 gives 0
    Dyadic::new(pairs2, bits + 1)
}

/// The largest `q` with `B(q, bits) <= 2^-target_exp`, i.e. with `q(q-1) <= 2^(bits+1-target_exp)`.
///
/// If `target_exp > bits + 1` even `q = 2` is too many, and the answer is `1` (a single value cannot
/// collide with itself). Found by binary search on the exact integer predicate.
pub fn max_invocations(bits: u32, target_exp: u32) -> Result<u64, ProbError> {
    check_bits(bits)?;
    if target_exp > 127 {
        return Err(ProbError::BadExponent);
    }
    let Some(e) = (bits + 1).checked_sub(target_exp) else {
        return Ok(1);
    };
    // bits <= 126 gives e <= 127, so `1 << e` and q(q-1) for every u64 q stay inside u128.
    let limit = 1_u128 << e;
    let ok = |q: u64| u128::from(q) * u128::from(q - 1) <= limit; // q >= 1 here
    let (mut lo, mut hi) = (1_u64, u64::MAX); // invariant: ok(lo); answer in [lo, hi]
    if ok(hi) {
        return Ok(hi);
    }
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if ok(mid) { lo = mid } else { hi = mid }
    }
    Ok(lo)
}

/// Union bound over `keys` independent keys, each used `per_key_q` times with fresh uniform
/// `bits`-bit values: `keys · B(per_key_q, bits)`.
///
/// This is the quantity a *fleet-wide* operator cares about. The per-key limit of SP 800-38D bounds the
/// risk of one key, not of the fleet: the aggregate grows linearly in `keys`.
pub fn aggregate_bound(keys: u64, per_key_q: u64, bits: u32) -> Result<Dyadic, ProbError> {
    check_bits(bits)?;
    let pairs2 = u128::from(per_key_q) * u128::from(per_key_q.saturating_sub(1));
    let total = pairs2
        .checked_mul(u128::from(keys))
        .ok_or(ProbError::Overflow)?;
    Dyadic::new(total, bits + 1)
}

/// Maximum AES-GCM plaintext in bytes, derived from the mode's structure (SP 800-38D §5.2.1.1): the
/// 32-bit block counter has `2^32` values, one is consumed by `J0`, so at most `2^32 - 2` blocks of
/// 16 bytes. The standard states the result as `2^39 - 256` bits.
pub const fn gcm_max_plaintext_bytes() -> u64 {
    16 * ((1_u64 << 32) - 2)
}

/// Random-IV invocation limit for 96-bit IVs under the criterion `B(q, 96) <= 2^-33`, which is `2^32`.
pub fn gcm_random_iv_limit() -> Result<u64, ProbError> {
    max_invocations(96, 33)
}
