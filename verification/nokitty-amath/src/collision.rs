//! Collision probability for uniformly random, independent samples (the birthday bound).
//!
//! Model: `n` values are drawn independently and uniformly from a set of size `N >= 1`. The probability
//! that at least two are equal is
//!
//! ```text
//! P(N, n) = 1 - prod_{k=0}^{n-1} (1 - k/N) = (N^n - N(N-1)...(N-n+1)) / N^n.
//! ```
//!
//! With `mu = n(n-1)/(2N)` and `nu = n(n-1)(2n-1)/(6N^2)` (proofs in `ADVANCED_MATH_ASSURANCE.md` §5.1):
//!
//! * **C1** (union bound): `P <= mu` for all `N, n`.
//! * **C2** (lower bounds): `P >= 1 - e^-mu >= L := (mu + mu^2/2) / (1 + mu + mu^2/2)`; `P = 1` if `n > N`.
//! * **C3** (approximation error): if `2(n-1) <= N`, then `0 <= P - (1 - e^-mu) <= nu`.
//!
//! Every function returns exact rationals. The exact value is computed only when its cost is
//! bounded; otherwise the enclosure `[L, min(mu, 1)]` is returned, which C1 and C2 make rigorous.
//!
//! Independence and uniformity are assumptions (A8 in `ADVANCED_MATH_ASSURANCE.md` §6), not results: for
//! AES-GCM nonces they rest on the provider DRBG (`THREAT_MODEL.md` A4).

use crate::nat::Nat;
use crate::ratio::Ratio;
use std::fmt;

/// Input outside the model's domain, or a computation above its cost bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CollisionError {
    /// `N = 0`: no value can be drawn.
    EmptySpace,
    /// Exact evaluation would need more than the allowed number of bits.
    TooExpensive {
        /// Bits the exact computation would need (`n * bits(N)`), saturated at `usize::MAX`.
        needed_bits: usize,
        /// The caller's bound.
        limit_bits: usize,
    },
}

impl fmt::Display for CollisionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CollisionError::EmptySpace => f.write_str("the sample space is empty"),
            CollisionError::TooExpensive {
                needed_bits,
                limit_bits,
            } => write!(
                f,
                "exact evaluation needs {needed_bits} bits; the limit is {limit_bits}"
            ),
        }
    }
}

impl std::error::Error for CollisionError {}

/// Default cost bound for exact evaluation: numbers of at most 2^16 bits.
pub const DEFAULT_EXACT_LIMIT_BITS: usize = 1 << 16;

/// A rigorous enclosure `lower <= P <= upper`, with the exact value when it was affordable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Enclosure {
    /// Lower bound (C2), or the exact value.
    pub lower: Ratio,
    /// Upper bound (C1, capped at 1), or the exact value.
    pub upper: Ratio,
    /// Exact value, when computed.
    pub exact: Option<Ratio>,
}

fn check_space(space: &Nat) -> Result<(), CollisionError> {
    if space.is_zero() {
        Err(CollisionError::EmptySpace)
    } else {
        Ok(())
    }
}

/// `n(n-1)` for `n >= 0` (zero for `n <= 1`).
fn pairs2(samples: &Nat) -> Nat {
    match samples.checked_sub(&Nat::one()) {
        Some(m) => samples * &m,
        None => Nat::zero(),
    }
}

/// `mu = n(n-1)/(2N)`, the expected number of colliding pairs and the union bound C1.
///
/// # Errors
///
/// [`CollisionError::EmptySpace`] if `space` is zero.
pub fn union_bound(samples: &Nat, space: &Nat) -> Result<Ratio, CollisionError> {
    check_space(space)?;
    Ratio::new(pairs2(samples), space.mul_u32(2)).ok_or(CollisionError::EmptySpace)
}

/// `min(mu, 1)`: the upper end of the enclosure (C1).
///
/// # Errors
///
/// [`CollisionError::EmptySpace`] if `space` is zero.
pub fn upper_bound(samples: &Nat, space: &Nat) -> Result<Ratio, CollisionError> {
    Ok(union_bound(samples, space)?.min(Ratio::one()))
}

/// `L = (mu + mu^2/2) / (1 + mu + mu^2/2)` for `n <= N`, and exactly `1` for `n > N` (C2).
///
/// # Errors
///
/// [`CollisionError::EmptySpace`] if `space` is zero.
pub fn lower_bound(samples: &Nat, space: &Nat) -> Result<Ratio, CollisionError> {
    check_space(space)?;
    if samples > space {
        return Ok(Ratio::one());
    }
    // With mu = a/b: x = mu + mu^2/2 = (2ab + a^2) / (2b^2), and L = x / (1 + x) = (2ab + a^2) / (2b^2 + 2ab + a^2).
    let mu = union_bound(samples, space)?.reduced();
    let (a, b) = (mu.numer(), mu.denom());
    let ab2 = (a * b).mul_u32(2);
    let top = &ab2 + &(a * a);
    let bottom = &(b * b).mul_u32(2) + &top;
    Ratio::new(top, bottom).ok_or(CollisionError::EmptySpace)
}

/// `nu = n(n-1)(2n-1) / (6 N^2)`, the bound C3 on `P - (1 - e^-mu)`, when `2(n-1) <= N`; `None` outside
/// that domain (the inequality `ln(1-x) >= -x - x^2` that C3 uses holds only for `x <= 1/2`).
///
/// # Errors
///
/// [`CollisionError::EmptySpace`] if `space` is zero.
pub fn approximation_error_bound(
    samples: &Nat,
    space: &Nat,
) -> Result<Option<Ratio>, CollisionError> {
    check_space(space)?;
    let Some(m) = samples.checked_sub(&Nat::one()) else {
        return Ok(Some(Ratio::zero()));
    };
    if m.mul_u32(2) > *space {
        return Ok(None);
    }
    // 2n - 1 = n + (n - 1).
    let num = &(samples * &m) * &(samples + &m);
    Ok(Ratio::new(num, (space * space).mul_u32(6)))
}

/// The exact probability, `(N^n - N(N-1)...(N-n+1)) / N^n`, if the computation needs at most
/// `limit_bits` bits; `1` without computation when `n > N` (pigeonhole).
///
/// # Errors
///
/// [`CollisionError::EmptySpace`] if `space` is zero; [`CollisionError::TooExpensive`] above the bound.
pub fn exact(samples: u64, space: &Nat, limit_bits: usize) -> Result<Ratio, CollisionError> {
    check_space(space)?;
    let n = Nat::from(samples);
    if n > *space {
        return Ok(Ratio::one());
    }
    let needed_bits = usize::try_from(samples)
        .ok()
        .and_then(|s| s.checked_mul(space.bits()))
        .unwrap_or(usize::MAX);
    let too_expensive = CollisionError::TooExpensive {
        needed_bits,
        limit_bits,
    };
    if needed_bits > limit_bits {
        return Err(too_expensive);
    }
    let e = u32::try_from(samples).map_err(|_| too_expensive)?;
    let all = space.pow(e);
    let mut distinct = Nat::one();
    for k in 0..samples {
        // k < n <= N, so N - k >= 1.
        let factor = space
            .checked_sub(&Nat::from(k))
            .ok_or(CollisionError::EmptySpace)?;
        distinct = &distinct * &factor;
    }
    let colliding = all
        .checked_sub(&distinct)
        .ok_or(CollisionError::EmptySpace)?;
    Ratio::new(colliding, all).ok_or(CollisionError::EmptySpace)
}

/// The enclosure `[L, min(mu, 1)]`, narrowed to the exact value when `n` fits in `u64` and the exact
/// computation is within `limit_bits`.
///
/// # Errors
///
/// [`CollisionError::EmptySpace`] if `space` is zero.
pub fn enclose(samples: &Nat, space: &Nat, limit_bits: usize) -> Result<Enclosure, CollisionError> {
    let lower = lower_bound(samples, space)?;
    let upper = upper_bound(samples, space)?;
    let exact_value = match samples.to_u64() {
        Some(n) => match exact(n, space, limit_bits) {
            Ok(p) => Some(p),
            Err(CollisionError::TooExpensive { .. }) => None,
            Err(e) => return Err(e),
        },
        None => None,
    };
    Ok(match exact_value {
        Some(p) => Enclosure {
            lower: p.clone(),
            upper: p.clone(),
            exact: Some(p),
        },
        None => Enclosure {
            lower,
            upper,
            exact: None,
        },
    })
}

/// The largest `n` with `mu(n) = n(n-1)/(2N) <= target`. Every `n` up to it has `P <= target` (by C1).
///
/// Derivation: with `K = floor(2 N target)`, `n(n-1) <= K` iff `(2n-1)^2 <= 4K+1` iff
/// `n <= (1 + isqrt(4K+1)) / 2`.
///
/// # Errors
///
/// [`CollisionError::EmptySpace`] if `space` is zero.
pub fn max_samples_within(space: &Nat, target: &Ratio) -> Result<Nat, CollisionError> {
    check_space(space)?;
    let k = Ratio::new(&space.mul_u32(2) * target.numer(), target.denom().clone())
        .ok_or(CollisionError::EmptySpace)?
        .floor();
    let s = (&k.mul_u32(4) + &Nat::one()).isqrt();
    Ok(&(&s + &Nat::one()) >> 1)
}

/// Rigorous rational bounds `(low, high)` with `low <= e^-x <= high`, for `0 <= x <= 1`, from the
/// alternating Taylor series truncated after `2*terms - 1` and `2*terms` terms. `None` outside the
/// domain or for `terms == 0`.
///
/// For `0 <= x <= 1` the terms `x^i / i!` do not increase, so the partial sums alternate around the
/// limit: odd-indexed sums are below it, even-indexed sums above it.
#[must_use]
pub fn exp_neg_bounds(x: &Ratio, terms: u32) -> Option<(Ratio, Ratio)> {
    if terms == 0 || *x > Ratio::one() {
        return None;
    }
    let mut even = Ratio::one(); // sum of the terms with even index
    let mut odd = Ratio::zero(); // sum of the terms with odd index
    let mut term = Ratio::one();
    let mut low = None;
    for i in 1..=2 * terms {
        term = (&term * x)
            .checked_div(&Ratio::integer(Nat::from(i)))?
            .reduced();
        if i % 2 == 1 {
            odd = (&odd + &term).reduced();
        } else {
            even = (&even + &term).reduced();
        }
        if i == 2 * terms - 1 {
            low = Some(even.checked_sub(&odd)?);
        }
    }
    Some((low?, even.checked_sub(&odd)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(v: u64) -> Nat {
        Nat::from(v)
    }

    #[test]
    fn domain_and_edge_cases() {
        assert_eq!(
            union_bound(&n(5), &Nat::zero()),
            Err(CollisionError::EmptySpace)
        );
        assert_eq!(
            exact(5, &Nat::zero(), 1 << 10),
            Err(CollisionError::EmptySpace)
        );
        assert_eq!(
            max_samples_within(&Nat::zero(), &Ratio::one()),
            Err(CollisionError::EmptySpace)
        );
        for space in [1u64, 2, 365, 1 << 40] {
            // Zero or one sample cannot collide.
            for s in [0u64, 1] {
                assert_eq!(exact(s, &n(space), 1 << 12), Ok(Ratio::zero()));
                assert_eq!(union_bound(&n(s), &n(space)), Ok(Ratio::zero()));
                assert_eq!(lower_bound(&n(s), &n(space)), Ok(Ratio::zero()));
            }
        }
        // More samples than values: certain collision, without computing anything.
        assert_eq!(exact(3, &n(2), 0), Ok(Ratio::one()));
        assert_eq!(lower_bound(&n(3), &n(2)), Ok(Ratio::one()));
        assert_eq!(upper_bound(&n(3), &n(2)), Ok(Ratio::one()));
        assert_eq!(exact(u64::MAX, &n(1 << 20), 0), Ok(Ratio::one()));
        // The cost bound is enforced, not silently exceeded.
        assert!(matches!(
            exact(1000, &Nat::pow2(96), 1 << 12),
            Err(CollisionError::TooExpensive { .. })
        ));
    }

    #[test]
    fn exp_bounds_bracket_and_converge() {
        let x = Ratio::from_u64s(1, 2).unwrap();
        let (lo, hi) = exp_neg_bounds(&x, 6).unwrap();
        assert!(lo <= hi);
        // e^-1/2 = 0.6065306597126334...
        let a = Ratio::from_u64s(6_065_306_597, 10_000_000_000).unwrap();
        let b = Ratio::from_u64s(6_065_306_598, 10_000_000_000).unwrap();
        assert!(lo >= a && hi <= b, "{lo} {hi}");
        assert_eq!(exp_neg_bounds(&Ratio::from_u64s(3, 2).unwrap(), 4), None);
        assert_eq!(exp_neg_bounds(&x, 0), None);
    }
}
