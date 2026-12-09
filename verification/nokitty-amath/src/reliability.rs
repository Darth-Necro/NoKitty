//! Reliability of threshold recovery under dependent failures (NK-AMATH-009).
//!
//! A *component* is a key whose compromise can disable recovery: an authority's own key or the key that
//! registered an authority (`recovery::Authority::registered_by`). A set of compromised components is a
//! bit mask. The *structure function* says whether recovery is still possible; for `NoKitty` it is the
//! production [`Config::authorize`] itself, called with every authority approving, so the analysis is of
//! the shipped decision procedure and not of a re-implementation.
//!
//! A *cut set* is a set of components whose joint compromise makes recovery impossible; a *minimal* cut
//! set has no proper subset that is a cut set. The smallest minimal cut set is the number of compromises
//! an adversary (or bad luck) needs. With `n` authorities, threshold `t` and independent registrations
//! it is `n - t + 1`. If one key registered every authority, it is `1`: that key is a single point of
//! failure that the identity-distinctness check in `Config::new` does not detect (finding F-2,
//! `ADVANCED_MATH_ASSURANCE.md` §7; `RECOVERY_ENGINE.md` §4 records the limitation).
//!
//! Probabilities are exact rationals and are *inputs*: they are assumptions about independent component
//! compromise, not measurements.

use crate::nat::Nat;
use crate::ratio::Ratio;
use nokitty_core::recovery::{Approval, Authority, Config, KeyId, RecoveryError, Request};
use std::fmt;

/// Largest number of components analysed exhaustively (2^20 subsets).
pub const MAX_COMPONENTS: usize = 20;

/// A structure function that is not monotone: compromising one more component restored recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotMonotone {
    /// A failing set.
    pub failing: u64,
    /// The component whose addition made it succeed.
    pub added: usize,
}

/// Check that `fails` is monotone: if a set of compromised components disables recovery, so does every
/// superset. Exhaustive over all `2^components` sets.
///
/// # Errors
///
/// The first witness of non-monotonicity.
pub fn check_monotone(components: usize, fails: &dyn Fn(u64) -> bool) -> Result<(), NotMonotone> {
    for mask in 0..(1u64 << components) {
        if !fails(mask) {
            continue;
        }
        for added in 0..components {
            let bigger = mask | (1u64 << added);
            if bigger != mask && !fails(bigger) {
                return Err(NotMonotone {
                    failing: mask,
                    added,
                });
            }
        }
    }
    Ok(())
}

/// All minimal cut sets of a monotone structure function, in increasing mask order. For a monotone
/// function a failing set is minimal iff removing any single element makes it succeed.
#[must_use]
pub fn minimal_cut_sets(components: usize, fails: &dyn Fn(u64) -> bool) -> Vec<u64> {
    (0..(1u64 << components))
        .filter(|&mask| {
            fails(mask)
                && (0..components)
                    .filter(|&i| mask & (1u64 << i) != 0)
                    .all(|i| !fails(mask & !(1u64 << i)))
        })
        .collect()
}

/// Exact probability that recovery fails when component `i` is compromised independently with
/// probability `p[i]`. All terms share the denominator `prod den(p[i])`, so the sum stays one fraction.
/// `None` if `p.len() != components` or some `p[i] > 1`.
#[must_use]
pub fn failure_probability(
    components: usize,
    fails: &dyn Fn(u64) -> bool,
    p: &[Ratio],
) -> Option<Ratio> {
    if p.len() != components || p.iter().any(|x| *x > Ratio::one()) {
        return None;
    }
    let reduced: Vec<Ratio> = p.iter().map(Ratio::reduced).collect();
    let complement: Vec<Nat> = reduced
        .iter()
        .map(|x| x.denom().checked_sub(x.numer()))
        .collect::<Option<_>>()?;
    let mut sum = Nat::zero();
    for mask in 0..(1u64 << components) {
        if !fails(mask) {
            continue;
        }
        let mut term = Nat::one();
        for (i, x) in reduced.iter().enumerate() {
            let factor = if mask & (1u64 << i) != 0 {
                x.numer()
            } else {
                &complement[i]
            };
            term = &term * factor;
        }
        sum = &sum + &term;
    }
    let den = reduced.iter().fold(Nat::one(), |acc, x| &acc * x.denom());
    Ratio::new(sum, den)
}

/// `P[X >= at_least]` for `X ~ Binomial(trials, prob)`, exactly. `None` if `prob > 1`.
#[must_use]
pub fn binomial_upper_tail(trials: u32, at_least: u32, prob: &Ratio) -> Option<Ratio> {
    if *prob > Ratio::one() {
        return None;
    }
    let prob = prob.reduced();
    let (hit, den) = (prob.numer(), prob.denom());
    let miss = den.checked_sub(hit)?;
    let mut sum = Nat::zero();
    let mut binom = Nat::one(); // C(trials, hits), updated incrementally
    for hits in 0..=trials {
        if hits >= at_least {
            sum = &sum + &(&(&binom * &hit.pow(hits)) * &miss.pow(trials - hits));
        }
        // C(t, h+1) = C(t, h) * (t - h) / (h + 1); the division is exact.
        binom = binom.mul_u32(trials - hits).divrem_u32(hits + 1)?.0;
    }
    Ratio::new(sum, den.pow(trials))
}

/// Recovery assessment of one configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryAssessment {
    /// Components, in mask-bit order: every distinct authority key and registrar key.
    pub components: Vec<KeyId>,
    /// Number of authorities.
    pub authorities: usize,
    /// Threshold.
    pub threshold: usize,
    /// Minimal cut sets, as sorted lists of keys.
    pub minimal_cut_sets: Vec<Vec<KeyId>>,
    /// Size of the smallest minimal cut set.
    pub min_cut_size: usize,
    /// `n - t + 1`: the minimum cut size if every authority failed independently of the others.
    pub independent_min_cut_size: usize,
    /// Keys whose compromise alone makes recovery impossible.
    pub single_points_of_failure: Vec<KeyId>,
}

/// Why an assessment could not be made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssessError {
    /// `Config::new` rejected the configuration.
    Config(RecoveryError),
    /// More components than [`MAX_COMPONENTS`].
    TooManyComponents(usize),
    /// `authorize` returned an error other than `Unrecoverable` with every authority approving.
    UnexpectedDecision(RecoveryError),
    /// The structure function is not monotone.
    NotMonotone(NotMonotone),
}

impl fmt::Display for AssessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AssessError::Config(e) => write!(f, "configuration rejected: {e:?}"),
            AssessError::TooManyComponents(n) => {
                write!(
                    f,
                    "{n} components exceed the exhaustive limit of {MAX_COMPONENTS}"
                )
            }
            AssessError::UnexpectedDecision(e) => write!(f, "unexpected decision: {e:?}"),
            AssessError::NotMonotone(w) => write!(
                f,
                "not monotone: adding component {} to mask {:#x} restored recovery",
                w.added, w.failing
            ),
        }
    }
}

impl std::error::Error for AssessError {}

/// The production decision as a structure function: `fails(mask)` is true iff
/// `Config::authorize` returns `Unrecoverable` when the keys in `mask` are compromised and every
/// authority approves a fresh replacement anchor.
fn structure(
    config: &Config,
    authorities: &[Authority],
    components: &[KeyId],
    mask: u64,
) -> Result<bool, RecoveryError> {
    let compromised: Vec<KeyId> = components
        .iter()
        .enumerate()
        .filter(|&(i, _)| mask & (1u64 << i) != 0)
        .map(|(_, &k)| k)
        .collect();
    // A replacement anchor that is neither compromised nor a recovery key.
    let new_anchor = components
        .iter()
        .copied()
        .max()
        .unwrap_or(0)
        .wrapping_add(1);
    let request = Request {
        id: 1,
        compromised,
        new_anchor,
    };
    let approvals: Vec<Approval> = authorities
        .iter()
        .map(|a| Approval {
            authority: a.id,
            request_id: 1,
        })
        .collect();
    match config.authorize(&request, &approvals) {
        Ok(()) => Ok(false),
        Err(RecoveryError::Unrecoverable) => Ok(true),
        Err(e) => Err(e),
    }
}

/// Assess a recovery configuration exhaustively with the production decision procedure.
///
/// # Errors
///
/// An [`AssessError`] if the configuration is invalid, too large, or behaves unexpectedly.
pub fn assess_recovery(
    authorities: &[Authority],
    threshold: usize,
) -> Result<RecoveryAssessment, AssessError> {
    let config = Config::new(authorities.to_vec(), threshold).map_err(AssessError::Config)?;
    let mut components: Vec<KeyId> = authorities
        .iter()
        .flat_map(|a| std::iter::once(a.key).chain(a.registered_by))
        .collect();
    components.sort_unstable();
    components.dedup();
    if components.len() > MAX_COMPONENTS {
        return Err(AssessError::TooManyComponents(components.len()));
    }
    let m = components.len();
    // Evaluate once per mask, keeping the first unexpected error.
    let mut table = Vec::with_capacity(1usize << m);
    for mask in 0..(1u64 << m) {
        table.push(
            structure(&config, authorities, &components, mask)
                .map_err(AssessError::UnexpectedDecision)?,
        );
    }
    let fails = |mask: u64| {
        usize::try_from(mask)
            .ok()
            .and_then(|i| table.get(i).copied())
            == Some(true)
    };
    check_monotone(m, &fails).map_err(AssessError::NotMonotone)?;
    let cuts = minimal_cut_sets(m, &fails);
    let as_keys = |mask: u64| -> Vec<KeyId> {
        components
            .iter()
            .enumerate()
            .filter(|&(i, _)| mask & (1u64 << i) != 0)
            .map(|(_, &k)| k)
            .collect()
    };
    let minimal_cut_sets: Vec<Vec<KeyId>> = cuts.iter().map(|&c| as_keys(c)).collect();
    let min_cut_size = minimal_cut_sets.iter().map(Vec::len).min().unwrap_or(0);
    let single_points_of_failure = minimal_cut_sets
        .iter()
        .filter(|c| c.len() == 1)
        .map(|c| c[0])
        .collect();
    Ok(RecoveryAssessment {
        components,
        authorities: authorities.len(),
        threshold,
        minimal_cut_sets,
        min_cut_size,
        independent_min_cut_size: authorities.len() + 1 - threshold,
        single_points_of_failure,
    })
}

/// Exact failure probability of a configuration when every component is compromised independently
/// with probability `p` (an assumption, not a measurement).
///
/// # Errors
///
/// As [`assess_recovery`].
pub fn recovery_failure_probability(
    authorities: &[Authority],
    threshold: usize,
    p: &Ratio,
) -> Result<Option<Ratio>, AssessError> {
    let a = assess_recovery(authorities, threshold)?;
    let m = a.components.len();
    let config = Config::new(authorities.to_vec(), threshold).map_err(AssessError::Config)?;
    let fails = |mask: u64| structure(&config, authorities, &a.components, mask) == Ok(true);
    Ok(failure_probability(m, &fails, &vec![p.clone(); m]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binomial_tail_matches_direct_sum() {
        // P[X >= 2] for X ~ Bin(3, 1/2) = (3 + 1) / 8.
        let half = Ratio::from_u64s(1, 2).unwrap();
        assert_eq!(binomial_upper_tail(3, 2, &half), Ratio::from_u64s(1, 2));
        assert_eq!(binomial_upper_tail(5, 0, &half), Some(Ratio::one()));
        assert_eq!(binomial_upper_tail(5, 6, &half), Some(Ratio::zero()));
        assert_eq!(
            binomial_upper_tail(2, 1, &Ratio::from_u64s(3, 2).unwrap()),
            None
        );
    }

    #[test]
    fn two_out_of_three_series_parallel() {
        // 2-out-of-3 system of independent components fails when at least two fail.
        let fails = |m: u64| m.count_ones() >= 2;
        assert!(check_monotone(3, &fails).is_ok());
        assert_eq!(minimal_cut_sets(3, &fails), vec![0b011, 0b101, 0b110]);
        let p = Ratio::from_u64s(1, 10).unwrap();
        let exact = failure_probability(3, &fails, &[p.clone(), p.clone(), p.clone()]).unwrap();
        assert_eq!(Some(exact), binomial_upper_tail(3, 2, &p));
        // Non-monotone function is rejected.
        let odd = |m: u64| m.is_power_of_two();
        assert!(check_monotone(3, &odd).is_err());
        assert_eq!(
            failure_probability(2, &fails, std::slice::from_ref(&p)),
            None
        );
    }
}
