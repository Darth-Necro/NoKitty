//! Advisory nonce-collision safety budget (NK-AMATH-006).
//!
//! The calculator is read-only: it evaluates a usage plan and changes nothing. It keeps four kinds of
//! number apart, and a probability never overrides a mandatory limit:
//!
//! | [`Basis`] | Meaning | Example |
//! |---|---|---|
//! | `StandardMandatory` | A "shall" requirement of a standard | SP 800-38D §8.3: at most 2^32 invocations per key |
//! | `MathematicalBound` | A proven bound computed here | `P <= n(n-1)/2^97` |
//! | `ImplementationPolicy` | A rule `NoKitty` or the operator chooses | per-holder share `floor(2^32 / m)` |
//! | `UserAssumption` | An input the user asserts | a target for a non-standard nonce scheme |
//!
//! A *holder* is one key object (`AeadKey`) that seals under the key. `NoKitty`'s per-key budget counts
//! per object, so `m` objects holding the same key bytes can together perform `m` times the per-object
//! budget (finding F-1, `ADVANCED_MATH_ASSURANCE.md` §7). The calculator therefore takes the invocation count of
//! every holder and judges the total.

use crate::collision::{self, CollisionError, Enclosure};
use crate::nat::Nat;
use crate::ratio::Ratio;
use nokitty_core::aead_limits::SP800_38D_RANDOM_IV_LIMIT;
use std::fmt::{self, Write as _};

/// Where a number in an [`Assessment`] comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Basis {
    /// A mandatory ("shall") requirement of a standard.
    StandardMandatory,
    /// A bound proven in `ADVANCED_MATH_ASSURANCE.md` and computed exactly.
    MathematicalBound,
    /// A rule chosen by the implementation or the operator.
    ImplementationPolicy,
    /// An input asserted by the user.
    UserAssumption,
}

impl Basis {
    /// Stable machine-readable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Basis::StandardMandatory => "standard-mandatory",
            Basis::MathematicalBound => "mathematical-bound",
            Basis::ImplementationPolicy => "implementation-policy",
            Basis::UserAssumption => "user-assumption",
        }
    }
}

/// How nonces are chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonceScheme {
    /// AES-GCM with 96-bit IVs from a random bit generator (SP 800-38D §8.2.2), as `NoKitty` seals.
    AesGcmRandom96,
    /// Uniformly random `bits`-bit nonces under some other AEAD. No standard limit is assumed; the
    /// probability target must be supplied.
    Random {
        /// Nonce length in bits (1 to 256).
        bits: u32,
    },
}

/// The SP 800-38D §8 probability requirement: at most 2^-32 that any IV repeats under one key.
pub const SP800_38D_COLLISION_TARGET_LOG2: i32 = -32;

/// Source label for the invocation limit.
pub const SOURCE_INVOCATION_LIMIT: &str = "NIST SP 800-38D (2007) Sec. 8.3";
/// Source label for the probability target.
pub const SOURCE_PROBABILITY_TARGET: &str = "NIST SP 800-38D (2007) Sec. 8";

/// A usage plan to evaluate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Nonce scheme.
    pub scheme: NonceScheme,
    /// Seal invocations performed by each holder of the same key.
    pub invocations_per_holder: Vec<u64>,
    /// Optional probability target. For [`NonceScheme::AesGcmRandom96`] it may only be stricter than
    /// the standard's 2^-32; for [`NonceScheme::Random`] it is required.
    pub target: Option<Ratio>,
}

/// Outcome, in order of precedence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The total exceeds a mandatory invocation limit. Decided before any probability is considered.
    ExceedsMandatoryLimit,
    /// The collision probability provably exceeds the target (`lower > target`).
    ExceedsProbabilityTarget,
    /// The collision probability is provably at most the target (`upper <= target`), and every
    /// mandatory limit is met.
    WithinBudget,
    /// The enclosure straddles the target; no claim either way.
    Indeterminate,
}

impl Verdict {
    /// Stable machine-readable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Verdict::ExceedsMandatoryLimit => "exceeds-mandatory-limit",
            Verdict::ExceedsProbabilityTarget => "exceeds-probability-target",
            Verdict::WithinBudget => "within-budget",
            Verdict::Indeterminate => "indeterminate",
        }
    }
}

/// Invalid plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BudgetError {
    /// No holder given.
    NoHolders,
    /// Nonce length outside 1 to 256 bits.
    NonceBits(u32),
    /// A non-standard scheme needs an explicit target.
    TargetMissing,
    /// Target is zero or above one.
    TargetOutOfRange,
    /// Target looser than the mandatory 2^-32 of SP 800-38D §8.
    TargetLooserThanStandard,
    /// Internal arithmetic domain error.
    Arithmetic(CollisionError),
}

impl fmt::Display for BudgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BudgetError::NoHolders => f.write_str("at least one holder is required"),
            BudgetError::NonceBits(b) => write!(f, "nonce length {b} is outside 1..=256 bits"),
            BudgetError::TargetMissing => {
                f.write_str("a probability target is required for this nonce scheme")
            }
            BudgetError::TargetOutOfRange => f.write_str("the target must be in (0, 1]"),
            BudgetError::TargetLooserThanStandard => {
                f.write_str("the target may not be looser than 2^-32 (SP 800-38D Sec. 8)")
            }
            BudgetError::Arithmetic(e) => write!(f, "arithmetic: {e}"),
        }
    }
}

impl std::error::Error for BudgetError {}

/// The evaluation of a [`Plan`]. Every field records its [`Basis`] in [`Assessment::to_json`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assessment {
    /// Nonce scheme.
    pub scheme: NonceScheme,
    /// Invocations per holder, as given.
    pub invocations_per_holder: Vec<u64>,
    /// Sum over holders.
    pub total_invocations: Nat,
    /// Mandatory invocation limit, if the scheme has one (`StandardMandatory`).
    pub mandatory_limit: Option<u64>,
    /// Probability target.
    pub target: Ratio,
    /// Basis of the target.
    pub target_basis: Basis,
    /// Rigorous enclosure of the collision probability (`MathematicalBound`).
    pub probability: Enclosure,
    /// Largest total for which the union bound stays within the target (`MathematicalBound`). It
    /// says nothing about the mandatory limit, which applies independently.
    pub max_total_within_target: Nat,
    /// `floor(limit / holders)`: an equal per-holder share that keeps the total within the mandatory
    /// limit (`ImplementationPolicy`).
    pub per_holder_share: Option<u64>,
    /// Verdict.
    pub verdict: Verdict,
}

/// Evaluate a plan.
///
/// # Errors
///
/// A [`BudgetError`] for an invalid plan.
pub fn assess(plan: &Plan) -> Result<Assessment, BudgetError> {
    if plan.invocations_per_holder.is_empty() {
        return Err(BudgetError::NoHolders);
    }
    let (space, mandatory_limit, target, target_basis) = match plan.scheme {
        NonceScheme::AesGcmRandom96 => {
            let standard = Ratio::pow2(SP800_38D_COLLISION_TARGET_LOG2);
            let (target, basis) = match &plan.target {
                None => (standard, Basis::StandardMandatory),
                Some(t) if *t > standard => return Err(BudgetError::TargetLooserThanStandard),
                Some(t) => (t.clone(), Basis::UserAssumption),
            };
            (
                Nat::pow2(96),
                Some(SP800_38D_RANDOM_IV_LIMIT),
                target,
                basis,
            )
        }
        NonceScheme::Random { bits } => {
            if !(1..=256).contains(&bits) {
                return Err(BudgetError::NonceBits(bits));
            }
            let target = plan.target.clone().ok_or(BudgetError::TargetMissing)?;
            (
                Nat::pow2(bits as usize),
                None,
                target,
                Basis::UserAssumption,
            )
        }
    };
    if target.is_zero() || target > Ratio::one() {
        return Err(BudgetError::TargetOutOfRange);
    }
    let total = plan
        .invocations_per_holder
        .iter()
        .fold(Nat::zero(), |acc, &q| &acc + &Nat::from(q));
    let probability = collision::enclose(&total, &space, collision::DEFAULT_EXACT_LIMIT_BITS)
        .map_err(BudgetError::Arithmetic)?;
    let max_total_within_target =
        collision::max_samples_within(&space, &target).map_err(BudgetError::Arithmetic)?;
    let holders = u64::try_from(plan.invocations_per_holder.len()).unwrap_or(u64::MAX);
    let per_holder_share = mandatory_limit.map(|l| l / holders);
    let verdict = if mandatory_limit.is_some_and(|l| total > Nat::from(l)) {
        Verdict::ExceedsMandatoryLimit
    } else if probability.lower > target {
        Verdict::ExceedsProbabilityTarget
    } else if probability.upper <= target {
        Verdict::WithinBudget
    } else {
        Verdict::Indeterminate
    };
    Ok(Assessment {
        scheme: plan.scheme,
        invocations_per_holder: plan.invocations_per_holder.clone(),
        total_invocations: total,
        mandatory_limit,
        target,
        target_basis,
        probability,
        max_total_within_target,
        per_holder_share,
        verdict,
    })
}

fn json_ratio(r: &Ratio) -> String {
    let r = r.reduced();
    let mut s = format!("{{\"num\":\"{}\",\"den\":\"{}\"", r.numer(), r.denom());
    if let Some(sci) = r.scientific(10) {
        let _ = write!(
            s,
            ",\"decimal_lower\":\"{}\",\"decimal_upper\":\"{}\"",
            sci.lower(),
            sci.upper()
        );
    }
    if let Some(k) = r.floor_log2() {
        let _ = write!(s, ",\"log2_floor\":{k}");
    }
    s.push('}');
    s
}

impl NonceScheme {
    fn label(self) -> String {
        match self {
            NonceScheme::AesGcmRandom96 => "aes-gcm-random-96-bit-iv".to_owned(),
            NonceScheme::Random { bits } => format!("random-{bits}-bit-nonce"),
        }
    }
}

impl Assessment {
    /// Machine-readable output. Integers are JSON strings, so no consumer loses precision. Every string
    /// is either a fixed label or a decimal number, so no escaping is needed.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut s = String::from("{");
        let _ = write!(s, "\"scheme\":\"{}\"", self.scheme.label());
        let per: Vec<String> = self
            .invocations_per_holder
            .iter()
            .map(|q| format!("\"{q}\""))
            .collect();
        let _ = write!(s, ",\"invocations_per_holder\":[{}]", per.join(","));
        let _ = write!(s, ",\"total_invocations\":\"{}\"", self.total_invocations);
        match self.mandatory_limit {
            Some(l) => {
                let _ = write!(
                    s,
                    ",\"mandatory_invocation_limit\":{{\"value\":\"{l}\",\"basis\":\"{}\",\"source\":\"{SOURCE_INVOCATION_LIMIT}\"}}",
                    Basis::StandardMandatory.as_str()
                );
            }
            None => s.push_str(",\"mandatory_invocation_limit\":null"),
        }
        let target_source = match self.target_basis {
            Basis::StandardMandatory => SOURCE_PROBABILITY_TARGET,
            _ => "user",
        };
        let _ = write!(
            s,
            ",\"collision_probability_target\":{{\"value\":{},\"basis\":\"{}\",\"source\":\"{target_source}\"}}",
            json_ratio(&self.target),
            self.target_basis.as_str()
        );
        let exact = self
            .probability
            .exact
            .as_ref()
            .map_or_else(|| "null".to_owned(), json_ratio);
        let _ = write!(
            s,
            ",\"collision_probability\":{{\"lower\":{},\"upper\":{},\"exact\":{exact},\"basis\":\"{}\"}}",
            json_ratio(&self.probability.lower),
            json_ratio(&self.probability.upper),
            Basis::MathematicalBound.as_str()
        );
        let _ = write!(
            s,
            ",\"max_total_within_target\":{{\"value\":\"{}\",\"basis\":\"{}\"}}",
            self.max_total_within_target,
            Basis::MathematicalBound.as_str()
        );
        match self.per_holder_share {
            Some(v) => {
                let _ = write!(
                    s,
                    ",\"per_holder_share_of_limit\":{{\"value\":\"{v}\",\"basis\":\"{}\"}}",
                    Basis::ImplementationPolicy.as_str()
                );
            }
            None => s.push_str(",\"per_holder_share_of_limit\":null"),
        }
        s.push_str(",\"assumptions\":[\"nonces uniform and independent (A8; provider DRBG, A4)\",\"holders share one key; distinct keys do not interact\",\"counts are totals over the key's whole life, all processes and machines\"]");
        let _ = write!(s, ",\"verdict\":\"{}\"}}", self.verdict.as_str());
        s
    }

    /// Human-readable explanation.
    #[must_use]
    pub fn explain(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(
            s,
            "Scheme: {}; holders: {}; total invocations: {}.",
            self.scheme.label(),
            self.invocations_per_holder.len(),
            self.total_invocations
        );
        if let Some(l) = self.mandatory_limit {
            let _ = writeln!(
                s,
                "Mandatory limit ({SOURCE_INVOCATION_LIMIT}): at most {l} invocations per key, counted over every holder."
            );
        }
        // Outward rounding keeps the printed numbers rigorous: the lower bound is rounded down and the
        // upper bound up.
        let down = |r: &Ratio| {
            r.scientific(4)
                .map_or_else(|| "0".to_owned(), |x| x.lower())
        };
        let up = |r: &Ratio| {
            r.scientific(4)
                .map_or_else(|| "0".to_owned(), |x| x.upper())
        };
        let _ = writeln!(
            s,
            "Collision probability: at least {} and at most {} (proven bounds, rounded outward).",
            down(&self.probability.lower),
            up(&self.probability.upper)
        );
        let _ = writeln!(
            s,
            "Target: at most {} (about {}; {}).",
            self.target,
            down(&self.target),
            self.target_basis.as_str()
        );
        let _ = writeln!(
            s,
            "The union bound stays within the target up to {} invocations in total; this does not relax the mandatory limit.",
            self.max_total_within_target
        );
        if let Some(share) = self.per_holder_share {
            let _ = writeln!(
                s,
                "Equal share of the mandatory limit per holder: {share} (implementation policy)."
            );
        }
        let _ = write!(s, "Verdict: {}.", self.verdict.as_str());
        s
    }
}
