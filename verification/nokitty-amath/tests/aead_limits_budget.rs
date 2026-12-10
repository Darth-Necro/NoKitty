//! NK-AMATH-004 / 006: SP 800-38D numbers behind `nokitty-core::aead_limits`, the safety-budget
//! calculator, and finding F-1 (`ADVANCED_MATH_ASSURANCE.md` §7).
//!
//! Standard requirements used (SP 800-38D, 2007, as recorded in `AUTHENTICATED_ENCRYPTION.md`; the
//! primary text was not re-fetched in this environment, see `STANDARDS_REGISTER.md`):
//! * §8: the probability that the authenticated encryption function is ever invoked with the same IV
//!   and the same key on two or more distinct inputs shall be no greater than 2^-32;
//! * §8.3: with RBG-based IVs, the total number of invocations with one key shall not exceed 2^32;
//! * §5.2.1.1: len(P) <= 2^39 - 256 bits.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a failed assertion is the test result"
)]

use nokitty_amath::budget::{Basis, BudgetError, NonceScheme, Plan, Verdict, assess};
use nokitty_amath::collision::{lower_bound, union_bound};
use nokitty_amath::nat::Nat;
use nokitty_amath::ratio::Ratio;
use nokitty_core::aead_limits::{
    NOKITTY_AAD_MAX, NOKITTY_ONE_SHOT_MAX, SP800_38D_MAX_PLAINTEXT, SP800_38D_RANDOM_IV_LIMIT,
};

const LIMIT: u64 = 1 << 32;

fn gcm(holders: &[u64]) -> Plan {
    Plan {
        scheme: NonceScheme::AesGcmRandom96,
        invocations_per_holder: holders.to_vec(),
        target: None,
    }
}

#[test]
fn constants_follow_from_the_standard() {
    // NoKitty's own limits are policies strictly inside the standard's.
    const _: () = assert!(NOKITTY_ONE_SHOT_MAX < SP800_38D_MAX_PLAINTEXT);
    const _: () = assert!(NOKITTY_AAD_MAX < (1u64 << 61));
    assert_eq!(SP800_38D_RANDOM_IV_LIMIT, LIMIT);
    // GCTR increments only the low 32 bits of the counter block (inc32). For a 96-bit IV the
    // pre-counter block J0 ends in counter value 1 and masks the tag; data blocks use the counter
    // values 2 to 2^32 - 1 before the 32-bit field would wrap: 2^32 - 2 blocks of 16 bytes.
    assert_eq!(SP800_38D_MAX_PLAINTEXT, ((1u64 << 32) - 2) * 16);
    assert_eq!(SP800_38D_MAX_PLAINTEXT * 8, (1u64 << 39) - 256);
}

/// The documented claim (`AUTHENTICATED_ENCRYPTION.md` §2, `SECURITY_INVARIANTS.md` NK-INV-010): at
/// q = 2^32 random 96-bit IVs the collision probability is about 2^-33, below the 2^-32 of §8.
/// Established here as a rigorous enclosure rather than an approximation.
#[test]
fn the_per_key_budget_meets_the_probability_requirement_with_margin_two() {
    let a = assess(&gcm(&[LIMIT])).unwrap();
    assert_eq!(a.verdict, Verdict::WithinBudget);
    assert_eq!(a.target, Ratio::pow2(-32));
    assert_eq!(a.target_basis, Basis::StandardMandatory);
    // Upper bound: q(q-1)/2^97 = 2^-33 (1 - 2^-32) < 2^-33.
    let one_minus = |k: i32| Ratio::one().checked_sub(&Ratio::pow2(k)).unwrap();
    assert_eq!(a.probability.upper, &Ratio::pow2(-33) * &one_minus(-32));
    // Lower bound: above 2^-33 (1 - 2^-31). So P lies in (2^-33 (1 - 2^-31), 2^-33).
    assert!(a.probability.lower > &Ratio::pow2(-33) * &one_minus(-31));
    // Margin: even twice the upper bound is below the target.
    assert!(&a.probability.upper * &Ratio::integer(Nat::from(2u64)) < a.target);
    // The documented approximation q^2/2^97 is an upper bound and equals 2^-33 exactly here.
    let q = Nat::from(LIMIT);
    let q2 = Ratio::new(&q * &q, Nat::pow2(97)).unwrap();
    assert_eq!(q2, Ratio::pow2(-33));
    assert!(union_bound(&q, &Nat::pow2(96)).unwrap() <= q2);
}

/// The standard's invocation limit is exactly where the union bound crosses 2^-33, and the union bound
/// alone would allow about 6.07e9 invocations for the 2^-32 target: the probability target is not the
/// binding constraint, the mandatory limit is.
#[test]
fn the_mandatory_limit_binds_before_the_probability_target() {
    let a = assess(&gcm(&[1])).unwrap();
    assert_eq!(a.max_total_within_target, Nat::from(6_074_001_000u64));
    assert!(a.max_total_within_target > Nat::from(LIMIT));
    let strict = Plan {
        target: Some(Ratio::pow2(-33)),
        ..gcm(&[1])
    };
    assert_eq!(
        assess(&strict).unwrap().max_total_within_target,
        Nat::from(LIMIT)
    );
}

/// A probability never overrides a mandatory limit: one invocation over 2^32 is a violation even
/// though the collision probability is still about 2^-33.
#[test]
fn probability_never_overrides_the_mandatory_limit() {
    let a = assess(&gcm(&[LIMIT + 1])).unwrap();
    assert!(a.probability.upper < a.target);
    assert_eq!(a.verdict, Verdict::ExceedsMandatoryLimit);
    let b = assess(&gcm(&[6_000_000_000])).unwrap();
    assert!(b.probability.upper < b.target);
    assert_eq!(b.verdict, Verdict::ExceedsMandatoryLimit);
}

/// Finding F-1, quantified: two key objects holding the same key bytes, each within its own per-object
/// budget, together exceed the §8.3 limit, and the collision probability then provably exceeds the
/// §8 target as well (the lower bound, not an approximation, is above 2^-32).
#[test]
fn f1_two_holders_of_one_key_violate_both_requirements() {
    let a = assess(&gcm(&[LIMIT, LIMIT])).unwrap();
    assert_eq!(a.verdict, Verdict::ExceedsMandatoryLimit);
    let n = Nat::from(2 * LIMIT);
    let space = Nat::pow2(96);
    let low = lower_bound(&n, &space).unwrap();
    assert!(low > Ratio::pow2(-32), "lower bound {low}");
    assert_eq!(low.floor_log2(), Some(-32));
    assert_eq!(a.probability.lower, low);
    for m in [3u64, 8, 64] {
        let holders = vec![LIMIT; usize::try_from(m).unwrap()];
        let total = Nat::from(m * LIMIT);
        assert_eq!(
            assess(&gcm(&holders)).unwrap().verdict,
            Verdict::ExceedsMandatoryLimit
        );
        assert!(lower_bound(&total, &space).unwrap() > Ratio::pow2(-32));
    }
}

/// The remedy the calculator proposes, an equal share floor(2^32 / m) per holder, restores both
/// requirements for every m from 1 to 64, and is tight: one more invocation per holder breaks §8.3.
#[test]
fn equal_partition_restores_compliance_and_is_tight() {
    for m in 1u64..=64 {
        let share = LIMIT / m;
        let holders = vec![share; usize::try_from(m).unwrap()];
        let a = assess(&gcm(&holders)).unwrap();
        assert_eq!(a.per_holder_share, Some(share));
        assert_eq!(a.verdict, Verdict::WithinBudget, "m = {m}");
        let over = vec![share + 1; usize::try_from(m).unwrap()];
        assert_eq!(
            assess(&gcm(&over)).unwrap().verdict,
            Verdict::ExceedsMandatoryLimit,
            "m = {m}"
        );
    }
}

/// A user target may tighten the standard's 2^-32 but never loosen it; other schemes need an explicit
/// target; an enclosure that straddles the target is reported as indeterminate, not rounded.
#[test]
fn targets_inputs_and_honest_indeterminacy() {
    let loose = Plan {
        target: Some(Ratio::pow2(-31)),
        ..gcm(&[1])
    };
    assert_eq!(assess(&loose), Err(BudgetError::TargetLooserThanStandard));
    let tight = Plan {
        target: Some(Ratio::pow2(-40)),
        ..gcm(&[LIMIT])
    };
    let a = assess(&tight).unwrap();
    assert_eq!(
        (a.verdict, a.target_basis),
        (Verdict::ExceedsProbabilityTarget, Basis::UserAssumption)
    );
    assert_eq!(assess(&gcm(&[])), Err(BudgetError::NoHolders));

    let random = |bits, holders: &[u64], target: Option<Ratio>| Plan {
        scheme: NonceScheme::Random { bits },
        invocations_per_holder: holders.to_vec(),
        target,
    };
    assert_eq!(
        assess(&random(64, &[1], None)),
        Err(BudgetError::TargetMissing)
    );
    assert_eq!(
        assess(&random(0, &[1], Some(Ratio::one()))),
        Err(BudgetError::NonceBits(0))
    );
    assert_eq!(
        assess(&random(257, &[1], Some(Ratio::one()))),
        Err(BudgetError::NonceBits(257))
    );
    assert_eq!(
        assess(&random(64, &[1], Some(Ratio::zero()))),
        Err(BudgetError::TargetOutOfRange)
    );
    // 64-bit random nonces: the 2^-32 target allows only 92 682 messages in total.
    let r = assess(&random(64, &[92_682], Some(Ratio::pow2(-32)))).unwrap();
    assert_eq!(
        (r.verdict, r.mandatory_limit),
        (Verdict::WithinBudget, None)
    );
    assert_eq!(r.max_total_within_target, Nat::from(92_682u64));
    let r = assess(&random(64, &[1_000_000], Some(Ratio::pow2(-32)))).unwrap();
    assert_eq!(r.verdict, Verdict::ExceedsProbabilityTarget);
    // A target strictly between the proven lower and upper bounds: no claim either way.
    let n = Nat::from(LIMIT);
    let (low, up) = (
        lower_bound(&n, &Nat::pow2(96)).unwrap(),
        union_bound(&n, &Nat::pow2(96)).unwrap(),
    );
    let mid = (&low + &up)
        .checked_div(&Ratio::integer(Nat::from(2u64)))
        .unwrap();
    let r = assess(&random(96, &[LIMIT], Some(mid))).unwrap();
    assert_eq!(r.verdict, Verdict::Indeterminate);
}

#[test]
fn machine_readable_and_human_readable_output() {
    let a = assess(&gcm(&[LIMIT, LIMIT])).unwrap();
    let json = a.to_json();
    for key in [
        "\"scheme\":\"aes-gcm-random-96-bit-iv\"",
        "\"total_invocations\":\"8589934592\"",
        "\"mandatory_invocation_limit\":{\"value\":\"4294967296\",\"basis\":\"standard-mandatory\"",
        "\"basis\":\"mathematical-bound\"",
        "\"per_holder_share_of_limit\":{\"value\":\"2147483648\",\"basis\":\"implementation-policy\"}",
        "\"verdict\":\"exceeds-mandatory-limit\"",
    ] {
        assert!(json.contains(key), "missing {key} in {json}");
    }
    // Structural sanity without a JSON dependency: balanced delimiters outside strings, even quotes.
    let (mut depth, mut in_string) = (0i32, false);
    for c in json.chars() {
        match c {
            '"' => in_string = !in_string,
            '{' | '[' if !in_string => depth += 1,
            '}' | ']' if !in_string => depth -= 1,
            _ => {}
        }
        assert!(depth >= 0);
    }
    assert_eq!((depth, in_string), (0, false));
    assert!(json.chars().all(|c| c.is_ascii() && !c.is_ascii_control()));
    let text = a.explain();
    assert!(text.contains("Verdict: exceeds-mandatory-limit."));
    assert!(text.contains("does not relax the mandatory limit"));
}

/// Evidence for F-1 in this revision: imported and KEM-derived AEAD keys always receive the full 2^32
/// budget, and the facade offers no way to give them a lower one. When F-1 is resolved, update
/// `ADVANCED_MATH_ASSURANCE.md` §7 and this test.
#[test]
fn f1_evidence_in_this_revision() {
    let ops = include_str!("../../../crates/nokitty/src/ops.rs");
    assert!(ops.contains("pub fn generate_key_with_limit(&self, limit: u64)"));
    assert!(ops.contains("Ok(AeadKey::new(h, origin, InvocationBudget::new()))"));
    assert!(!ops.contains("fn import_key_with_limit"));
    assert!(ops.contains("Aead(self.0).import_with_origin(&key, origin)"));
}
