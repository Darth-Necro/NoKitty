//! Policy-system properties checked exhaustively over a finite request space (NK-MATH-011).
//!
//! `specifications/MATHEMATICAL_SECURITY_MODEL.md` §4 states Lemmas 3 (default deny) and 5
//! (restriction monotonicity) with prose proofs, and Lemma 7 (grant soundness) through the type system.
//! This file checks them against the production `Policy::evaluate` on every combination of
//! algorithm x operation x key context x provider x time, for every single-step restriction of the
//! built-in profiles. The request space is finite, so the check is exhaustive over it, not sampled.
//! It does not cover policies outside the built-in profiles or provider states outside the listed
//! descriptors; those bounds are the scope of the claim.
//!
//! Excluded under Miri: `nokitty-core` is `#![forbid(unsafe_code)]`, so Miri has no undefined behaviour to find
//! here, and the restriction check evaluates over 10^8 requests, which Miri cannot finish in the CI budget
//! (a run was cancelled at the 60-minute job limit). The ordinary test job runs the full enumeration.
#![cfg(not(miri))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use nokitty_core::ids::{Algorithm, Family, Operation};
use nokitty_core::key_lifecycle::KeyState;
use nokitty_core::policy::{
    Decision, Effect, KeyContext, KeyOrigin, LIBOQS, Mode, OPENSSL, Policy, PolicyDocument,
    ProviderClass, ProviderDescriptor, ProviderId, Request, Rule, Version, default_operational,
    strict_operational,
};

fn full_capabilities() -> Vec<(Algorithm, Operation)> {
    Operation::ALL
        .iter()
        .flat_map(|&o| {
            nokitty_core::registry::V0_1
                .iter()
                .filter(move |e| o.applies_to(e.algorithm.family()))
                .map(move |e| (e.algorithm, o))
        })
        .collect()
}

/// The provider states in the request space: an accepted OpenSSL, a too-old OpenSSL, a research liboqs,
/// and an unknown provider. Capability is always complete, so a denial is attributable to policy.
fn providers() -> Vec<ProviderDescriptor> {
    let caps = full_capabilities();
    let mk = |id, version, class| ProviderDescriptor {
        id,
        version,
        class,
        capabilities: caps.clone(),
    };
    vec![
        mk(OPENSSL, Version(3, 5, 10), ProviderClass::Operational),
        mk(OPENSSL, Version(3, 0, 13), ProviderClass::Operational),
        mk(LIBOQS, Version(0, 16, 0), ProviderClass::Research),
        mk(
            ProviderId("unlisted"),
            Version(1, 0, 0),
            ProviderClass::Operational,
        ),
    ]
}

fn key_contexts(alg: Algorithm) -> Vec<Option<KeyContext>> {
    let mut v = vec![None];
    for state in KeyState::ALL {
        v.push(Some(KeyContext {
            algorithm: alg,
            state,
            origin: KeyOrigin::Generated,
        }));
    }
    v.push(Some(KeyContext {
        algorithm: alg,
        state: KeyState::Active,
        origin: KeyOrigin::Imported,
    }));
    // A key for a different algorithm must never authorize.
    let other = Algorithm::ALL
        [(Algorithm::ALL.iter().position(|a| *a == alg).unwrap() + 1) % Algorithm::ALL.len()];
    v.push(Some(KeyContext {
        algorithm: other,
        state: KeyState::Active,
        origin: KeyOrigin::Generated,
    }));
    v
}

/// Visit every request in the space; the callback gets the request. Returns the number visited.
fn for_each_request(times: &[Option<u64>], mut f: impl FnMut(&Request<'_>)) -> u64 {
    let provs = providers();
    let mut n = 0;
    for p in &provs {
        for &alg in &Algorithm::ALL {
            for &op in &Operation::ALL {
                for key in key_contexts(alg) {
                    for &now in times {
                        f(&Request {
                            algorithm: alg,
                            operation: op,
                            provider: p,
                            key,
                            now,
                        });
                        n += 1;
                    }
                }
            }
        }
    }
    n
}

fn allowed(p: &Policy, r: &Request<'_>) -> bool {
    matches!(p.evaluate(r), Decision::Allow(_))
}

fn restricted_variants(base: &PolicyDocument) -> Vec<(String, PolicyDocument)> {
    let mut out = Vec::new();
    // (a) remove one Allow rule
    for i in 0..base.rules.len() {
        let mut d = base.clone();
        let removed = d.rules.remove(i);
        out.push((format!("remove allow rule for {:?}", removed.algorithm), d));
    }
    // (a') remove a single operation from one Allow rule
    for (i, r) in base.rules.iter().enumerate() {
        if r.operations.len() > 1 {
            let mut d = base.clone();
            d.rules[i].operations.pop();
            out.push((
                format!("narrow operations of rule for {:?}", r.algorithm),
                d,
            ));
        }
    }
    // (b) add a Deny rule for an algorithm that has no Allow rule (validation refuses allow/deny conflicts)
    for &alg in &Algorithm::ALL {
        if !base.rules.iter().any(|r| r.algorithm == alg) {
            let mut d = base.clone();
            d.rules.push(Rule {
                effect: Effect::Deny,
                algorithm: alg,
                operations: Operation::ALL
                    .iter()
                    .copied()
                    .filter(|o| o.applies_to(alg.family()))
                    .collect(),
            });
            out.push((format!("add deny for {alg:?}"), d));
        }
    }
    // (c) raise the minimum category
    for c in (base.min_category + 1)..=5 {
        let mut d = base.clone();
        d.min_category = c;
        out.push((format!("min_category {c}"), d));
    }
    // (d) forbid sealing with imported symmetric keys
    if base.allow_seal_with_imported_symmetric_key {
        let mut d = base.clone();
        d.allow_seal_with_imported_symmetric_key = false;
        out.push(("forbid imported-key seal".into(), d));
    }
    // (e) introduce or tighten an expiry
    for na in [1_u64, 1_000, 1_000_000] {
        let mut d = base.clone();
        d.not_after = Some(base.not_after.map_or(na, |old| old.min(na)));
        out.push((format!("not_after {na}"), d));
    }
    // (f) drop an authorized provider
    for i in 0..base.providers.len() {
        let mut d = base.clone();
        d.providers.remove(i);
        out.push(("drop provider".into(), d));
    }
    out
}

/// Includes the exact expiry instants (`1`, `1000`, `1_000_000`) used by the `not_after` variants.
const TIMES: [Option<u64>; 8] = [
    None,
    Some(0),
    Some(1),
    Some(999),
    Some(1_000),
    Some(1_000_001),
    Some(1_000_000),
    Some(2_000_000),
];

#[test]
fn restriction_monotonicity_lemma_5_holds_exhaustively_for_the_built_in_profiles() {
    let mut total_requests = 0_u64;
    let mut variants_checked = 0_u32;
    let mut strictly_smaller = 0_u32;
    for base in [default_operational(), strict_operational()] {
        let base_doc = base.document().clone();
        // Precompute the base policy's decisions once.
        let mut base_decisions: Vec<bool> = Vec::new();
        for_each_request(&TIMES, |r| base_decisions.push(allowed(&base, r)));
        for (what, doc) in restricted_variants(&base_doc) {
            // A restriction that validation refuses is not an installable policy; it proves nothing either way.
            let Ok(variant) = Policy::new(doc) else {
                continue;
            };
            let mut i = 0;
            let mut variant_allowed = 0_u64;
            let mut base_allowed = 0_u64;
            total_requests += for_each_request(&TIMES, |r| {
                let (b, v) = (base_decisions[i], allowed(&variant, r));
                i += 1;
                if b {
                    base_allowed += 1;
                }
                if v {
                    variant_allowed += 1;
                }
                assert!(
                    !v || b,
                    "restriction `{what}` authorized a request the base policy denied: {:?} {:?} key={:?} provider={:?} now={:?}",
                    r.algorithm,
                    r.operation,
                    r.key,
                    r.provider.version,
                    r.now
                );
            });
            variants_checked += 1;
            if variant_allowed < base_allowed {
                strictly_smaller += 1;
            }
        }
    }
    assert!(
        variants_checked >= 80,
        "too few restrictions were installable: {variants_checked}"
    );
    assert!(
        total_requests > 1_000_000,
        "request space unexpectedly small: {total_requests}"
    );
    assert!(
        strictly_smaller >= 30,
        "restrictions must actually remove authority (non-vacuity): {strictly_smaller}"
    );
}

#[test]
fn the_monotonicity_check_detects_a_widening_change() {
    // Detection check: widening a policy (allow one more algorithm) must be visible to the same comparison.
    let base = strict_operational();
    let mut doc = base.document().clone();
    let extra = Algorithm::MlKem768; // category 3 < min_category 5: also lower the floor so the rule can bite
    doc.min_category = 3;
    doc.rules.push(Rule {
        effect: Effect::Allow,
        algorithm: extra,
        operations: Operation::ALL
            .iter()
            .copied()
            .filter(|o| o.applies_to(extra.family()))
            .collect(),
    });
    let widened = Policy::new(doc).expect("widened policy validates");
    let mut violations = 0;
    for_each_request(&TIMES, |r| {
        if allowed(&widened, r) && !allowed(&base, r) {
            violations += 1;
        }
    });
    assert!(
        violations > 0,
        "the comparison would not notice a widening policy"
    );
}

#[test]
fn default_deny_lemma_3_no_matching_allow_rule_means_no_grant() {
    for base in [default_operational(), strict_operational()] {
        let rules = base.document().rules.clone();
        for_each_request(&TIMES, |r| {
            let has_allow = rules.iter().any(|x| {
                x.effect == Effect::Allow
                    && x.algorithm == r.algorithm
                    && x.operations.contains(&r.operation)
            });
            if !has_allow {
                assert!(
                    !allowed(&base, r),
                    "granted without an allow rule: {:?} {:?}",
                    r.algorithm,
                    r.operation
                );
            }
        });
    }
}

#[test]
fn grant_soundness_every_allow_names_exactly_the_request_and_satisfies_every_gate() {
    let with_expiry = |p: Policy| {
        let mut d = p.document().clone();
        d.not_after = Some(1_000);
        Policy::new(d).unwrap()
    };
    for base in [
        default_operational(),
        strict_operational(),
        with_expiry(default_operational()),
        with_expiry(strict_operational()),
    ] {
        let doc = base.document().clone();
        let n = for_each_request(&TIMES, |r| {
            if let Decision::Allow(g) = base.evaluate(r) {
                // The grant is bound to the request's triple and to nothing else.
                assert!(g.covers(r.provider.id, r.algorithm, r.operation));
                assert_eq!(g.policy_id(), doc.id);
                assert_eq!(g.policy_version(), doc.version);
                for &alg in &Algorithm::ALL {
                    for &op in &Operation::ALL {
                        if (alg, op) != (r.algorithm, r.operation) {
                            assert!(
                                !g.covers(r.provider.id, alg, op),
                                "grant covers a second operation"
                            );
                        }
                    }
                }
                assert!(
                    !g.covers(ProviderId("unlisted"), r.algorithm, r.operation)
                        || r.provider.id == ProviderId("unlisted")
                );
                // Every gate the grant claims to have passed, re-derived independently from the document.
                assert!(doc.providers.iter().any(|p| {
                    p.id == r.provider.id
                        && p.class == r.provider.class
                        && p.accepted
                            .iter()
                            .any(|range| range.contains(r.provider.version))
                }));
                assert!(
                    r.algorithm
                        .security_category()
                        .is_none_or(|c| c >= doc.min_category)
                );
                assert_eq!(doc.mode, Mode::Operational);
                assert!(r.provider.supports(r.algorithm, r.operation));
                if let Some(k) = r.key {
                    assert_eq!(k.algorithm, r.algorithm);
                    assert!(k.state.permits(r.operation));
                    // The imported-key gate, re-derived from the document: sealing with an imported
                    // AEAD key is granted only when the document allows it.
                    if r.algorithm.family() == Family::Aead
                        && r.operation == Operation::Seal
                        && k.origin == KeyOrigin::Imported
                    {
                        assert!(doc.allow_seal_with_imported_symmetric_key);
                    }
                }
                if let Some(na) = doc.not_after {
                    assert!(r.now.is_some_and(|t| t < na));
                }
            }
        });
        assert!(n > 50_000);
    }
}

#[test]
fn operational_policies_never_authorize_research_providers_or_algorithms() {
    // Lemma 6 (research separation) over the whole space, for both built-in profiles.
    for base in [default_operational(), strict_operational()] {
        for_each_request(&TIMES, |r| {
            if allowed(&base, r) {
                assert_ne!(r.provider.class, ProviderClass::Research);
                assert_ne!(r.provider.id, LIBOQS);
                assert_ne!(
                    nokitty_core::registry::classification(r.algorithm),
                    nokitty_core::registry::Classification::ResearchOnly
                );
            }
        });
    }
}

#[test]
fn evaluation_is_deterministic_lemma_2() {
    let p = default_operational();
    let mut first: Vec<bool> = Vec::new();
    for_each_request(&TIMES, |r| first.push(allowed(&p, r)));
    let mut i = 0;
    for_each_request(&TIMES, |r| {
        assert_eq!(first[i], allowed(&p, r));
        i += 1;
    });
}
