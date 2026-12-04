//! Core-level security invariants ported from the reference model (`reference-models/nokitty-refmodel/tests/invariants.rs`).
//! Dispatch-level invariants live in the `nokitty` crate; migration and recovery invariants stay in the reference model.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::items_after_statements
)]

use nokitty_core::errors::ErrorKind;
use nokitty_core::ids::{Algorithm, Direction, Operation};
use nokitty_core::key_lifecycle::KeyState;
use nokitty_core::policy::*;
use nokitty_core::provider::*;
use nokitty_core::registry::{self, Classification};

fn all_caps() -> Vec<(Algorithm, Operation)> {
    let mut capabilities = Vec::new();
    for a in Algorithm::ALL {
        for o in Operation::ALL {
            if o.applies_to(a.family()) {
                capabilities.push((a, o));
            }
        }
    }
    capabilities
}

fn openssl_desc() -> ProviderDescriptor {
    ProviderDescriptor {
        id: OPENSSL,
        version: Version(3, 5, 10),
        class: ProviderClass::Operational,
        capabilities: all_caps(),
    }
}

fn req(alg: Algorithm, op: Operation, d: &ProviderDescriptor, state: KeyState) -> Request<'_> {
    let needs_key = !matches!(
        op,
        Operation::GenerateKey
            | Operation::ImportPublicKey
            | Operation::ImportPrivateKey
            | Operation::Digest
    );
    Request {
        algorithm: alg,
        operation: op,
        provider: d,
        key: needs_key.then_some(KeyContext {
            algorithm: alg,
            state,
            origin: KeyOrigin::Generated,
        }),
        now: None,
    }
}

fn op_doc(rules: Vec<Rule>) -> PolicyDocument {
    PolicyDocument {
        id: "t".into(),
        version: 1,
        mode: Mode::Operational,
        min_category: 1,
        providers: vec![ProviderRequirement {
            id: OPENSSL,
            class: ProviderClass::Operational,
            accepted: OPENSSL_ACCEPTED,
        }],
        rules,
        allow_seal_with_imported_symmetric_key: false,
        not_after: None,
    }
}

fn allow(a: Algorithm, ops: &[Operation]) -> Rule {
    Rule {
        effect: Effect::Allow,
        algorithm: a,
        operations: ops.to_vec(),
    }
}

// ---------------------------------------------------------------- invariants

#[test]
fn nk_inv_001_unknown_identifiers_never_resolve() {
    for s in [
        "ml-kem-769",
        "kyber-768",
        "ML-DSA-65",
        "aes-128-gcm",
        "sha-1",
        "rsa-2048",
        "md5",
    ] {
        assert_eq!(Algorithm::from_canonical_id(s), None);
    }
}

#[test]
fn nk_inv_002_capability_is_not_authorization_exhaustive() {
    // Provider claims everything. Default policy must still deny every
    // algorithm outside the default set, for every applicable operation.
    let d = openssl_desc();
    let pol = default_operational();
    for a in Algorithm::ALL {
        let e = registry::entry(a).unwrap();
        for op in Operation::ALL
            .into_iter()
            .filter(|o| o.applies_to(a.family()))
        {
            let dec = pol.evaluate(&req(a, op, &d, KeyState::Active));
            let allowed = matches!(dec, Decision::Allow(_));
            if allowed {
                assert!(
                    e.in_default_policy,
                    "{a:?}/{op:?} allowed but not in default set"
                );
                assert!(
                    a.security_category().is_none_or(|c| c >= 3),
                    "{a:?} below category 3"
                );
            }
            if !e.in_default_policy {
                assert!(!allowed, "{a:?}/{op:?} must be denied by default");
            }
        }
    }
}

#[test]
fn nk_inv_003_incapable_bound_provider_is_an_error_not_a_fallback() {
    let caps: Vec<_> = all_caps()
        .into_iter()
        .filter(|(a, _)| *a != Algorithm::MlKem1024)
        .collect();
    let d = ProviderDescriptor {
        id: OPENSSL,
        version: Version(3, 5, 0),
        class: ProviderClass::Operational,
        capabilities: caps,
    };
    let dec = default_operational().evaluate(&req(
        Algorithm::MlKem1024,
        Operation::Encapsulate,
        &d,
        KeyState::Active,
    ));
    assert_eq!(dec, Decision::Deny(DenyReason::ProviderLacksCapability));
    assert_eq!(
        ErrorKind::from(DenyReason::ProviderLacksCapability),
        ErrorKind::UnsupportedAlgorithm
    );
}

#[test]
fn nk_inv_004_research_cannot_enter_operational() {
    // Rule-level.
    assert_eq!(
        Policy::new(op_doc(vec![allow(
            Algorithm::X25519MlKem768,
            &[Operation::Encapsulate]
        )])),
        Err(PolicyError::ResearchAlgorithmInOperationalPolicy(
            Algorithm::X25519MlKem768
        ))
    );
    // Provider-level.
    let mut doc = op_doc(vec![]);
    doc.providers.push(ProviderRequirement {
        id: LIBOQS,
        class: ProviderClass::Research,
        accepted: OPENSSL_ACCEPTED,
    });
    assert_eq!(
        Policy::new(doc),
        Err(PolicyError::ProviderClassModeMismatch(LIBOQS))
    );
    // Evaluation-level: a research-class provider masquerading under an
    // operational id is refused by class check.
    let d = ProviderDescriptor {
        id: OPENSSL,
        version: Version(3, 5, 1),
        class: ProviderClass::Research,
        capabilities: all_caps(),
    };
    assert_eq!(
        default_operational().evaluate(&req(
            Algorithm::MlKem768,
            Operation::Encapsulate,
            &d,
            KeyState::Active
        )),
        Decision::Deny(DenyReason::ProviderClassMismatch)
    );
}

#[test]
fn nk_inv_007_secret_debug_is_redacted() {
    let s = Secret::new([0x7au8; 32]); // b'z' = 122
    let dbg = format!("{s:?}");
    assert_eq!(dbg, "Secret([REDACTED])");
    assert!(!dbg.contains("122") && !dbg.contains('z'));
}

#[test]
fn nk_inv_013_and_014_lifecycle_gates_in_policy() {
    let d = openssl_desc();
    let pol = default_operational();
    for s in [
        KeyState::Revoked,
        KeyState::Compromised,
        KeyState::Retired,
        KeyState::Destroyed,
        KeyState::Generated,
    ] {
        for (a, op) in [
            (Algorithm::MlDsa65, Operation::Sign),
            (Algorithm::MlKem768, Operation::Encapsulate),
        ] {
            assert_eq!(
                pol.evaluate(&req(a, op, &d, s)),
                Decision::Deny(DenyReason::KeyStateForbids(s)),
                "{s:?} {op:?}"
            );
        }
    }
    // Compromised signing keys cannot verify either (forgeries possible).
    assert_eq!(
        pol.evaluate(&req(
            Algorithm::MlDsa65,
            Operation::Verify,
            &d,
            KeyState::Compromised
        )),
        Decision::Deny(DenyReason::KeyStateForbids(KeyState::Compromised))
    );
}

#[test]
fn nk_inv_016_policy_store_is_monotonic_and_mode_preserving() {
    let mut store = PolicyStore::new(
        Policy::new(op_doc(vec![allow(Algorithm::Sha256, &[Operation::Digest])])).unwrap(),
    );
    let same = Policy::new(op_doc(vec![])).unwrap();
    assert!(matches!(
        store.install(same),
        Err(InstallError::NonMonotonicVersion { .. })
    ));
    let mut d = op_doc(vec![]);
    d.version = 2;
    d.mode = Mode::Research;
    d.providers = vec![ProviderRequirement {
        id: LIBOQS,
        class: ProviderClass::Research,
        accepted: OPENSSL_ACCEPTED,
    }];
    assert_eq!(
        store.install(Policy::new(d).unwrap()),
        Err(InstallError::ModeChange)
    );
    let mut d = op_doc(vec![]);
    d.version = 2;
    d.id = "other".into();
    assert_eq!(
        store.install(Policy::new(d).unwrap()),
        Err(InstallError::LineageMismatch)
    );
    let mut d = op_doc(vec![]);
    d.version = 2;
    assert!(store.install(Policy::new(d).unwrap()).is_ok());
}

#[test]
fn nk_inv_017_provider_identity_version_and_authorization_are_distinct() {
    let pol = default_operational();
    let mk = |id, v, class| ProviderDescriptor {
        id,
        version: v,
        class,
        capabilities: all_caps(),
    };
    let cases = [
        (
            mk(
                ProviderId("rogue"),
                Version(3, 5, 10),
                ProviderClass::Operational,
            ),
            DenyReason::ProviderNotAuthorized,
        ),
        (
            mk(OPENSSL, Version(3, 0, 13), ProviderClass::Operational),
            DenyReason::ProviderVersionRejected,
        ),
        (
            mk(OPENSSL, Version(3, 6, 5), ProviderClass::Operational),
            DenyReason::ProviderVersionRejected,
        ),
        (
            mk(OPENSSL, Version(4, 2, 0), ProviderClass::Operational),
            DenyReason::ProviderVersionRejected,
        ),
    ];
    for (d, want) in cases {
        assert_eq!(
            pol.evaluate(&req(
                Algorithm::Sha256,
                Operation::Digest,
                &d,
                KeyState::Active
            )),
            Decision::Deny(want),
            "{:?}",
            d.version
        );
    }
    for v in [
        Version(3, 5, 0),
        Version(3, 5, 10),
        Version(4, 0, 4),
        Version(4, 1, 1),
    ] {
        let d = mk(OPENSSL, v, ProviderClass::Operational);
        assert!(
            matches!(
                pol.evaluate(&req(
                    Algorithm::Sha256,
                    Operation::Digest,
                    &d,
                    KeyState::Active
                )),
                Decision::Allow(_)
            ),
            "{v:?}"
        );
    }
}

#[test]
fn nk_inv_018_every_denial_maps_to_a_nonzero_failure() {
    use DenyReason::*;
    let all = [
        TimeRequired,
        PolicyExpired,
        OperationNotApplicable,
        AlgorithmNotExecutable(Classification::Disabled),
        ResearchOnlyAlgorithm,
        LegacyAlgorithmProducing,
        ProviderNotAuthorized,
        ProviderClassMismatch,
        ProviderVersionRejected,
        ProviderLacksCapability,
        BelowMinimumCategory,
        ExplicitDeny,
        NoApplicableRule,
        KeyAlgorithmMismatch,
        KeyStateForbids(KeyState::Revoked),
        KeyPresenceMismatch,
        ImportedSymmetricKeySealForbidden,
    ];
    for d in all {
        assert_ne!(ErrorKind::from(d).exit_code(), 0, "{d:?}");
    }
}

#[test]
fn nk_pol_validation_rejects_ambiguity() {
    use Operation::*;
    let conflict = vec![
        allow(Algorithm::MlKem768, &[Encapsulate]),
        Rule {
            effect: Effect::Deny,
            algorithm: Algorithm::MlKem768,
            operations: vec![Encapsulate],
        },
    ];
    assert_eq!(
        Policy::new(op_doc(conflict)),
        Err(PolicyError::ConflictingRules(
            Algorithm::MlKem768,
            Encapsulate
        ))
    );
    let dup = vec![
        allow(Algorithm::MlKem768, &[Encapsulate]),
        allow(Algorithm::MlKem768, &[Encapsulate]),
    ];
    assert_eq!(
        Policy::new(op_doc(dup)),
        Err(PolicyError::DuplicateRule(Algorithm::MlKem768, Encapsulate))
    );
    assert_eq!(
        Policy::new(op_doc(vec![allow(Algorithm::MlKem768, &[Sign])])),
        Err(PolicyError::InapplicableOperation(
            Algorithm::MlKem768,
            Sign
        ))
    );
    assert_eq!(
        Policy::new(op_doc(vec![allow(Algorithm::SlhDsaSha2_128s, &[Sign])])),
        Err(PolicyError::AllowsNonExecutable(Algorithm::SlhDsaSha2_128s))
    );
    assert_eq!(
        Policy::new(op_doc(vec![allow(Algorithm::Ed25519, &[Sign])])),
        Err(PolicyError::ProducingOperationForLegacy(
            Algorithm::Ed25519,
            Sign
        ))
    );
    assert!(Policy::new(op_doc(vec![allow(Algorithm::Ed25519, &[Verify])])).is_ok());
    assert_eq!(
        Policy::new(op_doc(vec![Rule {
            effect: Effect::Allow,
            algorithm: Algorithm::MlKem768,
            operations: vec![]
        }])),
        Err(PolicyError::EmptyRule(Algorithm::MlKem768))
    );
}

#[test]
fn nk_pol_restricted_requires_explicit_rule_and_deny_overrides() {
    use Operation::*;
    let d = openssl_desc();
    let pol = Policy::new(op_doc(vec![allow(Algorithm::MlKem512, &[Encapsulate])])).unwrap();
    assert!(matches!(
        pol.evaluate(&req(Algorithm::MlKem512, Encapsulate, &d, KeyState::Active)),
        Decision::Allow(_)
    ));
    assert_eq!(
        pol.evaluate(&req(Algorithm::MlKem512, Decapsulate, &d, KeyState::Active)),
        Decision::Deny(DenyReason::NoApplicableRule)
    );
    // min_category gate
    let mut doc = op_doc(vec![allow(Algorithm::MlKem512, &[Encapsulate])]);
    doc.min_category = 3;
    let pol = Policy::new(doc).unwrap();
    assert_eq!(
        pol.evaluate(&req(Algorithm::MlKem512, Encapsulate, &d, KeyState::Active)),
        Decision::Deny(DenyReason::BelowMinimumCategory)
    );
    // explicit deny
    let pol = Policy::new(op_doc(vec![
        allow(Algorithm::MlKem768, &[Encapsulate]),
        Rule {
            effect: Effect::Deny,
            algorithm: Algorithm::MlKem768,
            operations: vec![Decapsulate],
        },
    ]))
    .unwrap();
    assert_eq!(
        pol.evaluate(&req(Algorithm::MlKem768, Decapsulate, &d, KeyState::Active)),
        Decision::Deny(DenyReason::ExplicitDeny)
    );
}

#[test]
fn nk_pol_legacy_is_consume_only_even_if_policy_is_hand_built() {
    let d = openssl_desc();
    let pol = Policy::new(op_doc(vec![allow(
        Algorithm::Ed25519,
        &[Operation::Verify],
    )]))
    .unwrap();
    assert!(matches!(
        pol.evaluate(&req(
            Algorithm::Ed25519,
            Operation::Verify,
            &d,
            KeyState::Active
        )),
        Decision::Allow(_)
    ));
    for op in Operation::ALL.into_iter().filter(|o| {
        o.applies_to(Algorithm::Ed25519.family()) && o.direction() != Direction::Consuming
    }) {
        assert_eq!(
            pol.evaluate(&req(Algorithm::Ed25519, op, &d, KeyState::Active)),
            Decision::Deny(DenyReason::LegacyAlgorithmProducing),
            "{op:?}"
        );
    }
}

#[test]
fn nk_pol_time_is_an_explicit_input() {
    let d = openssl_desc();
    let mut doc = op_doc(vec![allow(Algorithm::Sha256, &[Operation::Digest])]);
    doc.not_after = Some(1000);
    let pol = Policy::new(doc).unwrap();
    let mut r = req(Algorithm::Sha256, Operation::Digest, &d, KeyState::Active);
    assert_eq!(pol.evaluate(&r), Decision::Deny(DenyReason::TimeRequired));
    r.now = Some(999);
    assert!(matches!(pol.evaluate(&r), Decision::Allow(_)));
    r.now = Some(1000);
    assert_eq!(pol.evaluate(&r), Decision::Deny(DenyReason::PolicyExpired));
}

#[test]
fn nk_arch_004_evaluation_is_deterministic() {
    let d = openssl_desc();
    let pol = default_operational();
    for a in Algorithm::ALL {
        for op in Operation::ALL {
            for s in KeyState::ALL {
                let r = req(a, op, &d, s);
                assert_eq!(pol.evaluate(&r), pol.evaluate(&r));
            }
        }
    }
}

#[test]
fn nk_inv_002_classification_table_snapshot() {
    // Any change to v0.1 classifications must update this snapshot AND the
    // registry version (ALGORITHM_REGISTRY.md §6 change control).
    assert_eq!(registry::REGISTRY_VERSION, "nokitty-registry-v0.1.0");
    let approved: Vec<_> = registry::V0_1
        .iter()
        .filter(|e| e.classification == Classification::Approved)
        .map(|e| e.algorithm.canonical_id())
        .collect();
    assert_eq!(
        approved,
        [
            "ml-kem-768",
            "ml-kem-1024",
            "ml-dsa-65",
            "ml-dsa-87",
            "aes-256-gcm",
            "sha-256",
            "sha-384",
            "sha-512",
            "sha3-256",
            "sha3-512",
            "hkdf-sha-256",
            "hkdf-sha-384",
            "hkdf-sha-512"
        ]
    );
}
