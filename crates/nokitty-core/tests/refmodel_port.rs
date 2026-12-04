//! Reference-model invariants ported to the operational `nokitty-core` (S9). Each test below exercises the
//! production modules (`policy`, `migration`, `recovery`, `provider`) with the assertions of the reference
//! model's test of the same name; there is no mock provider: policy decisions, the provider-side grant
//! check (`check_grant`, which every provider calls first) and the migration and recovery state machines
//! are the real code.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use nokitty_core::errors::ErrorKind;
use nokitty_core::ids::{Algorithm, Operation};
use nokitty_core::key_lifecycle::KeyState;
use nokitty_core::migration::{
    self, Authorization, Kind, Ledger, Migration, MigrationError, Suite,
};
use nokitty_core::policy::*;
use nokitty_core::provider::{SignatureContext, check_grant};
use nokitty_core::recovery::{self, Approval, Authority, RecoveryError};

/// The OpenSSL provider as the policy sees it: identity, a supported version, and every capability.
fn desc() -> ProviderDescriptor {
    ProviderDescriptor {
        id: OPENSSL,
        version: Version(3, 5, 10),
        class: ProviderClass::Operational,
        capabilities: Operation::ALL
            .iter()
            .flat_map(|&o| {
                nokitty_core::registry::V0_1
                    .iter()
                    .filter(move |e| o.applies_to(e.algorithm.family()))
                    .map(move |e| (e.algorithm, o))
            })
            .collect(),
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

#[test]
fn nk_inv_002_provider_rejects_mismatched_grant() {
    let d = desc();
    let Decision::Allow(g) = default_operational().evaluate(&req(
        Algorithm::MlKem768,
        Operation::Encapsulate,
        &d,
        KeyState::Active,
    )) else {
        panic!("default policy must allow ML-KEM-768 encapsulation")
    };
    // The provider-side check every provider runs first (`PROVIDER_CONTRACT.md` §3).
    assert!(check_grant(&g, OPENSSL, Algorithm::MlKem768, Operation::Encapsulate).is_ok());
    // A grant for ML-KEM-768 presented for ML-KEM-1024, another operation, or another provider.
    for (p, a, o) in [
        (OPENSSL, Algorithm::MlKem1024, Operation::Encapsulate),
        (OPENSSL, Algorithm::MlKem768, Operation::Decapsulate),
        (LIBOQS, Algorithm::MlKem768, Operation::Encapsulate),
    ] {
        assert_eq!(
            check_grant(&g, p, a, o).unwrap_err().kind(),
            ErrorKind::PolicyDenied,
            "{p:?} {a:?} {o:?}"
        );
    }
}

#[test]
fn nk_inv_008_key_algorithm_binding() {
    let d = desc();
    let mut r = req(
        Algorithm::MlKem768,
        Operation::Encapsulate,
        &d,
        KeyState::Active,
    );
    r.key = Some(KeyContext {
        algorithm: Algorithm::MlKem1024,
        state: KeyState::Active,
        origin: KeyOrigin::Generated,
    });
    assert_eq!(
        default_operational().evaluate(&r),
        Decision::Deny(DenyReason::KeyAlgorithmMismatch)
    );
}

#[test]
fn nk_inv_008_signature_context_bounds() {
    assert!(SignatureContext::new(b"").is_err());
    assert!(SignatureContext::new(&[0u8; 256]).is_err());
    assert!(SignatureContext::new(&[0u8; 255]).is_ok());
    assert!(
        SignatureContext::empty_for_interoperability()
            .as_bytes()
            .is_empty()
    );
}

#[test]
fn nk_pol_imported_symmetric_key_cannot_seal_by_default() {
    let d = desc();
    let pol = default_operational();
    let mut r = req(Algorithm::Aes256Gcm, Operation::Seal, &d, KeyState::Active);
    r.key = Some(KeyContext {
        algorithm: Algorithm::Aes256Gcm,
        state: KeyState::Active,
        origin: KeyOrigin::Imported,
    });
    assert_eq!(
        pol.evaluate(&r),
        Decision::Deny(DenyReason::ImportedSymmetricKeySealForbidden)
    );
    r.operation = Operation::Open;
    assert!(matches!(pol.evaluate(&r), Decision::Allow(_)));
}

#[test]
fn nk_inv_014_compromised_mechanism_not_reactivated_by_rollback() {
    let from = Suite {
        kem: Some(Algorithm::MlKem768),
        signature: Some(Algorithm::MlDsa65),
        aead: Some(Algorithm::Aes256Gcm),
    };
    let to = Suite {
        kem: Some(Algorithm::MlKem1024),
        signature: Some(Algorithm::MlDsa87),
        aead: Some(Algorithm::Aes256Gcm),
    };
    let mut ledger = Ledger {
        last_sequence: 0,
        authorities: vec![7],
        compromised: vec![],
    };
    let mut m = Migration::propose(1, Kind::AlgorithmReplacement, from, to, 3);
    m.assess().unwrap();
    m.validate(&ledger).unwrap();
    m.authorize(
        &mut ledger,
        &Authorization {
            migration_id: 1,
            sequence: 1,
            from,
            to,
            authority: 7,
            downgrade_exception: false,
        },
    )
    .unwrap();
    m.establish_keys().unwrap();
    m.prepare().unwrap();
    m.execute_item(0).unwrap();
    // ML-KEM-768 declared compromised mid-migration: rollback forbidden.
    ledger.compromised.push(Algorithm::MlKem768);
    assert_eq!(m.rollback(&ledger), Err(MigrationError::RollbackForbidden));
    // Failure then resume keeps going forward.
    m.fail().unwrap();
    assert_eq!(m.rollback(&ledger), Err(MigrationError::RollbackForbidden));
    m.resume().unwrap();
    m.execute_item(0).unwrap(); // idempotent
    m.execute_item(1).unwrap();
    assert_eq!(m.verify(), Err(MigrationError::Incomplete));
    m.execute_item(2).unwrap();
    m.verify().unwrap();
    m.retire_previous().unwrap();
    assert_eq!(
        m.rollback(&ledger).unwrap_err(),
        MigrationError::WrongPhase(migration::Phase::PreviousRetired)
    );
    m.complete().unwrap();
}

#[test]
fn nk_inv_014_partially_executed_migration_cannot_be_aborted() {
    let s1 = Suite {
        kem: Some(Algorithm::MlKem768),
        signature: None,
        aead: None,
    };
    let s2 = Suite {
        kem: Some(Algorithm::MlKem1024),
        signature: None,
        aead: None,
    };
    let mut ledger = Ledger {
        last_sequence: 0,
        authorities: vec![1],
        compromised: vec![],
    };
    let mut m = Migration::propose(9, Kind::AlgorithmReplacement, s1, s2, 2);
    m.assess().unwrap();
    m.validate(&ledger).unwrap();
    let a = Authorization {
        migration_id: 9,
        sequence: 1,
        from: s1,
        to: s2,
        authority: 1,
        downgrade_exception: false,
    };
    m.authorize(&mut ledger, &a).unwrap();
    m.establish_keys().unwrap();
    m.prepare().unwrap();
    m.execute_item(0).unwrap();
    m.fail().unwrap();
    // Partially migrated: abandoning it would leave mixed state.
    assert_eq!(
        m.abort(),
        Err(MigrationError::WrongPhase(migration::Phase::Failed))
    );
    // It must be resumed (or rolled back) instead.
    m.resume().unwrap();
    assert_eq!(m.phase(), migration::Phase::Executing);
    m.execute_item(1).unwrap();
    m.verify().unwrap();

    // A migration that failed before changing anything may be aborted.
    let mut m2 = Migration::propose(10, Kind::AlgorithmReplacement, s1, s2, 1);
    m2.assess().unwrap();
    m2.fail().unwrap();
    m2.abort().unwrap();
    assert_eq!(m2.phase(), migration::Phase::Aborted);
}

#[test]
fn nk_inv_015_migration_downgrade_requires_explicit_exception_and_is_never_to_ineligible() {
    let strong = Suite {
        kem: Some(Algorithm::MlKem1024),
        signature: None,
        aead: None,
    };
    let weak = Suite {
        kem: Some(Algorithm::MlKem768),
        signature: None,
        aead: None,
    };
    let mut ledger = Ledger {
        last_sequence: 0,
        authorities: vec![1],
        compromised: vec![],
    };
    let mut m = Migration::propose(9, Kind::AlgorithmReplacement, strong, weak, 1);
    m.assess().unwrap();
    m.validate(&ledger).unwrap(); // recorded as needing an exception
    let a = Authorization {
        migration_id: 9,
        sequence: 1,
        from: strong,
        to: weak,
        authority: 1,
        downgrade_exception: false,
    };
    assert!(matches!(
        m.authorize(&mut ledger, &a),
        Err(MigrationError::Downgrade(_))
    ));
    let a = Authorization {
        downgrade_exception: true,
        sequence: 2,
        ..a
    };
    m.authorize(&mut ledger, &a).unwrap();

    // Never to research / legacy / disabled targets, exception or not.
    for bad in [Algorithm::X25519MlKem768, Algorithm::MlKem512] {
        let to = Suite {
            kem: Some(bad),
            signature: None,
            aead: None,
        };
        let r = migration::check_not_weaker(&weak, &to);
        if bad == Algorithm::X25519MlKem768 {
            assert_eq!(r, Err(migration::DowngradeError::WrongFamily(bad)));
        } else {
            assert!(r.is_err());
        }
    }
    let to = Suite {
        kem: None,
        signature: Some(Algorithm::Ed25519),
        aead: None,
    };
    assert_eq!(
        migration::check_not_weaker(
            &Suite {
                kem: None,
                signature: Some(Algorithm::MlDsa65),
                aead: None
            },
            &to
        ),
        Err(migration::DowngradeError::IneligibleTarget(
            Algorithm::Ed25519
        ))
    );
    let mut m = Migration::propose(
        10,
        Kind::AlgorithmReplacement,
        weak,
        Suite {
            kem: None,
            signature: None,
            aead: None,
        },
        0,
    );
    m.assess().unwrap();
    assert!(matches!(
        m.validate(&ledger),
        Err(MigrationError::Downgrade(
            migration::DowngradeError::SlotDropped(_)
        ))
    ));
}

#[test]
fn nk_inv_015_replayed_authorization_rejected() {
    let s1 = Suite {
        kem: Some(Algorithm::MlKem768),
        signature: None,
        aead: None,
    };
    let s2 = Suite {
        kem: Some(Algorithm::MlKem1024),
        signature: None,
        aead: None,
    };
    let mut ledger = Ledger {
        last_sequence: 5,
        authorities: vec![1],
        compromised: vec![],
    };
    let mut m = Migration::propose(3, Kind::AlgorithmReplacement, s1, s2, 0);
    m.assess().unwrap();
    m.validate(&ledger).unwrap();
    let a = Authorization {
        migration_id: 3,
        sequence: 5,
        from: s1,
        to: s2,
        authority: 1,
        downgrade_exception: false,
    };
    assert_eq!(m.authorize(&mut ledger, &a), Err(MigrationError::Replay));
    let a = Authorization {
        migration_id: 4,
        sequence: 6,
        ..a
    };
    assert_eq!(
        m.authorize(&mut ledger, &a),
        Err(MigrationError::AuthorizationMismatch)
    );
    let a = Authorization {
        migration_id: 3,
        authority: 2,
        ..a
    };
    assert_eq!(
        m.authorize(&mut ledger, &a),
        Err(MigrationError::UnknownAuthority)
    );
    let a = Authorization { authority: 1, ..a };
    m.authorize(&mut ledger, &a).unwrap();
    assert_eq!(ledger.last_sequence, 6);
}

#[test]
fn nk_inv_012_recovery_requires_independent_quorum() {
    let auths = vec![
        Authority {
            id: 1,
            key: 101,
            registered_by: None,
        },
        Authority {
            id: 2,
            key: 102,
            registered_by: None,
        },
        Authority {
            id: 3,
            key: 103,
            registered_by: Some(900),
        }, // registered by anchor 900
    ];
    let cfg = recovery::Config::new(auths.clone(), 2).unwrap();
    let req = recovery::Request {
        id: 77,
        compromised: vec![900],
        new_anchor: 901,
    };
    let ap = |a| Approval {
        authority: a,
        request_id: 77,
    };
    // Authority 3 derives standing from compromised 900: does not count.
    assert_eq!(
        cfg.authorize(&req, &[ap(1), ap(3)]),
        Err(RecoveryError::InsufficientApprovals {
            valid: 1,
            threshold: 2
        })
    );
    // Duplicate approvals count once; approvals for other requests ignored.
    assert_eq!(
        cfg.authorize(
            &req,
            &[
                ap(1),
                ap(1),
                Approval {
                    authority: 2,
                    request_id: 78
                }
            ]
        ),
        Err(RecoveryError::InsufficientApprovals {
            valid: 1,
            threshold: 2
        })
    );
    assert_eq!(cfg.authorize(&req, &[ap(1), ap(2)]), Ok(()));
    // Replacement may not be compromised nor reuse a recovery key.
    assert_eq!(
        cfg.authorize(
            &recovery::Request {
                new_anchor: 900,
                ..req.clone()
            },
            &[ap(1), ap(2)]
        ),
        Err(RecoveryError::CompromisedReplacement)
    );
    assert_eq!(
        cfg.authorize(
            &recovery::Request {
                new_anchor: 101,
                ..req.clone()
            },
            &[ap(1), ap(2)]
        ),
        Err(RecoveryError::ReplacementIsRecoveryKey)
    );
    // If too many authorities are compromised, NoKitty reports Unrecoverable.
    let req2 = recovery::Request {
        id: 77,
        compromised: vec![900, 101],
        new_anchor: 901,
    };
    assert_eq!(
        cfg.authorize(&req2, &[ap(1), ap(2), ap(3)]),
        Err(RecoveryError::Unrecoverable)
    );
    // Configuration rules.
    assert_eq!(
        recovery::Config::new(auths.clone(), 1).unwrap_err(),
        RecoveryError::ThresholdTooLow
    );
    assert_eq!(
        recovery::Config::new(auths, 4).unwrap_err(),
        RecoveryError::ThresholdUnreachable
    );
    assert!(
        !recovery::is_edge(recovery::Phase::Detected, recovery::Phase::Authorized),
        "containment must precede authorization"
    );
}
