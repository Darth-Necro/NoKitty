//! Tests added to kill mutants that `cargo mutants -p nokitty` (cargo-mutants 27.1.0, files
//! `context.rs`, `ops.rs`, `keys.rs`) reported as missed on 2026-12-09, with the native OpenSSL tests
//! included. Listed in `docs/development/TESTING.md` ("Mutation testing").

use super::{MockProvider, aead_key, ctx_for, openssl_mock, sctx, sealed, sk, vk};
use crate::{Context, Digest, ErrorKind, MAX_SIGNATURE_MESSAGE, MAX_XOF_OUTPUT};
use nokitty_core::ids::Algorithm;
use nokitty_core::policy::{KeyOrigin, default_operational};
use std::sync::Arc;

#[test]
fn facade_limits_are_the_documented_values() {
    // RESOURCE_LIMITS.md §2: ML-DSA one-shot message 64 MiB, SHAKE output 64 KiB.
    assert_eq!(MAX_SIGNATURE_MESSAGE, 67_108_864);
    assert_eq!(MAX_XOF_OUTPUT, 65_536);
}

#[test]
fn messages_of_exactly_the_limit_are_signed_and_verified() {
    let p = Arc::new(openssl_mock());
    let c = ctx_for(&p);
    let msg = vec![0u8; MAX_SIGNATURE_MESSAGE];
    let alg = Algorithm::MlDsa65;
    let sig = c.signature().sign(&sk(&p, alg), &msg, &sctx()).unwrap();
    c.signature()
        .verify(alg, &vk(&p, alg), &msg, &sctx(), &sig)
        .unwrap();
}

#[test]
fn a_provider_handle_that_disagrees_with_the_request_is_a_provider_fault() {
    for skew in 1..=3 {
        let mut m = openssl_mock();
        m.skew = skew;
        let p = Arc::new(m);
        let c = ctx_for(&p);
        assert_eq!(
            c.kem().generate(Algorithm::MlKem768).unwrap_err().kind(),
            ErrorKind::InternalProviderFailure,
            "skew {skew}"
        );
    }
}

#[test]
fn a_policy_denial_from_the_provider_is_reported_as_such() {
    // The provider's own grant check (NK-INV-002) is not turned into a cryptographic failure.
    let mut m = openssl_mock();
    m.verify_result = Err(ErrorKind::PolicyDenied);
    m.open_result = Err(ErrorKind::PolicyDenied);
    m.fail = true;
    m.fail_kind = ErrorKind::PolicyDenied;
    let p = Arc::new(m);
    let c = ctx_for(&p);
    let alg = Algorithm::MlDsa65;
    assert_eq!(
        c.signature()
            .verify(alg, &vk(&p, alg), b"m", &sctx(), &[0; 3309])
            .unwrap_err()
            .kind(),
        ErrorKind::PolicyDenied
    );
    let key = aead_key(&p, KeyOrigin::Generated, 10);
    assert_eq!(
        c.aead().open(&key, &sealed(4), b"").unwrap_err().kind(),
        ErrorKind::PolicyDenied
    );
    assert_eq!(
        c.aead().seal(&key, b"", b"m").unwrap_err().kind(),
        ErrorKind::PolicyDenied
    );
}

#[test]
fn policy_expiry_compares_against_the_wall_clock() {
    let mut d = default_operational().document().clone();
    d.not_after = Some(2);
    let c = Context::builder()
        .policy(crate::Policy::new(d).unwrap())
        .provider(Arc::new(openssl_mock()))
        .build()
        .unwrap();
    assert_eq!(
        c.digest().hash(Algorithm::Sha256, b"x").unwrap_err().kind(),
        ErrorKind::PolicyExpired
    );
}

#[test]
fn capabilities_are_those_of_the_bound_provider() {
    let m = MockProvider::new(
        nokitty_core::policy::OPENSSL,
        nokitty_core::policy::Version(3, 5, 10),
        nokitty_core::policy::ProviderClass::Operational,
    );
    let caps = m.caps.clone();
    let c = ctx_for(&Arc::new(m));
    assert!(!caps.is_empty());
    assert_eq!(c.capabilities(), caps);
}

#[test]
fn debug_output_names_the_type_and_its_non_secret_fields() {
    let c = ctx_for(&Arc::new(openssl_mock()));
    let d = format!("{c:?}");
    assert!(
        d.contains("Context") && d.contains("nokitty-default") && d.contains("openssl"),
        "{d}"
    );
    let d = format!("{:?}", Context::builder());
    assert!(d.starts_with("ContextBuilder"), "{d}");
    let d = format!("{:?}", c.digest().hasher(Algorithm::Sha256).unwrap());
    assert!(d.contains("Hasher") && d.contains("Sha256"), "{d}");
}

#[test]
fn natural_digest_lengths() {
    // FIPS 180-4, FIPS 202.
    assert_eq!(Digest::output_len(Algorithm::Sha256), Some(32));
    assert_eq!(Digest::output_len(Algorithm::Sha3_256), Some(32));
    assert_eq!(Digest::output_len(Algorithm::Sha384), Some(48));
    assert_eq!(Digest::output_len(Algorithm::Sha512), Some(64));
    assert_eq!(Digest::output_len(Algorithm::Sha3_512), Some(64));
    assert_eq!(Digest::output_len(Algorithm::Shake128), None);
}
