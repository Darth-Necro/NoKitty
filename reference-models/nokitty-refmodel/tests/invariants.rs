//! Executable checks of the security invariants in `SECURITY_INVARIANTS.md`.
//! Test names carry the invariant identifier. The mock providers below return
//! FIXED NON-CRYPTOGRAPHIC placeholder bytes; they exist only to observe
//! whether, and with what grant, the architecture reaches a provider.

#![allow(clippy::many_single_char_names)]

use nokitty_refmodel::aead_limits::InvocationBudget;
use nokitty_refmodel::contract::*;
use nokitty_refmodel::dispatch::{AeadKey, Context, PublicKey};
use nokitty_refmodel::errors::{Error, ErrorKind};
use nokitty_refmodel::ids::{Algorithm, Direction, Operation};
use nokitty_refmodel::key_lifecycle::KeyState;
use nokitty_refmodel::migration::{
    self, Authorization, Kind, Ledger, Migration, MigrationError, Suite,
};
use nokitty_refmodel::policy::*;
use nokitty_refmodel::recovery::{self, Approval, Authority, RecoveryError};
use nokitty_refmodel::registry::{self, Classification};
use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

// ---------------------------------------------------------------- mocks

struct MockKey {
    alg: Algorithm,
    provider: ProviderId,
    kind: KeyKind,
}
impl KeyHandle for MockKey {
    fn algorithm(&self) -> Algorithm {
        self.alg
    }
    fn provider(&self) -> ProviderId {
        self.provider
    }
    fn kind(&self) -> KeyKind {
        self.kind
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct MockProvider {
    ident: ProviderIdentity,
    caps: Vec<(Algorithm, Operation)>,
    calls: AtomicUsize,
    fail: bool,
    verify_result: Result<(), ErrorKind>,
    /// AEAD `open` outcome: `Ok(())` returns a plaintext of the ciphertext's length.
    open_result: Result<(), ErrorKind>,
    /// When set, `seal` and `open` return output one byte short (a provider fault).
    short_output: bool,
}

impl MockProvider {
    fn new(
        id: ProviderId,
        version: Version,
        class: ProviderClass,
        caps: Vec<(Algorithm, Operation)>,
    ) -> Self {
        MockProvider {
            ident: ProviderIdentity {
                id,
                implementation: "mock",
                implementation_version: version,
                contract_version: CONTRACT_VERSION,
                class,
                build_info: String::new(),
            },
            caps,
            calls: AtomicUsize::new(0),
            fail: false,
            verify_result: Ok(()),
            open_result: Ok(()),
            short_output: false,
        }
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
    fn key(&self, alg: Algorithm, kind: KeyKind) -> Box<dyn KeyHandle> {
        Box::new(MockKey {
            alg,
            provider: self.ident.id,
            kind,
        })
    }
}

fn all_caps() -> Vec<(Algorithm, Operation)> {
    let mut v = Vec::new();
    for a in Algorithm::ALL {
        for o in Operation::ALL {
            if o.applies_to(a.family()) {
                v.push((a, o));
            }
        }
    }
    v
}

impl KemOps for MockProvider {
    fn generate(&self, _: &Grant, _: Algorithm) -> Result<KeyPair, Error> {
        unreachable!()
    }
    fn import_encapsulation_key(
        &self,
        _: &Grant,
        _: Algorithm,
        _: &[u8],
    ) -> Result<Box<dyn KeyHandle>, Error> {
        unreachable!()
    }
    fn import_decapsulation_key_seed(
        &self,
        _: &Grant,
        _: Algorithm,
        _: &MlKemSeed,
    ) -> Result<Box<dyn KeyHandle>, Error> {
        unreachable!()
    }
    fn export_encapsulation_key(&self, _: &Grant, _: &dyn KeyHandle) -> Result<Vec<u8>, Error> {
        unreachable!()
    }
    fn export_decapsulation_key_seed(
        &self,
        _: &Grant,
        _: &dyn KeyHandle,
    ) -> Result<MlKemSeed, Error> {
        unreachable!()
    }
    fn encapsulate(&self, g: &Grant, ek: &dyn KeyHandle) -> Result<(Vec<u8>, SharedSecret), Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        check_grant(g, self.ident.id, ek.algorithm(), Operation::Encapsulate)?;
        if self.fail {
            return Err(Error::new(
                ErrorKind::InternalProviderFailure,
                "mock failure",
            ));
        }
        Ok((vec![0u8; 1088], Secret::new([0u8; 32]))) // placeholder, not cryptographic
    }
    fn decapsulate(&self, _: &Grant, _: &dyn KeyHandle, _: &[u8]) -> Result<SharedSecret, Error> {
        unreachable!()
    }
}

impl SignatureOps for MockProvider {
    fn generate(&self, _: &Grant, _: Algorithm) -> Result<KeyPair, Error> {
        unreachable!()
    }
    fn import_verification_key(
        &self,
        _: &Grant,
        _: Algorithm,
        _: &[u8],
    ) -> Result<Box<dyn KeyHandle>, Error> {
        unreachable!()
    }
    fn import_signing_key_seed(
        &self,
        _: &Grant,
        _: Algorithm,
        _: &MlDsaSeed,
    ) -> Result<Box<dyn KeyHandle>, Error> {
        unreachable!()
    }
    fn export_verification_key(&self, _: &Grant, _: &dyn KeyHandle) -> Result<Vec<u8>, Error> {
        unreachable!()
    }
    fn export_signing_key_seed(&self, _: &Grant, _: &dyn KeyHandle) -> Result<MlDsaSeed, Error> {
        unreachable!()
    }
    fn sign(
        &self,
        _: &Grant,
        _: &dyn KeyHandle,
        _: &[u8],
        _: &SignatureContext,
    ) -> Result<Vec<u8>, Error> {
        unreachable!()
    }
    fn verify(
        &self,
        g: &Grant,
        pk: &dyn KeyHandle,
        _: &[u8],
        _: &SignatureContext,
        _: &[u8],
    ) -> Result<(), Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        check_grant(g, self.ident.id, pk.algorithm(), Operation::Verify)?;
        self.verify_result.map_err(|k| Error::new(k, "mock"))
    }
}

impl AeadOps for MockProvider {
    fn generate_key(&self, _: &Grant, _: Algorithm) -> Result<Box<dyn KeyHandle>, Error> {
        unreachable!()
    }
    fn import_key(
        &self,
        _: &Grant,
        _: Algorithm,
        _: &Aes256Key,
    ) -> Result<Box<dyn KeyHandle>, Error> {
        unreachable!()
    }
    fn seal(&self, g: &Grant, key: &dyn KeyHandle, _: &[u8], pt: &[u8]) -> Result<Sealed, Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        check_grant(g, self.ident.id, key.algorithm(), Operation::Seal)?;
        if self.fail {
            return Err(Error::new(
                ErrorKind::InternalProviderFailure,
                "mock failure",
            ));
        }
        let n = pt.len() - usize::from(self.short_output && !pt.is_empty());
        // Placeholder bytes, not cryptographic.
        Ok(Sealed {
            nonce: [0u8; 12],
            ciphertext: vec![0u8; n],
            tag: [0u8; 16],
        })
    }
    fn open(
        &self,
        g: &Grant,
        key: &dyn KeyHandle,
        _: &[u8; 12],
        _: &[u8],
        ct: &[u8],
        _: &[u8; 16],
    ) -> Result<SecretVec, Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        check_grant(g, self.ident.id, key.algorithm(), Operation::Open)?;
        self.open_result
            .map_err(|k| Error::new(k, "mock provider detail that must not leak"))?;
        let n = ct.len() - usize::from(self.short_output && !ct.is_empty());
        Ok(Secret::new(vec![0u8; n]))
    }
}

impl Provider for MockProvider {
    fn identity(&self) -> &ProviderIdentity {
        &self.ident
    }
    fn capabilities(&self) -> &[(Algorithm, Operation)] {
        &self.caps
    }
    fn kem(&self) -> Option<&dyn KemOps> {
        Some(self)
    }
    fn signature(&self) -> Option<&dyn SignatureOps> {
        Some(self)
    }
    fn aead(&self) -> Option<&dyn AeadOps> {
        Some(self)
    }
}

fn openssl_mock() -> Arc<MockProvider> {
    Arc::new(MockProvider::new(
        OPENSSL,
        Version(3, 5, 10),
        ProviderClass::Operational,
        all_caps(),
    ))
}

fn pk(p: &MockProvider, alg: Algorithm) -> PublicKey {
    PublicKey {
        handle: p.key(alg, KeyKind::Public),
        state: KeyState::Active,
        origin: nokitty_refmodel::policy::KeyOrigin::Imported,
    }
}

fn aead_key(p: &MockProvider, origin: KeyOrigin, limit: u64) -> AeadKey {
    AeadKey {
        handle: p.key(Algorithm::Aes256Gcm, KeyKind::Symmetric),
        state: KeyState::Active,
        origin,
        budget: InvocationBudget::with_limit(limit),
    }
}

fn sealed(ct_len: usize) -> Sealed {
    Sealed {
        nonce: [0u8; 12],
        ciphertext: vec![0u8; ct_len],
        tag: [0u8; 16],
    }
}

fn desc(p: &MockProvider) -> ProviderDescriptor {
    ProviderDescriptor {
        id: p.ident.id,
        version: p.ident.implementation_version,
        class: p.ident.class,
        capabilities: p.caps.clone(),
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
    let p = openssl_mock();
    let d = desc(&p);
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
fn nk_inv_002_unauthorized_request_never_reaches_provider() {
    let p = openssl_mock();
    let ctx = Context::new(default_operational(), vec![p.clone()]).unwrap();
    // ML-KEM-512 is ApprovedRestricted, not in default policy.
    let e = ctx.encapsulate(&pk(&p, Algorithm::MlKem512)).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PolicyDenied);
    assert_eq!(p.calls(), 0);
    // ML-KEM-768 is allowed and reaches the provider exactly once.
    assert!(ctx.encapsulate(&pk(&p, Algorithm::MlKem768)).is_ok());
    assert_eq!(p.calls(), 1);
}

#[test]
fn nk_inv_002_provider_rejects_mismatched_grant() {
    let p = openssl_mock();
    let d = desc(&p);
    let pol = default_operational();
    let Decision::Allow(g) = pol.evaluate(&req(
        Algorithm::MlKem768,
        Operation::Encapsulate,
        &d,
        KeyState::Active,
    )) else {
        panic!()
    };
    // Grant for ML-KEM-768 presented with an ML-KEM-1024 key.
    let k = p.key(Algorithm::MlKem1024, KeyKind::Public);
    let e = KemOps::encapsulate(p.as_ref(), &g, k.as_ref()).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PolicyDenied);
}

#[test]
fn nk_inv_003_provider_failure_is_not_retried_elsewhere() {
    let mut a = MockProvider::new(
        OPENSSL,
        Version(3, 5, 10),
        ProviderClass::Operational,
        all_caps(),
    );
    a.fail = true;
    let a = Arc::new(a);
    let b = Arc::new(MockProvider::new(
        ProviderId("other"),
        Version(1, 0, 0),
        ProviderClass::Operational,
        all_caps(),
    ));
    let ctx = Context::new(default_operational(), vec![b.clone(), a.clone()]).unwrap();
    let e = ctx.encapsulate(&pk(&a, Algorithm::MlKem768)).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InternalProviderFailure);
    assert_eq!(a.calls(), 1);
    assert_eq!(b.calls(), 0, "second provider must never be tried");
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
fn nk_inv_006_invalid_signature_never_succeeds() {
    for k in [
        ErrorKind::InvalidSignature,
        ErrorKind::InternalProviderFailure,
        ErrorKind::MalformedEncoding,
        ErrorKind::Internal,
    ] {
        let mut m = MockProvider::new(
            OPENSSL,
            Version(3, 5, 10),
            ProviderClass::Operational,
            all_caps(),
        );
        m.verify_result = Err(k);
        let m = Arc::new(m);
        let ctx = Context::new(default_operational(), vec![m.clone()]).unwrap();
        let sig = vec![0u8; 3309];
        let r = ctx.verify(
            Algorithm::MlDsa65,
            &pk(&m, Algorithm::MlDsa65),
            b"m",
            &SignatureContext::new(b"c").unwrap(),
            &sig,
        );
        assert_eq!(r.unwrap_err().kind(), ErrorKind::InvalidSignature, "{k:?}");
    }
}

#[test]
fn nk_inv_006_wrong_length_signature_rejected_before_provider() {
    let p = openssl_mock();
    let ctx = Context::new(default_operational(), vec![p.clone()]).unwrap();
    for len in [0, 3308, 3310, 4627] {
        let r = ctx.verify(
            Algorithm::MlDsa65,
            &pk(&p, Algorithm::MlDsa65),
            b"m",
            &SignatureContext::new(b"c").unwrap(),
            &vec![0; len],
        );
        assert_eq!(r.unwrap_err().kind(), ErrorKind::InvalidSignature);
    }
    assert_eq!(p.calls(), 0);
}

#[test]
fn nk_inv_009_verifier_expected_algorithm_overrides_key_metadata() {
    // Attacker supplies an ML-DSA-44 key where the protocol expects ML-DSA-87.
    let p = openssl_mock();
    let ctx = Context::new(default_operational(), vec![p.clone()]).unwrap();
    let r = ctx.verify(
        Algorithm::MlDsa87,
        &pk(&p, Algorithm::MlDsa44),
        b"m",
        &SignatureContext::new(b"c").unwrap(),
        &[0; 2420],
    );
    assert_eq!(r.unwrap_err().kind(), ErrorKind::KeyUsageViolation);
    assert_eq!(p.calls(), 0);
}

#[test]
fn nk_inv_007_secret_debug_is_redacted() {
    let s = Secret::new([0x7au8; 32]); // b'z' = 122
    let dbg = format!("{s:?}");
    assert_eq!(dbg, "Secret([REDACTED])");
    assert!(!dbg.contains("122") && !dbg.contains('z'));
}

#[test]
fn nk_inv_008_key_algorithm_binding() {
    let p = openssl_mock();
    let d = desc(&p);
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
fn nk_inv_013_and_014_lifecycle_gates_in_policy() {
    let p = openssl_mock();
    let d = desc(&p);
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
    let p = openssl_mock();
    let d = desc(&p);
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
    let p = openssl_mock();
    let d = desc(&p);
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
    let p = openssl_mock();
    let d = desc(&p);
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
fn nk_pol_imported_symmetric_key_cannot_seal_by_default() {
    let p = openssl_mock();
    let d = desc(&p);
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
fn nk_arch_004_evaluation_is_deterministic() {
    let p = openssl_mock();
    let d = desc(&p);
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

// ---------------------------------------------------------------- AEAD facade (NK-INV-005)

#[test]
fn nk_inv_005_every_open_failure_is_uniform_and_releases_nothing() {
    let mut reference: Option<String> = None;
    for kind in [
        ErrorKind::AuthenticationFailed,
        ErrorKind::InternalProviderFailure,
        ErrorKind::InvalidInputLength,
        ErrorKind::RandomnessFailure,
        ErrorKind::Internal,
    ] {
        let mut m = MockProvider::new(
            OPENSSL,
            Version(3, 5, 10),
            ProviderClass::Operational,
            all_caps(),
        );
        m.open_result = Err(kind);
        let m = Arc::new(m);
        let ctx = Context::new(default_operational(), vec![m.clone()]).unwrap();
        let key = aead_key(&m, KeyOrigin::Generated, 10);
        // The only way to obtain plaintext is the Ok variant; it is absent here.
        let e = ctx.open(&key, &sealed(32), b"aad").unwrap_err();
        assert_eq!(e.kind(), ErrorKind::AuthenticationFailed, "{kind:?}");
        assert_eq!(m.calls(), 1, "exactly one provider call");
        let text = e.to_string();
        assert!(
            !text.contains("mock provider detail"),
            "provider detail leaked"
        );
        // Same kind and same text whatever the provider-side cause.
        match &reference {
            None => reference = Some(text),
            Some(r) => assert_eq!(&text, r),
        }
    }
}

#[test]
fn nk_inv_005_wrong_length_plaintext_from_provider_is_never_released() {
    let mut m = MockProvider::new(
        OPENSSL,
        Version(3, 5, 10),
        ProviderClass::Operational,
        all_caps(),
    );
    m.short_output = true;
    let m = Arc::new(m);
    let ctx = Context::new(default_operational(), vec![m.clone()]).unwrap();
    let key = aead_key(&m, KeyOrigin::Generated, 10);
    let e = ctx.open(&key, &sealed(32), b"").unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InternalProviderFailure);
    let e = ctx.seal(&key, b"", &[1u8; 32]).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InternalProviderFailure);
}

#[test]
fn nk_inv_005_successful_open_returns_exactly_the_ciphertext_length() {
    let p = openssl_mock();
    let ctx = Context::new(default_operational(), vec![p.clone()]).unwrap();
    let key = aead_key(&p, KeyOrigin::Imported, 10);
    // Open with an imported key is permitted (only Seal is gated).
    let pt = ctx.open(&key, &sealed(0), b"").unwrap();
    assert!(pt.expose_secret().is_empty());
    let pt = ctx.open(&key, &sealed(100), b"aad").unwrap();
    assert_eq!(pt.expose_secret().len(), 100);
}

#[test]
fn nk_inv_011_aead_size_and_key_checks_precede_the_provider() {
    use nokitty_refmodel::aead_limits::{NOKITTY_AAD_MAX, NOKITTY_ONE_SHOT_MAX};
    let p = openssl_mock();
    let ctx = Context::new(default_operational(), vec![p.clone()]).unwrap();
    let key = aead_key(&p, KeyOrigin::Generated, 10);
    let big_aad = vec![0u8; usize::try_from(NOKITTY_AAD_MAX).unwrap() + 1];
    let e = ctx.open(&key, &sealed(1), &big_aad).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ResourceLimitExceeded);
    let e = ctx
        .open(
            &key,
            &sealed(usize::try_from(NOKITTY_ONE_SHOT_MAX).unwrap() + 1),
            b"",
        )
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ResourceLimitExceeded);
    let e = ctx.seal(&key, &big_aad, b"x").unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ResourceLimitExceeded);
    // A non-AES key handle is refused before the provider.
    let wrong = AeadKey {
        handle: p.key(Algorithm::MlKem768, KeyKind::Symmetric),
        state: KeyState::Active,
        origin: KeyOrigin::Generated,
        budget: InvocationBudget::new(),
    };
    assert_eq!(
        ctx.open(&wrong, &sealed(1), b"").unwrap_err().kind(),
        ErrorKind::KeyUsageViolation
    );
    assert_eq!(p.calls(), 0, "no check above may reach the provider");
}

#[test]
fn aead_budget_is_reserved_before_the_call_and_never_returned() {
    let mut m = MockProvider::new(
        OPENSSL,
        Version(3, 5, 10),
        ProviderClass::Operational,
        all_caps(),
    );
    m.fail = true;
    let m = Arc::new(m);
    let ctx = Context::new(default_operational(), vec![m.clone()]).unwrap();
    let key = aead_key(&m, KeyOrigin::Generated, 2);
    // Two failed provider calls still consume the budget.
    for _ in 0..2 {
        assert_eq!(
            ctx.seal(&key, b"", b"x").unwrap_err().kind(),
            ErrorKind::InternalProviderFailure
        );
    }
    assert_eq!(m.calls(), 2);
    assert_eq!(
        ctx.seal(&key, b"", b"x").unwrap_err().kind(),
        ErrorKind::KeyInvocationLimitReached
    );
    assert_eq!(m.calls(), 2, "an exhausted key never reaches the provider");
    // Open does not consume the budget.
    let ok = openssl_mock();
    let ctx = Context::new(default_operational(), vec![ok.clone()]).unwrap();
    let key = aead_key(&ok, KeyOrigin::Generated, 1);
    for _ in 0..5 {
        ctx.open(&key, &sealed(4), b"").unwrap();
    }
    ctx.seal(&key, b"", b"x").unwrap();
    assert_eq!(
        ctx.seal(&key, b"", b"x").unwrap_err().kind(),
        ErrorKind::KeyInvocationLimitReached
    );
}

#[test]
fn aead_policy_denial_consumes_no_budget_and_reaches_no_provider() {
    let p = openssl_mock();
    let ctx = Context::new(default_operational(), vec![p.clone()]).unwrap();
    let imported = aead_key(&p, KeyOrigin::Imported, 1);
    for _ in 0..3 {
        let e = ctx.seal(&imported, b"", b"x").unwrap_err();
        assert_eq!(
            e.kind(),
            ErrorKind::from(DenyReason::ImportedSymmetricKeySealForbidden)
        );
    }
    assert_eq!(p.calls(), 0);
    // The single budget unit is still available to an authorized operation.
    let generated = AeadKey {
        origin: KeyOrigin::Generated,
        ..imported
    };
    ctx.seal(&generated, b"", b"x").unwrap();
    assert_eq!(p.calls(), 1);
}
