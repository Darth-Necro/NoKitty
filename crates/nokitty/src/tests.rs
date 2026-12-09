//! Enforcement-path tests with a mock provider (`PUBLIC_API.md` §3; ported from the reference model's
//! `dispatch` tests and adapted to the typed-key facade). The mock returns FIXED NON-CRYPTOGRAPHIC placeholder
//! bytes; it exists only to observe whether, and with what grant, the facade reaches a provider.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use crate::keys::{AeadKey, DecapsulationKey, EncapsulationKey, SigningKey, VerifyingKey};
use crate::{Context, ErrorKind, Operation};
use nokitty_core::aead_limits::{InvocationBudget, NOKITTY_AAD_MAX, NOKITTY_ONE_SHOT_MAX};
use nokitty_core::errors::Error;
use nokitty_core::ids::Algorithm;
use nokitty_core::kdf_info::InfoFields;
use nokitty_core::policy::{
    DenyReason, Grant, KeyOrigin, LIBOQS, OPENSSL, ProviderClass, ProviderId, Version,
    default_operational,
};
use nokitty_core::provider::{
    AeadOps, Aes256Key, CONTRACT_VERSION, ContractVersion, DigestOps, Hasher, KdfOps, KemOps,
    KeyHandle, KeyKind, KeyPair, MlDsaSeed, MlKemSeed, Provider, ProviderIdentity, Sealed, Secret,
    SecretVec, SharedSecret, SignatureContext, SignatureOps, check_grant,
};
use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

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
    /// The kind a failing mock reports (`fail = true`).
    fail_kind: ErrorKind,
    verify_result: Result<(), ErrorKind>,
    open_result: Result<(), ErrorKind>,
    short_output: bool,
    /// Returned key handles disagree with the request: 1 provider, 2 algorithm, 3 kind.
    skew: u8,
}

impl MockProvider {
    fn new(id: ProviderId, version: Version, class: ProviderClass) -> Self {
        let mut caps = Vec::new();
        for a in Algorithm::ALL {
            for o in Operation::ALL {
                if o.applies_to(a.family()) {
                    caps.push((a, o));
                }
            }
        }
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
            fail_kind: ErrorKind::InternalProviderFailure,
            verify_result: Ok(()),
            open_result: Ok(()),
            short_output: false,
            skew: 0,
        }
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
    fn key(&self, alg: Algorithm, kind: KeyKind) -> Box<dyn KeyHandle> {
        Box::new(MockKey {
            alg: if self.skew == 2 {
                Algorithm::MlKem1024
            } else {
                alg
            },
            provider: if self.skew == 1 {
                ProviderId("other")
            } else {
                self.ident.id
            },
            kind: match (self.skew, kind) {
                (3, KeyKind::Public) => KeyKind::Private,
                (3, _) => KeyKind::Public,
                _ => kind,
            },
        })
    }
    fn hit(&self) {
        self.calls.fetch_add(1, Ordering::SeqCst);
    }
    fn failure(&self) -> Result<(), Error> {
        if self.fail {
            Err(Error::new(self.fail_kind, "mock failure"))
        } else {
            Ok(())
        }
    }
}

impl KemOps for MockProvider {
    fn generate(&self, g: &Grant, alg: Algorithm) -> Result<KeyPair, Error> {
        self.hit();
        check_grant(g, self.ident.id, alg, Operation::GenerateKey)?;
        Ok(KeyPair {
            public: self.key(alg, KeyKind::Public),
            private: self.key(alg, KeyKind::Private),
        })
    }
    fn import_encapsulation_key(
        &self,
        g: &Grant,
        alg: Algorithm,
        _: &[u8],
    ) -> Result<Box<dyn KeyHandle>, Error> {
        self.hit();
        check_grant(g, self.ident.id, alg, Operation::ImportPublicKey)?;
        Ok(self.key(alg, KeyKind::Public))
    }
    fn import_decapsulation_key_seed(
        &self,
        g: &Grant,
        alg: Algorithm,
        _: &MlKemSeed,
    ) -> Result<Box<dyn KeyHandle>, Error> {
        self.hit();
        check_grant(g, self.ident.id, alg, Operation::ImportPrivateKey)?;
        Ok(self.key(alg, KeyKind::Private))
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
        self.hit();
        check_grant(g, self.ident.id, ek.algorithm(), Operation::Encapsulate)?;
        self.failure()?;
        let ct_len = nokitty_core::sizes::mlkem_sizes(ek.algorithm()).map_or(0, |s| s.2);
        Ok((vec![0u8; ct_len], Secret::new([0u8; 32])))
    }
    fn decapsulate(&self, g: &Grant, dk: &dyn KeyHandle, _: &[u8]) -> Result<SharedSecret, Error> {
        self.hit();
        check_grant(g, self.ident.id, dk.algorithm(), Operation::Decapsulate)?;
        Ok(Secret::new([0u8; 32]))
    }
}

impl SignatureOps for MockProvider {
    fn generate(&self, _: &Grant, _: Algorithm) -> Result<KeyPair, Error> {
        unreachable!()
    }
    fn import_verification_key(
        &self,
        g: &Grant,
        alg: Algorithm,
        _: &[u8],
    ) -> Result<Box<dyn KeyHandle>, Error> {
        self.hit();
        check_grant(g, self.ident.id, alg, Operation::ImportPublicKey)?;
        Ok(self.key(alg, KeyKind::Public))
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
        g: &Grant,
        sk: &dyn KeyHandle,
        _: &[u8],
        _: &SignatureContext,
    ) -> Result<Vec<u8>, Error> {
        self.hit();
        check_grant(g, self.ident.id, sk.algorithm(), Operation::Sign)?;
        let n = nokitty_core::sizes::signature_len(sk.algorithm()).unwrap_or(0);
        Ok(vec![0u8; n - usize::from(self.short_output)])
    }
    fn verify(
        &self,
        g: &Grant,
        pk: &dyn KeyHandle,
        _: &[u8],
        _: &SignatureContext,
        _: &[u8],
    ) -> Result<(), Error> {
        self.hit();
        check_grant(g, self.ident.id, pk.algorithm(), Operation::Verify)?;
        self.verify_result.map_err(|k| Error::new(k, "mock"))
    }
}

impl AeadOps for MockProvider {
    fn generate_key(&self, g: &Grant, alg: Algorithm) -> Result<Box<dyn KeyHandle>, Error> {
        self.hit();
        check_grant(g, self.ident.id, alg, Operation::GenerateKey)?;
        Ok(self.key(alg, KeyKind::Symmetric))
    }
    fn import_key(
        &self,
        g: &Grant,
        alg: Algorithm,
        _: &Aes256Key,
    ) -> Result<Box<dyn KeyHandle>, Error> {
        self.hit();
        check_grant(g, self.ident.id, alg, Operation::ImportPrivateKey)?;
        Ok(self.key(alg, KeyKind::Symmetric))
    }
    fn seal(&self, g: &Grant, key: &dyn KeyHandle, _: &[u8], pt: &[u8]) -> Result<Sealed, Error> {
        self.hit();
        check_grant(g, self.ident.id, key.algorithm(), Operation::Seal)?;
        self.failure()?;
        let n = pt.len() - usize::from(self.short_output && !pt.is_empty());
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
        self.hit();
        check_grant(g, self.ident.id, key.algorithm(), Operation::Open)?;
        self.open_result
            .map_err(|k| Error::new(k, "mock provider detail that must not leak"))?;
        let n = ct.len() - usize::from(self.short_output && !ct.is_empty());
        Ok(Secret::new(vec![0u8; n]))
    }
}

impl KdfOps for MockProvider {
    fn hkdf(
        &self,
        g: &Grant,
        alg: Algorithm,
        _: &[u8],
        _: &[u8],
        _: &[u8],
        out_len: usize,
    ) -> Result<SecretVec, Error> {
        self.hit();
        check_grant(g, self.ident.id, alg, Operation::Derive)?;
        Ok(Secret::new(vec![0u8; out_len]))
    }
}

/// Placeholder hasher: absorbs nothing and squeezes zero bytes of the requested length.
struct ZeroHasher;
impl Hasher for ZeroHasher {
    fn update(&mut self, _: &[u8]) -> Result<(), Error> {
        Ok(())
    }
    fn finish(self: Box<Self>, out_len: usize) -> Result<Vec<u8>, Error> {
        Ok(vec![0u8; out_len])
    }
}

impl DigestOps for MockProvider {
    fn hasher(&self, g: &Grant, alg: Algorithm) -> Result<Box<dyn Hasher>, Error> {
        self.hit();
        check_grant(g, self.ident.id, alg, Operation::Digest)?;
        Ok(Box::new(ZeroHasher))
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
    fn kdf(&self) -> Option<&dyn KdfOps> {
        Some(self)
    }
    fn digest(&self) -> Option<&dyn DigestOps> {
        Some(self)
    }
}

fn openssl_mock() -> MockProvider {
    MockProvider::new(OPENSSL, Version(3, 5, 10), ProviderClass::Operational)
}

fn ctx_for(p: &Arc<MockProvider>) -> Context {
    Context::builder()
        .policy(default_operational())
        .provider(p.clone())
        .build()
        .unwrap()
}

fn vk(p: &MockProvider, alg: Algorithm) -> VerifyingKey {
    VerifyingKey::new(p.key(alg, KeyKind::Public), KeyOrigin::Imported)
}
fn ek(p: &MockProvider, alg: Algorithm) -> EncapsulationKey {
    EncapsulationKey::new(p.key(alg, KeyKind::Public), KeyOrigin::Imported)
}
fn dk(p: &MockProvider, alg: Algorithm) -> DecapsulationKey {
    DecapsulationKey::new(p.key(alg, KeyKind::Private), KeyOrigin::Imported)
}
fn sk(p: &MockProvider, alg: Algorithm) -> SigningKey {
    SigningKey::new(p.key(alg, KeyKind::Private), KeyOrigin::Imported)
}
fn aead_key(p: &MockProvider, origin: KeyOrigin, limit: u64) -> AeadKey {
    AeadKey::new(
        p.key(Algorithm::Aes256Gcm, KeyKind::Symmetric),
        origin,
        InvocationBudget::with_limit(limit),
    )
}
fn sealed(ct_len: usize) -> Sealed {
    Sealed {
        nonce: [0u8; 12],
        ciphertext: vec![0u8; ct_len],
        tag: [0u8; 16],
    }
}
fn sctx() -> SignatureContext {
    SignatureContext::new(b"c").unwrap()
}

// ----------------------------------------------------------------------------------------- builder

#[test]
fn builder_requires_a_policy_a_matching_contract_and_a_bound_provider() {
    let p = Arc::new(openssl_mock());
    assert_eq!(
        Context::builder()
            .provider(p.clone())
            .build()
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidPolicy
    );
    let mut old = openssl_mock();
    old.ident.contract_version = ContractVersion {
        major: CONTRACT_VERSION.major + 1,
        minor: 0,
    };
    assert_eq!(
        Context::builder()
            .policy(default_operational())
            .provider(Arc::new(old))
            .build()
            .unwrap_err()
            .kind(),
        ErrorKind::ProviderInitialization
    );
    // A loaded provider the policy does not list is never bound.
    let other = Arc::new(MockProvider::new(
        ProviderId("other"),
        Version(1, 0, 0),
        ProviderClass::Operational,
    ));
    assert_eq!(
        Context::builder()
            .policy(default_operational())
            .provider(other)
            .build()
            .unwrap_err()
            .kind(),
        ErrorKind::ProviderUnavailable
    );
    assert!(
        Context::builder()
            .policy(default_operational())
            .build()
            .is_err()
    );
}

#[test]
fn research_provider_cannot_be_bound_by_the_operational_policy() {
    let r = Arc::new(MockProvider::new(
        LIBOQS,
        Version(0, 16, 0),
        ProviderClass::Research,
    ));
    assert_eq!(
        Context::builder()
            .policy(default_operational())
            .provider(r)
            .build()
            .unwrap_err()
            .kind(),
        ErrorKind::ProviderUnavailable
    );
}

// --------------------------------------------------------------------------- authorization / binding

#[test]
fn nk_inv_002_unauthorized_request_never_reaches_provider() {
    let p = Arc::new(openssl_mock());
    let ctx = ctx_for(&p);
    // ML-KEM-512 is ApprovedRestricted, not in the default policy.
    let e = ctx
        .kem()
        .encapsulate(&ek(&p, Algorithm::MlKem512))
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PolicyDenied);
    assert_eq!(p.calls(), 0);
    assert!(ctx.kem().encapsulate(&ek(&p, Algorithm::MlKem768)).is_ok());
    assert_eq!(p.calls(), 1);
}

#[test]
fn nk_inv_002_denied_generate_and_import_never_reach_provider() {
    let p = Arc::new(openssl_mock());
    let ctx = ctx_for(&p);
    assert_eq!(
        ctx.kem().generate(Algorithm::MlKem512).unwrap_err().kind(),
        ErrorKind::PolicyDenied
    );
    assert_eq!(ctx.aead().generate_key().map(|_| ()).err(), None); // AES-256-GCM is allowed
    let before = p.calls();
    let spki =
        nokitty_core::key_formats::encode_spki(Algorithm::MlDsa44, &vec![0u8; 1312]).unwrap();
    assert_eq!(
        ctx.signature()
            .import_verifying_key(&spki)
            .unwrap_err()
            .kind(),
        ErrorKind::PolicyDenied
    );
    assert_eq!(p.calls(), before);
}

#[test]
fn nk_inv_003_provider_failure_is_not_retried_elsewhere() {
    let mut a = openssl_mock();
    a.fail = true;
    let a = Arc::new(a);
    let b = Arc::new(MockProvider::new(
        ProviderId("other"),
        Version(1, 0, 0),
        ProviderClass::Operational,
    ));
    let ctx = Context::builder()
        .policy(default_operational())
        .provider(b.clone())
        .provider(a.clone())
        .build()
        .unwrap();
    let e = ctx
        .kem()
        .encapsulate(&ek(&a, Algorithm::MlKem768))
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InternalProviderFailure);
    assert_eq!(a.calls(), 1);
    assert_eq!(b.calls(), 0, "second provider must never be tried");
}

#[test]
fn foreign_key_handle_is_a_provider_mismatch_and_never_reaches_the_provider() {
    let p = Arc::new(openssl_mock());
    let foreign = MockProvider::new(
        ProviderId("other"),
        Version(1, 0, 0),
        ProviderClass::Operational,
    );
    let ctx = ctx_for(&p);
    assert_eq!(
        ctx.kem()
            .encapsulate(&ek(&foreign, Algorithm::MlKem768))
            .unwrap_err()
            .kind(),
        ErrorKind::ProviderMismatch
    );
    assert_eq!(
        ctx.signature()
            .sign(&sk(&foreign, Algorithm::MlDsa65), b"m", &sctx())
            .unwrap_err()
            .kind(),
        ErrorKind::ProviderMismatch
    );
    assert_eq!(
        ctx.kem()
            .decapsulate(&dk(&foreign, Algorithm::MlKem768), &[0u8; 1088])
            .unwrap_err()
            .kind(),
        ErrorKind::ProviderMismatch
    );
    assert_eq!(p.calls(), 0);
}

// --------------------------------------------------------------------------------------- signatures

#[test]
fn nk_inv_006_invalid_signature_never_succeeds() {
    for k in [
        ErrorKind::InvalidSignature,
        ErrorKind::InternalProviderFailure,
        ErrorKind::MalformedEncoding,
        ErrorKind::Internal,
    ] {
        let mut m = openssl_mock();
        m.verify_result = Err(k);
        let m = Arc::new(m);
        let ctx = ctx_for(&m);
        let r = ctx.signature().verify(
            Algorithm::MlDsa65,
            &vk(&m, Algorithm::MlDsa65),
            b"m",
            &sctx(),
            &vec![0u8; 3309],
        );
        assert_eq!(r.unwrap_err().kind(), ErrorKind::InvalidSignature, "{k:?}");
    }
}

#[test]
fn nk_inv_006_wrong_length_signature_rejected_before_provider() {
    let p = Arc::new(openssl_mock());
    let ctx = ctx_for(&p);
    for len in [0, 3308, 3310, 4627] {
        let r = ctx.signature().verify(
            Algorithm::MlDsa65,
            &vk(&p, Algorithm::MlDsa65),
            b"m",
            &sctx(),
            &vec![0; len],
        );
        assert_eq!(r.unwrap_err().kind(), ErrorKind::InvalidSignature);
    }
    assert_eq!(p.calls(), 0);
}

#[test]
fn nk_inv_009_verifier_expected_algorithm_overrides_key_metadata() {
    let p = Arc::new(openssl_mock());
    let ctx = ctx_for(&p);
    let r = ctx.signature().verify(
        Algorithm::MlDsa87,
        &vk(&p, Algorithm::MlDsa44),
        b"m",
        &sctx(),
        &[0; 2420],
    );
    assert_eq!(r.unwrap_err().kind(), ErrorKind::KeyUsageViolation);
    assert_eq!(p.calls(), 0);
}

#[test]
fn sign_checks_signature_length_and_message_limit() {
    let mut m = openssl_mock();
    m.short_output = true;
    let m = Arc::new(m);
    let ctx = ctx_for(&m);
    assert_eq!(
        ctx.signature()
            .sign(&sk(&m, Algorithm::MlDsa65), b"m", &sctx())
            .unwrap_err()
            .kind(),
        ErrorKind::InternalProviderFailure
    );
    let p = Arc::new(openssl_mock());
    let ctx = ctx_for(&p);
    let big = vec![0u8; crate::MAX_SIGNATURE_MESSAGE + 1];
    assert_eq!(
        ctx.signature()
            .sign(&sk(&p, Algorithm::MlDsa65), &big, &sctx())
            .unwrap_err()
            .kind(),
        ErrorKind::ResourceLimitExceeded
    );
    assert_eq!(
        ctx.signature()
            .verify(
                Algorithm::MlDsa65,
                &vk(&p, Algorithm::MlDsa65),
                &big,
                &sctx(),
                &vec![0u8; 3309]
            )
            .unwrap_err()
            .kind(),
        ErrorKind::ResourceLimitExceeded
    );
    assert_eq!(p.calls(), 0);
    assert_eq!(
        ctx.signature()
            .sign(&sk(&p, Algorithm::MlDsa65), b"m", &sctx())
            .unwrap()
            .len(),
        3309
    );
}

// ------------------------------------------------------------------------------------------- KEM

#[test]
fn decapsulate_checks_ciphertext_length_before_the_provider() {
    let p = Arc::new(openssl_mock());
    let ctx = ctx_for(&p);
    let key = dk(&p, Algorithm::MlKem768);
    for len in [0, 1087, 1089, 1568] {
        assert_eq!(
            ctx.kem()
                .decapsulate(&key, &vec![0u8; len])
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInputLength
        );
    }
    assert_eq!(p.calls(), 0);
    assert!(ctx.kem().decapsulate(&key, &[0u8; 1088]).is_ok());
    assert_eq!(p.calls(), 1);
}

#[test]
fn encapsulate_rejects_a_wrong_length_ciphertext_from_the_provider() {
    // The mock sizes the ciphertext from the key's algorithm, so a handle that lies about it cannot be built;
    // use a provider whose encapsulate result is one byte short instead.
    struct Short(MockProvider);
    impl KemOps for Short {
        fn generate(&self, g: &Grant, a: Algorithm) -> Result<KeyPair, Error> {
            KemOps::generate(&self.0, g, a)
        }
        fn import_encapsulation_key(
            &self,
            g: &Grant,
            a: Algorithm,
            b: &[u8],
        ) -> Result<Box<dyn KeyHandle>, Error> {
            self.0.import_encapsulation_key(g, a, b)
        }
        fn import_decapsulation_key_seed(
            &self,
            g: &Grant,
            a: Algorithm,
            s: &MlKemSeed,
        ) -> Result<Box<dyn KeyHandle>, Error> {
            self.0.import_decapsulation_key_seed(g, a, s)
        }
        fn export_encapsulation_key(&self, g: &Grant, k: &dyn KeyHandle) -> Result<Vec<u8>, Error> {
            self.0.export_encapsulation_key(g, k)
        }
        fn export_decapsulation_key_seed(
            &self,
            g: &Grant,
            k: &dyn KeyHandle,
        ) -> Result<MlKemSeed, Error> {
            self.0.export_decapsulation_key_seed(g, k)
        }
        fn encapsulate(
            &self,
            g: &Grant,
            k: &dyn KeyHandle,
        ) -> Result<(Vec<u8>, SharedSecret), Error> {
            let (mut ct, ss) = self.0.encapsulate(g, k)?;
            ct.pop();
            Ok((ct, ss))
        }
        fn decapsulate(
            &self,
            g: &Grant,
            k: &dyn KeyHandle,
            c: &[u8],
        ) -> Result<SharedSecret, Error> {
            self.0.decapsulate(g, k, c)
        }
    }
    impl Provider for Short {
        fn identity(&self) -> &ProviderIdentity {
            self.0.identity()
        }
        fn capabilities(&self) -> &[(Algorithm, Operation)] {
            self.0.capabilities()
        }
        fn kem(&self) -> Option<&dyn KemOps> {
            Some(self)
        }
    }
    let inner = openssl_mock();
    let key = ek(&inner, Algorithm::MlKem768);
    let ctx = Context::builder()
        .policy(default_operational())
        .provider(Arc::new(Short(inner)))
        .build()
        .unwrap();
    assert_eq!(
        ctx.kem().encapsulate(&key).unwrap_err().kind(),
        ErrorKind::InternalProviderFailure
    );
}

// ------------------------------------------------------------------------------------------- AEAD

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
        let mut m = openssl_mock();
        m.open_result = Err(kind);
        let m = Arc::new(m);
        let ctx = ctx_for(&m);
        let key = aead_key(&m, KeyOrigin::Generated, 10);
        let e = ctx.aead().open(&key, &sealed(32), b"aad").unwrap_err();
        assert_eq!(e.kind(), ErrorKind::AuthenticationFailed, "{kind:?}");
        assert_eq!(m.calls(), 1, "exactly one provider call");
        let text = e.to_string();
        assert!(
            !text.contains("mock provider detail"),
            "provider detail leaked"
        );
        match &reference {
            None => reference = Some(text),
            Some(r) => assert_eq!(&text, r),
        }
    }
}

#[test]
fn nk_inv_005_wrong_length_plaintext_from_provider_is_never_released() {
    let mut m = openssl_mock();
    m.short_output = true;
    let m = Arc::new(m);
    let ctx = ctx_for(&m);
    let key = aead_key(&m, KeyOrigin::Generated, 10);
    assert_eq!(
        ctx.aead().open(&key, &sealed(32), b"").unwrap_err().kind(),
        ErrorKind::InternalProviderFailure
    );
    assert_eq!(
        ctx.aead().seal(&key, b"", &[1u8; 32]).unwrap_err().kind(),
        ErrorKind::InternalProviderFailure
    );
}

#[test]
fn nk_inv_005_successful_open_returns_exactly_the_ciphertext_length() {
    let p = Arc::new(openssl_mock());
    let ctx = ctx_for(&p);
    let key = aead_key(&p, KeyOrigin::Imported, 10);
    // Open with an imported key is permitted (only Seal is gated).
    assert!(
        ctx.aead()
            .open(&key, &sealed(0), b"")
            .unwrap()
            .expose_secret()
            .is_empty()
    );
    assert_eq!(
        ctx.aead()
            .open(&key, &sealed(100), b"aad")
            .unwrap()
            .expose_secret()
            .len(),
        100
    );
}

#[test]
fn nk_inv_011_aead_size_and_key_checks_precede_the_provider() {
    let p = Arc::new(openssl_mock());
    let ctx = ctx_for(&p);
    let key = aead_key(&p, KeyOrigin::Generated, 10);
    let big_aad = vec![0u8; usize::try_from(NOKITTY_AAD_MAX).unwrap() + 1];
    assert_eq!(
        ctx.aead()
            .open(&key, &sealed(1), &big_aad)
            .unwrap_err()
            .kind(),
        ErrorKind::ResourceLimitExceeded
    );
    assert_eq!(
        ctx.aead()
            .open(
                &key,
                &sealed(usize::try_from(NOKITTY_ONE_SHOT_MAX).unwrap() + 1),
                b""
            )
            .unwrap_err()
            .kind(),
        ErrorKind::ResourceLimitExceeded
    );
    assert_eq!(
        ctx.aead().seal(&key, &big_aad, b"x").unwrap_err().kind(),
        ErrorKind::ResourceLimitExceeded
    );
    let wrong = AeadKey::new(
        p.key(Algorithm::MlKem768, KeyKind::Symmetric),
        KeyOrigin::Generated,
        InvocationBudget::new(),
    );
    assert_eq!(
        ctx.aead().open(&wrong, &sealed(1), b"").unwrap_err().kind(),
        ErrorKind::KeyUsageViolation
    );
    assert_eq!(p.calls(), 0, "no check above may reach the provider");
}

#[test]
fn aead_budget_is_reserved_before_the_call_and_never_returned() {
    let mut m = openssl_mock();
    m.fail = true;
    let m = Arc::new(m);
    let ctx = ctx_for(&m);
    let key = aead_key(&m, KeyOrigin::Generated, 2);
    for _ in 0..2 {
        assert_eq!(
            ctx.aead().seal(&key, b"", b"x").unwrap_err().kind(),
            ErrorKind::InternalProviderFailure
        );
    }
    assert_eq!(m.calls(), 2);
    assert_eq!(
        ctx.aead().seal(&key, b"", b"x").unwrap_err().kind(),
        ErrorKind::KeyInvocationLimitReached
    );
    assert_eq!(m.calls(), 2, "an exhausted key never reaches the provider");
    let ok = Arc::new(openssl_mock());
    let ctx = ctx_for(&ok);
    let key = aead_key(&ok, KeyOrigin::Generated, 1);
    for _ in 0..5 {
        ctx.aead().open(&key, &sealed(4), b"").unwrap();
    }
    ctx.aead().seal(&key, b"", b"x").unwrap();
    assert_eq!(
        ctx.aead().seal(&key, b"", b"x").unwrap_err().kind(),
        ErrorKind::KeyInvocationLimitReached
    );
}

#[test]
fn aead_policy_denial_consumes_no_budget_and_reaches_no_provider() {
    let p = Arc::new(openssl_mock());
    let ctx = ctx_for(&p);
    let imported = aead_key(&p, KeyOrigin::Imported, 1);
    for _ in 0..3 {
        let e = ctx.aead().seal(&imported, b"", b"x").unwrap_err();
        assert_eq!(
            e.kind(),
            ErrorKind::from(DenyReason::ImportedSymmetricKeySealForbidden)
        );
    }
    assert_eq!(p.calls(), 0);
    let generated = AeadKey::new(imported.handle, KeyOrigin::Generated, imported.budget);
    ctx.aead().seal(&generated, b"", b"x").unwrap();
    assert_eq!(p.calls(), 1);
}

#[test]
fn generated_keys_seal_and_imported_keys_do_not_under_the_default_policy() {
    let p = Arc::new(openssl_mock());
    let ctx = ctx_for(&p);
    let g = ctx.aead().generate_key().unwrap();
    assert!(ctx.aead().seal(&g, b"", b"x").is_ok());
    let i = ctx.aead().import_key(&Secret::new([0u8; 32])).unwrap();
    assert!(ctx.aead().seal(&i, b"", b"x").is_err());
    assert!(ctx.aead().open(&i, &sealed(1), b"").is_ok());
}

// ------------------------------------------------------------------------------------------- KDF

#[test]
fn kdf_derive_is_authorized_and_derived_aead_key_origin_follows_the_kem_secret() {
    let p = Arc::new(openssl_mock());
    let ctx = ctx_for(&p);
    let ikm: SharedSecret = Secret::new([7u8; 32]);
    let fields = InfoFields {
        purpose: "nokitty.aead-key.v1",
        algorithms: &[Algorithm::MlKem768, Algorithm::Aes256Gcm],
        protocol_version: 1,
        output_len: 32,
        context: b"",
    };
    let out = ctx
        .kdf()
        .derive(Algorithm::HkdfSha256, &ikm, None, &fields)
        .unwrap();
    assert_eq!(out.expose_secret().len(), 32);

    // Encapsulation secret: fresh, consumed once -> Generated -> may seal under the default policy.
    let (_, enc) = ctx.kem().encapsulate(&ek(&p, Algorithm::MlKem768)).unwrap();
    assert!(enc.is_from_encapsulation());
    let key = ctx
        .kdf()
        .derive_aead_key(Algorithm::HkdfSha256, enc, None, &fields)
        .unwrap();
    assert!(ctx.aead().seal(&key, b"", b"x").is_ok());
    assert!(ctx.aead().open(&key, &sealed(1), b"").is_ok());

    // Decapsulation secret: reproducible -> Imported -> seal denied by default, open allowed.
    let dec = ctx
        .kem()
        .decapsulate(&dk(&p, Algorithm::MlKem768), &[0u8; 1088])
        .unwrap();
    assert!(!dec.is_from_encapsulation());
    let key = ctx
        .kdf()
        .derive_aead_key(Algorithm::HkdfSha256, dec, None, &fields)
        .unwrap();
    let before = p.calls();
    assert_eq!(
        ctx.aead().seal(&key, b"", b"x").unwrap_err().kind(),
        ErrorKind::from(DenyReason::ImportedSymmetricKeySealForbidden)
    );
    assert_eq!(
        p.calls(),
        before,
        "a denied seal never reaches the provider"
    );
    assert_eq!(
        key.invocations_used(),
        0,
        "a denied seal consumes no budget"
    );
    assert!(ctx.aead().open(&key, &sealed(1), b"").is_ok());

    // A wrong output length, an info block that does not name AES-256-GCM, and invalid info are all refused
    // before the provider.
    let before = p.calls();
    let fresh = |ctx: &Context| {
        ctx.kem()
            .encapsulate(&ek(&p, Algorithm::MlKem768))
            .unwrap()
            .1
    };
    let short = InfoFields {
        output_len: 16,
        ..fields.clone()
    };
    let s1 = fresh(&ctx);
    let before_short = p.calls();
    assert_eq!(
        ctx.kdf()
            .derive_aead_key(Algorithm::HkdfSha256, s1, None, &short)
            .map(|_| ())
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInputLength
    );
    let unbound = InfoFields {
        algorithms: &[Algorithm::MlKem768],
        ..fields.clone()
    };
    let s2 = fresh(&ctx);
    assert_eq!(
        ctx.kdf()
            .derive_aead_key(Algorithm::HkdfSha256, s2, None, &unbound)
            .map(|_| ())
            .unwrap_err()
            .kind(),
        ErrorKind::KeyUsageViolation
    );
    let bad = InfoFields {
        purpose: "BAD PURPOSE",
        ..fields
    };
    assert_eq!(
        ctx.kdf()
            .derive(Algorithm::HkdfSha256, &ikm, None, &bad)
            .map(|_| ())
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInputLength
    );
    // Only the two encapsulations reached the provider.
    assert_eq!(before_short, before + 1);
    assert_eq!(p.calls(), before + 2);
}

#[test]
fn lifecycle_state_gates_every_operation_before_the_provider() {
    use crate::KeyState;
    let p = Arc::new(openssl_mock());
    let ctx = ctx_for(&p);
    let alg = Algorithm::MlDsa65;
    let key = sk(&p, alg);
    let pk = vk(&p, alg);
    assert_eq!(key.state(), KeyState::Active);
    assert!(ctx.signature().sign(&key, b"m", &sctx()).is_ok());

    // Retired: may no longer sign; the verifying key may still verify.
    assert_eq!(key.transition(KeyState::Retired), Ok(KeyState::Retired));
    let before = p.calls();
    assert_eq!(
        ctx.signature()
            .sign(&key, b"m", &sctx())
            .unwrap_err()
            .kind(),
        ErrorKind::KeyStateViolation
    );
    assert_eq!(
        p.calls(),
        before,
        "a state denial never reaches the provider"
    );
    // No edge returns to Active (NK-INV-014).
    assert_eq!(
        key.transition(KeyState::Active).unwrap_err().kind(),
        ErrorKind::KeyStateViolation
    );
    assert_eq!(key.state(), KeyState::Retired);

    // Revoked verification key: verification is denied (`KeyState::permits`).
    assert_eq!(pk.transition(KeyState::Revoked), Ok(KeyState::Revoked));
    let sig = vec![0u8; nokitty_core::sizes::mldsa_sizes(alg).unwrap().2];
    let before = p.calls();
    assert_eq!(
        ctx.signature()
            .verify(alg, &pk, b"m", &sctx(), &sig)
            .unwrap_err()
            .kind(),
        ErrorKind::KeyStateViolation
    );
    assert_eq!(p.calls(), before);

    // Destroyed AEAD key (Active -> Retired -> Destroyed; there is no direct edge from Active): neither seal
    // nor open; no budget consumed.
    let a = aead_key(&p, KeyOrigin::Generated, 10);
    assert_eq!(
        a.transition(KeyState::Destroyed).unwrap_err().kind(),
        ErrorKind::KeyStateViolation
    );
    assert_eq!(a.state(), KeyState::Active);
    assert_eq!(a.transition(KeyState::Retired), Ok(KeyState::Retired));
    assert_eq!(a.transition(KeyState::Destroyed), Ok(KeyState::Destroyed));
    let before = p.calls();
    assert_eq!(
        ctx.aead().seal(&a, b"", b"x").unwrap_err().kind(),
        ErrorKind::KeyStateViolation
    );
    assert_eq!(
        ctx.aead().open(&a, &sealed(1), b"").unwrap_err().kind(),
        ErrorKind::KeyStateViolation
    );
    assert_eq!(p.calls(), before);
    assert_eq!(a.invocations_used(), 0);
    // Destroyed is terminal.
    for to in [
        KeyState::Generated,
        KeyState::Active,
        KeyState::Retiring,
        KeyState::Retired,
        KeyState::Revoked,
        KeyState::Compromised,
    ] {
        assert!(a.transition(to).is_err(), "Destroyed -> {to:?}");
    }

    // Compromised decapsulation key: may still decapsulate (owner recovery), may not export its seed.
    let d = dk(&p, Algorithm::MlKem768);
    assert_eq!(
        d.transition(KeyState::Compromised),
        Ok(KeyState::Compromised)
    );
    assert!(ctx.kem().decapsulate(&d, &[0u8; 1088]).is_ok());
    let before = p.calls();
    assert_eq!(
        ctx.kem()
            .export_private_key_pkcs8_seed(&d)
            .map(|_| ())
            .unwrap_err()
            .kind(),
        ErrorKind::KeyStateViolation
    );
    assert_eq!(p.calls(), before);
}

#[test]
fn lifecycle_transitions_are_atomic_under_contention() {
    use crate::KeyState;
    let p = Arc::new(openssl_mock());
    let key = Arc::new(aead_key(&p, KeyOrigin::Generated, 10));
    // Eight threads race Active -> Retiring -> Retired; each edge is taken at most once and the final state is
    // Retired regardless of interleaving.
    let wins: Vec<usize> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..8)
            .map(|_| {
                let k = Arc::clone(&key);
                s.spawn(move || {
                    usize::from(k.transition(KeyState::Retiring).is_ok())
                        + usize::from(k.transition(KeyState::Retired).is_ok())
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert_eq!(key.state(), KeyState::Retired);
    // Retiring -> Retiring is not an edge, so exactly one thread wins the first step. Retired -> Retired is
    // not an edge either, so exactly one thread wins the second.
    assert_eq!(wins.iter().sum::<usize>(), 2);
}

#[test]
fn aead_budget_is_exact_under_concurrent_seals_through_the_facade() {
    let p = Arc::new(openssl_mock());
    let ctx = ctx_for(&p);
    let key = aead_key(&p, KeyOrigin::Generated, 1000);
    let ok: usize = std::thread::scope(|s| {
        let hs: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(|| {
                    (0..200)
                        .filter(|_| ctx.aead().seal(&key, b"", b"x").is_ok())
                        .count()
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).sum()
    });
    assert_eq!(ok, 1000, "exactly the budget succeeds");
    assert_eq!(key.invocations_used(), 1000);
    assert_eq!(p.calls(), 1000, "exhausted seals never reach the provider");
    assert_eq!(
        ctx.aead().seal(&key, b"", b"x").unwrap_err().kind(),
        ErrorKind::KeyInvocationLimitReached
    );
}

#[test]
fn policy_expiry_is_enforced_with_the_wall_clock() {
    let p = Arc::new(openssl_mock());
    let with_expiry = |not_after: u64| {
        let mut d = default_operational().document().clone();
        d.not_after = Some(not_after);
        Context::builder()
            .policy(crate::Policy::new(d).unwrap())
            .provider(p.clone())
            .build()
            .unwrap()
    };
    let past = with_expiry(1);
    let before = p.calls();
    assert_eq!(
        past.digest()
            .hash(Algorithm::Sha256, b"x")
            .unwrap_err()
            .kind(),
        ErrorKind::PolicyExpired
    );
    assert_eq!(p.calls(), before);
    let future = with_expiry(u64::MAX);
    assert!(future.digest().hash(Algorithm::Sha256, b"x").is_ok());
}

#[test]
fn duplicate_provider_identifiers_are_refused() {
    let a: Arc<dyn Provider> = Arc::new(openssl_mock());
    let b: Arc<dyn Provider> = Arc::new(openssl_mock());
    assert_eq!(
        Context::builder()
            .policy(default_operational())
            .provider(a)
            .provider(b)
            .build()
            .unwrap_err()
            .kind(),
        ErrorKind::ProviderInitialization
    );
}

#[test]
fn digest_output_lengths_are_bounded_and_checked() {
    let p = Arc::new(openssl_mock());
    let ctx = ctx_for(&p);
    let h = ctx.digest().hasher(Algorithm::Sha256).unwrap();
    assert_eq!(
        h.finish_xof(31).unwrap_err().kind(),
        ErrorKind::InvalidInputLength
    );
    // SHAKE is approved-restricted and outside the default policy; this test policy allows it for Digest.
    let mut d = default_operational().document().clone();
    d.rules.push(nokitty_core::policy::Rule {
        effect: nokitty_core::policy::Effect::Allow,
        algorithm: Algorithm::Shake256,
        operations: vec![Operation::Digest],
    });
    let ctx = Context::builder()
        .policy(crate::Policy::new(d).unwrap())
        .provider(p.clone())
        .build()
        .unwrap();
    let h = ctx.digest().hasher(Algorithm::Shake256).unwrap();
    assert_eq!(
        h.finish_xof(crate::MAX_XOF_OUTPUT + 1).unwrap_err().kind(),
        ErrorKind::InvalidInputLength
    );
    let h = ctx.digest().hasher(Algorithm::Shake256).unwrap();
    assert_eq!(
        h.finish_xof(0).unwrap_err().kind(),
        ErrorKind::InvalidInputLength
    );
    let h = ctx.digest().hasher(Algorithm::Shake256).unwrap();
    assert_eq!(
        h.finish_xof(crate::MAX_XOF_OUTPUT).unwrap().len(),
        crate::MAX_XOF_OUTPUT
    );
}

#[test]
fn strict_policy_denies_sha256_hkdf_and_ml_kem_768() {
    let p = Arc::new(openssl_mock());
    let ctx = Context::builder()
        .policy(crate::policy::Builtin::Strict)
        .provider(p.clone())
        .build()
        .unwrap();
    let ikm: SharedSecret = Secret::new([0u8; 32]);
    let fields = InfoFields {
        purpose: "nokitty.aead-key.v1",
        algorithms: &[Algorithm::MlKem1024],
        protocol_version: 1,
        output_len: 32,
        context: b"",
    };
    assert_eq!(
        ctx.kdf()
            .derive(Algorithm::HkdfSha256, &ikm, None, &fields)
            .map(|_| ())
            .unwrap_err()
            .kind(),
        ErrorKind::PolicyDenied
    );
    assert!(
        ctx.kdf()
            .derive(Algorithm::HkdfSha384, &ikm, None, &fields)
            .is_ok()
    );
    assert_eq!(
        ctx.kem()
            .generate(Algorithm::MlKem768)
            .map(|_| ())
            .unwrap_err()
            .kind(),
        ErrorKind::PolicyDenied
    );
    assert!(ctx.kem().generate(Algorithm::MlKem1024).is_ok());
}

#[test]
fn typed_keys_have_redacted_debug() {
    let p = openssl_mock();
    let s = format!("{:?}", sk(&p, Algorithm::MlDsa65));
    assert!(s.contains("SigningKey") && !s.contains("Private"));
    // The KEM shared secret prints its provenance only; the mock's secret bytes are 0x2a.
    let p = Arc::new(p);
    let ctx = ctx_for(&p);
    let (_, ss) = ctx.kem().encapsulate(&ek(&p, Algorithm::MlKem768)).unwrap();
    let s = format!("{ss:?}");
    assert_eq!(s, "KemSharedSecret { from_encapsulation: true, .. }");
    // Exact equality: no byte of the secret, in any rendering, is part of the output.
    let a = aead_key(&p, KeyOrigin::Generated, 1);
    assert_eq!(
        format!("{a:?}"),
        "AeadKey { algorithm: Aes256Gcm, state: Active, .. }"
    );
}

#[test]
fn provider_identity_names_only_the_bound_provider_and_only_for_tested_algorithms() {
    // The bound provider lacks every ML-KEM-512 capability; a second, unbound provider has all of them.
    let mut bound = openssl_mock();
    bound.caps.retain(|&(a, _)| a != Algorithm::MlKem512);
    let unbound = MockProvider::new(
        ProviderId("other"),
        Version(3, 5, 10),
        ProviderClass::Operational,
    );
    let ctx = Context::builder()
        .policy(default_operational())
        .provider(Arc::new(bound))
        .provider(Arc::new(unbound))
        .build()
        .unwrap();

    let r = ctx.provider_identity(Algorithm::MlKem768).unwrap();
    assert_eq!(r.id, "openssl");
    assert!(r.bound_by_policy);
    assert_eq!(r.version, (3, 5, 10));
    // Never routed to the unbound provider, even though it has the capability.
    assert!(ctx.provider_identity(Algorithm::MlKem512).is_none());

    let all = ctx.providers();
    assert_eq!(all.len(), 2);
    assert_eq!(
        all.iter()
            .map(|r| (r.id, r.bound_by_policy))
            .collect::<Vec<_>>(),
        vec![("openssl", true), ("other", false)]
    );
    // Inspection is not authorization: ML-KEM-512 is outside the default policy, and the identity query
    // above made no provider call.
    assert_eq!(
        ctx.kem().generate(Algorithm::MlKem512).unwrap_err().kind(),
        ErrorKind::PolicyDenied
    );
}

mod error_contract;
mod mutation_kills;
