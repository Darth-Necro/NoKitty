//! Security invariants of the facade's enforcement path (`SECURITY_INVARIANTS.md`, `PUBLIC_API.md` §3),
//! exercised against a fault-injecting mock provider. These run on every host because they need no
//! cryptographic library. The mock returns FIXED NON-CRYPTOGRAPHIC placeholder bytes: it exists only to
//! observe whether, how often, and with what grant the facade reaches a provider. The same paths are
//! exercised with real cryptography in `tests/openssl.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::struct_excessive_bools,
    clippy::many_single_char_names
)]

use nokitty::policy::{
    Builtin, Effect, Mode, OPENSSL, OPENSSL_ACCEPTED, Policy, PolicyDocument, ProviderClass,
    ProviderId, ProviderRequirement, Rule, Version,
};
use nokitty::{Algorithm, Context, ErrorKind, InfoFields, Operation, Salt, SignatureContext};
use nokitty_core::errors::Error;
use nokitty_core::policy::Grant;
use nokitty_core::provider::{
    AeadOps, Aes256Key, CONTRACT_VERSION, ContractVersion, DigestOps, Hasher, KdfOps, KemOps,
    KeyHandle, KeyKind, KeyPair, MlDsaSeed, MlKemSeed, Provider, ProviderIdentity, Sealed, Secret,
    SecretVec, SharedSecret, SignatureOps, check_grant,
};
use nokitty_core::sizes;
use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

// ---------------------------------------------------------------- mock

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

#[derive(Default)]
struct Faults {
    /// Every operation fails with `InternalProviderFailure`.
    fail: bool,
    /// Outcome of `verify`.
    verify: Option<ErrorKind>,
    /// Outcome of `open`.
    open: Option<ErrorKind>,
    /// `seal`, `open`, `sign`, `encapsulate` return output one byte short.
    short: bool,
    /// Handles come back bound to the wrong algorithm.
    wrong_alg: bool,
}

struct Mock {
    ident: ProviderIdentity,
    caps: Vec<(Algorithm, Operation)>,
    calls: AtomicUsize,
    f: Faults,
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

impl Mock {
    fn with(id: ProviderId, version: Version, f: Faults) -> Mock {
        Mock {
            ident: ProviderIdentity {
                id,
                implementation: "mock",
                implementation_version: version,
                contract_version: CONTRACT_VERSION,
                class: ProviderClass::Operational,
                build_info: String::new(),
            },
            caps: all_caps(),
            calls: AtomicUsize::new(0),
            f,
        }
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
    fn hit(&self, g: &Grant, alg: Algorithm, op: Operation) -> Result<(), Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        check_grant(g, self.ident.id, alg, op)?;
        if self.f.fail {
            return Err(Error::new(
                ErrorKind::InternalProviderFailure,
                "mock failure",
            ));
        }
        Ok(())
    }
    fn key(&self, alg: Algorithm, kind: KeyKind) -> Box<dyn KeyHandle> {
        let alg = if self.f.wrong_alg {
            Algorithm::MlKem512
        } else {
            alg
        };
        Box::new(MockKey {
            alg,
            provider: self.ident.id,
            kind,
        })
    }
    fn pair(&self, alg: Algorithm) -> KeyPair {
        KeyPair {
            public: self.key(alg, KeyKind::Public),
            private: self.key(alg, KeyKind::Private),
        }
    }
    fn short(&self, n: usize) -> usize {
        n - usize::from(self.f.short && n > 0)
    }
}

impl KemOps for Mock {
    fn generate(&self, g: &Grant, alg: Algorithm) -> Result<KeyPair, Error> {
        self.hit(g, alg, Operation::GenerateKey)?;
        Ok(self.pair(alg))
    }
    fn import_encapsulation_key(
        &self,
        g: &Grant,
        alg: Algorithm,
        _: &[u8],
    ) -> Result<Box<dyn KeyHandle>, Error> {
        self.hit(g, alg, Operation::ImportPublicKey)?;
        Ok(self.key(alg, KeyKind::Public))
    }
    fn import_decapsulation_key_seed(
        &self,
        g: &Grant,
        alg: Algorithm,
        _: &MlKemSeed,
    ) -> Result<Box<dyn KeyHandle>, Error> {
        self.hit(g, alg, Operation::ImportPrivateKey)?;
        Ok(self.key(alg, KeyKind::Private))
    }
    fn export_encapsulation_key(&self, g: &Grant, k: &dyn KeyHandle) -> Result<Vec<u8>, Error> {
        self.hit(g, k.algorithm(), Operation::ExportPublicKey)?;
        Ok(vec![0u8; sizes::mlkem_sizes(k.algorithm()).unwrap().0])
    }
    fn export_decapsulation_key_seed(
        &self,
        g: &Grant,
        k: &dyn KeyHandle,
    ) -> Result<MlKemSeed, Error> {
        self.hit(g, k.algorithm(), Operation::ExportPrivateKey)?;
        Ok(Secret::new([0u8; 64]))
    }
    fn encapsulate(&self, g: &Grant, k: &dyn KeyHandle) -> Result<(Vec<u8>, SharedSecret), Error> {
        self.hit(g, k.algorithm(), Operation::Encapsulate)?;
        let n = self.short(sizes::mlkem_sizes(k.algorithm()).unwrap().2);
        Ok((vec![0u8; n], Secret::new([0u8; 32])))
    }
    fn decapsulate(&self, g: &Grant, k: &dyn KeyHandle, _: &[u8]) -> Result<SharedSecret, Error> {
        self.hit(g, k.algorithm(), Operation::Decapsulate)?;
        Ok(Secret::new([0u8; 32]))
    }
}

impl SignatureOps for Mock {
    fn generate(&self, g: &Grant, alg: Algorithm) -> Result<KeyPair, Error> {
        self.hit(g, alg, Operation::GenerateKey)?;
        Ok(self.pair(alg))
    }
    fn import_verification_key(
        &self,
        g: &Grant,
        alg: Algorithm,
        _: &[u8],
    ) -> Result<Box<dyn KeyHandle>, Error> {
        self.hit(g, alg, Operation::ImportPublicKey)?;
        Ok(self.key(alg, KeyKind::Public))
    }
    fn import_signing_key_seed(
        &self,
        g: &Grant,
        alg: Algorithm,
        _: &MlDsaSeed,
    ) -> Result<Box<dyn KeyHandle>, Error> {
        self.hit(g, alg, Operation::ImportPrivateKey)?;
        Ok(self.key(alg, KeyKind::Private))
    }
    fn export_verification_key(&self, g: &Grant, k: &dyn KeyHandle) -> Result<Vec<u8>, Error> {
        self.hit(g, k.algorithm(), Operation::ExportPublicKey)?;
        Ok(vec![0u8; sizes::mldsa_sizes(k.algorithm()).unwrap().0])
    }
    fn export_signing_key_seed(&self, g: &Grant, k: &dyn KeyHandle) -> Result<MlDsaSeed, Error> {
        self.hit(g, k.algorithm(), Operation::ExportPrivateKey)?;
        Ok(Secret::new([0u8; 32]))
    }
    fn sign(
        &self,
        g: &Grant,
        k: &dyn KeyHandle,
        _: &[u8],
        _: &SignatureContext,
    ) -> Result<Vec<u8>, Error> {
        self.hit(g, k.algorithm(), Operation::Sign)?;
        Ok(vec![
            0u8;
            self.short(sizes::signature_len(k.algorithm()).unwrap())
        ])
    }
    fn verify(
        &self,
        g: &Grant,
        k: &dyn KeyHandle,
        _: &[u8],
        _: &SignatureContext,
        _: &[u8],
    ) -> Result<(), Error> {
        self.hit(g, k.algorithm(), Operation::Verify)?;
        match self.f.verify {
            None => Ok(()),
            Some(kind) => Err(Error::new(kind, "mock provider detail")),
        }
    }
}

impl AeadOps for Mock {
    fn generate_key(&self, g: &Grant, alg: Algorithm) -> Result<Box<dyn KeyHandle>, Error> {
        self.hit(g, alg, Operation::GenerateKey)?;
        Ok(self.key(alg, KeyKind::Symmetric))
    }
    fn import_key(
        &self,
        g: &Grant,
        alg: Algorithm,
        _: &Aes256Key,
    ) -> Result<Box<dyn KeyHandle>, Error> {
        self.hit(g, alg, Operation::ImportPrivateKey)?;
        Ok(self.key(alg, KeyKind::Symmetric))
    }
    fn seal(&self, g: &Grant, k: &dyn KeyHandle, _: &[u8], pt: &[u8]) -> Result<Sealed, Error> {
        self.hit(g, k.algorithm(), Operation::Seal)?;
        Ok(Sealed {
            nonce: [0u8; 12],
            ciphertext: vec![0u8; self.short(pt.len())],
            tag: [0u8; 16],
        })
    }
    fn open(
        &self,
        g: &Grant,
        k: &dyn KeyHandle,
        _: &[u8; 12],
        _: &[u8],
        ct: &[u8],
        _: &[u8; 16],
    ) -> Result<SecretVec, Error> {
        self.hit(g, k.algorithm(), Operation::Open)?;
        if let Some(kind) = self.f.open {
            return Err(Error::new(kind, "mock provider detail that must not leak"));
        }
        Ok(Secret::new(vec![0u8; self.short(ct.len())]))
    }
}

struct MockHasher;
impl Hasher for MockHasher {
    fn update(&mut self, _: &[u8]) -> Result<(), Error> {
        Ok(())
    }
    fn finish(self: Box<Self>, n: usize) -> Result<Vec<u8>, Error> {
        Ok(vec![0u8; n])
    }
}
impl DigestOps for Mock {
    fn hasher(&self, g: &Grant, alg: Algorithm) -> Result<Box<dyn Hasher>, Error> {
        self.hit(g, alg, Operation::Digest)?;
        Ok(Box::new(MockHasher))
    }
}
impl KdfOps for Mock {
    fn hkdf(
        &self,
        g: &Grant,
        alg: Algorithm,
        _: &[u8],
        _: &[u8],
        _: &[u8],
        n: usize,
    ) -> Result<SecretVec, Error> {
        self.hit(g, alg, Operation::Derive)?;
        Ok(Secret::new(vec![0u8; n]))
    }
}

impl Provider for Mock {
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
    fn digest(&self) -> Option<&dyn DigestOps> {
        Some(self)
    }
    fn kdf(&self) -> Option<&dyn KdfOps> {
        Some(self)
    }
}

const OTHER: ProviderId = ProviderId("mock-other");

fn ossl(f: Faults) -> Arc<Mock> {
    Arc::new(Mock::with(OPENSSL, Version(3, 5, 10), f))
}

fn ctx_with(policy: impl Into<Policy>, p: &Arc<Mock>) -> Context {
    Context::builder()
        .policy(policy)
        .provider(p.clone())
        .build()
        .unwrap()
}

fn ctx(p: &Arc<Mock>) -> Context {
    ctx_with(Builtin::Default, p)
}

/// Default-like policy authorizing `OPENSSL` then `OTHER` (both Operational).
fn two_provider_policy() -> Policy {
    let mut doc = Builtin::Default.policy().document().clone();
    doc.id = "two-providers".into();
    doc.providers.push(ProviderRequirement {
        id: OTHER,
        class: ProviderClass::Operational,
        accepted: OPENSSL_ACCEPTED,
    });
    Policy::new(doc).unwrap()
}

fn sctx() -> SignatureContext {
    SignatureContext::new(b"nokitty.test.v1").unwrap()
}

// ---------------------------------------------------------------- context construction

#[test]
fn build_validates_policy_against_providers() {
    let p = ossl(Faults::default());
    // No policy.
    let e = Context::builder().provider(p.clone()).build().unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidPolicy);
    // No provider.
    let e = Context::builder()
        .policy(Builtin::Default)
        .build()
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ProviderUnavailable);
    // Provider not listed by the policy.
    let other = Arc::new(Mock::with(OTHER, Version(3, 5, 10), Faults::default()));
    let e = Context::builder()
        .policy(Builtin::Default)
        .provider(p.clone())
        .provider(other)
        .build()
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ProviderNotAuthorized);
    // Duplicate provider id.
    let e = Context::builder()
        .policy(Builtin::Default)
        .provider(p.clone())
        .provider(p.clone())
        .build()
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ProviderInitialization);
    // Versions outside [3.5.0, 3.6.0) and [4.0.0, 4.2.0), including the end-of-life 3.6 line.
    for v in [
        Version(3, 0, 13),
        Version(3, 4, 9),
        Version(3, 6, 0),
        Version(4, 2, 0),
        Version(5, 0, 0),
    ] {
        let m = Arc::new(Mock::with(OPENSSL, v, Faults::default()));
        let e = Context::builder()
            .policy(Builtin::Default)
            .provider(m)
            .build()
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::ProviderVersionRejected, "{v:?}");
    }
    for v in [
        Version(3, 5, 0),
        Version(3, 5, 10),
        Version(4, 0, 0),
        Version(4, 1, 9),
    ] {
        let m = Arc::new(Mock::with(OPENSSL, v, Faults::default()));
        assert!(
            Context::builder()
                .policy(Builtin::Default)
                .provider(m)
                .build()
                .is_ok(),
            "{v:?}"
        );
    }
    // Contract major mismatch and class mismatch.
    let mut m = Mock::with(OPENSSL, Version(3, 5, 10), Faults::default());
    m.ident.contract_version = ContractVersion {
        major: CONTRACT_VERSION.major + 1,
        minor: 0,
    };
    let e = Context::builder()
        .policy(Builtin::Default)
        .provider(Arc::new(m))
        .build()
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ProviderInitialization);
    let mut m = Mock::with(OPENSSL, Version(3, 5, 10), Faults::default());
    m.ident.class = ProviderClass::Research;
    let e = Context::builder()
        .policy(Builtin::Default)
        .provider(Arc::new(m))
        .build()
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ProviderNotAuthorized);
    assert_eq!(p.calls(), 0, "construction never calls an operation");
}

// ---------------------------------------------------------------- NK-INV-002

#[test]
fn nk_inv_002_denied_request_never_reaches_the_provider() {
    let p = ossl(Faults::default());
    let strict = ctx_with(Builtin::Strict, &p);
    for alg in [Algorithm::MlDsa65, Algorithm::MlDsa44] {
        let e = strict.signature().generate(alg).unwrap_err();
        assert_eq!(e.kind().exit_code(), 5, "{alg:?}: {e}");
    }
    for alg in [Algorithm::MlKem768, Algorithm::MlKem512] {
        assert_eq!(
            strict.kem().generate(alg).unwrap_err().kind().exit_code(),
            5
        );
    }
    for alg in [Algorithm::Sha256, Algorithm::Sha3_256, Algorithm::Shake128] {
        assert_eq!(
            strict.digest().hasher(alg).unwrap_err().kind(),
            ErrorKind::PolicyDenied,
            "{alg:?}"
        );
    }
    // Disabled, research-only and legacy algorithms are refused by the default profile.
    let d = ctx(&p);
    // The hybrid KEM is research-only and a different family: the v0.1 KEM API refuses it outright.
    assert_eq!(
        d.kem()
            .generate(Algorithm::X25519MlKem768)
            .unwrap_err()
            .kind(),
        ErrorKind::KeyUsageViolation
    );
    // ML-KEM-512 is ApprovedRestricted and not in the default profile: default deny.
    assert_eq!(
        d.kem().generate(Algorithm::MlKem512).unwrap_err().kind(),
        ErrorKind::PolicyDenied
    );
    assert_eq!(
        d.signature()
            .generate(Algorithm::SlhDsaSha2_128s)
            .unwrap_err()
            .kind(),
        ErrorKind::UnauthorizedAlgorithm
    );
    assert_eq!(
        d.signature()
            .generate(Algorithm::Ed25519)
            .unwrap_err()
            .kind(),
        ErrorKind::UnauthorizedAlgorithm
    );
    assert_eq!(p.calls(), 0);
}

#[test]
fn nk_inv_002_family_confusion_is_refused_before_policy() {
    let p = ossl(Faults::default());
    let c = ctx(&p);
    assert_eq!(
        c.signature()
            .generate(Algorithm::MlKem768)
            .unwrap_err()
            .kind(),
        ErrorKind::KeyUsageViolation
    );
    assert_eq!(
        c.kem().generate(Algorithm::MlDsa65).unwrap_err().kind(),
        ErrorKind::KeyUsageViolation
    );
    assert_eq!(
        c.aead().generate_key(Algorithm::Sha256).unwrap_err().kind(),
        ErrorKind::KeyUsageViolation
    );
    assert_eq!(
        c.digest().hasher(Algorithm::Aes256Gcm).unwrap_err().kind(),
        ErrorKind::KeyUsageViolation
    );
    assert_eq!(p.calls(), 0);
}

// ---------------------------------------------------------------- NK-INV-003

#[test]
fn nk_inv_003_provider_failure_is_not_retried_elsewhere() {
    let a = ossl(Faults::default());
    let b = Arc::new(Mock::with(OTHER, Version(3, 5, 10), Faults::default()));
    let c = Context::builder()
        .policy(two_provider_policy())
        .provider(a.clone())
        .provider(b.clone())
        .build()
        .unwrap();
    let kp = c.kem().generate(Algorithm::MlKem768).unwrap();
    assert_eq!(a.calls(), 1);

    // Now the bound provider fails: the facade returns the failure; the second provider is untouched.
    let failing = ossl(Faults {
        fail: true,
        ..Faults::default()
    });
    let c2 = Context::builder()
        .policy(two_provider_policy())
        .provider(failing.clone())
        .provider(b.clone())
        .build()
        .unwrap();
    let e = c2.kem().generate(Algorithm::MlKem768).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InternalProviderFailure);
    // A key from provider A presented to a context bound to A that fails: one call, no retry.
    let e = c2.kem().encapsulate(&kp.encapsulation).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InternalProviderFailure);
    assert_eq!(failing.calls(), 2);
    assert_eq!(b.calls(), 0, "no fallback to the second provider");
}

#[test]
fn nk_inv_003_incapable_bound_provider_is_an_error_not_a_fallback() {
    let mut m = Mock::with(OPENSSL, Version(3, 5, 10), Faults::default());
    m.caps.retain(|&(a, _)| a != Algorithm::MlKem1024);
    let a = Arc::new(m);
    let b = Arc::new(Mock::with(OTHER, Version(3, 5, 10), Faults::default()));
    let c = Context::builder()
        .policy(two_provider_policy())
        .provider(a.clone())
        .provider(b.clone())
        .build()
        .unwrap();
    let e = c.kem().generate(Algorithm::MlKem1024).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::UnsupportedAlgorithm);
    assert_eq!(a.calls() + b.calls(), 0);
}

#[test]
fn keys_are_bound_to_their_provider() {
    let a = ossl(Faults::default());
    let kp = ctx(&a).signature().generate(Algorithm::MlDsa65).unwrap();
    // A context whose bound provider is a different implementation.
    let mut doc = Builtin::Default.policy().document().clone();
    doc.id = "other-only".into();
    doc.providers = vec![ProviderRequirement {
        id: OTHER,
        class: ProviderClass::Operational,
        accepted: OPENSSL_ACCEPTED,
    }];
    let b = Arc::new(Mock::with(OTHER, Version(3, 5, 10), Faults::default()));
    let cb = ctx_with(Policy::new(doc).unwrap(), &b);
    let msg = b"m";
    let sig = vec![0u8; 3309];
    assert_eq!(
        cb.signature()
            .sign(&kp.signing, msg, &sctx())
            .unwrap_err()
            .kind(),
        ErrorKind::ProviderMismatch
    );
    assert_eq!(
        cb.signature()
            .verify(Algorithm::MlDsa65, &kp.verifying, msg, &sctx(), &sig)
            .unwrap_err()
            .kind(),
        ErrorKind::ProviderMismatch
    );
    assert_eq!(b.calls(), 0);
}

// ---------------------------------------------------------------- NK-INV-006 / NK-INV-009

#[test]
fn nk_inv_006_every_verification_failure_is_invalid_signature() {
    let kinds = [
        ErrorKind::InvalidSignature,
        ErrorKind::InternalProviderFailure,
        ErrorKind::InvalidKey,
        ErrorKind::InvalidInputLength,
        ErrorKind::ResourceLimitExceeded,
        ErrorKind::RandomnessFailure,
        ErrorKind::Internal,
        ErrorKind::ProviderMismatch,
    ];
    for k in kinds {
        let p = ossl(Faults {
            verify: Some(k),
            ..Faults::default()
        });
        let c = ctx(&p);
        let kp = c.signature().generate(Algorithm::MlDsa65).unwrap();
        let e = c
            .signature()
            .verify(
                Algorithm::MlDsa65,
                &kp.verifying,
                b"m",
                &sctx(),
                [0u8; 3309],
            )
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidSignature, "{k:?}");
        assert_eq!(
            e.to_string(),
            "invalid signature: signature verification failed"
        );
        assert_eq!(e.kind().exit_code(), 3);
    }
}

#[test]
fn nk_inv_006_and_009_checks_precede_the_provider() {
    let p = ossl(Faults::default());
    let c = ctx(&p);
    let kp = c.signature().generate(Algorithm::MlDsa65).unwrap();
    let before = p.calls();
    // Expected algorithm overrides key metadata.
    let e = c
        .signature()
        .verify(
            Algorithm::MlDsa87,
            &kp.verifying,
            b"m",
            &sctx(),
            [0u8; 4627],
        )
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::KeyUsageViolation);
    // Wrong lengths, including the other parameter sets' lengths and truncation by one.
    for n in [0, 1, 2420, 3308, 3310, 4627] {
        let e = c
            .signature()
            .verify(
                Algorithm::MlDsa65,
                &kp.verifying,
                b"m",
                &sctx(),
                vec![0u8; n],
            )
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidSignature, "len {n}");
    }
    assert_eq!(
        p.calls(),
        before,
        "no provider call for a precondition failure"
    );
}

#[test]
fn signature_context_is_mandatory_and_bounded() {
    assert_eq!(
        SignatureContext::new(b"").unwrap_err().kind(),
        ErrorKind::InvalidInputLength
    );
    assert!(SignatureContext::new(&[7u8; 255]).is_ok());
    assert_eq!(
        SignatureContext::new(&[7u8; 256]).unwrap_err().kind(),
        ErrorKind::InvalidInputLength
    );
    assert!(
        SignatureContext::empty_for_interoperability()
            .as_bytes()
            .is_empty()
    );
}

#[test]
fn provider_output_of_the_wrong_length_is_never_returned() {
    let p = ossl(Faults {
        short: true,
        ..Faults::default()
    });
    let c = ctx(&p);
    let kp = c.signature().generate(Algorithm::MlDsa65).unwrap();
    assert_eq!(
        c.signature()
            .sign(&kp.signing, b"m", &sctx())
            .unwrap_err()
            .kind(),
        ErrorKind::InternalProviderFailure
    );
    let kk = c.kem().generate(Algorithm::MlKem768).unwrap();
    assert_eq!(
        c.kem().encapsulate(&kk.encapsulation).unwrap_err().kind(),
        ErrorKind::InternalProviderFailure
    );
    let ak = c.aead().generate_key(Algorithm::Aes256Gcm).unwrap();
    assert_eq!(
        c.aead().seal(&ak, b"", b"plaintext").unwrap_err().kind(),
        ErrorKind::InternalProviderFailure
    );
}

#[test]
fn inconsistent_handles_from_a_provider_are_rejected() {
    let p = ossl(Faults {
        wrong_alg: true,
        ..Faults::default()
    });
    let c = ctx(&p);
    assert_eq!(
        c.signature()
            .generate(Algorithm::MlDsa65)
            .unwrap_err()
            .kind(),
        ErrorKind::InternalProviderFailure
    );
    assert_eq!(
        c.kem().generate(Algorithm::MlKem768).unwrap_err().kind(),
        ErrorKind::InternalProviderFailure
    );
}

// ---------------------------------------------------------------- KEM

#[test]
fn decapsulation_length_check_and_normalization() {
    let p = ossl(Faults::default());
    let c = ctx(&p);
    let kp = c.kem().generate(Algorithm::MlKem768).unwrap();
    let before = p.calls();
    for n in [0, 768, 1087, 1089, 1568] {
        assert_eq!(
            c.kem()
                .decapsulate(&kp.decapsulation, vec![0u8; n])
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInputLength,
            "len {n}"
        );
    }
    assert_eq!(p.calls(), before);
    assert!(c.kem().decapsulate(&kp.decapsulation, [0u8; 1088]).is_ok());

    let f = ossl(Faults {
        fail: true,
        ..Faults::default()
    });
    let kp2 = ctx(&p).kem().generate(Algorithm::MlKem768).unwrap();
    // Same provider id, so the key is accepted by the failing context; its failure is normalized.
    let e = ctx(&f)
        .kem()
        .decapsulate(&kp2.decapsulation, [0u8; 1088])
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InternalProviderFailure);
    assert_eq!(
        e.to_string(),
        "internal provider failure: decapsulation failed"
    );
}

// ---------------------------------------------------------------- NK-INV-005 / AEAD

#[test]
fn nk_inv_005_every_open_failure_is_uniform_and_releases_nothing() {
    let kinds = [
        ErrorKind::AuthenticationFailed,
        ErrorKind::InternalProviderFailure,
        ErrorKind::InvalidInputLength,
        ErrorKind::InvalidKey,
        ErrorKind::ResourceLimitExceeded,
        ErrorKind::Internal,
    ];
    let mut seen = Vec::new();
    for k in kinds {
        let p = ossl(Faults {
            open: Some(k),
            ..Faults::default()
        });
        let c = ctx(&p);
        let key = c.aead().generate_key(Algorithm::Aes256Gcm).unwrap();
        let sealed = c.aead().seal(&key, b"aad", b"plaintext").unwrap();
        let e = c.aead().open(&key, &sealed, b"aad").unwrap_err();
        assert_eq!(e.kind(), ErrorKind::AuthenticationFailed, "{k:?}");
        assert_eq!(e.kind().exit_code(), 4);
        seen.push(e.to_string());
    }
    seen.dedup();
    assert_eq!(seen, vec!["authentication failed: authentication failed"]);
}

#[test]
fn nk_inv_005_wrong_length_plaintext_is_never_released() {
    let p = ossl(Faults {
        short: true,
        ..Faults::default()
    });
    let c = ctx(&p);
    let key = c.aead().generate_key(Algorithm::Aes256Gcm).unwrap();
    let sealed = Sealed {
        nonce: [0; 12],
        ciphertext: vec![0; 16],
        tag: [0; 16],
    };
    assert_eq!(
        c.aead().open(&key, &sealed, b"").unwrap_err().kind(),
        ErrorKind::InternalProviderFailure
    );
}

#[test]
fn aead_budget_is_reserved_before_the_call_and_never_returned() {
    let p = ossl(Faults::default());
    let c = ctx(&p);
    let key = c
        .aead()
        .generate_key_with_limit(Algorithm::Aes256Gcm, 2)
        .unwrap();
    assert!(c.aead().seal(&key, b"", b"a").is_ok());
    assert!(c.aead().seal(&key, b"", b"b").is_ok());
    let before = p.calls();
    let e = c.aead().seal(&key, b"", b"c").unwrap_err();
    assert_eq!(e.kind(), ErrorKind::KeyInvocationLimitReached);
    assert_eq!(
        p.calls(),
        before,
        "exhausted key never reaches the provider"
    );
    // Opening is not limited by the seal budget.
    let s = c.aead().seal(
        &c.aead().generate_key(Algorithm::Aes256Gcm).unwrap(),
        b"",
        b"x",
    );
    assert!(s.is_ok());

    // A failed seal still consumes its reservation.
    let f = ossl(Faults {
        fail: true,
        ..Faults::default()
    });
    let key2 = ctx(&p)
        .aead()
        .generate_key_with_limit(Algorithm::Aes256Gcm, 1)
        .unwrap();
    let cf = ctx(&f);
    assert_eq!(
        cf.aead().seal(&key2, b"", b"a").unwrap_err().kind(),
        ErrorKind::InternalProviderFailure
    );
    assert_eq!(
        ctx(&p).aead().seal(&key2, b"", b"a").unwrap_err().kind(),
        ErrorKind::KeyInvocationLimitReached
    );
    // The limit can only be lowered: a request above 2^32 is capped (not observable cheaply; the
    // cap is unit-tested in nokitty-core::aead_limits).
    assert!(
        c.aead()
            .generate_key_with_limit(Algorithm::Aes256Gcm, u64::MAX)
            .is_ok()
    );
}

#[test]
fn aead_policy_denial_and_size_checks_consume_no_budget() {
    let p = ossl(Faults::default());
    let c = ctx(&p);
    // Imported keys cannot seal under the built-in policy; they can open.
    let imported = c
        .aead()
        .import_key(Algorithm::Aes256Gcm, &Secret::new([1u8; 32]))
        .unwrap();
    let before = p.calls();
    let e = c.aead().seal(&imported, b"", b"a").unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PolicyDenied);
    assert_eq!(p.calls(), before);
    let sealed = Sealed {
        nonce: [0; 12],
        ciphertext: vec![0; 4],
        tag: [0; 16],
    };
    assert!(c.aead().open(&imported, &sealed, b"").is_ok());

    let key = c
        .aead()
        .generate_key_with_limit(Algorithm::Aes256Gcm, 1)
        .unwrap();
    let before = p.calls();
    let big_aad = vec![0u8; 64 * 1024 + 1];
    assert_eq!(
        c.aead().seal(&key, &big_aad, b"a").unwrap_err().kind(),
        ErrorKind::ResourceLimitExceeded
    );
    assert_eq!(p.calls(), before);
    // The rejected calls did not use the single invocation.
    assert!(c.aead().seal(&key, b"", b"a").is_ok());
}

// ---------------------------------------------------------------- KDF

fn info(algs: &[Algorithm], n: u16) -> InfoFields<'_> {
    InfoFields {
        purpose: "nokitty.aead-key.v1",
        algorithms: algs,
        protocol_version: 1,
        output_len: n,
        context: b"",
    }
}

#[test]
fn derived_aead_keys_are_bound_and_can_seal() {
    let p = ossl(Faults::default());
    let c = ctx(&p);
    let kp = c.kem().generate(Algorithm::MlKem768).unwrap();
    let algs = [Algorithm::MlKem768, Algorithm::Aes256Gcm];
    let (_, ss) = c.kem().encapsulate(&kp.encapsulation).unwrap();
    let key = c
        .kdf()
        .derive_aead_key(Algorithm::HkdfSha256, ss, Salt::none(), &info(&algs, 32))
        .unwrap();
    assert!(c.aead().seal(&key, b"", b"a").is_ok());

    let (_, ss) = c.kem().encapsulate(&kp.encapsulation).unwrap();
    let e = c
        .kdf()
        .derive_aead_key(
            Algorithm::HkdfSha256,
            ss,
            Salt::none(),
            &info(&[Algorithm::MlKem768], 32),
        )
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::KeyUsageViolation);
    let (_, ss) = c.kem().encapsulate(&kp.encapsulation).unwrap();
    let e = c
        .kdf()
        .derive_aead_key(Algorithm::HkdfSha256, ss, Salt::none(), &info(&algs, 16))
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInputLength);
    // HKDF output bound: 255 * HashLen.
    assert_eq!(
        c.kdf()
            .derive(
                Algorithm::HkdfSha256,
                b"ikm",
                Salt::none(),
                &info(&algs, 8161)
            )
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInputLength
    );
    assert!(
        c.kdf()
            .derive(
                Algorithm::HkdfSha256,
                b"ikm",
                Salt::none(),
                &info(&algs, 8160)
            )
            .is_ok()
    );
    // The strict profile does not authorize HKDF-SHA-256.
    let s = ctx_with(Builtin::Strict, &p);
    assert_eq!(
        s.kdf()
            .derive(
                Algorithm::HkdfSha256,
                b"ikm",
                Salt::none(),
                &info(&algs, 32)
            )
            .unwrap_err()
            .kind(),
        ErrorKind::PolicyDenied
    );
    assert!(
        s.kdf()
            .derive(
                Algorithm::HkdfSha384,
                b"ikm",
                Salt::none(),
                &info(&algs, 32)
            )
            .is_ok()
    );
}

// ---------------------------------------------------------------- NK-INV-007

#[test]
fn nk_inv_007_debug_output_reveals_no_key_material() {
    let p = ossl(Faults::default());
    let c = ctx(&p);
    let s = c.signature().generate(Algorithm::MlDsa65).unwrap();
    let k = c.kem().generate(Algorithm::MlKem768).unwrap();
    let a = c.aead().generate_key(Algorithm::Aes256Gcm).unwrap();
    let dbg = format!("{s:?} {k:?} {a:?}");
    assert!(dbg.contains("MlDsa65") && dbg.contains("MlKem768") && dbg.contains("Aes256Gcm"));
    let (_, ss) = c.kem().encapsulate(&k.encapsulation).unwrap();
    assert_eq!(format!("{ss:?}"), "Secret([REDACTED])");
    let pk8 = c
        .signature()
        .export_private_key_pkcs8_seed(&s.signing)
        .unwrap();
    assert_eq!(format!("{pk8:?}"), "Secret([REDACTED])");
}

// ---------------------------------------------------------------- NK-INV-018

#[test]
fn nk_inv_018_policy_expiry_is_enforced_with_the_clock() {
    let p = ossl(Faults::default());
    let mut doc = Builtin::Default.policy().document().clone();
    doc.id = "expired".into();
    doc.not_after = Some(1); // 1970-01-01T00:00:01Z
    let c = ctx_with(Policy::new(doc).unwrap(), &p);
    let e = c.signature().generate(Algorithm::MlDsa65).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PolicyExpired);
    assert_eq!(e.kind().exit_code(), 5);

    let mut doc = Builtin::Default.policy().document().clone();
    doc.id = "future".into();
    doc.not_after = Some(u64::MAX);
    let c = ctx_with(Policy::new(doc).unwrap(), &p);
    assert!(c.signature().generate(Algorithm::MlDsa65).is_ok());
}

#[test]
fn private_key_export_needs_explicit_authorization() {
    let p = ossl(Faults::default());
    let mut doc: PolicyDocument = Builtin::Default.policy().document().clone();
    doc.id = "no-export".into();
    for r in &mut doc.rules {
        if r.algorithm == Algorithm::MlDsa65 {
            r.operations.retain(|&o| o != Operation::ExportPrivateKey);
        }
    }
    // A policy that both allows and denies the same request is rejected as ambiguous.
    let mut conflicting = doc.clone();
    conflicting.rules.push(Rule {
        effect: Effect::Allow,
        algorithm: Algorithm::MlDsa65,
        operations: vec![Operation::ExportPrivateKey],
    });
    conflicting.rules.push(Rule {
        effect: Effect::Deny,
        algorithm: Algorithm::MlDsa65,
        operations: vec![Operation::ExportPrivateKey],
    });
    assert!(Policy::new(conflicting).is_err());
    assert_eq!(doc.mode, Mode::Operational);
    let c = ctx_with(Policy::new(doc).unwrap(), &p);
    let kp = c.signature().generate(Algorithm::MlDsa65).unwrap();
    let before = p.calls();
    assert_eq!(
        c.signature()
            .export_private_key_pkcs8_seed(&kp.signing)
            .unwrap_err()
            .kind(),
        ErrorKind::PolicyDenied
    );
    assert_eq!(p.calls(), before);
    assert!(c.signature().export_public_key_spki(&kp.verifying).is_ok());
}
