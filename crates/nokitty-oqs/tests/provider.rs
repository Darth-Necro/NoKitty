//! Verification of the research provider and cross-provider interoperability through the `NoKitty` contract.
//! Requires liboqs (`NK_LIBOQS_DIR`) and, for the dev-dependency, OpenSSL >= 3.5 at runtime. Run via
//! `scripts/provider-verify.sh`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::needless_pass_by_value
)]

use nokitty_core::errors::{Error, ErrorKind};
use nokitty_core::ids::{Algorithm, Operation};
use nokitty_core::key_lifecycle::KeyState;
use nokitty_core::policy::{
    self, Decision, Effect, Grant, KeyContext, KeyOrigin, LIBOQS, Mode, OPENSSL, OPENSSL_ACCEPTED,
    Policy, PolicyDocument, ProviderClass, ProviderDescriptor, ProviderRequirement, Request, Rule,
    Version, VersionRange,
};
use nokitty_core::provider::{KeyHandle, Provider, Secret, SignatureContext};
use nokitty_core::sizes;
use nokitty_openssl::OpenSslProvider;
use nokitty_oqs::OqsProvider;

static ANY: &[VersionRange] = &[VersionRange {
    min: Version(0, 0, 0),
    max_exclusive: Version(u32::MAX, 0, 0),
}];

struct Minter {
    policy: Policy,
    desc: ProviderDescriptor,
}

impl Minter {
    fn new(p: &dyn Provider, mode: Mode) -> Minter {
        let id = p.identity();
        let class = if mode == Mode::Research {
            ProviderClass::Research
        } else {
            ProviderClass::Operational
        };
        let mut rules: Vec<Rule> = Vec::new();
        for &(a, o) in p.capabilities() {
            match rules.iter_mut().find(|r| r.algorithm == a) {
                Some(r) => r.operations.push(o),
                None => rules.push(Rule {
                    effect: Effect::Allow,
                    algorithm: a,
                    operations: vec![o],
                }),
            }
        }
        let accepted: &'static [VersionRange] = if id.id == LIBOQS {
            ANY
        } else {
            OPENSSL_ACCEPTED
        };
        let policy = Policy::new(PolicyDocument {
            id: "t".into(),
            version: 1,
            mode,
            min_category: 1,
            providers: vec![ProviderRequirement {
                id: id.id,
                class,
                accepted,
            }],
            rules,
            allow_seal_with_imported_symmetric_key: false,
            not_after: None,
        })
        .unwrap();
        Minter {
            policy,
            desc: ProviderDescriptor {
                id: id.id,
                version: id.implementation_version,
                class,
                capabilities: p.capabilities().to_vec(),
            },
        }
    }
    fn g(&self, a: Algorithm, o: Operation) -> Grant {
        let needs = !matches!(
            o,
            Operation::GenerateKey
                | Operation::ImportPublicKey
                | Operation::ImportPrivateKey
                | Operation::Digest
        );
        let key = needs.then_some(KeyContext {
            algorithm: a,
            state: KeyState::Active,
            origin: KeyOrigin::Generated,
        });
        match self.policy.evaluate(&Request {
            algorithm: a,
            operation: o,
            provider: &self.desc,
            key,
            now: None,
        }) {
            Decision::Allow(g) => g,
            Decision::Deny(r) => panic!("denied {a:?} {o:?}: {r:?}"),
        }
    }
}

fn kind<T>(r: Result<T, Error>) -> ErrorKind {
    r.err().expect("expected an error").kind()
}

const KEMS: [Algorithm; 3] = [
    Algorithm::MlKem512,
    Algorithm::MlKem768,
    Algorithm::MlKem1024,
];
const DSAS: [Algorithm; 3] = [Algorithm::MlDsa44, Algorithm::MlDsa65, Algorithm::MlDsa87];

#[test]
fn research_class_and_isolation_from_operational_policy() {
    let q = OqsProvider::initialize().unwrap();
    assert_eq!(q.identity().class, ProviderClass::Research);
    assert_eq!(q.identity().id, LIBOQS);
    // The built-in operational policy must never authorize liboqs.
    let desc = ProviderDescriptor {
        id: LIBOQS,
        version: q.identity().implementation_version,
        class: ProviderClass::Research,
        capabilities: q.capabilities().to_vec(),
    };
    let op = policy::default_operational();
    for a in [Algorithm::MlKem768, Algorithm::MlDsa65] {
        match op.evaluate(&Request {
            algorithm: a,
            operation: Operation::GenerateKey,
            provider: &desc,
            key: None,
            now: None,
        }) {
            Decision::Deny(r) => assert!(
                matches!(r, policy::DenyReason::ProviderNotAuthorized),
                "{r:?}"
            ),
            Decision::Allow(_) => panic!("operational policy authorized the research provider"),
        }
    }
    // A Research-mode policy cannot list an Operational provider and vice versa (policy validation).
    let bad = Policy::new(PolicyDocument {
        id: "x".into(),
        version: 1,
        mode: Mode::Operational,
        min_category: 1,
        providers: vec![ProviderRequirement {
            id: LIBOQS,
            class: ProviderClass::Research,
            accepted: ANY,
        }],
        rules: vec![],
        allow_seal_with_imported_symmetric_key: false,
        not_after: None,
    });
    assert!(bad.is_err());
}

#[test]
fn kem_round_trip_negative_and_implicit_rejection() {
    let q = OqsProvider::initialize().unwrap();
    let m = Minter::new(q.as_ref(), Mode::Research);
    let kem = q.kem().unwrap();
    for a in KEMS {
        let (ek_len, _, ct_len, _) = sizes::mlkem_sizes(a).unwrap();
        let kp = kem.generate(&m.g(a, Operation::GenerateKey), a).unwrap();
        let (ct, ss) = kem
            .encapsulate(&m.g(a, Operation::Encapsulate), kp.public.as_ref())
            .unwrap();
        assert_eq!(ct.len(), ct_len);
        let ss2 = kem
            .decapsulate(&m.g(a, Operation::Decapsulate), kp.private.as_ref(), &ct)
            .unwrap();
        assert_eq!(ss.expose_secret(), ss2.expose_secret());
        let ek = kem
            .export_encapsulation_key(&m.g(a, Operation::ExportPublicKey), kp.public.as_ref())
            .unwrap();
        assert_eq!(ek.len(), ek_len);
        assert_eq!(
            kind(kem.import_encapsulation_key(
                &m.g(a, Operation::ImportPublicKey),
                a,
                &ek[..ek_len - 1]
            )),
            ErrorKind::InvalidInputLength
        );
        assert_eq!(
            kind(kem.decapsulate(
                &m.g(a, Operation::Decapsulate),
                kp.private.as_ref(),
                &ct[..ct_len - 1]
            )),
            ErrorKind::InvalidInputLength
        );
        let mut t = ct.clone();
        t[ct_len / 2] ^= 1;
        let s1 = kem
            .decapsulate(&m.g(a, Operation::Decapsulate), kp.private.as_ref(), &t)
            .unwrap();
        assert_ne!(s1.expose_secret(), ss.expose_secret());
        assert_eq!(
            kind(kem.export_decapsulation_key_seed(
                &m.g(a, Operation::ExportPrivateKey),
                kp.private.as_ref()
            )),
            ErrorKind::UnsupportedOperation
        );
        // seed import (derandomized keygen) then export returns the same seed
        let seed = Secret::new([7u8; 64]);
        let dk = kem
            .import_decapsulation_key_seed(&m.g(a, Operation::ImportPrivateKey), a, &seed)
            .unwrap();
        let back = kem
            .export_decapsulation_key_seed(&m.g(a, Operation::ExportPrivateKey), dk.as_ref())
            .unwrap();
        assert_eq!(back.expose_secret(), seed.expose_secret());
    }
}

#[test]
fn dsa_round_trip_and_f1_short_signature_is_rejected_before_liboqs() {
    let q = OqsProvider::initialize().unwrap();
    let m = Minter::new(q.as_ref(), Mode::Research);
    let sig = q.signature().unwrap();
    let ctx = SignatureContext::new(b"ctx").unwrap();
    for a in DSAS {
        let (_, _, sig_len) = sizes::mldsa_sizes(a).unwrap();
        let kp = sig.generate(&m.g(a, Operation::GenerateKey), a).unwrap();
        let s = sig
            .sign(
                &m.g(a, Operation::Sign),
                kp.private.as_ref(),
                b"hello",
                &ctx,
            )
            .unwrap();
        assert_eq!(s.len(), sig_len);
        let v = |msg: &[u8], c: &SignatureContext, x: &[u8]| {
            sig.verify(&m.g(a, Operation::Verify), kp.public.as_ref(), msg, c, x)
        };
        assert!(v(b"hello", &ctx, &s).is_ok());
        assert_eq!(kind(v(b"hellp", &ctx, &s)), ErrorKind::InvalidSignature);
        assert_eq!(
            kind(v(b"hello", &SignatureContext::new(b"other").unwrap(), &s)),
            ErrorKind::InvalidSignature
        );
        assert_eq!(
            kind(v(b"hello", &ctx, &vec![0u8; sig_len])),
            ErrorKind::InvalidSignature
        );
        for pos in [0, sig_len / 2, sig_len - 1] {
            let mut t = s.clone();
            t[pos] ^= 1;
            assert_eq!(kind(v(b"hello", &ctx, &t)), ErrorKind::InvalidSignature);
        }
        assert_eq!(kind(v(b"hello", &ctx, &[])), ErrorKind::InvalidInputLength);
        assert_eq!(
            kind(v(b"hello", &ctx, &s[..sig_len - 1])),
            ErrorKind::InvalidInputLength
        );
        // liboqs has no seed-based ML-DSA keygen: the capability must not be reported (so no grant can exist).
        assert!(!q.capabilities().contains(&(a, Operation::ImportPrivateKey)));
        assert!(!q.capabilities().contains(&(a, Operation::ExportPrivateKey)));
    }
}

#[test]
fn foreign_handle_is_provider_mismatch() {
    let q = OqsProvider::initialize().unwrap();
    let m = Minter::new(q.as_ref(), Mode::Research);
    let o = OpenSslProvider::initialize().unwrap();
    let mo = Minter::new(o.as_ref(), Mode::Operational);
    let a = Algorithm::MlKem768;
    let okp = o
        .kem()
        .unwrap()
        .generate(&mo.g(a, Operation::GenerateKey), a)
        .unwrap();
    assert_eq!(
        kind(
            q.kem()
                .unwrap()
                .encapsulate(&m.g(a, Operation::Encapsulate), okp.public.as_ref())
        ),
        ErrorKind::ProviderMismatch
    );
    let qkp = q
        .kem()
        .unwrap()
        .generate(&m.g(a, Operation::GenerateKey), a)
        .unwrap();
    assert_eq!(
        kind(
            o.kem()
                .unwrap()
                .encapsulate(&mo.g(a, Operation::Encapsulate), qkp.public.as_ref())
        ),
        ErrorKind::ProviderMismatch
    );
    assert_eq!(OPENSSL.0, "openssl");
}

#[test]
fn cross_provider_ml_kem_interoperability() {
    let q = OqsProvider::initialize().unwrap();
    let mq = Minter::new(q.as_ref(), Mode::Research);
    let o = OpenSslProvider::initialize().unwrap();
    let mo = Minter::new(o.as_ref(), Mode::Operational);
    for a in KEMS {
        // OpenSSL key pair; liboqs encapsulates to the exported public key; OpenSSL decapsulates.
        let okp = o
            .kem()
            .unwrap()
            .generate(&mo.g(a, Operation::GenerateKey), a)
            .unwrap();
        let ek = o
            .kem()
            .unwrap()
            .export_encapsulation_key(&mo.g(a, Operation::ExportPublicKey), okp.public.as_ref())
            .unwrap();
        let qek = q
            .kem()
            .unwrap()
            .import_encapsulation_key(&mq.g(a, Operation::ImportPublicKey), a, &ek)
            .unwrap();
        let (ct, s_q) = q
            .kem()
            .unwrap()
            .encapsulate(&mq.g(a, Operation::Encapsulate), qek.as_ref())
            .unwrap();
        let s_o = o
            .kem()
            .unwrap()
            .decapsulate(&mo.g(a, Operation::Decapsulate), okp.private.as_ref(), &ct)
            .unwrap();
        assert_eq!(
            s_q.expose_secret(),
            s_o.expose_secret(),
            "{a:?}: liboqs->OpenSSL"
        );
        // Reverse direction.
        let qkp = q
            .kem()
            .unwrap()
            .generate(&mq.g(a, Operation::GenerateKey), a)
            .unwrap();
        let qpk = q
            .kem()
            .unwrap()
            .export_encapsulation_key(&mq.g(a, Operation::ExportPublicKey), qkp.public.as_ref())
            .unwrap();
        let oek = o
            .kem()
            .unwrap()
            .import_encapsulation_key(&mo.g(a, Operation::ImportPublicKey), a, &qpk)
            .unwrap();
        let (ct2, s_o2) = o
            .kem()
            .unwrap()
            .encapsulate(&mo.g(a, Operation::Encapsulate), oek.as_ref())
            .unwrap();
        let s_q2 = q
            .kem()
            .unwrap()
            .decapsulate(&mq.g(a, Operation::Decapsulate), qkp.private.as_ref(), &ct2)
            .unwrap();
        assert_eq!(
            s_o2.expose_secret(),
            s_q2.expose_secret(),
            "{a:?}: OpenSSL->liboqs"
        );
        // Same seed in both providers yields the same public key (derandomized liboqs keygen vs OpenSSL seed import).
        let seed = Secret::new([0x5au8; 64]);
        let ok = o
            .kem()
            .unwrap()
            .import_decapsulation_key_seed(&mo.g(a, Operation::ImportPrivateKey), a, &seed)
            .unwrap();
        let qk = q
            .kem()
            .unwrap()
            .import_decapsulation_key_seed(&mq.g(a, Operation::ImportPrivateKey), a, &seed)
            .unwrap();
        let pk_o = o
            .kem()
            .unwrap()
            .export_encapsulation_key(&mo.g(a, Operation::ExportPublicKey), ok.as_ref())
            .unwrap();
        let pk_q = q
            .kem()
            .unwrap()
            .export_encapsulation_key(&mq.g(a, Operation::ExportPublicKey), qk.as_ref())
            .unwrap();
        assert_eq!(
            pk_o, pk_q,
            "{a:?}: seed-derived public keys differ between providers"
        );
    }
}

#[test]
fn cross_provider_ml_dsa_interoperability() {
    let q = OqsProvider::initialize().unwrap();
    let mq = Minter::new(q.as_ref(), Mode::Research);
    let o = OpenSslProvider::initialize().unwrap();
    let mo = Minter::new(o.as_ref(), Mode::Operational);
    let ctxs = [
        SignatureContext::new(b"nokitty/interop").unwrap(),
        SignatureContext::empty_for_interoperability(),
    ];
    for a in DSAS {
        for ctx in &ctxs {
            // OpenSSL signs, liboqs verifies.
            let okp = o
                .signature()
                .unwrap()
                .generate(&mo.g(a, Operation::GenerateKey), a)
                .unwrap();
            let s = o
                .signature()
                .unwrap()
                .sign(
                    &mo.g(a, Operation::Sign),
                    okp.private.as_ref(),
                    b"interop",
                    ctx,
                )
                .unwrap();
            let pk = o
                .signature()
                .unwrap()
                .export_verification_key(&mo.g(a, Operation::ExportPublicKey), okp.public.as_ref())
                .unwrap();
            let qpk = q
                .signature()
                .unwrap()
                .import_verification_key(&mq.g(a, Operation::ImportPublicKey), a, &pk)
                .unwrap();
            q.signature()
                .unwrap()
                .verify(
                    &mq.g(a, Operation::Verify),
                    qpk.as_ref(),
                    b"interop",
                    ctx,
                    &s,
                )
                .unwrap();
            assert_eq!(
                kind(q.signature().unwrap().verify(
                    &mq.g(a, Operation::Verify),
                    qpk.as_ref(),
                    b"interoq",
                    ctx,
                    &s
                )),
                ErrorKind::InvalidSignature
            );
            // liboqs signs, OpenSSL verifies.
            let qkp = q
                .signature()
                .unwrap()
                .generate(&mq.g(a, Operation::GenerateKey), a)
                .unwrap();
            let s2 = q
                .signature()
                .unwrap()
                .sign(
                    &mq.g(a, Operation::Sign),
                    qkp.private.as_ref(),
                    b"interop",
                    ctx,
                )
                .unwrap();
            let qpk2 = q
                .signature()
                .unwrap()
                .export_verification_key(&mq.g(a, Operation::ExportPublicKey), qkp.public.as_ref())
                .unwrap();
            let opk = o
                .signature()
                .unwrap()
                .import_verification_key(&mo.g(a, Operation::ImportPublicKey), a, &qpk2)
                .unwrap();
            o.signature()
                .unwrap()
                .verify(
                    &mo.g(a, Operation::Verify),
                    opk.as_ref(),
                    b"interop",
                    ctx,
                    &s2,
                )
                .unwrap();
        }
    }
}

#[allow(dead_code)]
fn _assert_object_safe(_: &dyn KeyHandle) {}
