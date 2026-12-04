//! Executable verification of `nokitty-openssl` against the contract (`OPUS_TO_SONNET_CONTRACT.md` §13-§14).
//!
//! The provider needs OpenSSL >= 3.5 at runtime. Tests that need it are `#[ignore]`d so that a plain
//! `cargo test` on a host with an older OpenSSL does not claim to have run them. Run them with
//! `cargo test -p nokitty-openssl -- --include-ignored` against an accepted OpenSSL (see
//! `scripts/provider-verify.sh`). `version_gate_is_consistent` always runs.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::needless_pass_by_value,
    clippy::items_after_statements,
    clippy::unreadable_literal
)]

use nokitty_core::errors::{Error, ErrorKind};
use nokitty_core::ids::{Algorithm, Operation};
use nokitty_core::key_lifecycle::KeyState;
use nokitty_core::policy::{
    Decision, Effect, Grant, KeyContext, KeyOrigin, Mode, OPENSSL, OPENSSL_ACCEPTED, Policy,
    PolicyDocument, ProviderClass, ProviderDescriptor, ProviderRequirement, Request, Rule,
};
use nokitty_core::provider::{KeyHandle, Provider, Secret, SignatureContext};
use nokitty_core::sizes;
use nokitty_openssl::OpenSslProvider;
use std::sync::Arc;

const KAT: &str = include_str!("vectors/kat_subset.txt");

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn kat(kind: &str, alg: &str) -> std::collections::HashMap<String, Vec<u8>> {
    KAT.lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| l.split('|').collect::<Vec<_>>())
        .find(|f| f[0] == kind && f[1] == alg)
        .unwrap_or_else(|| panic!("vector {kind} {alg} missing"))[2..]
        .iter()
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap();
            (k.to_string(), hex(v))
        })
        .collect()
}

struct Env {
    p: Arc<OpenSslProvider>,
    policy: Policy,
    desc: ProviderDescriptor,
}

fn env() -> Env {
    let p = OpenSslProvider::initialize().expect("provider initialization");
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
    let policy = Policy::new(PolicyDocument {
        id: "test".into(),
        version: 1,
        mode: Mode::Operational,
        min_category: 1,
        providers: vec![ProviderRequirement {
            id: OPENSSL,
            class: ProviderClass::Operational,
            accepted: OPENSSL_ACCEPTED,
        }],
        rules,
        allow_seal_with_imported_symmetric_key: true,
        not_after: None,
    })
    .unwrap();
    let desc = ProviderDescriptor {
        id: OPENSSL,
        version: p.identity().implementation_version,
        class: ProviderClass::Operational,
        capabilities: p.capabilities().to_vec(),
    };
    Env { p, policy, desc }
}

impl Env {
    fn g(&self, alg: Algorithm, op: Operation) -> Grant {
        let needs = !matches!(
            op,
            Operation::GenerateKey
                | Operation::ImportPublicKey
                | Operation::ImportPrivateKey
                | Operation::Digest
        );
        let key = needs.then_some(KeyContext {
            algorithm: alg,
            state: KeyState::Active,
            origin: KeyOrigin::Generated,
        });
        match self.policy.evaluate(&Request {
            algorithm: alg,
            operation: op,
            provider: &self.desc,
            key,
            now: None,
        }) {
            Decision::Allow(g) => g,
            Decision::Deny(r) => panic!("grant denied for {alg:?} {op:?}: {r:?}"),
        }
    }
}

fn kind<T>(r: Result<T, Error>) -> ErrorKind {
    match r {
        Ok(_) => panic!("expected an error, got Ok"),
        Err(e) => e.kind(),
    }
}

const KEMS: [Algorithm; 3] = [
    Algorithm::MlKem512,
    Algorithm::MlKem768,
    Algorithm::MlKem1024,
];
const DSAS: [Algorithm; 3] = [Algorithm::MlDsa44, Algorithm::MlDsa65, Algorithm::MlDsa87];

fn alg_name(a: Algorithm) -> &'static str {
    match a {
        Algorithm::MlKem512 => "ML-KEM-512",
        Algorithm::MlKem768 => "ML-KEM-768",
        Algorithm::MlKem1024 => "ML-KEM-1024",
        Algorithm::MlDsa44 => "ML-DSA-44",
        Algorithm::MlDsa65 => "ML-DSA-65",
        _ => "ML-DSA-87",
    }
}

#[test]
fn version_gate_is_consistent() {
    // Always runs. Either the runtime is accepted and initialization succeeds, or it is rejected with
    // exactly ProviderVersionRejected. No other outcome is acceptable.
    match OpenSslProvider::initialize() {
        Ok(p) => {
            let v = p.identity().implementation_version;
            assert!(
                OPENSSL_ACCEPTED.iter().any(|r| r.contains(v)),
                "initialized on an unaccepted version {v:?}"
            );
            assert_eq!(p.identity().class, ProviderClass::Operational);
        }
        Err(e) => assert_eq!(
            e.kind(),
            ErrorKind::ProviderVersionRejected,
            "unexpected init failure: {e}"
        ),
    }
}

#[test]
#[ignore = "requires OpenSSL >= 3.5 at runtime"]
fn capabilities_reported_after_selftest() {
    let e = env();
    let caps = e.p.capabilities();
    for a in KEMS {
        for o in [
            Operation::GenerateKey,
            Operation::Encapsulate,
            Operation::Decapsulate,
            Operation::ExportPrivateKey,
        ] {
            assert!(caps.contains(&(a, o)), "{a:?} {o:?} missing");
        }
    }
    for a in DSAS {
        for o in [
            Operation::GenerateKey,
            Operation::Sign,
            Operation::Verify,
            Operation::ExportPrivateKey,
        ] {
            assert!(caps.contains(&(a, o)), "{a:?} {o:?} missing");
        }
    }
    for a in [
        Algorithm::Sha256,
        Algorithm::Sha384,
        Algorithm::Sha512,
        Algorithm::Sha3_256,
        Algorithm::Sha3_512,
        Algorithm::Shake128,
        Algorithm::Shake256,
    ] {
        assert!(caps.contains(&(a, Operation::Digest)));
    }
    for a in [
        Algorithm::HkdfSha256,
        Algorithm::HkdfSha384,
        Algorithm::HkdfSha512,
    ] {
        assert!(caps.contains(&(a, Operation::Derive)));
    }
    assert!(caps.contains(&(Algorithm::Aes256Gcm, Operation::Seal)));
    // Nothing outside the contract's scope is reported.
    for (a, _) in caps {
        assert!(
            !matches!(
                a,
                Algorithm::X25519 | Algorithm::Ed25519 | Algorithm::X25519MlKem768
            ) && sizes::slhdsa_sizes(*a).is_none()
        );
    }
}

#[test]
#[ignore = "requires OpenSSL >= 3.5 at runtime"]
fn ml_kem_acvp_keygen_from_seed() {
    let e = env();
    let kem = e.p.kem().unwrap();
    for a in KEMS {
        let v = kat("kem-keygen", alg_name(a));
        let seed = Secret::new(<[u8; 64]>::try_from(v["seed"].as_slice()).unwrap());
        let dk = kem
            .import_decapsulation_key_seed(&e.g(a, Operation::ImportPrivateKey), a, &seed)
            .unwrap();
        // Public key derived from the seed must equal the ACVP expected public key. Export it via a
        // keypair-free path: encapsulate against the re-imported public key and decapsulate with dk.
        let back = kem
            .export_decapsulation_key_seed(&e.g(a, Operation::ExportPrivateKey), dk.as_ref())
            .unwrap();
        assert_eq!(
            back.expose_secret(),
            seed.expose_secret(),
            "{a:?}: seed not retained"
        );
        let ek = kem
            .import_encapsulation_key(&e.g(a, Operation::ImportPublicKey), a, &v["pub"])
            .unwrap();
        let (ct, ss) = kem
            .encapsulate(&e.g(a, Operation::Encapsulate), ek.as_ref())
            .unwrap();
        let ss2 = kem
            .decapsulate(&e.g(a, Operation::Decapsulate), dk.as_ref(), &ct)
            .unwrap();
        assert_eq!(
            ss.expose_secret(),
            ss2.expose_secret(),
            "{a:?}: ACVP public key does not match the key derived from the ACVP seed"
        );
    }
}

#[test]
#[ignore = "requires OpenSSL >= 3.5 at runtime"]
fn ml_kem_negative_suite() {
    let e = env();
    let kem = e.p.kem().unwrap();
    for a in KEMS {
        let (ek_len, _, ct_len, _) = sizes::mlkem_sizes(a).unwrap();
        let k = sizes::mlkem_params(a).unwrap().0;
        let kp = kem.generate(&e.g(a, Operation::GenerateKey), a).unwrap();
        let ek = kem
            .export_encapsulation_key(&e.g(a, Operation::ExportPublicKey), kp.public.as_ref())
            .unwrap();
        assert_eq!(ek.len(), ek_len);
        // wrong-length key
        assert_eq!(
            kind(kem.import_encapsulation_key(
                &e.g(a, Operation::ImportPublicKey),
                a,
                &ek[..ek_len - 1]
            )),
            ErrorKind::InvalidInputLength
        );
        assert_eq!(
            kind(kem.import_encapsulation_key(
                &e.g(a, Operation::ImportPublicKey),
                a,
                &[ek.clone(), vec![0]].concat()
            )),
            ErrorKind::InvalidInputLength
        );
        // coefficient equal to 3329 at index 0 and at the last index (FIPS 203 section 7.2)
        let mut bad0 = ek.clone();
        bad0[0] = 0x01;
        bad0[1] = 0x0D;
        bad0[2] = 0x00;
        assert_eq!(
            kind(kem.import_encapsulation_key(&e.g(a, Operation::ImportPublicKey), a, &bad0)),
            ErrorKind::InvalidKey
        );
        let mut badl = ek.clone();
        let o = 384 * k - 3;
        badl[o] = 0x00;
        badl[o + 1] = 0x10;
        badl[o + 2] = 0xD0;
        assert_eq!(
            kind(kem.import_encapsulation_key(&e.g(a, Operation::ImportPublicKey), a, &badl)),
            ErrorKind::InvalidKey
        );
        // wrong-length ciphertext
        let (ct, ss) = kem
            .encapsulate(&e.g(a, Operation::Encapsulate), kp.public.as_ref())
            .unwrap();
        assert_eq!(ct.len(), ct_len);
        assert_eq!(
            kind(kem.decapsulate(
                &e.g(a, Operation::Decapsulate),
                kp.private.as_ref(),
                &ct[..ct_len - 1]
            )),
            ErrorKind::InvalidInputLength
        );
        assert_eq!(
            kind(kem.decapsulate(&e.g(a, Operation::Decapsulate), kp.private.as_ref(), &[])),
            ErrorKind::InvalidInputLength
        );
        // tampered ciphertext: implicit rejection returns Ok with a different, deterministic secret
        let mut t = ct.clone();
        t[ct_len / 2] ^= 1;
        let s1 = kem
            .decapsulate(&e.g(a, Operation::Decapsulate), kp.private.as_ref(), &t)
            .unwrap();
        let s2 = kem
            .decapsulate(&e.g(a, Operation::Decapsulate), kp.private.as_ref(), &t)
            .unwrap();
        assert_ne!(
            s1.expose_secret(),
            ss.expose_secret(),
            "tampered ciphertext yielded the genuine secret"
        );
        assert_eq!(
            s1.expose_secret(),
            s2.expose_secret(),
            "implicit rejection must be deterministic"
        );
        // decapsulation with a public-key handle is a usage violation
        assert_eq!(
            kind(kem.decapsulate(&e.g(a, Operation::Decapsulate), kp.public.as_ref(), &ct)),
            ErrorKind::KeyUsageViolation
        );
        // seed export from a public handle
        assert_eq!(
            kind(kem.export_decapsulation_key_seed(
                &e.g(a, Operation::ExportPrivateKey),
                kp.public.as_ref()
            )),
            ErrorKind::KeyUsageViolation
        );
    }
}

#[test]
#[ignore = "requires OpenSSL >= 3.5 at runtime"]
fn ml_dsa_acvp_keygen_and_roundtrip() {
    let e = env();
    let sig = e.p.signature().unwrap();
    let ctx = SignatureContext::new(b"nokitty-test").unwrap();
    for a in DSAS {
        let v = kat("sig-keygen", alg_name(a));
        let seed = Secret::new(<[u8; 32]>::try_from(v["seed"].as_slice()).unwrap());
        let sk = sig
            .import_signing_key_seed(&e.g(a, Operation::ImportPrivateKey), a, &seed)
            .unwrap();
        let s = sig
            .sign(&e.g(a, Operation::Sign), sk.as_ref(), b"msg", &ctx)
            .unwrap();
        let pk = sig
            .import_verification_key(&e.g(a, Operation::ImportPublicKey), a, &v["pub"])
            .unwrap();
        // The ACVP public key must verify a signature made by the key derived from the ACVP seed.
        sig.verify(&e.g(a, Operation::Verify), pk.as_ref(), b"msg", &ctx, &s)
            .unwrap();
        let back = sig
            .export_signing_key_seed(&e.g(a, Operation::ExportPrivateKey), sk.as_ref())
            .unwrap();
        assert_eq!(back.expose_secret(), seed.expose_secret());
        let exported =
            sig.export_verification_key(&e.g(a, Operation::ExportPublicKey), sk.as_ref());
        // Exporting the public key from a private handle is permitted; it must equal the ACVP value.
        assert_eq!(
            exported.unwrap(),
            v["pub"],
            "{a:?}: public key differs from ACVP"
        );
    }
}

#[test]
#[ignore = "requires OpenSSL >= 3.5 at runtime"]
fn ml_dsa_negative_suite() {
    let e = env();
    let sig = e.p.signature().unwrap();
    let ctx = SignatureContext::new(b"ctx-a").unwrap();
    for a in DSAS {
        let (pk_len, _, sig_len) = sizes::mldsa_sizes(a).unwrap();
        let kp = sig.generate(&e.g(a, Operation::GenerateKey), a).unwrap();
        let v = |m: &[u8], c: &SignatureContext, s: &[u8]| {
            sig.verify(&e.g(a, Operation::Verify), kp.public.as_ref(), m, c, s)
        };
        let s = sig
            .sign(
                &e.g(a, Operation::Sign),
                kp.private.as_ref(),
                b"hello",
                &ctx,
            )
            .unwrap();
        assert_eq!(s.len(), sig_len);
        assert!(v(b"hello", &ctx, &s).is_ok());
        // hedged signing: two signatures over the same input differ
        let s2 = sig
            .sign(
                &e.g(a, Operation::Sign),
                kp.private.as_ref(),
                b"hello",
                &ctx,
            )
            .unwrap();
        assert_ne!(s, s2, "signing must be hedged");
        assert!(v(b"hello", &ctx, &s2).is_ok());
        // wrong context, wrong message
        let other = SignatureContext::new(b"ctx-b").unwrap();
        assert_eq!(kind(v(b"hello", &other, &s)), ErrorKind::InvalidSignature);
        assert_eq!(kind(v(b"hellp", &ctx, &s)), ErrorKind::InvalidSignature);
        // empty-context signatures verify only with the explicit interoperability constructor
        let empty = SignatureContext::empty_for_interoperability();
        assert_eq!(kind(v(b"hello", &empty, &s)), ErrorKind::InvalidSignature);
        let se = sig
            .sign(
                &e.g(a, Operation::Sign),
                kp.private.as_ref(),
                b"hello",
                &empty,
            )
            .unwrap();
        assert!(v(b"hello", &empty, &se).is_ok());
        // one flipped bit at start, middle and end
        for pos in [0, sig_len / 2, sig_len - 1] {
            let mut t = s.clone();
            t[pos] ^= 0x01;
            assert_eq!(
                kind(v(b"hello", &ctx, &t)),
                ErrorKind::InvalidSignature,
                "flip at {pos}"
            );
        }
        // all-zero signature of the correct length; wrong lengths
        assert_eq!(
            kind(v(b"hello", &ctx, &vec![0u8; sig_len])),
            ErrorKind::InvalidSignature
        );
        assert_eq!(
            kind(v(b"hello", &ctx, &s[..sig_len - 1])),
            ErrorKind::InvalidInputLength
        );
        assert_eq!(kind(v(b"hello", &ctx, &[])), ErrorKind::InvalidInputLength);
        // wrong-length public key
        let pk = sig
            .export_verification_key(&e.g(a, Operation::ExportPublicKey), kp.public.as_ref())
            .unwrap();
        assert_eq!(pk.len(), pk_len);
        assert_eq!(
            kind(sig.import_verification_key(
                &e.g(a, Operation::ImportPublicKey),
                a,
                &pk[..pk_len - 1]
            )),
            ErrorKind::InvalidInputLength
        );
        // key for a different parameter set: the signature length differs, so the provider is never reached
        let other_alg = if a == Algorithm::MlDsa65 {
            Algorithm::MlDsa87
        } else {
            Algorithm::MlDsa65
        };
        let okp = sig
            .generate(&e.g(other_alg, Operation::GenerateKey), other_alg)
            .unwrap();
        assert_eq!(
            kind(sig.verify(
                &e.g(other_alg, Operation::Verify),
                okp.public.as_ref(),
                b"hello",
                &ctx,
                &s
            )),
            ErrorKind::InvalidInputLength
        );
        // signing with a public handle
        assert_eq!(
            kind(sig.sign(&e.g(a, Operation::Sign), kp.public.as_ref(), b"x", &ctx)),
            ErrorKind::KeyUsageViolation
        );
    }
}

#[test]
#[ignore = "requires OpenSSL >= 3.5 at runtime"]
fn grants_and_foreign_handles() {
    let e = env();
    let kem = e.p.kem().unwrap();
    let sig = e.p.signature().unwrap();
    let a = Algorithm::MlKem768;
    let kp = kem.generate(&e.g(a, Operation::GenerateKey), a).unwrap();
    // A grant for a different operation or algorithm must be refused before any provider work.
    assert_eq!(
        kind(kem.decapsulate(
            &e.g(a, Operation::Encapsulate),
            kp.private.as_ref(),
            &[0; 1088]
        )),
        ErrorKind::PolicyDenied
    );
    assert_eq!(
        kind(kem.generate(&e.g(Algorithm::MlKem1024, Operation::GenerateKey), a)),
        ErrorKind::PolicyDenied
    );
    // A handle from another provider is ProviderMismatch (not a downcast panic, not a silent conversion).
    struct Foreign;
    impl KeyHandle for Foreign {
        fn algorithm(&self) -> Algorithm {
            Algorithm::MlKem768
        }
        fn provider(&self) -> nokitty_core::policy::ProviderId {
            nokitty_core::policy::LIBOQS
        }
        fn kind(&self) -> nokitty_core::provider::KeyKind {
            nokitty_core::provider::KeyKind::Public
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }
    assert_eq!(
        kind(kem.encapsulate(&e.g(a, Operation::Encapsulate), &Foreign)),
        ErrorKind::ProviderMismatch
    );
    // A handle claiming OpenSSL but of the wrong concrete type is also ProviderMismatch.
    struct Impostor;
    impl KeyHandle for Impostor {
        fn algorithm(&self) -> Algorithm {
            Algorithm::MlKem768
        }
        fn provider(&self) -> nokitty_core::policy::ProviderId {
            OPENSSL
        }
        fn kind(&self) -> nokitty_core::provider::KeyKind {
            nokitty_core::provider::KeyKind::Public
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }
    assert_eq!(
        kind(kem.encapsulate(&e.g(a, Operation::Encapsulate), &Impostor)),
        ErrorKind::ProviderMismatch
    );
    let _ = sig;
}

#[test]
#[ignore = "requires OpenSSL >= 3.5 at runtime"]
fn aead_suite() {
    let e = env();
    let aead = e.p.aead().unwrap();
    let a = Algorithm::Aes256Gcm;
    let k = aead
        .generate_key(&e.g(a, Operation::GenerateKey), a)
        .unwrap();
    let pt = b"attack at dawn".to_vec();
    let s = aead
        .seal(&e.g(a, Operation::Seal), k.as_ref(), b"aad", &pt)
        .unwrap();
    assert_eq!(s.ciphertext.len(), pt.len());
    let open = |n: &[u8; 12], aad: &[u8], ct: &[u8], t: &[u8; 16]| {
        aead.open(&e.g(a, Operation::Open), k.as_ref(), n, aad, ct, t)
    };
    assert_eq!(
        open(&s.nonce, b"aad", &s.ciphertext, &s.tag)
            .unwrap()
            .expose_secret(),
        &pt
    );
    // distinct nonces across calls (random 96-bit construction; collision is not expected here)
    let s2 = aead
        .seal(&e.g(a, Operation::Seal), k.as_ref(), b"aad", &pt)
        .unwrap();
    assert_ne!(s.nonce, s2.nonce);
    // tamper suite: every case must be AuthenticationFailed and yield no plaintext
    assert_eq!(
        kind(open(&s.nonce, b"aae", &s.ciphertext, &s.tag)),
        ErrorKind::AuthenticationFailed
    );
    assert_eq!(
        kind(open(&s.nonce, b"", &s.ciphertext, &s.tag)),
        ErrorKind::AuthenticationFailed
    );
    let mut n = s.nonce;
    n[0] ^= 1;
    assert_eq!(
        kind(open(&n, b"aad", &s.ciphertext, &s.tag)),
        ErrorKind::AuthenticationFailed
    );
    for pos in [0, pt.len() / 2, pt.len() - 1] {
        let mut c = s.ciphertext.clone();
        c[pos] ^= 1;
        assert_eq!(
            kind(open(&s.nonce, b"aad", &c, &s.tag)),
            ErrorKind::AuthenticationFailed
        );
    }
    for pos in [0, 8, 15] {
        let mut t = s.tag;
        t[pos] ^= 1;
        assert_eq!(
            kind(open(&s.nonce, b"aad", &s.ciphertext, &t)),
            ErrorKind::AuthenticationFailed
        );
    }
    assert_eq!(
        kind(open(
            &s.nonce,
            b"aad",
            &s.ciphertext[..pt.len() - 1],
            &s.tag
        )),
        ErrorKind::AuthenticationFailed
    );
    // wrong key
    let k2 = aead
        .generate_key(&e.g(a, Operation::GenerateKey), a)
        .unwrap();
    assert_eq!(
        kind(aead.open(
            &e.g(a, Operation::Open),
            k2.as_ref(),
            &s.nonce,
            b"aad",
            &s.ciphertext,
            &s.tag
        )),
        ErrorKind::AuthenticationFailed
    );
    // empty plaintext round trip
    let se = aead
        .seal(&e.g(a, Operation::Seal), k.as_ref(), b"", b"")
        .unwrap();
    assert!(
        open(&se.nonce, b"", &[], &se.tag)
            .unwrap()
            .expose_secret()
            .is_empty()
    );
    // McGrew-Viega test case 16 through the imported-key path is covered by the initialization self-test.
}

#[test]
#[ignore = "requires OpenSSL >= 3.5 at runtime"]
fn digest_and_hkdf_known_answers() {
    let e = env();
    let d = e.p.digest().unwrap();
    for (alg, name) in [
        (Algorithm::Sha256, "SHA256"),
        (Algorithm::Sha384, "SHA384"),
        (Algorithm::Sha512, "SHA512"),
        (Algorithm::Sha3_256, "SHA3-256"),
        (Algorithm::Sha3_512, "SHA3-512"),
    ] {
        let v = kat("hash", name);
        let mut h = d.hasher(&e.g(alg, Operation::Digest), alg).unwrap();
        // incremental absorption in two parts must equal one-shot
        let m = &v["msg"];
        let (x, y) = m.split_at(m.len() / 2);
        h.update(x).unwrap();
        h.update(y).unwrap();
        assert_eq!(h.finish(v["out"].len()).unwrap(), v["out"], "{name}");
        // fixed-output hashes reject a different output length
        let h = d.hasher(&e.g(alg, Operation::Digest), alg).unwrap();
        assert_eq!(
            kind(h.finish(v["out"].len() + 1)),
            ErrorKind::InvalidInputLength
        );
    }
    for (alg, name) in [
        (Algorithm::Shake128, "SHAKE128"),
        (Algorithm::Shake256, "SHAKE256"),
    ] {
        let v = kat("xof", name);
        let mut h = d.hasher(&e.g(alg, Operation::Digest), alg).unwrap();
        h.update(&v["msg"]).unwrap();
        assert_eq!(h.finish(v["out"].len()).unwrap(), v["out"], "{name}");
        let h = d.hasher(&e.g(alg, Operation::Digest), alg).unwrap();
        assert_eq!(kind(h.finish(0)), ErrorKind::ResourceLimitExceeded);
    }
    let kdf = e.p.kdf().unwrap();
    let v = kat("hkdf", "HKDF-SHA256");
    let a = Algorithm::HkdfSha256;
    let okm = kdf
        .hkdf(
            &e.g(a, Operation::Derive),
            a,
            &v["ikm"],
            &v["salt"],
            &v["info"],
            42,
        )
        .unwrap();
    assert_eq!(okm.expose_secret(), &v["okm"]);
    assert_eq!(
        kind(kdf.hkdf(
            &e.g(a, Operation::Derive),
            a,
            &v["ikm"],
            &v["salt"],
            &v["info"],
            0
        )),
        ErrorKind::InvalidInputLength
    );
    assert_eq!(
        kind(kdf.hkdf(
            &e.g(a, Operation::Derive),
            a,
            &v["ikm"],
            &v["salt"],
            &v["info"],
            255 * 32 + 1
        )),
        ErrorKind::InvalidInputLength
    );
    assert!(
        kdf.hkdf(
            &e.g(a, Operation::Derive),
            a,
            &v["ikm"],
            &v["salt"],
            &v["info"],
            255 * 32
        )
        .is_ok()
    );
}

#[test]
#[ignore = "requires OpenSSL >= 3.5 at runtime"]
fn concurrent_use_of_shared_keys() {
    let e = Arc::new(env());
    let a = Algorithm::MlDsa65;
    let sig = e.p.signature().unwrap();
    let kp = sig.generate(&e.g(a, Operation::GenerateKey), a).unwrap();
    let ctx = SignatureContext::new(b"threads").unwrap();
    let s = sig
        .sign(&e.g(a, Operation::Sign), kp.private.as_ref(), b"m", &ctx)
        .unwrap();
    let pk: Arc<Box<dyn KeyHandle>> = Arc::new(kp.public);
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let (e, pk, s, ctx) = (Arc::clone(&e), Arc::clone(&pk), s.clone(), ctx.clone());
            std::thread::spawn(move || {
                for _ in 0..50 {
                    e.p.signature()
                        .unwrap()
                        .verify(
                            &e.g(a, Operation::Verify),
                            pk.as_ref().as_ref(),
                            b"m",
                            &ctx,
                            &s,
                        )
                        .unwrap();
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
}

/// FFI review (`docs/security/FFI_REVIEW.md`): the shared-key concurrency claim also has to hold for the
/// operations that create a per-call `EVP_PKEY_CTX` from one shared `EVP_PKEY` (signing with a shared private
/// key, encapsulation and decapsulation with shared keys), not only for verification.
#[test]
#[ignore = "requires OpenSSL >= 3.5 at runtime"]
fn concurrent_sign_encapsulate_decapsulate_on_shared_keys() {
    let e = Arc::new(env());
    let da = Algorithm::MlDsa44;
    let ka = Algorithm::MlKem768;
    let sig = e.p.signature().unwrap();
    let kem = e.p.kem().unwrap();
    let dsa_kp = sig.generate(&e.g(da, Operation::GenerateKey), da).unwrap();
    let kem_kp = kem.generate(&e.g(ka, Operation::GenerateKey), ka).unwrap();
    type Shared = Arc<Box<dyn KeyHandle>>;
    let (dsa_pub, dsa_priv): (Shared, Shared) = (Arc::new(dsa_kp.public), Arc::new(dsa_kp.private));
    let (kem_pub, kem_priv): (Shared, Shared) = (Arc::new(kem_kp.public), Arc::new(kem_kp.private));
    let handles: Vec<_> = (0..8u8)
        .map(|t: u8| {
            let (e, dp, ds, kp, ks) = (
                Arc::clone(&e),
                Arc::clone(&dsa_pub),
                Arc::clone(&dsa_priv),
                Arc::clone(&kem_pub),
                Arc::clone(&kem_priv),
            );
            std::thread::spawn(move || {
                let ctx = SignatureContext::new(b"threads").unwrap();
                for i in 0..20u8 {
                    let msg = [t, i];
                    let s =
                        e.p.signature()
                            .unwrap()
                            .sign(&e.g(da, Operation::Sign), ds.as_ref().as_ref(), &msg, &ctx)
                            .unwrap();
                    e.p.signature()
                        .unwrap()
                        .verify(
                            &e.g(da, Operation::Verify),
                            dp.as_ref().as_ref(),
                            &msg,
                            &ctx,
                            &s,
                        )
                        .unwrap();
                    let kem = e.p.kem().unwrap();
                    let (ct, ss) = kem
                        .encapsulate(&e.g(ka, Operation::Encapsulate), kp.as_ref().as_ref())
                        .unwrap();
                    let ss2 = kem
                        .decapsulate(&e.g(ka, Operation::Decapsulate), ks.as_ref().as_ref(), &ct)
                        .unwrap();
                    assert_eq!(ss.expose_secret(), ss2.expose_secret());
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
}

/// Drop order (FFI review): keys created from the private library context own an `Arc` to it, so dropping the
/// provider and its policy environment before the keys must not free the context under them. A use-after-free
/// would be reported by Valgrind.
#[test]
#[ignore = "requires OpenSSL >= 3.5 at runtime"]
fn keys_outlive_the_provider() {
    let e = env();
    let a = Algorithm::MlKem512;
    let kem = e.p.kem().unwrap();
    let kp = kem.generate(&e.g(a, Operation::GenerateKey), a).unwrap();
    let da = Algorithm::MlDsa44;
    let dkp =
        e.p.signature()
            .unwrap()
            .generate(&e.g(da, Operation::GenerateKey), da)
            .unwrap();
    drop(e);
    drop(kp.private);
    drop(dkp.public);
    drop(kp.public);
    drop(dkp.private);
}

/// No `Debug` output of the provider or a secret wrapper may contain key material.
#[test]
#[ignore = "requires OpenSSL >= 3.5 at runtime"]
fn debug_output_never_contains_secret_bytes() {
    let e = env();
    let a = Algorithm::MlKem768;
    let kem = e.p.kem().unwrap();
    let seed: nokitty_core::provider::MlKemSeed = Secret::new([0xA7u8; 64]);
    let key = kem
        .import_decapsulation_key_seed(&e.g(a, Operation::ImportPrivateKey), a, &seed)
        .unwrap();
    let exported = kem
        .export_decapsulation_key_seed(&e.g(a, Operation::ExportPrivateKey), key.as_ref())
        .unwrap();
    for text in [
        format!("{:?}", e.p),
        format!("{seed:?}"),
        format!("{exported:?}"),
    ] {
        assert!(!text.contains("167"), "decimal byte leaked: {text}");
        assert!(!text.to_lowercase().contains("a7a7"), "hex leaked: {text}");
        assert!(!text.contains("0xa7"), "hex leaked: {text}");
    }
}
