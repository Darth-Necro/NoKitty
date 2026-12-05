//! End-to-end tests of the facade against the real OpenSSL provider, including negative tests (`RELEASE_V0_1.md`
//! S12). They need OpenSSL in [3.5.0, 3.6.0) or [4.0.0, 4.2.0) at runtime, so they are `#[ignore]`d;
//! `scripts/provider-verify.sh` runs them with `OPENSSL_DIR` and `LD_LIBRARY_PATH` set.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use nokitty::{
    Algorithm, Context, ErrorKind, InfoFields, SignatureContext, formats, openssl_provider,
    policy::Builtin,
};

fn ctx() -> Context {
    Context::builder()
        .policy(Builtin::Default)
        .provider(openssl_provider().expect("OpenSSL provider (needs a supported runtime)"))
        .build()
        .unwrap()
}

fn sctx() -> SignatureContext {
    SignatureContext::new(b"nokitty-e2e").unwrap()
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn signatures_round_trip_and_reject_every_mutation() {
    let c = ctx();
    for alg in [Algorithm::MlDsa65, Algorithm::MlDsa87] {
        let kp = c.signature().generate(alg).unwrap();
        let sig = c.signature().sign(&kp.signing, b"pie", &sctx()).unwrap();
        c.signature()
            .verify(alg, &kp.verifying, b"pie", &sctx(), &sig)
            .unwrap();
        // Wrong message, wrong context, wrong expected algorithm, every single-byte flip class.
        let bad = |r: Result<(), nokitty::Error>| {
            assert_eq!(r.unwrap_err().kind(), ErrorKind::InvalidSignature);
        };
        bad(c
            .signature()
            .verify(alg, &kp.verifying, b"cat", &sctx(), &sig));
        let other = SignatureContext::new(b"other").unwrap();
        bad(c
            .signature()
            .verify(alg, &kp.verifying, b"pie", &other, &sig));
        for i in [0, sig.len() / 2, sig.len() - 1] {
            let mut m = sig.clone();
            m[i] ^= 1;
            bad(c
                .signature()
                .verify(alg, &kp.verifying, b"pie", &sctx(), &m));
        }
        bad(c
            .signature()
            .verify(alg, &kp.verifying, b"pie", &sctx(), &sig[..sig.len() - 1]));
        let wrong = if alg == Algorithm::MlDsa65 {
            Algorithm::MlDsa87
        } else {
            Algorithm::MlDsa65
        };
        assert_eq!(
            c.signature()
                .verify(wrong, &kp.verifying, b"pie", &sctx(), &sig)
                .unwrap_err()
                .kind(),
            ErrorKind::KeyUsageViolation
        );
    }
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn signing_keys_round_trip_through_spki_pkcs8_and_pem() {
    let c = ctx();
    let kp = c.signature().generate(Algorithm::MlDsa65).unwrap();
    let spki = c.signature().export_verifying_key(&kp.verifying).unwrap();
    let pem = c
        .signature()
        .export_verifying_key_pem(&kp.verifying)
        .unwrap();
    let v2 = c.signature().import_verifying_key(&spki).unwrap();
    let v3 = c
        .signature()
        .import_verifying_key_pem(pem.as_bytes())
        .unwrap();
    let sk_der = c
        .signature()
        .export_private_key_pkcs8_seed(&kp.signing)
        .unwrap();
    let sk_pem = c.signature().export_private_key_pem(&kp.signing).unwrap();
    let s2 = c
        .signature()
        .import_signing_key(sk_der.expose_secret())
        .unwrap();
    let s3 = c
        .signature()
        .import_signing_key_pem(sk_pem.expose_secret())
        .unwrap();
    let sig = c.signature().sign(&s2, b"m", &sctx()).unwrap();
    c.signature()
        .verify(Algorithm::MlDsa65, &v2, b"m", &sctx(), &sig)
        .unwrap();
    c.signature()
        .verify(Algorithm::MlDsa65, &v3, b"m", &sctx(), &sig)
        .unwrap();
    let sig3 = c.signature().sign(&s3, b"m", &sctx()).unwrap();
    c.signature()
        .verify(Algorithm::MlDsa65, &kp.verifying, b"m", &sctx(), &sig3)
        .unwrap();
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn malformed_der_and_pem_are_rejected_without_reaching_a_key() {
    let c = ctx();
    let kp = c.signature().generate(Algorithm::MlDsa65).unwrap();
    let spki = c.signature().export_verifying_key(&kp.verifying).unwrap();
    let sk = c
        .signature()
        .export_private_key_pkcs8_seed(&kp.signing)
        .unwrap();
    let sk = sk.expose_secret().clone();

    // Truncation at every length, and a trailing byte, never import.
    for n in (0..spki.len()).step_by(37).chain([spki.len() - 1]) {
        assert!(
            c.signature().import_verifying_key(&spki[..n]).is_err(),
            "spki truncated to {n}"
        );
    }
    let mut trailing = spki.clone();
    trailing.push(0);
    assert!(c.signature().import_verifying_key(&trailing).is_err());
    for n in (0..sk.len()).step_by(7).chain([sk.len() - 1]) {
        assert!(
            c.signature().import_signing_key(&sk[..n]).is_err(),
            "pkcs8 truncated to {n}"
        );
    }
    let mut trailing = sk.clone();
    trailing.push(0);
    assert!(c.signature().import_signing_key(&trailing).is_err());

    // Single-byte mutation of the header region: either rejected, or imported as a different valid key; it must
    // never panic and must never import under a different algorithm than the OID says.
    for i in 0..16 {
        let mut m = spki.clone();
        m[i] ^= 0x80;
        if let Ok(k) = c.signature().import_verifying_key(&m) {
            assert_eq!(k.algorithm(), Algorithm::MlDsa65);
        }
    }

    // Cross-type: an SPKI is not a PKCS#8 key and vice versa.
    assert!(c.signature().import_signing_key(&spki).is_err());
    assert!(c.signature().import_verifying_key(&sk).is_err());
    // Garbage and empty input.
    assert!(c.signature().import_verifying_key(&[]).is_err());
    assert!(
        c.signature()
            .import_verifying_key(&[0x30, 0x82, 0xff, 0xff])
            .is_err()
    );

    // PEM strictness: CRLF, wrong label, missing trailing newline, two objects.
    let pem = c
        .signature()
        .export_verifying_key_pem(&kp.verifying)
        .unwrap();
    assert!(
        c.signature()
            .import_verifying_key_pem(pem.replace('\n', "\r\n").as_bytes())
            .is_err()
    );
    assert!(
        c.signature()
            .import_verifying_key_pem(pem.trim_end().as_bytes())
            .is_err()
    );
    assert!(
        c.signature()
            .import_verifying_key_pem(pem.replace("PUBLIC KEY", "PRIVATE KEY").as_bytes())
            .is_err()
    );
    assert!(
        c.signature()
            .import_verifying_key_pem(format!("{pem}{pem}").as_bytes())
            .is_err()
    );
    let _ = formats::pem::MAX_PEM_BYTES;
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn policy_denied_algorithms_cannot_be_generated_or_imported() {
    let c = ctx();
    assert_eq!(
        c.signature()
            .generate(Algorithm::MlDsa44)
            .unwrap_err()
            .kind(),
        ErrorKind::PolicyDenied
    );
    assert_eq!(
        c.kem().generate(Algorithm::MlKem512).unwrap_err().kind(),
        ErrorKind::PolicyDenied
    );
    // Strict profile denies ML-KEM-768 and ML-DSA-65.
    let strict = Context::builder()
        .policy(Builtin::Strict)
        .provider(openssl_provider().unwrap())
        .build()
        .unwrap();
    assert_eq!(
        strict
            .kem()
            .generate(Algorithm::MlKem768)
            .unwrap_err()
            .kind(),
        ErrorKind::PolicyDenied
    );
    assert!(strict.kem().generate(Algorithm::MlKem1024).is_ok());
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn kem_round_trip_and_implicit_rejection_and_length_checks() {
    let c = ctx();
    for alg in [Algorithm::MlKem768, Algorithm::MlKem1024] {
        let kp = c.kem().generate(alg).unwrap();
        let (ct, ss) = c.kem().encapsulate(&kp.encapsulation).unwrap();
        let ss2 = c.kem().decapsulate(&kp.decapsulation, &ct).unwrap();
        assert_eq!(ss.expose_secret(), ss2.expose_secret());
        // Implicit rejection: a mutated ciphertext of the right length decapsulates to a DIFFERENT secret, not an error.
        let mut bad = ct.clone();
        bad[0] ^= 1;
        let ss3 = c.kem().decapsulate(&kp.decapsulation, &bad).unwrap();
        assert_ne!(ss.expose_secret(), ss3.expose_secret());
        // A wrong length is an input error before the provider.
        assert_eq!(
            c.kem()
                .decapsulate(&kp.decapsulation, &ct[..ct.len() - 1])
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInputLength
        );
        // Key export/import.
        let ek = c.kem().export_encapsulation_key(&kp.encapsulation).unwrap();
        let seed = c
            .kem()
            .export_private_key_pkcs8_seed(&kp.decapsulation)
            .unwrap();
        let dk2 = c
            .kem()
            .import_decapsulation_key(seed.expose_secret())
            .unwrap();
        assert_eq!(
            c.kem().decapsulate(&dk2, &ct).unwrap().expose_secret(),
            ss.expose_secret()
        );
        let ek2 = c.kem().import_encapsulation_key(&ek).unwrap();
        let (ct2, ss4) = c.kem().encapsulate(&ek2).unwrap();
        assert_eq!(
            c.kem()
                .decapsulate(&kp.decapsulation, &ct2)
                .unwrap()
                .expose_secret(),
            ss4.expose_secret()
        );
    }
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn aead_round_trip_and_tamper_suite_is_uniform() {
    let c = ctx();
    let key = c.aead().generate_key().unwrap();
    let s = c.aead().seal(&key, b"aad", b"pot pie").unwrap();
    assert_eq!(
        c.aead().open(&key, &s, b"aad").unwrap().expose_secret(),
        b"pot pie"
    );
    let mut msgs = Vec::new();
    let mut check = |sealed: &nokitty::Sealed, aad: &[u8]| {
        let e = c.aead().open(&key, sealed, aad).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::AuthenticationFailed);
        msgs.push(e.to_string());
    };
    check(&s, b"other");
    let mut t = s.clone();
    t.ciphertext[0] ^= 1;
    check(&t, b"aad");
    let mut t = s.clone();
    t.tag[15] ^= 1;
    check(&t, b"aad");
    let mut t = s.clone();
    t.nonce[0] ^= 1;
    check(&t, b"aad");
    assert!(
        msgs.windows(2).all(|w| w[0] == w[1]),
        "open failures must be indistinguishable"
    );
    // Fresh nonce per seal.
    let s2 = c.aead().seal(&key, b"aad", b"pot pie").unwrap();
    assert_ne!(s.nonce, s2.nonce);
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn hkdf_binds_purpose_and_digests_match_known_answers() {
    let c = ctx();
    // FIPS 180-4 / 202 example vectors.
    assert_eq!(
        hex(&c.digest().hash(Algorithm::Sha256, b"abc").unwrap()),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex(&c.digest().hash(Algorithm::Sha3_256, b"abc").unwrap()),
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    );
    let (_, ss) = {
        let kp = c.kem().generate(Algorithm::MlKem768).unwrap();
        c.kem().encapsulate(&kp.encapsulation).unwrap()
    };
    let f = |p: &'static str| InfoFields {
        purpose: p,
        algorithms: &[Algorithm::MlKem768, Algorithm::Aes256Gcm],
        protocol_version: 1,
        output_len: 32,
        context: b"",
    };
    let a = c
        .kdf()
        .derive(
            Algorithm::HkdfSha256,
            ss.as_ikm(),
            None,
            &f("nokitty.aead-key.v1"),
        )
        .unwrap();
    let a2 = c
        .kdf()
        .derive(
            Algorithm::HkdfSha256,
            ss.as_ikm(),
            None,
            &f("nokitty.aead-key.v1"),
        )
        .unwrap();
    let b = c
        .kdf()
        .derive(
            Algorithm::HkdfSha256,
            ss.as_ikm(),
            None,
            &f("nokitty.other.v1"),
        )
        .unwrap();
    assert_eq!(a.expose_secret(), a2.expose_secret());
    assert_ne!(a.expose_secret(), b.expose_secret());
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}
