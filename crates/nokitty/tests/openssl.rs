//! The facade over the real OpenSSL provider (`nokitty-openssl`).
//!
//! Known-answer tests use NIST ACVP-Server vectors (primary) and the McGrew-Viega GCM and FIPS 180-4 /
//! FIPS 202 example values as carried in OpenSSL's test data (secondary). Each file in `vectors/` has a
//! `.provenance.toml` naming the pinned upstream file, its SHA-256 and the SHA-256 of the derived file.
//! `tools/extract_vectors.py` regenerates them byte for byte; it selects and reformats, it never computes.
//!
//! Every test here needs OpenSSL >= 3.5 at runtime and is `#[ignore]`d so a plain `cargo test` on an
//! older host does not claim to have run it. Run `cargo test -p nokitty --locked -- --include-ignored`
//! with `LD_LIBRARY_PATH` (and `OPENSSL_DIR` for the build) pointing at an accepted OpenSSL.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use nokitty::policy::{
    Builtin, Effect, Mode, OPENSSL, OPENSSL_ACCEPTED, Policy, PolicyDocument, ProviderClass,
    ProviderRequirement, Rule,
};
use nokitty::{
    Algorithm, Context, ErrorKind, InfoFields, Operation, Salt, Sealed, Secret, SignatureContext,
};
use nokitty_core::{key_formats, pem};
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

const NEEDS: &str = "requires OpenSSL >= 3.5 at runtime";

fn provider() -> Arc<dyn nokitty::Provider> {
    static P: OnceLock<Arc<nokitty_openssl::OpenSslProvider>> = OnceLock::new();
    P.get_or_init(|| nokitty_openssl::OpenSslProvider::initialize().expect(NEEDS))
        .clone()
}

fn ctx(p: impl Into<Policy>) -> Context {
    Context::builder()
        .policy(p)
        .provider(provider())
        .build()
        .unwrap()
}

/// Every v0.1 executable algorithm, including the `ApprovedRestricted` parameter sets that the
/// built-in profiles leave out, so the full ACVP sets can run. Test-only.
fn kat_policy() -> Policy {
    let algs = [
        Algorithm::MlKem512,
        Algorithm::MlKem768,
        Algorithm::MlKem1024,
        Algorithm::MlDsa44,
        Algorithm::MlDsa65,
        Algorithm::MlDsa87,
        Algorithm::Aes256Gcm,
        Algorithm::Sha256,
        Algorithm::Sha384,
        Algorithm::Sha512,
        Algorithm::Sha3_256,
        Algorithm::Sha3_512,
        Algorithm::Shake128,
        Algorithm::Shake256,
        Algorithm::HkdfSha256,
        Algorithm::HkdfSha384,
        Algorithm::HkdfSha512,
    ];
    Policy::new(PolicyDocument {
        id: "test-kat".into(),
        version: 1,
        mode: Mode::Operational,
        min_category: 1,
        providers: vec![ProviderRequirement {
            id: OPENSSL,
            class: ProviderClass::Operational,
            accepted: OPENSSL_ACCEPTED,
        }],
        rules: algs
            .iter()
            .map(|&a| Rule {
                effect: Effect::Allow,
                algorithm: a,
                operations: Operation::ALL
                    .iter()
                    .copied()
                    .filter(|o| o.applies_to(a.family()))
                    .collect(),
            })
            .collect(),
        // Lets the GCM known-answer test seal with an imported key; never set in a built-in profile.
        allow_seal_with_imported_symmetric_key: true,
        not_after: None,
    })
    .unwrap()
}

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// NKV1 records (see `tools/extract_vectors.py`).
fn records(text: &str) -> Vec<HashMap<String, String>> {
    text.split("\n\n")
        .map(|block| {
            block
                .lines()
                .filter(|l| !l.starts_with('#') && !l.is_empty())
                .map(|l| {
                    let (k, v) = l.split_once('=').unwrap();
                    (k.trim().to_owned(), v.trim().to_owned())
                })
                .collect::<HashMap<_, _>>()
        })
        .filter(|r| !r.is_empty())
        .collect()
}

fn alg(id: &str) -> Algorithm {
    Algorithm::from_canonical_id(id).unwrap_or_else(|| panic!("unknown id {id}"))
}

fn sctx(b: &[u8]) -> SignatureContext {
    if b.is_empty() {
        SignatureContext::empty_for_interoperability()
    } else {
        SignatureContext::new(b).unwrap()
    }
}

// ---------------------------------------------------------------- known answers

#[test]
#[ignore = "requires OpenSSL >= 3.5 at runtime"]
fn acvp_mldsa_keygen_through_pkcs8_import_and_spki_export() {
    let c = ctx(kat_policy());
    let recs = records(include_str!("vectors/acvp_mldsa_keygen.txt"));
    assert_eq!(recs.len(), 75);
    for r in &recs {
        let a = alg(&r["set"]);
        let der = key_formats::encode_pkcs8_seed(a, &hex(&r["xi"])).unwrap();
        let sk = c.signature().import_signing_key_pkcs8(&der).unwrap();
        let vk = c.signature().verifying_key(&sk).unwrap();
        let spki = c.signature().export_public_key_spki(&vk).unwrap();
        let decoded = key_formats::decode_spki(&spki).unwrap();
        assert_eq!(decoded.algorithm, a);
        assert_eq!(
            decoded.key,
            hex(&r["pk"]),
            "{} tcid {}",
            r["set"],
            r["tcid"]
        );
        // Export reproduces the imported DER exactly (deterministic encoding).
        let again = c.signature().export_private_key_pkcs8_seed(&sk).unwrap();
        assert_eq!(again.expose_secret(), der.expose_secret());
    }
}

#[test]
#[ignore = "requires OpenSSL >= 3.5 at runtime"]
fn acvp_mlkem_keygen_through_pkcs8_import_and_spki_export() {
    let c = ctx(kat_policy());
    let recs = records(include_str!("vectors/acvp_mlkem_keygen.txt"));
    assert_eq!(recs.len(), 75);
    for r in &recs {
        let a = alg(&r["set"]);
        let mut seed = hex(&r["d"]);
        seed.extend(hex(&r["z"]));
        let der = key_formats::encode_pkcs8_seed(a, &seed).unwrap();
        let dk = c.kem().import_decapsulation_key_pkcs8(&der).unwrap();
        let ek = c.kem().encapsulation_key(&dk).unwrap();
        let spki = c.kem().export_public_key_spki(&ek).unwrap();
        assert_eq!(
            key_formats::decode_spki(&spki).unwrap().key,
            hex(&r["ek"]),
            "{} tcid {}",
            r["set"],
            r["tcid"]
        );
        let again = c.kem().export_private_key_pkcs8_seed(&dk).unwrap();
        assert_eq!(again.expose_secret(), der.expose_secret());
        // And the key works: encapsulate to the derived public key, decapsulate with the import.
        let (ct, ss) = c.kem().encapsulate(&ek).unwrap();
        let ss2 = c.kem().decapsulate(&dk, ct.as_bytes()).unwrap();
        assert_eq!(ss.expose_secret(), ss2.expose_secret());
    }
}

#[test]
#[ignore = "requires OpenSSL >= 3.5 at runtime"]
fn acvp_mldsa_sigver_pure_through_the_facade() {
    let c = ctx(kat_policy());
    let recs = records(include_str!("vectors/acvp_mldsa_sigver_pure.txt"));
    assert_eq!(recs.len(), 45);
    let (mut valid, mut invalid) = (0, 0);
    for r in &recs {
        let a = alg(&r["set"]);
        let vk = c
            .signature()
            .import_verifying_key_raw(a, &hex(&r["pk"]))
            .unwrap();
        let got = c.signature().verify(
            a,
            &vk,
            &hex(&r["msg"]),
            &sctx(&hex(&r["ctx"])),
            hex(&r["sig"]),
        );
        let label = format!("{} tcid {}", r["set"], r["tcid"]);
        if r["valid"] == "1" {
            assert!(got.is_ok(), "{label}: {got:?}");
            valid += 1;
        } else {
            assert_eq!(
                got.unwrap_err().kind(),
                ErrorKind::InvalidSignature,
                "{label}"
            );
            invalid += 1;
        }
    }
    assert!(valid > 0 && invalid > 0, "both outcomes exercised");
}

#[test]
#[ignore = "requires OpenSSL >= 3.5 at runtime"]
fn gcm_known_answers_open_and_tamper() {
    let c = ctx(kat_policy());
    let recs = records(include_str!("vectors/aes256gcm.txt"));
    assert_eq!(recs.len(), 4);
    for r in &recs {
        let key: [u8; 32] = hex(&r["key"]).try_into().unwrap();
        let key = c
            .aead()
            .import_key(Algorithm::Aes256Gcm, &Secret::new(key))
            .unwrap();
        let sealed = Sealed {
            nonce: hex(&r["iv"]).try_into().unwrap(),
            ciphertext: hex(&r["ct"]),
            tag: hex(&r["tag"]).try_into().unwrap(),
        };
        let aad = hex(&r["aad"]);
        let pt = c.aead().open(&key, &sealed, &aad).unwrap();
        assert_eq!(
            pt.expose_secret(),
            &hex(&r["pt"]),
            "MV {}",
            r["mv_test_case"]
        );

        // Any single-bit change is an authentication failure that releases nothing.
        let mut bad = sealed.clone();
        bad.tag[0] ^= 1;
        assert_eq!(
            c.aead().open(&key, &bad, &aad).unwrap_err().kind(),
            ErrorKind::AuthenticationFailed
        );
        let mut bad = sealed.clone();
        bad.nonce[11] ^= 0x80;
        assert_eq!(
            c.aead().open(&key, &bad, &aad).unwrap_err().kind(),
            ErrorKind::AuthenticationFailed
        );
        if !sealed.ciphertext.is_empty() {
            let mut bad = sealed.clone();
            bad.ciphertext[0] ^= 1;
            assert_eq!(
                c.aead().open(&key, &bad, &aad).unwrap_err().kind(),
                ErrorKind::AuthenticationFailed
            );
        }
        let mut aad2 = aad.clone();
        aad2.push(0);
        assert_eq!(
            c.aead().open(&key, &sealed, &aad2).unwrap_err().kind(),
            ErrorKind::AuthenticationFailed
        );
    }
}

#[test]
#[ignore = "requires OpenSSL >= 3.5 at runtime"]
fn digest_known_answers_one_shot_and_streaming() {
    let c = ctx(kat_policy());
    let recs = records(include_str!("vectors/digests.txt"));
    assert_eq!(recs.len(), 7);
    for r in &recs {
        let a = alg(&r["alg"]);
        let msg = hex(&r["msg"]);
        let want = hex(&r["out"]);
        let got = if nokitty::digest_len(a).is_some() {
            c.digest().digest(a, &msg).unwrap()
        } else {
            let mut h = c.digest().hasher(a).unwrap();
            h.update(&msg).unwrap();
            h.finalize_xof(want.len()).unwrap()
        };
        assert_eq!(got, want, "{}", r["alg"]);
        // Byte-at-a-time streaming gives the same result.
        let mut h = c.digest().hasher(a).unwrap();
        for b in &msg {
            h.update(std::slice::from_ref(b)).unwrap();
        }
        let streamed = if nokitty::digest_len(a).is_some() {
            h.finalize().unwrap()
        } else {
            h.finalize_xof(want.len()).unwrap()
        };
        assert_eq!(streamed, want);
    }
}

// ---------------------------------------------------------------- behavior with real cryptography

#[test]
#[ignore = "requires OpenSSL >= 3.5 at runtime"]
fn sign_verify_round_trip_tamper_and_hedging() {
    let c = ctx(kat_policy());
    for a in [Algorithm::MlDsa44, Algorithm::MlDsa65, Algorithm::MlDsa87] {
        let kp = c.signature().generate(a).unwrap();
        let cx = SignatureContext::new(b"nokitty.test.v1").unwrap();
        let msg = b"the pie is on the counter".to_vec();
        let sig = c.signature().sign(&kp.signing, &msg, &cx).unwrap();
        c.signature()
            .verify(a, &kp.verifying, &msg, &cx, sig.as_bytes())
            .unwrap();

        // Hedged signing (FIPS 204 Alg. 2 with fresh rnd): two signatures of one message differ.
        let sig2 = c.signature().sign(&kp.signing, &msg, &cx).unwrap();
        assert_ne!(sig, sig2, "{a:?}: signatures must be hedged");
        c.signature()
            .verify(a, &kp.verifying, &msg, &cx, sig2.as_bytes())
            .unwrap();

        let inv = |m: &[u8], x: &SignatureContext, s: &[u8]| {
            c.signature()
                .verify(a, &kp.verifying, m, x, s)
                .unwrap_err()
                .kind()
        };
        let mut m2 = msg.clone();
        m2[0] ^= 1;
        assert_eq!(inv(&m2, &cx, sig.as_bytes()), ErrorKind::InvalidSignature);
        let other = SignatureContext::new(b"nokitty.test.v2").unwrap();
        assert_eq!(
            inv(&msg, &other, sig.as_bytes()),
            ErrorKind::InvalidSignature
        );
        assert_eq!(
            inv(
                &msg,
                &SignatureContext::empty_for_interoperability(),
                sig.as_bytes()
            ),
            ErrorKind::InvalidSignature
        );
        for pos in [0, sig.as_bytes().len() / 2, sig.as_bytes().len() - 1] {
            let mut s = sig.as_bytes().to_vec();
            s[pos] ^= 1;
            assert_eq!(
                inv(&msg, &cx, &s),
                ErrorKind::InvalidSignature,
                "{a:?} pos {pos}"
            );
        }
        // Another key's signature does not verify.
        let kp2 = c.signature().generate(a).unwrap();
        assert_eq!(
            c.signature()
                .verify(a, &kp2.verifying, &msg, &cx, sig.as_bytes())
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidSignature
        );
        // The verifying key derived from the signing key verifies too.
        let vk = c.signature().verifying_key(&kp.signing).unwrap();
        c.signature()
            .verify(a, &vk, &msg, &cx, sig.as_bytes())
            .unwrap();
    }
}

#[test]
#[ignore = "requires OpenSSL >= 3.5 at runtime"]
fn kem_round_trip_and_implicit_rejection() {
    let c = ctx(kat_policy());
    for a in [
        Algorithm::MlKem512,
        Algorithm::MlKem768,
        Algorithm::MlKem1024,
    ] {
        let kp = c.kem().generate(a).unwrap();
        let (ct, ss) = c.kem().encapsulate(&kp.encapsulation).unwrap();
        let ss2 = c
            .kem()
            .decapsulate(&kp.decapsulation, ct.as_bytes())
            .unwrap();
        assert_eq!(ss.expose_secret(), ss2.expose_secret());
        // Two encapsulations give different ciphertexts and secrets.
        let (ct3, ss3) = c.kem().encapsulate(&kp.encapsulation).unwrap();
        assert_ne!(ct, ct3);
        assert_ne!(ss.expose_secret(), ss3.expose_secret());

        // FIPS 203 implicit rejection: a modified ciphertext of the right length is not an error; it
        // yields a different secret, deterministically (the same input gives the same output).
        let mut bad = ct.as_bytes().to_vec();
        bad[0] ^= 1;
        let r1 = c.kem().decapsulate(&kp.decapsulation, &bad).unwrap();
        let r2 = c.kem().decapsulate(&kp.decapsulation, &bad).unwrap();
        assert_ne!(r1.expose_secret(), ss.expose_secret(), "{a:?}");
        assert_eq!(r1.expose_secret(), r2.expose_secret(), "{a:?}");
        // Another key's decapsulation does not recover the secret.
        let kp2 = c.kem().generate(a).unwrap();
        let r3 = c
            .kem()
            .decapsulate(&kp2.decapsulation, ct.as_bytes())
            .unwrap();
        assert_ne!(r3.expose_secret(), ss.expose_secret());
    }
}

#[test]
#[ignore = "requires OpenSSL >= 3.5 at runtime"]
fn kem_to_hkdf_to_aead_end_to_end() {
    let c = ctx(Builtin::Default);
    let algs = [Algorithm::MlKem768, Algorithm::Aes256Gcm];
    let info = InfoFields {
        purpose: "nokitty.aead-key.v1",
        algorithms: &algs,
        protocol_version: 1,
        output_len: 32,
        context: b"test",
    };
    let kp = c.kem().generate(Algorithm::MlKem768).unwrap();
    let (ct, ss) = c.kem().encapsulate(&kp.encapsulation).unwrap();
    let send = c
        .kdf()
        .derive_aead_key(Algorithm::HkdfSha256, ss, Salt::none(), &info)
        .unwrap();
    let ss_r = c
        .kem()
        .decapsulate(&kp.decapsulation, ct.as_bytes())
        .unwrap();
    let recv = c
        .kdf()
        .derive_aead_key(Algorithm::HkdfSha256, ss_r, Salt::none(), &info)
        .unwrap();

    let mut nonces = std::collections::HashSet::new();
    for i in 0u32..256 {
        let pt = i.to_be_bytes();
        let s = c.aead().seal(&send, b"hdr", &pt).unwrap();
        assert_eq!(s.ciphertext.len(), pt.len());
        assert!(nonces.insert(s.nonce), "nonce repeated");
        let back = c.aead().open(&recv, &s, b"hdr").unwrap();
        assert_eq!(back.expose_secret(), &pt);
        assert_eq!(
            c.aead().open(&recv, &s, b"hdX").unwrap_err().kind(),
            ErrorKind::AuthenticationFailed
        );
    }

    // A different info (other purpose) yields a key that cannot open.
    let (ct, ss) = c.kem().encapsulate(&kp.encapsulation).unwrap();
    let k1 = c
        .kdf()
        .derive_aead_key(Algorithm::HkdfSha256, ss, Salt::none(), &info)
        .unwrap();
    let ss_r = c
        .kem()
        .decapsulate(&kp.decapsulation, ct.as_bytes())
        .unwrap();
    let other = InfoFields {
        purpose: "nokitty.other.v1",
        ..info.clone()
    };
    let k2 = c
        .kdf()
        .derive_aead_key(Algorithm::HkdfSha256, ss_r, Salt::none(), &other)
        .unwrap();
    let s = c.aead().seal(&k1, b"", b"x").unwrap();
    assert_eq!(
        c.aead().open(&k2, &s, b"").unwrap_err().kind(),
        ErrorKind::AuthenticationFailed
    );
}

#[test]
#[ignore = "requires OpenSSL >= 3.5 at runtime"]
fn pem_spki_pkcs8_round_trip_through_the_provider() {
    let c = ctx(Builtin::Default);
    let kp = c.signature().generate(Algorithm::MlDsa87).unwrap();
    let spki = c.signature().export_public_key_spki(&kp.verifying).unwrap();
    let pub_pem = pem::encode(pem::LABEL_PUBLIC_KEY, &spki).unwrap();
    let vk = c
        .signature()
        .import_verifying_key_spki(&pem::decode_public(pub_pem.as_bytes()).unwrap())
        .unwrap();
    let sk_der = c
        .signature()
        .export_private_key_pkcs8_seed(&kp.signing)
        .unwrap();
    let sk_pem = pem::encode_private(&sk_der).unwrap();
    let sk = c
        .signature()
        .import_signing_key_pkcs8(&pem::decode_private(&sk_pem).unwrap())
        .unwrap();
    let cx = SignatureContext::new(b"pem").unwrap();
    let sig = c.signature().sign(&sk, b"m", &cx).unwrap();
    c.signature()
        .verify(Algorithm::MlDsa87, &vk, b"m", &cx, sig.as_bytes())
        .unwrap();

    // A KEM public key is not accepted where a signature key is expected, and vice versa.
    let kk = c.kem().generate(Algorithm::MlKem1024).unwrap();
    let kspki = c.kem().export_public_key_spki(&kk.encapsulation).unwrap();
    assert_eq!(
        c.signature()
            .import_verifying_key_spki(&kspki)
            .unwrap_err()
            .kind(),
        ErrorKind::KeyUsageViolation
    );
    assert_eq!(
        c.kem()
            .import_encapsulation_key_spki(&spki)
            .unwrap_err()
            .kind(),
        ErrorKind::KeyUsageViolation
    );
}

#[test]
#[ignore = "requires OpenSSL >= 3.5 at runtime"]
fn mlkem_encapsulation_key_modulus_check_rejects_import() {
    // FIPS 203 §7.2: every 12-bit coefficient of ek must be < q = 3329. Set the first one to 4095.
    let c = ctx(Builtin::Default);
    let kp = c.kem().generate(Algorithm::MlKem768).unwrap();
    let spki = c.kem().export_public_key_spki(&kp.encapsulation).unwrap();
    let mut raw = key_formats::decode_spki(&spki).unwrap().key;
    raw[0] = 0xff;
    raw[1] |= 0x0f;
    assert_eq!(
        c.kem()
            .import_encapsulation_key_raw(Algorithm::MlKem768, &raw)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidKey
    );
}

#[test]
#[ignore = "requires OpenSSL >= 3.5 at runtime"]
fn builtin_profiles_with_the_real_provider() {
    let d = ctx(Builtin::Default);
    let s = ctx(Builtin::Strict);
    assert_eq!(
        s.kem().generate(Algorithm::MlKem768).unwrap_err().kind(),
        ErrorKind::PolicyDenied
    );
    assert!(s.kem().generate(Algorithm::MlKem1024).is_ok());
    assert_eq!(
        s.signature()
            .generate(Algorithm::MlDsa65)
            .unwrap_err()
            .kind(),
        ErrorKind::PolicyDenied
    );
    assert!(s.signature().generate(Algorithm::MlDsa87).is_ok());
    assert!(d.kem().generate(Algorithm::MlKem768).is_ok());
    // Restricted parameter sets are outside both built-in profiles.
    assert_eq!(
        d.kem().generate(Algorithm::MlKem512).unwrap_err().kind(),
        ErrorKind::PolicyDenied
    );
    assert_eq!(
        d.signature()
            .generate(Algorithm::MlDsa44)
            .unwrap_err()
            .kind(),
        ErrorKind::PolicyDenied
    );
    // Imported AES keys cannot seal under the built-in profiles.
    let k = d
        .aead()
        .import_key(Algorithm::Aes256Gcm, &Secret::new([9u8; 32]))
        .unwrap();
    assert_eq!(
        d.aead().seal(&k, b"", b"x").unwrap_err().kind(),
        ErrorKind::PolicyDenied
    );
    // Identity reporting.
    let id = d.provider_identity(Algorithm::MlKem768).unwrap();
    assert_eq!(id.id, OPENSSL);
    assert!(
        OPENSSL_ACCEPTED
            .iter()
            .any(|r| r.contains(id.implementation_version))
    );
    let provs = d.providers();
    assert_eq!(provs.len(), 1);
    assert!(provs[0].1.contains(&(Algorithm::MlDsa65, Operation::Sign)));
}
