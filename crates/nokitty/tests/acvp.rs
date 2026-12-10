//! Known-answer tests through the facade over the real OpenSSL provider.
//!
//! Primary source: NIST ACVP-Server vectors (ML-DSA keyGen, ML-DSA sigVer pure, ML-KEM keyGen, ML-KEM
//! encapsulationKeyCheck). Independent secondary: post-quantum-cryptography/KAT (ML-KEM decapsulation and
//! implicit rejection from seeds; ML-DSA pure, deterministic and hedged). HKDF: RFC 5869 A.1 and Wycheproof.
//! Secondary:
//! the McGrew-Viega GCM and FIPS 180-4 / FIPS 202 example values as carried in OpenSSL's test data. Each file
//! in `vectors/` has a `.provenance.toml` naming the pinned upstream file, its SHA-256 and the SHA-256 of the
//! derived file; `tools/extract_vectors.py` regenerates them byte for byte. It selects and reformats; it never
//! computes an expected value, and no expected value here was produced by the implementation under test.
//!
//! Every test needs OpenSSL >= 3.5 at runtime and is `#[ignore]`d, so a plain `cargo test` on an older host
//! does not claim to have run it. Run with `-- --include-ignored` and `LD_LIBRARY_PATH` (and `OPENSSL_DIR`
//! for the build) pointing at an accepted OpenSSL.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use nokitty::formats::{decode_spki, encode_pkcs8_seed, encode_spki};
use nokitty::policy::{
    Builtin, Effect, Mode, OPENSSL, OPENSSL_ACCEPTED, Policy, PolicyDocument, ProviderClass,
    ProviderRequirement, Rule,
};
use nokitty::{
    Algorithm, Context, Digest, ErrorKind, InfoFields, Operation, Sealed, Secret, SignatureContext,
};
use std::collections::HashMap;

const NEEDS: &str = "needs a supported OpenSSL at runtime";

fn ctx(p: impl Into<Policy>) -> Context {
    Context::builder()
        .policy(p)
        .provider(nokitty::openssl_provider().expect(NEEDS))
        .build()
        .unwrap()
}

/// Every v0.1 executable algorithm, including the `ApprovedRestricted` parameter sets the built-in profiles
/// leave out, so the full ACVP sets run. Test-only.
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
        // Lets the GCM known-answer test use imported keys; never set in a built-in profile.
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

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn acvp_mldsa_keygen_through_pkcs8_import_and_spki_export() {
    let c = ctx(kat_policy());
    let recs = records(include_str!("vectors/acvp_mldsa_keygen.txt"));
    assert_eq!(recs.len(), 75);
    for r in &recs {
        let a = alg(&r["set"]);
        let der = encode_pkcs8_seed(a, &hex(&r["xi"])).unwrap();
        let sk = c
            .signature()
            .import_signing_key(der.expose_secret())
            .unwrap();
        let vk = c.signature().verifying_key(&sk).unwrap();
        let spki = c.signature().export_verifying_key(&vk).unwrap();
        let decoded = decode_spki(&spki).unwrap();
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
#[ignore = "needs a supported OpenSSL at runtime"]
fn acvp_mlkem_keygen_through_pkcs8_import_and_spki_export() {
    let c = ctx(kat_policy());
    let recs = records(include_str!("vectors/acvp_mlkem_keygen.txt"));
    assert_eq!(recs.len(), 75);
    for r in &recs {
        let a = alg(&r["set"]);
        let mut seed = hex(&r["d"]);
        seed.extend(hex(&r["z"]));
        let der = encode_pkcs8_seed(a, &seed).unwrap();
        let dk = c
            .kem()
            .import_decapsulation_key(der.expose_secret())
            .unwrap();
        let ek = c.kem().encapsulation_key(&dk).unwrap();
        let spki = c.kem().export_encapsulation_key(&ek).unwrap();
        assert_eq!(
            decode_spki(&spki).unwrap().key,
            hex(&r["ek"]),
            "{} tcid {}",
            r["set"],
            r["tcid"]
        );
        let again = c.kem().export_private_key_pkcs8_seed(&dk).unwrap();
        assert_eq!(again.expose_secret(), der.expose_secret());
        // The key works: encapsulate to the derived public key, decapsulate with the import.
        let (ct, ss) = c.kem().encapsulate(&ek).unwrap();
        let ss2 = c.kem().decapsulate(&dk, &ct).unwrap();
        assert_eq!(ss.expose_secret(), ss2.expose_secret());
    }
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn acvp_mldsa_sigver_pure_through_the_facade() {
    let c = ctx(kat_policy());
    let recs = records(include_str!("vectors/acvp_mldsa_sigver_pure.txt"));
    assert_eq!(recs.len(), 45);
    let (mut valid, mut invalid) = (0, 0);
    for r in &recs {
        let a = alg(&r["set"]);
        let vk = c
            .signature()
            .import_verifying_key(&encode_spki(a, &hex(&r["pk"])).unwrap())
            .unwrap();
        let got = c.signature().verify(
            a,
            &vk,
            &hex(&r["msg"]),
            &sctx(&hex(&r["ctx"])),
            &hex(&r["sig"]),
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
#[ignore = "needs a supported OpenSSL at runtime"]
fn gcm_known_answers_open_and_tamper() {
    let c = ctx(kat_policy());
    let recs = records(include_str!("vectors/aes256gcm.txt"));
    assert_eq!(recs.len(), 4);
    for r in &recs {
        let key: [u8; 32] = hex(&r["key"]).try_into().unwrap();
        let key = c.aead().import_key(&Secret::new(key)).unwrap();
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
#[ignore = "needs a supported OpenSSL at runtime"]
fn wycheproof_aes256gcm_open_accepts_valid_and_rejects_invalid() {
    // Decrypt direction only: `Aead::seal` draws its nonce internally, so fixed-IV encryption vectors
    // cannot be run through the public API (blocked on an Agent 03 contract for a kat-internal hook).
    let c = ctx(kat_policy());
    let recs = records(include_str!("vectors/wycheproof_aes256gcm.txt"));
    assert_eq!(recs.len(), 66);
    let (mut valid, mut invalid) = (0, 0);
    for r in &recs {
        let key: [u8; 32] = hex(&r["key"]).try_into().unwrap();
        let key = c.aead().import_key(&Secret::new(key)).unwrap();
        let sealed = Sealed {
            nonce: hex(&r["iv"]).try_into().unwrap(),
            ciphertext: hex(&r["ct"]),
            tag: hex(&r["tag"]).try_into().unwrap(),
        };
        let got = c.aead().open(&key, &sealed, &hex(&r["aad"]));
        match r["result"].as_str() {
            "valid" => {
                valid += 1;
                assert_eq!(
                    got.unwrap().expose_secret(),
                    &hex(&r["pt"]),
                    "tcId {}",
                    r["tcid"]
                );
            }
            "invalid" => {
                invalid += 1;
                assert_eq!(
                    got.unwrap_err().kind(),
                    ErrorKind::AuthenticationFailed,
                    "tcId {} {}",
                    r["tcid"],
                    r["flags"]
                );
            }
            other => panic!("tcId {}: unexpected result {other}", r["tcid"]),
        }
    }
    assert_eq!((valid, invalid), (39, 27));
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn digest_known_answers_one_shot_and_streaming() {
    let c = ctx(kat_policy());
    let recs = records(include_str!("vectors/digests.txt"));
    assert_eq!(recs.len(), 7);
    for r in &recs {
        let a = alg(&r["alg"]);
        let msg = hex(&r["msg"]);
        let want = hex(&r["out"]);
        let fixed = Digest::output_len(a).is_some();
        let got = if fixed {
            c.digest().hash(a, &msg).unwrap()
        } else {
            let mut h = c.digest().hasher(a).unwrap();
            h.update(&msg).unwrap();
            h.finish_xof(want.len()).unwrap()
        };
        assert_eq!(got, want, "{}", r["alg"]);
        // Byte-at-a-time streaming gives the same result.
        let mut h = c.digest().hasher(a).unwrap();
        for b in &msg {
            h.update(std::slice::from_ref(b)).unwrap();
        }
        let streamed = if fixed {
            h.finish().unwrap()
        } else {
            h.finish_xof(want.len()).unwrap()
        };
        assert_eq!(streamed, want);
    }
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn kem_to_hkdf_to_aead_under_the_default_policy() {
    // `PUBLIC_API.md` §3 flow with the real provider and the built-in default profile: the sender's key
    // (from a fresh encapsulation) seals; the recipient's key (from decapsulation) opens but may not seal.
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
        .derive_aead_key(Algorithm::HkdfSha256, ss, None, &info)
        .unwrap();
    let ss_r = c.kem().decapsulate(&kp.decapsulation, &ct).unwrap();
    let recv = c
        .kdf()
        .derive_aead_key(Algorithm::HkdfSha256, ss_r, None, &info)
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
    assert_eq!(send.invocations_used(), 256);
    assert_eq!(
        c.aead().seal(&recv, b"", b"x").unwrap_err().kind(),
        ErrorKind::PolicyDenied,
        "a key derived from a reproducible decapsulation secret may not seal by default"
    );

    // Another purpose yields a key that cannot open.
    let (ct, ss) = c.kem().encapsulate(&kp.encapsulation).unwrap();
    let k1 = c
        .kdf()
        .derive_aead_key(Algorithm::HkdfSha256, ss, None, &info)
        .unwrap();
    let ss_r = c.kem().decapsulate(&kp.decapsulation, &ct).unwrap();
    let other = InfoFields {
        purpose: "nokitty.other.v1",
        ..info.clone()
    };
    let k2 = c
        .kdf()
        .derive_aead_key(Algorithm::HkdfSha256, ss_r, None, &other)
        .unwrap();
    let s = c.aead().seal(&k1, b"", b"x").unwrap();
    assert_eq!(
        c.aead().open(&k2, &s, b"").unwrap_err().kind(),
        ErrorKind::AuthenticationFailed
    );
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn mlkem_encapsulation_key_modulus_check_rejects_import() {
    // FIPS 203 §7.2: every 12-bit coefficient of ek must be < q = 3329. Set the first one to 4095.
    let c = ctx(Builtin::Default);
    let kp = c.kem().generate(Algorithm::MlKem768).unwrap();
    let spki = c.kem().export_encapsulation_key(&kp.encapsulation).unwrap();
    let raw = decode_spki(&spki).unwrap().key;
    let mut bad_raw = raw.clone();
    bad_raw[0] = 0xff;
    bad_raw[1] |= 0x0f;
    // The encoder refuses to produce such a key, so the SPKI is patched in place: the key is the tail of the
    // BIT STRING, which ends the DER.
    assert!(encode_spki(Algorithm::MlKem768, &bad_raw).is_err());
    let mut bad = spki.clone();
    let at = bad.len() - raw.len();
    assert_eq!(&bad[at..], raw.as_slice());
    bad[at..].copy_from_slice(&bad_raw);
    assert_eq!(
        c.kem().import_encapsulation_key(&bad).unwrap_err().kind(),
        ErrorKind::InvalidKey
    );
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn keys_of_the_wrong_family_are_refused() {
    let c = ctx(Builtin::Default);
    let s = c.signature().generate(Algorithm::MlDsa65).unwrap();
    let k = c.kem().generate(Algorithm::MlKem768).unwrap();
    let sig_spki = c.signature().export_verifying_key(&s.verifying).unwrap();
    let kem_spki = c.kem().export_encapsulation_key(&k.encapsulation).unwrap();
    let sig_der = c
        .signature()
        .export_private_key_pkcs8_seed(&s.signing)
        .unwrap();
    let kem_der = c
        .kem()
        .export_private_key_pkcs8_seed(&k.decapsulation)
        .unwrap();
    let kind = |r: Result<(), nokitty::Error>| r.unwrap_err().kind();
    assert_eq!(
        kind(c.signature().import_verifying_key(&kem_spki).map(|_| ())),
        ErrorKind::KeyUsageViolation
    );
    assert_eq!(
        kind(c.kem().import_encapsulation_key(&sig_spki).map(|_| ())),
        ErrorKind::KeyUsageViolation
    );
    assert_eq!(
        kind(
            c.signature()
                .import_signing_key(kem_der.expose_secret())
                .map(|_| ())
        ),
        ErrorKind::KeyUsageViolation
    );
    assert_eq!(
        kind(
            c.kem()
                .import_decapsulation_key(sig_der.expose_secret())
                .map(|_| ())
        ),
        ErrorKind::KeyUsageViolation
    );
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn acvp_mlkem_encapsulation_key_check() {
    // ACVP encapDecap, function = encapsulationKeyCheck: FIPS 203 section 7.2 on keys chosen by NIST.
    let c = ctx(kat_policy());
    let recs = records(include_str!("vectors/acvp_mlkem_ekcheck.txt"));
    assert_eq!(recs.len(), 30);
    let (mut valid, mut invalid) = (0, 0);
    for r in &recs {
        let a = alg(&r["set"]);
        let ek = hex(&r["ek"]);
        let label = format!("{} tcid {}", r["set"], r["tcid"]);
        // The SPKI wrapper comes from a generated key of the same parameter set; only the key bytes differ,
        // because the encoder itself refuses an invalid key.
        let template = {
            let kp = c.kem().generate(a).unwrap();
            c.kem().export_encapsulation_key(&kp.encapsulation).unwrap()
        };
        let at = template.len() - ek.len();
        let mut spki = template.clone();
        spki[at..].copy_from_slice(&ek);
        let got = c.kem().import_encapsulation_key(&spki);
        if r["valid"] == "1" {
            assert!(encode_spki(a, &ek).is_ok(), "{label}");
            let k = got.unwrap_or_else(|e| panic!("{label}: {e:?}"));
            assert_eq!(c.kem().export_encapsulation_key(&k).unwrap(), spki);
            valid += 1;
        } else {
            assert!(encode_spki(a, &ek).is_err(), "{label}");
            assert_eq!(got.unwrap_err().kind(), ErrorKind::InvalidKey, "{label}");
            invalid += 1;
        }
    }
    assert_eq!((valid, invalid), (15, 15));
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn independent_mlkem_kat_decapsulation_and_implicit_rejection_from_seeds() {
    // post-quantum-cryptography/KAT, generated independently of NIST: seed d || z gives pk; ct decapsulates
    // to ss; the invalid ciphertext ct_n decapsulates to the implicit-rejection secret ss_n.
    let c = ctx(kat_policy());
    let recs = records(include_str!("vectors/pqkat_mlkem.txt"));
    assert_eq!(recs.len(), 3);
    for r in &recs {
        let a = alg(&r["set"]);
        let mut seed = hex(&r["d"]);
        seed.extend(hex(&r["z"]));
        let der = encode_pkcs8_seed(a, &seed).unwrap();
        let dk = c
            .kem()
            .import_decapsulation_key(der.expose_secret())
            .unwrap();
        let ek = c.kem().encapsulation_key(&dk).unwrap();
        let spki = c.kem().export_encapsulation_key(&ek).unwrap();
        assert_eq!(
            decode_spki(&spki).unwrap().key,
            hex(&r["pk"]),
            "{}",
            r["set"]
        );
        let ss = c.kem().decapsulate(&dk, &hex(&r["ct"])).unwrap();
        assert_eq!(
            ss.expose_secret().as_slice(),
            hex(&r["ss"]),
            "{} ss",
            r["set"]
        );
        let ss_n = c.kem().decapsulate(&dk, &hex(&r["ct_n"])).unwrap();
        assert_eq!(
            ss_n.expose_secret().as_slice(),
            hex(&r["ss_n"]),
            "{} ss_n",
            r["set"]
        );
        assert!(!ss_n.is_from_encapsulation());
    }
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn independent_mldsa_kat_seed_import_and_verification() {
    // post-quantum-cryptography/KAT ML-DSA pure, deterministic and hedged: seed xi gives pk; the KAT
    // signature over (msg, ctx) verifies, and fails with any other context or message.
    let c = ctx(kat_policy());
    let recs = records(include_str!("vectors/pqkat_mldsa_pure.txt"));
    assert_eq!(recs.len(), 6);
    for r in &recs {
        let a = alg(&r["set"]);
        let label = format!("{} {}", r["set"], r["mode"]);
        let der = encode_pkcs8_seed(a, &hex(&r["xi"])).unwrap();
        let sk = c
            .signature()
            .import_signing_key(der.expose_secret())
            .unwrap();
        let vk = c.signature().verifying_key(&sk).unwrap();
        let spki = c.signature().export_verifying_key(&vk).unwrap();
        assert_eq!(decode_spki(&spki).unwrap().key, hex(&r["pk"]), "{label}");
        let msg = hex(&r["msg"]);
        let cx = sctx(&hex(&r["ctx"]));
        let sig = hex(&r["sig"]);
        c.signature()
            .verify(a, &vk, &msg, &cx, &sig)
            .unwrap_or_else(|e| panic!("{label}: {e:?}"));
        assert_eq!(
            c.signature()
                .verify(a, &vk, &msg, &sctx(b"other"), &sig)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidSignature
        );
        let mut m2 = msg.clone();
        m2.push(0);
        assert_eq!(
            c.signature()
                .verify(a, &vk, &m2, &cx, &sig)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidSignature
        );
        // A fresh hedged signature from the imported seed also verifies under the KAT public key.
        let mine = c.signature().sign(&sk, &msg, &cx).unwrap();
        c.signature().verify(a, &vk, &msg, &cx, &mine).unwrap();
    }
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn hkdf_known_answers_at_the_provider_contract() {
    // The facade only accepts the canonical `info` encoding (KEY_DERIVATION.md section 5), so RFC 5869 and
    // Wycheproof inputs go through the provider contract instead, with a grant that the policy issued.
    use nokitty_core::policy::{Decision, KeyContext, KeyOrigin, ProviderDescriptor, Request};
    let p = nokitty::openssl_provider().expect(NEEDS);
    let id = p.identity();
    let desc = ProviderDescriptor {
        id: id.id,
        version: id.implementation_version,
        class: id.class,
        capabilities: p.capabilities().to_vec(),
    };
    let policy = kat_policy();
    let grant = |a: Algorithm| match policy.evaluate(&Request {
        algorithm: a,
        operation: Operation::Derive,
        provider: &desc,
        // The same key context the facade's `Kdf::derive` supplies.
        key: Some(KeyContext {
            algorithm: a,
            state: nokitty::KeyState::Active,
            origin: KeyOrigin::Generated,
        }),
        now: None,
    }) {
        Decision::Allow(g) => g,
        Decision::Deny(r) => panic!("{a:?}: {r:?}"),
    };
    let kdf = p.kdf().expect("provider has HKDF");
    let recs = records(include_str!("vectors/hkdf.txt"));
    // RFC 5869 A.1-A.3 (SHA-256), Wycheproof HKDF-SHA-384 and HKDF-SHA-512.
    assert_eq!(recs.len(), 5);
    for r in &recs {
        // The file keeps the upstream spelling (`hkdf-sha256`); the canonical identifier is `hkdf-sha-256`.
        let a = alg(&r["alg"].replacen("hkdf-sha", "hkdf-sha-", 1));
        let want = hex(&r["okm"]);
        let got = kdf
            .hkdf(
                &grant(a),
                a,
                &hex(&r["ikm"]),
                &hex(&r["salt"]),
                &hex(&r["info"]),
                want.len(),
            )
            .unwrap();
        assert_eq!(got.expose_secret(), &want, "{} {}", r["alg"], r["source"]);
        // A grant for another HKDF variant does not cover this one (NK-INV-002 at the real provider).
        let other = if a == Algorithm::HkdfSha256 {
            Algorithm::HkdfSha512
        } else {
            Algorithm::HkdfSha256
        };
        assert_eq!(
            kdf.hkdf(&grant(other), a, b"k", b"", b"", 32)
                .unwrap_err()
                .kind(),
            ErrorKind::PolicyDenied
        );
        // RFC 5869 section 2.3 bounds: 0 < L <= 255 * HashLen.
        let max = 255
            * match a {
                Algorithm::HkdfSha256 => 32,
                Algorithm::HkdfSha384 => 48,
                _ => 64,
            };
        let g = grant(a);
        assert_eq!(
            kdf.hkdf(&g, a, b"k", b"", b"", max)
                .unwrap()
                .expose_secret()
                .len(),
            max
        );
        for bad in [0, max + 1] {
            assert_eq!(
                kdf.hkdf(&g, a, b"k", b"", b"", bad).unwrap_err().kind(),
                ErrorKind::InvalidInputLength,
                "{a:?} L = {bad}"
            );
        }
    }
}
