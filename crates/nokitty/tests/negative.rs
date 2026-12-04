//! Level-5 negative suite (`VERIFICATION_STRATEGY.md` §3, N-1 to N-15) through the facade over the real
//! OpenSSL provider.
//!
//! The cases here are those the mock-provider unit tests (`src/tests.rs`), the codec tests in `nokitty-core`
//! and the provider crate's own tests do not already run against real keys. Where §3 and
//! `ERROR_CONTRACT.md` differ in wording, the contract decides: a key of the wrong length is `InvalidKey`
//! (contract §1, "length"), a ciphertext of the wrong length is `InvalidInputLength`, and a signature of the
//! wrong length is `InvalidSignature` in `verify`. All three are exit status 7 or 3 at the CLI.
//!
//! The AES key, nonce and tag lengths in N-1, and the truncated tags in N-6, cannot be expressed through
//! the public API: `Aes256Key` is `Secret<[u8; 32]>` and `Sealed` holds `[u8; 12]` and `[u8; 16]`. The
//! compile-fail doctests in `src/keys.rs` pin that.
//!
//! Every test needs OpenSSL >= 3.5 at runtime and is `#[ignore]`d; run with `-- --include-ignored`.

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
    Algorithm, Context, ErrorKind, KeyState, Operation, Sealed, Secret, SignatureContext,
};

const NEEDS: &str = "needs a supported OpenSSL at runtime";

const KEMS: [Algorithm; 3] = [
    Algorithm::MlKem512,
    Algorithm::MlKem768,
    Algorithm::MlKem1024,
];
const DSAS: [Algorithm; 3] = [Algorithm::MlDsa44, Algorithm::MlDsa65, Algorithm::MlDsa87];

fn ctx(p: impl Into<Policy>) -> Context {
    Context::builder()
        .policy(p)
        .provider(nokitty::openssl_provider().expect(NEEDS))
        .build()
        .unwrap()
}

fn allow(algs: &[Algorithm]) -> Vec<Rule> {
    algs.iter()
        .map(|&a| Rule {
            effect: Effect::Allow,
            algorithm: a,
            operations: Operation::ALL
                .iter()
                .copied()
                .filter(|o| o.applies_to(a.family()))
                .collect(),
        })
        .collect()
}

fn doc(id: &str, min_category: u8, rules: Vec<Rule>) -> PolicyDocument {
    PolicyDocument {
        id: id.into(),
        version: 1,
        mode: Mode::Operational,
        min_category,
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

/// All three parameter sets of each asymmetric family plus AES-256-GCM. Test-only.
fn all_params() -> Policy {
    let mut algs = KEMS.to_vec();
    algs.extend(DSAS);
    algs.push(Algorithm::Aes256Gcm);
    Policy::new(doc("test-negative", 1, allow(&algs))).unwrap()
}

fn sctx(b: &[u8]) -> SignatureContext {
    SignatureContext::new(b).unwrap()
}

/// Set the 12-bit coefficient `i` of the packed `t-hat` in a FIPS 203 `ek` (`ByteEncode_12`, little-endian
/// pairs: three octets hold two coefficients).
fn set_coefficient(ek: &mut [u8], i: usize, v: u16) {
    assert!(v < 4096);
    let at = 3 * (i / 2);
    if i.is_multiple_of(2) {
        let [lo, hi] = v.to_le_bytes();
        ek[at] = lo;
        ek[at + 1] = (ek[at + 1] & 0xf0) | hi;
    } else {
        let [lo, hi] = (v << 4).to_le_bytes();
        ek[at + 1] = (ek[at + 1] & 0x0f) | lo;
        ek[at + 2] = hi;
    }
}

fn coefficient(ek: &[u8], i: usize) -> u16 {
    let at = 3 * (i / 2);
    if i.is_multiple_of(2) {
        u16::from(ek[at]) | (u16::from(ek[at + 1] & 0x0f) << 8)
    } else {
        u16::from(ek[at + 1] >> 4) | (u16::from(ek[at + 2]) << 4)
    }
}

/// Replace the key at the tail of an SPKI (the BIT STRING contents end the DER) with `raw` of equal length.
fn patch_spki_key(spki: &[u8], raw: &[u8]) -> Vec<u8> {
    let at = spki.len() - raw.len();
    let mut out = spki.to_vec();
    out[at..].copy_from_slice(raw);
    out
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn n1_lengths_of_keys_ciphertexts_and_signatures() {
    let c = ctx(all_params());
    for a in KEMS {
        let kp = c.kem().generate(a).unwrap();
        let ek = decode_spki(&c.kem().export_encapsulation_key(&kp.encapsulation).unwrap())
            .unwrap()
            .key;
        let (ct, _) = c.kem().encapsulate(&kp.encapsulation).unwrap();
        // ek: the encoder refuses a wrong length, and so does the decoder of a hand-built SPKI.
        for n in [ek.len() - 1, ek.len() + 1, 0] {
            let mut bad = ek.clone();
            bad.resize(n, 0);
            assert_eq!(
                ErrorKind::from(encode_spki(a, &bad).unwrap_err()),
                ErrorKind::InvalidKey,
                "{a:?} ek len {n}"
            );
        }
        // dk seed (64 bytes, d || z).
        for n in [63usize, 65, 0] {
            assert_eq!(
                ErrorKind::from(encode_pkcs8_seed(a, &vec![7u8; n]).unwrap_err()),
                ErrorKind::InvalidKey,
                "{a:?} seed len {n}"
            );
        }
        // ct.
        for n in [ct.len() - 1, ct.len() + 1, 0] {
            let mut bad = ct.clone();
            bad.resize(n, 0);
            assert_eq!(
                c.kem()
                    .decapsulate(&kp.decapsulation, &bad)
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidInputLength,
                "{a:?} ct len {n}"
            );
        }
    }
    for a in DSAS {
        let kp = c.signature().generate(a).unwrap();
        let pk = decode_spki(&c.signature().export_verifying_key(&kp.verifying).unwrap())
            .unwrap()
            .key;
        for n in [pk.len() - 1, pk.len() + 1, 0] {
            let mut bad = pk.clone();
            bad.resize(n, 0);
            assert_eq!(
                ErrorKind::from(encode_spki(a, &bad).unwrap_err()),
                ErrorKind::InvalidKey,
                "{a:?} pk len {n}"
            );
        }
        for n in [31usize, 33, 0] {
            assert_eq!(
                ErrorKind::from(encode_pkcs8_seed(a, &vec![7u8; n]).unwrap_err()),
                ErrorKind::InvalidKey,
                "{a:?} seed len {n}"
            );
        }
        let ctx_ = sctx(b"n1");
        let sig = c.signature().sign(&kp.signing, b"m", &ctx_).unwrap();
        for n in [sig.len() - 1, sig.len() + 1, 0] {
            let mut bad = sig.clone();
            bad.resize(n, 0);
            assert_eq!(
                c.signature()
                    .verify(a, &kp.verifying, b"m", &ctx_, &bad)
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidSignature,
                "{a:?} sig len {n}"
            );
        }
    }
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn n1_wrong_length_keys_inside_well_formed_der_are_invalid_key() {
    // A structurally valid SPKI whose BIT STRING holds one byte too few: built from a genuine SPKI of a
    // different parameter set, so only the OID/length binding is wrong.
    let c = ctx(all_params());
    let k512 = c.kem().generate(Algorithm::MlKem512).unwrap();
    let k768 = c.kem().generate(Algorithm::MlKem768).unwrap();
    let s512 = c
        .kem()
        .export_encapsulation_key(&k512.encapsulation)
        .unwrap();
    let s768 = c
        .kem()
        .export_encapsulation_key(&k768.encapsulation)
        .unwrap();
    // Splice: the 768 AlgorithmIdentifier (OID ...4.4.2) into the 512 SPKI. The AlgorithmIdentifier is
    // `30 0b 06 09 <9 octets>` at offset 4 in both (outer length takes 82 HH LL).
    assert_eq!(&s512[4..6], &[0x30, 0x0b]);
    assert_eq!(&s768[4..6], &[0x30, 0x0b]);
    let mut spliced = s512.clone();
    spliced[4..17].copy_from_slice(&s768[4..17]);
    assert_ne!(spliced, s512);
    assert_eq!(
        c.kem()
            .import_encapsulation_key(&spliced)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidKey
    );
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn n2_modulus_check_at_first_middle_and_last_coefficient() {
    let c = ctx(all_params());
    for a in KEMS {
        let kp = c.kem().generate(a).unwrap();
        let spki = c.kem().export_encapsulation_key(&kp.encapsulation).unwrap();
        let ek = decode_spki(&spki).unwrap().key;
        let n = 256 * ((ek.len() - 32) / 384); // number of coefficients in t-hat
        assert_eq!(n * 12 / 8 + 32, ek.len());
        for (i, v) in [
            (0usize, 3329u16),
            (n - 1, 3329),
            (n / 2, 4095),
            (n / 2 + 1, 3329),
        ] {
            let mut bad = ek.clone();
            set_coefficient(&mut bad, i, v);
            assert_eq!(coefficient(&bad, i), v);
            // Neighbouring coefficients are untouched.
            if i > 0 {
                assert_eq!(coefficient(&bad, i - 1), coefficient(&ek, i - 1));
            }
            if i + 1 < n {
                assert_eq!(coefficient(&bad, i + 1), coefficient(&ek, i + 1));
            }
            assert!(encode_spki(a, &bad).is_err());
            assert_eq!(
                c.kem()
                    .import_encapsulation_key(&patch_spki_key(&spki, &bad))
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidKey,
                "{a:?} coefficient {i} = {v}"
            );
            // 3328 is the largest legal value and is accepted at the same position.
            let mut ok = ek.clone();
            set_coefficient(&mut ok, i, 3328);
            c.kem()
                .import_encapsulation_key(&patch_spki_key(&spki, &ok))
                .unwrap();
        }
    }
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn n3_implicit_rejection_is_ok_different_and_stable() {
    let c = ctx(all_params());
    for a in KEMS {
        let kp = c.kem().generate(a).unwrap();
        let (ct, k) = c.kem().encapsulate(&kp.encapsulation).unwrap();
        let honest = c.kem().decapsulate(&kp.decapsulation, &ct).unwrap();
        assert_eq!(honest.expose_secret(), k.expose_secret());
        for pos in [0, ct.len() / 2, ct.len() - 1] {
            let mut bad = ct.clone();
            bad[pos] ^= 0x01;
            let k1 = c.kem().decapsulate(&kp.decapsulation, &bad).unwrap();
            let k2 = c.kem().decapsulate(&kp.decapsulation, &bad).unwrap();
            assert_ne!(k1.expose_secret(), k.expose_secret(), "{a:?} byte {pos}");
            assert_eq!(k1.expose_secret(), k2.expose_secret(), "{a:?} byte {pos}");
            assert!(!k1.is_from_encapsulation());
        }
    }
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn n4_signature_tamper() {
    let c = ctx(all_params());
    for a in DSAS {
        let kp = c.signature().generate(a).unwrap();
        let good_ctx = sctx(b"nokitty.n4");
        let msg = b"the message";
        let sig = c.signature().sign(&kp.signing, msg, &good_ctx).unwrap();
        c.signature()
            .verify(a, &kp.verifying, msg, &good_ctx, &sig)
            .unwrap();
        let invalid = |m: &[u8], cx: &SignatureContext, s: &[u8], why: &str| {
            assert_eq!(
                c.signature()
                    .verify(a, &kp.verifying, m, cx, s)
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidSignature,
                "{a:?}: {why}"
            );
        };
        invalid(msg, &sctx(b"nokitty.n5"), &sig, "wrong context");
        invalid(
            msg,
            &SignatureContext::empty_for_interoperability(),
            &sig,
            "empty context",
        );
        invalid(b"the messagf", &good_ctx, &sig, "wrong message");
        invalid(b"", &good_ctx, &sig, "empty message");
        for pos in [0, sig.len() / 2, sig.len() - 1] {
            let mut bad = sig.clone();
            bad[pos] ^= 0x80;
            invalid(msg, &good_ctx, &bad, &format!("bit flip at {pos}"));
        }
        invalid(msg, &good_ctx, &vec![0u8; sig.len()], "all-zero signature");
        invalid(
            msg,
            &good_ctx,
            &vec![0xffu8; sig.len()],
            "all-ones signature",
        );
        // Another key's valid signature.
        let other = c.signature().generate(a).unwrap();
        let other_sig = c.signature().sign(&other.signing, msg, &good_ctx).unwrap();
        invalid(msg, &good_ctx, &other_sig, "signature under another key");
    }
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn n5_parameter_confusion() {
    let c = ctx(all_params());
    let k65 = c.signature().generate(Algorithm::MlDsa65).unwrap();
    let cx = sctx(b"n5");
    let sig = c.signature().sign(&k65.signing, b"m", &cx).unwrap();
    for expected in [Algorithm::MlDsa44, Algorithm::MlDsa87] {
        assert_eq!(
            c.signature()
                .verify(expected, &k65.verifying, b"m", &cx, &sig)
                .unwrap_err()
                .kind(),
            ErrorKind::KeyUsageViolation
        );
    }
    let k768 = c.kem().generate(Algorithm::MlKem768).unwrap();
    let k1024 = c.kem().generate(Algorithm::MlKem1024).unwrap();
    let (ct1024, _) = c.kem().encapsulate(&k1024.encapsulation).unwrap();
    assert_eq!(ct1024.len(), 1568);
    assert_eq!(
        c.kem()
            .decapsulate(&k768.decapsulation, &ct1024)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInputLength
    );
    // A signing key cannot be imported as a KEM key and vice versa (the OID fixes the family).
    let dsa_spki = c.signature().export_verifying_key(&k65.verifying).unwrap();
    let kem_spki = c
        .kem()
        .export_encapsulation_key(&k768.encapsulation)
        .unwrap();
    assert_eq!(
        c.kem()
            .import_encapsulation_key(&dsa_spki)
            .unwrap_err()
            .kind(),
        ErrorKind::KeyUsageViolation
    );
    assert_eq!(
        c.signature()
            .import_verifying_key(&kem_spki)
            .unwrap_err()
            .kind(),
        ErrorKind::KeyUsageViolation
    );
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn n6_aead_tamper_every_region_releases_nothing() {
    let c = ctx(all_params());
    let key = c.aead().generate_key().unwrap();
    let aad = b"header";
    let pt = b"sixteen byte msg and then some more";
    let s = c.aead().seal(&key, aad, pt).unwrap();
    assert_eq!(c.aead().open(&key, &s, aad).unwrap().expose_secret(), pt);
    let fails = |sealed: &Sealed, a: &[u8], why: &str| {
        let e = c.aead().open(&key, sealed, a).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::AuthenticationFailed, "{why}");
    };
    for i in 0..12 {
        let mut b = s.clone();
        b.nonce[i] ^= 0x01;
        fails(&b, aad, &format!("nonce byte {i}"));
    }
    for i in 0..s.ciphertext.len() {
        let mut b = s.clone();
        b.ciphertext[i] ^= 0x01;
        fails(&b, aad, &format!("ciphertext byte {i}"));
    }
    for bit in 0..128 {
        let mut b = s.clone();
        b.tag[bit / 8] ^= 1 << (bit % 8);
        fails(&b, aad, &format!("tag bit {bit}"));
    }
    for i in 0..aad.len() {
        let mut a = aad.to_vec();
        a[i] ^= 0x01;
        fails(&s, &a, &format!("aad byte {i}"));
    }
    // Truncated and extended ciphertext.
    let mut b = s.clone();
    b.ciphertext.pop();
    fails(&b, aad, "ciphertext truncated by one byte");
    let mut b = s.clone();
    b.ciphertext.clear();
    fails(&b, aad, "ciphertext removed");
    let mut b = s.clone();
    b.ciphertext.push(0);
    fails(&b, aad, "ciphertext extended by one byte");
    // AAD present versus absent, both directions.
    fails(&s, b"", "aad dropped");
    let s_no_aad = c.aead().seal(&key, b"", pt).unwrap();
    fails(&s_no_aad, b"\0", "aad added");
    assert_eq!(
        c.aead().open(&key, &s_no_aad, b"").unwrap().expose_secret(),
        pt
    );
    // Wrong key.
    let other = c.aead().generate_key().unwrap();
    assert_eq!(
        c.aead().open(&other, &s, aad).unwrap_err().kind(),
        ErrorKind::AuthenticationFailed
    );
    // Swapped tag between two messages under the same key.
    let s2 = c.aead().seal(&key, aad, pt).unwrap();
    assert_ne!(s.nonce, s2.nonce);
    let mut b = s.clone();
    b.tag = s2.tag;
    fails(&b, aad, "tag from another message");
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn n7_budget_is_exact_with_the_real_provider() {
    let c = ctx(all_params());
    let key = c.aead().generate_key_with_limit(5).unwrap();
    for _ in 0..5 {
        c.aead().seal(&key, b"", b"x").unwrap();
    }
    assert_eq!(
        c.aead().seal(&key, b"", b"x").unwrap_err().kind(),
        ErrorKind::KeyInvocationLimitReached
    );
    assert_eq!(key.invocations_used(), 5);
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn n8_imported_aes_key_cannot_seal_by_default() {
    let c = ctx(Builtin::Default);
    let k = c.aead().import_key(&Secret::new([0x42u8; 32])).unwrap();
    assert_eq!(
        c.aead().seal(&k, b"", b"x").unwrap_err().kind(),
        ErrorKind::PolicyDenied
    );
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn n9_policy_denials_by_reason() {
    // Explicitly denied operation.
    let mut rules = allow(&[Algorithm::MlDsa65]);
    rules[0].operations.retain(|o| *o != Operation::Sign);
    rules.push(Rule {
        effect: Effect::Deny,
        algorithm: Algorithm::MlDsa65,
        operations: vec![Operation::Sign],
    });
    let c = ctx(Policy::new(doc("test-deny", 3, rules)).unwrap());
    let kp = c.signature().generate(Algorithm::MlDsa65).unwrap();
    assert_eq!(
        c.signature()
            .sign(&kp.signing, b"m", &sctx(b"n9"))
            .unwrap_err()
            .kind(),
        ErrorKind::PolicyDenied
    );
    // No rule at all for the algorithm.
    assert_eq!(
        c.kem().generate(Algorithm::MlKem768).unwrap_err().kind(),
        ErrorKind::PolicyDenied
    );

    // Default profile: research, disabled and legacy algorithms, and the restricted parameter sets.
    let d = ctx(Builtin::Default);
    assert_eq!(
        d.kem()
            .generate(Algorithm::X25519MlKem768)
            .unwrap_err()
            .kind(),
        ErrorKind::UnauthorizedAlgorithm,
        "research-only"
    );
    for disabled in [Algorithm::SlhDsaSha2_128s, Algorithm::HashMlDsa65Sha512] {
        assert_eq!(
            d.signature().generate(disabled).unwrap_err().kind(),
            ErrorKind::UnauthorizedAlgorithm,
            "{disabled:?}"
        );
    }
    assert_eq!(
        d.signature()
            .generate(Algorithm::Ed25519)
            .unwrap_err()
            .kind(),
        ErrorKind::UnauthorizedAlgorithm,
        "legacy producing"
    );
    assert_eq!(
        d.kem().generate(Algorithm::MlKem512).unwrap_err().kind(),
        ErrorKind::PolicyDenied,
        "category 1 below the default minimum of 3"
    );
    assert_eq!(
        d.signature()
            .generate(Algorithm::MlDsa44)
            .unwrap_err()
            .kind(),
        ErrorKind::PolicyDenied
    );

    // Strict profile (min_category 5).
    let s = ctx(Builtin::Strict);
    assert_eq!(
        s.kem().generate(Algorithm::MlKem768).unwrap_err().kind(),
        ErrorKind::PolicyDenied
    );
    assert_eq!(
        s.signature()
            .generate(Algorithm::MlDsa65)
            .unwrap_err()
            .kind(),
        ErrorKind::PolicyDenied
    );
    s.kem().generate(Algorithm::MlKem1024).unwrap();
    s.signature().generate(Algorithm::MlDsa87).unwrap();

    // A policy that allows a category-1 rule but sets min_category 3: G4 precedes G5, so the allow rule
    // never takes effect.
    let below = ctx(Policy::new(doc("test-below", 3, allow(&[Algorithm::MlKem512]))).unwrap());
    assert_eq!(
        below
            .kem()
            .generate(Algorithm::MlKem512)
            .unwrap_err()
            .kind(),
        ErrorKind::PolicyDenied
    );
    // A key imported under a permissive context is still refused under the stricter one: the key's
    // algorithm is re-authorized on every use.
    let wide = ctx(all_params());
    let kp = wide.kem().generate(Algorithm::MlKem512).unwrap();
    let spki = wide
        .kem()
        .export_encapsulation_key(&kp.encapsulation)
        .unwrap();
    assert_eq!(
        below
            .kem()
            .import_encapsulation_key(&spki)
            .unwrap_err()
            .kind(),
        ErrorKind::PolicyDenied
    );
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn n12_der_non_minimal_lengths_trailing_and_truncated_through_import() {
    let c = ctx(all_params());
    let kp = c.signature().generate(Algorithm::MlDsa65).unwrap();
    let spki = c.signature().export_verifying_key(&kp.verifying).unwrap();
    let p8 = c
        .signature()
        .export_private_key_pkcs8_seed(&kp.signing)
        .unwrap();
    let p8 = p8.expose_secret().clone();
    let malformed = |r: Result<(), ErrorKind>, why: &str| {
        assert_eq!(r.unwrap_err(), ErrorKind::MalformedEncoding, "{why}");
    };
    let spki_import = |der: &[u8]| {
        c.signature()
            .import_verifying_key(der)
            .map(|_| ())
            .map_err(|e| e.kind())
    };
    let p8_import = |der: &[u8]| {
        c.signature()
            .import_signing_key(der)
            .map(|_| ())
            .map_err(|e| e.kind())
    };
    spki_import(&spki).unwrap();
    p8_import(&p8).unwrap();

    // SPKI: `30 82 HH LL | 30 0b ...`. Re-encode the AlgorithmIdentifier length 0x0b as `81 0b` (long form
    // for a value < 128) and grow the outer length by one.
    assert_eq!(&spki[..2], &[0x30, 0x82]);
    assert_eq!(&spki[4..6], &[0x30, 0x0b]);
    let outer = u16::from_be_bytes([spki[2], spki[3]]) + 1;
    let mut nm = vec![0x30, 0x82];
    nm.extend(outer.to_be_bytes());
    nm.extend([0x30, 0x81, 0x0b]);
    nm.extend(&spki[6..]);
    malformed(spki_import(&nm), "SPKI non-minimal inner length");
    // Outer length with three octets (`83 00 HH LL`).
    let mut nm = vec![0x30, 0x83, 0x00];
    nm.extend(&spki[2..4]);
    nm.extend(&spki[4..]);
    malformed(spki_import(&nm), "SPKI three-octet outer length");
    // Outer length with a leading zero in the two-octet form is impossible here (> 255), so use `82` for an
    // AlgorithmIdentifier of length 11: `30 82 00 0b`.
    let mut nm = vec![0x30, 0x82];
    nm.extend((outer + 1).to_be_bytes());
    nm.extend([0x30, 0x82, 0x00, 0x0b]);
    nm.extend(&spki[6..]);
    malformed(spki_import(&nm), "SPKI two-octet length for 11");
    // Indefinite length.
    let mut nm = spki.clone();
    nm[1] = 0x80;
    malformed(spki_import(&nm), "SPKI indefinite length");
    // Trailing and truncated.
    let mut t = spki.clone();
    t.push(0);
    malformed(spki_import(&t), "SPKI trailing byte");
    malformed(
        spki_import(&spki[..spki.len() - 1]),
        "SPKI truncated by one",
    );
    malformed(spki_import(&spki[..4]), "SPKI header only");
    assert!(spki_import(&[]).is_err());

    // PKCS#8 seed-only: `30 34 02 01 00 30 0b ... 04 22 80 20 <32>` for ML-DSA (34 + 2 = 54 bytes).
    assert_eq!(p8.len(), 54);
    assert_eq!(&p8[..2], &[0x30, 0x34]);
    let mut nm = vec![0x30, 0x81, 0x34];
    nm.extend(&p8[2..]);
    malformed(p8_import(&nm), "PKCS#8 non-minimal outer length");
    let mut nm = vec![0x30, 0x82, 0x00, 0x34];
    nm.extend(&p8[2..]);
    malformed(p8_import(&nm), "PKCS#8 two-octet outer length for 52");
    let mut t = p8.clone();
    t.push(0);
    malformed(p8_import(&t), "PKCS#8 trailing byte");
    malformed(p8_import(&p8[..p8.len() - 1]), "PKCS#8 truncated by one");
    // Version INTEGER 0 encoded with a redundant leading zero octet: `02 02 00 00`.
    let mut nm = vec![0x30, 0x35, 0x02, 0x02, 0x00, 0x00];
    nm.extend(&p8[5..]);
    malformed(p8_import(&nm), "PKCS#8 non-minimal version INTEGER");
}

/// DER TLV with a minimal definite length (at most two length octets).
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(u8::try_from(n).unwrap());
    } else if n < 0x100 {
        out.extend([0x81, u8::try_from(n).unwrap()]);
    } else {
        out.push(0x82);
        out.extend(u16::try_from(n).unwrap().to_be_bytes());
    }
    out.extend(content);
    out
}

/// RFC 5958 `OneAsymmetricKey` with the seed-only `privateKey` choice, built field by field so that a v2
/// `publicKey` (`[1] IMPLICIT BIT STRING`) and stray `attributes` (`[0]`) can be placed.
fn one_asymmetric_key(
    version: u8,
    algorithm_identifier: &[u8],
    seed: &[u8],
    attributes: bool,
    public_key: Option<&[u8]>,
) -> Vec<u8> {
    let mut body = tlv(0x02, &[version]);
    body.extend(algorithm_identifier);
    body.extend(tlv(0x04, &tlv(0x80, seed)));
    if attributes {
        body.extend(tlv(0xa0, &[]));
    }
    if let Some(pk) = public_key {
        let mut bits = vec![0u8];
        bits.extend(pk);
        body.extend(tlv(0x81, &bits));
    }
    tlv(0x30, &body)
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn n12_pkcs8_v2_embedded_public_key_must_match_the_seed() {
    // KEY_FORMATS.md section 3 rules 5 and 6: a v2 `publicKey` must have the exact length and equal the
    // public key derived from the seed; v1 may not carry one; `attributes` are refused.
    let c = ctx(all_params());
    for a in KEMS.into_iter().chain(DSAS) {
        let kem = KEMS.contains(&a);
        let (v1, spki, other_spki) = if kem {
            let kp = c.kem().generate(a).unwrap();
            let other = c.kem().generate(a).unwrap();
            (
                c.kem()
                    .export_private_key_pkcs8_seed(&kp.decapsulation)
                    .unwrap()
                    .expose_secret()
                    .clone(),
                c.kem().export_encapsulation_key(&kp.encapsulation).unwrap(),
                c.kem()
                    .export_encapsulation_key(&other.encapsulation)
                    .unwrap(),
            )
        } else {
            let kp = c.signature().generate(a).unwrap();
            let other = c.signature().generate(a).unwrap();
            (
                c.signature()
                    .export_private_key_pkcs8_seed(&kp.signing)
                    .unwrap()
                    .expose_secret()
                    .clone(),
                c.signature().export_verifying_key(&kp.verifying).unwrap(),
                c.signature()
                    .export_verifying_key(&other.verifying)
                    .unwrap(),
            )
        };
        let import = |der: &[u8]| -> Result<Vec<u8>, ErrorKind> {
            if kem {
                let dk = c
                    .kem()
                    .import_decapsulation_key(der)
                    .map_err(|e| e.kind())?;
                let ek = c.kem().encapsulation_key(&dk).unwrap();
                Ok(c.kem().export_encapsulation_key(&ek).unwrap())
            } else {
                let sk = c
                    .signature()
                    .import_signing_key(der)
                    .map_err(|e| e.kind())?;
                let vk = c.signature().verifying_key(&sk).unwrap();
                Ok(c.signature().export_verifying_key(&vk).unwrap())
            }
        };
        let seed_len = if kem { 64 } else { 32 };
        // v1 seed-only as exported: `30 LL | 02 01 00 | 30 0b <OID> | 04 .. 80 .. <seed>`.
        assert_eq!(&v1[2..7], &[0x02, 0x01, 0x00, 0x30, 0x0b]);
        let alg_id = &v1[5..18];
        let seed = &v1[v1.len() - seed_len..];
        let pk = decode_spki(&spki).unwrap().key;
        let other_pk = decode_spki(&other_spki).unwrap().key;
        assert_ne!(pk, other_pk);

        // The builder reproduces the exporter's v1 bytes exactly, so the cases below differ only where stated.
        assert_eq!(one_asymmetric_key(0, alg_id, seed, false, None), v1);
        assert_eq!(import(&v1).unwrap(), spki);

        let v2_ok = one_asymmetric_key(1, alg_id, seed, false, Some(&pk));
        assert_eq!(import(&v2_ok).unwrap(), spki, "{a:?}: v2 with matching key");
        assert_eq!(
            import(&one_asymmetric_key(1, alg_id, seed, false, None)).unwrap(),
            spki,
            "{a:?}: v2 without publicKey"
        );
        assert_eq!(
            import(&one_asymmetric_key(1, alg_id, seed, false, Some(&other_pk))),
            Err(ErrorKind::InvalidKey),
            "{a:?}: v2 with another key's publicKey"
        );
        let mut flipped = pk.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;
        assert_eq!(
            import(&one_asymmetric_key(1, alg_id, seed, false, Some(&flipped))),
            Err(ErrorKind::InvalidKey),
            "{a:?}: v2 with one bit of publicKey flipped"
        );
        assert_eq!(
            import(&one_asymmetric_key(
                1,
                alg_id,
                seed,
                false,
                Some(&pk[..pk.len() - 1])
            )),
            Err(ErrorKind::InvalidKey),
            "{a:?}: v2 with a short publicKey"
        );
        if kem {
            let mut bad = pk.clone();
            set_coefficient(&mut bad, 0, 3329);
            assert_eq!(
                import(&one_asymmetric_key(1, alg_id, seed, false, Some(&bad))),
                Err(ErrorKind::InvalidKey),
                "{a:?}: v2 publicKey failing FIPS 203 7.2"
            );
        }
        assert_eq!(
            import(&one_asymmetric_key(0, alg_id, seed, false, Some(&pk))),
            Err(ErrorKind::MalformedEncoding),
            "{a:?}: publicKey in v1"
        );
        assert_eq!(
            import(&one_asymmetric_key(1, alg_id, seed, true, Some(&pk))),
            Err(ErrorKind::MalformedEncoding),
            "{a:?}: attributes"
        );
        assert_eq!(
            import(&one_asymmetric_key(2, alg_id, seed, false, None)),
            Err(ErrorKind::UnsupportedFormatVersion),
            "{a:?}: version 2"
        );
    }
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn n15_lifecycle_on_real_keys() {
    let c = ctx(all_params());
    let cx = sctx(b"n15");
    let state_err = |r: ErrorKind, why: &str| assert_eq!(r, ErrorKind::KeyStateViolation, "{why}");

    // Signatures: walk the signing key through every post-active state; the verifying key stays Active.
    let kp = c.signature().generate(Algorithm::MlDsa65).unwrap();
    let sig = c.signature().sign(&kp.signing, b"m", &cx).unwrap();
    assert_eq!(kp.signing.state(), KeyState::Active);
    kp.signing.transition(KeyState::Retiring).unwrap();
    c.signature().sign(&kp.signing, b"m", &cx).unwrap();
    for to in [KeyState::Retired, KeyState::Revoked, KeyState::Compromised] {
        kp.signing.transition(to).unwrap();
        state_err(
            c.signature()
                .sign(&kp.signing, b"m", &cx)
                .unwrap_err()
                .kind(),
            &format!("sign in {to:?}"),
        );
        state_err(
            c.signature()
                .export_private_key_pkcs8_seed(&kp.signing)
                .unwrap_err()
                .kind(),
            &format!("export private in {to:?}"),
        );
    }
    kp.signing.transition(KeyState::Destroyed).unwrap();
    state_err(
        c.signature().verifying_key(&kp.signing).unwrap_err().kind(),
        "export public from destroyed",
    );
    assert_eq!(
        kp.signing.transition(KeyState::Active).unwrap_err().kind(),
        ErrorKind::KeyStateViolation,
        "destroyed is terminal"
    );
    // Verification with a Retired verifying key still works; Revoked does not.
    kp.verifying.transition(KeyState::Retired).unwrap();
    c.signature()
        .verify(Algorithm::MlDsa65, &kp.verifying, b"m", &cx, &sig)
        .unwrap();
    kp.verifying.transition(KeyState::Revoked).unwrap();
    state_err(
        c.signature()
            .verify(Algorithm::MlDsa65, &kp.verifying, b"m", &cx, &sig)
            .unwrap_err()
            .kind(),
        "verify in Revoked",
    );

    // KEM: encapsulation is producing; decapsulation survives until Destroyed.
    let kk = c.kem().generate(Algorithm::MlKem768).unwrap();
    let (ct, k) = c.kem().encapsulate(&kk.encapsulation).unwrap();
    kk.encapsulation.transition(KeyState::Retired).unwrap();
    state_err(
        c.kem().encapsulate(&kk.encapsulation).unwrap_err().kind(),
        "encapsulate in Retired",
    );
    for to in [KeyState::Retired, KeyState::Revoked, KeyState::Compromised] {
        kk.decapsulation.transition(to).unwrap();
        let k2 = c.kem().decapsulate(&kk.decapsulation, &ct).unwrap();
        assert_eq!(
            k2.expose_secret(),
            k.expose_secret(),
            "decapsulate in {to:?}"
        );
    }
    kk.decapsulation.transition(KeyState::Destroyed).unwrap();
    state_err(
        c.kem()
            .decapsulate(&kk.decapsulation, &ct)
            .unwrap_err()
            .kind(),
        "decapsulate in Destroyed",
    );

    // AEAD: sealing stops at Retired; opening survives until Destroyed.
    let key = c.aead().generate_key().unwrap();
    let s = c.aead().seal(&key, b"", b"pt").unwrap();
    for to in [KeyState::Retired, KeyState::Revoked, KeyState::Compromised] {
        key.transition(to).unwrap();
        state_err(
            c.aead().seal(&key, b"", b"pt").unwrap_err().kind(),
            &format!("seal in {to:?}"),
        );
        assert_eq!(c.aead().open(&key, &s, b"").unwrap().expose_secret(), b"pt");
    }
    let used = key.invocations_used();
    key.transition(KeyState::Destroyed).unwrap();
    state_err(
        c.aead().open(&key, &s, b"").unwrap_err().kind(),
        "open in Destroyed",
    );
    assert_eq!(
        key.invocations_used(),
        used,
        "refused seals consume no budget"
    );
}
