//! DER interoperability with the `openssl` command line (contract §15, coordination item C-2).
//!
//! The encodings below are produced by a deliberately small, test-only encoder written from RFC 5958, RFC 5280,
//! RFC 9935 (ML-KEM) and RFC 9881 (ML-DSA) as summarized in `specifications/KEY_FORMATS.md`; the RFC texts
//! themselves were not retrievable in this session (rfc-editor.org is blocked). OpenSSL's own seed-only
//! PKCS#8 output is the independent reference. Needs `OPENSSL_DIR` (an OpenSSL >= 3.5 prefix with `bin/openssl`).
#![allow(
    clippy::print_stderr,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::needless_pass_by_value
)]

use nokitty_core::ids::{Algorithm, Operation};
use nokitty_core::key_lifecycle::KeyState;
use nokitty_core::policy::{
    Decision, Effect, Grant, KeyContext, KeyOrigin, Mode, OPENSSL, OPENSSL_ACCEPTED, Policy,
    PolicyDocument, ProviderClass, ProviderDescriptor, ProviderRequirement, Request, Rule,
};
use nokitty_core::provider::{Provider, Secret};
use nokitty_openssl::OpenSslProvider;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;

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

fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![u8::try_from(n).unwrap()]
    } else if n < 0x100 {
        vec![0x81, u8::try_from(n).unwrap()]
    } else {
        vec![
            0x82,
            u8::try_from(n >> 8).unwrap(),
            u8::try_from(n & 0xff).unwrap(),
        ]
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend(der_len(content.len()));
    v.extend_from_slice(content);
    v
}

/// DER OID content bytes for id-alg-ml-kem-* (2.16.840.1.101.3.4.4.n) and id-ml-dsa-* (2.16.840.1.101.3.4.3.n).
fn oid(alg: Algorithm) -> Vec<u8> {
    let (arc, n) = match alg {
        Algorithm::MlKem512 => (4, 1),
        Algorithm::MlKem768 => (4, 2),
        Algorithm::MlKem1024 => (4, 3),
        Algorithm::MlDsa44 => (3, 17),
        Algorithm::MlDsa65 => (3, 18),
        _ => (3, 19),
    };
    vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, arc, n]
}

fn alg_id(alg: Algorithm) -> Vec<u8> {
    tlv(0x30, &tlv(0x06, &oid(alg))) // parameters absent
}

fn spki(alg: Algorithm, pk: &[u8]) -> Vec<u8> {
    let mut bits = vec![0u8]; // zero unused bits
    bits.extend_from_slice(pk);
    let mut c = alg_id(alg);
    c.extend(tlv(0x03, &bits));
    tlv(0x30, &c)
}

/// PKCS#8 v1, seed-only: privateKey OCTET STRING wrapping the `seed [0] IMPLICIT OCTET STRING` choice (tag 0x80).
fn pkcs8_seed(alg: Algorithm, seed: &[u8]) -> Vec<u8> {
    let mut c = tlv(0x02, &[0]);
    c.extend(alg_id(alg));
    c.extend(tlv(0x04, &tlv(0x80, seed)));
    tlv(0x30, &c)
}

fn openssl_bin() -> PathBuf {
    PathBuf::from(std::env::var("OPENSSL_DIR").expect("OPENSSL_DIR")).join("bin/openssl")
}

fn run(args: &[&str], stdin: Option<&[u8]>) -> Vec<u8> {
    let lib = format!("{}/lib", std::env::var("OPENSSL_DIR").unwrap());
    let mut child = Command::new(openssl_bin())
        .args(args)
        .env("LD_LIBRARY_PATH", lib)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(i) = stdin {
        child.stdin.take().unwrap().write_all(i).unwrap();
    } else {
        drop(child.stdin.take());
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "openssl {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

/// Parse `30 L { 02 01 00, 30 L { 06 L oid }, 04 L { 80 L seed } }` and return (oid, seed). Panics on any deviation.
fn parse_pkcs8_seed_only(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    fn take(b: &[u8], tag: u8) -> (&[u8], &[u8]) {
        assert_eq!(b[0], tag, "unexpected tag {:#x}, wanted {tag:#x}", b[0]);
        let (len, hdr) = if b[1] < 0x80 {
            (usize::from(b[1]), 2)
        } else if b[1] == 0x81 {
            (usize::from(b[2]), 3)
        } else {
            assert_eq!(b[1], 0x82);
            ((usize::from(b[2]) << 8) | usize::from(b[3]), 4)
        };
        (&b[hdr..hdr + len], &b[hdr + len..])
    }
    let (outer, rest) = take(der, 0x30);
    assert!(rest.is_empty(), "trailing bytes after PKCS#8");
    let (ver, r) = take(outer, 0x02);
    assert_eq!(ver, [0], "PKCS#8 version must be 0");
    let (algid, r) = take(r, 0x30);
    let (oid, params) = take(algid, 0x06);
    assert!(
        params.is_empty(),
        "AlgorithmIdentifier parameters must be absent"
    );
    let (pk_octets, r) = take(r, 0x04);
    assert!(r.is_empty(), "unexpected attributes or public key");
    let (seed, rest) = take(pk_octets, 0x80);
    assert!(rest.is_empty(), "privateKey is not the seed-only choice");
    (oid.to_vec(), seed.to_vec())
}

const CASES: [(Algorithm, &str, &str, usize); 6] = [
    (
        Algorithm::MlKem512,
        "ML-KEM-512",
        "ml-kem.output_formats=seed-only",
        64,
    ),
    (
        Algorithm::MlKem768,
        "ML-KEM-768",
        "ml-kem.output_formats=seed-only",
        64,
    ),
    (
        Algorithm::MlKem1024,
        "ML-KEM-1024",
        "ml-kem.output_formats=seed-only",
        64,
    ),
    (
        Algorithm::MlDsa44,
        "ML-DSA-44",
        "ml-dsa.output_formats=seed-only",
        32,
    ),
    (
        Algorithm::MlDsa65,
        "ML-DSA-65",
        "ml-dsa.output_formats=seed-only",
        32,
    ),
    (
        Algorithm::MlDsa87,
        "ML-DSA-87",
        "ml-dsa.output_formats=seed-only",
        32,
    ),
];

fn pub_from_provider(e: &Env, alg: Algorithm, seed: &[u8]) -> Vec<u8> {
    if matches!(
        alg,
        Algorithm::MlKem512 | Algorithm::MlKem768 | Algorithm::MlKem1024
    ) {
        let k = e.p.kem().unwrap();
        let s = Secret::new(<[u8; 64]>::try_from(seed).unwrap());
        let h = k
            .import_decapsulation_key_seed(&e.g(alg, Operation::ImportPrivateKey), alg, &s)
            .unwrap();
        k.export_encapsulation_key(&e.g(alg, Operation::ExportPublicKey), h.as_ref())
            .unwrap()
    } else {
        let k = e.p.signature().unwrap();
        let s = Secret::new(<[u8; 32]>::try_from(seed).unwrap());
        let h = k
            .import_signing_key_seed(&e.g(alg, Operation::ImportPrivateKey), alg, &s)
            .unwrap();
        k.export_verification_key(&e.g(alg, Operation::ExportPublicKey), h.as_ref())
            .unwrap()
    }
}

#[test]
#[ignore = "requires OPENSSL_DIR with an OpenSSL >= 3.5 command line"]
fn openssl_seed_only_pkcs8_and_spki_match_nokitty_encoding() {
    let e = env();
    for (alg, name, provparam, seed_len) in CASES {
        // OpenSSL emits seed-only PKCS#8 (C-2 reference).
        let pkcs8 = run(
            &[
                "genpkey",
                "-algorithm",
                name,
                "-provparam",
                provparam,
                "-outform",
                "DER",
            ],
            None,
        );
        let (got_oid, seed) = parse_pkcs8_seed_only(&pkcs8);
        assert_eq!(got_oid, oid(alg), "{name}: OID");
        assert_eq!(seed.len(), seed_len, "{name}: seed length");
        // The provider, given only that seed, must derive the public key OpenSSL derives.
        let want_spki = run(
            &["pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
            Some(&pkcs8),
        );
        let pk = pub_from_provider(&e, alg, &seed);
        assert_eq!(
            want_spki,
            spki(alg, &pk),
            "{name}: SPKI produced by OpenSSL differs from the test encoder over the provider's key"
        );
        // NoKitty's canonical encoding of the same seed is byte-identical to OpenSSL's PKCS#8.
        assert_eq!(
            pkcs8,
            pkcs8_seed(alg, &seed),
            "{name}: seed-only PKCS#8 differs from OpenSSL's output"
        );
    }
}

#[test]
#[ignore = "requires OPENSSL_DIR with an OpenSSL >= 3.5 command line"]
fn nokitty_encodings_are_accepted_by_openssl() {
    let e = env();
    for (alg, name, _, _) in CASES {
        // A key generated by the provider, exported as seed, encoded by the test encoder, read by `openssl pkey`.
        let (seed, pk) = if matches!(
            alg,
            Algorithm::MlKem512 | Algorithm::MlKem768 | Algorithm::MlKem1024
        ) {
            let k = e.p.kem().unwrap();
            let kp = k.generate(&e.g(alg, Operation::GenerateKey), alg).unwrap();
            let s = k
                .export_decapsulation_key_seed(
                    &e.g(alg, Operation::ExportPrivateKey),
                    kp.private.as_ref(),
                )
                .unwrap();
            let pk = k
                .export_encapsulation_key(&e.g(alg, Operation::ExportPublicKey), kp.public.as_ref())
                .unwrap();
            (s.expose_secret().to_vec(), pk)
        } else {
            let k = e.p.signature().unwrap();
            let kp = k.generate(&e.g(alg, Operation::GenerateKey), alg).unwrap();
            let s = k
                .export_signing_key_seed(
                    &e.g(alg, Operation::ExportPrivateKey),
                    kp.private.as_ref(),
                )
                .unwrap();
            let pk = k
                .export_verification_key(&e.g(alg, Operation::ExportPublicKey), kp.public.as_ref())
                .unwrap();
            (s.expose_secret().to_vec(), pk)
        };
        let der = pkcs8_seed(alg, &seed);
        let pubout = run(
            &["pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
            Some(&der),
        );
        assert_eq!(
            pubout,
            spki(alg, &pk),
            "{name}: OpenSSL's SPKI from our PKCS#8 differs from our SPKI"
        );
        // OpenSSL accepts our SPKI as a public key and reports the algorithm.
        let text = run(
            &["pkey", "-pubin", "-inform", "DER", "-noout", "-text"],
            Some(&spki(alg, &pk)),
        );
        assert!(
            String::from_utf8_lossy(&text).contains(name),
            "{name}: not named in OpenSSL's text output"
        );
        // Malformed encodings must be rejected by OpenSSL too (reference for the strict-DER tests).
        let mut trailing = spki(alg, &pk);
        trailing.push(0);
        // Observation, not an assertion: the OpenSSL command line may tolerate trailing bytes after the outer
        // SEQUENCE. NoKitty's own strict parser (nokitty-core, Agent 03) must therefore not delegate DER checks.
        let tolerated = openssl_accepts(&["pkey", "-pubin", "-inform", "DER", "-noout"], &trailing);
        eprintln!("OBSERVED {name}: openssl pkey accepts a trailing byte after SPKI = {tolerated}");
        let mut truncated = spki(alg, &pk);
        truncated.truncate(truncated.len() - 1);
        assert!(
            !openssl_accepts(&["pkey", "-pubin", "-inform", "DER", "-noout"], &truncated),
            "{name}: truncated SPKI accepted"
        );
    }
}

fn openssl_accepts(args: &[&str], input: &[u8]) -> bool {
    let lib = format!("{}/lib", std::env::var("OPENSSL_DIR").unwrap());
    let mut child = Command::new(openssl_bin())
        .args(args)
        .env("LD_LIBRARY_PATH", lib)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait().unwrap().success()
}
