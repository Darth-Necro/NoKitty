//! Known answers that need fixed randomness, run against the OpenSSL runtime that `NoKitty` binds to.
//!
//! The facade and the provider never accept caller-chosen randomness, by design. The ACVP ML-KEM
//! `encapsulation` cases (fixed `m`) and the ML-DSA KAT signatures (deterministic, or hedged with a fixed
//! `rnd`) are therefore produced by the `openssl` command of the same installation (`OPENSSL_DIR`), using
//! the documented test parameters `ikme`, `deterministic` and `test-entropy`. Every key reaches that
//! command through `NoKitty`: imported through the facade (which runs the codec and the FIPS 203 §7.2
//! checks), then exported as SPKI or seed-only PKCS#8 PEM. The results are compared with the published
//! values and then checked again through the facade.
//!
//! This test establishes that `NoKitty`'s key encodings carry the exact key and that the bound runtime's
//! ML-KEM encapsulation and ML-DSA signing match ACVP and the independent KAT. The provider's own
//! encapsulate and sign paths run the same answers in `kat_internal.rs`, through the test-only
//! `kat-internal` feature.
//!
//! Needs `OPENSSL_DIR` (OpenSSL >= 3.5 with `bin/openssl`) at runtime; `#[ignore]`d.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use nokitty::formats::{encode_pkcs8_seed, encode_spki};
use nokitty::policy::{
    Effect, Mode, OPENSSL, OPENSSL_ACCEPTED, Policy, PolicyDocument, ProviderClass,
    ProviderRequirement, Rule,
};
use nokitty::{Algorithm, Context, Operation, SignatureContext};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;

const NEEDS: &str = "needs a supported OpenSSL at runtime";

fn ctx() -> Context {
    let algs = [
        Algorithm::MlKem512,
        Algorithm::MlKem768,
        Algorithm::MlKem1024,
        Algorithm::MlDsa44,
        Algorithm::MlDsa65,
        Algorithm::MlDsa87,
    ];
    let doc = PolicyDocument {
        id: "test-acvp-runtime".into(),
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
        allow_seal_with_imported_symmetric_key: false,
        not_after: None,
    };
    Context::builder()
        .policy(Policy::new(doc).unwrap())
        .provider(nokitty::openssl_provider().expect(NEEDS))
        .build()
        .unwrap()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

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

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let d = std::env::temp_dir().join(format!("nokitty-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        Scratch(d)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let p = self.path(name);
        let _ = std::fs::remove_file(&p);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)
            .unwrap();
        f.write_all(bytes).unwrap();
        p
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn openssl(args: &[&str]) {
    let dir =
        std::env::var("OPENSSL_DIR").expect("OPENSSL_DIR must point at an OpenSSL >= 3.5 prefix");
    let old = std::env::var("LD_LIBRARY_PATH").unwrap_or_default();
    let out = Command::new(Path::new(&dir).join("bin").join("openssl"))
        .args(args)
        .env("LD_LIBRARY_PATH", format!("{dir}/lib:{old}"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn acvp_mlkem_encapsulation_with_fixed_m_on_keys_exported_by_nokitty() {
    let c = ctx();
    let dir = Scratch::new("acvp-encap");
    let recs = records(include_str!("vectors/acvp_mlkem_encap.txt"));
    assert_eq!(recs.len(), 75);
    for r in &recs {
        let a = alg(&r["set"]);
        let label = format!("{} tcid {}", r["set"], r["tcid"]);
        let ek = c
            .kem()
            .import_encapsulation_key(&encode_spki(a, &hex(&r["ek"])).unwrap())
            .unwrap_or_else(|e| panic!("{label}: {e:?}"));
        let pem = c.kem().export_encapsulation_key_pem(&ek).unwrap();
        let ek_path = dir.write("ek.pem", pem.as_bytes());
        let (ct, ss) = (dir.path("c.bin"), dir.path("k.bin"));
        let _ = std::fs::remove_file(&ct);
        let _ = std::fs::remove_file(&ss);
        openssl(&[
            "pkeyutl",
            "-encap",
            "-pubin",
            "-inkey",
            s(&ek_path),
            "-pkeyopt",
            &format!("hexikme:{}", r["m"]),
            "-out",
            s(&ct),
            "-secret",
            s(&ss),
        ]);
        assert_eq!(std::fs::read(&ct).unwrap(), hex(&r["c"]), "{label}: c");
        assert_eq!(std::fs::read(&ss).unwrap(), hex(&r["k"]), "{label}: k");
    }
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn mldsa_kat_signatures_from_seed_keys_exported_by_nokitty() {
    let c = ctx();
    let dir = Scratch::new("mldsa-kat");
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
        let pem = c.signature().export_private_key_pem(&sk).unwrap();
        let sk_path = dir.write("sk.pem", pem.expose_secret());
        let msg = hex(&r["msg"]);
        let msg_path = dir.write("msg.bin", &msg);
        let sig_path = dir.path("sig.bin");
        let _ = std::fs::remove_file(&sig_path);
        let randomness = if r["mode"] == "det" {
            "deterministic:1".to_owned()
        } else {
            format!("hextest-entropy:{}", r["rnd"])
        };
        openssl(&[
            "pkeyutl",
            "-sign",
            "-rawin",
            "-inkey",
            s(&sk_path),
            "-in",
            s(&msg_path),
            "-pkeyopt",
            &randomness,
            "-pkeyopt",
            &format!("hexcontext-string:{}", r["ctx"]),
            "-out",
            s(&sig_path),
        ]);
        let sig = std::fs::read(&sig_path).unwrap();
        assert_eq!(sig, hex(&r["sig"]), "{label}");
        let vk = c.signature().verifying_key(&sk).unwrap();
        c.signature()
            .verify(
                a,
                &vk,
                &msg,
                &SignatureContext::new(&hex(&r["ctx"])).unwrap(),
                &sig,
            )
            .unwrap();
    }
}
