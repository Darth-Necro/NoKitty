//! ACVP and KAT answers that need fixed randomness, run through the OpenSSL provider's own encapsulate
//! and sign code paths.
//!
//! `OpenSslProvider::kat_encapsulate` and `kat_sign` exist only with the provider's non-default
//! `kat-internal` feature, which only this crate's dev-dependency enables. They share one implementation
//! with `KemOps::encapsulate` and `SignatureOps::sign` (grant check, algorithm and key-kind checks, the
//! same FFI call) and differ only in passing OpenSSL's `ikme` or `test-entropy` parameter. Grants come
//! from `Policy::evaluate`; keys are imported through the provider contract, so the encapsulation key
//! also passes the FIPS 203 section 7.2 checks.
//!
//! Needs OpenSSL >= 3.5 at runtime; `#[ignore]`d.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use nokitty::policy::{
    Effect, Mode, OPENSSL, OPENSSL_ACCEPTED, Policy, PolicyDocument, ProviderClass,
    ProviderRequirement, Rule,
};
use nokitty::{Algorithm, Operation, SignatureContext};
use nokitty_core::errors::ErrorKind;
use nokitty_core::key_lifecycle::KeyState;
use nokitty_core::policy::{Decision, Grant, KeyContext, KeyOrigin, ProviderDescriptor, Request};
use nokitty_core::provider::{Provider, Secret};
use nokitty_openssl::OpenSslProvider;
use std::collections::HashMap;
use std::sync::Arc;

const NEEDS: &str = "needs a supported OpenSSL at runtime";

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex32(s: &str) -> [u8; 32] {
    hex(s).try_into().expect("32 bytes")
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

struct Env {
    p: Arc<OpenSslProvider>,
    policy: Policy,
    desc: ProviderDescriptor,
}

impl Env {
    fn new() -> Env {
        let p = OpenSslProvider::initialize().expect(NEEDS);
        let algs = [
            Algorithm::MlKem512,
            Algorithm::MlKem768,
            Algorithm::MlKem1024,
            Algorithm::MlDsa44,
            Algorithm::MlDsa65,
            Algorithm::MlDsa87,
        ];
        let policy = Policy::new(PolicyDocument {
            id: "test-kat-internal".into(),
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
        })
        .unwrap();
        let id = p.identity();
        let desc = ProviderDescriptor {
            id: id.id,
            version: id.implementation_version,
            class: id.class,
            capabilities: p.capabilities().to_vec(),
        };
        Env { p, policy, desc }
    }

    /// A grant issued by the policy engine; operations on a key carry an imported, active key context.
    fn grant(&self, a: Algorithm, op: Operation) -> Grant {
        let key = (!matches!(
            op,
            Operation::GenerateKey | Operation::ImportPublicKey | Operation::ImportPrivateKey
        ))
        .then_some(KeyContext {
            algorithm: a,
            state: KeyState::Active,
            origin: KeyOrigin::Imported,
        });
        match self.policy.evaluate(&Request {
            algorithm: a,
            operation: op,
            provider: &self.desc,
            key,
            now: None,
        }) {
            Decision::Allow(g) => g,
            Decision::Deny(r) => panic!("{a:?} {op:?}: {r:?}"),
        }
    }
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn acvp_mlkem_encapsulation_with_fixed_m_through_the_provider() {
    let e = Env::new();
    let kem = e.p.kem().unwrap();
    let recs = records(include_str!("vectors/acvp_mlkem_encap.txt"));
    assert_eq!(recs.len(), 75, "ACVP encapsulation AFT cases");
    let mut per_set: HashMap<String, usize> = HashMap::new();
    for r in &recs {
        let a = alg(&r["set"]);
        let ek = kem
            .import_encapsulation_key(&e.grant(a, Operation::ImportPublicKey), a, &hex(&r["ek"]))
            .unwrap();
        let (c, k) =
            e.p.kat_encapsulate(
                &e.grant(a, Operation::Encapsulate),
                ek.as_ref(),
                &hex32(&r["m"]),
            )
            .unwrap();
        assert_eq!(c, hex(&r["c"]), "{} tcid {} c", r["set"], r["tcid"]);
        assert_eq!(
            k.expose_secret()[..],
            hex(&r["k"])[..],
            "{} tcid {} k",
            r["set"],
            r["tcid"]
        );
        // The hook keeps the production checks: a grant for another operation or parameter set is refused.
        let wrong_op = e.grant(a, Operation::Decapsulate);
        assert_eq!(
            e.p.kat_encapsulate(&wrong_op, ek.as_ref(), &hex32(&r["m"]))
                .unwrap_err()
                .kind(),
            ErrorKind::PolicyDenied
        );
        let other = if a == Algorithm::MlKem768 {
            Algorithm::MlKem512
        } else {
            Algorithm::MlKem768
        };
        assert_eq!(
            e.p.kat_encapsulate(
                &e.grant(other, Operation::Encapsulate),
                ek.as_ref(),
                &hex32(&r["m"])
            )
            .unwrap_err()
            .kind(),
            ErrorKind::PolicyDenied
        );
        // Production encapsulation under the same key uses fresh randomness: two calls differ, and
        // neither is the fixed-m answer.
        let enc = || {
            kem.encapsulate(&e.grant(a, Operation::Encapsulate), ek.as_ref())
                .unwrap()
                .0
        };
        let (c2, c3) = (enc(), enc());
        assert_ne!(
            c2, c3,
            "{} tcid {}: production encapsulation repeated m",
            r["set"], r["tcid"]
        );
        assert_ne!(c2, c);
        *per_set.entry(r["set"].clone()).or_default() += 1;
    }
    assert_eq!(per_set.len(), 3, "{per_set:?}");
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn mldsa_kat_signatures_through_the_provider() {
    let e = Env::new();
    let sig = e.p.signature().unwrap();
    let recs = records(include_str!("vectors/pqkat_mldsa_pure.txt"));
    assert_eq!(recs.len(), 6, "3 parameter sets x {{det, hedged}}");
    let (mut det, mut hedged) = (0, 0);
    for r in &recs {
        let a = alg(&r["set"]);
        let sk = sig
            .import_signing_key_seed(
                &e.grant(a, Operation::ImportPrivateKey),
                a,
                &Secret::new(hex32(&r["xi"])),
            )
            .unwrap();
        let vk = sig
            .export_verification_key(&e.grant(a, Operation::ExportPublicKey), sk.as_ref())
            .unwrap();
        assert_eq!(vk, hex(&r["pk"]), "{} {} pk", r["set"], r["mode"]);
        let vk = sig
            .import_verification_key(&e.grant(a, Operation::ImportPublicKey), a, &vk)
            .unwrap();
        let rnd = match r["mode"].as_str() {
            "det" => {
                det += 1;
                [0u8; 32]
            }
            "hedged" => {
                hedged += 1;
                hex32(&r["rnd"])
            }
            m => panic!("mode {m}"),
        };
        let msg = hex(&r["msg"]);
        let cx = SignatureContext::new(&hex(&r["ctx"])).unwrap();
        let got =
            e.p.kat_sign(&e.grant(a, Operation::Sign), sk.as_ref(), &msg, &cx, &rnd)
                .unwrap();
        assert_eq!(got, hex(&r["sig"]), "{} {} sig", r["set"], r["mode"]);
        sig.verify(&e.grant(a, Operation::Verify), vk.as_ref(), &msg, &cx, &got)
            .unwrap();
        // Same checks as production: a verify grant does not authorize signing.
        assert_eq!(
            e.p.kat_sign(&e.grant(a, Operation::Verify), sk.as_ref(), &msg, &cx, &rnd)
                .unwrap_err()
                .kind(),
            ErrorKind::PolicyDenied
        );
        // Production signing stays hedged: two signatures of the same input differ, and neither is the
        // fixed-randomness answer.
        let s1 = sig
            .sign(&e.grant(a, Operation::Sign), sk.as_ref(), &msg, &cx)
            .unwrap();
        let s2 = sig
            .sign(&e.grant(a, Operation::Sign), sk.as_ref(), &msg, &cx)
            .unwrap();
        assert_ne!(s1, s2, "{}: production signing is not hedged", r["set"]);
        assert_ne!(s1, got);
        sig.verify(&e.grant(a, Operation::Verify), vk.as_ref(), &msg, &cx, &s1)
            .unwrap();
    }
    assert_eq!((det, hedged), (3, 3));
}
