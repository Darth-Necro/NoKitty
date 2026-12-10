//! Error-contract completeness (`ERROR_CONTRACT.md` §2, ADR-0105).
//!
//! For every `ErrorKind` variant, this module either provokes it through the public facade API, with
//! the mock provider of the parent module standing in for the operational one, or records why no
//! public operation can produce it. The variant list is checked against the `ErrorKind` declaration in
//! `nokitty-core/src/errors.rs`, so adding a variant fails this test until it is classified here.
//! Every `exit_code()` is checked against the "Exit" column of `ERROR_CONTRACT.md` §2, and the set of
//! codes against the exit-status table of `docs/development/GETTING_STARTED.md`.

use super::{MockProvider, aead_key, ctx_for, dk, ek, openssl_mock, sctx, sealed, sk, vk};
use crate::{Context, ErrorKind, KeyState};
use nokitty_core::errors::Error;
use nokitty_core::ids::Algorithm;
use nokitty_core::key_formats::{encode_pkcs8_seed, encode_spki};
use nokitty_core::policy::{
    KeyOrigin, OPENSSL, ProviderClass, ProviderId, Version, default_operational,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// How a kind is reached.
enum Reach {
    /// Produced by the facade or `nokitty-core` from caller input, before or without a provider call.
    Facade(Error),
    /// Produced by a provider; the facade must report the same kind (mock provider stands in).
    Provider(Error),
    /// No public operation produces it in this release; the reason says why.
    Reserved(&'static str),
}

const ERRORS_RS: &str = include_str!("../../../nokitty-core/src/errors.rs");
const ERROR_CONTRACT_MD: &str = include_str!("../../../../specifications/ERROR_CONTRACT.md");
const GETTING_STARTED_MD: &str = include_str!("../../../../docs/development/GETTING_STARTED.md");

/// Every variant, in declaration order. Checked against `errors.rs` below.
const ALL: [ErrorKind; 27] = [
    ErrorKind::ProviderUnavailable,
    ErrorKind::ProviderInitialization,
    ErrorKind::ProviderVersionRejected,
    ErrorKind::ProviderNotAuthorized,
    ErrorKind::ProviderMismatch,
    ErrorKind::UnsupportedAlgorithm,
    ErrorKind::UnauthorizedAlgorithm,
    ErrorKind::UnsupportedOperation,
    ErrorKind::InvalidKey,
    ErrorKind::KeyUsageViolation,
    ErrorKind::KeyStateViolation,
    ErrorKind::KeyInvocationLimitReached,
    ErrorKind::InvalidInputLength,
    ErrorKind::MalformedEncoding,
    ErrorKind::UnknownAlgorithmIdentifier,
    ErrorKind::UnsupportedFormatVersion,
    ErrorKind::AuthenticationFailed,
    ErrorKind::InvalidSignature,
    ErrorKind::RandomnessFailure,
    ErrorKind::ResourceLimitExceeded,
    ErrorKind::InternalProviderFailure,
    ErrorKind::InvalidPolicy,
    ErrorKind::PolicyDenied,
    ErrorKind::PolicyExpired,
    ErrorKind::UnauthorizedMigration,
    ErrorKind::UnauthorizedRecovery,
    ErrorKind::Internal,
];

fn name(k: ErrorKind) -> String {
    format!("{k:?}")
}

/// Variant names declared in `pub enum ErrorKind { ... }`.
fn declared_variants() -> Vec<String> {
    let start = ERRORS_RS
        .find("pub enum ErrorKind {")
        .expect("ErrorKind declaration");
    let body = &ERRORS_RS[start..];
    let body = &body[body.find('{').unwrap() + 1..body.find("\n}").unwrap()];
    body.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//") && !l.starts_with('#'))
        .map(|l| l.trim_end_matches(',').to_owned())
        .collect()
}

/// Rows of a Markdown table, as cells, after the line `header`.
fn table_rows<'a>(doc: &'a str, header: &str) -> Vec<Vec<&'a str>> {
    let start = doc.find(header).expect("table header present");
    doc[start..]
        .lines()
        .skip(2)
        .take_while(|l| l.starts_with('|'))
        .map(|l| l.trim_matches('|').split('|').map(str::trim).collect())
        .collect()
}

fn ctx_with(p: MockProvider) -> (Arc<MockProvider>, Context) {
    let p = Arc::new(p);
    let c = ctx_for(&p);
    (p, c)
}

fn err<T>(r: Result<T, Error>) -> Error {
    r.err().expect("operation unexpectedly succeeded")
}

fn mlkem768_spki() -> Vec<u8> {
    encode_spki(Algorithm::MlKem768, &[0u8; 1184]).unwrap()
}

/// Replace the last byte of the ML-KEM-768 OID (2.16.840.1.101.3.4.4.2) in a DER encoding.
fn patch_mlkem768_oid(der: &mut [u8], last: u8) {
    let oid = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02];
    let at = der
        .windows(oid.len())
        .position(|w| w == oid)
        .expect("ML-KEM-768 OID present");
    der[at + oid.len() - 1] = last;
}

#[allow(clippy::too_many_lines, reason = "one arm per error kind")]
fn reach(k: ErrorKind) -> Reach {
    use Reach::{Facade, Provider, Reserved};
    match k {
        ErrorKind::ProviderUnavailable => Facade(err(Context::builder()
            .policy(default_operational())
            .build())),
        ErrorKind::ProviderInitialization => {
            let (a, b) = (Arc::new(openssl_mock()), Arc::new(openssl_mock()));
            Facade(err(Context::builder()
                .policy(default_operational())
                .provider(a)
                .provider(b)
                .build()))
        }
        ErrorKind::ProviderVersionRejected => {
            let (_, c) = ctx_with(MockProvider::new(
                OPENSSL,
                Version(3, 4, 0),
                ProviderClass::Operational,
            ));
            Facade(err(c.kem().generate(Algorithm::MlKem768)))
        }
        ErrorKind::ProviderNotAuthorized => {
            let (_, c) = ctx_with(MockProvider::new(
                OPENSSL,
                Version(3, 5, 10),
                ProviderClass::Research,
            ));
            Facade(err(c.kem().generate(Algorithm::MlKem768)))
        }
        ErrorKind::ProviderMismatch => {
            let (_, c) = ctx_with(openssl_mock());
            let foreign = MockProvider::new(
                ProviderId("other"),
                Version(1, 0, 0),
                ProviderClass::Operational,
            );
            Facade(err(c.kem().encapsulate(&ek(&foreign, Algorithm::MlKem768))))
        }
        ErrorKind::UnsupportedAlgorithm => {
            let mut m = openssl_mock();
            m.caps.clear();
            let (_, c) = ctx_with(m);
            Facade(err(c.kem().generate(Algorithm::MlKem768)))
        }
        ErrorKind::UnauthorizedAlgorithm => {
            // Ed25519 is legacy, read-only: producing a key is refused by classification.
            let (_, c) = ctx_with(openssl_mock());
            Facade(err(c.signature().generate(Algorithm::Ed25519)))
        }
        ErrorKind::UnsupportedOperation => {
            // Digest is not an operation of the KEM family.
            let (_, c) = ctx_with(openssl_mock());
            Facade(err(c.digest().hash(Algorithm::MlKem768, b"x")))
        }
        ErrorKind::InvalidKey => {
            // An ML-KEM-768 key under the ML-KEM-1024 OID has the wrong length.
            let (_, c) = ctx_with(openssl_mock());
            let mut der = mlkem768_spki();
            patch_mlkem768_oid(&mut der, 0x03);
            Facade(err(c.kem().import_encapsulation_key(&der)))
        }
        ErrorKind::KeyUsageViolation => {
            let (p, c) = ctx_with(openssl_mock());
            Facade(err(c.signature().verify(
                Algorithm::MlDsa87,
                &vk(&p, Algorithm::MlDsa44),
                b"m",
                &sctx(),
                &[0; 2420],
            )))
        }
        ErrorKind::KeyStateViolation => {
            let (p, c) = ctx_with(openssl_mock());
            let key = sk(&p, Algorithm::MlDsa65);
            key.transition(KeyState::Retired).unwrap();
            Facade(err(c.signature().sign(&key, b"m", &sctx())))
        }
        ErrorKind::KeyInvocationLimitReached => {
            let (p, c) = ctx_with(openssl_mock());
            Facade(err(c.aead().seal(
                &aead_key(&p, KeyOrigin::Generated, 0),
                b"",
                b"m",
            )))
        }
        ErrorKind::InvalidInputLength => {
            let (p, c) = ctx_with(openssl_mock());
            Facade(err(c
                .kem()
                .decapsulate(&dk(&p, Algorithm::MlKem768), &[0u8; 7])))
        }
        ErrorKind::MalformedEncoding => {
            let (_, c) = ctx_with(openssl_mock());
            Facade(err(c.kem().import_encapsulation_key(b"\x30\x03\x02")))
        }
        ErrorKind::UnknownAlgorithmIdentifier => {
            let (_, c) = ctx_with(openssl_mock());
            let mut der = mlkem768_spki();
            patch_mlkem768_oid(&mut der, 0x7f);
            Facade(err(c.kem().import_encapsulation_key(&der)))
        }
        ErrorKind::UnsupportedFormatVersion => {
            // OneAsymmetricKey version 5 (RFC 5958 defines 0 and 1).
            let (_, c) = ctx_with(openssl_mock());
            let der = encode_pkcs8_seed(Algorithm::MlKem768, &[7u8; 64]).unwrap();
            let mut der = der.expose_secret().clone();
            let at = der
                .windows(3)
                .position(|w| w == [0x02, 0x01, 0x00])
                .expect("version field");
            der[at + 2] = 5;
            Facade(err(c.kem().import_decapsulation_key(&der)))
        }
        ErrorKind::AuthenticationFailed => {
            let mut m = openssl_mock();
            m.open_result = Err(ErrorKind::AuthenticationFailed);
            let (p, c) = ctx_with(m);
            Provider(err(c.aead().open(
                &aead_key(&p, KeyOrigin::Generated, 10),
                &sealed(4),
                b"",
            )))
        }
        ErrorKind::InvalidSignature => {
            let mut m = openssl_mock();
            m.verify_result = Err(ErrorKind::InvalidSignature);
            let (p, c) = ctx_with(m);
            Provider(err(c.signature().verify(
                Algorithm::MlDsa65,
                &vk(&p, Algorithm::MlDsa65),
                b"m",
                &sctx(),
                &[0; 3309],
            )))
        }
        ErrorKind::RandomnessFailure | ErrorKind::InternalProviderFailure => {
            let mut m = openssl_mock();
            m.fail = true;
            m.fail_kind = k;
            let (p, c) = ctx_with(m);
            Provider(err(c.kem().encapsulate(&ek(&p, Algorithm::MlKem768))))
        }
        ErrorKind::ResourceLimitExceeded => {
            // AAD above NOKITTY_AAD_MAX (64 KiB).
            let (p, c) = ctx_with(openssl_mock());
            Facade(err(c.aead().seal(
                &aead_key(&p, KeyOrigin::Generated, 10),
                &vec![0u8; 64 * 1024 + 1],
                b"m",
            )))
        }
        ErrorKind::InvalidPolicy => Facade(err(Context::builder()
            .provider(Arc::new(openssl_mock()))
            .build())),
        ErrorKind::PolicyDenied => {
            let (_, c) = ctx_with(openssl_mock());
            Facade(err(c.kem().generate(Algorithm::MlKem512)))
        }
        ErrorKind::PolicyExpired => {
            let mut d = default_operational().document().clone();
            d.not_after = Some(1);
            let c = Context::builder()
                .policy(crate::Policy::new(d).unwrap())
                .provider(Arc::new(openssl_mock()))
                .build()
                .unwrap();
            Facade(err(c.digest().hash(Algorithm::Sha256, b"x")))
        }
        ErrorKind::UnauthorizedMigration => Reserved(
            "no migration operation is public in v0.1: the facade has no migration API and no code \
             outside errors.rs constructs this kind",
        ),
        ErrorKind::UnauthorizedRecovery => Reserved(
            "no recovery operation is public in v0.1: the facade has no recovery API and no code \
             outside errors.rs constructs this kind",
        ),
        ErrorKind::Internal => Reserved(
            "defect indicator: its producers are the UTF-8 checks on PEM output in ops.rs (PEM output \
             is ASCII by construction) and the interior-NUL checks on constant algorithm names in the \
             provider FFI modules",
        ),
        other => panic!("ErrorKind::{other:?} is not classified in error_contract.rs"),
    }
}

#[test]
fn every_error_kind_is_declared_here_exactly_once() {
    let listed: Vec<String> = ALL.iter().map(|&k| name(k)).collect();
    assert_eq!(listed, declared_variants());
}

#[test]
fn every_error_kind_is_reached_or_reserved_with_a_reason() {
    let mut reserved = Vec::new();
    for k in ALL {
        match reach(k) {
            Reach::Facade(e) | Reach::Provider(e) => assert_eq!(e.kind(), k, "{k:?}"),
            Reach::Reserved(why) => {
                assert!(!why.is_empty());
                reserved.push(name(k));
            }
        }
    }
    assert_eq!(
        reserved,
        ["UnauthorizedMigration", "UnauthorizedRecovery", "Internal"]
    );
}

#[test]
fn exit_codes_match_error_contract_and_getting_started() {
    let documented: BTreeMap<String, u8> = table_rows(ERROR_CONTRACT_MD, "| Kind | Meaning |")
        .into_iter()
        .map(|r| {
            (
                r[0].trim_matches('`').to_owned(),
                r[3].parse().expect("exit code"),
            )
        })
        .collect();
    let code: BTreeMap<String, u8> = ALL.iter().map(|&k| (name(k), k.exit_code())).collect();
    assert_eq!(code, documented, "ERROR_CONTRACT.md section 2 Exit column");

    // GETTING_STARTED.md lists every code an ErrorKind produces, plus 0 (success) and 2 (usage).
    let listed: BTreeSet<u8> = table_rows(GETTING_STARTED_MD, "| Condition | Exit status |")
        .into_iter()
        .map(|r| r[1].parse().expect("exit status"))
        .collect();
    let mut produced: BTreeSet<u8> = code.values().copied().collect();
    produced.extend([0, 2]);
    assert_eq!(listed, produced, "GETTING_STARTED.md exit-status table");
}
