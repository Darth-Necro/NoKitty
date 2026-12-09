//! Tests added to kill mutants that `cargo mutants -p nokitty-core` (cargo-mutants 27.1.0) reported as
//! missed on 2026-12-09. Each test names the behavior it pins; the mutants it kills, and the mutants
//! judged equivalent, are listed in `docs/development/TESTING.md` ("Mutation testing").
//!
//! Expected values come from the specification each function implements, cited per test, not from the
//! code under test.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nokitty_core::aead_limits::{
    InvocationBudget, NOKITTY_AAD_MAX, NOKITTY_ONE_SHOT_MAX, SP800_38D_MAX_PLAINTEXT,
};
use nokitty_core::errors::ErrorKind;
use nokitty_core::ids::Algorithm;
use nokitty_core::kdf_info::{self, InfoError, InfoFields, MAX_CONTEXT, MAX_INFO, MAX_PURPOSE};
use nokitty_core::migration::{
    self, Authorization, DowngradeError, Kind, Ledger, Migration, MigrationError, Phase, Suite,
};
use nokitty_core::oid::{self, MAX_OID_CONTENT, OidError};
use nokitty_core::pem::{self, MAX_PEM_BYTES};
use nokitty_core::policy::ProviderId;
use nokitty_core::provider::{KeyHandle, KeyKind, KeyPair, SignatureContext};
use nokitty_core::recovery;
use nokitty_core::registry::Classification;
use nokitty_core::sizes;
use std::any::Any;

// ------------------------------------------------------------------------------------ aead_limits

// TESTING.md E-2: the SP 800-38D comparison in `check_sizes` is dominated only while the one-shot
// limit is the smaller one. If that ordering changes, this stops compiling and E-2 must be revisited.
const _: () = assert!(NOKITTY_ONE_SHOT_MAX < SP800_38D_MAX_PLAINTEXT);

#[test]
fn aead_limits_are_the_documented_values() {
    // RESOURCE_LIMITS.md: 64 MiB one-shot, 64 KiB AAD. SP 800-38D §5.2.1.1: 2^39 - 256 bits.
    assert_eq!(NOKITTY_ONE_SHOT_MAX, 67_108_864);
    assert_eq!(NOKITTY_AAD_MAX, 65_536);
    assert_eq!(SP800_38D_MAX_PLAINTEXT, ((1u64 << 39) - 256) / 8);
}

#[test]
fn invocation_budget_reports_what_was_reserved() {
    let b = InvocationBudget::with_limit(5);
    assert_eq!(b.used(), 0);
    for n in 1..=5 {
        b.reserve().unwrap();
        assert_eq!(b.used(), n);
    }
    assert!(b.reserve().is_err());
    assert_eq!(b.used(), 5);
}

// ----------------------------------------------------------------------------------------- errors

#[test]
fn exit_codes_and_descriptions_are_fixed() {
    // ERROR_CONTRACT.md §2 "Exit" column.
    let expected = [
        (ErrorKind::InvalidSignature, 3),
        (ErrorKind::AuthenticationFailed, 4),
        (ErrorKind::PolicyDenied, 5),
        (ErrorKind::UnsupportedAlgorithm, 6),
        (ErrorKind::MalformedEncoding, 7),
        (ErrorKind::ResourceLimitExceeded, 8),
        (ErrorKind::ProviderUnavailable, 9),
        (ErrorKind::InvalidPolicy, 10),
        (ErrorKind::Internal, 70),
    ];
    for (k, code) in expected {
        assert_eq!(k.exit_code(), code, "{k:?}");
    }
    // Descriptions are fixed, non-empty and distinct per kind.
    assert_eq!(
        ErrorKind::ProviderUnavailable.description(),
        "cryptographic provider unavailable"
    );
    let ds = [
        ErrorKind::ProviderUnavailable,
        ErrorKind::InvalidKey,
        ErrorKind::AuthenticationFailed,
        ErrorKind::Internal,
    ]
    .map(ErrorKind::description);
    for (i, d) in ds.iter().enumerate() {
        assert!(!d.is_empty());
        assert!(!ds[..i].contains(d), "duplicate description {d}");
    }
}

// -------------------------------------------------------------------------------------------- ids

#[test]
fn nist_security_categories() {
    // FIPS 203 §8 Table 2, FIPS 204 §4 Table 1, FIPS 205 §11 Table 2. X25519MLKEM768 takes ML-KEM-768's.
    let expected = [
        (Algorithm::MlKem512, 1),
        (Algorithm::MlKem768, 3),
        (Algorithm::MlKem1024, 5),
        (Algorithm::MlDsa44, 2),
        (Algorithm::MlDsa65, 3),
        (Algorithm::HashMlDsa65Sha512, 3),
        (Algorithm::MlDsa87, 5),
        (Algorithm::SlhDsaSha2_128s, 1),
        (Algorithm::SlhDsaShake128f, 1),
        (Algorithm::SlhDsaSha2_192f, 3),
        (Algorithm::SlhDsaShake192s, 3),
        (Algorithm::SlhDsaSha2_256s, 5),
        (Algorithm::SlhDsaShake256f, 5),
        (Algorithm::X25519MlKem768, 3),
    ];
    for (a, c) in expected {
        assert_eq!(a.security_category(), Some(c), "{a:?}");
    }
    assert_eq!(Algorithm::Aes256Gcm.security_category(), None);
}

#[test]
fn only_the_elliptic_curve_algorithms_are_quantum_vulnerable() {
    assert!(Algorithm::X25519.quantum_vulnerable());
    assert!(Algorithm::Ed25519.quantum_vulnerable());
    assert!(!Algorithm::MlKem768.quantum_vulnerable());
    assert!(!Algorithm::X25519MlKem768.quantum_vulnerable());
}

// ------------------------------------------------------------------------------------- kdf_info

fn info<'a>(purpose: &'a str, algorithms: &'a [Algorithm], context: &'a [u8]) -> InfoFields<'a> {
    InfoFields {
        purpose,
        algorithms,
        protocol_version: 1,
        output_len: 32,
        context,
    }
}

#[test]
fn kdf_info_limits_are_inclusive() {
    // KEY_DERIVATION.md §5: purpose <= 64 bytes, context <= 512 bytes, info <= 1024 bytes.
    let algs = [Algorithm::MlKem768];
    let p64 = "a".repeat(MAX_PURPOSE);
    assert!(kdf_info::encode(&info(&p64, &algs, b"")).is_ok());
    let p65 = "a".repeat(MAX_PURPOSE + 1);
    assert_eq!(
        kdf_info::encode(&info(&p65, &algs, b"")),
        Err(InfoError::BadPurpose)
    );
    let c512 = vec![0u8; MAX_CONTEXT];
    assert!(kdf_info::encode(&info("p", &algs, &c512)).is_ok());
    let c513 = vec![0u8; MAX_CONTEXT + 1];
    assert_eq!(
        kdf_info::encode(&info("p", &algs, &c513)),
        Err(InfoError::ContextTooLong)
    );

    // Total length: find an algorithm list that leaves room for a context, then fill to exactly 1024.
    let many = vec![Algorithm::MlKem768; 45];
    let base = kdf_info::encode(&info("p", &many, b"")).unwrap().len();
    assert!(
        base < MAX_INFO && MAX_INFO - base <= MAX_CONTEXT,
        "base {base}"
    );
    let fill = vec![0u8; MAX_INFO - base];
    assert_eq!(
        kdf_info::encode(&info("p", &many, &fill)).unwrap().len(),
        MAX_INFO
    );
    let over = vec![0u8; MAX_INFO - base + 1];
    assert_eq!(
        kdf_info::encode(&info("p", &many, &over)),
        Err(InfoError::TooLong)
    );
}

// ------------------------------------------------------------------------------------ migration

fn suite(kem: Algorithm) -> Suite {
    Suite {
        kem: Some(kem),
        signature: Some(Algorithm::MlDsa65),
        aead: Some(Algorithm::Aes256Gcm),
    }
}

fn ledger() -> Ledger {
    Ledger {
        last_sequence: 0,
        authorities: vec![7],
        compromised: vec![],
    }
}

fn auth(id: u64, from: Suite, to: Suite) -> Authorization {
    Authorization {
        migration_id: id,
        sequence: 1,
        from,
        to,
        authority: 7,
        downgrade_exception: false,
    }
}

/// A migration advanced to `TransitionPrepared`.
fn prepared(id: u64) -> (Migration, Ledger) {
    let (from, to) = (suite(Algorithm::MlKem768), suite(Algorithm::MlKem1024));
    let mut l = ledger();
    let mut m = Migration::propose(id, Kind::AlgorithmReplacement, from, to, 1);
    m.assess().unwrap();
    m.validate(&l).unwrap();
    m.authorize(&mut l, &auth(id, from, to)).unwrap();
    m.establish_keys().unwrap();
    m.prepare().unwrap();
    assert_eq!(m.phase(), Phase::TransitionPrepared);
    (m, l)
}

#[test]
fn classification_rank_decides_before_category() {
    // ApprovedRestricted (ML-KEM-512) -> Approved (ML-KEM-768) is an upgrade.
    assert_eq!(
        migration::check_not_weaker(&suite(Algorithm::MlKem512), &suite(Algorithm::MlKem768)),
        Ok(())
    );
    // Approved -> ApprovedRestricted is a classification decrease, reported as such.
    assert_eq!(
        migration::check_not_weaker(&suite(Algorithm::MlKem768), &suite(Algorithm::MlKem512)),
        Err(DowngradeError::ClassificationDecrease(Algorithm::MlKem512))
    );
}

#[test]
fn authorization_must_match_every_field() {
    let (from, to) = (suite(Algorithm::MlKem768), suite(Algorithm::MlKem1024));
    let mut l = ledger();
    let mut m = Migration::propose(3, Kind::AlgorithmReplacement, from, to, 1);
    m.assess().unwrap();
    m.validate(&l).unwrap();
    // Only the migration id differs.
    assert_eq!(
        m.authorize(&mut l, &auth(4, from, to)),
        Err(MigrationError::AuthorizationMismatch)
    );
    // Only `to` differs.
    assert_eq!(
        m.authorize(&mut l, &auth(3, from, suite(Algorithm::MlKem768))),
        Err(MigrationError::AuthorizationMismatch)
    );
}

#[test]
fn complete_requires_the_previous_mechanism_to_be_retired() {
    let (mut m, _) = prepared(5);
    assert!(m.complete().is_err());
    assert_eq!(m.phase(), Phase::TransitionPrepared);
}

#[test]
fn abort_is_allowed_up_to_and_including_transition_prepared() {
    let (mut m, _) = prepared(6);
    assert_eq!(m.abort(), Ok(()));
    assert_eq!(m.phase(), Phase::Aborted);
}

#[test]
fn rollback_is_allowed_from_transition_prepared() {
    let (mut m, l) = prepared(8);
    assert_eq!(m.rollback(&l), Ok(()));
    let mut early = Migration::propose(
        9,
        Kind::AlgorithmReplacement,
        suite(Algorithm::MlKem768),
        suite(Algorithm::MlKem1024),
        1,
    );
    assert_eq!(
        early.rollback(&l),
        Err(MigrationError::WrongPhase(Phase::Proposed))
    );
}

// ------------------------------------------------------------------------------------------- oid

#[test]
fn oid_encode_head_rules() {
    // X.690 §8.19.4: first arc 0..=2; second arc < 40 unless the first is 2.
    assert_eq!(oid::encode(&[3, 0]), Err(OidError::Empty));
    assert_eq!(oid::encode(&[1, 40]), Err(OidError::Empty));
    assert_eq!(oid::encode(&[0, 40]), Err(OidError::Empty));
    assert_eq!(oid::encode(&[1, 39]).unwrap(), vec![0x06, 0x01, 79]);
    assert_eq!(oid::encode(&[2, 40]).unwrap(), vec![0x06, 0x01, 120]);
    assert_eq!(oid::encode(&[1]), Err(OidError::Empty));
}

#[test]
fn oid_content_limit_is_inclusive_in_both_directions() {
    // 32 single-octet subidentifiers: content of exactly MAX_OID_CONTENT bytes.
    let mut arcs = vec![1, 2];
    arcs.extend(std::iter::repeat_n(5, MAX_OID_CONTENT - 1));
    let der = oid::encode(&arcs).unwrap();
    assert_eq!(der.len(), 2 + MAX_OID_CONTENT);
    assert_eq!(oid::decode(&der).unwrap(), arcs);
    arcs.push(5);
    assert_eq!(oid::encode(&arcs), Err(OidError::TooLong));
}

#[test]
fn oid_decode_splits_the_first_subidentifier_at_40_and_80() {
    assert_eq!(oid::decode(&[0x06, 0x01, 39]).unwrap(), vec![0, 39]);
    assert_eq!(oid::decode(&[0x06, 0x01, 40]).unwrap(), vec![1, 0]);
    assert_eq!(oid::decode(&[0x06, 0x01, 79]).unwrap(), vec![1, 39]);
    assert_eq!(oid::decode(&[0x06, 0x01, 80]).unwrap(), vec![2, 0]);
}

// ------------------------------------------------------------------------------------------- pem

#[test]
fn pem_limit_is_128_kib_and_inclusive() {
    // RESOURCE_LIMITS.md §2.
    assert_eq!(MAX_PEM_BYTES, 131_072);
    let at = vec![b'-'; MAX_PEM_BYTES];
    assert_eq!(
        pem::decode(pem::LABEL_PUBLIC_KEY, &at).unwrap_err().kind(),
        ErrorKind::MalformedEncoding
    );
    let above = vec![b'-'; MAX_PEM_BYTES + 1];
    assert_eq!(
        pem::decode(pem::LABEL_PUBLIC_KEY, &above)
            .unwrap_err()
            .kind(),
        ErrorKind::ResourceLimitExceeded
    );
}

#[test]
fn pem_encode_accepts_output_of_exactly_the_limit() {
    // The armored length grows monotonically with the payload; for each label length, binary-search the
    // largest payload whose armor fits, and stop at a label for which it fits exactly.
    let armored = |label: &str, n: usize| {
        pem::encode(label, &vec![0x5a; n])
            .map(|p| p.expose_secret().len())
            .map_err(|e| e.kind())
    };
    let mut found = false;
    for label_len in 1..64 {
        let label = "A".repeat(label_len);
        let (mut lo, mut hi) = (1, MAX_PEM_BYTES);
        while lo + 1 < hi {
            let mid = usize::midpoint(lo, hi);
            if armored(&label, mid).is_ok() {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        if armored(&label, lo) == Ok(MAX_PEM_BYTES) {
            assert_eq!(
                armored(&label, lo + 1),
                Err(ErrorKind::ResourceLimitExceeded)
            );
            found = true;
            break;
        }
    }
    assert!(found, "no label/payload pair gives exactly MAX_PEM_BYTES");
}

// -------------------------------------------------------------------------------------- provider

struct Handle(Algorithm);
impl KeyHandle for Handle {
    fn algorithm(&self) -> Algorithm {
        self.0
    }
    fn provider(&self) -> ProviderId {
        ProviderId("p")
    }
    fn kind(&self) -> KeyKind {
        KeyKind::Public
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[test]
fn signature_context_bytes_and_key_pair_debug() {
    assert_eq!(SignatureContext::new(b"ctx").unwrap().as_bytes(), b"ctx");
    let kp = KeyPair {
        public: Box::new(Handle(Algorithm::MlKem768)),
        private: Box::new(Handle(Algorithm::MlKem768)),
    };
    let d = format!("{kp:?}");
    assert!(d.starts_with("KeyPair"), "{d}");
    assert!(d.contains("MlKem768"), "{d}");
}

// -------------------------------------------------------------------------- recovery, registry

#[test]
fn recovery_edges() {
    use recovery::Phase::{Authorized, Contained, Detected, Restored, Unrecoverable, Verified};
    assert!(recovery::is_edge(Detected, Contained));
    assert!(recovery::is_edge(Contained, Unrecoverable));
    assert!(recovery::is_edge(Verified, Restored));
    assert!(!recovery::is_edge(Detected, Authorized));
}

#[test]
fn classification_ranks_are_ordered() {
    assert_eq!(Classification::Approved.rank(), Some(3));
    assert_eq!(Classification::ApprovedRestricted.rank(), Some(2));
    assert_eq!(Classification::LegacyReadOnly.rank(), Some(1));
    assert_eq!(Classification::Deprecated.rank(), Some(0));
    assert_eq!(Classification::Disabled.rank(), None);
}

// ------------------------------------------------------------------------------------------ sizes

#[test]
fn slh_dsa_sizes_follow_from_the_parameters() {
    // FIPS 205 Table 2: with lg_w = 4, len = 2n + 3; signature = n (1 + k (a + 1) + h + d len);
    // public key 2n, private key 4n. Two tables in sizes.rs are checked against each other.
    for a in Algorithm::ALL {
        let (Some((n, h, d, aa, k)), Some((pk, sk, sig))) =
            (sizes::slhdsa_params(a), sizes::slhdsa_sizes(a))
        else {
            assert_eq!(sizes::slhdsa_params(a), None, "{a:?}");
            assert_eq!(sizes::slhdsa_sizes(a), None, "{a:?}");
            continue;
        };
        let len = 2 * n + 3;
        assert_eq!(sig, n * (1 + k * (aa + 1) + h + d * len), "{a:?}");
        assert_eq!((pk, sk), (2 * n, 4 * n), "{a:?}");
        assert_eq!(sizes::signature_len(a), Some(sig), "{a:?}");
    }
    assert_eq!(
        sizes::slhdsa_params(Algorithm::SlhDsaShake256f),
        Some((32, 68, 17, 9, 35))
    );
}

#[test]
fn signature_lengths() {
    // FIPS 204 Table 2; RFC 8032 §5.1.6.
    assert_eq!(sizes::signature_len(Algorithm::MlDsa44), Some(2420));
    assert_eq!(sizes::signature_len(Algorithm::MlDsa65), Some(3309));
    assert_eq!(sizes::signature_len(Algorithm::MlDsa87), Some(4627));
    assert_eq!(sizes::signature_len(Algorithm::Ed25519), Some(64));
    assert_eq!(sizes::signature_len(Algorithm::MlKem768), None);
}
