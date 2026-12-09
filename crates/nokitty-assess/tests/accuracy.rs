//! Detection accuracy on a small labelled synthetic corpus (NK-DEF-017).
//!
//! Method: each corpus entry has a hand-assigned set of expected *weakness* finding identifiers (confirmed or
//! potential weakness). Informational and incomplete-inspection findings are scored separately. Per entry, an
//! emitted weakness id that is not expected is a false positive and an expected id that is not emitted is a
//! false negative.
//!
//! This corpus is small, synthetic and written by the same author as the checks. Zero errors here show the
//! checks agree with their own specification; they are NOT a measurement of accuracy on real-world inputs.

#![allow(
    unreachable_pub,
    missing_debug_implementations,
    clippy::print_stderr,
    clippy::nonminimal_bool,
    clippy::elidable_lifetime_names,
    clippy::format_push_string,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::must_use_candidate,
    clippy::missing_panics_doc,
    clippy::too_many_lines,
    clippy::similar_names
)]

mod common;

use common::{Cert, NOW, ec_spki, plain_spki, rsa_spki};
use nokitty_assess::{Classification, Kind, inspect_bytes};
use std::collections::BTreeSet;

struct Case {
    name: &'static str,
    kind: Kind,
    bytes: Vec<u8>,
    weaknesses: &'static [&'static str],
    incomplete: bool,
}

fn cert(name: &'static str, c: &Cert<'_>, weaknesses: &'static [&'static str]) -> Case {
    Case {
        name,
        kind: Kind::Certificate,
        bytes: c.der(),
        weaknesses,
        incomplete: false,
    }
}

fn corpus() -> Vec<Case> {
    let md5 = |mut c: Cert<'static>| {
        c.inner_sig = "1.2.840.113549.1.1.4";
        c.outer_sig = "1.2.840.113549.1.1.4";
        c
    };
    let sha1 = |mut c: Cert<'static>| {
        c.inner_sig = "1.2.840.113549.1.1.5";
        c.outer_sig = "1.2.840.113549.1.1.5";
        c
    };
    let mut expired = Cert::good(rsa_spki(2048));
    expired.not_after = "20250101000000Z";
    let mut soon = Cert::good(rsa_spki(3072));
    soon.not_after = "20261220000000Z";
    let mut root = sha1(Cert::good(rsa_spki(2048)));
    root.self_issued = true;
    root.ca = true;
    let mut self_signed_leaf = sha1(Cert::good(rsa_spki(2048)));
    self_signed_leaf.self_issued = true; // self-issued but not a CA: still a weakness
    let mut mismatch = Cert::good(rsa_spki(2048));
    mismatch.outer_sig = "1.2.840.113549.1.1.12";
    vec![
        // valid / harmless
        cert("rsa2048-sha256", &Cert::good(rsa_spki(2048)), &[]),
        cert("rsa3072-sha256", &Cert::good(rsa_spki(3072)), &[]),
        cert("p256", &Cert::good(ec_spki("1.2.840.10045.3.1.7")), &[]),
        cert("p384", &Cert::good(ec_spki("1.3.132.0.34")), &[]),
        cert("ed25519", &Cert::good(plain_spki("1.3.101.112", 32)), &[]),
        cert("sha1-root-ca", &root, &[]),
        cert(
            "unknown-sigalg",
            &{
                let mut c = Cert::good(rsa_spki(2048));
                c.inner_sig = "1.2.3.4";
                c.outer_sig = "1.2.3.4";
                c
            },
            &[],
        ),
        // weaknesses
        cert("rsa1024", &Cert::good(rsa_spki(1024)), &["NKA-KEY-001"]),
        cert("rsa512", &Cert::good(rsa_spki(512)), &["NKA-KEY-001"]),
        cert("rsa2047", &Cert::good(rsa_spki(2047)), &["NKA-KEY-001"]),
        cert("md5", &md5(Cert::good(rsa_spki(2048))), &["NKA-SIG-001"]),
        cert(
            "sha1-leaf",
            &sha1(Cert::good(rsa_spki(2048))),
            &["NKA-SIG-002"],
        ),
        cert("sha1-selfissued-noncA", &self_signed_leaf, &["NKA-SIG-002"]),
        cert("expired", &expired, &["NKA-CERT-001"]),
        cert("expiring", &soon, &["NKA-CERT-003"]),
        cert(
            "p192",
            &Cert::good(ec_spki("1.2.840.10045.3.1.1")),
            &["NKA-KEY-002"],
        ),
        cert(
            "p224",
            &Cert::good(ec_spki("1.3.132.0.33")),
            &["NKA-KEY-002"],
        ),
        cert(
            "dsa",
            &Cert::good(plain_spki("1.2.840.10040.4.1", 128)),
            &["NKA-KEY-003"],
        ),
        cert("alg-mismatch", &mismatch, &["NKA-CERT-004"]),
        cert(
            "rsa1024-md5",
            &md5(Cert::good(rsa_spki(1024))),
            &["NKA-KEY-001", "NKA-SIG-001"],
        ),
        // unparseable
        Case {
            name: "garbage",
            kind: Kind::Certificate,
            bytes: b"hello".to_vec(),
            weaknesses: &[],
            incomplete: true,
        },
        Case {
            name: "truncated",
            kind: Kind::Certificate,
            bytes: Cert::good(rsa_spki(2048)).der()[..100].to_vec(),
            weaknesses: &[],
            incomplete: true,
        },
        Case {
            name: "spki-rsa1024",
            kind: Kind::PublicKey,
            bytes: rsa_spki(1024),
            weaknesses: &["NKA-KEY-001"],
            incomplete: false,
        },
        Case {
            name: "spki-rsa2048",
            kind: Kind::PublicKey,
            bytes: rsa_spki(2048),
            weaknesses: &[],
            incomplete: false,
        },
    ]
}

#[test]
fn labelled_corpus_agrees_with_specification() {
    let (mut tp, mut fp, mut fneg, mut incomplete_ok) = (0, 0, 0, 0);
    let cases = corpus();
    for c in &cases {
        let (f, _, complete) = inspect_bytes(c.kind, c.name, &c.bytes, NOW);
        let got: BTreeSet<&str> = f
            .iter()
            .filter(|x| {
                matches!(
                    x.classification,
                    Classification::ConfirmedWeakness | Classification::PotentialWeakness
                )
            })
            .map(|x| x.id)
            .collect();
        let want: BTreeSet<&str> = c.weaknesses.iter().copied().collect();
        tp += got.intersection(&want).count();
        fp += got.difference(&want).count();
        fneg += want.difference(&got).count();
        assert_eq!(got, want, "{}", c.name);
        assert_eq!(!complete, c.incomplete, "{}: completeness", c.name);
        incomplete_ok += usize::from(!complete == c.incomplete);
    }
    // Reported for the record (visible with --nocapture); see docs/development/ASSESSMENT.md section 7.
    eprintln!(
        "corpus={} true_positives={tp} false_positives={fp} false_negatives={fneg} incomplete_correct={incomplete_ok}",
        cases.len()
    );
    assert_eq!((fp, fneg), (0, 0));
}
