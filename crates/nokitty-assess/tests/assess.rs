//! Behavioural tests for the read-only health check: findings, bounds, privacy, immutability.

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

use common::{Cert, NOW, ec_spki, ids, pem, plain_spki, rsa_spki};
use nokitty_assess::{Classification, Kind, Report, Severity, Target, inspect, inspect_bytes};
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn cert_ids(c: &Cert<'_>) -> Vec<&'static str> {
    ids(&inspect_bytes(Kind::Certificate, "t", &c.der(), NOW).0)
}

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nka-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

// --- real certificates produced by the OpenSSL command line (scripts/gen-assess-fixtures.sh) -------------

#[test]
fn real_certificates_are_classified_as_expected() {
    let run = |n: &str| {
        let mut r = Report {
            evaluated_at: NOW,
            ..Report::default()
        };
        inspect(&mut r, Kind::Certificate, &fixture(n));
        assert!(r.targets[0].complete, "{n}: {:?}", r.findings);
        ids(&r.findings)
    };
    assert_eq!(run("rsa2048-sha256.cert.pem"), ["NKA-PQ-001"]);
    assert_eq!(
        run("rsa1024-sha256.cert.pem"),
        ["NKA-KEY-001", "NKA-PQ-001"]
    );
    assert_eq!(run("rsa2048-sha1.cert.pem"), ["NKA-PQ-001", "NKA-SIG-002"]);
    assert_eq!(run("ec-p256.cert.pem"), ["NKA-PQ-001"]);
    assert_eq!(run("ec-p384.cert.pem"), ["NKA-PQ-001"]);
    assert_eq!(run("ed25519.cert.pem"), ["NKA-PQ-001"]);
}

#[test]
fn sha1_on_a_self_signed_root_is_context_not_a_defect() {
    // A harmless configuration that resembles a weakness (NK-DEF-015/017).
    let mut r = Report {
        evaluated_at: NOW,
        ..Report::default()
    };
    inspect(
        &mut r,
        Kind::Certificate,
        &fixture("rsa2048-sha1-ca.cert.pem"),
    );
    let f = r.findings.iter().find(|f| f.id == "NKA-SIG-002").unwrap();
    assert_eq!(f.classification, Classification::Informational);
    assert_eq!(f.severity, Severity::Info);
    assert_eq!(nokitty_assess::exit_status(&r), 0);
}

#[test]
fn real_public_keys() {
    let mut r = Report {
        evaluated_at: NOW,
        ..Report::default()
    };
    inspect(&mut r, Kind::PublicKey, &fixture("rsa1024-sha256.pub.pem"));
    inspect(&mut r, Kind::PublicKey, &fixture("ed25519.pub.pem"));
    assert_eq!(
        ids(&r.findings),
        ["NKA-KEY-001", "NKA-PQ-001", "NKA-PQ-001"]
    );
    assert_eq!(nokitty_assess::exit_status(&r), 20);
}

// --- synthetic structures: each defect in isolation --------------------------------------------------------

#[test]
fn time_dependent_findings() {
    let mut c = Cert::good(rsa_spki(2048));
    assert_eq!(cert_ids(&c), ["NKA-PQ-001"]);
    c.not_after = "20250101000000Z";
    assert_eq!(cert_ids(&c), ["NKA-CERT-001", "NKA-PQ-001"]);
    c.not_after = "20400101000000Z";
    c.not_before = "20350101000000Z";
    assert_eq!(cert_ids(&c), ["NKA-CERT-002", "NKA-PQ-001"]);
    c.not_before = "20200101000000Z";
    c.not_after = "20261225000000Z"; // 15 days after NOW
    assert_eq!(cert_ids(&c), ["NKA-CERT-003", "NKA-PQ-001"]);
    c.not_after = "20270115000000Z"; // 36 days after NOW: outside the warning window
    assert_eq!(cert_ids(&c), ["NKA-PQ-001"]);
    c.not_before = "20300101000000Z";
    c.not_after = "20200101000000Z";
    assert_eq!(cert_ids(&c), ["NKA-CERT-005", "NKA-PQ-001"]);
}

#[test]
fn weak_signature_and_key_findings() {
    let mut c = Cert::good(rsa_spki(2048));
    c.inner_sig = "1.2.840.113549.1.1.4"; // md5WithRSA
    c.outer_sig = "1.2.840.113549.1.1.4";
    assert_eq!(cert_ids(&c), ["NKA-PQ-001", "NKA-SIG-001"]);
    c.inner_sig = "1.2.840.113549.1.1.11";
    // Inner and outer algorithm disagree: reported, and the (inner) algorithm is still assessed.
    assert_eq!(cert_ids(&c), ["NKA-CERT-004", "NKA-PQ-001"]);
    let mut c = Cert::good(rsa_spki(1023));
    assert!(cert_ids(&c).contains(&"NKA-KEY-001"));
    c.spki = rsa_spki(2048);
    assert!(!cert_ids(&c).contains(&"NKA-KEY-001"));
    assert_eq!(
        cert_ids(&Cert::good(ec_spki("1.2.840.10045.3.1.1"))),
        ["NKA-KEY-002", "NKA-PQ-001"]
    ); // P-192
    assert_eq!(
        cert_ids(&Cert::good(ec_spki("1.3.132.0.33"))),
        ["NKA-KEY-002", "NKA-PQ-001"]
    ); // P-224
    assert_eq!(
        cert_ids(&Cert::good(ec_spki("1.2.840.10045.3.1.7"))),
        ["NKA-PQ-001"]
    );
    // An unknown curve is unclassified, but every elliptic-curve key is still quantum-vulnerable.
    assert_eq!(
        cert_ids(&Cert::good(ec_spki("1.2.3.4.5"))),
        ["NKA-KEY-004", "NKA-PQ-001"]
    );
    assert_eq!(
        cert_ids(&Cert::good(plain_spki("1.2.840.10040.4.1", 128))),
        ["NKA-KEY-003", "NKA-PQ-001"]
    );
}

#[test]
fn unsupported_and_unknown_identifiers_are_not_guessed() {
    let mut c = Cert::good(plain_spki("1.2.3.4.5.6", 64));
    c.inner_sig = "1.2.3.4.5.7";
    c.outer_sig = "1.2.3.4.5.7";
    let (f, _, complete) = inspect_bytes(Kind::Certificate, "t", &c.der(), NOW);
    assert_eq!(ids(&f), ["NKA-KEY-004", "NKA-SIG-003"]);
    assert!(
        f.iter()
            .all(|f| f.classification == Classification::UnsupportedConfiguration)
    );
    assert!(
        complete,
        "an unsupported identifier is not an incomplete parse"
    );
    // A neighbour of a registered post-quantum OID must not be classified by proximity.
    assert_eq!(
        cert_ids(&Cert::good(plain_spki("2.16.840.1.101.3.4.4.9", 64))),
        ["NKA-KEY-004"]
    );
}

#[test]
fn post_quantum_certificate_is_reported_as_informational_only() {
    let mut c = Cert::good(plain_spki("2.16.840.1.101.3.4.3.18", 1952)); // ML-DSA-65
    c.inner_sig = "2.16.840.1.101.3.4.3.18";
    c.outer_sig = "2.16.840.1.101.3.4.3.18";
    let (f, _, _) = inspect_bytes(Kind::Certificate, "t", &c.der(), NOW);
    assert_eq!(ids(&f), ["NKA-PQ-003"]);
    assert_eq!(f[0].classification, Classification::Informational);
    assert!(f[0].limitations.contains("not an evaluation"));
}

// --- malformed and hostile input ---------------------------------------------------------------------------

#[test]
fn every_truncation_and_byte_flip_is_handled_without_panic() {
    for name in [
        "rsa2048-sha256.cert.pem",
        "ec-p256.cert.pem",
        "ed25519.cert.pem",
    ] {
        let text = fs::read_to_string(fixture(name)).unwrap();
        let der_start = text.find('\n').unwrap();
        let _ = der_start;
        // PEM-level mutations.
        for cut in 0..text.len() {
            let _ = inspect_bytes(Kind::Certificate, "t", &text.as_bytes()[..cut], NOW);
        }
    }
    let der = Cert::good(rsa_spki(2048)).der();
    for cut in 0..der.len() {
        let (f, _, complete) = inspect_bytes(Kind::Certificate, "t", &der[..cut], NOW);
        assert!(!complete && ids(&f) == ["NKA-INPUT-001"], "cut at {cut}");
    }
    for i in 0..der.len() {
        for flip in [0x01u8, 0x80, 0xff] {
            let mut m = der.clone();
            m[i] ^= flip;
            let _ = inspect_bytes(Kind::Certificate, "t", &m, NOW);
            let _ = inspect_bytes(Kind::PublicKey, "t", &m, NOW);
        }
    }
}

#[test]
fn structural_garbage_is_incomplete_not_clean() {
    for junk in [
        &b""[..],
        b"\x00",
        b"not a certificate",
        &[0x30, 0x80, 0, 0],
        &[0xff; 64],
    ] {
        let (f, _, complete) = inspect_bytes(Kind::Certificate, "t", junk, NOW);
        assert!(!complete);
        assert_eq!(ids(&f), ["NKA-INPUT-001"], "{junk:?}");
    }
    let mut d = Cert::good(rsa_spki(2048)).der();
    d.push(0); // trailing data
    assert_eq!(
        ids(&inspect_bytes(Kind::Certificate, "t", &d, NOW).0),
        ["NKA-INPUT-001"]
    );
    // Asking for a public key of a certificate must not silently succeed.
    let c = Cert::good(rsa_spki(2048)).der();
    assert_eq!(
        ids(&inspect_bytes(Kind::PublicKey, "t", &c, NOW).0),
        ["NKA-INPUT-001"]
    );
}

#[test]
fn pem_label_mismatch_and_bundles() {
    let c = Cert::good(rsa_spki(2048)).der();
    let (f, _, complete) =
        inspect_bytes(Kind::PublicKey, "t", pem("CERTIFICATE", &c).as_bytes(), NOW);
    assert!(!complete);
    assert_eq!(ids(&f), ["NKA-INPUT-001"]);
    let bundle = format!("{}{}", pem("CERTIFICATE", &c), pem("CERTIFICATE", &c));
    let (f, n, complete) = inspect_bytes(Kind::Certificate, "chain", bundle.as_bytes(), NOW);
    assert!(complete);
    assert_eq!(n, 2);
    assert!(f.iter().any(|f| f.asset == "chain#1") && f.iter().any(|f| f.asset == "chain#2"));
    let many = pem("CERTIFICATE", &c).repeat(20);
    let (_, n, complete) = inspect_bytes(Kind::Certificate, "t", many.as_bytes(), NOW);
    assert_eq!(
        (n, complete),
        (16, false),
        "blocks beyond the bound are reported as not inspected"
    );
}

#[test]
fn deeply_nested_or_huge_lengths_do_not_allocate_or_recurse() {
    let mut nested = vec![0x30, 0x82, 0xff, 0xff];
    nested.extend(vec![0x30; 100]);
    assert_eq!(
        ids(&inspect_bytes(Kind::Certificate, "t", &nested, NOW).0),
        ["NKA-INPUT-001"]
    );
}

// --- file handling -----------------------------------------------------------------------------------------

#[test]
fn file_bounds_and_symlinks() {
    let d = tmpdir("files");
    let big = d.join("big.pem");
    fs::write(&big, vec![b'A'; nokitty_assess::MAX_INPUT_BYTES + 1]).unwrap();
    let real = d.join("real.pem");
    fs::copy(fixture("ec-p256.cert.pem"), &real).unwrap();
    let link = d.join("link.pem");
    symlink(&real, &link).unwrap();
    for (p, why) in [
        (big, "exceeds-size-limit"),
        (link, "symbolic-link-refused"),
        (d.clone(), "not-a-regular-file"),
        (d.join("missing.pem"), "not-found"),
    ] {
        let mut r = Report {
            evaluated_at: NOW,
            ..Report::default()
        };
        inspect(&mut r, Kind::Certificate, &p);
        assert!(!r.targets[0].complete);
        assert_eq!(r.findings.len(), 1, "{why}");
        assert!(
            r.findings[0]
                .evidence
                .contains(&("reason".into(), why.into())),
            "{why}: {:?}",
            r.findings[0].evidence
        );
        assert_eq!(nokitty_assess::exit_status(&r), 21);
    }
    fs::remove_dir_all(d).unwrap();
}

/// Run `f` on another thread. `None` if it has not returned after ten seconds, so that a regression fails the
/// test instead of hanging the whole run. A reader blocked in `open(2)` is released through the FIFO, so the
/// thread does not outlive the test.
fn within_deadline<T: Send + 'static>(
    fifo: &Path,
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    let got = rx.recv_timeout(std::time::Duration::from_secs(10)).ok();
    if got.is_none() {
        let _ = fs::OpenOptions::new().read(true).write(true).open(fifo);
    }
    got
}

#[test]
fn a_fifo_or_a_device_is_refused_without_blocking_in_open() {
    // Finding F-012 in docs/development/MATURITY_FRAMEWORK.md: the type was checked after `open`, and opening a
    // FIFO that has no writer blocks forever.
    let d = tmpdir("fifo");
    let fifo = d.join("pipe.pem");
    let made = std::process::Command::new("mkfifo")
        .arg("-m")
        .arg("600")
        .arg(&fifo)
        .status();
    assert!(
        made.is_ok_and(|s| s.success()),
        "the `mkfifo` utility is required by this test"
    );
    for kind in [Kind::Certificate, Kind::PublicKey] {
        for target in [fifo.clone(), PathBuf::from("/dev/null")] {
            let probe = target.clone();
            let r = within_deadline(&fifo, move || {
                let mut r = Report {
                    evaluated_at: NOW,
                    ..Report::default()
                };
                inspect(&mut r, kind, &probe);
                r
            })
            .unwrap_or_else(|| panic!("inspect blocked in open(2) on {}", target.display()));
            assert!(!r.targets[0].complete, "{}", target.display());
            assert!(
                r.findings[0]
                    .evidence
                    .contains(&("reason".into(), "not-a-regular-file".into())),
                "{}: {:?}",
                target.display(),
                r.findings[0].evidence
            );
            assert_eq!(nokitty_assess::exit_status(&r), 21);
        }
    }
    fs::remove_dir_all(d).unwrap();
}

#[test]
fn inspection_never_modifies_its_inputs() {
    let d = tmpdir("ro");
    let p = d.join("c.pem");
    fs::copy(fixture("rsa2048-sha1.cert.pem"), &p).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o444)).unwrap();
    let before = (
        fs::read(&p).unwrap(),
        fs::metadata(&p).unwrap().modified().unwrap(),
        fs::metadata(&p).unwrap().permissions().mode(),
    );
    let dir_before: Vec<_> = fs::read_dir(&d)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    let mut r = Report {
        evaluated_at: NOW,
        ..Report::default()
    };
    inspect(&mut r, Kind::Certificate, &p);
    inspect(&mut r, Kind::KeyFile, &p);
    let after = (
        fs::read(&p).unwrap(),
        fs::metadata(&p).unwrap().modified().unwrap(),
        fs::metadata(&p).unwrap().permissions().mode(),
    );
    assert_eq!(before, after);
    let dir_after: Vec<_> = fs::read_dir(&d)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(dir_before, dir_after);
    fs::remove_dir_all(d).unwrap();
}

// --- key-file permissions ----------------------------------------------------------------------------------

#[test]
fn key_file_permissions() {
    let d = tmpdir("kf");
    fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
    let k = d.join("k.pem");
    fs::write(
        &k,
        "-----BEGIN PRIVATE KEY-----\nSENTINEL-NEVER-READ\n-----END PRIVATE KEY-----\n",
    )
    .unwrap();
    let run = |p: &Path| {
        let mut r = Report {
            evaluated_at: NOW,
            ..Report::default()
        };
        inspect(&mut r, Kind::KeyFile, p);
        r
    };
    fs::set_permissions(&k, fs::Permissions::from_mode(0o600)).unwrap();
    let r = run(&k);
    assert!(r.findings.is_empty() && r.targets[0].complete);
    fs::set_permissions(&k, fs::Permissions::from_mode(0o400)).unwrap();
    assert!(run(&k).findings.is_empty());
    for mode in [0o640, 0o604, 0o644, 0o666, 0o660] {
        fs::set_permissions(&k, fs::Permissions::from_mode(mode)).unwrap();
        let r = run(&k);
        assert_eq!(ids(&r.findings), ["NKA-KEYFILE-001"], "{mode:o}");
        assert_eq!(nokitty_assess::exit_status(&r), 20);
        assert!(!r.to_json().contains("SENTINEL") && !r.to_text().contains("SENTINEL"));
    }
    // world-writable parent without sticky bit
    fs::set_permissions(&k, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&d, fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(ids(&run(&k).findings), ["NKA-KEYFILE-003"]);
    fs::set_permissions(&d, fs::Permissions::from_mode(0o1777)).unwrap();
    assert!(run(&k).findings.is_empty());
    fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
    // symlink: reported, target not followed
    let l = d.join("l.pem");
    symlink(&k, &l).unwrap();
    let r = run(&l);
    assert_eq!(ids(&r.findings), ["NKA-KEYFILE-002"]);
    assert!(!r.targets[0].complete);
    // directory and missing file
    assert_eq!(ids(&run(&d).findings), ["NKA-KEYFILE-004"]);
    assert_eq!(ids(&run(&d.join("nope")).findings), ["NKA-KEYFILE-004"]);
    fs::remove_dir_all(d).unwrap();
}

// --- privacy -----------------------------------------------------------------------------------------------

#[test]
fn private_key_blocks_are_never_decoded_or_echoed() {
    let c = Cert::good(rsa_spki(2048)).der();
    let secret_b64 = "U0VOVElORUwtUFJJVkFURS1LRVktTUFURVJJQUw="; // base64 of a sentinel, never a real key
    let text = format!(
        "{}-----BEGIN PRIVATE KEY-----\n{secret_b64}\n-----END PRIVATE KEY-----\n-----BEGIN ENCRYPTED PRIVATE KEY-----\n{secret_b64}\n-----END ENCRYPTED PRIVATE KEY-----\n",
        pem("CERTIFICATE", &c)
    );
    let mut r = Report {
        evaluated_at: NOW,
        ..Report::default()
    };
    let (f, n, complete) = inspect_bytes(Kind::Certificate, "bundle", text.as_bytes(), NOW);
    r.findings = f;
    assert_eq!(n, 1);
    assert!(complete);
    assert_eq!(
        ids(&r.findings),
        ["NKA-INPUT-002", "NKA-INPUT-002", "NKA-PQ-001"]
    );
    for out in [r.to_text(), r.to_json()] {
        assert!(!out.contains(secret_b64) && !out.contains("SENTINEL"));
    }
    // A file holding only a private key yields the informational finding and nothing parsed.
    let only = format!("-----BEGIN PRIVATE KEY-----\n{secret_b64}\n-----END PRIVATE KEY-----\n");
    let (f, n, _) = inspect_bytes(Kind::PublicKey, "k", only.as_bytes(), NOW);
    assert_eq!((n, ids(&f)), (0, vec!["NKA-INPUT-002"]));
}

#[test]
fn reports_exclude_names_serials_and_key_bytes_and_support_redaction() {
    let mut r = Report {
        evaluated_at: NOW,
        ..Report::default()
    };
    inspect(
        &mut r,
        Kind::Certificate,
        &fixture("rsa1024-sha256.cert.pem"),
    );
    let text = fs::read_to_string(fixture("rsa1024-sha256.cert.pem")).unwrap();
    let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
    for out in [r.to_text(), r.to_json()] {
        assert!(
            !out.contains("nokitty-synthetic-fixture"),
            "subject name leaked"
        );
        assert!(!out.contains(&body[..40]), "certificate bytes leaked");
        assert!(
            out.contains("tests/fixtures"),
            "unredacted path is shown by default because the user selected it"
        );
    }
    r.redact_assets();
    for out in [r.to_text(), r.to_json()] {
        assert!(!out.contains("tests/fixtures") && !out.contains("crates/"));
        assert!(out.contains("target-1"));
    }
}

#[test]
fn reports_cannot_carry_terminal_control_sequences_or_forged_lines() {
    // Finding F-013 in docs/development/MATURITY_FRAMEWORK.md. The path and the PEM label are chosen by whoever
    // supplied the file, and both reach the report.
    let path = "dir/evil\u{1b}[2K\u{1b}[3A\u{202e}\nNKA-FAKE-000 forged line\u{7f}.pem";
    let label = "PRIVATE KEY \u{1b}[2J\u{1b}[H\u{9b}31m";
    let text = format!("-----BEGIN {label}-----\nAAAA\n-----END {label}-----\n");
    let (findings, objects, complete) =
        inspect_bytes(Kind::Certificate, path, text.as_bytes(), NOW);
    assert_eq!(
        ids(&findings),
        ["NKA-INPUT-002"],
        "the hostile label must reach the report, or this test shows nothing"
    );
    let mut r = Report {
        evaluated_at: NOW,
        ..Report::default()
    };
    r.targets.push(Target {
        asset: path.to_owned(),
        kind: "certificate",
        objects_inspected: objects,
        complete,
    });
    r.findings = findings;

    // The oracle is written out here and does not call the code under test.
    let hostile = |c: char| {
        c.is_control()
            || ('\u{202a}'..='\u{202e}').contains(&c)
            || ('\u{2066}'..='\u{2069}').contains(&c)
    };

    let text_report = r.to_text();
    let raw: Vec<char> = text_report
        .chars()
        .filter(|&c| c != '\n' && hostile(c))
        .collect();
    assert!(raw.is_empty(), "raw characters in the text report: {raw:?}");
    assert!(
        text_report.contains("\\u{1b}[2K") && text_report.contains("\\u{202e}"),
        "the escapes are written out, so the reader can see what the name held:\n{text_report}"
    );
    assert!(
        !text_report.lines().any(|l| l.starts_with("NKA-FAKE-000")),
        "a newline in a name must not start a line of the report:\n{text_report}"
    );
    assert!(
        text_report
            .lines()
            .filter(|l| l.contains("NKA-FAKE-000"))
            .all(|l| l.contains("\\u{a}")),
        "the forged text stays on the line of the name that carried it"
    );

    let json = r.to_json();
    let raw: Vec<char> = json
        .trim_end_matches('\n')
        .chars()
        .filter(|&c| hostile(c))
        .collect();
    assert!(raw.is_empty(), "raw characters in the JSON report: {raw:?}");
}

/// A report of one input whose path and PEM label are chosen by the caller, as for a file that someone else
/// supplied: the private-key block is refused, which puts the label into a finding next to the path.
fn report_of(path: &str, label: &str) -> Report {
    let text = format!("-----BEGIN {label}-----\nAAAA\n-----END {label}-----\n");
    let (findings, objects, complete) =
        inspect_bytes(Kind::Certificate, path, text.as_bytes(), NOW);
    assert_eq!(
        ids(&findings),
        ["NKA-INPUT-002"],
        "the label must reach the report, or the test that uses it shows nothing"
    );
    let mut r = Report {
        evaluated_at: NOW,
        ..Report::default()
    };
    r.targets.push(Target {
        asset: path.to_owned(),
        kind: "certificate",
        objects_inspected: objects,
        complete,
    });
    r.findings = findings;
    r
}

#[test]
fn invisible_characters_and_backslashes_are_written_out_in_both_report_formats() {
    // Decision D-8 in docs/development/MATURITY_FRAMEWORK.md (lane E's question Q-8 about finding F-013).
    // The oracle is written out here and does not call the code under test.
    let invisible = [
        '\u{ad}', '\u{200b}', '\u{200c}', '\u{200d}', '\u{2060}', '\u{feff}',
    ];
    let in_text = |s: &str| -> String {
        let mut o = String::new();
        for c in s.chars() {
            if c == '\\' {
                o.push_str("\\\\");
            } else if invisible.contains(&c) {
                o.push_str(&format!("\\u{{{:x}}}", u32::from(c)));
            } else {
                o.push(c);
            }
        }
        o
    };
    let in_json = |s: &str| -> String {
        let mut o = String::new();
        for c in s.chars() {
            if c == '\\' {
                o.push_str("\\\\");
            } else if invisible.contains(&c) {
                o.push_str(&format!("\\u{:04x}", u32::from(c)));
            } else {
                o.push(c);
            }
        }
        o
    };

    let path = "dir/pay\u{200b}pal\\u{1b}\u{feff}.pem";
    let label = "PRIVATE KEY \u{ad}\u{200b}\u{200c}\u{200d}\u{2060}\u{feff}";
    let r = report_of(path, label);

    let text = r.to_text();
    let raw: Vec<char> = text.chars().filter(|c| invisible.contains(c)).collect();
    assert!(
        raw.is_empty(),
        "invisible characters in the text report: {raw:?}"
    );
    assert!(
        text.contains(&in_text(path)),
        "the path is written with its escapes and a doubled backslash:\n{text}"
    );
    assert!(
        text.contains(&in_text(label)),
        "the label is written with its escapes:\n{text}"
    );
    assert!(
        text.contains("pay\\u{200b}pal\\\\u{1b}\\u{feff}.pem"),
        "the expected text, spelled out once:\n{text}"
    );

    let json = r.to_json();
    let raw: Vec<char> = json.chars().filter(|c| invisible.contains(c)).collect();
    assert!(
        raw.is_empty(),
        "invisible characters in the JSON report: {raw:?}"
    );
    assert!(json.contains(&in_json(path)), "the path in JSON:\n{json}");
    assert!(json.contains(&in_json(label)), "the label in JSON:\n{json}");
    assert!(
        json.contains("pay\\u200bpal\\\\u{1b}\\ufeff.pem"),
        "the expected JSON text, spelled out once:\n{json}"
    );
}

#[test]
fn two_names_that_differ_only_in_an_invisible_character_or_a_backslash_print_differently() {
    // The names a person could mistake for each other in a terminal. Each pair below looks alike without the
    // escapes: the name with a zero width character and the name without it, and a name that holds the text of
    // an escape and the name that holds the character itself.
    let mut names = vec!["dir/admin.pem".to_owned()];
    for c in [
        '\u{ad}', '\u{200b}', '\u{200c}', '\u{200d}', '\u{2060}', '\u{feff}',
    ] {
        names.push(format!("dir/adm{c}in.pem"));
    }
    names.push("dir/a\\u{1b}b.pem".to_owned());
    names.push("dir/a\u{1b}b.pem".to_owned());
    names.push("dir/a\\\\u{1b}b.pem".to_owned());

    let mut texts = std::collections::HashSet::new();
    let mut jsons = std::collections::HashSet::new();
    for name in &names {
        let r = report_of(name, "PRIVATE KEY");
        assert!(
            texts.insert(r.to_text()),
            "another name prints the same text report as {name:?}"
        );
        assert!(
            jsons.insert(r.to_json()),
            "another name prints the same JSON report as {name:?}"
        );
    }
    assert_eq!(texts.len(), names.len());
    assert_eq!(jsons.len(), names.len());
}

// --- report formats ----------------------------------------------------------------------------------------

#[test]
fn json_is_well_formed_and_stable() {
    let mut r = Report {
        evaluated_at: NOW,
        ..Report::default()
    };
    for n in [
        "rsa1024-sha256.cert.pem",
        "rsa2048-sha1.cert.pem",
        "ec-p256.cert.pem",
    ] {
        inspect(&mut r, Kind::Certificate, &fixture(n));
    }
    inspect(
        &mut r,
        Kind::Certificate,
        Path::new("/nonexistent/\"quote\"\n.pem"),
    );
    let j = r.to_json();
    json_check::validate(&j);
    assert!(j.starts_with("{\"schema_version\":1,\"tool\":\"nokitty-assess\""));
    assert_eq!(j, r.to_json(), "rendering is deterministic");
    for key in [
        "\"id\"",
        "\"asset\"",
        "\"classification\"",
        "\"severity\"",
        "\"confidence\"",
        "\"evidence\"",
        "\"standard\"",
        "\"explanation\"",
        "\"remediation\"",
        "\"limitations\"",
    ] {
        assert!(j.contains(key), "{key}");
    }
    assert!(r.to_text().contains("not an audit or certification"));
}

/// Minimal strict JSON validator (RFC 8259), so the report format is checked without an external parser.
mod json_check {
    pub fn validate(s: &str) {
        let b = s.trim_end().as_bytes();
        let end = value(b, 0);
        assert_eq!(end, b.len(), "trailing bytes after JSON value");
    }
    fn ws(b: &[u8], mut i: usize) -> usize {
        while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
        }
        i
    }
    fn value(b: &[u8], i: usize) -> usize {
        let i = ws(b, i);
        match b[i] {
            b'{' => {
                let mut i = ws(b, i + 1);
                if b[i] == b'}' {
                    return i + 1;
                }
                loop {
                    i = string(b, ws(b, i));
                    i = ws(b, i);
                    assert_eq!(b[i], b':');
                    i = ws(b, value(b, i + 1));
                    match b[i] {
                        b',' => i += 1,
                        b'}' => return i + 1,
                        c => panic!("bad object separator {c}"),
                    }
                }
            }
            b'[' => {
                let mut i = ws(b, i + 1);
                if b[i] == b']' {
                    return i + 1;
                }
                loop {
                    i = ws(b, value(b, i));
                    match b[i] {
                        b',' => i += 1,
                        b']' => return i + 1,
                        c => panic!("bad array separator {c}"),
                    }
                }
            }
            b'"' => string(b, i),
            b't' => lit(b, i, b"true"),
            b'f' => lit(b, i, b"false"),
            b'n' => lit(b, i, b"null"),
            b'-' | b'0'..=b'9' => {
                let mut j = i + 1;
                while j < b.len()
                    && (b[j].is_ascii_digit() || matches!(b[j], b'.' | b'e' | b'E' | b'+' | b'-'))
                {
                    j += 1;
                }
                j
            }
            c => panic!("unexpected byte {c} at {i}"),
        }
    }
    fn lit(b: &[u8], i: usize, l: &[u8]) -> usize {
        assert_eq!(&b[i..i + l.len()], l);
        i + l.len()
    }
    fn string(b: &[u8], i: usize) -> usize {
        assert_eq!(b[i], b'"');
        let mut j = i + 1;
        loop {
            match b[j] {
                b'"' => return j + 1,
                b'\\' => {
                    assert!(matches!(
                        b[j + 1],
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' | b'u'
                    ));
                    j += if b[j + 1] == b'u' { 6 } else { 2 };
                }
                c if c < 0x20 => panic!("raw control character in JSON string"),
                _ => j += 1,
            }
        }
    }
}
