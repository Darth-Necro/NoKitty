//! `nokitty assess` through the real argument dispatcher: exit statuses, formats, usage errors.
//! The command needs no cryptographic provider, so these tests run without OpenSSL.

use std::path::{Path, PathBuf};

/// 2026-12-10T00:00:00Z, after the fixtures were generated.
const NOW: &str = "1796860800";

fn fixture(name: &str) -> String {
    let p: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nokitty-assess/tests/fixtures")
        .join(name);
    p.to_string_lossy().into_owned()
}

fn run(args: &[&str]) -> nokitty_cli::Outcome {
    nokitty_cli::run(args)
}

#[test]
fn clean_certificate_exits_zero() {
    let f = fixture("ec-p256.cert.pem");
    let o = run(&["assess", "cert", "--now", NOW, &f]);
    assert_eq!(o.exit_code, 0, "{}", o.stderr);
    assert!(o.stdout.contains("NKA-PQ-001"));
    assert!(
        o.stdout
            .contains("Nothing was modified, transmitted or executed.")
    );
    assert!(o.stderr.is_empty());
}

#[test]
fn weak_certificate_exits_twenty_and_json_is_selectable() {
    let f = fixture("rsa1024-sha256.cert.pem");
    let o = run(&[
        "assess", "cert", "--format", "json", "--paths", "redact", "--now", NOW, &f,
    ]);
    assert_eq!(o.exit_code, 20);
    assert!(o.stdout.starts_with("{\"schema_version\":1"));
    assert!(o.stdout.contains("\"NKA-KEY-001\""));
    assert!(!o.stdout.contains("rsa1024"), "path must be redacted");
}

#[test]
fn unreadable_target_is_incomplete_not_clean() {
    let o = run(&["assess", "cert", "/nonexistent/nokitty-assess-test.pem"]);
    assert_eq!(o.exit_code, 21);
    assert!(o.stdout.contains("INCOMPLETE"));
}

#[test]
fn expired_certificate_is_judged_against_the_supplied_time() {
    let f = fixture("ec-p256.cert.pem");
    // Fixtures are valid for 100 years from generation; 2200-01-01 is past that.
    let o = run(&["assess", "cert", "--now", "7258118400", &f]);
    assert_eq!(o.exit_code, 20);
    assert!(o.stdout.contains("NKA-CERT-001"));
}

#[test]
fn usage_errors_exit_two() {
    for args in [
        &["assess", "cert"][..],
        &["assess", "cert", "--format", "xml", "x"],
        &["assess", "cert", "--now", "yesterday", "x"],
        &["assess", "cert", "--paths", "maybe", "x"],
        &["assess", "cert", "--bogus", "1", "x"],
        &["assess", "directory", "x"],
    ] {
        let o = run(args);
        assert_eq!(o.exit_code, 2, "{args:?}");
        assert!(o.stdout.is_empty(), "{args:?}");
    }
}

#[test]
fn help_lists_the_command() {
    assert!(nokitty_cli::help_text().contains("assess cert|pubkey|keyfile"));
}
