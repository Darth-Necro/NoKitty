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

#[cfg(unix)]
#[test]
fn a_hostile_file_name_cannot_inject_terminal_control_sequences() {
    // Finding F-013 in docs/development/MATURITY_FRAMEWORK.md, through the real dispatcher.
    let dir = std::env::temp_dir().join(format!("nokitty-assess-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let name = "evil\u{1b}[2K\u{1b}[3A\nNKA-FAKE-000.pem";
    let path = dir.join(name);
    std::fs::copy(fixture("rsa1024-sha256.cert.pem"), &path).unwrap();
    let path = path.to_string_lossy().into_owned();
    for format in ["text", "json"] {
        let o = run(&["assess", "cert", "--format", format, "--now", NOW, &path]);
        assert_eq!(o.exit_code, 20, "{format}: {}", o.stderr);
        assert!(
            o.stdout.contains("NKA-KEY-001"),
            "the weak key is still reported"
        );
        assert!(
            !o.stdout.contains('\u{1b}'),
            "{format}: an escape character reached the output"
        );
        assert!(
            !o.stdout.lines().any(|l| l.starts_with("NKA-FAKE-000")),
            "{format}: a file name started a line of the report"
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn invisible_characters_and_backslashes_in_a_file_name_are_written_as_escapes() {
    // Decision D-8 in docs/development/MATURITY_FRAMEWORK.md (lane E's question Q-8 about finding F-013),
    // through the real dispatcher. The directory has its own name, so this test does not share files with the
    // test above.
    let dir = std::env::temp_dir().join(format!(
        "nokitty-assess-cli-invisible-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let assess = |name: &str, format: &str| {
        let path = dir.join(name);
        std::fs::copy(fixture("rsa1024-sha256.cert.pem"), &path).unwrap();
        let path = path.to_string_lossy().into_owned();
        let o = run(&["assess", "cert", "--format", format, "--now", NOW, &path]);
        assert_eq!(o.exit_code, 20, "{name:?} {format}: {}", o.stderr);
        assert!(
            o.stdout.contains("NKA-KEY-001"),
            "the weak key is still reported"
        );
        o.stdout
    };
    let invisible = [
        '\u{ad}', '\u{200b}', '\u{200c}', '\u{200d}', '\u{2060}', '\u{feff}',
    ];

    // A name with a zero width space, a soft hyphen and a byte order mark: invisible in a terminal.
    for (format, expected) in [
        ("text", "pay\\u{200b}pal\\u{ad}\\u{feff}.pem"),
        ("json", "pay\\u200bpal\\u00ad\\ufeff.pem"),
    ] {
        let out = assess("pay\u{200b}pal\u{ad}\u{feff}.pem", format);
        assert!(
            out.contains(expected),
            "{format}: the escapes are written out:\n{out}"
        );
        assert!(
            !out.chars().any(|c| invisible.contains(&c)),
            "{format}: an invisible character reached the output"
        );
    }

    // A file whose name holds the text of an escape does not print like a file whose name holds the character.
    for format in ["text", "json"] {
        let literal = assess("a\\u{1b}b.pem", format);
        let real = assess("a\u{1b}b.pem", format);
        assert!(
            literal.contains("a\\\\u{1b}b.pem"),
            "{format}: the backslash of the name is written twice:\n{literal}"
        );
        assert!(
            !real.contains("a\\\\u{1b}b.pem"),
            "{format}: the escape character is not written like the text of an escape:\n{real}"
        );
        assert!(
            !real.contains('\u{1b}'),
            "{format}: an escape character reached the output"
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn help_lists_the_command() {
    assert!(nokitty_cli::help_text().contains("assess cert|pubkey|keyfile"));
}
