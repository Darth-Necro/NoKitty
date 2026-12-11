//! Plain-text output contract of the CLI (`NK-LONG-017`, `NK-LONG-019`; `docs/security/DIGITAL_SOVEREIGNTY.md`
//! section 7). The contract is what a screen reader, a serial console, a pipe and a log aggregator all need:
//!
//! 1. fixed program output (help, version, tables, fixed error text) is ASCII with no ESC (so no ANSI colour
//!    or cursor control), no carriage return, no NUL and no control character other than the line feed;
//! 2. there is no trailing whitespace and the output ends in a line feed;
//! 3. a failure writes nothing to standard output, and its standard-error text begins with `error: `;
//! 4. nothing in the meaning of a result depends on colour, because the program emits none;
//! 5. attacker-controlled text that the program echoes (an unexpected argument) may contain printable
//!    non-ASCII characters, which is how a user sees their own input, but never a control character or a
//!    display-altering format character (bidirectional override, zero-width, separator, byte-order mark).
//!
//! 6. `nokitty assess` prints a multi-paragraph report in which the file names and the labels read from a
//!    hostile input are echoed. The report follows rule 5 for those strings (`Mode::Report`): blank separator
//!    lines and long explanatory paragraphs are allowed, but no control or display-altering character may reach
//!    the terminal, and a newline inside a file name cannot start a forged report line.
//!
//! Line length is bounded with headroom over the measured maximum (126 columns, `policy show`), so a
//! regression that emits an unwrapped paragraph is caught without pinning cosmetic changes.
//!
//! This is a property of the current output, verified by test. It is not an accessibility certification;
//! `docs/security/DIGITAL_SOVEREIGNTY.md` section 7 states what has and has not been assessed.
//!
//! Tests that need the pinned native provider are `#[ignore]`d, as in `exit_codes.rs`; they run under
//! `scripts/verify-offline.sh` and under `cargo test -- --include-ignored` with `OPENSSL_DIR` set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_nokitty");

/// The widest line any command prints today is 126 columns (`policy show`); 160 leaves headroom while still
/// catching an unwrapped paragraph.
const MAX_LINE: usize = 160;

fn run(args: &[&str]) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.args(args);
    if let Ok(dir) = std::env::var("OPENSSL_DIR") {
        let old = std::env::var("LD_LIBRARY_PATH").unwrap_or_default();
        cmd.env("LD_LIBRARY_PATH", format!("{dir}/lib:{old}"));
    }
    cmd.output().unwrap()
}

/// What the text may contain.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Fixed program output: ASCII only, so it is independent of locale, terminal and font.
    StaticAscii,
    /// Output that echoes attacker-controlled text. Printable non-ASCII is passed through (it is how a user
    /// sees their own argument), but no control or format character may reach the terminal.
    Echo,
    /// The multi-paragraph `assess` report: `Echo` rules for the characters, but blank separator lines and long
    /// explanatory paragraphs are part of its format.
    Report,
}

/// Format and separator characters that change how text is displayed or split without being C0/C1
/// controls: zero-width and directional marks, bidirectional overrides and isolates, the byte-order mark and
/// the line and paragraph separators.
fn is_display_altering(c: char) -> bool {
    matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

/// Describes every way `text` violates the plain-text contract; empty when it complies.
fn plain_text_violations(text: &[u8], mode: Mode) -> Vec<String> {
    let mut v = Vec::new();
    let Ok(s) = std::str::from_utf8(text) else {
        return vec!["not valid UTF-8".to_owned()];
    };
    for (i, c) in s.char_indices() {
        match c {
            '\n' | ' ' => {}
            '\u{1b}' => v.push(format!("ESC at byte {i}")),
            '\r' => v.push(format!("carriage return at byte {i}")),
            '\0' => v.push(format!("NUL at byte {i}")),
            c if c.is_control() => v.push(format!("control U+{:04X} at byte {i}", u32::from(c))),
            c if is_display_altering(c) => {
                v.push(format!(
                    "display-altering U+{:04X} at byte {i}",
                    u32::from(c)
                ));
            }
            c if mode == Mode::StaticAscii && !c.is_ascii() => {
                v.push(format!("non-ASCII U+{:04X} at byte {i}", u32::from(c)));
            }
            _ => {}
        }
    }
    if !s.is_empty() && !s.ends_with('\n') {
        v.push("does not end with a line feed".to_owned());
    }
    if s.ends_with("\n\n") && mode == Mode::StaticAscii {
        v.push("ends with a blank line".to_owned());
    }
    for (n, line) in s.lines().enumerate() {
        if line != line.trim_end() {
            v.push(format!("trailing whitespace on line {}", n + 1));
        }
        if line.len() > MAX_LINE && mode != Mode::Report {
            v.push(format!(
                "line {} is {} columns (limit {MAX_LINE})",
                n + 1,
                line.len()
            ));
        }
    }
    v
}

fn assert_plain(what: &str, out: &Output, mode: Mode) {
    for (stream, bytes) in [("stdout", &out.stdout), ("stderr", &out.stderr)] {
        let v = plain_text_violations(bytes, mode);
        assert!(v.is_empty(), "{what} {stream}: {v:?}");
    }
}

#[test]
fn the_checker_detects_what_it_is_meant_to_detect() {
    assert!(plain_text_violations(b"plain ascii\nsecond line\n", Mode::StaticAscii).is_empty());
    assert!(plain_text_violations(b"", Mode::StaticAscii).is_empty());
    for (bad, why) in [
        (&b"\x1b[31mred\x1b[0m\n"[..], "ESC"),
        (b"a\r\n", "carriage return"),
        (b"a\0b\n", "NUL"),
        (b"tab\there\n", "control U+0009"),
        (b"bell\x07\n", "control U+0007"),
        (b"caf\xc3\xa9\n", "non-ASCII U+00E9"),
        (b"\xff\xfe\n", "UTF-8"),
        (b"no newline", "line feed"),
        (b"blank end\n\n", "blank line"),
        (b"trailing \n", "trailing whitespace"),
        (b"nel \xc2\x85 here\n", "control U+0085"),
    ] {
        let v = plain_text_violations(bad, Mode::StaticAscii);
        assert!(
            v.iter().any(|m| m.contains(why)),
            "{bad:?}: expected {why}, got {v:?}"
        );
    }
    let long = format!("{}\n", "x".repeat(MAX_LINE + 1));
    assert!(!plain_text_violations(long.as_bytes(), Mode::StaticAscii).is_empty());

    // Echo mode admits printable non-ASCII but still rejects control and display-altering characters.
    assert!(plain_text_violations("caf\u{e9} \u{fffd}\n".as_bytes(), Mode::Echo).is_empty());
    for c in [
        '\u{1b}', '\u{200b}', '\u{200e}', '\u{202e}', '\u{2066}', '\u{2028}', '\u{feff}', '\u{85}',
    ] {
        let t = format!("x{c}y\n");
        assert!(
            !plain_text_violations(t.as_bytes(), Mode::Echo).is_empty(),
            "U+{:04X} must be rejected in echo mode",
            u32::from(c)
        );
    }
}

#[test]
fn help_and_version_are_plain_text_on_stdout_only() {
    for args in [&["--help"][..], &["-h"], &["--version"], &["-V"], &[]] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(0), "{args:?}");
        assert!(out.stderr.is_empty(), "{args:?} wrote to stderr");
        assert!(!out.stdout.is_empty(), "{args:?} wrote nothing");
        assert_plain(&format!("{args:?}"), &out, Mode::StaticAscii);
    }
}

#[test]
fn static_tables_are_plain_text_and_need_no_provider() {
    for args in [
        &["registry"][..],
        &["policy", "show"],
        &["policy", "show", "--profile", "default"],
        &["policy", "show", "--profile", "strict"],
    ] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(0), "{args:?}");
        assert!(out.stderr.is_empty(), "{args:?} wrote to stderr");
        assert_plain(&format!("{args:?}"), &out, Mode::StaticAscii);
        // The classification and the policy decision are stated in words, not conveyed by formatting.
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.lines().count() >= 10, "{args:?}: suspiciously short");
    }
}

#[test]
fn usage_errors_are_plain_text_and_start_with_error() {
    for args in [
        &["--definitely-not-a-flag"][..],
        &["frobnicate"],
        &["hash"],
        &["sign", "keygen"],
        &["kem", "decapsulate"],
        &["policy", "show", "--profile", "nonexistent"],
    ] {
        let out = run(args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty(), "{args:?} wrote to stdout");
        // The echoed argument can only be ASCII here (the arguments are fixed), so the strict mode applies.
        assert_plain(&format!("{args:?}"), &out, Mode::StaticAscii);
        let err = String::from_utf8(out.stderr).unwrap();
        let first = err.lines().next().unwrap();
        assert!(first.starts_with("error: "), "{args:?}: {first:?}");
    }
}

#[test]
fn an_unknown_argument_names_the_remedy() {
    let out = run(&["--definitely-not-a-flag"]);
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("Try 'nokitty --help' for usage."), "{err:?}");
}

#[test]
fn control_characters_in_arguments_cannot_reach_the_terminal() {
    let hostile = [
        "\u{1b}[2J\u{1b}[31m",
        "line1\nline2",
        "bell\u{7}",
        "cr\rover",
        "title\u{1b}]0;owned\u{7}",
        "c1\u{85}\u{9b}31m",
        "rlo\u{202e}gnp.exe",
        "isolate\u{2066}x\u{2069}",
        "zero\u{200b}width\u{feff}",
        "separator\u{2028}line",
        "caf\u{e9}",
    ];
    for h in hostile {
        let out = run(&[h]);
        assert_eq!(out.status.code(), Some(2), "{h:?}");
        assert!(out.stdout.is_empty());
        assert_plain(&format!("argument {h:?}"), &out, Mode::Echo);
    }
}

/// An argument that is not valid UTF-8 must neither panic the program nor reach the terminal raw.
///
/// How the program treats such an argument (decoded lossily, which is what `main` does today, or refused with a
/// message that shows the bytes escaped, which is what PR #20 changes it to) is deliberately not asserted: an
/// earlier version of this test required the lossy form, and failed on a tree that contained PR #20's
/// correction of that very behaviour (finding F-002 there).
#[test]
fn invalid_utf8_arguments_cannot_panic_or_reach_the_terminal() {
    use std::os::unix::ffi::OsStrExt;
    for bytes in [&b"\xff\xfe"[..], b"ok\x80ok", b"\xc0\xaf", b"\xed\xa0\x80"] {
        let mut cmd = Command::new(BIN);
        cmd.arg(std::ffi::OsStr::from_bytes(bytes));
        let out = cmd.output().unwrap();
        // A Rust panic exits with 101; a usage error exits with 2.
        assert_eq!(out.status.code(), Some(2), "{bytes:?}");
        assert!(out.stdout.is_empty());
        assert_plain(&format!("argument {bytes:?}"), &out, Mode::Echo);
        assert!(!out.stderr.is_empty(), "{bytes:?}: nothing was reported");
    }
}

#[test]
fn a_failure_prints_nothing_on_stdout_and_a_success_nothing_on_stderr() {
    // A failure must not print a partial result on stdout, and a success must not print on stderr.
    let ok = run(&["--version"]);
    assert_eq!(ok.status.code(), Some(0));
    assert!(ok.stderr.is_empty());
    let bad = run(&["--bogus"]);
    assert_ne!(bad.status.code(), Some(0));
    assert!(bad.stdout.is_empty());
}

#[test]
#[ignore = "needs the pinned native OpenSSL at runtime"]
fn provider_dependent_commands_are_plain_text() {
    let providers = run(&["providers"]);
    assert_eq!(
        providers.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&providers.stderr)
    );
    assert!(providers.stderr.is_empty());
    assert_plain("providers", &providers, Mode::StaticAscii);

    // A deliberate failure through the provider path: one plain error line, nothing on stdout.
    let bad = run(&["hash", "--alg", "no-such-algorithm", "/dev/null"]);
    assert_ne!(bad.status.code(), Some(0));
    assert!(bad.stdout.is_empty());
    assert_plain("hash with an unknown algorithm", &bad, Mode::StaticAscii);
    let err = String::from_utf8(bad.stderr).unwrap();
    assert_eq!(err.lines().count(), 1, "{err:?}");
    assert!(err.starts_with("error: "), "{err:?}");

    // A successful digest is one line of hexadecimal text.
    let good = run(&["hash", "--alg", "sha3-256", "/dev/null"]);
    assert_eq!(
        good.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&good.stderr)
    );
    assert_plain("hash", &good, Mode::StaticAscii);
    let out = String::from_utf8(good.stdout).unwrap();
    assert_eq!(out.lines().count(), 1, "{out:?}");
}

// ---------------------------------------------------------------------------------------------------
// `nokitty assess` (NK-DEF-004 to NK-DEF-007, merged in PR #18)
// ---------------------------------------------------------------------------------------------------

/// 2026-12-10T00:00:00Z, after the assessment fixtures were generated (the constant `assess_cli.rs` uses).
const ASSESS_NOW: &str = "1796860800";

fn assess_fixture(name: &str) -> String {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nokitty-assess/tests/fixtures")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

/// File names and PEM labels that try to move the cursor, retitle the window, forge a line, reorder text or hide a
/// character, plus one harmless non-ASCII name that must pass through unchanged.
///
/// The report writer in `nokitty-assess` is the one of PR #20 at its head `dbe793f`, adopted here byte for byte so
/// that the two changes cannot conflict. It writes the zero-width characters (U+200B to U+200D, U+2060, U+FEFF) as
/// escapes, so the name that holds them is in this list. The writer of PR #20's earlier head `336b7e8` did not, and
/// this suite fails against it for that name (`docs/development/evidence/sync-main-and-report-writer-20261210.txt`).
/// This suite does not assert that a backslash is doubled or that the text mapping is injective; PR #20's unit
/// tests in `report.rs` do, and `docs/security/DIGITAL_SOVEREIGNTY.md` section 3 states the limit.
const HOSTILE_NAMES: [&str; 11] = [
    "\u{1b}[2J\u{1b}[31mred",
    "line1\nline2",
    "bell\u{7}",
    "cr\rover",
    "title\u{1b}]0;owned\u{7}",
    "c1\u{85}\u{9b}31m",
    "rlo\u{202e}gnp.exe",
    "isolate\u{2066}x\u{2069}",
    "separator\u{2028}line",
    "zero\u{200b}\u{200c}\u{200d}\u{2060}width\u{feff}",
    "caf\u{e9}",
];

#[test]
fn assess_fixture_reports_are_plain_text() {
    let clean = assess_fixture("ec-p256.cert.pem");
    let weak = assess_fixture("rsa1024-sha256.cert.pem");
    let out = run(&["assess", "cert", "--now", ASSESS_NOW, &clean]);
    assert_eq!(out.status.code(), Some(0));
    assert_plain("assess cert (clean)", &out, Mode::Report);
    assert!(out.stderr.is_empty());
    let out = run(&["assess", "cert", "--now", ASSESS_NOW, &weak]);
    assert_eq!(out.status.code(), Some(20));
    assert_plain("assess cert (weak)", &out, Mode::Report);
    let out = run(&[
        "assess", "cert", "--paths", "redact", "--now", ASSESS_NOW, &weak,
    ]);
    assert_eq!(out.status.code(), Some(20));
    assert_plain("assess cert (redacted)", &out, Mode::Report);
    // With the paths redacted every character of the report is fixed program text, hence ASCII.
    assert!(out.stdout.is_ascii(), "a redacted report must be ASCII");
}

#[test]
fn a_hostile_file_name_cannot_reach_the_terminal_through_assess() {
    for h in HOSTILE_NAMES {
        let name = format!("/nonexistent-nokitty-dir/{h}");
        for kind in ["cert", "pubkey", "keyfile"] {
            let out = run(&["assess", kind, "--now", ASSESS_NOW, &name]);
            // An unreadable target is an incomplete inspection (exit 21), never a clean result.
            assert_eq!(out.status.code(), Some(21), "{kind} {h:?}");
            assert_plain(&format!("assess {kind} {h:?}"), &out, Mode::Report);
            let text = String::from_utf8(out.stdout).unwrap();
            // A newline inside the name must not start a line that looks like a finding or a target.
            assert!(
                text.lines()
                    .all(|l| !l.starts_with("line2") && !l.starts_with("cr")),
                "{kind} {h:?} forged a report line:\n{text}"
            );
        }
    }
}

#[test]
fn hostile_text_read_from_a_file_cannot_reach_the_terminal_through_assess() {
    // The PEM label of a private-key block is echoed as evidence; the label comes from the (untrusted) file.
    let dir = std::env::temp_dir().join(format!("nokitty-plain-output-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for (i, h) in HOSTILE_NAMES.iter().enumerate() {
        let path = dir.join(format!("hostile-{i}.pem"));
        let body =
            format!("-----BEGIN PRIVATE KEY {h}-----\nAAAA\n-----END PRIVATE KEY {h}-----\n");
        std::fs::write(&path, body).unwrap();
        for kind in ["cert", "pubkey"] {
            let out = run(&["assess", kind, "--now", ASSESS_NOW, path.to_str().unwrap()]);
            assert_plain(&format!("assess {kind} label {h:?}"), &out, Mode::Report);
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn assess_json_escapes_control_and_display_altering_characters() {
    for h in HOSTILE_NAMES {
        let name = format!("/nonexistent-nokitty-dir/{h}");
        let out = run(&[
            "assess", "cert", "--format", "json", "--now", ASSESS_NOW, &name,
        ]);
        assert_eq!(out.status.code(), Some(21), "{h:?}");
        assert_plain(&format!("assess json {h:?}"), &out, Mode::Report);
        let text = String::from_utf8(out.stdout).unwrap();
        assert_eq!(text.lines().count(), 1, "{h:?}: JSON must stay on one line");
    }
}
