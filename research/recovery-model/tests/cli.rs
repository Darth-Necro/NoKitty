//! Behaviour of the `recovery-model` binary: exit statuses, output hygiene and read-only operation.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::process::{Command, Output};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_recovery-model"))
}

fn scenario(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("scenarios")
        .join(name)
}

fn text(o: &Output) -> (String, String) {
    (
        String::from_utf8(o.stdout.clone()).unwrap(),
        String::from_utf8(o.stderr.clone()).unwrap(),
    )
}

#[test]
fn a_scenario_produces_the_golden_report() {
    for name in [
        "three-of-five-custodians",
        "archive-with-shared-site",
        "beta-factor-pair",
        "quorum-with-shared-provider",
        "shared-registrar-quorum",
    ] {
        let out = bin()
            .arg("--check")
            .arg(scenario(&format!("{name}.txt")))
            .output()
            .unwrap();
        let (stdout, stderr) = text(&out);
        assert_eq!(out.status.code(), Some(0), "{name}: {stderr}");
        assert!(stderr.is_empty(), "{name}: unexpected stderr {stderr:?}");
        let golden = std::fs::read_to_string(scenario(&format!("{name}.report.txt"))).unwrap();
        assert_eq!(
            stdout, golden,
            "{name}: report differs from its golden file (regression guard, not independent evidence)"
        );
        assert!(
            stdout.contains("oracle cross-check") && stdout.contains("agrees"),
            "{name}"
        );
    }
}

#[test]
fn reports_are_plain_ascii_without_control_characters() {
    for name in [
        "archive-with-shared-site.txt",
        "quorum-with-shared-provider.txt",
    ] {
        let out = bin().arg(scenario(name)).output().unwrap();
        let (stdout, _) = text(&out);
        assert!(stdout.is_ascii(), "{name}");
        assert!(
            !stdout.chars().any(|c| c.is_control() && c != '\n'),
            "{name}"
        );
    }
}

#[test]
fn usage_errors_exit_two_and_print_the_usage() {
    for args in [
        vec![],
        vec!["--bogus"],
        vec!["--check"],
        vec!["--check", "--check", "x"],
        vec!["a", "b"],
    ] {
        let out = bin().args(&args).output().unwrap();
        let (stdout, stderr) = text(&out);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(
            stdout.is_empty() && stderr.contains("usage:"),
            "{args:?}: {stderr}"
        );
    }
}

#[test]
fn an_unreadable_or_invalid_scenario_exits_three() {
    let missing = bin().arg("/nonexistent/scenario.txt").output().unwrap();
    assert_eq!(missing.status.code(), Some(3));
    assert!(text(&missing).0.is_empty());

    let dir = std::env::temp_dir().join(format!("recovery-model-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let bad = dir.join("bad.txt");
    std::fs::write(&bad, "event a 1/2\nthis is not a scenario\n").unwrap();
    let out = bin().arg(&bad).output().unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(3));
    assert!(stdout.is_empty() && stderr.contains("line 2"), "{stderr}");

    let binary = dir.join("binary.txt");
    std::fs::write(&binary, [0xff_u8, 0xfe, 0x00]).unwrap();
    assert_eq!(bin().arg(&binary).output().unwrap().status.code(), Some(3));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `count` event lines named e0, e1, ... that all have the same probability.
fn event_lines(count: usize, probability: &str) -> String {
    use std::fmt::Write as _;
    let mut body = String::new();
    for i in 0..count {
        writeln!(body, "event e{i} {probability}").unwrap();
    }
    body
}

fn run_inline(tag: &str, body: &str, args: &[&str]) -> Output {
    let dir = std::env::temp_dir().join(format!("recovery-model-cli-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("inline.txt");
    std::fs::write(&file, body).unwrap();
    let out = bin().args(args).arg(&file).output().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    out
}

#[test]
fn an_exact_answer_that_cannot_fit_is_refused_while_validating_and_exits_three() {
    // Five events of probability 1/1000000 need a common denominator of 10^30, above the 2^96 limit.
    let mut body = event_lines(5, "1/1000000");
    body.push_str("gate g or e0 e1 e2 e3 e4\ntop g\n");
    let out = run_inline("overflow", &body, &[]);
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(3), "{stderr}");
    assert!(
        stdout.is_empty(),
        "a refused model printed output: {stdout:?}"
    );
    assert!(stderr.contains("refuses instead of rounding"), "{stderr}");
}

#[test]
fn too_many_cut_sets_for_the_exact_method_exit_four_without_printing_a_number() {
    // 4 of 8 has 70 minimal cut sets, above the 22 that inclusion-exclusion accepts.
    let mut body = event_lines(8, "1/10");
    body.push_str("gate g atleast 4 e0 e1 e2 e3 e4 e5 e6 e7\ntop g\n");
    let out = run_inline("toolarge", &body, &["--check"]);
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(4), "{stderr}");
    assert!(
        stdout.is_empty(),
        "a refused model printed output: {stdout:?}"
    );
    assert!(stderr.contains("refused: too many cut sets"), "{stderr}");
}

#[test]
fn the_tool_does_not_modify_its_input() {
    let dir = std::env::temp_dir().join(format!("recovery-model-cli-ro-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let copy = dir.join("s.txt");
    std::fs::copy(scenario("beta-factor-pair.txt"), &copy).unwrap();
    let before = std::fs::read(&copy).unwrap();
    let out = bin().arg("--check").arg(&copy).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(std::fs::read(&copy).unwrap(), before);
    let entries: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
    assert_eq!(
        entries.len(),
        1,
        "the tool created a file next to its input"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_hostile_file_name_is_not_echoed_raw() {
    let dir = std::env::temp_dir().join(format!("recovery-model-cli-name-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("a\u{1b}[31mred\u{7}.txt");
    std::fs::copy(scenario("beta-factor-pair.txt"), &file).unwrap();
    let out = bin().arg(&file).output().unwrap();
    let (stdout, _) = text(&out);
    assert_eq!(out.status.code(), Some(0));
    assert!(
        !stdout.contains('\u{1b}') && !stdout.contains('\u{7}'),
        "{stdout:?}"
    );
    // ESC, '[' and BEL are each replaced by '_', so the label is a__31mred_.txt.
    assert!(stdout.contains("scenario: a__31mred_.txt\n"), "{stdout:?}");
    std::fs::remove_dir_all(&dir).unwrap();
}

// Regression guards for a defect found by reading the first version of the binary: the exit status for
// an oracle disagreement was derived by searching the report text for a marker word, and both the file
// name and the event names reach that text through the permitted alphabet.
#[test]
fn a_file_named_like_the_disagreement_marker_does_not_change_the_exit_status() {
    let dir = std::env::temp_dir().join(format!(
        "recovery-model-cli-marker-file-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("DISAGREES.txt");
    std::fs::copy(scenario("beta-factor-pair.txt"), &file).unwrap();
    let out = bin().arg("--check").arg(&file).output().unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(
        out.status.code(),
        Some(0),
        "exit status must come from the oracle result, not from report text: {stderr}"
    );
    assert!(
        stdout.contains("scenario: DISAGREES.txt\n") && stdout.contains("): agrees\n"),
        "{stdout}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn an_event_named_like_the_disagreement_marker_does_not_change_the_exit_status() {
    let body = "event DISAGREES 1/10\nevent b 1/10\ngate g and DISAGREES b\ntop g\n";
    let out = run_inline("marker-event", body, &["--check"]);
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(
        stdout.contains("DISAGREES") && stdout.contains("): agrees\n"),
        "{stdout}"
    );
}
