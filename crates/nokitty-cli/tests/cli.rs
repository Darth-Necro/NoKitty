//! Integration tests that execute the compiled `nokitty` binary.

use std::error::Error;
use std::process::{Command, Output};

type TestResult = Result<(), Box<dyn Error>>;

const BIN: &str = env!("CARGO_BIN_EXE_nokitty");

fn run(args: &[&str]) -> Result<Output, Box<dyn Error>> {
    Ok(Command::new(BIN).args(args).output()?)
}

fn exit_code(out: &Output) -> Result<i32, Box<dyn Error>> {
    out.status
        .code()
        .ok_or_else(|| "process terminated by signal".into())
}

#[test]
fn help_exits_zero_and_declares_identity() -> TestResult {
    let out = run(&["--help"])?;
    assert_eq!(exit_code(&out)?, 0);
    let stdout = String::from_utf8(out.stdout)?;
    assert!(stdout.contains("NoKitty"));
    assert!(stdout.contains("Grey Hat Cartel LLC"));
    assert!(stdout.contains("Apache-2.0"));
    assert!(stdout.contains("Usage: nokitty"));
    assert!(out.stderr.is_empty());
    Ok(())
}

#[test]
fn short_help_matches_long_help() -> TestResult {
    let long = run(&["--help"])?;
    let short = run(&["-h"])?;
    assert_eq!(exit_code(&short)?, 0);
    assert_eq!(long.stdout, short.stdout);
    Ok(())
}

#[test]
fn help_declares_experimental_maturity_and_no_review() -> TestResult {
    let out = run(&["--help"])?;
    let stdout = String::from_utf8(out.stdout)?;
    assert!(stdout.contains("Status: Experimental development."));
    assert!(stdout.contains("no independent review"));
    assert!(stdout.contains("Do not use NoKitty to protect sensitive data"));
    Ok(())
}

#[test]
fn version_prints_crate_version_and_exits_zero() -> TestResult {
    let out = run(&["--version"])?;
    assert_eq!(exit_code(&out)?, 0);
    assert_eq!(
        String::from_utf8(out.stdout)?,
        format!("nokitty {}\n", env!("CARGO_PKG_VERSION"))
    );
    assert!(out.stderr.is_empty());
    Ok(())
}

#[test]
fn short_version_matches_long_version() -> TestResult {
    assert_eq!(run(&["-V"])?.stdout, run(&["--version"])?.stdout);
    Ok(())
}

#[test]
fn no_arguments_prints_help_and_exits_zero() -> TestResult {
    let out = run(&[])?;
    assert_eq!(exit_code(&out)?, 0);
    assert_eq!(out.stdout, run(&["--help"])?.stdout);
    Ok(())
}

#[test]
fn unknown_flag_exits_with_usage_status() -> TestResult {
    let out = run(&["--frobnicate"])?;
    assert_eq!(exit_code(&out)?, 2);
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr)?;
    assert!(stderr.contains("unexpected argument"));
    assert!(stderr.contains("--help"));
    Ok(())
}

#[test]
fn unknown_argument_before_valid_flag_is_rejected() -> TestResult {
    let out = run(&["--frobnicate", "--version"])?;
    assert_eq!(exit_code(&out)?, 2);
    assert!(out.stdout.is_empty());
    Ok(())
}

#[test]
fn positional_argument_is_rejected() -> TestResult {
    let out = run(&["encrypt"])?;
    assert_eq!(exit_code(&out)?, 2);
    assert!(out.stdout.is_empty());
    Ok(())
}

#[test]
fn help_lists_each_command_group_contiguously() -> TestResult {
    let out = run(&["--help"])?;
    let stdout = String::from_utf8(out.stdout)?;
    let at = |needle: &str| {
        stdout
            .find(needle)
            .ok_or_else(|| format!("help lacks {needle:?}"))
    };
    // The assess entry used to sit between `kem encapsulate` and `kem decapsulate`.
    let (encapsulate, decapsulate, assess) = (
        at("  kem encapsulate ")?,
        at("  kem decapsulate ")?,
        at("  assess cert|pubkey|keyfile ")?,
    );
    assert!(encapsulate < decapsulate && decapsulate < assess);
    assert_eq!(
        stdout[encapsulate..decapsulate].lines().count(),
        1,
        "nothing between the two kem lines"
    );
    Ok(())
}

#[test]
fn a_missing_or_unknown_subcommand_is_named_in_the_usage_error() -> TestResult {
    for (args, expected) in [
        (
            &["sign"][..],
            "'sign' needs a subcommand; expected one of: keygen, create, verify",
        ),
        (
            &["kem"],
            "'kem' needs a subcommand; expected one of: keygen, encapsulate, decapsulate",
        ),
        (
            &["policy"],
            "'policy' needs a subcommand; expected one of: show",
        ),
        (
            &["assess"],
            "'assess' needs a subcommand; expected one of: cert, pubkey, keyfile",
        ),
        (
            &["assess", "directory", "x"],
            "unknown 'assess' subcommand \"directory\"; expected one of: cert, pubkey, keyfile",
        ),
        (
            &["sign", "\u{1b}[2J"],
            "unknown 'sign' subcommand \"\\u{1b}[2J\"; expected one of: keygen, create, verify",
        ),
    ] {
        let out = run(args)?;
        assert_eq!(exit_code(&out)?, 2, "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        let stderr = String::from_utf8(out.stderr)?;
        assert!(stderr.contains(expected), "{args:?}: {stderr}");
        assert!(
            stderr.contains("Try 'nokitty --help' for usage."),
            "{args:?}"
        );
        assert!(!stderr.contains('\u{1b}'), "{args:?}");
    }
    Ok(())
}
