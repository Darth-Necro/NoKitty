//! Command-line interface for `NoKitty`.
//!
//! This crate is an engineering foundation only. It reports project identity and
//! development maturity. It does not perform any cryptographic operation, and no
//! command in this crate returns a cryptographic result.
//!
//! All argument handling lives in [`run`], which is pure: it takes the argument
//! list and returns the text and exit status to emit. The binary performs the I/O.

use std::fmt::Write as _;

/// Project name as displayed to users.
pub const PROJECT_NAME: &str = "NoKitty";
/// Name of the installed executable.
pub const BINARY_NAME: &str = "nokitty";
/// Organization that maintains the project.
pub const ORGANIZATION: &str = "Grey Hat Cartel LLC";
/// Primary tagline.
pub const TAGLINE: &str = "Not your keys. Not your data. Not your pot pie.";
/// Development maturity classification. Matches `docs/governance` and `PROJECT_STATUS.md`.
pub const MATURITY: &str = "Experimental development";
/// Crate version, taken from the workspace manifest at build time.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Exit status for successful execution.
pub const EXIT_SUCCESS: i32 = 0;
/// Exit status for invalid command-line usage.
pub const EXIT_USAGE: i32 = 2;

/// The result of running the CLI against an argument list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Text to write to standard output.
    pub stdout: String,
    /// Text to write to standard error.
    pub stderr: String,
    /// Process exit status.
    pub exit_code: i32,
}

/// Runs the CLI against `args`, where `args` excludes the program name.
///
/// Rules:
/// - No arguments: help is printed and the exit status is 0.
/// - Every argument is validated before any output is chosen. The first argument
///   that is not recognized produces a usage error on stderr and exit status 2,
///   regardless of any valid flags elsewhere in the list.
/// - If all arguments are recognized, `-h`/`--help` takes precedence over
///   `-V`/`--version`; the chosen text is printed and the exit status is 0.
#[must_use]
pub fn run<S: AsRef<str>>(args: &[S]) -> Outcome {
    if let Some(unknown) = args
        .iter()
        .map(AsRef::as_ref)
        .find(|a| !matches!(*a, "-h" | "--help" | "-V" | "--version"))
    {
        return usage_error(unknown);
    }

    let wants_help = args.is_empty() || args.iter().any(|a| matches!(a.as_ref(), "-h" | "--help"));
    if wants_help {
        return success(help_text());
    }
    success(version_text())
}

/// Returns the help text.
#[must_use]
pub fn help_text() -> String {
    let mut out = String::new();
    // Writes to a String cannot fail; the result is discarded deliberately.
    let _ = writeln!(out, "{PROJECT_NAME} {VERSION}");
    let _ = writeln!(out, "{TAGLINE}");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Maintained by {ORGANIZATION}. Licensed under Apache-2.0."
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "Usage: {BINARY_NAME} [OPTIONS]");
    let _ = writeln!(out);
    let _ = writeln!(out, "Options:");
    let _ = writeln!(out, "  -h, --help     Print help and exit");
    let _ = writeln!(out, "  -V, --version  Print version and exit");
    let _ = writeln!(out);
    let _ = writeln!(out, "Status: {MATURITY}.");
    let _ = writeln!(
        out,
        "No cryptographic operations are implemented in this release. Do not use"
    );
    let _ = writeln!(out, "NoKitty to protect sensitive data.");
    out
}

/// Returns the version line, in the form `nokitty <version>`.
#[must_use]
pub fn version_text() -> String {
    format!("{BINARY_NAME} {VERSION}\n")
}

fn success(stdout: String) -> Outcome {
    Outcome {
        stdout,
        stderr: String::new(),
        exit_code: EXIT_SUCCESS,
    }
}

fn usage_error(arg: &str) -> Outcome {
    // Arguments are echoed with Debug formatting so control characters cannot
    // alter the terminal.
    Outcome {
        stdout: String::new(),
        stderr: format!(
            "error: unexpected argument {arg:?}\n\nTry '{BINARY_NAME} --help' for usage.\n"
        ),
        exit_code: EXIT_USAGE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_arguments_prints_help_and_succeeds() {
        let out = run::<&str>(&[]);
        assert_eq!(out.exit_code, EXIT_SUCCESS);
        assert_eq!(out.stdout, help_text());
        assert!(out.stderr.is_empty());
    }

    #[test]
    fn help_short_and_long_succeed() {
        for flag in ["-h", "--help"] {
            let out = run(&[flag]);
            assert_eq!(out.exit_code, EXIT_SUCCESS, "flag {flag}");
            assert_eq!(out.stdout, help_text(), "flag {flag}");
        }
    }

    #[test]
    fn version_short_and_long_succeed() {
        for flag in ["-V", "--version"] {
            let out = run(&[flag]);
            assert_eq!(out.exit_code, EXIT_SUCCESS, "flag {flag}");
            assert_eq!(out.stdout, version_text(), "flag {flag}");
        }
    }

    #[test]
    fn unknown_argument_is_a_usage_error() {
        let out = run(&["--definitely-not-a-flag"]);
        assert_eq!(out.exit_code, EXIT_USAGE);
        assert!(out.stdout.is_empty());
        assert!(out.stderr.contains("unexpected argument"));
        assert!(out.stderr.contains("--help"));
    }

    #[test]
    fn leading_unknown_argument_wins_over_later_valid_flag() {
        let out = run(&["--bogus", "--help"]);
        assert_eq!(out.exit_code, EXIT_USAGE);
        assert!(out.stdout.is_empty());
    }

    #[test]
    fn control_characters_in_arguments_are_escaped() {
        let out = run(&["\u{1b}[2J"]);
        assert_eq!(out.exit_code, EXIT_USAGE);
        assert!(!out.stderr.contains('\u{1b}'));
    }

    #[test]
    fn version_text_matches_manifest_version() {
        assert_eq!(VERSION, "0.1.0");
        assert_eq!(version_text(), "nokitty 0.1.0\n");
    }

    #[test]
    fn help_declares_identity_and_maturity() {
        let help = help_text();
        assert!(help.contains(PROJECT_NAME));
        assert!(help.contains(TAGLINE));
        assert!(help.contains(ORGANIZATION));
        assert!(help.contains(MATURITY));
        assert!(help.contains("No cryptographic operations are implemented"));
    }
}
