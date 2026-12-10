//! Command-line interface for `NoKitty`.
//!
//! Experimental development software: no production-readiness, FIPS or independent-review claim is made.
//!
//! Every cryptographic operation is performed by the `nokitty` facade (policy-enforced, bound to the OpenSSL
//! provider). This crate does argument handling, file handling and text output only. Commands are specified in
//! `specifications/PUBLIC_API.md` §6; exit statuses come from `ErrorKind::exit_code`
//! (`specifications/ERROR_CONTRACT.md` §6).
//!
//! All argument handling lives in [`run`], which takes the argument list and returns the text and exit status
//! to emit. The binary performs the final write.

mod commands;

use std::fmt::Write as _;

/// Project name as displayed to users.
pub const PROJECT_NAME: &str = "NoKitty";
/// Name of the installed executable.
pub const BINARY_NAME: &str = "nokitty";
/// Organization that maintains the project.
pub const ORGANIZATION: &str = "Grey Hat Cartel LLC";
/// Primary tagline.
pub const TAGLINE: &str = "Not your keys. Not your data. Not your pot pie.";
/// Development maturity classification (level M-0 in `docs/security/SECURITY_CLAIMS.md`).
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
    let words: Vec<&str> = args.iter().map(AsRef::as_ref).collect();
    if let Some(outcome) = dispatch(&words) {
        return outcome;
    }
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

fn dispatch(words: &[&str]) -> Option<Outcome> {
    let (cmd, rest): (&[&str], &[&str]) = match words {
        ["providers", rest @ ..] => (&["providers"], rest),
        ["policy", "show", rest @ ..] => (&["policy", "show"], rest),
        ["registry", rest @ ..] => (&["registry"], rest),
        ["assess", sub @ ("cert" | "pubkey" | "keyfile"), rest @ ..] => {
            return Some(match commands::assess(sub, rest) {
                Ok((stdout, exit_code)) => Outcome {
                    stdout,
                    stderr: String::new(),
                    exit_code,
                },
                Err(f) => Outcome {
                    stdout: String::new(),
                    stderr: format!("error: {}\n", f.message),
                    exit_code: f.code,
                },
            });
        }
        ["hash", rest @ ..] => (&["hash"], rest),
        ["sign", sub @ ("keygen" | "create" | "verify"), rest @ ..] => {
            return Some(finish(match *sub {
                "keygen" => commands::sign_keygen(rest),
                "create" => commands::sign_create(rest),
                _ => commands::sign_verify(rest),
            }));
        }
        [
            "kem",
            sub @ ("keygen" | "encapsulate" | "decapsulate"),
            rest @ ..,
        ] => {
            return Some(finish(match *sub {
                "keygen" => commands::kem_keygen(rest),
                "encapsulate" => commands::kem_encapsulate(rest),
                _ => commands::kem_decapsulate(rest),
            }));
        }
        [group @ ("policy" | "assess" | "sign" | "kem"), rest @ ..] => {
            return Some(subcommand_error(group, rest.first().copied()));
        }
        _ => return None,
    };
    Some(finish(match cmd {
        ["providers"] => commands::providers(rest),
        ["policy", "show"] => commands::policy_show(rest),
        ["registry"] => commands::registry_table(rest),
        _ => commands::hash(rest),
    }))
}

/// Usage error (exit status 2) for a command group whose subcommand is missing or not recognized. The message
/// names the subcommands, so the caller is not told that the command word itself is unexpected.
fn subcommand_error(group: &str, given: Option<&str>) -> Outcome {
    let expected = match group {
        "policy" => "show",
        "assess" => "cert, pubkey, keyfile",
        "sign" => "keygen, create, verify",
        _ => "keygen, encapsulate, decapsulate",
    };
    // The argument is echoed with Debug formatting so control characters cannot alter the terminal.
    let problem = match given {
        Some(word) => format!("unknown '{group}' subcommand {word:?}"),
        None => format!("'{group}' needs a subcommand"),
    };
    Outcome {
        stdout: String::new(),
        stderr: format!(
            "error: {problem}; expected one of: {expected}\n\nTry '{BINARY_NAME} --help' for usage.\n"
        ),
        exit_code: EXIT_USAGE,
    }
}

fn finish(r: commands::CmdResult) -> Outcome {
    match r {
        Ok(stdout) => success(stdout),
        Err(f) => Outcome {
            stdout: String::new(),
            stderr: format!("error: {}\n", f.message),
            exit_code: f.code,
        },
    }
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
    let _ = writeln!(out, "Usage: {BINARY_NAME} [OPTIONS] | <COMMAND> [ARGS]");
    let _ = writeln!(out);
    let _ = writeln!(out, "Options:");
    let _ = writeln!(out, "  -h, --help     Print help and exit");
    let _ = writeln!(out, "  -V, --version  Print version and exit");
    let _ = writeln!(out);
    let _ = writeln!(out, "Commands:");
    let _ = writeln!(
        out,
        "  providers                         Show providers and their self-tested capabilities"
    );
    let _ = writeln!(out, "  policy show [--profile default|strict]");
    let _ = writeln!(
        out,
        "  registry                          Show the algorithm classification table"
    );
    let _ = writeln!(
        out,
        "  hash --alg ID [FILE]              Streaming digest (stdin when FILE is absent)"
    );
    let _ = writeln!(
        out,
        "  sign keygen --alg ml-dsa-65|ml-dsa-87 --out-key K --out-pub P"
    );
    let _ = writeln!(
        out,
        "  sign create --key K --context STR --in FILE --out SIG"
    );
    let _ = writeln!(
        out,
        "  sign verify --alg ID --pub P --context STR --in FILE --sig SIG"
    );
    let _ = writeln!(
        out,
        "  kem keygen --alg ml-kem-768|ml-kem-1024 --out-key K --out-pub P"
    );
    let _ = writeln!(out, "  kem encapsulate --pub P --out-ct CT --out-secret S");
    let _ = writeln!(out, "  kem decapsulate --key K --in-ct CT --out-secret S");
    let _ = writeln!(
        out,
        "  assess cert|pubkey|keyfile [--format text|json] [--paths show|redact] [--now UNIX] FILE..."
    );
    let _ = writeln!(
        out,
        "                                    Read-only health check of the named files; changes nothing"
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "The KEM commands are primitive-level, for interoperability testing. They are not encryption:"
    );
    let _ = writeln!(
        out,
        "shared secrets are written to a mode 0600 file and never to standard output. There is no"
    );
    let _ = writeln!(out, "file-encryption command in this release.");
    let _ = writeln!(out);
    let _ = writeln!(out, "Status: {MATURITY}.");
    let _ = writeln!(
        out,
        "Cryptographic operations use an OpenSSL provider that must be 3.5 or 4.0/4.1 at runtime. This"
    );
    let _ = writeln!(
        out,
        "software has had no independent review. Do not use NoKitty to protect sensitive data."
    );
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
        assert!(
            help.contains("no independent review")
                || help.contains("no\nindependent review")
                || help.contains("Do not use NoKitty")
        );
    }
}
