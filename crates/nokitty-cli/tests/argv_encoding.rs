//! Arguments that are not valid UTF-8 are refused, never rewritten (finding F-002 in
//! `docs/development/MATURITY_FRAMEWORK.md`).
//!
//! The CLI used to convert its arguments lossily, which replaces each invalid byte with U+FFFD. The command then
//! read or created a file other than the one the user named, and two different names collapsed into one.
//! These tests drive the real binary. They need no cryptographic provider: the refusal happens before any
//! command is chosen, and the pass-through case fails in argument parsing, before a provider is loaded.

#![cfg(unix)]

use std::error::Error;
use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

type TestResult = Result<(), Box<dyn Error>>;

/// A scratch directory that is removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Result<Self, Box<dyn Error>> {
        let dir = std::env::temp_dir().join(format!("nokitty-argv-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        Ok(Scratch(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn nokitty(args: Vec<OsString>) -> Result<Output, Box<dyn Error>> {
    Ok(Command::new(env!("CARGO_BIN_EXE_nokitty"))
        .args(args)
        .output()?)
}

fn os(text: &str) -> OsString {
    OsString::from(text)
}

#[test]
fn a_non_utf8_output_path_is_refused_and_no_file_is_created() -> TestResult {
    let dir = Scratch::new("refuse")?;
    // `<dir>/k\xE9.pem`: 0xE9 alone is not valid UTF-8. The lossy form would be `k\u{FFFD}.pem`.
    let mut invalid = dir.path().as_os_str().as_bytes().to_vec();
    invalid.extend_from_slice(b"/k\xE9.pem");
    let out = nokitty(vec![
        os("sign"),
        os("keygen"),
        os("--alg"),
        os("ml-dsa-65"),
        os("--out-key"),
        OsString::from_vec(invalid),
        os("--out-pub"),
        dir.path().join("p.pem").into_os_string(),
    ])?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {stderr}");
    assert!(out.stdout.is_empty());
    assert!(
        stderr.contains("argument 6 is not valid UTF-8"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("\\xE9"),
        "the argument is shown escaped; stderr: {stderr}"
    );
    assert!(
        !stderr.contains('\u{FFFD}'),
        "no replacement character may be printed; stderr: {stderr}"
    );
    let created: Vec<_> = std::fs::read_dir(dir.path())?
        .map(|e| e.map(|e| e.file_name()))
        .collect::<Result<_, _>>()?;
    assert!(created.is_empty(), "files were created: {created:?}");
    Ok(())
}

#[test]
fn a_non_utf8_argument_is_refused_wherever_it_appears() -> TestResult {
    // Even an argument that would otherwise be ignored by `--help` is refused: every argument is validated.
    let out = nokitty(vec![os("--help"), OsString::from_vec(vec![0xFF, 0xFE])])?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {stderr}");
    assert!(
        out.stdout.is_empty(),
        "no help text on a refused argument list"
    );
    assert!(
        stderr.contains("argument 2 is not valid UTF-8"),
        "stderr: {stderr}"
    );
    Ok(())
}

#[test]
fn valid_unicode_arguments_are_passed_through_unchanged() -> TestResult {
    // `registry` takes no argument, so the parser reports the argument it was given, verbatim. No provider is
    // needed to reach that point.
    let out = nokitty(vec![os("registry"), os("clé-密钥")])?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {stderr}");
    assert!(
        stderr.contains("unexpected argument \"clé-密钥\""),
        "stderr: {stderr}"
    );
    Ok(())
}
