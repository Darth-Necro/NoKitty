//! A command that fails while writing its outputs leaves no output behind (finding F-004 in
//! `docs/development/MATURITY_FRAMEWORK.md`).
//!
//! `src/commands/fileio.rs` tests the cleanup logic with injected write failures. These tests drive the whole
//! path instead: the real binary, the real OpenSSL provider, and a real kernel refusal to extend a file. The
//! refusal is `RLIMIT_FSIZE`: a process that may not grow a file beyond the limit gets `EFBIG` from `write(2)`
//! once the limit is reached, after a first partial write. The limit is set by `ulimit -f` in a `/bin/sh`
//! wrapper, which also ignores `SIGXFSZ` (the default action of that signal is to kill the process, and a signal
//! that is ignored stays ignored across `exec`).
//!
//! Each failing case has a control run of the same command without a limit that must succeed. Without the
//! control, a command that fails for another reason would pass these tests.
//!
//! What is not covered here: a failure while the secret file is being written. That path is exercised in
//! `nokitty-core` (`keyfile` tests) with an injected failing writer, and the "secret cannot be created" path is
//! covered below with a directory that does not exist.
//!
//! Needs an accepted OpenSSL at runtime (`OPENSSL_DIR` or `LD_LIBRARY_PATH`), so the tests are `#[ignore]`d.

#![cfg(unix)]

use nokitty::ErrorKind;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

type TestResult = Result<(), Box<dyn Error>>;

/// One block of `ulimit -f`: 512 bytes in `dash`, and in `bash` when it runs as `sh`. Every public output below
/// is larger than 1024 bytes, so the limit is reached whichever unit the shell uses.
const ONE_BLOCK: &str = "1";

/// A scratch directory that is removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Result<Self, Box<dyn Error>> {
        let dir =
            std::env::temp_dir().join(format!("nokitty-cleanup-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        Ok(Scratch(dir))
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn point_at_openssl(cmd: &mut Command) {
    if let Ok(dir) = std::env::var("OPENSSL_DIR") {
        let old = std::env::var("LD_LIBRARY_PATH").unwrap_or_default();
        cmd.env("LD_LIBRARY_PATH", format!("{dir}/lib:{old}"));
    }
}

/// Run the CLI without any limit.
fn nokitty(args: &[&str]) -> Result<Output, Box<dyn Error>> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_nokitty"));
    cmd.args(args);
    point_at_openssl(&mut cmd);
    Ok(cmd.output()?)
}

/// Run the CLI so that it cannot grow a file beyond `blocks` blocks of `ulimit -f`.
fn nokitty_limited(blocks: &str, args: &[&str]) -> Result<Output, Box<dyn Error>> {
    // 125 tells "the limit could not be set" apart from every status that the CLI itself produces.
    let script = r#"ulimit -f "$1" || exit 125; trap '' XFSZ; shift; exec "$@""#;
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", script, "sh", blocks, env!("CARGO_BIN_EXE_nokitty")]);
    cmd.args(args);
    point_at_openssl(&mut cmd);
    // Under `cargo llvm-cov` the instrumented binary writes a coverage profile when it exits. It inherits the size
    // limit, so the profile is cut at one block and is corrupt, and `llvm-profdata merge` then fails for the whole
    // run ("no profile can be merged", finding F-028). The profile of a run that exists to fail is not wanted.
    // Outside instrumented builds the variable has no effect.
    cmd.env("LLVM_PROFILE_FILE", "/dev/null");
    Ok(cmd.output()?)
}

fn exists(path: &str) -> bool {
    std::fs::symlink_metadata(Path::new(path)).is_ok()
}

fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// The limit was reached (`EFBIG` is `ErrorKind::FileTooLarge`: "file too large"), the partial file was removed,
/// and the command failed with the exit status that an unwritable output has.
fn assert_refused_by_the_limit(out: &Output, output_path: &str) {
    let stderr = stderr_of(out);
    assert_eq!(
        out.status.code(),
        Some(i32::from(ErrorKind::MalformedEncoding.exit_code())),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("cannot write"), "stderr: {stderr}");
    assert!(
        stderr.contains("file too large"),
        "the failure must be the real EFBIG; stderr: {stderr}"
    );
    assert!(
        stderr.contains("the partial file was removed"),
        "stderr: {stderr}"
    );
    assert!(
        !exists(output_path),
        "a partial output remains at {output_path}"
    );
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn a_public_key_that_cannot_be_written_leaves_neither_key_file() -> TestResult {
    for family in ["sign", "kem"] {
        let alg = if family == "sign" {
            "ml-dsa-65"
        } else {
            "ml-kem-768"
        };
        let dir = Scratch::new(&format!("keygen-{family}"))?;
        let (public, secret) = (dir.path("pub.pem"), dir.path("key.pem"));
        let args = [
            family,
            "keygen",
            "--alg",
            alg,
            "--out-key",
            &secret,
            "--out-pub",
            &public,
        ];

        // Control: the same command, no limit.
        let ok = nokitty(&args)?;
        assert_eq!(ok.status.code(), Some(0), "{family}: {}", stderr_of(&ok));
        assert!(exists(&public) && exists(&secret), "{family}: control");
        std::fs::remove_file(&public)?;
        std::fs::remove_file(&secret)?;

        let out = nokitty_limited(ONE_BLOCK, &args)?;
        assert_refused_by_the_limit(&out, &public);
        assert!(
            !exists(&secret),
            "{family}: the secret key must not be written when the public key could not be"
        );
    }
    Ok(())
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn a_signature_that_cannot_be_written_is_not_left_behind() -> TestResult {
    let dir = Scratch::new("signature")?;
    let (key, public) = (dir.path("key.pem"), dir.path("pub.pem"));
    let (message, signature) = (dir.path("message"), dir.path("message.sig"));
    std::fs::write(&message, b"message")?;
    let made = nokitty(&[
        "sign",
        "keygen",
        "--alg",
        "ml-dsa-65",
        "--out-key",
        &key,
        "--out-pub",
        &public,
    ])?;
    assert_eq!(made.status.code(), Some(0), "{}", stderr_of(&made));

    let args = [
        "sign",
        "create",
        "--key",
        &key,
        "--context",
        "cleanup-test",
        "--in",
        &message,
        "--out",
        &signature,
    ];

    let out = nokitty_limited(ONE_BLOCK, &args)?;
    assert_refused_by_the_limit(&out, &signature);

    // Control: without the limit the same command succeeds, which also shows that the path is free again.
    let ok = nokitty(&args)?;
    assert_eq!(ok.status.code(), Some(0), "{}", stderr_of(&ok));
    assert!(exists(&signature));
    Ok(())
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn a_ciphertext_that_cannot_be_written_means_no_shared_secret_file() -> TestResult {
    let dir = Scratch::new("ciphertext")?;
    let (key, public) = (dir.path("key.pem"), dir.path("pub.pem"));
    let (ciphertext, shared) = (dir.path("ct"), dir.path("shared"));
    let made = nokitty(&[
        "kem",
        "keygen",
        "--alg",
        "ml-kem-768",
        "--out-key",
        &key,
        "--out-pub",
        &public,
    ])?;
    assert_eq!(made.status.code(), Some(0), "{}", stderr_of(&made));

    let args = [
        "kem",
        "encapsulate",
        "--pub",
        &public,
        "--out-ct",
        &ciphertext,
        "--out-secret",
        &shared,
    ];

    let out = nokitty_limited(ONE_BLOCK, &args)?;
    assert_refused_by_the_limit(&out, &ciphertext);
    assert!(
        !exists(&shared),
        "the shared secret must not be written when the ciphertext could not be"
    );

    // Control.
    let ok = nokitty(&args)?;
    assert_eq!(ok.status.code(), Some(0), "{}", stderr_of(&ok));
    assert!(exists(&ciphertext) && exists(&shared));
    Ok(())
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn a_secret_key_that_cannot_be_created_removes_the_public_key() -> TestResult {
    let dir = Scratch::new("secret-missing-dir")?;
    let public = dir.path("pub.pem");
    // The directory of the secret key file does not exist, so creating it fails after the public key was written.
    let secret = dir.path("no-such-directory/key.pem");
    let out = nokitty(&[
        "sign",
        "keygen",
        "--alg",
        "ml-dsa-65",
        "--out-key",
        &secret,
        "--out-pub",
        &public,
    ])?;
    let stderr = stderr_of(&out);
    assert!(
        matches!(out.status.code(), Some(code) if code != 0 && code != 2),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("was removed"), "stderr: {stderr}");
    assert!(
        !exists(&public),
        "the public key must not be left without its secret key"
    );
    assert!(!exists(&secret));
    Ok(())
}
