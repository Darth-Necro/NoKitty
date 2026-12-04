//! The CLI exit-status contract (`PUBLIC_API.md` §6, `ERROR_CONTRACT.md`) driven through the real binary and
//! the real OpenSSL provider. Each case names the error class it provokes and the status it must produce.
//! Needs an accepted OpenSSL at runtime (`LD_LIBRARY_PATH`), so the test is `#[ignore]`d.

#![allow(clippy::too_many_lines)]

use std::error::Error;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

type TestResult = Result<(), Box<dyn Error>>;

fn nokitty(args: &[&str]) -> Result<Output, Box<dyn Error>> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_nokitty"));
    cmd.args(args);
    if let Ok(dir) = std::env::var("OPENSSL_DIR") {
        let old = std::env::var("LD_LIBRARY_PATH").unwrap_or_default();
        cmd.env("LD_LIBRARY_PATH", format!("{dir}/lib:{old}"));
    }
    Ok(cmd.output()?)
}

fn tmp() -> Result<PathBuf, Box<dyn Error>> {
    let d = std::env::temp_dir().join(format!("nokitty-exit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d)?;
    Ok(d)
}

fn p(d: &Path, name: &str) -> String {
    d.join(name).to_string_lossy().into_owned()
}

fn expect(args: &[&str], want: i32, why: &str) -> Result<Output, Box<dyn Error>> {
    let o = nokitty(args)?;
    let got = o.status.code().unwrap_or(-1);
    if got != want {
        return Err(format!(
            "{why}: expected exit {want}, got {got}; stderr: {}",
            String::from_utf8_lossy(&o.stderr)
        )
        .into());
    }
    Ok(o)
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn every_documented_exit_status_that_the_cli_can_produce() -> TestResult {
    let d = tmp()?;
    let (k, pk) = (p(&d, "k.pem"), p(&d, "p.pem"));
    let (kk, kp) = (p(&d, "kk.pem"), p(&d, "kp.pem"));
    let (msg, sig) = (p(&d, "m"), p(&d, "s"));
    std::fs::write(&msg, b"m")?;

    // 0: success.
    expect(
        &[
            "sign",
            "keygen",
            "--alg",
            "ml-dsa-65",
            "--out-key",
            &k,
            "--out-pub",
            &pk,
        ],
        0,
        "keygen",
    )?;
    expect(
        &[
            "kem",
            "keygen",
            "--alg",
            "ml-kem-768",
            "--out-key",
            &kk,
            "--out-pub",
            &kp,
        ],
        0,
        "kem keygen",
    )?;
    assert_eq!(std::fs::metadata(&k)?.permissions().mode() & 0o777, 0o600);
    expect(
        &[
            "sign",
            "create",
            "--key",
            &k,
            "--context",
            "c",
            "--in",
            &msg,
            "--out",
            &sig,
        ],
        0,
        "sign",
    )?;
    expect(
        &[
            "sign",
            "verify",
            "--alg",
            "ml-dsa-65",
            "--pub",
            &pk,
            "--context",
            "c",
            "--in",
            &msg,
            "--sig",
            &sig,
        ],
        0,
        "verify",
    )?;

    // 2: usage (missing required argument, unknown flag).
    expect(&["sign", "create", "--key", &k], 2, "missing argument")?;
    expect(
        &["hash", "--alg", "sha-256", "--bogus", "x"],
        2,
        "unknown flag",
    )?;

    // 3: invalid signature (another context).
    expect(
        &[
            "sign",
            "verify",
            "--alg",
            "ml-dsa-65",
            "--pub",
            &pk,
            "--context",
            "other",
            "--in",
            &msg,
            "--sig",
            &sig,
        ],
        3,
        "wrong context",
    )?;

    // 5: policy denies a registered algorithm outside the default profile, and an algorithm/key mismatch.
    expect(
        &[
            "sign",
            "keygen",
            "--alg",
            "ml-dsa-44",
            "--out-key",
            &p(&d, "x"),
            "--out-pub",
            &p(&d, "y"),
        ],
        5,
        "ml-dsa-44 not in default policy",
    )?;
    // NK-INV-009: the verifier's expected algorithm differs from the key's (KeyUsageViolation).
    expect(
        &[
            "sign",
            "verify",
            "--alg",
            "ml-dsa-87",
            "--pub",
            &pk,
            "--context",
            "c",
            "--in",
            &msg,
            "--sig",
            &sig,
        ],
        5,
        "expected algorithm differs from the key",
    )?;

    // 6: unknown algorithm identifier.
    expect(&["hash", "--alg", "md5", &msg], 6, "unknown algorithm")?;

    // 7: invalid key / input: private key readable by group, wrong-length ciphertext, existing output file,
    // malformed PEM.
    let loose = p(&d, "loose.pem");
    std::fs::copy(&k, &loose)?;
    std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o640))?;
    let o = expect(
        &[
            "sign",
            "create",
            "--key",
            &loose,
            "--context",
            "c",
            "--in",
            &msg,
            "--out",
            &p(&d, "s2"),
        ],
        7,
        "0640 key",
    )?;
    assert!(String::from_utf8_lossy(&o.stderr).contains("permissions too open"));
    let short_ct = p(&d, "ct");
    std::fs::write(&short_ct, [0u8; 1087])?;
    expect(
        &[
            "kem",
            "decapsulate",
            "--key",
            &kk,
            "--in-ct",
            &short_ct,
            "--out-secret",
            &p(&d, "ss"),
        ],
        7,
        "short ciphertext",
    )?;
    assert!(
        !Path::new(&p(&d, "ss")).exists(),
        "no secret file on failure"
    );
    expect(
        &[
            "sign",
            "create",
            "--key",
            &k,
            "--context",
            "c",
            "--in",
            &msg,
            "--out",
            &sig,
        ],
        7,
        "existing output",
    )?;
    let bad_pem = p(&d, "bad.pem");
    std::fs::write(
        &bad_pem,
        b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\r\n",
    )?;
    expect(
        &[
            "kem",
            "encapsulate",
            "--pub",
            &bad_pem,
            "--out-ct",
            &p(&d, "c2"),
            "--out-secret",
            &p(&d, "s3"),
        ],
        7,
        "malformed PEM",
    )?;

    // 8: resource limit (message above the 64 MiB signing limit; sparse file).
    let big = p(&d, "big");
    std::fs::File::create(&big)?.set_len(64 * 1024 * 1024 + 1)?;
    expect(
        &[
            "sign",
            "create",
            "--key",
            &k,
            "--context",
            "c",
            "--in",
            &big,
            "--out",
            &p(&d, "s4"),
        ],
        8,
        "oversized message",
    )?;

    // The shared secret never reaches standard output.
    let (ct, ss) = (p(&d, "ct2"), p(&d, "ss2"));
    let o = expect(
        &[
            "kem",
            "encapsulate",
            "--pub",
            &kp,
            "--out-ct",
            &ct,
            "--out-secret",
            &ss,
        ],
        0,
        "encapsulate",
    )?;
    let secret = std::fs::read(&ss)?;
    assert_eq!(secret.len(), 32);
    assert_eq!(std::fs::metadata(&ss)?.permissions().mode() & 0o777, 0o600);
    let hex = secret.iter().fold(String::new(), |mut h, b| {
        use std::fmt::Write as _;
        let _ = write!(h, "{b:02x}");
        h
    });
    let all = [o.stdout.as_slice(), o.stderr.as_slice()].concat();
    assert!(
        !all.windows(32).any(|w| w == secret.as_slice()),
        "raw secret on a standard stream"
    );
    assert!(
        !String::from_utf8_lossy(&all).contains(&hex),
        "hex secret on a standard stream"
    );

    let _ = std::fs::remove_dir_all(&d);
    Ok(())
}

/// NKV1 records from the facade's authoritative digest vectors (FIPS 180-4 / FIPS 202 examples; provenance in
/// `crates/nokitty/tests/vectors/digests.provenance.toml`).
fn digest_vectors() -> Vec<(String, Vec<u8>, String)> {
    include_str!("../../nokitty/tests/vectors/digests.txt")
        .split("\n\n")
        .filter_map(|block| {
            let get = |k: &str| {
                block.lines().find_map(|l| {
                    let (a, b) = l.split_once('=')?;
                    (a.trim() == k).then(|| b.trim().to_owned())
                })
            };
            let msg = get("msg")?;
            let bytes = (0..msg.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&msg[i..i + 2], 16))
                .collect::<Result<Vec<u8>, _>>()
                .ok()?;
            Some((get("alg")?, bytes, get("out")?))
        })
        .collect()
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn hash_command_reproduces_the_authoritative_digests_from_a_file_and_stdin() -> TestResult {
    let d = std::env::temp_dir().join(format!("nokitty-hash-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d)?;
    let vectors = digest_vectors();
    let mut fixed = 0;
    for (alg, msg, want) in &vectors {
        // SHAKE is outside the default policy and the CLI has no output-length flag: exit 5, never a digest.
        let file = p(&d, alg);
        std::fs::write(&file, msg)?;
        let o = nokitty(&["hash", "--alg", alg, &file])?;
        if alg.starts_with("shake") {
            assert_eq!(
                o.status.code(),
                Some(5),
                "{alg} must be refused by the default policy"
            );
            assert!(o.stdout.is_empty());
            continue;
        }
        assert_eq!(
            o.status.code(),
            Some(0),
            "{alg}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        assert_eq!(
            String::from_utf8(o.stdout)?,
            format!("{want}  {file}\n"),
            "{alg}"
        );
        // Same digest from standard input.
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_nokitty"));
        cmd.args(["hash", "--alg", alg]);
        if let Ok(dir) = std::env::var("OPENSSL_DIR") {
            let old = std::env::var("LD_LIBRARY_PATH").unwrap_or_default();
            cmd.env("LD_LIBRARY_PATH", format!("{dir}/lib:{old}"));
        }
        let mut child = cmd
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()?;
        {
            use std::io::Write as _;
            let mut stdin = child.stdin.take().ok_or("no stdin")?;
            stdin.write_all(msg)?;
        }
        let o = child.wait_with_output()?;
        assert_eq!(
            String::from_utf8(o.stdout)?,
            format!("{want}  -\n"),
            "{alg} stdin"
        );
        fixed += 1;
    }
    assert_eq!(fixed, 5, "SHA-256/384/512 and SHA3-256/512 all exercised");
    let _ = std::fs::remove_dir_all(&d);
    Ok(())
}

#[test]
#[ignore = "needs a supported OpenSSL at runtime"]
fn policy_show_prints_the_named_defaults() -> TestResult {
    for (args, kem, sig) in [
        (&["policy", "show"][..], "ml-kem-768", "ml-dsa-65"),
        (
            &["policy", "show", "--profile", "strict"][..],
            "ml-kem-1024",
            "ml-dsa-87",
        ),
    ] {
        let out = expect(args, 0, "policy show")?;
        let text = String::from_utf8(out.stdout)?;
        assert!(text.contains(&format!("default kem: {kem}\n")), "{text}");
        assert!(
            text.contains(&format!("default signature: {sig}\n")),
            "{text}"
        );
    }
    Ok(())
}
