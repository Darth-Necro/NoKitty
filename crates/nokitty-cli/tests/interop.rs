//! Interoperability of the compiled `nokitty` binary with the `openssl` command line (`RELEASE_V0_1.md` S14a,
//! `OPUS_TO_SONNET_CONTRACT.md` §15). The tests need an OpenSSL >= 3.5 at runtime and its command-line tool, so
//! they are `#[ignore]`d; `scripts/provider-verify.sh` runs them with `OPENSSL_DIR` set.
//!
//! Directions covered for each algorithm: `openssl pkey -pubout` reproduces our SPKI; `openssl` verifies our
//! signatures and decapsulates our ciphertexts; we verify `openssl` signatures, import `openssl` seed-only
//! PKCS#8 keys and decapsulate `openssl` ciphertexts. A wrong signature context fails on both sides.

#![allow(clippy::too_many_lines)]

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

type TestResult = Result<(), Box<dyn Error>>;

const NOKITTY: &str = env!("CARGO_BIN_EXE_nokitty");

fn openssl_bin() -> Result<PathBuf, Box<dyn Error>> {
    let dir = std::env::var("OPENSSL_DIR")
        .map_err(|_| "OPENSSL_DIR must point at an OpenSSL >= 3.5 prefix")?;
    Ok(Path::new(&dir).join("bin").join("openssl"))
}

fn run(bin: &Path, args: &[&str]) -> Result<Output, Box<dyn Error>> {
    let mut cmd = Command::new(bin);
    cmd.args(args);
    if let Ok(dir) = std::env::var("OPENSSL_DIR") {
        let old = std::env::var("LD_LIBRARY_PATH").unwrap_or_default();
        cmd.env("LD_LIBRARY_PATH", format!("{dir}/lib:{old}"));
    }
    Ok(cmd.output()?)
}

fn nokitty(args: &[&str]) -> Result<Output, Box<dyn Error>> {
    run(Path::new(NOKITTY), args)
}

fn ssl(args: &[&str]) -> Result<Output, Box<dyn Error>> {
    run(&openssl_bin()?, args)
}

fn ok(o: &Output, what: &str) -> TestResult {
    if o.status.success() {
        Ok(())
    } else {
        Err(format!("{what} failed: {}", String::from_utf8_lossy(&o.stderr)).into())
    }
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

fn tmp(label: &str) -> Result<PathBuf, Box<dyn Error>> {
    let d = std::env::temp_dir().join(format!("nokitty-interop-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d)?;
    Ok(d)
}

fn p(d: &Path, name: &str) -> String {
    d.join(name).to_string_lossy().into_owned()
}

fn signature_interop(alg: &str, ossl: &str) -> TestResult {
    let d = tmp(alg)?;
    let (key, publ, msg, sig) = (p(&d, "k.pem"), p(&d, "p.pem"), p(&d, "m"), p(&d, "s"));
    std::fs::write(&msg, b"interoperability message")?;
    ok(
        &nokitty(&[
            "sign",
            "keygen",
            "--alg",
            alg,
            "--out-key",
            &key,
            "--out-pub",
            &publ,
        ])?,
        "keygen",
    )?;
    // openssl reproduces our SPKI from our PKCS#8
    let o = ssl(&["pkey", "-in", &key, "-pubout"])?;
    ok(&o, "openssl pkey")?;
    assert_eq!(o.stdout, std::fs::read(&publ)?, "SPKI differs ({alg})");
    // our signature verifies under openssl, with the context, and not with another
    ok(
        &nokitty(&[
            "sign",
            "create",
            "--key",
            &key,
            "--context",
            "interop.v1",
            "--in",
            &msg,
            "--out",
            &sig,
        ])?,
        "sign",
    )?;
    let v = ssl(&[
        "pkeyutl",
        "-verify",
        "-pubin",
        "-inkey",
        &publ,
        "-rawin",
        "-in",
        &msg,
        "-sigfile",
        &sig,
        "-pkeyopt",
        "context-string:interop.v1",
    ])?;
    ok(&v, "openssl verify")?;
    let bad = ssl(&[
        "pkeyutl",
        "-verify",
        "-pubin",
        "-inkey",
        &publ,
        "-rawin",
        "-in",
        &msg,
        "-sigfile",
        &sig,
        "-pkeyopt",
        "context-string:other",
    ])?;
    assert!(
        !bad.status.success(),
        "openssl accepted a wrong context ({alg})"
    );
    // openssl-generated seed-only key: we import it, and verify openssl's signature
    let (okey, opub, osig, nsig) = (p(&d, "ok.pem"), p(&d, "op.pem"), p(&d, "os"), p(&d, "ns"));
    ok(
        &ssl(&[
            "genpkey",
            "-algorithm",
            ossl,
            "-provparam",
            "ml-dsa.output_formats=seed-only",
            "-out",
            &okey,
        ])?,
        "genpkey",
    )?;
    ok(
        &ssl(&["pkey", "-in", &okey, "-pubout", "-out", &opub])?,
        "pubout",
    )?;
    ok(
        &ssl(&[
            "pkeyutl",
            "-sign",
            "-inkey",
            &okey,
            "-rawin",
            "-in",
            &msg,
            "-out",
            &osig,
            "-pkeyopt",
            "context-string:interop.v1",
        ])?,
        "openssl sign",
    )?;
    ok(
        &nokitty(&[
            "sign",
            "verify",
            "--alg",
            alg,
            "--pub",
            &opub,
            "--context",
            "interop.v1",
            "--in",
            &msg,
            "--sig",
            &osig,
        ])?,
        "our verify of openssl signature",
    )?;
    let wrong = nokitty(&[
        "sign",
        "verify",
        "--alg",
        alg,
        "--pub",
        &opub,
        "--context",
        "other",
        "--in",
        &msg,
        "--sig",
        &osig,
    ])?;
    assert_eq!(code(&wrong), 3, "wrong context must exit 3 ({alg})");
    // we sign with the imported openssl key; openssl verifies
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&okey, std::fs::Permissions::from_mode(0o600))?;
    }
    ok(
        &nokitty(&[
            "sign",
            "create",
            "--key",
            &okey,
            "--context",
            "interop.v1",
            "--in",
            &msg,
            "--out",
            &nsig,
        ])?,
        "sign with imported key",
    )?;
    ok(
        &ssl(&[
            "pkeyutl",
            "-verify",
            "-pubin",
            "-inkey",
            &opub,
            "-rawin",
            "-in",
            &msg,
            "-sigfile",
            &nsig,
            "-pkeyopt",
            "context-string:interop.v1",
        ])?,
        "openssl verify of our signature",
    )?;
    std::fs::remove_dir_all(&d)?;
    Ok(())
}

fn kem_interop(alg: &str, ossl: &str) -> TestResult {
    let d = tmp(alg)?;
    let (key, publ, ct, s1, s2) = (
        p(&d, "k.pem"),
        p(&d, "p.pem"),
        p(&d, "ct"),
        p(&d, "s1"),
        p(&d, "s2"),
    );
    ok(
        &nokitty(&[
            "kem",
            "keygen",
            "--alg",
            alg,
            "--out-key",
            &key,
            "--out-pub",
            &publ,
        ])?,
        "keygen",
    )?;
    let o = ssl(&["pkey", "-in", &key, "-pubout"])?;
    ok(&o, "openssl pkey")?;
    assert_eq!(o.stdout, std::fs::read(&publ)?, "SPKI differs ({alg})");
    ok(
        &nokitty(&[
            "kem",
            "encapsulate",
            "--pub",
            &publ,
            "--out-ct",
            &ct,
            "--out-secret",
            &s1,
        ])?,
        "encapsulate",
    )?;
    ok(
        &nokitty(&[
            "kem",
            "decapsulate",
            "--key",
            &key,
            "--in-ct",
            &ct,
            "--out-secret",
            &s2,
        ])?,
        "decapsulate",
    )?;
    assert_eq!(
        std::fs::read(&s1)?,
        std::fs::read(&s2)?,
        "own round trip ({alg})"
    );
    // openssl decapsulates our ciphertext
    let s3 = p(&d, "s3");
    ok(
        &ssl(&[
            "pkeyutl", "-decap", "-inkey", &key, "-in", &ct, "-secret", &s3,
        ])?,
        "openssl decap",
    )?;
    assert_eq!(
        std::fs::read(&s1)?,
        std::fs::read(&s3)?,
        "openssl decapsulation differs ({alg})"
    );
    // openssl encapsulates to our key; we decapsulate
    let (ct4, s4, s5) = (p(&d, "ct4"), p(&d, "s4"), p(&d, "s5"));
    ok(
        &ssl(&[
            "pkeyutl", "-encap", "-pubin", "-inkey", &publ, "-out", &ct4, "-secret", &s4,
        ])?,
        "openssl encap",
    )?;
    ok(
        &nokitty(&[
            "kem",
            "decapsulate",
            "--key",
            &key,
            "--in-ct",
            &ct4,
            "--out-secret",
            &s5,
        ])?,
        "our decap of openssl ct",
    )?;
    assert_eq!(
        std::fs::read(&s4)?,
        std::fs::read(&s5)?,
        "our decapsulation differs ({alg})"
    );
    // seed-only openssl key imports
    let (okey, ct6, s6) = (p(&d, "ok.pem"), p(&d, "ct6"), p(&d, "s6"));
    ok(
        &ssl(&[
            "genpkey",
            "-algorithm",
            ossl,
            "-provparam",
            "ml-kem.output_formats=seed-only",
            "-out",
            &okey,
        ])?,
        "genpkey",
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&okey, std::fs::Permissions::from_mode(0o600))?;
    }
    let opub = ssl(&["pkey", "-in", &okey, "-pubout", "-out", &p(&d, "op.pem")])?;
    ok(&opub, "pubout")?;
    ok(
        &ssl(&[
            "pkeyutl",
            "-encap",
            "-pubin",
            "-inkey",
            &p(&d, "op.pem"),
            "-out",
            &ct6,
            "-secret",
            &p(&d, "s6o"),
        ])?,
        "openssl encap",
    )?;
    ok(
        &nokitty(&[
            "kem",
            "decapsulate",
            "--key",
            &okey,
            "--in-ct",
            &ct6,
            "--out-secret",
            &s6,
        ])?,
        "decap with imported key",
    )?;
    assert_eq!(
        std::fs::read(p(&d, "s6o"))?,
        std::fs::read(&s6)?,
        "imported-key decapsulation differs ({alg})"
    );
    std::fs::remove_dir_all(&d)?;
    Ok(())
}

#[test]
#[ignore = "requires OpenSSL >= 3.5 and its command-line tool (OPENSSL_DIR)"]
fn ml_dsa_65_interop() -> TestResult {
    signature_interop("ml-dsa-65", "ML-DSA-65")
}

#[test]
#[ignore = "requires OpenSSL >= 3.5 and its command-line tool (OPENSSL_DIR)"]
fn ml_dsa_87_interop() -> TestResult {
    signature_interop("ml-dsa-87", "ML-DSA-87")
}

#[test]
#[ignore = "requires OpenSSL >= 3.5 and its command-line tool (OPENSSL_DIR)"]
fn ml_kem_768_interop() -> TestResult {
    kem_interop("ml-kem-768", "ML-KEM-768")
}

#[test]
#[ignore = "requires OpenSSL >= 3.5 and its command-line tool (OPENSSL_DIR)"]
fn ml_kem_1024_interop() -> TestResult {
    kem_interop("ml-kem-1024", "ML-KEM-1024")
}
