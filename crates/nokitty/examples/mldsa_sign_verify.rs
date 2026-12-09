//! Generate an ML-DSA-65 key, save the private key to a file and load it back, then sign and verify.
//!
//! Needs OpenSSL 3.5 or later at runtime:
//! `OPENSSL_DIR=<prefix> LD_LIBRARY_PATH=<prefix>/lib cargo run -p nokitty --example mldsa_sign_verify`
//!
//! Experimental development software; see `docs/security/SECURITY_CLAIMS.md`.
// Examples print what they do; that is their purpose.
#![allow(clippy::print_stdout)]

use nokitty::{
    Algorithm, Context, Error, SignatureContext, keyfile, openssl_provider, policy::Builtin,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // One policy and one provider, fixed for the life of the context.
    let ctx = Context::builder()
        .policy(Builtin::Default)
        .provider(openssl_provider()?)
        .build()?;
    let sig = ctx.signature();

    // Generate, then save the private key as seed-only PKCS#8 PEM. The file is created with mode 0600 and
    // O_EXCL, so an existing file is never overwritten.
    let pair = sig.generate(Algorithm::MlDsa65)?;
    let dir = std::env::temp_dir().join(format!("nokitty-example-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("mldsa65.key.pem");
    let pem = sig.export_private_key_pem(&pair.signing)?;
    keyfile::create_private_key_file(&path, pem.expose_secret())?;
    let public_pem = sig.export_verifying_key_pem(&pair.verifying)?;

    // Load it back. The reader refuses files readable by group or others.
    let loaded = keyfile::read_private_key_file(&path, 64 * 1024)?;
    let signing = sig.import_signing_key_pem(loaded.expose_secret())?;
    let verifying = sig.import_verifying_key_pem(public_pem.as_bytes())?;

    // Every signature carries an application context string (FIPS 204 §5.2).
    let context = SignatureContext::new(b"nokitty example v1")?;
    let message = b"pot pie recipe, version 3";
    let signature = sig.sign(&signing, message, &context)?;
    sig.verify(
        Algorithm::MlDsa65,
        &verifying,
        message,
        &context,
        &signature,
    )?;
    println!("ML-DSA-65 signature of {} bytes verified", signature.len());

    // A changed message fails with InvalidSignature, never with success.
    let err = failure(sig.verify(
        Algorithm::MlDsa65,
        &verifying,
        b"tampered",
        &context,
        &signature,
    ))?;
    println!(
        "tampered message: {:?} (exit code {})",
        err.kind(),
        err.kind().exit_code()
    );

    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

/// The error that `r` returned, or a failure of the example if the call unexpectedly succeeded.
fn failure<T>(r: Result<T, Error>) -> Result<Error, Box<dyn std::error::Error>> {
    r.err()
        .ok_or_else(|| "the call was expected to fail".into())
}
