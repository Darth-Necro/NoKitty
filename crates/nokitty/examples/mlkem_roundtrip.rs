//! ML-KEM-768: generate a key pair, encapsulate to the public key, decapsulate, and compare secrets.
//!
//! Needs OpenSSL 3.5 or later at runtime:
//! `OPENSSL_DIR=<prefix> LD_LIBRARY_PATH=<prefix>/lib cargo run -p nokitty --example mlkem_roundtrip`
//!
//! Experimental development software; see `docs/security/SECURITY_CLAIMS.md`.
// Examples print what they do; that is their purpose.
#![allow(clippy::print_stdout)]

use nokitty::{Algorithm, Context, Error, openssl_provider, policy::Builtin};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ctx = Context::builder()
        .policy(Builtin::Default)
        .provider(openssl_provider()?)
        .build()?;
    let kem = ctx.kem();

    // The receiver generates a key pair and publishes the encapsulation key as SPKI DER.
    let receiver = kem.generate(Algorithm::MlKem768)?;
    let published = kem.export_encapsulation_key(&receiver.encapsulation)?;

    // The sender imports it. The import checks the encoding and the FIPS 203 §7.2 modulus check.
    let ek = kem.import_encapsulation_key(&published)?;
    let (ciphertext, sender_secret) = kem.encapsulate(&ek)?;

    // The receiver recovers the same 32-byte shared secret.
    let receiver_secret = kem.decapsulate(&receiver.decapsulation, &ciphertext)?;
    assert_eq!(
        sender_secret.expose_secret(),
        receiver_secret.expose_secret()
    );
    println!(
        "ML-KEM-768: {}-byte ciphertext, shared secrets match",
        ciphertext.len()
    );

    // A ciphertext of the wrong length is refused before the provider is called.
    let err = failure(kem.decapsulate(&receiver.decapsulation, &ciphertext[1..]))?;
    println!("short ciphertext: {:?}", err.kind());
    Ok(())
}

/// The error that `r` returned, or a failure of the example if the call unexpectedly succeeded.
fn failure<T>(r: Result<T, Error>) -> Result<Error, Box<dyn std::error::Error>> {
    r.err()
        .ok_or_else(|| "the call was expected to fail".into())
}
