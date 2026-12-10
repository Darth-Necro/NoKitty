//! A custom policy that removes signing with ML-DSA-65, and the error a denied operation returns.
//!
//! Needs OpenSSL 3.5 or later at runtime:
//! `OPENSSL_DIR=<prefix> LD_LIBRARY_PATH=<prefix>/lib cargo run -p nokitty --example custom_policy_deny`
//!
//! Experimental development software; see `docs/security/SECURITY_CLAIMS.md`.
// Examples print what they do; that is their purpose.
#![allow(clippy::print_stdout)]

use nokitty::policy::{Builtin, Effect, Policy, Rule};
use nokitty::{
    Algorithm, Context, Error, ErrorKind, Operation, SignatureContext, openssl_provider,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Start from the built-in default document. A rule names one algorithm and its operations; an
    // algorithm and operation may appear in only one rule, so the Allow rule is narrowed and Sign gets
    // an explicit Deny.
    let mut doc = Builtin::Default.policy().document().clone();
    doc.id = "example-no-mldsa65-signing".into();
    for rule in &mut doc.rules {
        if rule.algorithm == Algorithm::MlDsa65 {
            rule.operations.retain(|op| *op != Operation::Sign);
        }
    }
    doc.rules.push(Rule {
        effect: Effect::Deny,
        algorithm: Algorithm::MlDsa65,
        operations: vec![Operation::Sign],
    });
    // Validation runs here: conflicting, empty or inapplicable rules are refused.
    let policy = Policy::new(doc).map_err(|e| format!("example policy did not validate: {e:?}"))?;

    let ctx = Context::builder()
        .policy(policy)
        .provider(openssl_provider()?)
        .build()?;
    let sig = ctx.signature();

    // Key generation is still allowed.
    let pair = sig.generate(Algorithm::MlDsa65)?;
    let context = SignatureContext::new(b"example")?;

    // Signing is denied before any provider call.
    let err = failure(sig.sign(&pair.signing, b"message", &context))?;
    assert_eq!(err.kind(), ErrorKind::PolicyDenied);
    println!(
        "sign: {:?}, CLI exit code {}: {}",
        err.kind(),
        err.kind().exit_code(),
        err.kind().description()
    );

    // ML-DSA-87 is untouched by the change.
    let pair87 = sig.generate(Algorithm::MlDsa87)?;
    let s = sig.sign(&pair87.signing, b"message", &context)?;
    sig.verify(
        Algorithm::MlDsa87,
        &pair87.verifying,
        b"message",
        &context,
        &s,
    )?;
    println!("ML-DSA-87 sign and verify still allowed");
    Ok(())
}

/// The error that `r` returned, or a failure of the example if the call unexpectedly succeeded.
fn failure<T>(r: Result<T, Error>) -> Result<Error, Box<dyn std::error::Error>> {
    r.err()
        .ok_or_else(|| "the call was expected to fail".into())
}
