//! `nokitty`: the public facade (`specifications/PUBLIC_API.md`).
//!
//! Experimental development software: no production-readiness, FIPS or independent-review claim is made
//! (`docs/security/SECURITY_CLAIMS.md`). The facade contains no cryptography; every primitive runs in a
//! provider (OpenSSL 3.5 or later by default). Provider crates are not re-exported.
//!
//! # Guide
//!
//! ## The `Context`
//!
//! A [`Context`] holds one validated [`Policy`] and the providers you loaded. Both are fixed when
//! [`ContextBuilder::build`] succeeds. The provider that executes operations is the first provider in
//! the policy's provider list that you loaded (the *bound* provider). Nothing is chosen per call: there
//! is no provider search, no retry and no fallback (`nk_inv_003`).
//!
//! ```no_run
//! use nokitty::{Algorithm, Context, SignatureContext, openssl_provider, policy::Builtin};
//! # fn main() -> Result<(), nokitty::Error> {
//! let ctx = Context::builder()
//!     .policy(Builtin::Default) // or Builtin::Strict, or a custom Policy
//!     .provider(openssl_provider()?)
//!     .build()?;
//!
//! let sig = ctx.signature();
//! let pair = sig.generate(Algorithm::MlDsa65)?;
//! let context = SignatureContext::new(b"my-protocol v1")?;
//! let s = sig.sign(&pair.signing, b"message", &context)?;
//! sig.verify(Algorithm::MlDsa65, &pair.verifying, b"message", &context, &s)?;
//! # Ok(())
//! # }
//! ```
//!
//! Operations are grouped by family: [`Context::signature`], [`Context::kem`], [`Context::aead`],
//! [`Context::kdf`] and [`Context::digest`]. A `Context` is `Send + Sync` and can be shared across
//! threads behind an `Arc`.
//!
//! ## The policy grant model
//!
//! Every operation follows the enforcement path of `PUBLIC_API.md` §3, in this order:
//!
//! 1. The algorithm comes from the typed key or an explicit argument, never from the data.
//! 2. Exact lengths are checked.
//! 3. The policy evaluates the request (algorithm, operation, bound provider, key state and origin,
//!    time) to a [`Grant`](nokitty_core::policy::Grant) or a denial. A rule names one algorithm and its
//!    operations; anything no rule allows is denied, and `Deny` overrides `Allow`.
//! 4. AEAD seal reserves one unit of the key's invocation budget.
//! 5. Exactly one call is made to the bound provider, with the grant. The provider checks the grant
//!    again (`nokitty_core::provider::check_grant`).
//! 6. Any error is normalized conservatively (`ERROR_CONTRACT.md` §4).
//!
//! A denied operation returns [`ErrorKind::PolicyDenied`] (or [`ErrorKind::PolicyExpired`] after the
//! policy's `not_after`), and the provider is never reached. A provider's capability is not
//! authorization: [`Context::capabilities`] lists what the provider passed self-tests for, not what the
//! policy allows. The built-in profiles are [`policy::Builtin::Default`] and
//! [`policy::Builtin::Strict`]. A custom policy is a [`policy::PolicyDocument`] validated by
//! [`Policy::new`]; `examples/custom_policy_deny.rs` removes one operation and shows the resulting
//! error.
//!
//! ## Error handling
//!
//! Every fallible call returns [`Error`]. Match on [`Error::kind`], an [`ErrorKind`]: it is stable and
//! `#[non_exhaustive]`, so include a wildcard arm. The message carries no secret data. Each kind has a
//! stable CLI exit code ([`ErrorKind::exit_code`]) and a description (`ERROR_CONTRACT.md`). Some rules
//! that matter in practice:
//!
//! - Verification never reports success on a provider failure: every failure is
//!   [`ErrorKind::InvalidSignature`] (NK-INV-006).
//! - AEAD open returns [`ErrorKind::AuthenticationFailed`] and no plaintext when the tag, nonce, AAD or
//!   ciphertext was changed.
//! - Lengths are checked before the provider is called ([`ErrorKind::InvalidInputLength`],
//!   [`ErrorKind::ResourceLimitExceeded`]).
//!
//! ```no_run
//! use nokitty::{Context, ErrorKind, openssl_provider, policy::Builtin};
//! # fn main() -> Result<(), nokitty::Error> {
//! # let ctx = Context::builder().policy(Builtin::Default).provider(openssl_provider()?).build()?;
//! let aead = ctx.aead();
//! let key = aead.generate_key()?;
//! let mut sealed = aead.seal(&key, b"header", b"plaintext")?;
//! sealed.tag[0] ^= 1;
//! match aead.open(&key, &sealed, b"header") {
//!     Ok(_) => unreachable!("a changed tag never authenticates"),
//!     Err(e) if e.kind() == ErrorKind::AuthenticationFailed => { /* reject the message */ }
//!     Err(e) => return Err(e),
//! }
//! # Ok(())
//! # }
//! ```
//!
//! ## Examples
//!
//! `crates/nokitty/examples/` contains complete programs. The native CI jobs run them through
//! `scripts/ci-provider-openssl.sh`:
//! `mldsa_sign_verify` (generate, save and load an ML-DSA key, sign, verify), `mlkem_roundtrip`,
//! `aes_gcm_seal_open` and `custom_policy_deny`. Run one with
//! `cargo run -p nokitty --example mlkem_roundtrip` (OpenSSL 3.5 or later must be found at runtime).
#![forbid(unsafe_code)]
#![allow(clippy::missing_errors_doc, clippy::must_use_candidate)]

mod context;
mod keys;
mod ops;
#[cfg(test)]
mod tests;

pub use context::{Context, ContextBuilder, ProviderReport};
pub use keys::{
    AeadKey, DecapsulationKey, EncapsulationKey, KemKeyPair, KemSharedSecret, SignatureKeyPair,
    SigningKey, VerifyingKey,
};
pub use nokitty_core::errors::{Error, ErrorKind};
pub use nokitty_core::ids::{Algorithm, Operation};
pub use nokitty_core::kdf_info::InfoFields;
pub use nokitty_core::key_lifecycle::KeyState;
pub use nokitty_core::policy::Policy;
pub use nokitty_core::provider::{
    Aes256Key, Provider, Sealed, Secret, SecretVec, SharedSecret, SignatureContext,
};
pub use nokitty_core::{keyfile, registry};
pub use ops::{Aead, Digest, Hasher, Kdf, Kem, MAX_SIGNATURE_MESSAGE, MAX_XOF_OUTPUT, Signatures};

/// Built-in policy profiles (`POLICY_ENGINE.md` §8).
pub mod policy {
    pub use nokitty_core::policy::{
        Effect, Mode, OPENSSL, OPENSSL_ACCEPTED, Policy, PolicyDefaults, PolicyDocument,
        ProviderClass, ProviderRequirement, Rule, VersionRange,
    };

    /// A built-in operational profile.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Builtin {
        /// `nokitty-default` v1.
        Default,
        /// `nokitty-strict` v1.
        Strict,
    }

    impl Builtin {
        /// Instantiate the profile.
        #[must_use]
        pub fn policy(self) -> Policy {
            match self {
                Builtin::Default => nokitty_core::policy::default_operational(),
                Builtin::Strict => nokitty_core::policy::strict_operational(),
            }
        }

        /// Parse a profile name (`default` or `strict`), exactly.
        #[must_use]
        ///
        /// # Examples
        ///
        /// ```
        /// use nokitty::policy::Builtin;
        /// assert_eq!(Builtin::from_name("strict"), Some(Builtin::Strict));
        /// assert_eq!(Builtin::from_name("Strict"), None);
        /// let p = Builtin::Default.policy();
        /// assert_eq!(p.document().id, "nokitty-default");
        /// ```
        pub fn from_name(s: &str) -> Option<Builtin> {
            match s {
                "default" => Some(Builtin::Default),
                "strict" => Some(Builtin::Strict),
                _ => None,
            }
        }
    }
}

/// Decoded key encodings and PEM armor (strict; `KEY_FORMATS.md`). Re-exported for callers that need raw access
/// at the interoperability edge.
pub mod formats {
    pub use nokitty_core::key_formats::{
        SeedPrivateKey, SubjectPublicKey, decode_pkcs8_seed, decode_spki, encode_pkcs8_seed,
        encode_spki,
    };
    pub use nokitty_core::pem;
}

/// Bind the OpenSSL operational provider (feature `openssl`, on by default).
///
/// # Errors
///
/// Among others: `ProviderVersionRejected` when the OpenSSL found at runtime is outside the accepted
/// versions, and `ProviderInitialization` when its library context cannot be created or no capability
/// passes the provider's self-tests.
///
/// # Examples
///
/// ```no_run
/// let provider = nokitty::openssl_provider()?;
/// println!("{}", provider.identity().implementation);
/// # Ok::<(), nokitty::Error>(())
/// ```
#[cfg(feature = "openssl")]
pub fn openssl_provider() -> Result<std::sync::Arc<dyn Provider>, Error> {
    let p: std::sync::Arc<dyn Provider> = nokitty_openssl::OpenSslProvider::initialize()?;
    Ok(p)
}

/// Bind the liboqs RESEARCH provider (feature `research-oqs`, never default). A context built with the
/// operational policy refuses it (research provider class, NK-INV-004); use a research-mode policy.
#[cfg(feature = "research-oqs")]
pub fn research_oqs_provider() -> Result<std::sync::Arc<dyn Provider>, Error> {
    let p: std::sync::Arc<dyn Provider> = nokitty_oqs::OqsProvider::initialize()?;
    Ok(p)
}
