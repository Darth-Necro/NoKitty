//! `nokitty`: the public facade (`specifications/PUBLIC_API.md`).
//!
//! Every operation follows the enforcement path of `PUBLIC_API.md` §3, in this order: the algorithm comes from
//! the typed key or an explicit argument (never from data), exact lengths are checked, the policy is evaluated
//! to a [`Grant`](nokitty_core::policy::Grant), AEAD seal reserves one unit of the key's invocation budget, one
//! call is made to the single provider bound by the policy, and the error is normalized conservatively
//! (`ERROR_CONTRACT.md` §4). There is no provider search at call time, no retry and no fallback
//! (`nk_inv_003`).
//!
//! The facade contains no cryptography. Provider crates are not re-exported.
//!
//! Experimental development software: no production-readiness, FIPS or independent-review claim is made
//! (`docs/security/SECURITY_CLAIMS.md`).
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
