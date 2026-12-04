//! # `nokitty`: public facade
//!
//! The only supported entry point for applications (`PUBLIC_API.md` §1). It binds one validated policy
//! to the loaded providers and runs every operation through the normative enforcement path
//! (`PUBLIC_API.md` §3):
//!
//! 1. the algorithm comes from the typed key or from an explicit `expected` argument, never from data;
//! 2. lengths are checked against the standards' exact sizes and `RESOURCE_LIMITS.md`;
//! 3. the policy is evaluated and yields a [`Grant`](nokitty_core::policy::Grant);
//! 4. AEAD seal reserves one unit of the key's invocation budget;
//! 5. exactly one call is made to the provider bound to the algorithm, carrying the grant;
//! 6. errors are normalized conservatively (`ERROR_CONTRACT.md` §4).
//!
//! There is no provider search at call time, no retry on another provider and no fallback algorithm.
//! There are no string algorithm selectors, no nonce parameters and no "auto" selection.
//!
//! ```no_run
//! # fn main() -> Result<(), nokitty::Error> {
//! # let provider: std::sync::Arc<dyn nokitty::Provider> = unimplemented!();
//! use nokitty::{Algorithm, Context, SignatureContext, policy::Builtin};
//! let ctx = Context::builder().policy(Builtin::Default).provider(provider).build()?;
//! let kp = ctx.signature().generate(Algorithm::MlDsa65)?;
//! let c = SignatureContext::new(b"example.app.v1")?;
//! let sig = ctx.signature().sign(&kp.signing, b"msg", &c)?;
//! ctx.signature().verify(Algorithm::MlDsa65, &kp.verifying, b"msg", &c, &sig)?;
//! # Ok(()) }
//! ```
//!
//! Status: experimental. Not independently reviewed, not FIPS validated, no quantum-resistance claim.

#![forbid(unsafe_code)]

use nokitty_core::aead_limits::{self, InvocationBudget, LimitError};
use nokitty_core::ids::Family;
use nokitty_core::key_formats;
use nokitty_core::key_lifecycle::KeyState;
use nokitty_core::policy::{Decision, KeyContext, KeyOrigin, ProviderDescriptor, Request};
use nokitty_core::provider::{CONTRACT_VERSION, KeyHandle, KeyKind, ProviderIdentity};
use nokitty_core::sizes;
use std::fmt;
use std::sync::Arc;

pub use nokitty_core::errors::{Error, ErrorKind};
pub use nokitty_core::ids::{Algorithm, Operation};
pub use nokitty_core::kdf_info::InfoFields;
pub use nokitty_core::provider::{
    Aes256Key, Provider, Sealed, Secret, SecretVec, SharedSecret, SignatureContext,
};

/// Policy inspection and built-in profiles (`POLICY_ENGINE.md` §8).
pub mod policy {
    pub use nokitty_core::policy::{
        Effect, Mode, OPENSSL, OPENSSL_ACCEPTED, Policy, PolicyDocument, PolicyError,
        ProviderClass, ProviderId, ProviderRequirement, Rule, STRICT_ALGORITHMS, Version,
        VersionRange, default_operational, strict_operational,
    };

    /// Built-in policy profiles. v0.1 accepts no externally supplied policy files.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Builtin {
        /// `nokitty-default` v1.
        Default,
        /// `nokitty-strict` v1.
        Strict,
    }

    impl Builtin {
        /// The validated policy for this profile.
        #[must_use]
        pub fn policy(self) -> Policy {
            match self {
                Builtin::Default => default_operational(),
                Builtin::Strict => strict_operational(),
            }
        }
        /// Exact profile name (`default`, `strict`), for the CLI edge only.
        #[must_use]
        pub fn from_name(s: &str) -> Option<Builtin> {
            match s {
                "default" => Some(Builtin::Default),
                "strict" => Some(Builtin::Strict),
                _ => None,
            }
        }
    }

    impl From<Builtin> for Policy {
        fn from(b: Builtin) -> Policy {
            b.policy()
        }
    }
}

/// Algorithm registry inspection (`ALGORITHM_REGISTRY.md` §3).
pub mod registry {
    pub use nokitty_core::registry::{
        Basis, Classification, Entry, REGISTRY_VERSION, V0_1, classification, entry,
    };
}

use policy::Policy;

/// Maximum one-shot ML-DSA message (`RESOURCE_LIMITS.md` §2: 64 MiB, error above, never truncate).
pub const MAX_SIGNED_MESSAGE: usize = 64 * 1024 * 1024;
/// Maximum SHAKE output (`RESOURCE_LIMITS.md` §2).
pub const MAX_XOF_OUTPUT: usize = 64 * 1024;

const fn err(kind: ErrorKind, ctx: &'static str) -> Error {
    Error::new(kind, ctx)
}

/// Conservative normalization for operations that are neither verification nor decryption
/// (`ERROR_CONTRACT.md` §4): caller-attributable kinds pass through; everything else is a provider
/// fault and is never retried elsewhere.
fn normalize(e: Error, ctx: &'static str) -> Error {
    match e.kind() {
        ErrorKind::PolicyDenied
        | ErrorKind::InvalidKey
        | ErrorKind::InvalidInputLength
        | ErrorKind::MalformedEncoding
        | ErrorKind::ResourceLimitExceeded
        | ErrorKind::RandomnessFailure
        | ErrorKind::KeyUsageViolation
        | ErrorKind::ProviderMismatch => e,
        _ => err(ErrorKind::InternalProviderFailure, ctx),
    }
}

fn format_error(e: key_formats::FormatError) -> Error {
    err(ErrorKind::from(e), "key encoding rejected")
}

fn limit_error(e: LimitError) -> Error {
    match e {
        LimitError::KeyExhausted => err(
            ErrorKind::KeyInvocationLimitReached,
            "AEAD key invocation budget exhausted",
        ),
        LimitError::PlaintextTooLarge | LimitError::AadTooLarge => {
            err(ErrorKind::ResourceLimitExceeded, "AEAD input too large")
        }
    }
}

// ---------------------------------------------------------------------------
// Typed keys
// ---------------------------------------------------------------------------

/// Provider handle plus the facts the policy needs. v0.1 keys live in memory and are `Active`.
struct KeyMeta {
    handle: Box<dyn KeyHandle>,
    state: KeyState,
    origin: KeyOrigin,
}

impl KeyMeta {
    fn new(handle: Box<dyn KeyHandle>, origin: KeyOrigin) -> Self {
        KeyMeta {
            handle,
            state: KeyState::Active,
            origin,
        }
    }
    fn algorithm(&self) -> Algorithm {
        self.handle.algorithm()
    }
    fn context(&self) -> KeyContext {
        KeyContext {
            algorithm: self.handle.algorithm(),
            state: self.state,
            origin: self.origin,
        }
    }
}

macro_rules! typed_key {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        pub struct $name(KeyMeta);
        impl $name {
            /// Algorithm bound at creation or import (immutable).
            #[must_use]
            pub fn algorithm(&self) -> Algorithm {
                self.0.algorithm()
            }
        }
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name))
                    .field("algorithm", &self.0.algorithm())
                    .finish_non_exhaustive()
            }
        }
    };
}

typed_key!(
    /// ML-DSA signing (private) key. Not `Clone`; `Debug` shows only the algorithm.
    SigningKey
);
typed_key!(
    /// ML-DSA verification (public) key.
    VerifyingKey
);
typed_key!(
    /// ML-KEM encapsulation (public) key.
    EncapsulationKey
);
typed_key!(
    /// ML-KEM decapsulation (private) key. Not `Clone`; `Debug` shows only the algorithm.
    DecapsulationKey
);

/// AES-256-GCM key. Owns the SP 800-38D invocation budget (`AUTHENTICATED_ENCRYPTION.md` §2); not
/// `Clone`, so one budget covers every use of this key object in the process.
pub struct AeadKey {
    meta: KeyMeta,
    budget: InvocationBudget,
}

impl AeadKey {
    /// Algorithm (always `Aes256Gcm` in v0.1).
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.meta.algorithm()
    }
}

impl fmt::Debug for AeadKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AeadKey")
            .field("algorithm", &self.meta.algorithm())
            .finish_non_exhaustive()
    }
}

/// Generated ML-DSA key pair.
#[derive(Debug)]
pub struct SigningKeyPair {
    /// Private half.
    pub signing: SigningKey,
    /// Public half.
    pub verifying: VerifyingKey,
}

/// Generated ML-KEM key pair.
#[derive(Debug)]
pub struct KemKeyPair {
    /// Private half.
    pub decapsulation: DecapsulationKey,
    /// Public half.
    pub encapsulation: EncapsulationKey,
}

/// ML-DSA signature of the exact FIPS 204 length for its algorithm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature(Vec<u8>);

impl AsRef<[u8]> for Signature {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Signature {
    /// Bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    /// Consume into bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

/// ML-KEM ciphertext of the exact FIPS 203 length for its algorithm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ciphertext(Vec<u8>);

impl AsRef<[u8]> for Ciphertext {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Ciphertext {
    /// Bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    /// Consume into bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

/// HKDF salt (RFC 5869 §2.2). Public; absent means `HashLen` zero bytes.
#[derive(Clone, Copy, Debug)]
pub struct Salt<'a>(&'a [u8]);

impl<'a> Salt<'a> {
    /// No salt.
    #[must_use]
    pub fn none() -> Salt<'static> {
        Salt(&[])
    }
    /// Explicit salt.
    #[must_use]
    pub fn new(s: &'a [u8]) -> Salt<'a> {
        Salt(s)
    }
}

// ---------------------------------------------------------------------------
// Context
// ---------------------------------------------------------------------------

/// Builder for [`Context`].
#[derive(Default)]
pub struct ContextBuilder {
    policy: Option<Policy>,
    providers: Vec<Arc<dyn Provider>>,
}

impl fmt::Debug for ContextBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContextBuilder")
            .field("policy", &self.policy.as_ref().map(|p| &p.document().id))
            .field("providers", &self.providers.len())
            .finish()
    }
}

impl ContextBuilder {
    /// Set the policy (a built-in profile or a typed, validated [`Policy`]).
    #[must_use]
    pub fn policy(mut self, p: impl Into<Policy>) -> Self {
        self.policy = Some(p.into());
        self
    }
    /// Add a provider.
    #[must_use]
    pub fn provider(mut self, p: Arc<dyn Provider>) -> Self {
        self.providers.push(p);
        self
    }
    /// Validate the policy against the providers and bind.
    ///
    /// # Errors
    ///
    /// - `InvalidPolicy` if no policy was given;
    /// - `ProviderInitialization` on a contract major-version mismatch or a duplicated provider id;
    /// - `ProviderNotAuthorized` if a loaded provider is not listed by the policy or its class differs;
    /// - `ProviderVersionRejected` if its runtime version is outside the policy's accepted ranges;
    /// - `ProviderUnavailable` if no provider is loaded.
    pub fn build(self) -> Result<Context, Error> {
        let policy = self
            .policy
            .ok_or(err(ErrorKind::InvalidPolicy, "no policy given"))?;
        if self.providers.is_empty() {
            return Err(err(ErrorKind::ProviderUnavailable, "no provider loaded"));
        }
        for (i, p) in self.providers.iter().enumerate() {
            let id = p.identity();
            if id.contract_version.major != CONTRACT_VERSION.major {
                return Err(err(
                    ErrorKind::ProviderInitialization,
                    "contract major version mismatch",
                ));
            }
            if self.providers[..i].iter().any(|q| q.identity().id == id.id) {
                return Err(err(
                    ErrorKind::ProviderInitialization,
                    "provider loaded twice",
                ));
            }
            let Some(req) = policy.document().providers.iter().find(|r| r.id == id.id) else {
                return Err(err(
                    ErrorKind::ProviderNotAuthorized,
                    "loaded provider is not listed by the policy",
                ));
            };
            if req.class != id.class {
                return Err(err(
                    ErrorKind::ProviderNotAuthorized,
                    "provider class differs from the policy requirement",
                ));
            }
            if !req
                .accepted
                .iter()
                .any(|r| r.contains(id.implementation_version))
            {
                return Err(err(
                    ErrorKind::ProviderVersionRejected,
                    "provider version outside the policy's accepted ranges",
                ));
            }
        }
        Ok(Context {
            policy,
            providers: self.providers,
        })
    }
}

/// A bound context: one validated policy, one provider per algorithm, fixed at construction.
pub struct Context {
    policy: Policy,
    providers: Vec<Arc<dyn Provider>>,
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Context")
            .field("policy", &self.policy.document().id)
            .field(
                "providers",
                &self
                    .providers
                    .iter()
                    .map(|p| p.identity().id)
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

fn descriptor(p: &dyn Provider) -> ProviderDescriptor {
    let id = p.identity();
    ProviderDescriptor {
        id: id.id,
        version: id.implementation_version,
        class: id.class,
        capabilities: p.capabilities().to_vec(),
    }
}

impl Context {
    /// Start building.
    #[must_use]
    pub fn builder() -> ContextBuilder {
        ContextBuilder::default()
    }

    /// The bound policy.
    #[must_use]
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Identity of the provider bound to `alg`.
    ///
    /// # Errors
    ///
    /// `ProviderUnavailable` if no authorized provider is loaded.
    pub fn provider_identity(&self, alg: Algorithm) -> Result<&ProviderIdentity, Error> {
        Ok(self.bound(alg)?.identity())
    }

    /// Identity and self-tested capabilities of every loaded provider, in policy order.
    #[must_use]
    pub fn providers(&self) -> Vec<(&ProviderIdentity, &[(Algorithm, Operation)])> {
        self.policy
            .document()
            .providers
            .iter()
            .filter_map(|r| self.providers.iter().find(|p| p.identity().id == r.id))
            .map(|p| (p.identity(), p.capabilities()))
            .collect()
    }

    /// Deterministic binding: the first provider, in policy order, that is loaded. Capability is not
    /// consulted, so an incapable bound provider yields an error rather than silent substitution.
    fn bound(&self, alg: Algorithm) -> Result<&Arc<dyn Provider>, Error> {
        let _ = alg; // v0.1: one binding for all algorithms (policy provider order)
        self.policy
            .document()
            .providers
            .iter()
            .find_map(|r| self.providers.iter().find(|p| p.identity().id == r.id))
            .ok_or(err(
                ErrorKind::ProviderUnavailable,
                "no authorized provider is loaded",
            ))
    }

    fn authorize(
        &self,
        p: &dyn Provider,
        alg: Algorithm,
        op: Operation,
        key: Option<KeyContext>,
    ) -> Result<nokitty_core::policy::Grant, Error> {
        let d = descriptor(p);
        // Policy evaluation is pure; the facade is the edge that supplies time, and only when the
        // policy has an expiry (`POLICY_ENGINE.md` G0).
        let now = self.policy.document().not_after.and_then(|_| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|d| d.as_secs())
        });
        match self.policy.evaluate(&Request {
            algorithm: alg,
            operation: op,
            provider: &d,
            key,
            now,
        }) {
            Decision::Allow(g) => Ok(g),
            Decision::Deny(r) => Err(err(
                ErrorKind::from(r),
                "policy evaluation denied the request",
            )),
        }
    }

    /// Bound provider for `alg`, after checking that `key` (if any) belongs to it.
    fn bound_for_key(
        &self,
        alg: Algorithm,
        key: Option<&KeyMeta>,
    ) -> Result<&Arc<dyn Provider>, Error> {
        let p = self.bound(alg)?;
        if let Some(k) = key
            && k.handle.provider() != p.identity().id
        {
            return Err(err(
                ErrorKind::ProviderMismatch,
                "key handle from another provider",
            ));
        }
        Ok(p)
    }

    /// Signature operations (ML-DSA, pure mode, hedged).
    #[must_use]
    pub fn signature(&self) -> Signatures<'_> {
        Signatures { ctx: self }
    }
    /// KEM operations (ML-KEM).
    #[must_use]
    pub fn kem(&self) -> Kem<'_> {
        Kem { ctx: self }
    }
    /// AEAD operations (AES-256-GCM).
    #[must_use]
    pub fn aead(&self) -> Aead<'_> {
        Aead { ctx: self }
    }
    /// Key derivation (HKDF).
    #[must_use]
    pub fn kdf(&self) -> Kdf<'_> {
        Kdf { ctx: self }
    }
    /// Digests (SHA-2, SHA-3, SHAKE).
    #[must_use]
    pub fn digest(&self) -> Digests<'_> {
        Digests { ctx: self }
    }
}

fn check_family(alg: Algorithm, f: Family) -> Result<(), Error> {
    if alg.family() == f {
        Ok(())
    } else {
        Err(err(
            ErrorKind::KeyUsageViolation,
            "algorithm belongs to another family",
        ))
    }
}

/// Validate a provider-returned handle: algorithm, owner and kind must be exactly as requested.
fn check_handle(
    h: &dyn KeyHandle,
    alg: Algorithm,
    p: &dyn Provider,
    kind: KeyKind,
) -> Result<(), Error> {
    if h.algorithm() != alg || h.provider() != p.identity().id || h.kind() != kind {
        return Err(err(
            ErrorKind::InternalProviderFailure,
            "provider returned an inconsistent key handle",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Signatures
// ---------------------------------------------------------------------------

/// ML-DSA operations bound to a [`Context`].
#[derive(Debug)]
pub struct Signatures<'a> {
    ctx: &'a Context,
}

impl Signatures<'_> {
    fn ops(p: &dyn Provider) -> Result<&dyn nokitty_core::provider::SignatureOps, Error> {
        p.signature().ok_or(err(
            ErrorKind::UnsupportedAlgorithm,
            "provider has no signatures",
        ))
    }

    /// Generate a key pair.
    ///
    /// # Errors
    ///
    /// `KeyUsageViolation` for a non-signature algorithm; policy denials; provider faults.
    pub fn generate(&self, alg: Algorithm) -> Result<SigningKeyPair, Error> {
        check_family(alg, Family::Signature)?;
        let p = self.ctx.bound(alg)?;
        let g = self
            .ctx
            .authorize(p.as_ref(), alg, Operation::GenerateKey, None)?;
        let kp = Self::ops(p.as_ref())?
            .generate(&g, alg)
            .map_err(|e| normalize(e, "key generation failed"))?;
        check_handle(kp.private.as_ref(), alg, p.as_ref(), KeyKind::Private)?;
        check_handle(kp.public.as_ref(), alg, p.as_ref(), KeyKind::Public)?;
        Ok(SigningKeyPair {
            signing: SigningKey(KeyMeta::new(kp.private, KeyOrigin::Generated)),
            verifying: VerifyingKey(KeyMeta::new(kp.public, KeyOrigin::Generated)),
        })
    }

    /// Sign `msg` under the mandatory context `c` (hedged, FIPS 204 Alg. 2).
    ///
    /// # Errors
    ///
    /// `ResourceLimitExceeded` above [`MAX_SIGNED_MESSAGE`]; policy denials; provider faults.
    pub fn sign(
        &self,
        key: &SigningKey,
        msg: &[u8],
        c: &SignatureContext,
    ) -> Result<Signature, Error> {
        let alg = key.0.algorithm();
        if msg.len() > MAX_SIGNED_MESSAGE {
            return Err(err(
                ErrorKind::ResourceLimitExceeded,
                "message exceeds the one-shot limit",
            ));
        }
        let p = self.ctx.bound_for_key(alg, Some(&key.0))?;
        let g = self
            .ctx
            .authorize(p.as_ref(), alg, Operation::Sign, Some(key.0.context()))?;
        let sig = Self::ops(p.as_ref())?
            .sign(&g, key.0.handle.as_ref(), msg, c)
            .map_err(|e| normalize(e, "signing failed"))?;
        if Some(sig.len()) != sizes::signature_len(alg) {
            return Err(err(
                ErrorKind::InternalProviderFailure,
                "provider returned a signature of the wrong length",
            ));
        }
        Ok(Signature(sig))
    }

    /// Verify. `expected` is the algorithm the caller's protocol requires; a key of any other algorithm
    /// is refused before the provider is reached. `Ok(())` only for a valid signature.
    ///
    /// # Errors
    ///
    /// `KeyUsageViolation` on algorithm mismatch; `InvalidSignature` for every failed verification,
    /// including every provider failure (NK-INV-006); `PolicyDenied` and other policy kinds.
    pub fn verify(
        &self,
        expected: Algorithm,
        key: &VerifyingKey,
        msg: &[u8],
        c: &SignatureContext,
        sig: impl AsRef<[u8]>,
    ) -> Result<(), Error> {
        let sig = sig.as_ref();
        let alg = key.0.algorithm();
        if alg != expected {
            return Err(err(
                ErrorKind::KeyUsageViolation,
                "key algorithm differs from expected algorithm",
            ));
        }
        if Some(sig.len()) != sizes::signature_len(alg) {
            return Err(err(
                ErrorKind::InvalidSignature,
                "signature length mismatch",
            ));
        }
        if msg.len() > MAX_SIGNED_MESSAGE {
            return Err(err(
                ErrorKind::ResourceLimitExceeded,
                "message exceeds the one-shot limit",
            ));
        }
        let p = self.ctx.bound_for_key(alg, Some(&key.0))?;
        let g = self
            .ctx
            .authorize(p.as_ref(), alg, Operation::Verify, Some(key.0.context()))?;
        match Self::ops(p.as_ref())?.verify(&g, key.0.handle.as_ref(), msg, c, sig) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::PolicyDenied => Err(e),
            Err(_) => Err(err(
                ErrorKind::InvalidSignature,
                "signature verification failed",
            )),
        }
    }

    /// Import a verification key from DER `SubjectPublicKeyInfo`. The algorithm comes from the OID.
    ///
    /// # Errors
    ///
    /// Encoding errors (`MalformedEncoding`, `UnknownAlgorithmIdentifier`, `InvalidKey`, ...);
    /// `KeyUsageViolation` for a non-signature key; policy denials.
    pub fn import_verifying_key_spki(&self, der: &[u8]) -> Result<VerifyingKey, Error> {
        let spki = key_formats::decode_spki(der).map_err(format_error)?;
        self.import_verifying_key_raw(spki.algorithm, &spki.key)
    }

    /// Import a raw FIPS 204 `pk` for an explicitly named algorithm (interoperability testing).
    ///
    /// # Errors
    ///
    /// `InvalidKey` for a wrong length; `KeyUsageViolation` for a non-signature algorithm; policy denials.
    pub fn import_verifying_key_raw(
        &self,
        alg: Algorithm,
        pk: &[u8],
    ) -> Result<VerifyingKey, Error> {
        check_family(alg, Family::Signature)?;
        if sizes::mldsa_sizes(alg).map(|s| s.0) != Some(pk.len()) {
            return Err(err(ErrorKind::InvalidKey, "public key length mismatch"));
        }
        let p = self.ctx.bound(alg)?;
        let g = self
            .ctx
            .authorize(p.as_ref(), alg, Operation::ImportPublicKey, None)?;
        let h = Self::ops(p.as_ref())?
            .import_verification_key(&g, alg, pk)
            .map_err(|e| normalize(e, "public key import failed"))?;
        check_handle(h.as_ref(), alg, p.as_ref(), KeyKind::Public)?;
        Ok(VerifyingKey(KeyMeta::new(h, KeyOrigin::Imported)))
    }

    /// Import a signing key from DER seed-only PKCS#8 (`KEY_FORMATS.md` §3). A v2 embedded public key
    /// must equal the key derived from the seed.
    ///
    /// # Errors
    ///
    /// Encoding errors; `InvalidKey` if the embedded public key differs; policy denials.
    pub fn import_signing_key_pkcs8(&self, der: &SecretVec) -> Result<SigningKey, Error> {
        let k = key_formats::decode_pkcs8_seed(der.expose_secret()).map_err(format_error)?;
        let alg = k.algorithm;
        check_family(alg, Family::Signature)?;
        let seed: [u8; 32] = k
            .seed
            .expose_secret()
            .as_slice()
            .try_into()
            .map_err(|_| err(ErrorKind::InvalidKey, "seed length mismatch"))?;
        let seed = Secret::new(seed);
        let p = self.ctx.bound(alg)?;
        let g = self
            .ctx
            .authorize(p.as_ref(), alg, Operation::ImportPrivateKey, None)?;
        let h = Self::ops(p.as_ref())?
            .import_signing_key_seed(&g, alg, &seed)
            .map_err(|e| normalize(e, "private key import failed"))?;
        check_handle(h.as_ref(), alg, p.as_ref(), KeyKind::Private)?;
        let key = SigningKey(KeyMeta::new(h, KeyOrigin::Imported));
        if let Some(embedded) = k.embedded_public_key {
            let derived = self.public_key_raw(&key.0)?;
            if derived != embedded {
                return Err(err(
                    ErrorKind::InvalidKey,
                    "embedded public key does not match the seed",
                ));
            }
        }
        Ok(key)
    }

    fn public_key_raw(&self, key: &KeyMeta) -> Result<Vec<u8>, Error> {
        let alg = key.algorithm();
        let p = self.ctx.bound_for_key(alg, Some(key))?;
        let g = self.ctx.authorize(
            p.as_ref(),
            alg,
            Operation::ExportPublicKey,
            Some(key.context()),
        )?;
        Self::ops(p.as_ref())?
            .export_verification_key(&g, key.handle.as_ref())
            .map_err(|e| normalize(e, "public key export failed"))
    }

    /// Export a verification key as DER SPKI.
    ///
    /// # Errors
    ///
    /// Policy denials; provider faults.
    pub fn export_public_key_spki(&self, key: &VerifyingKey) -> Result<Vec<u8>, Error> {
        let raw = self.public_key_raw(&key.0)?;
        key_formats::encode_spki(key.0.algorithm(), &raw).map_err(format_error)
    }

    /// Derive the verification key of a signing key (export public, then import).
    ///
    /// # Errors
    ///
    /// Policy denials (`ExportPublicKey`, `ImportPublicKey`); provider faults.
    pub fn verifying_key(&self, key: &SigningKey) -> Result<VerifyingKey, Error> {
        let raw = self.public_key_raw(&key.0)?;
        let mut v = self.import_verifying_key_raw(key.0.algorithm(), &raw)?;
        v.0.origin = key.0.origin;
        Ok(v)
    }

    /// Export a signing key as DER seed-only PKCS#8 v1. Explicitly named; subject to the policy's
    /// `ExportPrivateKey` (`PUBLIC_API.md` §4 rule 6).
    ///
    /// # Errors
    ///
    /// Policy denials; provider faults.
    pub fn export_private_key_pkcs8_seed(&self, key: &SigningKey) -> Result<SecretVec, Error> {
        let alg = key.0.algorithm();
        let p = self.ctx.bound_for_key(alg, Some(&key.0))?;
        let g = self.ctx.authorize(
            p.as_ref(),
            alg,
            Operation::ExportPrivateKey,
            Some(key.0.context()),
        )?;
        let seed = Self::ops(p.as_ref())?
            .export_signing_key_seed(&g, key.0.handle.as_ref())
            .map_err(|e| normalize(e, "private key export failed"))?;
        key_formats::encode_pkcs8_seed(alg, seed.expose_secret()).map_err(format_error)
    }
}

// ---------------------------------------------------------------------------
// KEM
// ---------------------------------------------------------------------------

/// ML-KEM operations bound to a [`Context`].
#[derive(Debug)]
pub struct Kem<'a> {
    ctx: &'a Context,
}

impl Kem<'_> {
    fn ops(p: &dyn Provider) -> Result<&dyn nokitty_core::provider::KemOps, Error> {
        p.kem()
            .ok_or(err(ErrorKind::UnsupportedAlgorithm, "provider has no KEM"))
    }

    /// Generate a key pair.
    ///
    /// # Errors
    ///
    /// `KeyUsageViolation` for a non-KEM algorithm; policy denials; provider faults.
    pub fn generate(&self, alg: Algorithm) -> Result<KemKeyPair, Error> {
        check_family(alg, Family::Kem)?;
        let p = self.ctx.bound(alg)?;
        let g = self
            .ctx
            .authorize(p.as_ref(), alg, Operation::GenerateKey, None)?;
        let kp = Self::ops(p.as_ref())?
            .generate(&g, alg)
            .map_err(|e| normalize(e, "key generation failed"))?;
        check_handle(kp.private.as_ref(), alg, p.as_ref(), KeyKind::Private)?;
        check_handle(kp.public.as_ref(), alg, p.as_ref(), KeyKind::Public)?;
        Ok(KemKeyPair {
            decapsulation: DecapsulationKey(KeyMeta::new(kp.private, KeyOrigin::Generated)),
            encapsulation: EncapsulationKey(KeyMeta::new(kp.public, KeyOrigin::Generated)),
        })
    }

    /// Encapsulate to `key`. The algorithm comes from the key, never from message metadata.
    ///
    /// # Errors
    ///
    /// Policy denials; provider faults (never retried elsewhere).
    pub fn encapsulate(&self, key: &EncapsulationKey) -> Result<(Ciphertext, SharedSecret), Error> {
        let alg = key.0.algorithm();
        let p = self.ctx.bound_for_key(alg, Some(&key.0))?;
        let g = self.ctx.authorize(
            p.as_ref(),
            alg,
            Operation::Encapsulate,
            Some(key.0.context()),
        )?;
        let (ct, ss) = Self::ops(p.as_ref())?
            .encapsulate(&g, key.0.handle.as_ref())
            .map_err(|e| normalize(e, "encapsulation failed"))?;
        if sizes::mlkem_sizes(alg).map(|s| s.2) != Some(ct.len()) {
            return Err(err(
                ErrorKind::InternalProviderFailure,
                "provider returned a ciphertext of the wrong length",
            ));
        }
        Ok((Ciphertext(ct), ss))
    }

    /// Decapsulate. A correctly sized but invalid ciphertext yields a pseudorandom secret (FIPS 203
    /// implicit rejection), not an error.
    ///
    /// # Errors
    ///
    /// `InvalidInputLength` for a wrongly sized ciphertext; policy denials; provider faults.
    pub fn decapsulate(
        &self,
        key: &DecapsulationKey,
        ct: impl AsRef<[u8]>,
    ) -> Result<SharedSecret, Error> {
        let ct = ct.as_ref();
        let alg = key.0.algorithm();
        if sizes::mlkem_sizes(alg).map(|s| s.2) != Some(ct.len()) {
            return Err(err(
                ErrorKind::InvalidInputLength,
                "ciphertext length mismatch",
            ));
        }
        let p = self.ctx.bound_for_key(alg, Some(&key.0))?;
        let g = self.ctx.authorize(
            p.as_ref(),
            alg,
            Operation::Decapsulate,
            Some(key.0.context()),
        )?;
        Self::ops(p.as_ref())?
            .decapsulate(&g, key.0.handle.as_ref(), ct)
            .map_err(|e| match e.kind() {
                ErrorKind::PolicyDenied => e,
                _ => err(ErrorKind::InternalProviderFailure, "decapsulation failed"),
            })
    }

    /// Import an encapsulation key from DER SPKI (FIPS 203 §7.2 checks run in the codec and provider).
    ///
    /// # Errors
    ///
    /// Encoding errors; `KeyUsageViolation` for a non-KEM key; policy denials.
    pub fn import_encapsulation_key_spki(&self, der: &[u8]) -> Result<EncapsulationKey, Error> {
        let spki = key_formats::decode_spki(der).map_err(format_error)?;
        self.import_encapsulation_key_raw(spki.algorithm, &spki.key)
    }

    /// Import a raw FIPS 203 `ek` for an explicitly named algorithm (interoperability testing).
    ///
    /// # Errors
    ///
    /// `InvalidKey` for a wrong length or failed modulus check; policy denials.
    pub fn import_encapsulation_key_raw(
        &self,
        alg: Algorithm,
        ek: &[u8],
    ) -> Result<EncapsulationKey, Error> {
        check_family(alg, Family::Kem)?;
        if sizes::mlkem_sizes(alg).map(|s| s.0) != Some(ek.len()) {
            return Err(err(ErrorKind::InvalidKey, "public key length mismatch"));
        }
        let p = self.ctx.bound(alg)?;
        let g = self
            .ctx
            .authorize(p.as_ref(), alg, Operation::ImportPublicKey, None)?;
        let h = Self::ops(p.as_ref())?
            .import_encapsulation_key(&g, alg, ek)
            .map_err(|e| normalize(e, "public key import failed"))?;
        check_handle(h.as_ref(), alg, p.as_ref(), KeyKind::Public)?;
        Ok(EncapsulationKey(KeyMeta::new(h, KeyOrigin::Imported)))
    }

    /// Import a decapsulation key from DER seed-only PKCS#8. A v2 embedded public key must equal the
    /// key derived from the seed.
    ///
    /// # Errors
    ///
    /// Encoding errors; `InvalidKey` if the embedded public key differs; policy denials.
    pub fn import_decapsulation_key_pkcs8(
        &self,
        der: &SecretVec,
    ) -> Result<DecapsulationKey, Error> {
        let k = key_formats::decode_pkcs8_seed(der.expose_secret()).map_err(format_error)?;
        let alg = k.algorithm;
        check_family(alg, Family::Kem)?;
        let seed: [u8; 64] = k
            .seed
            .expose_secret()
            .as_slice()
            .try_into()
            .map_err(|_| err(ErrorKind::InvalidKey, "seed length mismatch"))?;
        let seed = Secret::new(seed);
        let p = self.ctx.bound(alg)?;
        let g = self
            .ctx
            .authorize(p.as_ref(), alg, Operation::ImportPrivateKey, None)?;
        let h = Self::ops(p.as_ref())?
            .import_decapsulation_key_seed(&g, alg, &seed)
            .map_err(|e| normalize(e, "private key import failed"))?;
        check_handle(h.as_ref(), alg, p.as_ref(), KeyKind::Private)?;
        let key = DecapsulationKey(KeyMeta::new(h, KeyOrigin::Imported));
        if let Some(embedded) = k.embedded_public_key {
            let derived = self.public_key_raw(&key.0)?;
            if derived != embedded {
                return Err(err(
                    ErrorKind::InvalidKey,
                    "embedded public key does not match the seed",
                ));
            }
        }
        Ok(key)
    }

    fn public_key_raw(&self, key: &KeyMeta) -> Result<Vec<u8>, Error> {
        let alg = key.algorithm();
        let p = self.ctx.bound_for_key(alg, Some(key))?;
        let g = self.ctx.authorize(
            p.as_ref(),
            alg,
            Operation::ExportPublicKey,
            Some(key.context()),
        )?;
        Self::ops(p.as_ref())?
            .export_encapsulation_key(&g, key.handle.as_ref())
            .map_err(|e| normalize(e, "public key export failed"))
    }

    /// Export an encapsulation key as DER SPKI.
    ///
    /// # Errors
    ///
    /// Policy denials; provider faults.
    pub fn export_public_key_spki(&self, key: &EncapsulationKey) -> Result<Vec<u8>, Error> {
        let raw = self.public_key_raw(&key.0)?;
        key_formats::encode_spki(key.0.algorithm(), &raw).map_err(format_error)
    }

    /// Derive the encapsulation key of a decapsulation key.
    ///
    /// # Errors
    ///
    /// Policy denials; provider faults.
    pub fn encapsulation_key(&self, key: &DecapsulationKey) -> Result<EncapsulationKey, Error> {
        let raw = self.public_key_raw(&key.0)?;
        let mut e = self.import_encapsulation_key_raw(key.0.algorithm(), &raw)?;
        e.0.origin = key.0.origin;
        Ok(e)
    }

    /// Export a decapsulation key as DER seed-only PKCS#8 v1 (explicit, policy `ExportPrivateKey`).
    ///
    /// # Errors
    ///
    /// Policy denials; provider faults.
    pub fn export_private_key_pkcs8_seed(
        &self,
        key: &DecapsulationKey,
    ) -> Result<SecretVec, Error> {
        let alg = key.0.algorithm();
        let p = self.ctx.bound_for_key(alg, Some(&key.0))?;
        let g = self.ctx.authorize(
            p.as_ref(),
            alg,
            Operation::ExportPrivateKey,
            Some(key.0.context()),
        )?;
        let seed = Self::ops(p.as_ref())?
            .export_decapsulation_key_seed(&g, key.0.handle.as_ref())
            .map_err(|e| normalize(e, "private key export failed"))?;
        key_formats::encode_pkcs8_seed(alg, seed.expose_secret()).map_err(format_error)
    }
}

// ---------------------------------------------------------------------------
// AEAD
// ---------------------------------------------------------------------------

/// AES-256-GCM operations bound to a [`Context`].
#[derive(Debug)]
pub struct Aead<'a> {
    ctx: &'a Context,
}

impl Aead<'_> {
    fn ops(p: &dyn Provider) -> Result<&dyn nokitty_core::provider::AeadOps, Error> {
        p.aead()
            .ok_or(err(ErrorKind::UnsupportedAlgorithm, "provider has no AEAD"))
    }

    fn checks(&self, key: &AeadKey) -> Result<(Algorithm, &Arc<dyn Provider>), Error> {
        let alg = key.meta.algorithm();
        if alg != Algorithm::Aes256Gcm {
            return Err(err(
                ErrorKind::KeyUsageViolation,
                "key is not an AES-256-GCM key",
            ));
        }
        Ok((alg, self.ctx.bound_for_key(alg, Some(&key.meta))?))
    }

    /// Generate a key from the provider DRBG.
    ///
    /// # Errors
    ///
    /// `KeyUsageViolation` for a non-AEAD algorithm; policy denials; provider faults.
    pub fn generate_key(&self, alg: Algorithm) -> Result<AeadKey, Error> {
        self.generate_key_with_limit(alg, aead_limits::SP800_38D_RANDOM_IV_LIMIT)
    }

    /// Generate a key whose invocation budget is `limit`, capped at the SP 800-38D bound of 2^32. The
    /// budget can only be set at creation and only lowered, so it can never exceed the standard's limit.
    ///
    /// # Errors
    ///
    /// As [`Aead::generate_key`].
    pub fn generate_key_with_limit(&self, alg: Algorithm, limit: u64) -> Result<AeadKey, Error> {
        check_family(alg, Family::Aead)?;
        let p = self.ctx.bound(alg)?;
        let g = self
            .ctx
            .authorize(p.as_ref(), alg, Operation::GenerateKey, None)?;
        let h = Self::ops(p.as_ref())?
            .generate_key(&g, alg)
            .map_err(|e| normalize(e, "key generation failed"))?;
        check_handle(h.as_ref(), alg, p.as_ref(), KeyKind::Symmetric)?;
        Ok(AeadKey {
            meta: KeyMeta::new(h, KeyOrigin::Generated),
            budget: InvocationBudget::with_limit(limit),
        })
    }

    /// Import raw key bytes. Imported keys cannot seal under the built-in policies, because their prior
    /// invocation count is unknown (`AUTHENTICATED_ENCRYPTION.md` §5); they can open.
    ///
    /// # Errors
    ///
    /// Policy denials; provider faults.
    pub fn import_key(&self, alg: Algorithm, key: &Aes256Key) -> Result<AeadKey, Error> {
        self.import_with_origin(alg, key, KeyOrigin::Imported)
    }

    fn import_with_origin(
        &self,
        alg: Algorithm,
        key: &Aes256Key,
        origin: KeyOrigin,
    ) -> Result<AeadKey, Error> {
        check_family(alg, Family::Aead)?;
        let p = self.ctx.bound(alg)?;
        let g = self
            .ctx
            .authorize(p.as_ref(), alg, Operation::ImportPrivateKey, None)?;
        let h = Self::ops(p.as_ref())?
            .import_key(&g, alg, key)
            .map_err(|e| normalize(e, "key import failed"))?;
        check_handle(h.as_ref(), alg, p.as_ref(), KeyKind::Symmetric)?;
        Ok(AeadKey {
            meta: KeyMeta::new(h, origin),
            budget: InvocationBudget::new(),
        })
    }

    /// Seal. The nonce is chosen inside the provider; there is no nonce parameter. One budget unit is
    /// reserved before the provider call and is never returned.
    ///
    /// # Errors
    ///
    /// `ResourceLimitExceeded`; `KeyInvocationLimitReached`; policy denials; provider faults.
    pub fn seal(&self, key: &AeadKey, aad: &[u8], plaintext: &[u8]) -> Result<Sealed, Error> {
        let (alg, p) = self.checks(key)?;
        aead_limits::check_sizes(plaintext.len() as u64, aad.len() as u64).map_err(limit_error)?;
        let g = self
            .ctx
            .authorize(p.as_ref(), alg, Operation::Seal, Some(key.meta.context()))?;
        let ops = Self::ops(p.as_ref())?;
        key.budget.reserve().map_err(limit_error)?;
        let sealed = ops
            .seal(&g, key.meta.handle.as_ref(), aad, plaintext)
            .map_err(|e| match e.kind() {
                ErrorKind::PolicyDenied => e,
                _ => err(ErrorKind::InternalProviderFailure, "seal failed"),
            })?;
        if sealed.ciphertext.len() != plaintext.len() {
            return Err(err(
                ErrorKind::InternalProviderFailure,
                "provider returned a ciphertext of the wrong length",
            ));
        }
        Ok(sealed)
    }

    /// Open (NK-INV-005). Plaintext is returned only after the tag verified; every provider failure is
    /// `AuthenticationFailed` with one fixed context.
    ///
    /// # Errors
    ///
    /// `AuthenticationFailed`; `ResourceLimitExceeded`; policy denials.
    pub fn open(&self, key: &AeadKey, sealed: &Sealed, aad: &[u8]) -> Result<SecretVec, Error> {
        let (alg, p) = self.checks(key)?;
        aead_limits::check_sizes(sealed.ciphertext.len() as u64, aad.len() as u64)
            .map_err(limit_error)?;
        let g = self
            .ctx
            .authorize(p.as_ref(), alg, Operation::Open, Some(key.meta.context()))?;
        match Self::ops(p.as_ref())?.open(
            &g,
            key.meta.handle.as_ref(),
            &sealed.nonce,
            aad,
            &sealed.ciphertext,
            &sealed.tag,
        ) {
            Ok(pt) if pt.expose_secret().len() == sealed.ciphertext.len() => Ok(pt),
            Ok(_) => Err(err(
                ErrorKind::InternalProviderFailure,
                "provider returned a plaintext of the wrong length",
            )),
            Err(e) if e.kind() == ErrorKind::PolicyDenied => Err(e),
            Err(_) => Err(err(
                ErrorKind::AuthenticationFailed,
                "authentication failed",
            )),
        }
    }
}

// ---------------------------------------------------------------------------
// KDF
// ---------------------------------------------------------------------------

/// HKDF operations bound to a [`Context`].
#[derive(Debug)]
pub struct Kdf<'a> {
    ctx: &'a Context,
}

impl Kdf<'_> {
    /// HKDF extract-then-expand with the canonical `info` encoding (`KEY_DERIVATION.md` §5).
    /// `info.output_len` is the output length.
    ///
    /// The policy's `Derive` gate requires a key context; the input keying material is described to it
    /// as an `Active` key of the HKDF algorithm, `Imported` because the caller supplied it.
    ///
    /// # Errors
    ///
    /// `InvalidInputLength` for an invalid `info` or an output above 255 · `HashLen`;
    /// `KeyUsageViolation` for a non-KDF algorithm; policy denials; provider faults.
    pub fn derive(
        &self,
        alg: Algorithm,
        ikm: &[u8],
        salt: Salt<'_>,
        info: &InfoFields<'_>,
    ) -> Result<SecretVec, Error> {
        check_family(alg, Family::Kdf)?;
        let hash_len = match alg {
            Algorithm::HkdfSha256 => 32,
            Algorithm::HkdfSha384 => 48,
            _ => 64,
        };
        let out_len = usize::from(info.output_len);
        if out_len == 0 || out_len > 255 * hash_len {
            return Err(err(ErrorKind::InvalidInputLength, "HKDF output length"));
        }
        let encoded = nokitty_core::kdf_info::encode(info)
            .map_err(|_| err(ErrorKind::InvalidInputLength, "invalid HKDF info fields"))?;
        let p = self.ctx.bound(alg)?;
        let g = self.ctx.authorize(
            p.as_ref(),
            alg,
            Operation::Derive,
            Some(KeyContext {
                algorithm: alg,
                state: KeyState::Active,
                origin: KeyOrigin::Imported,
            }),
        )?;
        let out = p
            .kdf()
            .ok_or(err(ErrorKind::UnsupportedAlgorithm, "provider has no KDF"))?
            .hkdf(&g, alg, ikm, salt.0, &encoded, out_len)
            .map_err(|e| normalize(e, "key derivation failed"))?;
        if out.expose_secret().len() != out_len {
            return Err(err(
                ErrorKind::InternalProviderFailure,
                "provider returned output of the wrong length",
            ));
        }
        Ok(out)
    }

    /// Derive an AES-256-GCM key from a KEM shared secret. The secret is **consumed**, so one shared
    /// secret yields one `AeadKey` and therefore one invocation budget (decapsulating the same
    /// ciphertext twice remains the caller's responsibility). `info` must bind `aes-256-gcm` and request
    /// 32 bytes.
    ///
    /// # Errors
    ///
    /// `KeyUsageViolation` if `info` does not bind `aes-256-gcm`; `InvalidInputLength` unless
    /// `info.output_len == 32`; policy denials (`Derive`, AEAD `ImportPrivateKey`); provider faults.
    pub fn derive_aead_key(
        &self,
        alg: Algorithm,
        secret: SharedSecret,
        salt: Salt<'_>,
        info: &InfoFields<'_>,
    ) -> Result<AeadKey, Error> {
        if !info.algorithms.contains(&Algorithm::Aes256Gcm) {
            return Err(err(
                ErrorKind::KeyUsageViolation,
                "info does not bind the AEAD algorithm",
            ));
        }
        if info.output_len != 32 {
            return Err(err(
                ErrorKind::InvalidInputLength,
                "AES-256 keys are 32 bytes",
            ));
        }
        let okm = self.derive(alg, secret.expose_secret(), salt, info)?;
        drop(secret);
        let key: [u8; 32] = okm
            .expose_secret()
            .as_slice()
            .try_into()
            .map_err(|_| err(ErrorKind::InternalProviderFailure, "derived key length"))?;
        let key = Secret::new(key);
        drop(okm);
        // Freshly derived inside NoKitty from a consumed secret: the budget starts at zero, as for a
        // generated key.
        self.ctx
            .aead()
            .import_with_origin(Algorithm::Aes256Gcm, &key, KeyOrigin::Generated)
    }
}

// ---------------------------------------------------------------------------
// Digests
// ---------------------------------------------------------------------------

/// Digest operations bound to a [`Context`].
#[derive(Debug)]
pub struct Digests<'a> {
    ctx: &'a Context,
}

/// Fixed output length of a v0.1 hash, `None` for an XOF.
#[must_use]
pub const fn digest_len(alg: Algorithm) -> Option<usize> {
    match alg {
        Algorithm::Sha256 | Algorithm::Sha3_256 => Some(32),
        Algorithm::Sha384 => Some(48),
        Algorithm::Sha512 | Algorithm::Sha3_512 => Some(64),
        _ => None,
    }
}

/// Incremental hash computation (hashing is not authentication; streaming is safe).
pub struct Hasher {
    alg: Algorithm,
    inner: Box<dyn nokitty_core::provider::Hasher>,
}

impl fmt::Debug for Hasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hasher")
            .field("algorithm", &self.alg)
            .finish_non_exhaustive()
    }
}

impl Hasher {
    /// Absorb.
    ///
    /// # Errors
    ///
    /// Provider faults.
    pub fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        self.inner
            .update(data)
            .map_err(|e| normalize(e, "digest update failed"))
    }

    /// Finish a fixed-length hash.
    ///
    /// # Errors
    ///
    /// `UnsupportedOperation` for an XOF (use [`Hasher::finalize_xof`]); provider faults.
    pub fn finalize(self) -> Result<Vec<u8>, Error> {
        let n = digest_len(self.alg).ok_or(err(
            ErrorKind::UnsupportedOperation,
            "XOF requires an output length",
        ))?;
        self.finish(n)
    }

    /// Squeeze `out_len` bytes from an XOF (1..=[`MAX_XOF_OUTPUT`]).
    ///
    /// # Errors
    ///
    /// `UnsupportedOperation` for a fixed hash; `ResourceLimitExceeded` for an out-of-range length.
    pub fn finalize_xof(self, out_len: usize) -> Result<Vec<u8>, Error> {
        if digest_len(self.alg).is_some() {
            return Err(err(
                ErrorKind::UnsupportedOperation,
                "fixed-length hash has no variable output",
            ));
        }
        if out_len == 0 || out_len > MAX_XOF_OUTPUT {
            return Err(err(ErrorKind::ResourceLimitExceeded, "XOF output length"));
        }
        self.finish(out_len)
    }

    fn finish(self, n: usize) -> Result<Vec<u8>, Error> {
        let out = self
            .inner
            .finish(n)
            .map_err(|e| normalize(e, "digest failed"))?;
        if out.len() != n {
            return Err(err(
                ErrorKind::InternalProviderFailure,
                "provider returned a digest of the wrong length",
            ));
        }
        Ok(out)
    }
}

impl Digests<'_> {
    /// Start an incremental computation.
    ///
    /// # Errors
    ///
    /// `KeyUsageViolation` for a non-hash algorithm; policy denials; provider faults.
    pub fn hasher(&self, alg: Algorithm) -> Result<Hasher, Error> {
        if !matches!(alg.family(), Family::Hash | Family::Xof) {
            return Err(err(
                ErrorKind::KeyUsageViolation,
                "algorithm is not a hash or XOF",
            ));
        }
        let p = self.ctx.bound(alg)?;
        let g = self
            .ctx
            .authorize(p.as_ref(), alg, Operation::Digest, None)?;
        let inner = p
            .digest()
            .ok_or(err(
                ErrorKind::UnsupportedAlgorithm,
                "provider has no digests",
            ))?
            .hasher(&g, alg)
            .map_err(|e| normalize(e, "digest initialization failed"))?;
        Ok(Hasher { alg, inner })
    }

    /// One-shot fixed-length hash.
    ///
    /// # Errors
    ///
    /// As [`Digests::hasher`] and [`Hasher::finalize`].
    pub fn digest(&self, alg: Algorithm, data: &[u8]) -> Result<Vec<u8>, Error> {
        let mut h = self.hasher(alg)?;
        h.update(data)?;
        h.finalize()
    }
}
