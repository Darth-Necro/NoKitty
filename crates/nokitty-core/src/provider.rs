//! Provider contract (`PROVIDER_CONTRACT.md` §5), ported from the reference model with
//! the one permitted substitution: `Secret<T>` is zeroized on drop (`SECRET_HANDLING.md`).
//!
//! No cryptography is implemented here.

use crate::errors::{Error, ErrorKind};
use crate::ids::{Algorithm, Operation};
use crate::policy::{Grant, ProviderClass, ProviderId, Version};
use std::any::Any;
use std::fmt;
use zeroize::Zeroize;

// ---------------------------------------------------------------------------
// Secret-bearing types
// ---------------------------------------------------------------------------

/// Owned secret value. Not `Clone`, not `Copy`, no `Display`, `Debug` is
/// redacted, no serialization. Access is only through the explicitly named
/// `expose_secret`. The value is zeroized on drop.
///
/// ```compile_fail
/// use nokitty_core::provider::Secret;
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<Secret<Vec<u8>>>();
/// ```
///
/// ```compile_fail
/// use nokitty_core::provider::Secret;
/// let s = Secret::new(vec![1u8]);
/// println!("{}", s);
/// ```
///
/// ```compile_fail
/// use nokitty_core::provider::Secret;
/// let s = Secret::new(vec![1u8]);
/// let _v = s.inner;
/// ```
pub struct Secret<T: Zeroize> {
    inner: T,
}

impl<T: Zeroize> Drop for Secret<T> {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

impl<T: Zeroize> Secret<T> {
    /// Wrap a value. The caller transfers ownership; the original binding is moved.
    pub fn new(inner: T) -> Self {
        Secret { inner }
    }
    /// Explicit, greppable access.
    pub fn expose_secret(&self) -> &T {
        &self.inner
    }
}

impl<T: Zeroize> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([REDACTED])")
    }
}

/// ML-KEM shared secret: exactly 32 bytes (FIPS 203 §8, all parameter sets).
pub type SharedSecret = Secret<[u8; 32]>;
/// ML-KEM decapsulation-key seed (d || z), 64 bytes (FIPS 203 Alg. 16 inputs).
pub type MlKemSeed = Secret<[u8; 64]>;
/// ML-DSA private-key seed xi, 32 bytes (FIPS 204 Alg. 1).
pub type MlDsaSeed = Secret<[u8; 32]>;
/// AES-256 key, 32 bytes.
pub type Aes256Key = Secret<[u8; 32]>;
/// Variable-length secret (KDF output, plaintext).
pub type SecretVec = Secret<Vec<u8>>;

// ---------------------------------------------------------------------------
// Signature context (FIPS 204 §5.2 ctx; at most 255 bytes)
// ---------------------------------------------------------------------------

/// ML-DSA / SLH-DSA context string. Non-empty by default (domain separation,
/// `KEY_DERIVATION.md` §6); empty only through the explicitly named constructor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureContext(Vec<u8>);

impl SignatureContext {
    /// Maximum length (FIPS 204 Alg. 2 / FIPS 205 Alg. 22: |ctx| <= 255).
    pub const MAX_LEN: usize = 255;
    /// Non-empty context, at most 255 bytes.
    ///
    /// # Errors
    ///
    /// `InvalidInputLength` if `ctx` is empty or longer than 255 bytes.
    pub fn new(ctx: &[u8]) -> Result<Self, Error> {
        if ctx.is_empty() || ctx.len() > Self::MAX_LEN {
            return Err(Error::new(
                ErrorKind::InvalidInputLength,
                "signature context must be 1..=255 bytes",
            ));
        }
        Ok(SignatureContext(ctx.to_vec()))
    }
    /// Empty context, for interoperability with signers that use none.
    #[must_use]
    pub fn empty_for_interoperability() -> Self {
        SignatureContext(Vec::new())
    }
    /// Bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

// ---------------------------------------------------------------------------
// Identity and capabilities
// ---------------------------------------------------------------------------

/// Contract version implemented by a provider. Major mismatch => refuse to load.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContractVersion {
    /// Breaking changes.
    pub major: u16,
    /// Additive changes.
    pub minor: u16,
}

/// The contract version defined by this file.
pub const CONTRACT_VERSION: ContractVersion = ContractVersion { major: 0, minor: 1 };

/// Provider identity, reported once at initialization and immutable after.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderIdentity {
    /// Stable identifier.
    pub id: ProviderId,
    /// Implementation name (e.g. "OpenSSL").
    pub implementation: &'static str,
    /// Runtime library version (not the compile-time header version).
    pub implementation_version: Version,
    /// Contract version implemented.
    pub contract_version: ContractVersion,
    /// Operational or Research.
    pub class: ProviderClass,
    /// Free-form build description for diagnostics (never parsed for decisions).
    pub build_info: String,
}

/// Key kind held by a handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    /// Public (encapsulation / verification) key.
    Public,
    /// Private (decapsulation / signing) key.
    Private,
    /// Symmetric secret key.
    Symmetric,
}

/// Opaque, provider-owned key object. `NoKitty` never inspects key material
/// through this trait. A provider MUST reject a handle whose `provider()` is
/// not its own id with `ErrorKind::ProviderMismatch` (no implicit conversion).
pub trait KeyHandle: Send + Sync + 'static {
    /// Algorithm (with parameter set) bound at creation; immutable.
    fn algorithm(&self) -> Algorithm;
    /// Owning provider.
    fn provider(&self) -> ProviderId;
    /// Kind.
    fn kind(&self) -> KeyKind;
    /// For the owning provider's downcast only.
    fn as_any(&self) -> &dyn Any;
}

/// Generated asymmetric key pair.
pub struct KeyPair {
    /// Public half.
    pub public: Box<dyn KeyHandle>,
    /// Private half.
    pub private: Box<dyn KeyHandle>,
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("algorithm", &self.public.algorithm())
            .field("provider", &self.public.provider())
            .finish_non_exhaustive()
    }
}

/// Result of AEAD sealing. The nonce is generated inside the provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    /// 96-bit nonce (SP 800-38D §8.2.2 random construction).
    pub nonce: [u8; 12],
    /// Ciphertext, same length as plaintext.
    pub ciphertext: Vec<u8>,
    /// Full 128-bit tag (truncation not supported).
    pub tag: [u8; 16],
}

// ---------------------------------------------------------------------------
// Operation traits. Every method takes the Grant first; a provider MUST call
// `grant.covers(self_id, algorithm, operation)` and return
// `ErrorKind::PolicyDenied` if it does not.
// ---------------------------------------------------------------------------

/// ML-KEM (FIPS 203). Raw FIPS encodings only; DER/PEM live in nokitty-core.
pub trait KemOps: Send + Sync {
    /// ML-KEM.KeyGen.
    ///
    /// # Errors
    ///
    /// `PolicyDenied` if the grant does not cover this call; otherwise the kinds that `ERROR_CONTRACT.md` §2 lists for this operation.
    fn generate(&self, grant: &Grant, alg: Algorithm) -> Result<KeyPair, Error>;
    /// Import encapsulation key; MUST perform the FIPS 203 §7.2 type and
    /// modulus checks and fail with `InvalidKey`.
    ///
    /// # Errors
    ///
    /// `PolicyDenied` if the grant does not cover this call; otherwise the kinds that `ERROR_CONTRACT.md` §2 lists for this operation.
    fn import_encapsulation_key(
        &self,
        grant: &Grant,
        alg: Algorithm,
        ek: &[u8],
    ) -> Result<Box<dyn KeyHandle>, Error>;
    /// Import decapsulation key from its 64-byte seed (seed-only form).
    ///
    /// # Errors
    ///
    /// `PolicyDenied` if the grant does not cover this call; otherwise the kinds that `ERROR_CONTRACT.md` §2 lists for this operation.
    fn import_decapsulation_key_seed(
        &self,
        grant: &Grant,
        alg: Algorithm,
        seed: &MlKemSeed,
    ) -> Result<Box<dyn KeyHandle>, Error>;
    /// Export encapsulation key (raw, FIPS 203 `ByteEncode`).
    ///
    /// # Errors
    ///
    /// `PolicyDenied` if the grant does not cover this call; otherwise the kinds that `ERROR_CONTRACT.md` §2 lists for this operation.
    fn export_encapsulation_key(
        &self,
        grant: &Grant,
        key: &dyn KeyHandle,
    ) -> Result<Vec<u8>, Error>;
    /// Export decapsulation-key seed. `Unsupported` if the provider did not retain it.
    ///
    /// # Errors
    ///
    /// `PolicyDenied` if the grant does not cover this call; otherwise the kinds that `ERROR_CONTRACT.md` §2 lists for this operation.
    fn export_decapsulation_key_seed(
        &self,
        grant: &Grant,
        key: &dyn KeyHandle,
    ) -> Result<MlKemSeed, Error>;
    /// ML-KEM.Encaps. Returns (ciphertext, shared secret).
    ///
    /// # Errors
    ///
    /// `PolicyDenied` if the grant does not cover this call; otherwise the kinds that `ERROR_CONTRACT.md` §2 lists for this operation.
    fn encapsulate(
        &self,
        grant: &Grant,
        ek: &dyn KeyHandle,
    ) -> Result<(Vec<u8>, SharedSecret), Error>;
    /// ML-KEM.Decaps. MUST implement implicit rejection: a correctly sized but
    /// invalid ciphertext yields a pseudorandom secret, NOT an error.
    ///
    /// # Errors
    ///
    /// `PolicyDenied` if the grant does not cover this call; otherwise the kinds that `ERROR_CONTRACT.md` §2 lists for this operation.
    fn decapsulate(
        &self,
        grant: &Grant,
        dk: &dyn KeyHandle,
        ct: &[u8],
    ) -> Result<SharedSecret, Error>;
}

/// ML-DSA (FIPS 204), pure mode only in v0.1. Hedged signing only.
pub trait SignatureOps: Send + Sync {
    /// ML-DSA.KeyGen.
    ///
    /// # Errors
    ///
    /// `PolicyDenied` if the grant does not cover this call; otherwise the kinds that `ERROR_CONTRACT.md` §2 lists for this operation.
    fn generate(&self, grant: &Grant, alg: Algorithm) -> Result<KeyPair, Error>;
    /// Import verification key (raw pk).
    ///
    /// # Errors
    ///
    /// `PolicyDenied` if the grant does not cover this call; otherwise the kinds that `ERROR_CONTRACT.md` §2 lists for this operation.
    fn import_verification_key(
        &self,
        grant: &Grant,
        alg: Algorithm,
        pk: &[u8],
    ) -> Result<Box<dyn KeyHandle>, Error>;
    /// Import signing key from 32-byte seed.
    ///
    /// # Errors
    ///
    /// `PolicyDenied` if the grant does not cover this call; otherwise the kinds that `ERROR_CONTRACT.md` §2 lists for this operation.
    fn import_signing_key_seed(
        &self,
        grant: &Grant,
        alg: Algorithm,
        seed: &MlDsaSeed,
    ) -> Result<Box<dyn KeyHandle>, Error>;
    /// Export verification key (raw pk).
    ///
    /// # Errors
    ///
    /// `PolicyDenied` if the grant does not cover this call; otherwise the kinds that `ERROR_CONTRACT.md` §2 lists for this operation.
    fn export_verification_key(&self, grant: &Grant, key: &dyn KeyHandle)
    -> Result<Vec<u8>, Error>;
    /// Export signing-key seed.
    ///
    /// # Errors
    ///
    /// `PolicyDenied` if the grant does not cover this call; otherwise the kinds that `ERROR_CONTRACT.md` §2 lists for this operation.
    fn export_signing_key_seed(
        &self,
        grant: &Grant,
        key: &dyn KeyHandle,
    ) -> Result<MlDsaSeed, Error>;
    /// ML-DSA.Sign (hedged; FIPS 204 Alg. 2 with fresh rnd).
    ///
    /// # Errors
    ///
    /// `PolicyDenied` if the grant does not cover this call; otherwise the kinds that `ERROR_CONTRACT.md` §2 lists for this operation.
    fn sign(
        &self,
        grant: &Grant,
        sk: &dyn KeyHandle,
        msg: &[u8],
        ctx: &SignatureContext,
    ) -> Result<Vec<u8>, Error>;
    /// ML-DSA.Verify. `Ok(())` iff valid; otherwise `ErrorKind::InvalidSignature`.
    ///
    /// # Errors
    ///
    /// `PolicyDenied` if the grant does not cover this call; otherwise the kinds that `ERROR_CONTRACT.md` §2 lists for this operation.
    fn verify(
        &self,
        grant: &Grant,
        pk: &dyn KeyHandle,
        msg: &[u8],
        ctx: &SignatureContext,
        sig: &[u8],
    ) -> Result<(), Error>;
}

/// AES-256-GCM (SP 800-38D), one-shot only in v0.1.
pub trait AeadOps: Send + Sync {
    /// Generate a key from the provider DRBG.
    ///
    /// # Errors
    ///
    /// `PolicyDenied` if the grant does not cover this call; otherwise the kinds that `ERROR_CONTRACT.md` §2 lists for this operation.
    fn generate_key(&self, grant: &Grant, alg: Algorithm) -> Result<Box<dyn KeyHandle>, Error>;
    /// Import raw key bytes.
    ///
    /// # Errors
    ///
    /// `PolicyDenied` if the grant does not cover this call; otherwise the kinds that `ERROR_CONTRACT.md` §2 lists for this operation.
    fn import_key(
        &self,
        grant: &Grant,
        alg: Algorithm,
        key: &Aes256Key,
    ) -> Result<Box<dyn KeyHandle>, Error>;
    /// Encrypt; nonce generated internally from the provider DRBG.
    ///
    /// # Errors
    ///
    /// `PolicyDenied` if the grant does not cover this call; otherwise the kinds that `ERROR_CONTRACT.md` §2 lists for this operation.
    fn seal(
        &self,
        grant: &Grant,
        key: &dyn KeyHandle,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Sealed, Error>;
    /// Decrypt. Plaintext MUST NOT leave the provider unless the tag verified;
    /// on failure, internal buffers are zeroized and `AuthenticationFailed` returned.
    ///
    /// # Errors
    ///
    /// `PolicyDenied` if the grant does not cover this call; otherwise the kinds that `ERROR_CONTRACT.md` §2 lists for this operation.
    fn open(
        &self,
        grant: &Grant,
        key: &dyn KeyHandle,
        nonce: &[u8; 12],
        aad: &[u8],
        ct: &[u8],
        tag: &[u8; 16],
    ) -> Result<SecretVec, Error>;
}

/// Incremental hash state (hashing is not authentication; streaming is safe).
pub trait Hasher: Send {
    /// Absorb.
    ///
    /// # Errors
    ///
    /// `PolicyDenied` if the grant does not cover this call; otherwise the kinds that `ERROR_CONTRACT.md` §2 lists for this operation.
    fn update(&mut self, data: &[u8]) -> Result<(), Error>;
    /// Finish (fixed-output) or squeeze `out_len` bytes (XOF).
    ///
    /// # Errors
    ///
    /// `PolicyDenied` if the grant does not cover this call; otherwise the kinds that `ERROR_CONTRACT.md` §2 lists for this operation.
    fn finish(self: Box<Self>, out_len: usize) -> Result<Vec<u8>, Error>;
}

/// SHA-2 / SHA-3 / SHAKE.
pub trait DigestOps: Send + Sync {
    /// Start an incremental computation.
    ///
    /// # Errors
    ///
    /// `PolicyDenied` if the grant does not cover this call; otherwise the kinds that `ERROR_CONTRACT.md` §2 lists for this operation.
    fn hasher(&self, grant: &Grant, alg: Algorithm) -> Result<Box<dyn Hasher>, Error>;
}

/// HKDF (RFC 5869).
pub trait KdfOps: Send + Sync {
    /// Extract-then-expand. `info` MUST already be the canonical encoding from
    /// `KEY_DERIVATION.md` §5; providers do not interpret it.
    ///
    /// # Errors
    ///
    /// `PolicyDenied` if the grant does not cover this call; otherwise the kinds that `ERROR_CONTRACT.md` §2 lists for this operation.
    fn hkdf(
        &self,
        grant: &Grant,
        alg: Algorithm,
        ikm: &[u8],
        salt: &[u8],
        info: &[u8],
        out_len: usize,
    ) -> Result<SecretVec, Error>;
}

/// A cryptographic provider. `Arc<dyn Provider>` is the unit of replacement.
pub trait Provider: Send + Sync + 'static {
    /// Identity (immutable after initialization).
    fn identity(&self) -> &ProviderIdentity;
    /// Reported capabilities, probed at initialization (not hard-coded):
    /// each entry was exercised by a self-test during `initialize`.
    fn capabilities(&self) -> &[(Algorithm, Operation)];
    /// KEM operations, if any.
    fn kem(&self) -> Option<&dyn KemOps> {
        None
    }
    /// Signature operations, if any.
    fn signature(&self) -> Option<&dyn SignatureOps> {
        None
    }
    /// AEAD operations, if any.
    fn aead(&self) -> Option<&dyn AeadOps> {
        None
    }
    /// Digest operations, if any.
    fn digest(&self) -> Option<&dyn DigestOps> {
        None
    }
    /// KDF operations, if any.
    fn kdf(&self) -> Option<&dyn KdfOps> {
        None
    }
}

/// Provider-side grant check helper (every operation method calls this first).
///
/// # Errors
///
/// `PolicyDenied` if the grant does not cover this provider, algorithm and operation.
pub fn check_grant(
    grant: &Grant,
    me: ProviderId,
    alg: Algorithm,
    op: Operation,
) -> Result<(), Error> {
    if grant.covers(me, alg, op) {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::PolicyDenied,
            "grant does not cover this invocation",
        ))
    }
}
