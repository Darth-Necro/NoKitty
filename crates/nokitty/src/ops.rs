//! Operation groups. Each public method runs the enforcement path of `PUBLIC_API.md` §3.

use crate::context::Context;
use crate::keys::{
    AeadKey, DecapsulationKey, EncapsulationKey, KemKeyPair, KemSharedSecret, SignatureKeyPair,
    SigningKey, VerifyingKey,
};
use nokitty_core::aead_limits::{self, InvocationBudget, LimitError};
use nokitty_core::errors::{Error, ErrorKind};
use nokitty_core::ids::{Algorithm, Family, Operation};
use nokitty_core::kdf_info::{self, InfoFields};
use nokitty_core::key_formats::{self, SeedPrivateKey};
use nokitty_core::key_lifecycle::KeyState;
use nokitty_core::pem;
use nokitty_core::policy::{KeyContext, KeyOrigin};
use nokitty_core::provider::{
    Aes256Key, KeyHandle, KeyKind, KeyPair, MlDsaSeed, MlKemSeed, Provider, Sealed, Secret,
    SecretVec, SharedSecret, SignatureContext,
};
use nokitty_core::sizes;
use std::sync::Arc;
use zeroize::Zeroize;

/// Conservative normalization (`ERROR_CONTRACT.md` §4): only these kinds are allowed through from a provider;
/// everything else is an internal provider failure with a fixed context.
fn normalize(e: Error) -> Error {
    use ErrorKind::{
        InvalidInputLength, InvalidKey, MalformedEncoding, PolicyDenied, ProviderMismatch,
        RandomnessFailure, ResourceLimitExceeded, UnsupportedAlgorithm, UnsupportedOperation,
    };
    match e.kind() {
        PolicyDenied
        | InvalidKey
        | InvalidInputLength
        | MalformedEncoding
        | RandomnessFailure
        | UnsupportedAlgorithm
        | UnsupportedOperation
        | ProviderMismatch
        | ResourceLimitExceeded => e,
        _ => Error::new(
            ErrorKind::InternalProviderFailure,
            "provider operation failed",
        ),
    }
}

fn limit_error(e: LimitError) -> Error {
    match e {
        LimitError::KeyExhausted => Error::new(
            ErrorKind::KeyInvocationLimitReached,
            "AEAD key invocation budget exhausted",
        ),
        LimitError::PlaintextTooLarge | LimitError::AadTooLarge => {
            Error::new(ErrorKind::ResourceLimitExceeded, "AEAD input too large")
        }
    }
}

/// ML-DSA one-shot message limit (`RESOURCE_LIMITS.md` §2). Above it the facade errors; it never truncates.
pub const MAX_SIGNATURE_MESSAGE: usize = 64 * 1024 * 1024;

/// Largest extendable-output (SHAKE) length the facade requests in one call (`RESOURCE_LIMITS.md` §2).
pub const MAX_XOF_OUTPUT: usize = 64 * 1024;

fn unsupported(what: &'static str) -> Error {
    Error::new(ErrorKind::UnsupportedAlgorithm, what)
}

/// A handle returned by a provider must be bound to the requested algorithm, the right kind, and the bound
/// provider. Anything else is a provider fault.
fn check_new_handle(
    h: &dyn KeyHandle,
    p: &Arc<dyn Provider>,
    alg: Algorithm,
    kind: KeyKind,
) -> Result<(), Error> {
    if h.provider() != p.identity().id || h.algorithm() != alg || h.kind() != kind {
        return Err(Error::new(
            ErrorKind::InternalProviderFailure,
            "provider returned a key handle that does not match the request",
        ));
    }
    Ok(())
}

/// A key presented by the caller must belong to the bound provider (`ProviderMismatch`).
fn check_own(h: &dyn KeyHandle, p: &Arc<dyn Provider>) -> Result<(), Error> {
    if h.provider() == p.identity().id {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::ProviderMismatch,
            "key handle from another provider",
        ))
    }
}

fn to_seed<const N: usize>(seed: &SecretVec) -> Result<Secret<[u8; N]>, Error> {
    let mut a = [0u8; N];
    let src = seed.expose_secret();
    if src.len() != N {
        return Err(Error::new(ErrorKind::InvalidKey, "seed length mismatch"));
    }
    a.copy_from_slice(src);
    Ok(Secret::new(a))
}

/// An encoding names its algorithm; a key of the wrong family is refused before policy and provider
/// (NK-INV-009: the operation, not the data, decides which family is acceptable).
fn require_family(alg: Algorithm, family: Family) -> Result<(), Error> {
    if alg.family() == family {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::KeyUsageViolation,
            "the encoded key belongs to another algorithm family",
        ))
    }
}

fn fmt_err(e: key_formats::FormatError) -> Error {
    Error::new(ErrorKind::from(e), "key encoding rejected")
}

impl Context {
    /// Signatures (ML-DSA).
    #[must_use]
    pub fn signature(&self) -> Signatures<'_> {
        Signatures(self)
    }
    /// Key encapsulation (ML-KEM).
    #[must_use]
    pub fn kem(&self) -> Kem<'_> {
        Kem(self)
    }
    /// AES-256-GCM.
    #[must_use]
    pub fn aead(&self) -> Aead<'_> {
        Aead(self)
    }
    /// HKDF.
    #[must_use]
    pub fn kdf(&self) -> Kdf<'_> {
        Kdf(self)
    }
    /// Digests.
    #[must_use]
    pub fn digest(&self) -> Digest<'_> {
        Digest(self)
    }
}

// ------------------------------------------------------------------------------------------ signatures

/// Signature operations.
///
/// # Examples
///
/// ```no_run
/// # use nokitty::{Algorithm, Context, openssl_provider, policy::Builtin};
/// # fn main() -> Result<(), nokitty::Error> {
/// let ctx = Context::builder()
///     .policy(Builtin::Default)
///     .provider(openssl_provider()?)
///     .build()?;
/// use nokitty::SignatureContext;
/// let sig = ctx.signature();
/// let pair = sig.generate(Algorithm::MlDsa65)?;
/// let context = SignatureContext::new(b"my-protocol v1")?;
/// let s = sig.sign(&pair.signing, b"message", &context)?;
/// sig.verify(Algorithm::MlDsa65, &pair.verifying, b"message", &context, &s)?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Signatures<'a>(&'a Context);

impl Signatures<'_> {
    /// Generate a key pair.
    pub fn generate(&self, alg: Algorithm) -> Result<SignatureKeyPair, Error> {
        let (p, grant) = self.0.authorize(alg, Operation::GenerateKey, None)?;
        let ops = p
            .signature()
            .ok_or_else(|| unsupported("provider has no signatures"))?;
        let KeyPair { public, private } = ops.generate(&grant, alg).map_err(normalize)?;
        check_new_handle(public.as_ref(), p, alg, KeyKind::Public)?;
        check_new_handle(private.as_ref(), p, alg, KeyKind::Private)?;
        Ok(SignatureKeyPair {
            signing: SigningKey::new(private, KeyOrigin::Generated),
            verifying: VerifyingKey::new(public, KeyOrigin::Generated),
        })
    }

    /// Sign with a mandatory context (FIPS 204 pure mode, hedged).
    pub fn sign(
        &self,
        key: &SigningKey,
        msg: &[u8],
        ctx: &SignatureContext,
    ) -> Result<Vec<u8>, Error> {
        let alg = key.algorithm();
        if msg.len() > MAX_SIGNATURE_MESSAGE {
            return Err(Error::new(
                ErrorKind::ResourceLimitExceeded,
                "message exceeds the one-shot signing limit",
            ));
        }
        let bound = self.0.bound_provider()?;
        check_own(key.handle.as_ref(), bound)?;
        let (p, grant) = self
            .0
            .authorize(alg, Operation::Sign, Some(key.key_context()))?;
        let ops = p
            .signature()
            .ok_or_else(|| unsupported("provider has no signatures"))?;
        let sig = ops
            .sign(&grant, key.handle.as_ref(), msg, ctx)
            .map_err(normalize)?;
        if sizes::signature_len(alg) != Some(sig.len()) {
            return Err(Error::new(
                ErrorKind::InternalProviderFailure,
                "provider returned a signature of the wrong length",
            ));
        }
        Ok(sig)
    }

    /// Verify. `expected` is the algorithm the caller's protocol requires; a key of any other algorithm is
    /// refused before the provider is reached. Every provider failure during verification is
    /// `InvalidSignature`, never success (NK-INV-006).
    pub fn verify(
        &self,
        expected: Algorithm,
        key: &VerifyingKey,
        msg: &[u8],
        ctx: &SignatureContext,
        sig: &[u8],
    ) -> Result<(), Error> {
        let alg = key.algorithm();
        if alg != expected {
            return Err(Error::new(
                ErrorKind::KeyUsageViolation,
                "key algorithm differs from expected algorithm",
            ));
        }
        if let Some(n) = sizes::signature_len(alg)
            && sig.len() != n
        {
            return Err(Error::new(
                ErrorKind::InvalidSignature,
                "signature length mismatch",
            ));
        }
        if msg.len() > MAX_SIGNATURE_MESSAGE {
            return Err(Error::new(
                ErrorKind::ResourceLimitExceeded,
                "message exceeds the one-shot verification limit",
            ));
        }
        let bound = self.0.bound_provider()?;
        check_own(key.handle.as_ref(), bound)?;
        let (p, grant) = self
            .0
            .authorize(alg, Operation::Verify, Some(key.key_context()))?;
        let ops = p
            .signature()
            .ok_or_else(|| unsupported("provider has no signatures"))?;
        match ops.verify(&grant, key.handle.as_ref(), msg, ctx, sig) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::PolicyDenied => Err(e),
            Err(_) => Err(Error::new(
                ErrorKind::InvalidSignature,
                "signature verification failed",
            )),
        }
    }

    /// Import a verification key from strict SPKI DER.
    pub fn import_verifying_key(&self, spki_der: &[u8]) -> Result<VerifyingKey, Error> {
        let spk = key_formats::decode_spki(spki_der).map_err(fmt_err)?;
        let alg = spk.algorithm;
        require_family(alg, Family::Signature)?;
        let (p, grant) = self.0.authorize(alg, Operation::ImportPublicKey, None)?;
        let ops = p
            .signature()
            .ok_or_else(|| unsupported("provider has no signatures"))?;
        let h = ops
            .import_verification_key(&grant, alg, &spk.key)
            .map_err(normalize)?;
        check_new_handle(h.as_ref(), p, alg, KeyKind::Public)?;
        Ok(VerifyingKey::new(h, KeyOrigin::Imported))
    }

    /// Import a verification key from strict PEM (`PUBLIC KEY`).
    pub fn import_verifying_key_pem(&self, pem_text: &[u8]) -> Result<VerifyingKey, Error> {
        let der = pem::decode(pem::LABEL_PUBLIC_KEY, pem_text)?;
        self.import_verifying_key(der.expose_secret())
    }

    /// Import a signing key from seed-only PKCS#8 DER. A v2 embedded public key must equal the derived one.
    pub fn import_signing_key(&self, pkcs8_der: &[u8]) -> Result<SigningKey, Error> {
        let SeedPrivateKey {
            algorithm: alg,
            seed,
            embedded_public_key,
            ..
        } = key_formats::decode_pkcs8_seed(pkcs8_der).map_err(fmt_err)?;
        require_family(alg, Family::Signature)?;
        let seed: MlDsaSeed = to_seed::<32>(&seed)?;
        let (p, grant) = self.0.authorize(alg, Operation::ImportPrivateKey, None)?;
        let ops = p
            .signature()
            .ok_or_else(|| unsupported("provider has no signatures"))?;
        let h = ops
            .import_signing_key_seed(&grant, alg, &seed)
            .map_err(normalize)?;
        check_new_handle(h.as_ref(), p, alg, KeyKind::Private)?;
        let key = SigningKey::new(h, KeyOrigin::Imported);
        if let Some(expected) = embedded_public_key {
            let (p, g) =
                self.0
                    .authorize(alg, Operation::ExportPublicKey, Some(key.key_context()))?;
            let derived = p
                .signature()
                .ok_or_else(|| unsupported("provider has no signatures"))?
                .export_verification_key(&g, key.handle.as_ref())
                .map_err(normalize)?;
            if derived != expected {
                return Err(Error::new(
                    ErrorKind::InvalidKey,
                    "embedded public key does not match the seed",
                ));
            }
        }
        Ok(key)
    }

    /// Import a signing key from strict PEM (`PRIVATE KEY`).
    pub fn import_signing_key_pem(&self, pem_text: &[u8]) -> Result<SigningKey, Error> {
        let der = pem::decode(pem::LABEL_PRIVATE_KEY, pem_text)?;
        self.import_signing_key(der.expose_secret())
    }

    /// Export a verification key as SPKI DER.
    pub fn export_verifying_key(&self, key: &VerifyingKey) -> Result<Vec<u8>, Error> {
        let bound = self.0.bound_provider()?;
        check_own(key.handle.as_ref(), bound)?;
        let alg = key.algorithm();
        let (p, g) = self
            .0
            .authorize(alg, Operation::ExportPublicKey, Some(key.key_context()))?;
        let raw = p
            .signature()
            .ok_or_else(|| unsupported("provider has no signatures"))?
            .export_verification_key(&g, key.handle.as_ref())
            .map_err(normalize)?;
        key_formats::encode_spki(alg, &raw).map_err(fmt_err)
    }

    /// Export a verification key as PEM (`PUBLIC KEY`).
    /// The verification key that belongs to `key`, derived by the provider from the private key. Needs
    /// `ExportPublicKey` on the signing key and `ImportPublicKey` for its algorithm.
    pub fn verifying_key(&self, key: &SigningKey) -> Result<VerifyingKey, Error> {
        let bound = self.0.bound_provider()?;
        check_own(key.handle.as_ref(), bound)?;
        let alg = key.algorithm();
        let (p, g) = self
            .0
            .authorize(alg, Operation::ExportPublicKey, Some(key.key_context()))?;
        let ops = p
            .signature()
            .ok_or_else(|| unsupported("provider has no signatures"))?;
        let raw = ops
            .export_verification_key(&g, key.handle.as_ref())
            .map_err(normalize)?;
        let (p, g) = self.0.authorize(alg, Operation::ImportPublicKey, None)?;
        let h = ops
            .import_verification_key(&g, alg, &raw)
            .map_err(normalize)?;
        check_new_handle(h.as_ref(), p, alg, KeyKind::Public)?;
        Ok(VerifyingKey::new(h, key.origin))
    }

    /// Export a verification key as strict PEM (`PUBLIC KEY`): the SPKI DER of
    /// [`Self::export_verifying_key`], base64-encoded with 64-character lines.
    pub fn export_verifying_key_pem(&self, key: &VerifyingKey) -> Result<String, Error> {
        let der = self.export_verifying_key(key)?;
        let p = pem::encode(pem::LABEL_PUBLIC_KEY, &der)?;
        String::from_utf8(p.expose_secret().clone())
            .map_err(|_| Error::new(ErrorKind::Internal, "PEM output is not UTF-8"))
    }

    /// Export a signing key as seed-only PKCS#8 v1 DER (policy operation `ExportPrivateKey`).
    pub fn export_private_key_pkcs8_seed(&self, key: &SigningKey) -> Result<SecretVec, Error> {
        let bound = self.0.bound_provider()?;
        check_own(key.handle.as_ref(), bound)?;
        let alg = key.algorithm();
        let (p, g) = self
            .0
            .authorize(alg, Operation::ExportPrivateKey, Some(key.key_context()))?;
        let seed = p
            .signature()
            .ok_or_else(|| unsupported("provider has no signatures"))?
            .export_signing_key_seed(&g, key.handle.as_ref())
            .map_err(normalize)?;
        key_formats::encode_pkcs8_seed(alg, seed.expose_secret()).map_err(fmt_err)
    }

    /// Export a signing key as PEM (`PRIVATE KEY`).
    pub fn export_private_key_pem(&self, key: &SigningKey) -> Result<SecretVec, Error> {
        let der = self.export_private_key_pkcs8_seed(key)?;
        pem::encode(pem::LABEL_PRIVATE_KEY, der.expose_secret())
    }
}

// ------------------------------------------------------------------------------------------------- KEM

/// KEM operations.
///
/// # Examples
///
/// ```no_run
/// # use nokitty::{Algorithm, Context, openssl_provider, policy::Builtin};
/// # fn main() -> Result<(), nokitty::Error> {
/// let ctx = Context::builder()
///     .policy(Builtin::Default)
///     .provider(openssl_provider()?)
///     .build()?;
/// let kem = ctx.kem();
/// let receiver = kem.generate(Algorithm::MlKem768)?;
/// let (ciphertext, sender_secret) = kem.encapsulate(&receiver.encapsulation)?;
/// let receiver_secret = kem.decapsulate(&receiver.decapsulation, &ciphertext)?;
/// assert_eq!(sender_secret.expose_secret(), receiver_secret.expose_secret());
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Kem<'a>(&'a Context);

impl Kem<'_> {
    /// Generate a key pair.
    pub fn generate(&self, alg: Algorithm) -> Result<KemKeyPair, Error> {
        let (p, grant) = self.0.authorize(alg, Operation::GenerateKey, None)?;
        let ops = p.kem().ok_or_else(|| unsupported("provider has no KEM"))?;
        let KeyPair { public, private } = ops.generate(&grant, alg).map_err(normalize)?;
        check_new_handle(public.as_ref(), p, alg, KeyKind::Public)?;
        check_new_handle(private.as_ref(), p, alg, KeyKind::Private)?;
        Ok(KemKeyPair {
            decapsulation: DecapsulationKey::new(private, KeyOrigin::Generated),
            encapsulation: EncapsulationKey::new(public, KeyOrigin::Generated),
        })
    }

    /// Encapsulate to a public key. The algorithm comes from the key, never from message metadata.
    pub fn encapsulate(&self, ek: &EncapsulationKey) -> Result<(Vec<u8>, KemSharedSecret), Error> {
        let alg = ek.algorithm();
        let bound = self.0.bound_provider()?;
        check_own(ek.handle.as_ref(), bound)?;
        let (p, grant) = self
            .0
            .authorize(alg, Operation::Encapsulate, Some(ek.key_context()))?;
        let ops = p.kem().ok_or_else(|| unsupported("provider has no KEM"))?;
        let (ct, ss) = ops
            .encapsulate(&grant, ek.handle.as_ref())
            .map_err(normalize)?;
        match sizes::mlkem_sizes(alg) {
            Some((_, _, ct_len, _)) if ct.len() == ct_len => Ok((
                ct,
                KemSharedSecret {
                    secret: ss,
                    origin: KeyOrigin::Generated,
                },
            )),
            _ => Err(Error::new(
                ErrorKind::InternalProviderFailure,
                "provider returned a ciphertext of the wrong length",
            )),
        }
    }

    /// Decapsulate. The ciphertext length is checked before the provider is reached. A tampered ciphertext of
    /// the right length succeeds with a different secret (implicit rejection, FIPS 203).
    pub fn decapsulate(&self, dk: &DecapsulationKey, ct: &[u8]) -> Result<KemSharedSecret, Error> {
        let alg = dk.algorithm();
        match sizes::mlkem_sizes(alg) {
            Some((_, _, ct_len, _)) if ct.len() == ct_len => {}
            _ => {
                return Err(Error::new(
                    ErrorKind::InvalidInputLength,
                    "ciphertext length mismatch",
                ));
            }
        }
        let bound = self.0.bound_provider()?;
        check_own(dk.handle.as_ref(), bound)?;
        let (p, grant) = self
            .0
            .authorize(alg, Operation::Decapsulate, Some(dk.key_context()))?;
        let ops = p.kem().ok_or_else(|| unsupported("provider has no KEM"))?;
        let secret = ops
            .decapsulate(&grant, dk.handle.as_ref(), ct)
            .map_err(normalize)?;
        Ok(KemSharedSecret {
            secret,
            origin: KeyOrigin::Imported,
        })
    }

    /// Import an encapsulation key from strict SPKI DER (FIPS 203 §7.2 checks run in the codec and again in
    /// the provider).
    pub fn import_encapsulation_key(&self, spki_der: &[u8]) -> Result<EncapsulationKey, Error> {
        let spk = key_formats::decode_spki(spki_der).map_err(fmt_err)?;
        let alg = spk.algorithm;
        require_family(alg, Family::Kem)?;
        let (p, grant) = self.0.authorize(alg, Operation::ImportPublicKey, None)?;
        let ops = p.kem().ok_or_else(|| unsupported("provider has no KEM"))?;
        let h = ops
            .import_encapsulation_key(&grant, alg, &spk.key)
            .map_err(normalize)?;
        check_new_handle(h.as_ref(), p, alg, KeyKind::Public)?;
        Ok(EncapsulationKey::new(h, KeyOrigin::Imported))
    }

    /// Import an encapsulation key from strict PEM.
    pub fn import_encapsulation_key_pem(&self, pem_text: &[u8]) -> Result<EncapsulationKey, Error> {
        let der = pem::decode(pem::LABEL_PUBLIC_KEY, pem_text)?;
        self.import_encapsulation_key(der.expose_secret())
    }

    /// Import a decapsulation key from seed-only PKCS#8 DER.
    pub fn import_decapsulation_key(&self, pkcs8_der: &[u8]) -> Result<DecapsulationKey, Error> {
        let SeedPrivateKey {
            algorithm: alg,
            seed,
            embedded_public_key,
            ..
        } = key_formats::decode_pkcs8_seed(pkcs8_der).map_err(fmt_err)?;
        require_family(alg, Family::Kem)?;
        let seed: MlKemSeed = to_seed::<64>(&seed)?;
        let (p, grant) = self.0.authorize(alg, Operation::ImportPrivateKey, None)?;
        let ops = p.kem().ok_or_else(|| unsupported("provider has no KEM"))?;
        let h = ops
            .import_decapsulation_key_seed(&grant, alg, &seed)
            .map_err(normalize)?;
        check_new_handle(h.as_ref(), p, alg, KeyKind::Private)?;
        let key = DecapsulationKey::new(h, KeyOrigin::Imported);
        if let Some(expected) = embedded_public_key {
            let (p, g) =
                self.0
                    .authorize(alg, Operation::ExportPublicKey, Some(key.key_context()))?;
            let derived = p
                .kem()
                .ok_or_else(|| unsupported("provider has no KEM"))?
                .export_encapsulation_key(&g, key.handle.as_ref())
                .map_err(normalize)?;
            if derived != expected {
                return Err(Error::new(
                    ErrorKind::InvalidKey,
                    "embedded public key does not match the seed",
                ));
            }
        }
        Ok(key)
    }

    /// Import a decapsulation key from strict PEM.
    pub fn import_decapsulation_key_pem(&self, pem_text: &[u8]) -> Result<DecapsulationKey, Error> {
        let der = pem::decode(pem::LABEL_PRIVATE_KEY, pem_text)?;
        self.import_decapsulation_key(der.expose_secret())
    }

    /// Export an encapsulation key as SPKI DER.
    pub fn export_encapsulation_key(&self, key: &EncapsulationKey) -> Result<Vec<u8>, Error> {
        let bound = self.0.bound_provider()?;
        check_own(key.handle.as_ref(), bound)?;
        let alg = key.algorithm();
        let (p, g) = self
            .0
            .authorize(alg, Operation::ExportPublicKey, Some(key.key_context()))?;
        let raw = p
            .kem()
            .ok_or_else(|| unsupported("provider has no KEM"))?
            .export_encapsulation_key(&g, key.handle.as_ref())
            .map_err(normalize)?;
        key_formats::encode_spki(alg, &raw).map_err(fmt_err)
    }

    /// Export an encapsulation key as PEM.
    /// The encapsulation key that belongs to `key`, derived by the provider from the private key. Needs
    /// `ExportPublicKey` on the decapsulation key and `ImportPublicKey` for its algorithm; the derived key
    /// passes the FIPS 203 §7.2 import checks like any other.
    pub fn encapsulation_key(&self, key: &DecapsulationKey) -> Result<EncapsulationKey, Error> {
        let bound = self.0.bound_provider()?;
        check_own(key.handle.as_ref(), bound)?;
        let alg = key.algorithm();
        let (p, g) = self
            .0
            .authorize(alg, Operation::ExportPublicKey, Some(key.key_context()))?;
        let ops = p.kem().ok_or_else(|| unsupported("provider has no KEM"))?;
        let raw = ops
            .export_encapsulation_key(&g, key.handle.as_ref())
            .map_err(normalize)?;
        let (p, g) = self.0.authorize(alg, Operation::ImportPublicKey, None)?;
        let h = ops
            .import_encapsulation_key(&g, alg, &raw)
            .map_err(normalize)?;
        check_new_handle(h.as_ref(), p, alg, KeyKind::Public)?;
        Ok(EncapsulationKey::new(h, key.origin))
    }

    /// Export a encapsulation key as strict PEM (`PUBLIC KEY`): the SPKI DER of
    /// [`Self::export_encapsulation_key`], base64-encoded with 64-character lines.
    pub fn export_encapsulation_key_pem(&self, key: &EncapsulationKey) -> Result<String, Error> {
        let der = self.export_encapsulation_key(key)?;
        let p = pem::encode(pem::LABEL_PUBLIC_KEY, &der)?;
        String::from_utf8(p.expose_secret().clone())
            .map_err(|_| Error::new(ErrorKind::Internal, "PEM output is not UTF-8"))
    }

    /// Export a decapsulation key as seed-only PKCS#8 v1 DER.
    pub fn export_private_key_pkcs8_seed(
        &self,
        key: &DecapsulationKey,
    ) -> Result<SecretVec, Error> {
        let bound = self.0.bound_provider()?;
        check_own(key.handle.as_ref(), bound)?;
        let alg = key.algorithm();
        let (p, g) = self
            .0
            .authorize(alg, Operation::ExportPrivateKey, Some(key.key_context()))?;
        let seed = p
            .kem()
            .ok_or_else(|| unsupported("provider has no KEM"))?
            .export_decapsulation_key_seed(&g, key.handle.as_ref())
            .map_err(normalize)?;
        key_formats::encode_pkcs8_seed(alg, seed.expose_secret()).map_err(fmt_err)
    }

    /// Export a decapsulation key as PEM.
    pub fn export_private_key_pem(&self, key: &DecapsulationKey) -> Result<SecretVec, Error> {
        let der = self.export_private_key_pkcs8_seed(key)?;
        pem::encode(pem::LABEL_PRIVATE_KEY, der.expose_secret())
    }
}

// ------------------------------------------------------------------------------------------------ AEAD

/// AES-256-GCM operations. There is no nonce parameter: the provider draws a fresh random 96-bit nonce per
/// seal, and the key's invocation budget is reserved first.
///
/// # Examples
///
/// ```no_run
/// # use nokitty::{Algorithm, Context, openssl_provider, policy::Builtin};
/// # fn main() -> Result<(), nokitty::Error> {
/// let ctx = Context::builder()
///     .policy(Builtin::Default)
///     .provider(openssl_provider()?)
///     .build()?;
/// let aead = ctx.aead();
/// let key = aead.generate_key()?;
/// let sealed = aead.seal(&key, b"header", b"plaintext")?;
/// let opened = aead.open(&key, &sealed, b"header")?;
/// assert_eq!(opened.expose_secret().as_slice(), b"plaintext");
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Aead<'a>(&'a Context);

impl Aead<'_> {
    /// Generate a key from the provider DRBG, with the SP 800-38D budget of 2^32 seal invocations.
    pub fn generate_key(&self) -> Result<AeadKey, Error> {
        self.generate_key_with_limit(aead_limits::SP800_38D_RANDOM_IV_LIMIT)
    }

    /// As [`generate_key`](Self::generate_key), with a lower invocation budget (a value above 2^32 is
    /// clamped to 2^32). For applications that rotate keys sooner.
    pub fn generate_key_with_limit(&self, limit: u64) -> Result<AeadKey, Error> {
        let alg = Algorithm::Aes256Gcm;
        let (p, grant) = self.0.authorize(alg, Operation::GenerateKey, None)?;
        let ops = p
            .aead()
            .ok_or_else(|| unsupported("provider has no AEAD"))?;
        let h = ops.generate_key(&grant, alg).map_err(normalize)?;
        check_new_handle(h.as_ref(), p, alg, KeyKind::Symmetric)?;
        Ok(AeadKey::new(
            h,
            KeyOrigin::Generated,
            InvocationBudget::with_limit(limit),
        ))
    }

    /// Import raw key bytes. Imported keys cannot seal unless the policy says so
    /// (`allow_seal_with_imported_symmetric_key`).
    pub fn import_key(&self, key: &Aes256Key) -> Result<AeadKey, Error> {
        self.import_with_origin(key, KeyOrigin::Imported)
    }

    /// Import key bytes with the given origin. Only `Kdf::derive_aead_key` passes `Generated`, for a key
    /// derived from a consumed encapsulation secret (`KemSharedSecret`).
    pub(crate) fn import_with_origin(
        &self,
        key: &Aes256Key,
        origin: KeyOrigin,
    ) -> Result<AeadKey, Error> {
        let alg = Algorithm::Aes256Gcm;
        let (p, grant) = self.0.authorize(alg, Operation::ImportPrivateKey, None)?;
        let ops = p
            .aead()
            .ok_or_else(|| unsupported("provider has no AEAD"))?;
        let h = ops.import_key(&grant, alg, key).map_err(normalize)?;
        check_new_handle(h.as_ref(), p, alg, KeyKind::Symmetric)?;
        Ok(AeadKey::new(h, origin, InvocationBudget::new()))
    }

    fn key_checks(&self, key: &AeadKey) -> Result<&Arc<dyn Provider>, Error> {
        if key.algorithm() != Algorithm::Aes256Gcm {
            return Err(Error::new(
                ErrorKind::KeyUsageViolation,
                "key is not an AES-256-GCM key",
            ));
        }
        let p = self.0.bound_provider()?;
        check_own(key.handle.as_ref(), p)?;
        Ok(p)
    }

    /// Seal: algorithm from the key, size checks, policy, budget reservation (never returned), one provider
    /// call.
    pub fn seal(&self, key: &AeadKey, aad: &[u8], plaintext: &[u8]) -> Result<Sealed, Error> {
        self.key_checks(key)?;
        aead_limits::check_sizes(plaintext.len() as u64, aad.len() as u64).map_err(limit_error)?;
        let (p, grant) = self.0.authorize(
            Algorithm::Aes256Gcm,
            Operation::Seal,
            Some(key.key_context()),
        )?;
        let ops = p
            .aead()
            .ok_or_else(|| unsupported("provider has no AEAD"))?;
        key.budget.reserve().map_err(limit_error)?;
        let sealed = ops
            .seal(&grant, key.handle.as_ref(), aad, plaintext)
            .map_err(|e| match e.kind() {
                ErrorKind::PolicyDenied => e,
                _ => Error::new(ErrorKind::InternalProviderFailure, "seal failed"),
            })?;
        if sealed.ciphertext.len() != plaintext.len() {
            return Err(Error::new(
                ErrorKind::InternalProviderFailure,
                "provider returned a ciphertext of the wrong length",
            ));
        }
        Ok(sealed)
    }

    /// Open (NK-INV-005): plaintext is returned only from a successful provider call; every provider failure is
    /// `AuthenticationFailed` with one fixed context. A success whose plaintext length differs from the
    /// ciphertext length is a provider fault and the plaintext is dropped.
    pub fn open(&self, key: &AeadKey, sealed: &Sealed, aad: &[u8]) -> Result<SecretVec, Error> {
        self.key_checks(key)?;
        aead_limits::check_sizes(sealed.ciphertext.len() as u64, aad.len() as u64)
            .map_err(limit_error)?;
        let (p, grant) = self.0.authorize(
            Algorithm::Aes256Gcm,
            Operation::Open,
            Some(key.key_context()),
        )?;
        let ops = p
            .aead()
            .ok_or_else(|| unsupported("provider has no AEAD"))?;
        match ops.open(
            &grant,
            key.handle.as_ref(),
            &sealed.nonce,
            aad,
            &sealed.ciphertext,
            &sealed.tag,
        ) {
            Ok(pt) if pt.expose_secret().len() == sealed.ciphertext.len() => Ok(pt),
            Ok(_) => Err(Error::new(
                ErrorKind::InternalProviderFailure,
                "provider returned a plaintext of the wrong length",
            )),
            Err(e) if e.kind() == ErrorKind::PolicyDenied => Err(e),
            Err(_) => Err(Error::new(
                ErrorKind::AuthenticationFailed,
                "authentication failed",
            )),
        }
    }
}

// ------------------------------------------------------------------------------------------------- KDF

/// HKDF operations (`KEY_DERIVATION.md`).
///
/// # Examples
///
/// ```no_run
/// # use nokitty::{Algorithm, Context, openssl_provider, policy::Builtin};
/// # fn main() -> Result<(), nokitty::Error> {
/// let ctx = Context::builder()
///     .policy(Builtin::Default)
///     .provider(openssl_provider()?)
///     .build()?;
/// use nokitty::InfoFields;
/// // Turn a fresh ML-KEM shared secret into an AES-256-GCM key bound to its purpose.
/// let kem = ctx.kem();
/// let pair = kem.generate(Algorithm::MlKem768)?;
/// let (_ciphertext, secret) = kem.encapsulate(&pair.encapsulation)?;
/// let fields = InfoFields {
///     purpose: "nokitty.aead-key.v1",
///     algorithms: &[Algorithm::MlKem768, Algorithm::Aes256Gcm],
///     protocol_version: 1,
///     output_len: 32,
///     context: b"example",
/// };
/// let key = ctx.kdf().derive_aead_key(Algorithm::HkdfSha256, secret, None, &fields)?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Kdf<'a>(&'a Context);

impl Kdf<'_> {
    /// The key context supplied for `Derive`. The policy engine requires a key context for every operation
    /// except generate, import and digest, but HKDF input is a byte string with no key handle. The facade
    /// therefore presents the derivation as a use of an `Active`, `Generated` key bound to the KDF algorithm.
    /// This is coordination item C-9 (`docs/development/PROVIDER_CRATES.md`); it is Agent 03's decision whether
    /// `needs_key(Derive)` should instead be false.
    fn derive_context(alg: Algorithm) -> KeyContext {
        KeyContext {
            algorithm: alg,
            state: KeyState::Active,
            origin: KeyOrigin::Generated,
        }
    }

    /// Derive `fields.output_len` bytes with HKDF-`alg`. `info` is the canonical encoding of `fields`
    /// (`KEY_DERIVATION.md` §5), so purpose, algorithms and length are bound into every derived key.
    pub fn derive(
        &self,
        alg: Algorithm,
        ikm: &SharedSecret,
        salt: Option<&[u8]>,
        fields: &InfoFields<'_>,
    ) -> Result<SecretVec, Error> {
        let info = kdf_info::encode(fields)
            .map_err(|_| Error::new(ErrorKind::InvalidInputLength, "invalid KDF info fields"))?;
        let (p, grant) =
            self.0
                .authorize(alg, Operation::Derive, Some(Self::derive_context(alg)))?;
        let ops = p.kdf().ok_or_else(|| unsupported("provider has no KDF"))?;
        let out_len = usize::from(fields.output_len);
        let out = ops
            .hkdf(
                &grant,
                alg,
                ikm.expose_secret(),
                salt.unwrap_or(&[]),
                &info,
                out_len,
            )
            .map_err(normalize)?;
        if out.expose_secret().len() != out_len {
            return Err(Error::new(
                ErrorKind::InternalProviderFailure,
                "provider returned a derived key of the wrong length",
            ));
        }
        Ok(out)
    }

    /// Derive an AES-256-GCM key from an ML-KEM shared secret, which this call consumes (coordination item
    /// C-10, resolved). The key's origin is the secret's provenance (see [`KemSharedSecret`]): a key derived
    /// from a fresh **encapsulation** secret is `Generated` and may seal under the default policy, because
    /// exactly one key object can ever hold it; a key derived from a **decapsulation** secret is `Imported`,
    /// because decapsulating the same ciphertext again reproduces it, so it seals only under a policy with
    /// `allow_seal_with_imported_symmetric_key`. `Open` is always permitted. `fields` must name
    /// `aes-256-gcm` and request 32 bytes.
    pub fn derive_aead_key(
        &self,
        alg: Algorithm,
        secret: KemSharedSecret,
        salt: Option<&[u8]>,
        fields: &InfoFields<'_>,
    ) -> Result<AeadKey, Error> {
        if fields.output_len != 32 {
            return Err(Error::new(
                ErrorKind::InvalidInputLength,
                "AES-256-GCM keys are 32 bytes",
            ));
        }
        // The target algorithm is bound into `info` (`KEY_DERIVATION.md` §5).
        if !fields.algorithms.contains(&Algorithm::Aes256Gcm) {
            return Err(Error::new(
                ErrorKind::KeyUsageViolation,
                "KDF info for an AES-256-GCM key must name aes-256-gcm",
            ));
        }
        let derived = self.derive(alg, secret.as_ikm(), salt, fields)?;
        let origin = secret.origin;
        drop(secret);
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(derived.expose_secret());
        let key: Aes256Key = Secret::new(bytes);
        bytes.zeroize();
        Aead(self.0).import_with_origin(&key, origin)
    }
}

// --------------------------------------------------------------------------------------------- digests

/// Digest operations.
///
/// # Examples
///
/// ```no_run
/// # use nokitty::{Algorithm, Context, openssl_provider, policy::Builtin};
/// # fn main() -> Result<(), nokitty::Error> {
/// let ctx = Context::builder()
///     .policy(Builtin::Default)
///     .provider(openssl_provider()?)
///     .build()?;
/// let digest = ctx.digest().hash(Algorithm::Sha3_256, b"abc")?;
/// assert_eq!(digest.len(), 32);
/// let mut h = ctx.digest().hasher(Algorithm::Shake256)?;
/// h.update(b"abc")?;
/// let out = h.finish_xof(64)?;
/// assert_eq!(out.len(), 64);
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Digest<'a>(&'a Context);

impl Digest<'_> {
    /// Natural output length in bytes for a fixed-output hash.
    #[must_use]
    ///
    /// # Examples
    ///
    /// ```
    /// use nokitty::{Algorithm, Digest};
    /// assert_eq!(Digest::output_len(Algorithm::Sha256), Some(32));
    /// assert_eq!(Digest::output_len(Algorithm::Shake256), None);
    /// ```
    pub fn output_len(alg: Algorithm) -> Option<usize> {
        match alg {
            Algorithm::Sha256 | Algorithm::Sha3_256 => Some(32),
            Algorithm::Sha384 => Some(48),
            Algorithm::Sha512 | Algorithm::Sha3_512 => Some(64),
            _ => None,
        }
    }

    /// Start a streaming hash.
    pub fn hasher(&self, alg: Algorithm) -> Result<Hasher, Error> {
        let (p, grant) = self.0.authorize(alg, Operation::Digest, None)?;
        let ops = p
            .digest()
            .ok_or_else(|| unsupported("provider has no digests"))?;
        let h = ops.hasher(&grant, alg).map_err(normalize)?;
        Ok(Hasher { inner: h, alg })
    }

    /// One-shot hash of `data` (fixed-output algorithms; XOFs need [`Hasher::finish_xof`]).
    pub fn hash(&self, alg: Algorithm, data: &[u8]) -> Result<Vec<u8>, Error> {
        let mut h = self.hasher(alg)?;
        h.update(data)?;
        h.finish()
    }
}

/// A streaming hash in progress.
pub struct Hasher {
    inner: Box<dyn nokitty_core::provider::Hasher>,
    alg: Algorithm,
}

impl Hasher {
    /// Absorb data.
    pub fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        self.inner.update(data).map_err(normalize)
    }

    /// Finish a fixed-output hash.
    pub fn finish(self) -> Result<Vec<u8>, Error> {
        let n = Digest::output_len(self.alg).ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidInputLength,
                "this algorithm needs an explicit output length",
            )
        })?;
        self.finish_xof(n)
    }

    /// Finish with an explicit output length (required for SHAKE).
    pub fn finish_xof(self, out_len: usize) -> Result<Vec<u8>, Error> {
        if out_len == 0 || out_len > MAX_XOF_OUTPUT {
            return Err(Error::new(
                ErrorKind::InvalidInputLength,
                "digest output length out of range",
            ));
        }
        if Digest::output_len(self.alg).is_some_and(|n| n != out_len) {
            return Err(Error::new(
                ErrorKind::InvalidInputLength,
                "fixed-length digest requested with another length",
            ));
        }
        let out = self.inner.finish(out_len).map_err(normalize)?;
        if out.len() != out_len {
            return Err(Error::new(
                ErrorKind::InternalProviderFailure,
                "provider returned a digest of the wrong length",
            ));
        }
        Ok(out)
    }
}

impl std::fmt::Debug for Hasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hasher")
            .field("algorithm", &self.alg)
            .finish_non_exhaustive()
    }
}
