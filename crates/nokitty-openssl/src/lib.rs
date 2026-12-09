//! `nokitty-openssl`: the operational OpenSSL provider.
//!
//! Implements the normative provider contract from `nokitty_core::provider`
//! (`docs/development/OPUS_TO_SONNET_CONTRACT.md`) against OpenSSL, using a private library context
//! with only the `default` provider loaded and the property query `provider=default` on every fetch.
//!
//! Scope of v0.1 (contract §3): ML-KEM-512/768/1024, ML-DSA-44/65/87 (pure mode, hedged),
//! AES-256-GCM, SHA-256/384/512, SHA3-256/512, SHAKE128/256, HKDF-SHA-256/384/512. No algorithm is
//! authorized here: authorization is the policy engine's job; every method checks the [`Grant`].
//!
//! This crate has not been reviewed independently, is not FIPS validated, and makes no
//! quantum-resistance claim. `unsafe` code is confined to the private `ffi` module.
mod ffi;

use ffi::{Digest, LibCtx, Pkey};
use nokitty_core::aead_limits;
use nokitty_core::errors::{Error, ErrorKind};
use nokitty_core::fips203::{self, EkCheckError};
use nokitty_core::ids::{Algorithm, Operation};
use nokitty_core::policy::{Grant, OPENSSL, OPENSSL_ACCEPTED, ProviderClass, ProviderId, Version};
use nokitty_core::provider::{
    AeadOps, Aes256Key, CONTRACT_VERSION, DigestOps, Hasher, KdfOps, KemOps, KeyHandle, KeyKind,
    KeyPair, MlDsaSeed, MlKemSeed, Provider, ProviderIdentity, Sealed, Secret, SecretVec,
    SharedSecret, SignatureContext, SignatureOps, check_grant,
};
use nokitty_core::sizes;
use std::any::Any;
use std::sync::Arc;
use zeroize::Zeroize;

/// Accepted runtime versions come from the policy crate so there is one source of truth.
fn version_accepted(v: Version) -> bool {
    OPENSSL_ACCEPTED.iter().any(|r| r.contains(v))
}

/// An OpenSSL asymmetric key (public or private).
struct OsslKey {
    pkey: Pkey,
    alg: Algorithm,
    kind: KeyKind,
}

impl KeyHandle for OsslKey {
    fn algorithm(&self) -> Algorithm {
        self.alg
    }
    fn provider(&self) -> ProviderId {
        OPENSSL
    }
    fn kind(&self) -> KeyKind {
        self.kind
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl std::fmt::Debug for OsslKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsslKey")
            .field("alg", &self.alg)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// An AES-256 key.
struct AesKey {
    key: Aes256Key,
}

impl KeyHandle for AesKey {
    fn algorithm(&self) -> Algorithm {
        Algorithm::Aes256Gcm
    }
    fn provider(&self) -> ProviderId {
        OPENSSL
    }
    fn kind(&self) -> KeyKind {
        KeyKind::Symmetric
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

fn ossl_name(alg: Algorithm) -> Option<&'static str> {
    Some(match alg {
        Algorithm::MlKem512 => "ML-KEM-512",
        Algorithm::MlKem768 => "ML-KEM-768",
        Algorithm::MlKem1024 => "ML-KEM-1024",
        Algorithm::MlDsa44 => "ML-DSA-44",
        Algorithm::MlDsa65 => "ML-DSA-65",
        Algorithm::MlDsa87 => "ML-DSA-87",
        _ => return None,
    })
}

fn is_kem(alg: Algorithm) -> bool {
    matches!(
        alg,
        Algorithm::MlKem512 | Algorithm::MlKem768 | Algorithm::MlKem1024
    )
}

fn is_dsa(alg: Algorithm) -> bool {
    matches!(
        alg,
        Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87
    )
}

/// Downcast a foreign-or-own handle. Any handle not created by this provider is `ProviderMismatch`.
fn own_key(h: &dyn KeyHandle) -> Result<&OsslKey, Error> {
    if h.provider() != OPENSSL {
        return Err(Error::new(
            ErrorKind::ProviderMismatch,
            "key belongs to another provider",
        ));
    }
    h.as_any().downcast_ref::<OsslKey>().ok_or(Error::new(
        ErrorKind::ProviderMismatch,
        "key is not an OpenSSL asymmetric key",
    ))
}

fn own_aes(h: &dyn KeyHandle) -> Result<&AesKey, Error> {
    if h.provider() != OPENSSL {
        return Err(Error::new(
            ErrorKind::ProviderMismatch,
            "key belongs to another provider",
        ));
    }
    h.as_any().downcast_ref::<AesKey>().ok_or(Error::new(
        ErrorKind::ProviderMismatch,
        "key is not an AES key",
    ))
}

/// `(ek, dk, ct, ss)` lengths from FIPS 203.
type KemSizes = (usize, usize, usize, usize);

fn expect_kem(alg: Algorithm) -> Result<(&'static str, KemSizes), Error> {
    match (ossl_name(alg), sizes::mlkem_sizes(alg)) {
        (Some(n), Some(s)) if is_kem(alg) => Ok((n, s)),
        _ => Err(Error::new(
            ErrorKind::UnsupportedAlgorithm,
            "not an ML-KEM parameter set",
        )),
    }
}

fn expect_dsa(alg: Algorithm) -> Result<(&'static str, (usize, usize, usize)), Error> {
    match (ossl_name(alg), sizes::mldsa_sizes(alg)) {
        (Some(n), Some(s)) if is_dsa(alg) => Ok((n, s)),
        _ => Err(Error::new(
            ErrorKind::UnsupportedAlgorithm,
            "not an ML-DSA parameter set",
        )),
    }
}

fn len_err() -> Error {
    Error::new(ErrorKind::InvalidInputLength, "input has the wrong length")
}

/// The OpenSSL provider. Create with [`OpenSslProvider::initialize`].
#[derive(Debug)]
pub struct OpenSslProvider {
    lib: Arc<LibCtx>,
    identity: ProviderIdentity,
    capabilities: Vec<(Algorithm, Operation)>,
}

impl OpenSslProvider {
    /// Initialize: check the runtime version, obtain the process-wide private library context with only
    /// the default provider (created on first use, never freed; see `ffi::LibCtx::shared`), verify seed retention, run self-tests, and record only capabilities that passed.
    ///
    /// # Errors
    /// `ProviderVersionRejected` if the runtime version is outside the accepted ranges;
    /// `ProviderInitialization` if the context, the default provider, seed retention or a required
    /// self-test fails.
    pub fn initialize() -> Result<Arc<OpenSslProvider>, Error> {
        let (ma, mi, pa) = ffi::runtime_version();
        let version = Version(ma, mi, pa);
        if !version_accepted(version) {
            return Err(Error::new(
                ErrorKind::ProviderVersionRejected,
                "OpenSSL runtime version not accepted",
            ));
        }
        let lib = LibCtx::shared()?;
        let mut p = OpenSslProvider {
            lib,
            identity: ProviderIdentity {
                id: OPENSSL,
                implementation: "OpenSSL",
                implementation_version: version,
                contract_version: CONTRACT_VERSION,
                class: ProviderClass::Operational,
                build_info: format!(
                    "runtime {ma}.{mi}.{pa}; private library context; default provider only"
                ),
            },
            capabilities: Vec::new(),
        };
        p.capabilities = selftest::run(&p)?;
        if p.capabilities.is_empty() {
            return Err(Error::new(
                ErrorKind::ProviderInitialization,
                "no capability passed its self-test",
            ));
        }
        Ok(Arc::new(p))
    }
}

impl Provider for OpenSslProvider {
    fn identity(&self) -> &ProviderIdentity {
        &self.identity
    }
    fn capabilities(&self) -> &[(Algorithm, Operation)] {
        &self.capabilities
    }
    fn kem(&self) -> Option<&dyn KemOps> {
        Some(self)
    }
    fn signature(&self) -> Option<&dyn SignatureOps> {
        Some(self)
    }
    fn aead(&self) -> Option<&dyn AeadOps> {
        Some(self)
    }
    fn digest(&self) -> Option<&dyn DigestOps> {
        Some(self)
    }
    fn kdf(&self) -> Option<&dyn KdfOps> {
        Some(self)
    }
}

/// The single implementation behind [`KemOps::encapsulate`] and, with the `kat-internal` feature,
/// [`OpenSslProvider::kat_encapsulate`]. Production passes `ikme = None`.
fn encapsulate_impl(
    grant: &Grant,
    ek: &dyn KeyHandle,
    ikme: Option<&[u8; 32]>,
) -> Result<(Vec<u8>, SharedSecret), Error> {
    let k = own_key(ek)?;
    check_grant(grant, OPENSSL, k.alg, Operation::Encapsulate)?;
    let (_, (_, _, ct_len, ss_len)) = expect_kem(k.alg)?;
    if k.kind == KeyKind::Symmetric {
        return Err(Error::new(ErrorKind::KeyUsageViolation, "key kind"));
    }
    let (ct, ss) = k.pkey.encapsulate(ct_len, ss_len, ikme)?;
    Ok((
        ct,
        Secret::new(to_array::<32>(ss, "unexpected secret size")?),
    ))
}

/// The single implementation behind [`SignatureOps::sign`] and, with the `kat-internal` feature,
/// [`OpenSslProvider::kat_sign`]. Production passes `rnd = None` (hedged, fresh randomness).
fn sign_impl(
    grant: &Grant,
    sk: &dyn KeyHandle,
    msg: &[u8],
    ctx: &SignatureContext,
    rnd: Option<&[u8; 32]>,
) -> Result<Vec<u8>, Error> {
    let k = own_key(sk)?;
    check_grant(grant, OPENSSL, k.alg, Operation::Sign)?;
    let (_, (_, _, sig_len)) = expect_dsa(k.alg)?;
    if k.kind != KeyKind::Private {
        return Err(Error::new(
            ErrorKind::KeyUsageViolation,
            "signing requires a private key",
        ));
    }
    k.pkey.sign(msg, ctx.as_bytes(), sig_len, rnd)
}

/// Known-answer hooks, compiled only with the non-default `kat-internal` feature, which only test builds
/// enable (through the `nokitty` crate's dev-dependency). They fix the randomness of encapsulation and
/// signing so that ACVP and KAT vectors can be reproduced through the provider's own code path; they
/// are not part of the provider contract and the facade never calls them. Each still requires a grant
/// that covers the operation.
#[cfg(feature = "kat-internal")]
impl OpenSslProvider {
    /// [`KemOps::encapsulate`] with the FIPS 203 randomness `m` fixed.
    ///
    /// # Errors
    ///
    /// As [`KemOps::encapsulate`].
    pub fn kat_encapsulate(
        &self,
        grant: &Grant,
        ek: &dyn KeyHandle,
        m: &[u8; 32],
    ) -> Result<(Vec<u8>, SharedSecret), Error> {
        encapsulate_impl(grant, ek, Some(m))
    }

    /// [`SignatureOps::sign`] with the FIPS 204 randomness `rnd` fixed (`[0; 32]` is the
    /// deterministic variant).
    ///
    /// # Errors
    ///
    /// As [`SignatureOps::sign`].
    pub fn kat_sign(
        &self,
        grant: &Grant,
        sk: &dyn KeyHandle,
        msg: &[u8],
        ctx: &SignatureContext,
        rnd: &[u8; 32],
    ) -> Result<Vec<u8>, Error> {
        sign_impl(grant, sk, msg, ctx, Some(rnd))
    }
}

fn to_array<const N: usize>(mut v: Vec<u8>, what: &'static str) -> Result<[u8; N], Error> {
    let r = <[u8; N]>::try_from(v.as_slice())
        .map_err(|_| Error::new(ErrorKind::InternalProviderFailure, what));
    v.zeroize();
    r
}

impl KemOps for OpenSslProvider {
    fn generate(&self, grant: &Grant, alg: Algorithm) -> Result<KeyPair, Error> {
        check_grant(grant, OPENSSL, alg, Operation::GenerateKey)?;
        let (name, (ek_len, ..)) = expect_kem(alg)?;
        let sk = Pkey::generate(&self.lib, name)?;
        let public = sk.export_public()?;
        if public.len() != ek_len {
            return Err(Error::new(
                ErrorKind::InternalProviderFailure,
                "unexpected public key size",
            ));
        }
        let pk = Pkey::from_public(&self.lib, name, &public)?;
        Ok(KeyPair {
            public: Box::new(OsslKey {
                pkey: pk,
                alg,
                kind: KeyKind::Public,
            }),
            private: Box::new(OsslKey {
                pkey: sk,
                alg,
                kind: KeyKind::Private,
            }),
        })
    }

    fn import_encapsulation_key(
        &self,
        grant: &Grant,
        alg: Algorithm,
        ek: &[u8],
    ) -> Result<Box<dyn KeyHandle>, Error> {
        check_grant(grant, OPENSSL, alg, Operation::ImportPublicKey)?;
        let (name, _) = expect_kem(alg)?;
        // NoKitty-side FIPS 203 section 7.2 type and modulus checks, before the provider is called.
        fips203::check_encapsulation_key(alg, ek).map_err(|e| match e {
            EkCheckError::WrongLength { .. } => len_err(),
            EkCheckError::NotMlKem => Error::new(
                ErrorKind::UnsupportedAlgorithm,
                "not an ML-KEM parameter set",
            ),
            EkCheckError::CoefficientOutOfRange(_) => Error::new(
                ErrorKind::InvalidKey,
                "encapsulation key fails the modulus check",
            ),
        })?;
        let pk = Pkey::from_public(&self.lib, name, ek)?;
        Ok(Box::new(OsslKey {
            pkey: pk,
            alg,
            kind: KeyKind::Public,
        }))
    }

    fn import_decapsulation_key_seed(
        &self,
        grant: &Grant,
        alg: Algorithm,
        seed: &MlKemSeed,
    ) -> Result<Box<dyn KeyHandle>, Error> {
        check_grant(grant, OPENSSL, alg, Operation::ImportPrivateKey)?;
        let (name, _) = expect_kem(alg)?;
        let sk = Pkey::from_seed(&self.lib, name, seed.expose_secret())?;
        Ok(Box::new(OsslKey {
            pkey: sk,
            alg,
            kind: KeyKind::Private,
        }))
    }

    fn export_encapsulation_key(
        &self,
        grant: &Grant,
        key: &dyn KeyHandle,
    ) -> Result<Vec<u8>, Error> {
        let k = own_key(key)?;
        check_grant(grant, OPENSSL, k.alg, Operation::ExportPublicKey)?;
        expect_kem(k.alg)?;
        k.pkey.export_public()
    }

    fn export_decapsulation_key_seed(
        &self,
        grant: &Grant,
        key: &dyn KeyHandle,
    ) -> Result<MlKemSeed, Error> {
        let k = own_key(key)?;
        check_grant(grant, OPENSSL, k.alg, Operation::ExportPrivateKey)?;
        expect_kem(k.alg)?;
        if k.kind != KeyKind::Private {
            return Err(Error::new(
                ErrorKind::KeyUsageViolation,
                "not a private key",
            ));
        }
        let seed = k.pkey.export_seed()?;
        Ok(Secret::new(to_array::<64>(seed, "unexpected seed size")?))
    }

    fn encapsulate(
        &self,
        grant: &Grant,
        ek: &dyn KeyHandle,
    ) -> Result<(Vec<u8>, SharedSecret), Error> {
        encapsulate_impl(grant, ek, None)
    }

    fn decapsulate(
        &self,
        grant: &Grant,
        dk: &dyn KeyHandle,
        ct: &[u8],
    ) -> Result<SharedSecret, Error> {
        let k = own_key(dk)?;
        check_grant(grant, OPENSSL, k.alg, Operation::Decapsulate)?;
        let (_, (_, _, ct_len, ss_len)) = expect_kem(k.alg)?;
        if k.kind != KeyKind::Private {
            return Err(Error::new(
                ErrorKind::KeyUsageViolation,
                "decapsulation requires a private key",
            ));
        }
        if ct.len() != ct_len {
            return Err(len_err());
        }
        let ss = k.pkey.decapsulate(ct, ss_len)?;
        Ok(Secret::new(to_array::<32>(ss, "unexpected secret size")?))
    }
}

impl SignatureOps for OpenSslProvider {
    fn generate(&self, grant: &Grant, alg: Algorithm) -> Result<KeyPair, Error> {
        check_grant(grant, OPENSSL, alg, Operation::GenerateKey)?;
        let (name, (pk_len, ..)) = expect_dsa(alg)?;
        let sk = Pkey::generate(&self.lib, name)?;
        let public = sk.export_public()?;
        if public.len() != pk_len {
            return Err(Error::new(
                ErrorKind::InternalProviderFailure,
                "unexpected public key size",
            ));
        }
        let pk = Pkey::from_public(&self.lib, name, &public)?;
        Ok(KeyPair {
            public: Box::new(OsslKey {
                pkey: pk,
                alg,
                kind: KeyKind::Public,
            }),
            private: Box::new(OsslKey {
                pkey: sk,
                alg,
                kind: KeyKind::Private,
            }),
        })
    }

    fn import_verification_key(
        &self,
        grant: &Grant,
        alg: Algorithm,
        pk: &[u8],
    ) -> Result<Box<dyn KeyHandle>, Error> {
        check_grant(grant, OPENSSL, alg, Operation::ImportPublicKey)?;
        let (name, (pk_len, ..)) = expect_dsa(alg)?;
        if pk.len() != pk_len {
            return Err(len_err());
        }
        let key = Pkey::from_public(&self.lib, name, pk)?;
        Ok(Box::new(OsslKey {
            pkey: key,
            alg,
            kind: KeyKind::Public,
        }))
    }

    fn import_signing_key_seed(
        &self,
        grant: &Grant,
        alg: Algorithm,
        seed: &MlDsaSeed,
    ) -> Result<Box<dyn KeyHandle>, Error> {
        check_grant(grant, OPENSSL, alg, Operation::ImportPrivateKey)?;
        let (name, _) = expect_dsa(alg)?;
        let key = Pkey::from_seed(&self.lib, name, seed.expose_secret())?;
        Ok(Box::new(OsslKey {
            pkey: key,
            alg,
            kind: KeyKind::Private,
        }))
    }

    fn export_verification_key(
        &self,
        grant: &Grant,
        key: &dyn KeyHandle,
    ) -> Result<Vec<u8>, Error> {
        let k = own_key(key)?;
        check_grant(grant, OPENSSL, k.alg, Operation::ExportPublicKey)?;
        expect_dsa(k.alg)?;
        k.pkey.export_public()
    }

    fn export_signing_key_seed(
        &self,
        grant: &Grant,
        key: &dyn KeyHandle,
    ) -> Result<MlDsaSeed, Error> {
        let k = own_key(key)?;
        check_grant(grant, OPENSSL, k.alg, Operation::ExportPrivateKey)?;
        expect_dsa(k.alg)?;
        if k.kind != KeyKind::Private {
            return Err(Error::new(
                ErrorKind::KeyUsageViolation,
                "not a private key",
            ));
        }
        let seed = k.pkey.export_seed()?;
        Ok(Secret::new(to_array::<32>(seed, "unexpected seed size")?))
    }

    fn sign(
        &self,
        grant: &Grant,
        sk: &dyn KeyHandle,
        msg: &[u8],
        ctx: &SignatureContext,
    ) -> Result<Vec<u8>, Error> {
        sign_impl(grant, sk, msg, ctx, None)
    }

    fn verify(
        &self,
        grant: &Grant,
        pk: &dyn KeyHandle,
        msg: &[u8],
        ctx: &SignatureContext,
        sig: &[u8],
    ) -> Result<(), Error> {
        let k = own_key(pk)?;
        check_grant(grant, OPENSSL, k.alg, Operation::Verify)?;
        let (_, (_, _, sig_len)) = expect_dsa(k.alg)?;
        // Exact signature length is enforced before the provider is called.
        if sig.len() != sig_len {
            return Err(len_err());
        }
        if k.pkey.verify(msg, ctx.as_bytes(), sig)? {
            Ok(())
        } else {
            Err(Error::new(
                ErrorKind::InvalidSignature,
                "signature verification failed",
            ))
        }
    }
}

impl AeadOps for OpenSslProvider {
    fn generate_key(&self, grant: &Grant, alg: Algorithm) -> Result<Box<dyn KeyHandle>, Error> {
        check_grant(grant, OPENSSL, alg, Operation::GenerateKey)?;
        if alg != Algorithm::Aes256Gcm {
            return Err(Error::new(
                ErrorKind::UnsupportedAlgorithm,
                "not AES-256-GCM",
            ));
        }
        let mut key = [0u8; 32];
        if let Err(e) = ffi::random_bytes(&self.lib, &mut key) {
            // A failed RNG call may have written part of the buffer; do not leave it on the stack.
            key.zeroize();
            return Err(e);
        }
        let k = Secret::new(key);
        key.zeroize();
        Ok(Box::new(AesKey { key: k }))
    }

    fn import_key(
        &self,
        grant: &Grant,
        alg: Algorithm,
        key: &Aes256Key,
    ) -> Result<Box<dyn KeyHandle>, Error> {
        check_grant(grant, OPENSSL, alg, Operation::ImportPrivateKey)?;
        if alg != Algorithm::Aes256Gcm {
            return Err(Error::new(
                ErrorKind::UnsupportedAlgorithm,
                "not AES-256-GCM",
            ));
        }
        Ok(Box::new(AesKey {
            key: Secret::new(*key.expose_secret()),
        }))
    }

    fn seal(
        &self,
        grant: &Grant,
        key: &dyn KeyHandle,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Sealed, Error> {
        let k = own_aes(key)?;
        check_grant(grant, OPENSSL, Algorithm::Aes256Gcm, Operation::Seal)?;
        aead_limits::check_sizes(plaintext.len() as u64, aad.len() as u64).map_err(|_| {
            Error::new(
                ErrorKind::ResourceLimitExceeded,
                "AEAD input exceeds the one-shot limit",
            )
        })?;
        let mut nonce = [0u8; 12];
        ffi::random_bytes(&self.lib, &mut nonce)?;
        let (ciphertext, tag) =
            ffi::gcm_seal(&self.lib, k.key.expose_secret(), &nonce, aad, plaintext)?;
        Ok(Sealed {
            nonce,
            ciphertext,
            tag,
        })
    }

    fn open(
        &self,
        grant: &Grant,
        key: &dyn KeyHandle,
        nonce: &[u8; 12],
        aad: &[u8],
        ct: &[u8],
        tag: &[u8; 16],
    ) -> Result<SecretVec, Error> {
        let k = own_aes(key)?;
        check_grant(grant, OPENSSL, Algorithm::Aes256Gcm, Operation::Open)?;
        aead_limits::check_sizes(ct.len() as u64, aad.len() as u64).map_err(|_| {
            Error::new(
                ErrorKind::ResourceLimitExceeded,
                "AEAD input exceeds the one-shot limit",
            )
        })?;
        let pt = ffi::gcm_open(&self.lib, k.key.expose_secret(), nonce, aad, ct, tag)?;
        Ok(Secret::new(pt))
    }
}

/// `(OpenSSL name, fixed output length or None for XOF)`.
fn digest_spec(alg: Algorithm) -> Option<(&'static str, Option<usize>)> {
    Some(match alg {
        Algorithm::Sha256 => ("SHA2-256", Some(32)),
        Algorithm::Sha384 => ("SHA2-384", Some(48)),
        Algorithm::Sha512 => ("SHA2-512", Some(64)),
        Algorithm::Sha3_256 => ("SHA3-256", Some(32)),
        Algorithm::Sha3_512 => ("SHA3-512", Some(64)),
        Algorithm::Shake128 => ("SHAKE-128", None),
        Algorithm::Shake256 => ("SHAKE-256", None),
        _ => return None,
    })
}

struct OsslHasher {
    digest: Digest,
    fixed: Option<usize>,
}

impl Hasher for OsslHasher {
    fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        self.digest.update(data)
    }
    fn finish(self: Box<Self>, out_len: usize) -> Result<Vec<u8>, Error> {
        let this = *self;
        match this.fixed {
            Some(n) if n == out_len => this.digest.finish_fixed(n),
            Some(_) => Err(len_err()),
            None => {
                if out_len == 0 || out_len as u64 > aead_limits::NOKITTY_ONE_SHOT_MAX {
                    return Err(Error::new(
                        ErrorKind::ResourceLimitExceeded,
                        "XOF output length",
                    ));
                }
                this.digest.finish_xof(out_len)
            }
        }
    }
}

impl DigestOps for OpenSslProvider {
    fn hasher(&self, grant: &Grant, alg: Algorithm) -> Result<Box<dyn Hasher>, Error> {
        check_grant(grant, OPENSSL, alg, Operation::Digest)?;
        let (name, fixed) =
            digest_spec(alg).ok_or(Error::new(ErrorKind::UnsupportedAlgorithm, "not a digest"))?;
        Ok(Box::new(OsslHasher {
            digest: Digest::new(&self.lib, name)?,
            fixed,
        }))
    }
}

fn hkdf_spec(alg: Algorithm) -> Option<(&'static str, usize)> {
    Some(match alg {
        Algorithm::HkdfSha256 => ("SHA2-256", 32),
        Algorithm::HkdfSha384 => ("SHA2-384", 48),
        Algorithm::HkdfSha512 => ("SHA2-512", 64),
        _ => return None,
    })
}

impl KdfOps for OpenSslProvider {
    fn hkdf(
        &self,
        grant: &Grant,
        alg: Algorithm,
        ikm: &[u8],
        salt: &[u8],
        info: &[u8],
        out_len: usize,
    ) -> Result<SecretVec, Error> {
        check_grant(grant, OPENSSL, alg, Operation::Derive)?;
        let (digest, hlen) =
            hkdf_spec(alg).ok_or(Error::new(ErrorKind::UnsupportedAlgorithm, "not HKDF"))?;
        // RFC 5869 section 2.3: L <= 255 * HashLen. Zero-length output is rejected.
        if out_len == 0 || out_len > 255 * hlen {
            return Err(Error::new(
                ErrorKind::InvalidInputLength,
                "HKDF output length",
            ));
        }
        let okm = ffi::hkdf(&self.lib, digest, ikm, salt, info, out_len)?;
        Ok(Secret::new(okm))
    }
}

mod selftest;
