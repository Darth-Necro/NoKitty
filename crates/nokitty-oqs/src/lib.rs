//! `nokitty-oqs`: the liboqs **research** provider.
//!
//! Provider class [`ProviderClass::Research`]: it can only be authorized by a Research-mode policy and is never
//! part of any operational policy (`OPUS_TO_SONNET_CONTRACT.md` section 12). liboqs states that it is not
//! recommended for production use or for protecting sensitive data; two upstream defects found while building
//! this crate (SLH-DSA verify ignores the signature length, F1; RNG failure calls `exit()`, F2) are mitigated here
//! only partially: lengths are enforced before every call, while the process-exit behavior cannot be caught.
//!
//! Scope: ML-KEM-512/768/1024 and ML-DSA-44/65/87 (pure mode, context string always passed). Deliberately absent:
//! every non-FIPS algorithm, SLH-DSA, hybrids, and liboqs' own OpenSSL integration. Seeds: liboqs retains no seed,
//! so ML-DSA seed import and every seed export of a generated key report `UnsupportedOperation`; ML-KEM seed
//! import uses liboqs' derandomized key generation and remembers the seed it was given.
mod ffi;

use ffi::{Kem, Sig};
use nokitty_core::errors::{Error, ErrorKind};
use nokitty_core::fips203::{self, EkCheckError};
use nokitty_core::ids::{Algorithm, Operation};
use nokitty_core::policy::{Grant, LIBOQS, ProviderClass, ProviderId, Version};
use nokitty_core::provider::{
    CONTRACT_VERSION, KemOps, KeyHandle, KeyKind, KeyPair, MlDsaSeed, MlKemSeed, Provider,
    ProviderIdentity, Secret, SharedSecret, SignatureContext, SignatureOps, check_grant,
};
use nokitty_core::sizes;
use std::any::Any;
use std::sync::Arc;
use zeroize::Zeroize;

mod selftest;

/// liboqs identifier for each supported algorithm.
fn oqs_name(alg: Algorithm) -> Option<&'static str> {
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

pub(crate) const KEMS: [Algorithm; 3] = [
    Algorithm::MlKem512,
    Algorithm::MlKem768,
    Algorithm::MlKem1024,
];
pub(crate) const DSAS: [Algorithm; 3] =
    [Algorithm::MlDsa44, Algorithm::MlDsa65, Algorithm::MlDsa87];

fn is_kem(a: Algorithm) -> bool {
    KEMS.contains(&a)
}

fn is_dsa(a: Algorithm) -> bool {
    DSAS.contains(&a)
}

/// A liboqs key. `secret` holds the expanded secret key for private handles and is empty for public ones.
struct OqsKey {
    alg: Algorithm,
    kind: KeyKind,
    public: Vec<u8>,
    secret: Secret<Vec<u8>>,
    seed: Option<MlKemSeed>,
}

impl KeyHandle for OqsKey {
    fn algorithm(&self) -> Algorithm {
        self.alg
    }
    fn provider(&self) -> ProviderId {
        LIBOQS
    }
    fn kind(&self) -> KeyKind {
        self.kind
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

fn own_key(h: &dyn KeyHandle) -> Result<&OqsKey, Error> {
    if h.provider() != LIBOQS {
        return Err(Error::new(
            ErrorKind::ProviderMismatch,
            "key belongs to another provider",
        ));
    }
    h.as_any().downcast_ref::<OqsKey>().ok_or(Error::new(
        ErrorKind::ProviderMismatch,
        "key is not a liboqs key",
    ))
}

fn len_err() -> Error {
    Error::new(ErrorKind::InvalidInputLength, "input has the wrong length")
}

/// The liboqs research provider.
#[derive(Debug)]
pub struct OqsProvider {
    identity: ProviderIdentity,
    capabilities: Vec<(Algorithm, Operation)>,
}

impl OqsProvider {
    /// Initialize liboqs, read its runtime version and run the self-tests; only passing capabilities are reported.
    ///
    /// # Errors
    /// `ProviderInitialization` if the version cannot be read or no self-test passes.
    pub fn initialize() -> Result<Arc<OqsProvider>, Error> {
        let (a, b, c) = ffi::init_and_version().ok_or(Error::new(
            ErrorKind::ProviderInitialization,
            "cannot parse the liboqs version",
        ))?;
        let mut p = OqsProvider {
            identity: ProviderIdentity {
                id: LIBOQS,
                implementation: "liboqs",
                implementation_version: Version(a, b, c),
                contract_version: CONTRACT_VERSION,
                class: ProviderClass::Research,
                build_info: format!("runtime {a}.{b}.{c}"),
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

impl Provider for OqsProvider {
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
}

fn kem_for(alg: Algorithm) -> Result<Kem, Error> {
    match oqs_name(alg) {
        Some(n) if is_kem(alg) => Kem::new(n),
        _ => Err(Error::new(
            ErrorKind::UnsupportedAlgorithm,
            "not an ML-KEM parameter set",
        )),
    }
}

fn sig_for(alg: Algorithm) -> Result<Sig, Error> {
    match oqs_name(alg) {
        Some(n) if is_dsa(alg) => Sig::new(n),
        _ => Err(Error::new(
            ErrorKind::UnsupportedAlgorithm,
            "not an ML-DSA parameter set",
        )),
    }
}

fn to_array<const N: usize>(mut v: Vec<u8>) -> Result<[u8; N], Error> {
    let r = <[u8; N]>::try_from(v.as_slice())
        .map_err(|_| Error::new(ErrorKind::InternalProviderFailure, "unexpected size"));
    v.zeroize();
    r
}

impl KemOps for OqsProvider {
    fn generate(&self, grant: &Grant, alg: Algorithm) -> Result<KeyPair, Error> {
        check_grant(grant, LIBOQS, alg, Operation::GenerateKey)?;
        let kem = kem_for(alg)?;
        let (pk, sk) = kem.keypair()?;
        Ok(KeyPair {
            public: Box::new(OqsKey {
                alg,
                kind: KeyKind::Public,
                public: pk.clone(),
                secret: Secret::new(Vec::new()),
                seed: None,
            }),
            private: Box::new(OqsKey {
                alg,
                kind: KeyKind::Private,
                public: pk,
                secret: Secret::new(sk),
                seed: None,
            }),
        })
    }

    fn import_encapsulation_key(
        &self,
        grant: &Grant,
        alg: Algorithm,
        ek: &[u8],
    ) -> Result<Box<dyn KeyHandle>, Error> {
        check_grant(grant, LIBOQS, alg, Operation::ImportPublicKey)?;
        kem_for(alg)?;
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
        Ok(Box::new(OqsKey {
            alg,
            kind: KeyKind::Public,
            public: ek.to_vec(),
            secret: Secret::new(Vec::new()),
            seed: None,
        }))
    }

    fn import_decapsulation_key_seed(
        &self,
        grant: &Grant,
        alg: Algorithm,
        seed: &MlKemSeed,
    ) -> Result<Box<dyn KeyHandle>, Error> {
        check_grant(grant, LIBOQS, alg, Operation::ImportPrivateKey)?;
        let kem = kem_for(alg)?;
        let (pk, sk) = kem.keypair_from_seed(seed.expose_secret())?;
        Ok(Box::new(OqsKey {
            alg,
            kind: KeyKind::Private,
            public: pk,
            secret: Secret::new(sk),
            seed: Some(Secret::new(*seed.expose_secret())),
        }))
    }

    fn export_encapsulation_key(
        &self,
        grant: &Grant,
        key: &dyn KeyHandle,
    ) -> Result<Vec<u8>, Error> {
        let k = own_key(key)?;
        check_grant(grant, LIBOQS, k.alg, Operation::ExportPublicKey)?;
        kem_for(k.alg)?;
        Ok(k.public.clone())
    }

    fn export_decapsulation_key_seed(
        &self,
        grant: &Grant,
        key: &dyn KeyHandle,
    ) -> Result<MlKemSeed, Error> {
        let k = own_key(key)?;
        check_grant(grant, LIBOQS, k.alg, Operation::ExportPrivateKey)?;
        kem_for(k.alg)?;
        if k.kind != KeyKind::Private {
            return Err(Error::new(
                ErrorKind::KeyUsageViolation,
                "not a private key",
            ));
        }
        k.seed
            .as_ref()
            .map(|s| Secret::new(*s.expose_secret()))
            .ok_or(Error::new(
                ErrorKind::UnsupportedOperation,
                "liboqs does not retain the seed of a generated key",
            ))
    }

    fn encapsulate(
        &self,
        grant: &Grant,
        ek: &dyn KeyHandle,
    ) -> Result<(Vec<u8>, SharedSecret), Error> {
        let k = own_key(ek)?;
        check_grant(grant, LIBOQS, k.alg, Operation::Encapsulate)?;
        let kem = kem_for(k.alg)?;
        let (ct, ss) = kem.encaps(&k.public)?;
        Ok((ct, Secret::new(to_array::<32>(ss)?)))
    }

    fn decapsulate(
        &self,
        grant: &Grant,
        dk: &dyn KeyHandle,
        ct: &[u8],
    ) -> Result<SharedSecret, Error> {
        let k = own_key(dk)?;
        check_grant(grant, LIBOQS, k.alg, Operation::Decapsulate)?;
        let kem = kem_for(k.alg)?;
        if k.kind != KeyKind::Private {
            return Err(Error::new(
                ErrorKind::KeyUsageViolation,
                "decapsulation requires a private key",
            ));
        }
        if ct.len() != kem.sizes().ct {
            return Err(len_err());
        }
        let ss = kem.decaps(ct, k.secret.expose_secret())?;
        Ok(Secret::new(to_array::<32>(ss)?))
    }
}

impl SignatureOps for OqsProvider {
    fn generate(&self, grant: &Grant, alg: Algorithm) -> Result<KeyPair, Error> {
        check_grant(grant, LIBOQS, alg, Operation::GenerateKey)?;
        let sig = sig_for(alg)?;
        let (pk, sk) = sig.keypair()?;
        Ok(KeyPair {
            public: Box::new(OqsKey {
                alg,
                kind: KeyKind::Public,
                public: pk.clone(),
                secret: Secret::new(Vec::new()),
                seed: None,
            }),
            private: Box::new(OqsKey {
                alg,
                kind: KeyKind::Private,
                public: pk,
                secret: Secret::new(sk),
                seed: None,
            }),
        })
    }

    fn import_verification_key(
        &self,
        grant: &Grant,
        alg: Algorithm,
        pk: &[u8],
    ) -> Result<Box<dyn KeyHandle>, Error> {
        check_grant(grant, LIBOQS, alg, Operation::ImportPublicKey)?;
        let sig = sig_for(alg)?;
        if pk.len() != sig.sizes().pk {
            return Err(len_err());
        }
        Ok(Box::new(OqsKey {
            alg,
            kind: KeyKind::Public,
            public: pk.to_vec(),
            secret: Secret::new(Vec::new()),
            seed: None,
        }))
    }

    fn import_signing_key_seed(
        &self,
        grant: &Grant,
        alg: Algorithm,
        _seed: &MlDsaSeed,
    ) -> Result<Box<dyn KeyHandle>, Error> {
        check_grant(grant, LIBOQS, alg, Operation::ImportPrivateKey)?;
        sig_for(alg)?;
        Err(Error::new(
            ErrorKind::UnsupportedOperation,
            "liboqs has no seed-based ML-DSA key generation",
        ))
    }

    fn export_verification_key(
        &self,
        grant: &Grant,
        key: &dyn KeyHandle,
    ) -> Result<Vec<u8>, Error> {
        let k = own_key(key)?;
        check_grant(grant, LIBOQS, k.alg, Operation::ExportPublicKey)?;
        sig_for(k.alg)?;
        Ok(k.public.clone())
    }

    fn export_signing_key_seed(
        &self,
        grant: &Grant,
        key: &dyn KeyHandle,
    ) -> Result<MlDsaSeed, Error> {
        let k = own_key(key)?;
        check_grant(grant, LIBOQS, k.alg, Operation::ExportPrivateKey)?;
        sig_for(k.alg)?;
        Err(Error::new(
            ErrorKind::UnsupportedOperation,
            "liboqs does not retain an ML-DSA seed",
        ))
    }

    fn sign(
        &self,
        grant: &Grant,
        sk: &dyn KeyHandle,
        msg: &[u8],
        ctx: &SignatureContext,
    ) -> Result<Vec<u8>, Error> {
        let k = own_key(sk)?;
        check_grant(grant, LIBOQS, k.alg, Operation::Sign)?;
        let sig = sig_for(k.alg)?;
        if k.kind != KeyKind::Private {
            return Err(Error::new(
                ErrorKind::KeyUsageViolation,
                "signing requires a private key",
            ));
        }
        sig.sign(msg, ctx.as_bytes(), k.secret.expose_secret())
    }

    fn verify(
        &self,
        grant: &Grant,
        pk: &dyn KeyHandle,
        msg: &[u8],
        ctx: &SignatureContext,
        signature: &[u8],
    ) -> Result<(), Error> {
        let k = own_key(pk)?;
        check_grant(grant, LIBOQS, k.alg, Operation::Verify)?;
        let sig = sig_for(k.alg)?;
        let (_, _, sig_len) = sizes::mldsa_sizes(k.alg)
            .ok_or(Error::new(ErrorKind::UnsupportedAlgorithm, "not ML-DSA"))?;
        if signature.len() != sig_len {
            return Err(len_err());
        }
        if sig.verify(msg, ctx.as_bytes(), signature, &k.public)? {
            Ok(())
        } else {
            Err(Error::new(
                ErrorKind::InvalidSignature,
                "signature verification failed",
            ))
        }
    }
}
