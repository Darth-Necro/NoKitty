//! Facade enforcement model (`PUBLIC_API.md` §3, `PROVIDER_CONTRACT.md` §6).
//!
//! Shows the only legal call path: caller -> policy evaluation -> grant ->
//! the single provider bound to the algorithm. No provider search at call
//! time, no retry on another provider, no fallback algorithm.

use crate::aead_limits::{self, InvocationBudget, LimitError};
use crate::contract::{KeyHandle, Provider, Sealed, SecretVec, SharedSecret, SignatureContext};
use crate::errors::{Error, ErrorKind};
use crate::ids::{Algorithm, Operation};
use crate::key_lifecycle::KeyState;
use crate::policy::{Decision, KeyContext, KeyOrigin, Policy, ProviderDescriptor, Request};
use std::sync::Arc;

/// A bound context: one validated policy, one provider per algorithm,
/// fixed at construction (implementation agility happens here, explicitly).
pub struct Context {
    policy: Policy,
    providers: Vec<Arc<dyn Provider>>,
}

/// Public key wrapper the facade hands to callers.
pub struct PublicKey {
    /// Provider-owned handle.
    pub handle: Box<dyn KeyHandle>,
    /// Lifecycle state (v0.1: in-memory keys are Active).
    pub state: KeyState,
    /// Origin.
    pub origin: KeyOrigin,
}

/// AES-256-GCM key wrapper (`PUBLIC_API.md` §2 `AeadKey`). It owns the per-key
/// SP 800-38D invocation budget (`AUTHENTICATED_ENCRYPTION.md` §2) and is not `Clone`,
/// so one budget covers every use of the key in the process.
pub struct AeadKey {
    /// Provider-owned handle.
    pub handle: Box<dyn KeyHandle>,
    /// Lifecycle state.
    pub state: KeyState,
    /// Origin (imported keys cannot seal by default, `POLICY_ENGINE.md`).
    pub origin: KeyOrigin,
    /// Invocation budget, reserved before every provider `seal` call.
    pub budget: InvocationBudget,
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
    /// Construct. Providers whose contract major version differs are refused.
    pub fn new(policy: Policy, providers: Vec<Arc<dyn Provider>>) -> Result<Self, Error> {
        for p in &providers {
            if p.identity().contract_version.major != crate::contract::CONTRACT_VERSION.major {
                return Err(Error::new(
                    ErrorKind::ProviderInitialization,
                    "contract major version mismatch",
                ));
            }
        }
        Ok(Context { policy, providers })
    }

    /// Deterministic binding: the first provider, in POLICY order, that the
    /// policy authorizes for this algorithm. Capability is NOT consulted here,
    /// so an authorized-but-incapable first provider yields an error rather
    /// than silently shifting work to a second provider.
    pub fn bound_provider(&self, alg: Algorithm) -> Result<&Arc<dyn Provider>, Error> {
        let _ = alg; // v0.1: binding is per-policy provider order, identical for all algorithms
        for req in &self.policy.document().providers {
            if let Some(p) = self.providers.iter().find(|p| p.identity().id == req.id) {
                return Ok(p);
            }
        }
        Err(Error::new(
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
    ) -> Result<crate::policy::Grant, Error> {
        let d = descriptor(p);
        match self.policy.evaluate(&Request {
            algorithm: alg,
            operation: op,
            provider: &d,
            key,
            now: None,
        }) {
            Decision::Allow(g) => Ok(g),
            Decision::Deny(r) => Err(Error::new(
                ErrorKind::from(r),
                "policy evaluation denied the request",
            )),
        }
    }

    /// Encapsulate to a public key. The algorithm comes from the key handle,
    /// which was bound to its algorithm at import (never from message metadata).
    pub fn encapsulate(&self, ek: &PublicKey) -> Result<(Vec<u8>, SharedSecret), Error> {
        let alg = ek.handle.algorithm();
        let p = self.bound_provider(alg)?;
        if ek.handle.provider() != p.identity().id {
            return Err(Error::new(
                ErrorKind::ProviderMismatch,
                "key handle from another provider",
            ));
        }
        let grant = self.authorize(
            p.as_ref(),
            alg,
            Operation::Encapsulate,
            Some(KeyContext {
                algorithm: alg,
                state: ek.state,
                origin: ek.origin,
            }),
        )?;
        let kem = p.kem().ok_or(Error::new(
            ErrorKind::UnsupportedAlgorithm,
            "provider has no KEM",
        ))?;
        kem.encapsulate(&grant, ek.handle.as_ref())
            .map_err(|e| match e.kind() {
                // Normalize: provider faults stay faults; never retried elsewhere.
                ErrorKind::InvalidKey | ErrorKind::InvalidInputLength => e,
                ErrorKind::PolicyDenied => e,
                _ => Error::new(ErrorKind::InternalProviderFailure, "encapsulation failed"),
            })
    }

    /// Verify. `expected` is the algorithm the caller's protocol requires; a key
    /// of any other algorithm is refused before the provider is reached.
    pub fn verify(
        &self,
        expected: Algorithm,
        pk: &PublicKey,
        msg: &[u8],
        ctx: &SignatureContext,
        sig: &[u8],
    ) -> Result<(), Error> {
        let alg = pk.handle.algorithm();
        if alg != expected {
            return Err(Error::new(
                ErrorKind::KeyUsageViolation,
                "key algorithm differs from expected algorithm",
            ));
        }
        if let Some(n) = crate::sizes::signature_len(alg)
            && sig.len() != n
        {
            return Err(Error::new(
                ErrorKind::InvalidSignature,
                "signature length mismatch",
            ));
        }
        let p = self.bound_provider(alg)?;
        let grant = self.authorize(
            p.as_ref(),
            alg,
            Operation::Verify,
            Some(KeyContext {
                algorithm: alg,
                state: pk.state,
                origin: pk.origin,
            }),
        )?;
        let s = p.signature().ok_or(Error::new(
            ErrorKind::UnsupportedAlgorithm,
            "provider has no signatures",
        ))?;
        match s.verify(&grant, pk.handle.as_ref(), msg, ctx, sig) {
            Ok(()) => Ok(()),
            // Every provider failure during verification is a verification
            // failure for the caller: never success (NK-INV-006).
            Err(e) if e.kind() == ErrorKind::PolicyDenied => Err(e),
            Err(_) => Err(Error::new(
                ErrorKind::InvalidSignature,
                "signature verification failed",
            )),
        }
    }

    fn aead_key_checks(&self, key: &AeadKey) -> Result<(Algorithm, &Arc<dyn Provider>), Error> {
        let alg = key.handle.algorithm();
        if alg != Algorithm::Aes256Gcm {
            return Err(Error::new(
                ErrorKind::KeyUsageViolation,
                "key is not an AES-256-GCM key",
            ));
        }
        let p = self.bound_provider(alg)?;
        if key.handle.provider() != p.identity().id {
            return Err(Error::new(
                ErrorKind::ProviderMismatch,
                "key handle from another provider",
            ));
        }
        Ok((alg, p))
    }

    /// AEAD seal (`PUBLIC_API.md` §3): algorithm from the key, size checks, policy,
    /// budget reservation, exactly one provider call. The nonce is chosen by the
    /// provider; there is no nonce parameter.
    pub fn seal(&self, key: &AeadKey, aad: &[u8], plaintext: &[u8]) -> Result<Sealed, Error> {
        let (alg, p) = self.aead_key_checks(key)?;
        aead_limits::check_sizes(plaintext.len() as u64, aad.len() as u64).map_err(limit_error)?;
        let grant = self.authorize(
            p.as_ref(),
            alg,
            Operation::Seal,
            Some(KeyContext {
                algorithm: alg,
                state: key.state,
                origin: key.origin,
            }),
        )?;
        let ops = p.aead().ok_or(Error::new(
            ErrorKind::UnsupportedAlgorithm,
            "provider has no AEAD",
        ))?;
        // Reserved before the call and never returned, even if the call fails.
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

    /// AEAD open (NK-INV-005). Nonce and tag sizes are fixed by the `Sealed` type, so a
    /// truncated tag cannot be expressed. Plaintext is returned only from a successful
    /// provider call; every provider failure is `AuthenticationFailed` with one fixed
    /// context (`ERROR_CONTRACT.md` §3 rule 3). A success whose plaintext length differs
    /// from the ciphertext length is a provider fault: the plaintext is dropped, never
    /// returned.
    pub fn open(&self, key: &AeadKey, sealed: &Sealed, aad: &[u8]) -> Result<SecretVec, Error> {
        let (alg, p) = self.aead_key_checks(key)?;
        aead_limits::check_sizes(sealed.ciphertext.len() as u64, aad.len() as u64)
            .map_err(limit_error)?;
        let grant = self.authorize(
            p.as_ref(),
            alg,
            Operation::Open,
            Some(KeyContext {
                algorithm: alg,
                state: key.state,
                origin: key.origin,
            }),
        )?;
        let ops = p.aead().ok_or(Error::new(
            ErrorKind::UnsupportedAlgorithm,
            "provider has no AEAD",
        ))?;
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
