//! Facade enforcement model (`PUBLIC_API.md` §3, `PROVIDER_CONTRACT.md` §6).
//!
//! Shows the only legal call path: caller -> policy evaluation -> grant ->
//! the single provider bound to the algorithm. No provider search at call
//! time, no retry on another provider, no fallback algorithm.

use crate::contract::{KeyHandle, Provider, SharedSecret, SignatureContext};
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
}
