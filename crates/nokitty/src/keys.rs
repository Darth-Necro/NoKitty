//! Typed key wrappers (`PUBLIC_API.md` §2). None of the secret-capability types is `Clone`; none has `serde`;
//! `Debug` is redacted. The algorithm a key is bound to is fixed at creation or import and is the only source of
//! the algorithm in later operations.
//!
//! **Lifecycle (`KEY_LIFECYCLE.md`, NK-INV-014).** Every key carries its lifecycle state. The facade creates a
//! key in `Generated` and takes the `Generated -> Active` edge as the owner before returning it. Later
//! transitions go through [`nokitty_core::key_lifecycle::transition`] with [`Actor::Owner`], are applied with
//! one atomic compare-and-swap, and are monotone: no state returns to `Active`. Every operation reads the
//! current state into the policy request, so the policy's state gate (`KeyState::permits`) decides, before any
//! provider call, what a `Retired`, `Revoked`, `Compromised` or `Destroyed` key may still do. There is no
//! other path from a key to a grant.
//!
//! Compile-time guarantees (NK-INV-007, NK-INV-009). A private or symmetric key cannot be duplicated, so one
//! state and one AEAD budget cover every use of it:
//!
//! ```compile_fail,E0277
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<nokitty::SigningKey>();
//! ```
//!
//! ```compile_fail,E0277
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<nokitty::DecapsulationKey>();
//! ```
//!
//! ```compile_fail,E0277
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<nokitty::AeadKey>();
//! ```
//!
//! Keys come only from the facade; a caller cannot build one around an arbitrary handle or reset a budget:
//!
//! ```compile_fail,E0624
//! fn forge(h: Box<dyn nokitty_core::provider::KeyHandle>) -> nokitty::SigningKey {
//!     nokitty::SigningKey::new(h, nokitty_core::policy::KeyOrigin::Generated)
//! }
//! ```
//!
//! ```compile_fail,E0616
//! fn budget(k: &nokitty::AeadKey) -> &nokitty_core::aead_limits::InvocationBudget {
//!     &k.budget
//! }
//! ```
//!
//! ```compile_fail,E0616
//! fn sealable(s: nokitty::KemSharedSecret) -> bool {
//!     s.origin == nokitty_core::policy::KeyOrigin::Generated
//! }
//! ```
//!
//! AEAD lengths are fixed by type (`VERIFICATION_STRATEGY.md` N-1, N-6): a truncated tag, a short nonce or a
//! short key cannot be passed to `open` or `import_key`.
//!
//! ```compile_fail,E0308
//! let s = nokitty::Sealed { nonce: [0u8; 12], ciphertext: Vec::new(), tag: [0u8; 15] };
//! ```
//!
//! ```compile_fail,E0308
//! let s = nokitty::Sealed { nonce: [0u8; 11], ciphertext: Vec::new(), tag: [0u8; 16] };
//! ```
//!
//! ```compile_fail,E0308
//! let k: nokitty::Aes256Key = nokitty::Secret::new([0u8; 31]);
//! ```

use nokitty_core::aead_limits::InvocationBudget;
use nokitty_core::errors::{Error, ErrorKind};
use nokitty_core::ids::Algorithm;
use nokitty_core::key_lifecycle::{Actor, KeyState, LifecycleError, transition};
use nokitty_core::policy::{KeyContext, KeyOrigin};
use nokitty_core::provider::{KeyHandle, SharedSecret};
use std::fmt;
use std::sync::atomic::{AtomicU8, Ordering};

const STATES: [KeyState; 7] = [
    KeyState::Generated,
    KeyState::Active,
    KeyState::Retiring,
    KeyState::Retired,
    KeyState::Revoked,
    KeyState::Compromised,
    KeyState::Destroyed,
];

fn encode_state(s: KeyState) -> u8 {
    // `STATES` lists every variant, so the search always succeeds; the fallback is the most restrictive state.
    STATES
        .iter()
        .position(|&x| x == s)
        .and_then(|i| u8::try_from(i).ok())
        .unwrap_or(6)
}

fn decode_state(v: u8) -> KeyState {
    // An out-of-range value cannot be stored (only `encode_state` writes); fail closed if it ever were.
    STATES
        .get(usize::from(v))
        .copied()
        .unwrap_or(KeyState::Destroyed)
}

/// Atomic lifecycle state of one key object.
pub(crate) struct StateCell(AtomicU8);

impl StateCell {
    /// A new key: created in `Generated`, then activated by the owner. If the state machine ever refused that
    /// edge, the key would stay `Generated`, which permits no cryptographic operation (fail closed).
    fn activated() -> Self {
        let s = transition(KeyState::Generated, KeyState::Active, Actor::Owner)
            .unwrap_or(KeyState::Generated);
        StateCell(AtomicU8::new(encode_state(s)))
    }

    fn get(&self) -> KeyState {
        decode_state(self.0.load(Ordering::Acquire))
    }

    fn transition(&self, to: KeyState) -> Result<KeyState, Error> {
        let mut cur = self.0.load(Ordering::Acquire);
        loop {
            let from = decode_state(cur);
            let next = transition(from, to, Actor::Owner).map_err(lifecycle_error)?;
            match self.0.compare_exchange_weak(
                cur,
                encode_state(next),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next),
                Err(seen) => cur = seen,
            }
        }
    }
}

fn lifecycle_error(e: LifecycleError) -> Error {
    match e {
        LifecycleError::ProhibitedTransition { .. } => Error::new(
            ErrorKind::KeyStateViolation,
            "the lifecycle has no such transition",
        ),
        LifecycleError::UnauthorizedActor { .. } => Error::new(
            ErrorKind::KeyStateViolation,
            "the owner may not take this lifecycle transition",
        ),
    }
}

macro_rules! lifecycle_methods {
    () => {
        /// The algorithm this key is bound to.
        #[must_use]
        pub fn algorithm(&self) -> Algorithm {
            self.handle.algorithm()
        }

        /// The key's current lifecycle state.
        #[must_use]
        pub fn state(&self) -> KeyState {
            self.state.get()
        }

        /// Move the key to `to` as its owner (`KEY_LIFECYCLE.md` §3). Returns the new state.
        ///
        /// # Errors
        /// `KeyStateViolation` when the state machine has no such edge (for example any return to `Active`)
        /// or the owner may not take it.
        pub fn transition(&self, to: KeyState) -> Result<KeyState, Error> {
            self.state.transition(to)
        }

        pub(crate) fn key_context(&self) -> KeyContext {
            KeyContext {
                algorithm: self.handle.algorithm(),
                state: self.state.get(),
                origin: self.origin,
            }
        }
    };
}

macro_rules! typed_key {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        pub struct $name {
            pub(crate) handle: Box<dyn KeyHandle>,
            pub(crate) origin: KeyOrigin,
            state: StateCell,
        }

        impl $name {
            pub(crate) fn new(handle: Box<dyn KeyHandle>, origin: KeyOrigin) -> Self {
                Self { handle, origin, state: StateCell::activated() }
            }

            lifecycle_methods!();
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name))
                    .field("algorithm", &self.handle.algorithm())
                    .field("state", &self.state.get())
                    .finish_non_exhaustive()
            }
        }
    };
}

typed_key!(/// ML-DSA signing key (private). Not `Clone`.
    SigningKey);
typed_key!(/// ML-DSA verification key (public).
    VerifyingKey);
typed_key!(/// ML-KEM encapsulation key (public).
    EncapsulationKey);
typed_key!(/// ML-KEM decapsulation key (private). Not `Clone`.
    DecapsulationKey);

/// A freshly generated ML-DSA key pair.
#[derive(Debug)]
pub struct SignatureKeyPair {
    /// Private signing key.
    pub signing: SigningKey,
    /// Public verification key.
    pub verifying: VerifyingKey,
}

/// A freshly generated ML-KEM key pair.
#[derive(Debug)]
pub struct KemKeyPair {
    /// Private decapsulation key.
    pub decapsulation: DecapsulationKey,
    /// Public encapsulation key.
    pub encapsulation: EncapsulationKey,
}

/// AES-256-GCM key with its in-process invocation budget (NK-INV-009, `AUTHENTICATED_ENCRYPTION.md` §2).
/// Not `Clone` and not exportable, so one budget covers every use of the key object.
pub struct AeadKey {
    pub(crate) handle: Box<dyn KeyHandle>,
    pub(crate) origin: KeyOrigin,
    pub(crate) budget: InvocationBudget,
    state: StateCell,
}

impl AeadKey {
    pub(crate) fn new(
        handle: Box<dyn KeyHandle>,
        origin: KeyOrigin,
        budget: InvocationBudget,
    ) -> Self {
        Self {
            handle,
            origin,
            budget,
            state: StateCell::activated(),
        }
    }

    lifecycle_methods!();

    /// Seal invocations reserved so far against this key's budget.
    #[must_use]
    pub fn invocations_used(&self) -> u64 {
        self.budget.used()
    }
}

impl fmt::Debug for AeadKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AeadKey")
            .field("algorithm", &self.handle.algorithm())
            .field("state", &self.state.get())
            .finish_non_exhaustive()
    }
}

/// The 32-byte ML-KEM shared secret, together with where it came from.
///
/// Only [`Kem::encapsulate`](crate::Kem::encapsulate) and [`Kem::decapsulate`](crate::Kem::decapsulate) create
/// one; it has no public constructor, is not `Clone`, and [`Kdf::derive_aead_key`](crate::Kdf::derive_aead_key)
/// consumes it. That is what lets the facade give a sealing budget to a derived AEAD key soundly:
///
/// * an **encapsulation** secret is fresh output of the provider DRBG, and consuming it yields exactly one AEAD
///   key object from it, so that object's in-process budget is the key's whole budget. Keys derived from it
///   have origin `Generated` and may seal under the default policy;
/// * a **decapsulation** secret is reproducible (the same ciphertext decapsulates to the same secret any
///   number of times), so keys derived from it have origin `Imported`: they may open, and seal only under a
///   policy with `allow_seal_with_imported_symmetric_key` (`AUTHENTICATED_ENCRYPTION.md` §2.4).
///
/// Bytes from anywhere else can reach HKDF through [`Kdf::derive`](crate::Kdf::derive) or become an AEAD key
/// through [`Aead::import_key`](crate::Aead::import_key), both of which are `Imported` for budget purposes.
///
/// ```compile_fail
/// // No public constructor: arbitrary bytes cannot pose as a fresh encapsulation secret.
/// let s = nokitty::KemSharedSecret { secret: nokitty::Secret::new([0u8; 32]), origin: todo!() };
/// ```
///
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<nokitty::KemSharedSecret>();
/// ```
pub struct KemSharedSecret {
    pub(crate) secret: SharedSecret,
    pub(crate) origin: KeyOrigin,
}

impl KemSharedSecret {
    /// The secret bytes. Explicit, greppable access.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8; 32] {
        self.secret.expose_secret()
    }

    /// The secret as input keying material for [`Kdf::derive`](crate::Kdf::derive).
    #[must_use]
    pub fn as_ikm(&self) -> &SharedSecret {
        &self.secret
    }

    /// `true` for the output of encapsulation, `false` for the output of decapsulation.
    #[must_use]
    pub fn is_from_encapsulation(&self) -> bool {
        self.origin == KeyOrigin::Generated
    }
}

impl fmt::Debug for KemSharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KemSharedSecret")
            .field("from_encapsulation", &self.is_from_encapsulation())
            .finish_non_exhaustive()
    }
}
