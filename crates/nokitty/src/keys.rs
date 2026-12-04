//! Typed key wrappers (`PUBLIC_API.md` §2). None of the secret-capability types is `Clone`; none has `serde`;
//! `Debug` is redacted. The algorithm a key is bound to is fixed at creation or import and is the only source of
//! the algorithm in later operations.

use nokitty_core::aead_limits::InvocationBudget;
use nokitty_core::ids::Algorithm;
use nokitty_core::key_lifecycle::KeyState;
use nokitty_core::policy::{KeyContext, KeyOrigin};
use nokitty_core::provider::KeyHandle;
use std::fmt;

macro_rules! typed_key {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        pub struct $name {
            pub(crate) handle: Box<dyn KeyHandle>,
            pub(crate) origin: KeyOrigin,
        }

        impl $name {
            pub(crate) fn new(handle: Box<dyn KeyHandle>, origin: KeyOrigin) -> Self {
                Self { handle, origin }
            }

            /// The algorithm this key is permanently bound to.
            #[must_use]
            pub fn algorithm(&self) -> Algorithm {
                self.handle.algorithm()
            }

            pub(crate) fn key_context(&self) -> KeyContext {
                KeyContext {
                    algorithm: self.handle.algorithm(),
                    state: KeyState::Active,
                    origin: self.origin,
                }
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name))
                    .field("algorithm", &self.handle.algorithm())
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

/// A generated signature key pair.
#[derive(Debug)]
pub struct SignatureKeyPair {
    /// Private half.
    pub signing: SigningKey,
    /// Public half.
    pub verifying: VerifyingKey,
}

/// A generated KEM key pair.
#[derive(Debug)]
pub struct KemKeyPair {
    /// Private half.
    pub decapsulation: DecapsulationKey,
    /// Public half.
    pub encapsulation: EncapsulationKey,
}

/// AES-256-GCM key. Owns the per-key invocation budget (`AUTHENTICATED_ENCRYPTION.md` §2) and is not `Clone`,
/// so one budget covers every use of the key in the process.
pub struct AeadKey {
    pub(crate) handle: Box<dyn KeyHandle>,
    pub(crate) origin: KeyOrigin,
    pub(crate) budget: InvocationBudget,
}

impl AeadKey {
    pub(crate) fn new(handle: Box<dyn KeyHandle>, origin: KeyOrigin) -> Self {
        Self {
            handle,
            origin,
            budget: InvocationBudget::new(),
        }
    }

    pub(crate) fn key_context(&self) -> KeyContext {
        KeyContext {
            algorithm: self.handle.algorithm(),
            state: KeyState::Active,
            origin: self.origin,
        }
    }

    /// The algorithm this key is bound to (always AES-256-GCM).
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.handle.algorithm()
    }
}

impl fmt::Debug for AeadKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AeadKey")
            .field("algorithm", &self.handle.algorithm())
            .finish_non_exhaustive()
    }
}
