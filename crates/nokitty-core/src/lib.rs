//! # `nokitty-core`
//!
//! Provider-independent core of `NoKitty`. It contains **no cryptographic primitives**:
//! every primitive is executed by a provider crate behind the contract in [`provider`].
//! Ported from the executable reference model (`reference-models/nokitty-refmodel`).
//!
//! | Module | Specification |
//! |---|---|
//! | [`ids`] | `ALGORITHM_REGISTRY.md` §1 (identifiers, OIDs, categories) |
//! | [`registry`] | `ALGORITHM_REGISTRY.md` §3 (v0.1 classifications) |
//! | [`policy`] | `POLICY_ENGINE.md` (deterministic authorization, grants, policy store) |
//! | [`provider`] | `PROVIDER_CONTRACT.md` §5 (provider interface, secrets) |
//! | [`keyfile`] | `PUBLIC_API.md` §6 private-key file permissions (from Agent 02, PR 7) |
//! | [`errors`] | `ERROR_CONTRACT.md` |
//! | [`key_lifecycle`] | `KEY_LIFECYCLE.md` |
//! | [`migration`] | `MIGRATION_ENGINE.md`, `DOWNGRADE_RESISTANCE.md` |
//! | [`recovery`] | `RECOVERY_ENGINE.md` |
//! | [`sizes`] | FIPS 203/204/205 object sizes, formula-checked |
//! | [`fips203`] | FIPS 203 §7.2 encapsulation-key modulus check |
//! | [`oid`] | `KEY_FORMATS.md` §3 strict DER OID handling |
//! | [`key_formats`] | `KEY_FORMATS.md` §3-§4 strict SPKI and seed-only PKCS#8 codec |
//! | [`pem`] | `KEY_FORMATS.md` §1 strict RFC 7468 PEM armor |
//! | [`kdf_info`] | `KEY_DERIVATION.md` §5 canonical HKDF info encoding |
//! | [`aead_limits`] | `AUTHENTICATED_ENCRYPTION.md` §4-§5 |
//!
//! A `Grant` cannot be constructed outside the policy engine (NK-INV-002):
//! ```compile_fail,E0451
//! use nokitty_core::policy::Grant;
//! let g = Grant { policy_id: String::new(), policy_version: 1,
//!     algorithm: nokitty_core::ids::Algorithm::MlKem768,
//!     operation: nokitty_core::ids::Operation::Encapsulate,
//!     provider: nokitty_core::policy::OPENSSL };
//! ```
//!
//! A `Secret` cannot be cloned or displayed (NK-INV-007):
//! ```compile_fail,E0599
//! let s = nokitty_core::provider::Secret::new([0u8; 32]);
//! let t = s.clone();
//! ```
//! ```compile_fail,E0277
//! let s = nokitty_core::provider::Secret::new([0u8; 32]);
//! println!("{}", s);
//! ```
//!
//! A sealed message cannot carry a truncated tag (NK-INV-005):
//! ```compile_fail,E0308
//! let s = nokitty_core::provider::Sealed {
//!     nonce: [0u8; 12], ciphertext: Vec::new(), tag: [0u8; 15] };
//! ```

#![forbid(unsafe_code)]

pub mod aead_limits;
pub mod errors;
pub mod fips203;
pub mod ids;
pub mod kdf_info;
pub mod key_formats;
pub mod key_lifecycle;
pub mod keyfile;
pub mod migration;
pub mod oid;
pub mod pem;
pub mod policy;
pub mod provider;
pub mod recovery;
pub mod registry;
pub mod sizes;
