//! # `NoKitty` executable architectural reference model
//!
//! This crate contains **no cryptography**. It makes the `NoKitty`
//! architecture executable so that its security invariants can be tested:
//!
//! | Module | Specification |
//! |---|---|
//! | [`ids`] | `ALGORITHM_REGISTRY.md` §1 (identifiers, OIDs, categories) |
//! | [`registry`] | `ALGORITHM_REGISTRY.md` §3 (v0.1 classifications) |
//! | [`policy`] | `POLICY_ENGINE.md` (deterministic authorization, grants, policy store) |
//! | [`contract`] | `PROVIDER_CONTRACT.md` §5 (normative Rust interface, compiler-checked) |
//! | [`dispatch`] | `PUBLIC_API.md` §3 (facade enforcement path, no fallback; KEM, signature verification, AEAD seal/open with budget) |
//! | [`errors`] | `ERROR_CONTRACT.md` |
//! | [`key_lifecycle`] | `KEY_LIFECYCLE.md` |
//! | [`migration`] | `MIGRATION_ENGINE.md`, `DOWNGRADE_RESISTANCE.md` |
//! | [`recovery`] | `RECOVERY_ENGINE.md` |
//! | [`sizes`] | FIPS 203/204/205 object sizes, formula-checked |
//! | [`fips203`] | FIPS 203 §7.2 encapsulation-key modulus check |
//! | [`oid`] | `KEY_FORMATS.md` §3 strict DER OID handling |
//! | [`key_formats`] | `KEY_FORMATS.md` §3-§4 strict SPKI and seed-only PKCS#8 codec |
//! | [`kdf_info`] | `KEY_DERIVATION.md` §5 canonical HKDF info encoding |
//! | [`aead_limits`] | `AUTHENTICATED_ENCRYPTION.md` §4-§5 |
//!
//! Type-level guarantees demonstrated by compile-fail doctests:
//!
//! A `Grant` cannot be constructed outside the policy engine (NK-INV-002):
//! ```compile_fail,E0451
//! use nokitty_refmodel::policy::Grant;
//! let g = Grant { policy_id: String::new(), policy_version: 1,
//!     algorithm: nokitty_refmodel::ids::Algorithm::MlKem768,
//!     operation: nokitty_refmodel::ids::Operation::Encapsulate,
//!     provider: nokitty_refmodel::policy::OPENSSL };
//! ```
//!
//! A `Secret` cannot be cloned (NK-INV-007, `SECRET_HANDLING.md` §3):
//! ```compile_fail,E0599
//! let s = nokitty_refmodel::contract::Secret::new([0u8; 32]);
//! let t = s.clone();
//! ```
//!
//! A `Secret` cannot be displayed:
//! ```compile_fail,E0277
//! let s = nokitty_refmodel::contract::Secret::new([0u8; 32]);
//! println!("{}", s);
//! ```
//!
//! A sealed message cannot carry a truncated tag or a short nonce (NK-INV-005;
//! `AUTHENTICATED_ENCRYPTION.md` §1):
//! ```compile_fail,E0308
//! let s = nokitty_refmodel::contract::Sealed {
//!     nonce: [0u8; 12], ciphertext: Vec::new(), tag: [0u8; 15] };
//! ```
//! ```compile_fail,E0308
//! let s = nokitty_refmodel::contract::Sealed {
//!     nonce: [0u8; 8], ciphertext: Vec::new(), tag: [0u8; 16] };
//! ```
//!
//! An `AeadKey` (and therefore its invocation budget) cannot be cloned:
//! ```compile_fail,E0308
//! use nokitty_refmodel::dispatch::AeadKey;
//! fn f(k: &AeadKey) -> AeadKey { k.clone() }
//! ```
//!
//! A `Grant` cannot be cloned (one evaluation, one grant):
//! ```compile_fail,E0308
//! fn f(g: &nokitty_refmodel::policy::Grant) -> nokitty_refmodel::policy::Grant { g.clone() }
//! ```

pub mod aead_limits;
pub mod contract;
pub mod dispatch;
pub mod errors;
pub mod fips203;
pub mod ids;
pub mod kdf_info;
pub mod key_formats;
pub mod key_lifecycle;
pub mod migration;
pub mod oid;
pub mod policy;
pub mod recovery;
pub mod registry;
pub mod sizes;
