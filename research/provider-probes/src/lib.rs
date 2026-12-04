//! NoKitty provider compatibility probes (research / development utility).
//!
//! NOT a production cryptographic library. Establishes, by execution, what OpenSSL and liboqs can
//! actually do, and records evidence in categories that are deliberately kept distinct:
//! capability, self-consistency, known-answer (independent vectors), cross-provider interop,
//! negative/security-property behaviour, and observations.
pub mod bench;
pub mod error;
pub mod hex;
pub mod oqs;
pub mod ossl;
pub mod probes;
pub mod secret;
pub mod vectors;
