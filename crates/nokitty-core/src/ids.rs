//! Canonical algorithm and operation identifiers.
//!
//! Normative source: `specifications/ALGORITHM_REGISTRY.md`.
//!
//! Design rules enforced here:
//! * Exactly one canonical, case-sensitive identifier string per algorithm
//!   (no aliases, no case folding, no prefix matching). An unrecognised string
//!   never maps to an algorithm (NK-INV-001, NK-INV-010).
//! * The parameter set is part of the identifier (`ml-kem-768`, not
//!   `ml-kem` + `768`), so an algorithm can never be separated from its
//!   parameter set in transit (NK-FMT, downgrade resistance).

/// Algorithm family. Determines which operations are meaningful.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Family {
    /// Key-encapsulation mechanism (FIPS 203).
    Kem,
    /// Digital signature (FIPS 204, FIPS 205, RFC 8032).
    Signature,
    /// Authenticated encryption with associated data (SP 800-38D).
    Aead,
    /// Fixed-output hash function (FIPS 180-4, FIPS 202).
    Hash,
    /// Extendable-output function (FIPS 202).
    Xof,
    /// Key-derivation function (RFC 5869 / SP 800-56C).
    Kdf,
    /// Diffie-Hellman style key agreement (RFC 7748).
    KeyAgreement,
    /// Hybrid (composite) KEM. Research-only in v0.1.
    HybridKem,
}

/// Every algorithm `NoKitty` can name. Naming an algorithm does not authorize it.
///
/// Non-exhaustive (`PUBLIC_API.md` §5): a match outside `nokitty-core` that names every variant still
/// needs a wildcard arm, so adding a variant is not a breaking change.
///
/// ```compile_fail,E0004
/// fn f(x: nokitty_core::ids::Algorithm) -> u8 {
///     match x {
/// #       nokitty_core::ids::Algorithm::MlKem512 => 0,
/// #       nokitty_core::ids::Algorithm::MlKem768 => 0,
/// #       nokitty_core::ids::Algorithm::MlKem1024 => 0,
/// #       nokitty_core::ids::Algorithm::MlDsa44 => 0,
/// #       nokitty_core::ids::Algorithm::MlDsa65 => 0,
/// #       nokitty_core::ids::Algorithm::MlDsa87 => 0,
/// #       nokitty_core::ids::Algorithm::HashMlDsa44Sha512 => 0,
/// #       nokitty_core::ids::Algorithm::HashMlDsa65Sha512 => 0,
/// #       nokitty_core::ids::Algorithm::HashMlDsa87Sha512 => 0,
/// #       nokitty_core::ids::Algorithm::SlhDsaSha2_128s => 0,
/// #       nokitty_core::ids::Algorithm::SlhDsaSha2_128f => 0,
/// #       nokitty_core::ids::Algorithm::SlhDsaSha2_192s => 0,
/// #       nokitty_core::ids::Algorithm::SlhDsaSha2_192f => 0,
/// #       nokitty_core::ids::Algorithm::SlhDsaSha2_256s => 0,
/// #       nokitty_core::ids::Algorithm::SlhDsaSha2_256f => 0,
/// #       nokitty_core::ids::Algorithm::SlhDsaShake128s => 0,
/// #       nokitty_core::ids::Algorithm::SlhDsaShake128f => 0,
/// #       nokitty_core::ids::Algorithm::SlhDsaShake192s => 0,
/// #       nokitty_core::ids::Algorithm::SlhDsaShake192f => 0,
/// #       nokitty_core::ids::Algorithm::SlhDsaShake256s => 0,
/// #       nokitty_core::ids::Algorithm::SlhDsaShake256f => 0,
/// #       nokitty_core::ids::Algorithm::Aes256Gcm => 0,
/// #       nokitty_core::ids::Algorithm::Sha256 => 0,
/// #       nokitty_core::ids::Algorithm::Sha384 => 0,
/// #       nokitty_core::ids::Algorithm::Sha512 => 0,
/// #       nokitty_core::ids::Algorithm::Sha3_256 => 0,
/// #       nokitty_core::ids::Algorithm::Sha3_512 => 0,
/// #       nokitty_core::ids::Algorithm::Shake128 => 0,
/// #       nokitty_core::ids::Algorithm::Shake256 => 0,
/// #       nokitty_core::ids::Algorithm::HkdfSha256 => 0,
/// #       nokitty_core::ids::Algorithm::HkdfSha384 => 0,
/// #       nokitty_core::ids::Algorithm::HkdfSha512 => 0,
/// #       nokitty_core::ids::Algorithm::X25519 => 0,
/// #       nokitty_core::ids::Algorithm::Ed25519 => 0,
/// #       nokitty_core::ids::Algorithm::X25519MlKem768 => 0,
///     }
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Algorithm {
    /// `ml-kem-512`: ML-KEM-512 (FIPS 203), security category 1.
    MlKem512,
    /// `ml-kem-768`: ML-KEM-768 (FIPS 203), security category 3.
    MlKem768,
    /// `ml-kem-1024`: ML-KEM-1024 (FIPS 203), security category 5.
    MlKem1024,
    /// `ml-dsa-44`: ML-DSA-44 (FIPS 204), security category 2.
    MlDsa44,
    /// `ml-dsa-65`: ML-DSA-65 (FIPS 204), security category 3.
    MlDsa65,
    /// `ml-dsa-87`: ML-DSA-87 (FIPS 204), security category 5.
    MlDsa87,
    /// `hash-ml-dsa-44-sha512`: HashML-DSA-44 with SHA-512 (FIPS 204 §5.4).
    HashMlDsa44Sha512,
    /// `hash-ml-dsa-65-sha512`: HashML-DSA-65 with SHA-512 (FIPS 204 §5.4).
    HashMlDsa65Sha512,
    /// `hash-ml-dsa-87-sha512`: HashML-DSA-87 with SHA-512 (FIPS 204 §5.4).
    HashMlDsa87Sha512,
    /// `slh-dsa-sha2-128s`: SLH-DSA-SHA2-128s (FIPS 205), security category 1, small signatures.
    SlhDsaSha2_128s,
    /// `slh-dsa-sha2-128f`: SLH-DSA-SHA2-128f (FIPS 205), security category 1, fast signing.
    SlhDsaSha2_128f,
    /// `slh-dsa-sha2-192s`: SLH-DSA-SHA2-192s (FIPS 205), security category 3, small signatures.
    SlhDsaSha2_192s,
    /// `slh-dsa-sha2-192f`: SLH-DSA-SHA2-192f (FIPS 205), security category 3, fast signing.
    SlhDsaSha2_192f,
    /// `slh-dsa-sha2-256s`: SLH-DSA-SHA2-256s (FIPS 205), security category 5, small signatures.
    SlhDsaSha2_256s,
    /// `slh-dsa-sha2-256f`: SLH-DSA-SHA2-256f (FIPS 205), security category 5, fast signing.
    SlhDsaSha2_256f,
    /// `slh-dsa-shake-128s`: SLH-DSA-SHAKE-128s (FIPS 205), security category 1, small signatures.
    SlhDsaShake128s,
    /// `slh-dsa-shake-128f`: SLH-DSA-SHAKE-128f (FIPS 205), security category 1, fast signing.
    SlhDsaShake128f,
    /// `slh-dsa-shake-192s`: SLH-DSA-SHAKE-192s (FIPS 205), security category 3, small signatures.
    SlhDsaShake192s,
    /// `slh-dsa-shake-192f`: SLH-DSA-SHAKE-192f (FIPS 205), security category 3, fast signing.
    SlhDsaShake192f,
    /// `slh-dsa-shake-256s`: SLH-DSA-SHAKE-256s (FIPS 205), security category 5, small signatures.
    SlhDsaShake256s,
    /// `slh-dsa-shake-256f`: SLH-DSA-SHAKE-256f (FIPS 205), security category 5, fast signing.
    SlhDsaShake256f,
    /// `aes-256-gcm`: AES-256 in GCM mode (FIPS 197, SP 800-38D).
    Aes256Gcm,
    /// `sha-256`: SHA-256 (FIPS 180-4).
    Sha256,
    /// `sha-384`: SHA-384 (FIPS 180-4).
    Sha384,
    /// `sha-512`: SHA-512 (FIPS 180-4).
    Sha512,
    /// `sha3-256`: SHA3-256 (FIPS 202).
    Sha3_256,
    /// `sha3-512`: SHA3-512 (FIPS 202).
    Sha3_512,
    /// `shake128`: SHAKE128 extendable-output function (FIPS 202).
    Shake128,
    /// `shake256`: SHAKE256 extendable-output function (FIPS 202).
    Shake256,
    /// `hkdf-sha-256`: HKDF with SHA-256 (RFC 5869).
    HkdfSha256,
    /// `hkdf-sha-384`: HKDF with SHA-384 (RFC 5869).
    HkdfSha384,
    /// `hkdf-sha-512`: HKDF with SHA-512 (RFC 5869).
    HkdfSha512,
    /// `x25519`: X25519 key agreement (RFC 7748).
    X25519,
    /// `ed25519`: Ed25519 signatures (RFC 8032).
    Ed25519,
    /// `x25519-ml-kem-768`: X25519 + ML-KEM-768 hybrid KEM. No final general-purpose specification
    /// exists (`ALGORITHM_REGISTRY.md` §6).
    X25519MlKem768,
}

impl Algorithm {
    /// All algorithms, in canonical order.
    pub const ALL: [Algorithm; 35] = [
        Algorithm::MlKem512,
        Algorithm::MlKem768,
        Algorithm::MlKem1024,
        Algorithm::MlDsa44,
        Algorithm::MlDsa65,
        Algorithm::MlDsa87,
        Algorithm::HashMlDsa44Sha512,
        Algorithm::HashMlDsa65Sha512,
        Algorithm::HashMlDsa87Sha512,
        Algorithm::SlhDsaSha2_128s,
        Algorithm::SlhDsaSha2_128f,
        Algorithm::SlhDsaSha2_192s,
        Algorithm::SlhDsaSha2_192f,
        Algorithm::SlhDsaSha2_256s,
        Algorithm::SlhDsaSha2_256f,
        Algorithm::SlhDsaShake128s,
        Algorithm::SlhDsaShake128f,
        Algorithm::SlhDsaShake192s,
        Algorithm::SlhDsaShake192f,
        Algorithm::SlhDsaShake256s,
        Algorithm::SlhDsaShake256f,
        Algorithm::Aes256Gcm,
        Algorithm::Sha256,
        Algorithm::Sha384,
        Algorithm::Sha512,
        Algorithm::Sha3_256,
        Algorithm::Sha3_512,
        Algorithm::Shake128,
        Algorithm::Shake256,
        Algorithm::HkdfSha256,
        Algorithm::HkdfSha384,
        Algorithm::HkdfSha512,
        Algorithm::X25519,
        Algorithm::Ed25519,
        Algorithm::X25519MlKem768,
    ];

    /// Canonical identifier string (ASCII lowercase, hyphenated).
    #[must_use]
    pub const fn canonical_id(self) -> &'static str {
        use Algorithm::{
            Aes256Gcm, Ed25519, HashMlDsa44Sha512, HashMlDsa65Sha512, HashMlDsa87Sha512,
            HkdfSha256, HkdfSha384, HkdfSha512, MlDsa44, MlDsa65, MlDsa87, MlKem512, MlKem768,
            MlKem1024, Sha3_256, Sha3_512, Sha256, Sha384, Sha512, Shake128, Shake256,
            SlhDsaSha2_128f, SlhDsaSha2_128s, SlhDsaSha2_192f, SlhDsaSha2_192s, SlhDsaSha2_256f,
            SlhDsaSha2_256s, SlhDsaShake128f, SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake192s,
            SlhDsaShake256f, SlhDsaShake256s, X25519, X25519MlKem768,
        };
        match self {
            MlKem512 => "ml-kem-512",
            MlKem768 => "ml-kem-768",
            MlKem1024 => "ml-kem-1024",
            MlDsa44 => "ml-dsa-44",
            MlDsa65 => "ml-dsa-65",
            MlDsa87 => "ml-dsa-87",
            HashMlDsa44Sha512 => "hash-ml-dsa-44-sha512",
            HashMlDsa65Sha512 => "hash-ml-dsa-65-sha512",
            HashMlDsa87Sha512 => "hash-ml-dsa-87-sha512",
            SlhDsaSha2_128s => "slh-dsa-sha2-128s",
            SlhDsaSha2_128f => "slh-dsa-sha2-128f",
            SlhDsaSha2_192s => "slh-dsa-sha2-192s",
            SlhDsaSha2_192f => "slh-dsa-sha2-192f",
            SlhDsaSha2_256s => "slh-dsa-sha2-256s",
            SlhDsaSha2_256f => "slh-dsa-sha2-256f",
            SlhDsaShake128s => "slh-dsa-shake-128s",
            SlhDsaShake128f => "slh-dsa-shake-128f",
            SlhDsaShake192s => "slh-dsa-shake-192s",
            SlhDsaShake192f => "slh-dsa-shake-192f",
            SlhDsaShake256s => "slh-dsa-shake-256s",
            SlhDsaShake256f => "slh-dsa-shake-256f",
            Aes256Gcm => "aes-256-gcm",
            Sha256 => "sha-256",
            Sha384 => "sha-384",
            Sha512 => "sha-512",
            Sha3_256 => "sha3-256",
            Sha3_512 => "sha3-512",
            Shake128 => "shake128",
            Shake256 => "shake256",
            HkdfSha256 => "hkdf-sha-256",
            HkdfSha384 => "hkdf-sha-384",
            HkdfSha512 => "hkdf-sha-512",
            X25519 => "x25519",
            Ed25519 => "ed25519",
            X25519MlKem768 => "x25519-ml-kem-768",
        }
    }

    /// Exact, case-sensitive parse. No aliases. Unknown strings return `None`.
    #[must_use]
    pub fn from_canonical_id(s: &str) -> Option<Algorithm> {
        Algorithm::ALL
            .iter()
            .copied()
            .find(|a| a.canonical_id() == s)
    }

    /// Algorithm family.
    #[must_use]
    pub const fn family(self) -> Family {
        use Algorithm::{
            Aes256Gcm, Ed25519, HashMlDsa44Sha512, HashMlDsa65Sha512, HashMlDsa87Sha512,
            HkdfSha256, HkdfSha384, HkdfSha512, MlDsa44, MlDsa65, MlDsa87, MlKem512, MlKem768,
            MlKem1024, Sha3_256, Sha3_512, Sha256, Sha384, Sha512, Shake128, Shake256,
            SlhDsaSha2_128f, SlhDsaSha2_128s, SlhDsaSha2_192f, SlhDsaSha2_192s, SlhDsaSha2_256f,
            SlhDsaSha2_256s, SlhDsaShake128f, SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake192s,
            SlhDsaShake256f, SlhDsaShake256s, X25519, X25519MlKem768,
        };
        match self {
            MlKem512 | MlKem768 | MlKem1024 => Family::Kem,
            MlDsa44 | MlDsa65 | MlDsa87 | HashMlDsa44Sha512 | HashMlDsa65Sha512
            | HashMlDsa87Sha512 | SlhDsaSha2_128s | SlhDsaSha2_128f | SlhDsaSha2_192s
            | SlhDsaSha2_192f | SlhDsaSha2_256s | SlhDsaSha2_256f | SlhDsaShake128s
            | SlhDsaShake128f | SlhDsaShake192s | SlhDsaShake192f | SlhDsaShake256s
            | SlhDsaShake256f | Ed25519 => Family::Signature,
            Aes256Gcm => Family::Aead,
            Sha256 | Sha384 | Sha512 | Sha3_256 | Sha3_512 => Family::Hash,
            Shake128 | Shake256 => Family::Xof,
            HkdfSha256 | HkdfSha384 | HkdfSha512 => Family::Kdf,
            X25519 => Family::KeyAgreement,
            X25519MlKem768 => Family::HybridKem,
        }
    }

    /// NIST PQC security category (FIPS 203 §8, FIPS 204 §4, FIPS 205 §11)
    /// for asymmetric post-quantum algorithms. `None` where the NIST category
    /// framework is not the governing strength measure (classical, symmetric,
    /// hash, KDF). For the hybrid, the category of its PQ component.
    #[must_use]
    #[allow(
        clippy::match_same_arms,
        reason = "one arm per family and parameter set mirrors the FIPS tables"
    )]
    pub const fn security_category(self) -> Option<u8> {
        use Algorithm::{
            HashMlDsa44Sha512, HashMlDsa65Sha512, HashMlDsa87Sha512, MlDsa44, MlDsa65, MlDsa87,
            MlKem512, MlKem768, MlKem1024, SlhDsaSha2_128f, SlhDsaSha2_128s, SlhDsaSha2_192f,
            SlhDsaSha2_192s, SlhDsaSha2_256f, SlhDsaSha2_256s, SlhDsaShake128f, SlhDsaShake128s,
            SlhDsaShake192f, SlhDsaShake192s, SlhDsaShake256f, SlhDsaShake256s, X25519MlKem768,
        };
        match self {
            MlKem512 => Some(1),
            MlKem768 => Some(3),
            MlKem1024 => Some(5),
            MlDsa44 | HashMlDsa44Sha512 => Some(2),
            MlDsa65 | HashMlDsa65Sha512 => Some(3),
            MlDsa87 | HashMlDsa87Sha512 => Some(5),
            SlhDsaSha2_128s | SlhDsaSha2_128f | SlhDsaShake128s | SlhDsaShake128f => Some(1),
            SlhDsaSha2_192s | SlhDsaSha2_192f | SlhDsaShake192s | SlhDsaShake192f => Some(3),
            SlhDsaSha2_256s | SlhDsaSha2_256f | SlhDsaShake256s | SlhDsaShake256f => Some(5),
            X25519MlKem768 => Some(3),
            _ => None,
        }
    }

    /// True if the algorithm's security rests on an assumption broken by a
    /// cryptographically relevant quantum computer running Shor's algorithm.
    #[must_use]
    pub const fn quantum_vulnerable(self) -> bool {
        matches!(self, Algorithm::X25519 | Algorithm::Ed25519)
    }

    /// Object identifier arcs (NIST CSOR / RFC 8410 / RFC 8619), where one is
    /// assigned. `None` means no OID is assigned or `NoKitty` does not encode it.
    #[must_use]
    pub const fn oid(self) -> Option<&'static [u64]> {
        use Algorithm::{
            Aes256Gcm, Ed25519, HashMlDsa44Sha512, HashMlDsa65Sha512, HashMlDsa87Sha512,
            HkdfSha256, HkdfSha384, HkdfSha512, MlDsa44, MlDsa65, MlDsa87, MlKem512, MlKem768,
            MlKem1024, Sha3_256, Sha3_512, Sha256, Sha384, Sha512, Shake128, Shake256,
            SlhDsaSha2_128f, SlhDsaSha2_128s, SlhDsaSha2_192f, SlhDsaSha2_192s, SlhDsaSha2_256f,
            SlhDsaSha2_256s, SlhDsaShake128f, SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake192s,
            SlhDsaShake256f, SlhDsaShake256s, X25519, X25519MlKem768,
        };
        match self {
            MlKem512 => Some(&[2, 16, 840, 1, 101, 3, 4, 4, 1]),
            MlKem768 => Some(&[2, 16, 840, 1, 101, 3, 4, 4, 2]),
            MlKem1024 => Some(&[2, 16, 840, 1, 101, 3, 4, 4, 3]),
            MlDsa44 => Some(&[2, 16, 840, 1, 101, 3, 4, 3, 17]),
            MlDsa65 => Some(&[2, 16, 840, 1, 101, 3, 4, 3, 18]),
            MlDsa87 => Some(&[2, 16, 840, 1, 101, 3, 4, 3, 19]),
            SlhDsaSha2_128s => Some(&[2, 16, 840, 1, 101, 3, 4, 3, 20]),
            SlhDsaSha2_128f => Some(&[2, 16, 840, 1, 101, 3, 4, 3, 21]),
            SlhDsaSha2_192s => Some(&[2, 16, 840, 1, 101, 3, 4, 3, 22]),
            SlhDsaSha2_192f => Some(&[2, 16, 840, 1, 101, 3, 4, 3, 23]),
            SlhDsaSha2_256s => Some(&[2, 16, 840, 1, 101, 3, 4, 3, 24]),
            SlhDsaSha2_256f => Some(&[2, 16, 840, 1, 101, 3, 4, 3, 25]),
            SlhDsaShake128s => Some(&[2, 16, 840, 1, 101, 3, 4, 3, 26]),
            SlhDsaShake128f => Some(&[2, 16, 840, 1, 101, 3, 4, 3, 27]),
            SlhDsaShake192s => Some(&[2, 16, 840, 1, 101, 3, 4, 3, 28]),
            SlhDsaShake192f => Some(&[2, 16, 840, 1, 101, 3, 4, 3, 29]),
            SlhDsaShake256s => Some(&[2, 16, 840, 1, 101, 3, 4, 3, 30]),
            SlhDsaShake256f => Some(&[2, 16, 840, 1, 101, 3, 4, 3, 31]),
            HashMlDsa44Sha512 => Some(&[2, 16, 840, 1, 101, 3, 4, 3, 32]),
            HashMlDsa65Sha512 => Some(&[2, 16, 840, 1, 101, 3, 4, 3, 33]),
            HashMlDsa87Sha512 => Some(&[2, 16, 840, 1, 101, 3, 4, 3, 34]),
            Aes256Gcm => Some(&[2, 16, 840, 1, 101, 3, 4, 1, 46]),
            Sha256 => Some(&[2, 16, 840, 1, 101, 3, 4, 2, 1]),
            Sha384 => Some(&[2, 16, 840, 1, 101, 3, 4, 2, 2]),
            Sha512 => Some(&[2, 16, 840, 1, 101, 3, 4, 2, 3]),
            Sha3_256 => Some(&[2, 16, 840, 1, 101, 3, 4, 2, 8]),
            Sha3_512 => Some(&[2, 16, 840, 1, 101, 3, 4, 2, 10]),
            Shake128 => Some(&[2, 16, 840, 1, 101, 3, 4, 2, 11]),
            Shake256 => Some(&[2, 16, 840, 1, 101, 3, 4, 2, 12]),
            HkdfSha256 => Some(&[1, 2, 840, 113_549, 1, 9, 16, 3, 28]),
            HkdfSha384 => Some(&[1, 2, 840, 113_549, 1, 9, 16, 3, 29]),
            HkdfSha512 => Some(&[1, 2, 840, 113_549, 1, 9, 16, 3, 30]),
            X25519 => Some(&[1, 3, 101, 110]),
            Ed25519 => Some(&[1, 3, 101, 112]),
            X25519MlKem768 => None,
        }
    }
}

/// Operation requested of a mechanism.
///
/// Non-exhaustive (`PUBLIC_API.md` §5): a match outside `nokitty-core` that names every variant still
/// needs a wildcard arm, so adding a variant is not a breaking change.
///
/// ```compile_fail,E0004
/// fn f(x: nokitty_core::ids::Operation) -> u8 {
///     match x {
/// #       nokitty_core::ids::Operation::GenerateKey => 0,
/// #       nokitty_core::ids::Operation::ImportPublicKey => 0,
/// #       nokitty_core::ids::Operation::ImportPrivateKey => 0,
/// #       nokitty_core::ids::Operation::ExportPublicKey => 0,
/// #       nokitty_core::ids::Operation::ExportPrivateKey => 0,
/// #       nokitty_core::ids::Operation::Encapsulate => 0,
/// #       nokitty_core::ids::Operation::Decapsulate => 0,
/// #       nokitty_core::ids::Operation::Sign => 0,
/// #       nokitty_core::ids::Operation::Verify => 0,
/// #       nokitty_core::ids::Operation::Seal => 0,
/// #       nokitty_core::ids::Operation::Open => 0,
/// #       nokitty_core::ids::Operation::Digest => 0,
/// #       nokitty_core::ids::Operation::Derive => 0,
/// #       nokitty_core::ids::Operation::Agree => 0,
///     }
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Operation {
    /// Generate a new key or key pair.
    GenerateKey,
    /// Import a public key.
    ImportPublicKey,
    /// Import a private or secret key.
    ImportPrivateKey,
    /// Export a public key.
    ExportPublicKey,
    /// Export a private or secret key (seed form only; see `KEY_FORMATS.md`).
    ExportPrivateKey,
    /// KEM encapsulation.
    Encapsulate,
    /// KEM decapsulation.
    Decapsulate,
    /// Signature generation.
    Sign,
    /// Signature verification.
    Verify,
    /// AEAD encryption.
    Seal,
    /// AEAD decryption with authentication.
    Open,
    /// Hash / XOF computation.
    Digest,
    /// Key derivation.
    Derive,
    /// Raw Diffie-Hellman key agreement.
    Agree,
}

/// Coarse direction of an operation, used by legacy and lifecycle gates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Creates new protected artifacts or new keys (must use current mechanisms).
    Producing,
    /// Processes previously protected artifacts (may use legacy mechanisms
    /// under explicit allowance).
    Consuming,
    /// Key-management operation that neither protects nor processes data.
    KeyManagement,
}

impl Operation {
    /// All operations.
    pub const ALL: [Operation; 14] = [
        Operation::GenerateKey,
        Operation::ImportPublicKey,
        Operation::ImportPrivateKey,
        Operation::ExportPublicKey,
        Operation::ExportPrivateKey,
        Operation::Encapsulate,
        Operation::Decapsulate,
        Operation::Sign,
        Operation::Verify,
        Operation::Seal,
        Operation::Open,
        Operation::Digest,
        Operation::Derive,
        Operation::Agree,
    ];

    /// Direction classification (see `POLICY_ENGINE.md` §4).
    #[must_use]
    pub const fn direction(self) -> Direction {
        use Operation::{
            Agree, Decapsulate, Derive, Digest, Encapsulate, ExportPrivateKey, ExportPublicKey,
            GenerateKey, ImportPrivateKey, ImportPublicKey, Open, Seal, Sign, Verify,
        };
        match self {
            GenerateKey | Encapsulate | Sign | Seal | Digest | Derive | Agree => {
                Direction::Producing
            }
            Decapsulate | Verify | Open | ImportPublicKey => Direction::Consuming,
            ImportPrivateKey | ExportPublicKey | ExportPrivateKey => Direction::KeyManagement,
        }
    }

    /// Whether this operation is meaningful for the family at all.
    #[must_use]
    pub const fn applies_to(self, family: Family) -> bool {
        use Operation::{
            Agree, Decapsulate, Derive, Digest, Encapsulate, ExportPrivateKey, ExportPublicKey,
            GenerateKey, ImportPrivateKey, ImportPublicKey, Open, Seal, Sign, Verify,
        };
        match family {
            Family::Kem | Family::HybridKem => matches!(
                self,
                GenerateKey
                    | ImportPublicKey
                    | ImportPrivateKey
                    | ExportPublicKey
                    | ExportPrivateKey
                    | Encapsulate
                    | Decapsulate
            ),
            Family::Signature => matches!(
                self,
                GenerateKey
                    | ImportPublicKey
                    | ImportPrivateKey
                    | ExportPublicKey
                    | ExportPrivateKey
                    | Sign
                    | Verify
            ),
            Family::Aead => matches!(self, GenerateKey | ImportPrivateKey | Seal | Open),
            Family::Hash | Family::Xof => matches!(self, Digest),
            Family::Kdf => matches!(self, Derive),
            Family::KeyAgreement => matches!(
                self,
                GenerateKey | ImportPublicKey | ImportPrivateKey | ExportPublicKey | Agree
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_ids_are_unique_and_roundtrip() {
        let mut seen = std::collections::BTreeSet::new();
        for a in Algorithm::ALL {
            assert!(
                seen.insert(a.canonical_id()),
                "duplicate id {}",
                a.canonical_id()
            );
            assert_eq!(Algorithm::from_canonical_id(a.canonical_id()), Some(a));
        }
    }

    #[test]
    fn parse_is_exact_no_aliases() {
        for s in [
            "ML-KEM-768",
            "mlkem768",
            "ml-kem",
            "ml-kem-768 ",
            " ml-kem-768",
            "kyber768",
            "ml-kem-768\0",
            "aes-256-GCM",
            "sha256",
            "ml-dsa",
            "",
        ] {
            assert_eq!(
                Algorithm::from_canonical_id(s),
                None,
                "{s:?} must not parse"
            );
        }
    }

    #[test]
    fn oids_are_unique() {
        let mut seen = std::collections::BTreeSet::new();
        for a in Algorithm::ALL {
            if let Some(o) = a.oid() {
                assert!(seen.insert(o.to_vec()), "duplicate oid for {a:?}");
            }
        }
    }

    #[test]
    fn every_algorithm_has_at_least_one_applicable_operation() {
        for a in Algorithm::ALL {
            assert!(
                Operation::ALL.iter().any(|o| o.applies_to(a.family())),
                "{a:?}"
            );
        }
    }
}
