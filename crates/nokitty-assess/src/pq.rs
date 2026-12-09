//! Post-quantum readiness classification (`docs/development/ASSESSMENT.md` §5).
//!
//! The classification answers one question about a *public-key algorithm*: is it a standardized
//! post-quantum algorithm, or is it one whose security rests on factoring or discrete logarithms, which a
//! sufficiently large quantum computer running Shor's algorithm would break? It does **not** say that any
//! such computer exists, does not score or rank anything, and says nothing about symmetric algorithms or
//! hash functions, which are not public-key algorithms and are not classified here.
//!
//! Sources (see the methodology document for revision and access dates): NIST FIPS 203, 204, 205
//! (August 2024); NIST IR 8547 (transition timeline; secondary reports of the October 2026 final were
//! consulted, the primary text was not read, so no date from it is encoded in this crate).

use crate::oids::{KeyKind, is_fips_pq};

/// Quantum-relevance class of a public-key algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuantumClass {
    /// A NIST FIPS 203/204/205 algorithm.
    StandardizedPostQuantum,
    /// Security relies on integer factorization or (elliptic-curve) discrete logarithms.
    QuantumVulnerablePublicKey,
    /// Not classified by this version.
    Unknown,
}

impl QuantumClass {
    /// Stable machine-readable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StandardizedPostQuantum => "standardized-post-quantum",
            Self::QuantumVulnerablePublicKey => "quantum-vulnerable-public-key",
            Self::Unknown => "unknown",
        }
    }
}

pub(crate) fn classify_kind(k: KeyKind) -> QuantumClass {
    match k {
        KeyKind::Rsa
        | KeyKind::RsaPss
        | KeyKind::Ec
        | KeyKind::Dsa
        | KeyKind::Ed25519
        | KeyKind::Ed448
        | KeyKind::X25519
        | KeyKind::X448 => QuantumClass::QuantumVulnerablePublicKey,
        KeyKind::Pq(a) if is_fips_pq(a) => QuantumClass::StandardizedPostQuantum,
        KeyKind::Pq(_) => QuantumClass::Unknown,
    }
}

/// Classify a public-key algorithm by its object identifier in dotted-decimal form.
#[must_use]
pub fn classify_oid(dotted: &str) -> QuantumClass {
    crate::oids::key_kind(dotted).map_or(QuantumClass::Unknown, classify_kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes() {
        assert_eq!(
            classify_oid("1.2.840.113549.1.1.1"),
            QuantumClass::QuantumVulnerablePublicKey
        );
        assert_eq!(
            classify_oid("1.2.840.10045.2.1"),
            QuantumClass::QuantumVulnerablePublicKey
        );
        assert_eq!(
            classify_oid("1.3.101.112"),
            QuantumClass::QuantumVulnerablePublicKey
        );
        // ML-KEM-768, ML-DSA-65: FIPS 203 / 204 OIDs (NIST CSOR registry).
        assert_eq!(
            classify_oid("2.16.840.1.101.3.4.4.2"),
            QuantumClass::StandardizedPostQuantum
        );
        assert_eq!(
            classify_oid("2.16.840.1.101.3.4.3.18"),
            QuantumClass::StandardizedPostQuantum
        );
        // An unregistered neighbour must not be classified by proximity.
        assert_eq!(
            classify_oid("2.16.840.1.101.3.4.4.9"),
            QuantumClass::Unknown
        );
        assert_eq!(classify_oid("1.2.3.4"), QuantumClass::Unknown);
    }
}
