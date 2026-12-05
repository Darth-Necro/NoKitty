//! v0.1 algorithm authorization registry (compiled in, not runtime-mutable).
//!
//! Normative source: `specifications/ALGORITHM_REGISTRY.md` §3.
//! Availability (what a provider can do) is NOT represented here; this table
//! only states what `NoKitty` may authorize (NK-ARCH-005, NK-INV-002).

use crate::ids::Algorithm;

/// Authorization classification (`ALGORITHM_REGISTRY.md` §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Classification {
    /// Usable for all applicable operations when the policy allows it.
    Approved,
    /// Usable only where a policy rule names it explicitly; never in defaults.
    ApprovedRestricted,
    /// Consuming operations only (verify / decrypt / decapsulate / import public).
    LegacyReadOnly,
    /// Only in a Research-mode policy with a Research-class provider.
    ResearchOnly,
    /// Being withdrawn: consuming operations only, under explicit allowance.
    Deprecated,
    /// Never executes.
    Disabled,
    /// Not classified; never executes.
    Unknown,
}

impl Classification {
    /// Rank used for downgrade comparisons. Higher is stronger.
    /// `None` = can never be a migration target.
    #[must_use]
    pub const fn rank(self) -> Option<u8> {
        match self {
            Classification::Approved => Some(3),
            Classification::ApprovedRestricted => Some(2),
            Classification::LegacyReadOnly => Some(1),
            Classification::Deprecated => Some(0),
            Classification::ResearchOnly | Classification::Disabled | Classification::Unknown => {
                None
            }
        }
    }
}

/// Why an entry has its classification. Separates "unsafe" from "not in this release".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Basis {
    /// Classification reflects a security judgement.
    Security,
    /// Classification reflects release scope only (the mechanism may be sound).
    ReleaseScope,
    /// Classification reflects lack of a finalized specification.
    NoFinalSpecification,
}

/// One registry row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Algorithm.
    pub algorithm: Algorithm,
    /// Classification.
    pub classification: Classification,
    /// Basis for the classification.
    pub basis: Basis,
    /// Included in the built-in default operational policy.
    pub in_default_policy: bool,
}

/// Registry version identifier. Changes to the table require a new version.
pub const REGISTRY_VERSION: &str = "nokitty-registry-v0.1.0";

/// The v0.1 registry. Order matches `Algorithm::ALL`.
pub const V0_1: [Entry; 35] = {
    use Algorithm::{
        Aes256Gcm, Ed25519, HashMlDsa44Sha512, HashMlDsa65Sha512, HashMlDsa87Sha512, HkdfSha256,
        HkdfSha384, HkdfSha512, MlDsa44, MlDsa65, MlDsa87, MlKem512, MlKem768, MlKem1024, Sha3_256,
        Sha3_512, Sha256, Sha384, Sha512, Shake128, Shake256, SlhDsaSha2_128f, SlhDsaSha2_128s,
        SlhDsaSha2_192f, SlhDsaSha2_192s, SlhDsaSha2_256f, SlhDsaSha2_256s, SlhDsaShake128f,
        SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake192s, SlhDsaShake256f, SlhDsaShake256s,
        X25519, X25519MlKem768,
    };
    use Basis::{NoFinalSpecification, ReleaseScope, Security};
    use Classification::{Approved, ApprovedRestricted, Disabled, LegacyReadOnly, ResearchOnly};
    const fn e(
        algorithm: Algorithm,
        classification: Classification,
        basis: Basis,
        d: bool,
    ) -> Entry {
        Entry {
            algorithm,
            classification,
            basis,
            in_default_policy: d,
        }
    }
    [
        e(MlKem512, ApprovedRestricted, Security, false),
        e(MlKem768, Approved, Security, true),
        e(MlKem1024, Approved, Security, true),
        e(MlDsa44, ApprovedRestricted, Security, false),
        e(MlDsa65, Approved, Security, true),
        e(MlDsa87, Approved, Security, true),
        e(HashMlDsa44Sha512, Disabled, ReleaseScope, false),
        e(HashMlDsa65Sha512, Disabled, ReleaseScope, false),
        e(HashMlDsa87Sha512, Disabled, ReleaseScope, false),
        e(SlhDsaSha2_128s, Disabled, ReleaseScope, false),
        e(SlhDsaSha2_128f, Disabled, ReleaseScope, false),
        e(SlhDsaSha2_192s, Disabled, ReleaseScope, false),
        e(SlhDsaSha2_192f, Disabled, ReleaseScope, false),
        e(SlhDsaSha2_256s, Disabled, ReleaseScope, false),
        e(SlhDsaSha2_256f, Disabled, ReleaseScope, false),
        e(SlhDsaShake128s, Disabled, ReleaseScope, false),
        e(SlhDsaShake128f, Disabled, ReleaseScope, false),
        e(SlhDsaShake192s, Disabled, ReleaseScope, false),
        e(SlhDsaShake192f, Disabled, ReleaseScope, false),
        e(SlhDsaShake256s, Disabled, ReleaseScope, false),
        e(SlhDsaShake256f, Disabled, ReleaseScope, false),
        e(Aes256Gcm, Approved, Security, true),
        e(Sha256, Approved, Security, true),
        e(Sha384, Approved, Security, true),
        e(Sha512, Approved, Security, true),
        e(Sha3_256, Approved, Security, true),
        e(Sha3_512, Approved, Security, true),
        e(Shake128, ApprovedRestricted, Security, false),
        e(Shake256, ApprovedRestricted, Security, false),
        e(HkdfSha256, Approved, Security, true),
        e(HkdfSha384, Approved, Security, true),
        e(HkdfSha512, Approved, Security, true),
        e(X25519, Disabled, ReleaseScope, false),
        e(Ed25519, LegacyReadOnly, Security, false),
        e(X25519MlKem768, ResearchOnly, NoFinalSpecification, false),
    ]
};

/// Look up a classification. Anything absent is `Unknown` (fail closed).
#[must_use]
pub fn classification(alg: Algorithm) -> Classification {
    entry(alg).map_or(Classification::Unknown, |e| e.classification)
}

/// Look up a full entry.
#[must_use]
pub fn entry(alg: Algorithm) -> Option<Entry> {
    V0_1.iter().copied().find(|e| e.algorithm == alg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_covers_every_algorithm_exactly_once() {
        for a in Algorithm::ALL {
            assert_eq!(V0_1.iter().filter(|e| e.algorithm == a).count(), 1, "{a:?}");
        }
        assert_eq!(V0_1.len(), Algorithm::ALL.len());
    }

    #[test]
    fn defaults_are_only_approved() {
        for e in V0_1 {
            if e.in_default_policy {
                assert_eq!(
                    e.classification,
                    Classification::Approved,
                    "{:?}",
                    e.algorithm
                );
            }
        }
    }

    #[test]
    fn quantum_vulnerable_algorithms_are_never_approved_for_production() {
        for e in V0_1 {
            if e.algorithm.quantum_vulnerable() {
                assert!(
                    !matches!(
                        e.classification,
                        Classification::Approved | Classification::ApprovedRestricted
                    ),
                    "{:?}",
                    e.algorithm
                );
            }
        }
    }

    #[test]
    fn hybrid_without_final_spec_is_research_only() {
        assert_eq!(
            classification(Algorithm::X25519MlKem768),
            Classification::ResearchOnly
        );
    }
}
