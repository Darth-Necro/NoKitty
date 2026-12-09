//! Identifier tables for inspection. These map object identifiers to *names and classes for reporting*; they
//! are not an algorithm registry and grant nothing (authorization stays in `nokitty-core`'s policy engine).
//! An identifier absent from these tables is reported as unsupported, never guessed.

use crate::der::Tlv;
use nokitty_core::ids::Algorithm;

/// Public-key algorithm kinds distinguished by the inspector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyKind {
    Rsa,
    Ec,
    Dsa,
    Ed25519,
    Ed448,
    X25519,
    X448,
    /// A FIPS 203/204/205 algorithm known to `nokitty-core`.
    Pq(Algorithm),
    /// `RSASSA-PSS` (RFC 8017) as a key type.
    RsaPss,
}

/// Hash class of a signature algorithm, for deprecation assessment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HashClass {
    Md2,
    Md5,
    Sha1,
    /// SHA-2 or SHA-3 family, or a scheme that fixes its own hash.
    Current,
    /// The hash lives in unparsed parameters (RSASSA-PSS).
    InParameters,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct SigAlg {
    pub(crate) name: &'static str,
    pub(crate) key: KeyKind,
    pub(crate) hash: HashClass,
}

/// Dotted-decimal form of an OID TLV, or `None` if it is malformed or longer than `nokitty-core`'s limit.
pub(crate) fn dotted(oid: &Tlv<'_>) -> Option<String> {
    let arcs = nokitty_core::oid::decode(oid.raw).ok()?;
    Some(
        arcs.iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join("."),
    )
}

fn pq_by_dotted(d: &str) -> Option<Algorithm> {
    Algorithm::ALL.iter().copied().find(|a| {
        a.oid().is_some_and(|arcs| {
            arcs.iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(".")
                == d
        })
    })
}

/// Whether `a` is a FIPS 203/204/205 algorithm.
pub(crate) fn is_fips_pq(a: Algorithm) -> bool {
    let id = a.canonical_id();
    id.starts_with("ml-kem") || id.starts_with("ml-dsa") || id.starts_with("slh-dsa")
}

pub(crate) fn key_kind(d: &str) -> Option<KeyKind> {
    Some(match d {
        "1.2.840.113549.1.1.1" => KeyKind::Rsa,
        "1.2.840.113549.1.1.10" => KeyKind::RsaPss,
        "1.2.840.10045.2.1" => KeyKind::Ec,
        "1.2.840.10040.4.1" => KeyKind::Dsa,
        "1.3.101.112" => KeyKind::Ed25519,
        "1.3.101.113" => KeyKind::Ed448,
        "1.3.101.110" => KeyKind::X25519,
        "1.3.101.111" => KeyKind::X448,
        _ => {
            let a = pq_by_dotted(d).filter(|a| is_fips_pq(*a))?;
            KeyKind::Pq(a)
        }
    })
}

pub(crate) fn sig_alg(d: &str) -> Option<SigAlg> {
    use HashClass::{Current, InParameters, Md2, Md5, Sha1};
    use KeyKind::{Dsa, Ec, Ed448, Ed25519, Rsa, RsaPss};
    let (name, key, hash) = match d {
        "1.2.840.113549.1.1.2" => ("md2WithRSAEncryption", Rsa, Md2),
        "1.2.840.113549.1.1.4" => ("md5WithRSAEncryption", Rsa, Md5),
        "1.2.840.113549.1.1.5" => ("sha1WithRSAEncryption", Rsa, Sha1),
        "1.2.840.113549.1.1.11" => ("sha256WithRSAEncryption", Rsa, Current),
        "1.2.840.113549.1.1.12" => ("sha384WithRSAEncryption", Rsa, Current),
        "1.2.840.113549.1.1.13" => ("sha512WithRSAEncryption", Rsa, Current),
        "1.2.840.113549.1.1.10" => ("RSASSA-PSS", RsaPss, InParameters),
        "1.2.840.10045.4.1" => ("ecdsa-with-SHA1", Ec, Sha1),
        "1.2.840.10045.4.3.2" => ("ecdsa-with-SHA256", Ec, Current),
        "1.2.840.10045.4.3.3" => ("ecdsa-with-SHA384", Ec, Current),
        "1.2.840.10045.4.3.4" => ("ecdsa-with-SHA512", Ec, Current),
        "1.2.840.10040.4.3" => ("dsa-with-sha1", Dsa, Sha1),
        "2.16.840.1.101.3.4.3.2" => ("dsa-with-sha256", Dsa, Current),
        "1.3.101.112" => ("Ed25519", Ed25519, Current),
        "1.3.101.113" => ("Ed448", Ed448, Current),
        _ => {
            let a = pq_by_dotted(d).filter(|a| is_fips_pq(*a))?;
            return Some(SigAlg {
                name: a.canonical_id(),
                key: KeyKind::Pq(a),
                hash: Current,
            });
        }
    };
    Some(SigAlg { name, key, hash })
}

/// Named elliptic curve: (name, security bits, weak).
pub(crate) fn curve(d: &str) -> Option<(&'static str, u16, bool)> {
    Some(match d {
        "1.2.840.10045.3.1.1" => ("secp192r1 (P-192)", 96, true),
        "1.3.132.0.33" => ("secp224r1 (P-224)", 112, true),
        "1.2.840.10045.3.1.7" => ("secp256r1 (P-256)", 128, false),
        "1.3.132.0.10" => ("secp256k1", 128, false),
        "1.3.132.0.34" => ("secp384r1 (P-384)", 192, false),
        "1.3.132.0.35" => ("secp521r1 (P-521)", 256, false),
        _ => return None,
    })
}
