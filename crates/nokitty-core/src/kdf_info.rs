//! Canonical, injective encoding of the HKDF `info` input
//! (`KEY_DERIVATION.md` §5). This is an encoding of HKDF's standard `info`
//! parameter, not a new derivation function.
//!
//! ```text
//! info = "NOKITTY-KDF" || 0x01                       ; label, encoding version
//!     || u16be(len(purpose))   || purpose            ; ASCII [a-z0-9.-], 1..=64
//!     || u16be(len(alg_ids))   || alg_ids            ; canonical ids joined by ','
//!     || u16be(protocol_version)
//!     || u16be(output_len)
//!     || u16be(len(context))   || context            ; 0..=512 bytes
//! ```
//! Every variable field is length-prefixed and the field order is fixed, so
//! distinct inputs produce distinct encodings (tested below).

use crate::ids::Algorithm;

/// Domain label.
pub const LABEL: &[u8] = b"NOKITTY-KDF";
/// Encoding version.
pub const ENCODING_VERSION: u8 = 1;
/// Maximum context length.
pub const MAX_CONTEXT: usize = 512;
/// Maximum purpose length.
pub const MAX_PURPOSE: usize = 64;
/// Maximum total encoded length (fits comfortably in common provider limits).
pub const MAX_INFO: usize = 1024;

/// Input fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InfoFields<'a> {
    /// Purpose label, e.g. `"nokitty.aead-key.v1"`.
    pub purpose: &'a str,
    /// Algorithms whose outputs or keys are bound (e.g. KEM + AEAD).
    pub algorithms: &'a [Algorithm],
    /// Protocol / format version of the consumer.
    pub protocol_version: u16,
    /// Requested output length in bytes.
    pub output_len: u16,
    /// Application context (public).
    pub context: &'a [u8],
}

/// Encoding failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InfoError {
    /// Purpose empty, too long, or outside the allowed alphabet.
    BadPurpose,
    /// No algorithms bound.
    NoAlgorithms,
    /// Context too long.
    ContextTooLong,
    /// Output length zero.
    ZeroOutput,
    /// Total exceeds `MAX_INFO`.
    TooLong,
}

/// Encode.
///
/// # Errors
///
/// An `InfoError` when a field violates the length limits of `KEY_DERIVATION.md` §5.
pub fn encode(f: &InfoFields<'_>) -> Result<Vec<u8>, InfoError> {
    let p = f.purpose.as_bytes();
    if p.is_empty()
        || p.len() > MAX_PURPOSE
        || !p
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'.' || *b == b'-')
    {
        return Err(InfoError::BadPurpose);
    }
    if f.algorithms.is_empty() {
        return Err(InfoError::NoAlgorithms);
    }
    if f.context.len() > MAX_CONTEXT {
        return Err(InfoError::ContextTooLong);
    }
    if f.output_len == 0 {
        return Err(InfoError::ZeroOutput);
    }
    let algs = f
        .algorithms
        .iter()
        .map(|a| a.canonical_id())
        .collect::<Vec<_>>()
        .join(",");
    let mut out = Vec::with_capacity(64 + algs.len() + f.context.len());
    out.extend_from_slice(LABEL);
    out.push(ENCODING_VERSION);
    out.extend_from_slice(
        &u16::try_from(p.len())
            .map_err(|_| InfoError::TooLong)?
            .to_be_bytes(),
    );
    out.extend_from_slice(p);
    out.extend_from_slice(
        &u16::try_from(algs.len())
            .map_err(|_| InfoError::TooLong)?
            .to_be_bytes(),
    );
    out.extend_from_slice(algs.as_bytes());
    out.extend_from_slice(&f.protocol_version.to_be_bytes());
    out.extend_from_slice(&f.output_len.to_be_bytes());
    out.extend_from_slice(
        &u16::try_from(f.context.len())
            .map_err(|_| InfoError::TooLong)?
            .to_be_bytes(),
    );
    out.extend_from_slice(f.context);
    if out.len() > MAX_INFO {
        return Err(InfoError::TooLong);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn injective_over_adversarial_corpus() {
        let purposes = [
            "a",
            "ab",
            "a.b",
            "nokitty.aead-key.v1",
            "nokitty.aead-key.v2",
        ];
        let algsets: [&[Algorithm]; 4] = [
            &[Algorithm::MlKem768],
            &[Algorithm::MlKem768, Algorithm::Aes256Gcm],
            &[Algorithm::Aes256Gcm, Algorithm::MlKem768],
            &[Algorithm::MlKem1024],
        ];
        let contexts: [&[u8]; 6] = [b"", b"b", b"ab", b"\x00", b"\x00\x01", b",ml-kem-768"];
        let mut seen: BTreeMap<Vec<u8>, String> = BTreeMap::new();
        for p in purposes {
            for a in algsets {
                for c in contexts {
                    for pv in [0u16, 1, 256] {
                        for ol in [16u16, 32, 64] {
                            let f = InfoFields {
                                purpose: p,
                                algorithms: a,
                                protocol_version: pv,
                                output_len: ol,
                                context: c,
                            };
                            let enc = encode(&f).unwrap();
                            let tag = format!("{f:?}");
                            if let Some(prev) = seen.insert(enc, tag.clone()) {
                                panic!("collision: {prev} vs {tag}");
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn rejects_bad_inputs() {
        let ok = InfoFields {
            purpose: "x",
            algorithms: &[Algorithm::HkdfSha256],
            protocol_version: 1,
            output_len: 32,
            context: b"",
        };
        assert!(encode(&ok).is_ok());
        for bad in ["", "UPPER", "sp ace", "nul\0", &"a".repeat(65)] {
            assert_eq!(
                encode(&InfoFields {
                    purpose: bad,
                    ..ok.clone()
                }),
                Err(InfoError::BadPurpose)
            );
        }
        assert_eq!(
            encode(&InfoFields {
                algorithms: &[],
                ..ok.clone()
            }),
            Err(InfoError::NoAlgorithms)
        );
        assert_eq!(
            encode(&InfoFields {
                output_len: 0,
                ..ok.clone()
            }),
            Err(InfoError::ZeroOutput)
        );
        let big = vec![0u8; 513];
        assert_eq!(
            encode(&InfoFields {
                context: &big,
                ..ok
            }),
            Err(InfoError::ContextTooLong)
        );
    }

    #[test]
    fn layout_is_stable() {
        let f = InfoFields {
            purpose: "p",
            algorithms: &[Algorithm::Sha256],
            protocol_version: 1,
            output_len: 32,
            context: b"c",
        };
        let mut want = b"NOKITTY-KDF\x01\x00\x01p\x00\x07sha-256\x00\x01\x00\x20\x00\x01c".to_vec();
        assert_eq!(encode(&f).unwrap(), want.split_off(0));
    }
}
