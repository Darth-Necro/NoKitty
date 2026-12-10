//! Strict DER codec for public and private key interchange (`KEY_FORMATS.md` §3-§4;
//! NK-INV-010, NK-INV-011).
//!
//! * Public keys: `SubjectPublicKeyInfo` (RFC 5280 §4.1.2.7) with the ML-KEM and ML-DSA
//!   `AlgorithmIdentifier` and **parameters absent**.
//! * Private keys: `OneAsymmetricKey` (RFC 5958) whose `privateKey` OCTET STRING holds the
//!   DER of the ML-KEM / ML-DSA private-key `CHOICE`. Only the `seed` alternative,
//!   `[0] IMPLICIT OCTET STRING` (identifier octet `0x80`), is accepted or produced.
//!   The `expandedKey` (`0x04`) and `both` (`0x30`) alternatives are rejected.
//!
//! The `CHOICE` definitions and tag values were read from the LAMPS working-group source
//! of the specifications (`X509-ML-DSA-2025.asn`, `X509-ML-KEM-2025.asn`; provenance in
//! the `tests` module and in `STANDARDS_REGISTER.md` §6).
//!
//! Rules enforced, with no repair or normalization:
//!
//! * definite lengths only, minimally encoded, at most two length octets;
//! * total input at most [`MAX_DER`] bytes, checked before any parsing;
//! * no trailing bytes at any level;
//! * OID matched exactly ([`crate::oid`]); unknown OID → `UnknownAlgorithmIdentifier`;
//!   registered algorithms other than ML-KEM / ML-DSA → `UnsupportedAlgorithm`;
//! * key and seed lengths exactly as FIPS 203 / FIPS 204 fix them for that OID;
//! * BIT STRING with zero unused bits;
//! * ML-KEM encapsulation keys pass the FIPS 203 §7.2 modulus check ([`crate::fips203`]);
//! * PKCS#8 `version` v1 (0) or v2 (1); `attributes` rejected; `publicKey` only with v2.
//!
//! Every accepted input re-encodes to the identical bytes (canonicality), which the tests
//! check over all single-byte mutations of the published examples.

use crate::errors::ErrorKind;
use crate::fips203;
use crate::ids::Algorithm;
use crate::oid::{self, OidError};
use crate::provider::{Secret, SecretVec};
use crate::sizes;

/// Maximum DER input accepted (`RESOURCE_LIMITS.md` §2: 64 KiB).
pub const MAX_DER: usize = 64 * 1024;

const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
/// `seed [0] IMPLICIT OCTET STRING` (primitive, context-specific 0).
const TAG_SEED: u8 = 0x80;
/// RFC 5958 `publicKey [1] IMPLICIT BIT STRING` (primitive, context-specific 1).
const TAG_PUBLIC_KEY: u8 = 0x81;
/// RFC 5958 `attributes [0] IMPLICIT SET OF` (constructed, context-specific 0).
const TAG_ATTRIBUTES: u8 = 0xA0;

/// Key-format failure. Each variant maps to exactly one `ErrorKind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormatError {
    /// Input exceeds [`MAX_DER`].
    TooLarge,
    /// A length runs past the end of its enclosing value.
    Truncated,
    /// Unexpected identifier octet.
    BadTag,
    /// Indefinite length, more than two length octets, or non-minimal length.
    BadLength,
    /// Bytes after the end of a structure.
    TrailingData,
    /// `AlgorithmIdentifier.parameters` present (including NULL).
    ParametersPresent,
    /// BIT STRING with non-zero unused-bit count, or empty.
    BitStringUnusedBits,
    /// OID is malformed DER.
    MalformedOid,
    /// Well-formed OID that names no `NoKitty` algorithm.
    UnknownOid,
    /// Registered algorithm that has no key format in v0.1 (not ML-KEM / ML-DSA).
    AlgorithmNotAllowed,
    /// Public key or seed length differs from the standard size for the OID.
    WrongKeyLength,
    /// ML-KEM encapsulation key fails the FIPS 203 §7.2 modulus check.
    EncapsulationKeyCheck,
    /// `expandedKey` private-key form (seed-only policy, ADR-0106).
    ExpandedKeyRejected,
    /// `both` private-key form (seed-only policy, ADR-0106).
    BothFormRejected,
    /// PKCS#8 `version` other than v1 (0) or v2 (1).
    UnsupportedVersion,
    /// PKCS#8 `attributes` present.
    AttributesRejected,
    /// `publicKey` present in a v1 structure.
    PublicKeyInV1,
}

impl From<FormatError> for ErrorKind {
    fn from(e: FormatError) -> ErrorKind {
        use FormatError::{
            AlgorithmNotAllowed, AttributesRejected, BadLength, BadTag, BitStringUnusedBits,
            BothFormRejected, EncapsulationKeyCheck, ExpandedKeyRejected, MalformedOid,
            ParametersPresent, PublicKeyInV1, TooLarge, TrailingData, Truncated, UnknownOid,
            UnsupportedVersion, WrongKeyLength,
        };
        match e {
            TooLarge => ErrorKind::ResourceLimitExceeded,
            Truncated | BadTag | BadLength | TrailingData | ParametersPresent
            | BitStringUnusedBits | MalformedOid | AttributesRejected | PublicKeyInV1 => {
                ErrorKind::MalformedEncoding
            }
            UnknownOid => ErrorKind::UnknownAlgorithmIdentifier,
            AlgorithmNotAllowed => ErrorKind::UnsupportedAlgorithm,
            WrongKeyLength | EncapsulationKeyCheck | ExpandedKeyRejected | BothFormRejected => {
                ErrorKind::InvalidKey
            }
            UnsupportedVersion => ErrorKind::UnsupportedFormatVersion,
        }
    }
}

/// Decoded `SubjectPublicKeyInfo`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubjectPublicKey {
    /// Algorithm fixed by the OID; the key is bound to it permanently.
    pub algorithm: Algorithm,
    /// Raw FIPS 203 `ek` or FIPS 204 `pk`.
    pub key: Vec<u8>,
}

/// Decoded seed-only `OneAsymmetricKey`.
#[derive(Debug)]
pub struct SeedPrivateKey {
    /// Algorithm fixed by the OID.
    pub algorithm: Algorithm,
    /// 0 (v1) or 1 (v2).
    pub version: u8,
    /// ML-KEM `d || z` (64 bytes) or ML-DSA `xi` (32 bytes).
    pub seed: SecretVec,
    /// v2 `publicKey`, length-checked. The provider compares it with the derived public
    /// key (`KEY_FORMATS.md` §3 rule 6); the model has no cryptography to derive it.
    pub embedded_public_key: Option<Vec<u8>>,
}

/// Public-key and seed lengths for an algorithm that has a v0.1 key format.
const fn key_lengths(a: Algorithm) -> Option<(usize, usize)> {
    if let Some((ek, _, _, _)) = sizes::mlkem_sizes(a) {
        return Some((ek, 64));
    }
    if let Some((pk, _, _)) = sizes::mldsa_sizes(a) {
        return Some((pk, 32));
    }
    None
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    fn byte(&mut self) -> Result<u8, FormatError> {
        let b = *self.buf.get(self.pos).ok_or(FormatError::Truncated)?;
        self.pos += 1;
        Ok(b)
    }

    fn peek(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    fn is_empty(&self) -> bool {
        self.pos == self.buf.len()
    }

    /// Read one TLV with the given identifier octet; return its contents.
    fn expect(&mut self, tag: u8) -> Result<&'a [u8], FormatError> {
        if self.byte()? != tag {
            return Err(FormatError::BadTag);
        }
        let first = self.byte()?;
        let len = match first {
            0x00..=0x7f => usize::from(first),
            0x81 => {
                let l = usize::from(self.byte()?);
                if l < 0x80 {
                    return Err(FormatError::BadLength);
                }
                l
            }
            0x82 => {
                let l = (usize::from(self.byte()?) << 8) | usize::from(self.byte()?);
                if l < 0x100 {
                    return Err(FormatError::BadLength);
                }
                l
            }
            // 0x80 is the indefinite form; 0x83.. would need more than two octets.
            _ => return Err(FormatError::BadLength),
        };
        let end = self.pos.checked_add(len).ok_or(FormatError::Truncated)?;
        let content = self.buf.get(self.pos..end).ok_or(FormatError::Truncated)?;
        self.pos = end;
        Ok(content)
    }

    fn finish(&self) -> Result<(), FormatError> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(FormatError::TrailingData)
        }
    }
}

/// Read the only TLV of `input`, which must fill it exactly.
fn single(input: &[u8], tag: u8) -> Result<&[u8], FormatError> {
    if input.len() > MAX_DER {
        return Err(FormatError::TooLarge);
    }
    let mut r = Reader::new(input);
    let content = r.expect(tag)?;
    r.finish()?;
    Ok(content)
}

fn algorithm_identifier(r: &mut Reader<'_>) -> Result<(Algorithm, usize, usize), FormatError> {
    let mut a = Reader::new(r.expect(TAG_SEQUENCE)?);
    let oid_content = a.expect(TAG_OID)?;
    if !a.is_empty() {
        return Err(FormatError::ParametersPresent);
    }
    // Re-assemble the TLV for `oid::algorithm_from_der`. OID content is bounded by
    // `oid::MAX_OID_CONTENT` (< 128), so the short form is the only valid length.
    let len = u8::try_from(oid_content.len()).map_err(|_| FormatError::MalformedOid)?;
    let mut tlv = vec![TAG_OID, len];
    tlv.extend_from_slice(oid_content);
    let alg = oid::algorithm_from_der(&tlv).map_err(|e| match e {
        OidError::Unknown => FormatError::UnknownOid,
        _ => FormatError::MalformedOid,
    })?;
    let (pk_len, seed_len) = key_lengths(alg).ok_or(FormatError::AlgorithmNotAllowed)?;
    Ok((alg, pk_len, seed_len))
}

fn bit_string_bytes(content: &[u8]) -> Result<&[u8], FormatError> {
    match content.split_first() {
        Some((0, rest)) => Ok(rest),
        _ => Err(FormatError::BitStringUnusedBits),
    }
}

fn check_public_key(alg: Algorithm, key: &[u8], expected: usize) -> Result<(), FormatError> {
    if key.len() != expected {
        return Err(FormatError::WrongKeyLength);
    }
    if sizes::mlkem_sizes(alg).is_some() {
        fips203::check_encapsulation_key(alg, key)
            .map_err(|_| FormatError::EncapsulationKeyCheck)?;
    }
    Ok(())
}

/// Decode a DER `SubjectPublicKeyInfo`.
///
/// # Errors
///
/// A [`FormatError`] for any deviation from the rules in the module documentation.
pub fn decode_spki(der: &[u8]) -> Result<SubjectPublicKey, FormatError> {
    let mut r = Reader::new(single(der, TAG_SEQUENCE)?);
    let (algorithm, pk_len, _) = algorithm_identifier(&mut r)?;
    let key = bit_string_bytes(r.expect(TAG_BIT_STRING)?)?;
    r.finish()?;
    check_public_key(algorithm, key, pk_len)?;
    Ok(SubjectPublicKey {
        algorithm,
        key: key.to_vec(),
    })
}

/// Decode a DER seed-only `OneAsymmetricKey`.
///
/// # Errors
///
/// A [`FormatError`] for any deviation from the rules in the module documentation.
pub fn decode_pkcs8_seed(der: &[u8]) -> Result<SeedPrivateKey, FormatError> {
    let mut r = Reader::new(single(der, TAG_SEQUENCE)?);

    let version = match r.expect(TAG_INTEGER)? {
        [v @ (0 | 1)] => *v,
        [] => return Err(FormatError::BadLength),
        // X.690 §8.3.2: the first nine bits must not be all zero or all one.
        [0x00, b, ..] if b & 0x80 == 0 => return Err(FormatError::BadLength),
        [0xff, b, ..] if b & 0x80 != 0 => return Err(FormatError::BadLength),
        _ => return Err(FormatError::UnsupportedVersion),
    };

    let (algorithm, pk_len, seed_len) = algorithm_identifier(&mut r)?;

    let choice = r.expect(TAG_OCTET_STRING)?;
    let seed = match choice.first() {
        Some(&TAG_SEED) => {
            let mut c = Reader::new(choice);
            let s = c.expect(TAG_SEED)?;
            c.finish()?;
            s
        }
        Some(&TAG_OCTET_STRING) => return Err(FormatError::ExpandedKeyRejected),
        Some(&TAG_SEQUENCE) => return Err(FormatError::BothFormRejected),
        _ => return Err(FormatError::BadTag),
    };

    if r.peek() == Some(TAG_ATTRIBUTES) {
        return Err(FormatError::AttributesRejected);
    }
    let embedded_public_key = if r.peek() == Some(TAG_PUBLIC_KEY) {
        if version == 0 {
            return Err(FormatError::PublicKeyInV1);
        }
        let pk = bit_string_bytes(r.expect(TAG_PUBLIC_KEY)?)?;
        check_public_key(algorithm, pk, pk_len)?;
        Some(pk.to_vec())
    } else {
        None
    };
    r.finish()?;

    if seed.len() != seed_len {
        return Err(FormatError::WrongKeyLength);
    }
    Ok(SeedPrivateKey {
        algorithm,
        version,
        seed: Secret::new(seed.to_vec()),
        embedded_public_key,
    })
}

fn push_tlv(out: &mut Vec<u8>, tag: u8, content: &[u8]) -> Result<(), FormatError> {
    out.push(tag);
    match (u8::try_from(content.len()), u16::try_from(content.len())) {
        (Ok(n), _) if n < 0x80 => out.push(n),
        (Ok(n), _) => out.extend([0x81, n]),
        (Err(_), Ok(n)) => {
            out.push(0x82);
            out.extend(n.to_be_bytes());
        }
        (Err(_), Err(_)) => return Err(FormatError::TooLarge),
    }
    out.extend_from_slice(content);
    Ok(())
}

fn algorithm_identifier_der(alg: Algorithm) -> Result<Vec<u8>, FormatError> {
    let arcs = alg.oid().ok_or(FormatError::AlgorithmNotAllowed)?;
    let oid_tlv = oid::encode(arcs).map_err(|_| FormatError::MalformedOid)?;
    let mut out = Vec::new();
    push_tlv(&mut out, TAG_SEQUENCE, &oid_tlv)?;
    Ok(out)
}

/// Encode a `SubjectPublicKeyInfo`. Validates the key exactly as [`decode_spki`] does.
///
/// # Errors
///
/// `AlgorithmNotAllowed`, `WrongKeyLength` or `EncapsulationKeyCheck`.
pub fn encode_spki(alg: Algorithm, key: &[u8]) -> Result<Vec<u8>, FormatError> {
    let (pk_len, _) = key_lengths(alg).ok_or(FormatError::AlgorithmNotAllowed)?;
    check_public_key(alg, key, pk_len)?;
    let mut bits = Vec::with_capacity(key.len() + 1);
    bits.push(0);
    bits.extend_from_slice(key);
    let mut body = algorithm_identifier_der(alg)?;
    push_tlv(&mut body, TAG_BIT_STRING, &bits)?;
    let mut out = Vec::new();
    push_tlv(&mut out, TAG_SEQUENCE, &body)?;
    Ok(out)
}

/// Encode a v1 seed-only `OneAsymmetricKey` (the only private form `NoKitty` produces,
/// `KEY_FORMATS.md` §4 rule 2). Output is deterministic.
///
/// # Errors
///
/// `AlgorithmNotAllowed` or `WrongKeyLength`.
pub fn encode_pkcs8_seed(alg: Algorithm, seed: &[u8]) -> Result<SecretVec, FormatError> {
    let (_, seed_len) = key_lengths(alg).ok_or(FormatError::AlgorithmNotAllowed)?;
    if seed.len() != seed_len {
        return Err(FormatError::WrongKeyLength);
    }
    let mut choice = Vec::with_capacity(seed_len + 2);
    push_tlv(&mut choice, TAG_SEED, seed)?;
    let mut body = vec![TAG_INTEGER, 0x01, 0x00];
    body.extend(algorithm_identifier_der(alg)?);
    push_tlv(&mut body, TAG_OCTET_STRING, &choice)?;
    let mut out = Vec::new();
    push_tlv(&mut out, TAG_SEQUENCE, &body)?;
    Ok(Secret::new(out))
}

#[cfg(test)]
mod tests {
    //! External anchors: the example keys published by the IETF LAMPS working group,
    //! fetched 2026-12-04 from
    //! `https://raw.githubusercontent.com/lamps-wg/{dilithium,kyber}-certificates/main/`
    //! (`examples/ML-DSA-*`, `example/ML-KEM-*`). All examples use the seed
    //! `00 01 02 ...`. The repository commit could not be resolved (GitHub API for that
    //! organization not reachable from the session); SHA-256 of each fetched PEM file is
    //! recorded so the inputs can be re-checked:
    //!
    //! | File | SHA-256 |
    //! |---|---|
    //! | ML-DSA-44-seed.priv | 1f3d0545ff888b8558127fa4a86e866a450b074e0850d9c0471b46a2a2c8a2a7 |
    //! | ML-DSA-65-seed.priv | 3022c858985bc5e8284cff673c06d78d55e88152fcf9a6f5e61ad9f63e5f0e0c |
    //! | ML-DSA-87-seed.priv | 855cdfe5bea4a003e5a2d5f58fb78e7d96ed019f68812f41a6be1125b796a846 |
    //! | ML-KEM-512-seed.priv | 1f823c67ac65aab4b3010be697e1717ea3b5f9cbdaa90e7b440b8f1ba86354d6 |
    //! | ML-KEM-768-seed.priv | 5b4016f2b947e79469ea8bf06011d2d5404d16aa723ea6f2c4b29da8e40cdf5f |
    //! | ML-KEM-1024-seed.priv | 3ae21ecd3f5731a0e6b311931cf9970e908827cd7c76d9401d1415578622170b |
    //! | ML-DSA-44.pub | e8c997db43b377029f99957c26a9eb4ddf628bf88f95603b9f8a5cb56ffb57c0 |
    //! | ML-DSA-65.pub | 2362f97f1a94de086f16877e903d859157c6726f5e60f8e4d7309b21cbff2bb0 |
    //! | ML-DSA-87.pub | 503f443502bea293ca6b67d0e0668dd87d047273621aa74a7eed89804bcae6b5 |
    //! | ML-KEM-512.pub | 2a310646da629154d87181d88b71b7540725ead136c05ce737c9101abe8a12cf |
    //! | ML-KEM-768.pub | 990d18361a0c4d15d3f1fab8580b979867b082f5572fdf554452f189e0ccda15 |
    //! | ML-KEM-1024.pub | 4f823a8b9011d508a099189660374a2940d028890aa870fdadf47ce67238db6a |
    //! | ML-DSA-{44,65,87}-{expanded,both}.priv, ML-KEM-{512,768,1024}-{expanded,both}.priv | headers only, quoted below |
    //!
    //! Only DER header octets and the seed-only encodings (which the format and the
    //! public seed fully determine) are reproduced here; no upstream key body is copied.
    //! The model has no cryptography, so it cannot derive public keys from seeds.

    use super::*;

    const KEY_ALGS: [Algorithm; 6] = [
        Algorithm::MlDsa44,
        Algorithm::MlDsa65,
        Algorithm::MlDsa87,
        Algorithm::MlKem512,
        Algorithm::MlKem768,
        Algorithm::MlKem1024,
    ];

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn seed_for(alg: Algorithm) -> Vec<u8> {
        (0..key_lengths(alg).unwrap().1)
            .map(|i| u8::try_from(i).unwrap())
            .collect()
    }

    /// Full DER of the published seed-only examples.
    fn published_seed_der(alg: Algorithm) -> Vec<u8> {
        let s = match alg {
            Algorithm::MlDsa44 => {
                "3034020100300b06096086480165030403110422802000\
                 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
            }
            Algorithm::MlDsa65 => {
                "3034020100300b06096086480165030403120422802000\
                 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
            }
            Algorithm::MlDsa87 => {
                "3034020100300b06096086480165030403130422802000\
                 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
            }
            Algorithm::MlKem512 => {
                "3054020100300b06096086480165030404010442804000\
                 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
                 202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
            }
            Algorithm::MlKem768 => {
                "3054020100300b06096086480165030404020442804000\
                 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
                 202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
            }
            Algorithm::MlKem1024 => {
                "3054020100300b06096086480165030404030442804000\
                 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
                 202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
            }
            _ => unreachable!(),
        };
        hex(s)
    }

    /// First 22 octets of the published SPKI examples (everything before the key).
    fn published_spki_header(alg: Algorithm) -> Vec<u8> {
        hex(match alg {
            Algorithm::MlDsa44 => "30820532300b06096086480165030403110382052100",
            Algorithm::MlDsa65 => "308207b2300b0609608648016503040312038207a100",
            Algorithm::MlDsa87 => "30820a32300b060960864801650304031303820a2100",
            Algorithm::MlKem512 => "30820332300b06096086480165030404010382032100",
            Algorithm::MlKem768 => "308204b2300b0609608648016503040402038204a100",
            Algorithm::MlKem1024 => "30820632300b06096086480165030404030382062100",
            _ => unreachable!(),
        })
    }

    /// First 26 octets of the published `expandedKey` and `both` examples.
    fn published_private_header(alg: Algorithm, both: bool) -> Vec<u8> {
        hex(match (alg, both) {
            (Algorithm::MlDsa44, false) => "30820a18020100300b060960864801650304031104820a040482",
            (Algorithm::MlDsa44, true) => "30820a3e020100300b060960864801650304031104820a2a3082",
            (Algorithm::MlDsa65, false) => "30820fd8020100300b060960864801650304031204820fc40482",
            (Algorithm::MlDsa65, true) => "30820ffe020100300b060960864801650304031204820fea3082",
            (Algorithm::MlDsa87, false) => "30821338020100300b0609608648016503040313048213240482",
            (Algorithm::MlDsa87, true) => "3082135e020100300b06096086480165030403130482134a3082",
            (Algorithm::MlKem512, false) => "30820678020100300b0609608648016503040401048206640482",
            (Algorithm::MlKem512, true) => "308206be020100300b0609608648016503040401048206aa3082",
            (Algorithm::MlKem768, false) => "30820978020100300b0609608648016503040402048209640482",
            (Algorithm::MlKem768, true) => "308209be020100300b0609608648016503040402048209aa3082",
            (Algorithm::MlKem1024, false) => "30820c78020100300b060960864801650304040304820c640482",
            (Algorithm::MlKem1024, true) => "30820cbe020100300b060960864801650304040304820caa3082",
            _ => unreachable!(),
        })
    }

    /// Expanded private-key sizes (FIPS 203 §8 `dk`, FIPS 204 §4 `sk`).
    fn expanded_len(alg: Algorithm) -> usize {
        sizes::mlkem_sizes(alg)
            .map(|s| s.1)
            .or_else(|| sizes::mldsa_sizes(alg).map(|s| s.1))
            .unwrap()
    }

    fn pkcs8_with_choice(alg: Algorithm, choice: &[u8]) -> Vec<u8> {
        let mut body = vec![TAG_INTEGER, 1, 0];
        body.extend(algorithm_identifier_der(alg).unwrap());
        push_tlv(&mut body, TAG_OCTET_STRING, choice).unwrap();
        let mut out = Vec::new();
        push_tlv(&mut out, TAG_SEQUENCE, &body).unwrap();
        out
    }

    fn expanded_form(alg: Algorithm) -> Vec<u8> {
        let mut choice = Vec::new();
        push_tlv(&mut choice, TAG_OCTET_STRING, &vec![0u8; expanded_len(alg)]).unwrap();
        pkcs8_with_choice(alg, &choice)
    }

    fn both_form(alg: Algorithm) -> Vec<u8> {
        let mut inner = Vec::new();
        push_tlv(&mut inner, TAG_OCTET_STRING, &seed_for(alg)).unwrap();
        push_tlv(&mut inner, TAG_OCTET_STRING, &vec![0u8; expanded_len(alg)]).unwrap();
        let mut choice = Vec::new();
        push_tlv(&mut choice, TAG_SEQUENCE, &inner).unwrap();
        pkcs8_with_choice(alg, &choice)
    }

    fn zero_key(alg: Algorithm) -> Vec<u8> {
        vec![0u8; key_lengths(alg).unwrap().0]
    }

    #[test]
    fn seed_only_encoding_matches_published_examples() {
        for alg in KEY_ALGS {
            let der = encode_pkcs8_seed(alg, &seed_for(alg)).unwrap();
            assert_eq!(der.expose_secret(), &published_seed_der(alg), "{alg:?}");
            let k = decode_pkcs8_seed(&published_seed_der(alg)).unwrap();
            assert_eq!(k.algorithm, alg);
            assert_eq!(k.version, 0);
            assert_eq!(k.seed.expose_secret(), &seed_for(alg));
            assert!(k.embedded_public_key.is_none());
        }
    }

    #[test]
    fn spki_header_matches_published_examples() {
        for alg in KEY_ALGS {
            let der = encode_spki(alg, &zero_key(alg)).unwrap();
            assert_eq!(der[..22], published_spki_header(alg)[..], "{alg:?}");
            assert_eq!(der.len(), 22 + key_lengths(alg).unwrap().0);
            let pk = decode_spki(&der).unwrap();
            assert_eq!(pk.algorithm, alg);
            assert_eq!(pk.key, zero_key(alg));
        }
    }

    #[test]
    fn expanded_and_both_forms_are_rejected() {
        for alg in KEY_ALGS {
            let e = expanded_form(alg);
            assert_eq!(e[..26], published_private_header(alg, false)[..], "{alg:?}");
            assert_eq!(
                decode_pkcs8_seed(&e).unwrap_err(),
                FormatError::ExpandedKeyRejected
            );
            let b = both_form(alg);
            assert_eq!(b[..26], published_private_header(alg, true)[..], "{alg:?}");
            assert_eq!(
                decode_pkcs8_seed(&b).unwrap_err(),
                FormatError::BothFormRejected
            );
            assert_eq!(
                ErrorKind::from(FormatError::ExpandedKeyRejected),
                ErrorKind::InvalidKey
            );
        }
    }

    #[test]
    fn structural_strictness() {
        use FormatError::*;
        let good = published_seed_der(Algorithm::MlKem768);
        assert!(decode_pkcs8_seed(&good).is_ok());

        // Trailing byte after the outer SEQUENCE.
        let mut t = good.clone();
        t.push(0);
        assert_eq!(decode_pkcs8_seed(&t).unwrap_err(), TrailingData);

        // Non-minimal outer length (0x81 for a length < 128).
        let mut nm = vec![0x30, 0x81, good[1]];
        nm.extend(&good[2..]);
        assert_eq!(decode_pkcs8_seed(&nm).unwrap_err(), BadLength);

        // Indefinite length.
        let mut ind = vec![0x30, 0x80];
        ind.extend(&good[2..]);
        ind.extend([0, 0]);
        assert_eq!(decode_pkcs8_seed(&ind).unwrap_err(), BadLength);

        // Three length octets.
        let mut l3 = vec![0x30, 0x83, 0, 0, good[1]];
        l3.extend(&good[2..]);
        assert_eq!(decode_pkcs8_seed(&l3).unwrap_err(), BadLength);

        // NULL parameters in AlgorithmIdentifier.
        let mut body = vec![TAG_INTEGER, 1, 0];
        let mut algid = oid::encode(Algorithm::MlKem768.oid().unwrap()).unwrap();
        algid.extend([0x05, 0x00]);
        push_tlv(&mut body, TAG_SEQUENCE, &algid).unwrap();
        let mut choice = Vec::new();
        push_tlv(&mut choice, TAG_SEED, &seed_for(Algorithm::MlKem768)).unwrap();
        push_tlv(&mut body, TAG_OCTET_STRING, &choice).unwrap();
        let mut np = Vec::new();
        push_tlv(&mut np, TAG_SEQUENCE, &body).unwrap();
        assert_eq!(decode_pkcs8_seed(&np).unwrap_err(), ParametersPresent);

        // Seed one byte short and one byte long.
        for n in [63usize, 65] {
            let mut c = Vec::new();
            push_tlv(&mut c, TAG_SEED, &vec![7u8; n]).unwrap();
            let d = pkcs8_with_choice(Algorithm::MlKem768, &c);
            assert_eq!(decode_pkcs8_seed(&d).unwrap_err(), WrongKeyLength);
        }
        assert_eq!(
            encode_pkcs8_seed(Algorithm::MlDsa65, &[0u8; 64]).unwrap_err(),
            WrongKeyLength
        );

        // Trailing bytes inside the CHOICE OCTET STRING.
        let mut c = Vec::new();
        push_tlv(&mut c, TAG_SEED, &seed_for(Algorithm::MlKem768)).unwrap();
        c.push(0);
        let d = pkcs8_with_choice(Algorithm::MlKem768, &c);
        assert_eq!(decode_pkcs8_seed(&d).unwrap_err(), TrailingData);

        // Oversized input is refused before parsing.
        assert_eq!(decode_spki(&vec![0x30; MAX_DER + 1]).unwrap_err(), TooLarge);
        assert_eq!(ErrorKind::from(TooLarge), ErrorKind::ResourceLimitExceeded);
    }

    #[test]
    fn version_attributes_and_embedded_public_key() {
        use FormatError::*;
        let alg = Algorithm::MlDsa65;
        let seed = seed_for(alg);
        let build = |version: &[u8], tail: &[u8]| {
            let mut body = Vec::new();
            push_tlv(&mut body, TAG_INTEGER, version).unwrap();
            body.extend(algorithm_identifier_der(alg).unwrap());
            let mut choice = Vec::new();
            push_tlv(&mut choice, TAG_SEED, &seed).unwrap();
            push_tlv(&mut body, TAG_OCTET_STRING, &choice).unwrap();
            body.extend_from_slice(tail);
            let mut out = Vec::new();
            push_tlv(&mut out, TAG_SEQUENCE, &body).unwrap();
            out
        };
        let mut pk_field = Vec::new();
        let mut bits = vec![0u8];
        bits.extend(zero_key(alg));
        push_tlv(&mut pk_field, TAG_PUBLIC_KEY, &bits).unwrap();

        // v2 with a correctly sized publicKey is accepted and surfaced for comparison.
        let k = decode_pkcs8_seed(&build(&[1], &pk_field)).unwrap();
        assert_eq!(k.version, 1);
        assert_eq!(k.embedded_public_key, Some(zero_key(alg)));
        // v2 without publicKey is accepted.
        assert!(decode_pkcs8_seed(&build(&[1], &[])).is_ok());
        // publicKey in a v1 structure.
        assert_eq!(
            decode_pkcs8_seed(&build(&[0], &pk_field)).unwrap_err(),
            PublicKeyInV1
        );
        // Wrong-length publicKey.
        let mut short = Vec::new();
        push_tlv(&mut short, TAG_PUBLIC_KEY, &bits[..bits.len() - 1]).unwrap();
        assert_eq!(
            decode_pkcs8_seed(&build(&[1], &short)).unwrap_err(),
            WrongKeyLength
        );
        // Attributes.
        assert_eq!(
            decode_pkcs8_seed(&build(&[0], &[TAG_ATTRIBUTES, 0])).unwrap_err(),
            AttributesRejected
        );
        // Versions.
        assert_eq!(
            decode_pkcs8_seed(&build(&[2], &[])).unwrap_err(),
            UnsupportedVersion
        );
        assert_eq!(
            decode_pkcs8_seed(&build(&[0, 0], &[])).unwrap_err(),
            BadLength
        );
        assert_eq!(decode_pkcs8_seed(&build(&[], &[])).unwrap_err(), BadLength);
        assert_eq!(
            decode_pkcs8_seed(&build(&[0x01, 0x00], &[])).unwrap_err(),
            UnsupportedVersion
        );
        assert_eq!(
            ErrorKind::from(UnsupportedVersion),
            ErrorKind::UnsupportedFormatVersion
        );
    }

    #[test]
    fn algorithm_binding() {
        use FormatError::*;
        // Unknown but well-formed OID (kems 4).
        let mut body = Vec::new();
        let mut algid = Vec::new();
        push_tlv(
            &mut algid,
            TAG_SEQUENCE,
            &oid::encode(&[2, 16, 840, 1, 101, 3, 4, 4, 4]).unwrap(),
        )
        .unwrap();
        body.extend(&algid);
        push_tlv(&mut body, TAG_BIT_STRING, &[0u8; 801]).unwrap();
        let mut der = Vec::new();
        push_tlv(&mut der, TAG_SEQUENCE, &body).unwrap();
        assert_eq!(decode_spki(&der).unwrap_err(), UnknownOid);
        assert_eq!(
            ErrorKind::from(UnknownOid),
            ErrorKind::UnknownAlgorithmIdentifier
        );

        // Registered algorithms without a v0.1 key format.
        for alg in [
            Algorithm::SlhDsaSha2_128s,
            Algorithm::HashMlDsa65Sha512,
            Algorithm::Ed25519,
            Algorithm::Aes256Gcm,
        ] {
            assert_eq!(
                encode_spki(alg, &[0u8; 32]).unwrap_err(),
                AlgorithmNotAllowed
            );
            let mut body = Vec::new();
            push_tlv(
                &mut body,
                TAG_SEQUENCE,
                &oid::encode(alg.oid().unwrap()).unwrap(),
            )
            .unwrap();
            push_tlv(&mut body, TAG_BIT_STRING, &[0u8; 33]).unwrap();
            let mut der = Vec::new();
            push_tlv(&mut der, TAG_SEQUENCE, &body).unwrap();
            assert_eq!(decode_spki(&der).unwrap_err(), AlgorithmNotAllowed);
        }

        // A key of the right length for another parameter set is rejected: the OID decides.
        let der = encode_spki(Algorithm::MlKem768, &zero_key(Algorithm::MlKem768)).unwrap();
        let mut swapped = der.clone();
        // Last OID arc 0x02 (ML-KEM-768) -> 0x03 (ML-KEM-1024).
        swapped[16] = 0x03;
        assert_eq!(decode_spki(&swapped).unwrap_err(), WrongKeyLength);
    }

    #[test]
    fn spki_bit_string_and_modulus_check() {
        use FormatError::*;
        let alg = Algorithm::MlKem512;
        let mut der = encode_spki(alg, &zero_key(alg)).unwrap();
        der[21] = 1; // unused-bits octet
        assert_eq!(decode_spki(&der).unwrap_err(), BitStringUnusedBits);

        // First 12-bit coefficient = 0xFFF >= q = 3329.
        let mut ek = zero_key(alg);
        ek[0] = 0xff;
        ek[1] = 0x0f;
        assert_eq!(encode_spki(alg, &ek).unwrap_err(), EncapsulationKeyCheck);
        let mut der = encode_spki(alg, &zero_key(alg)).unwrap();
        der[22] = 0xff;
        der[23] = 0x0f;
        assert_eq!(decode_spki(&der).unwrap_err(), EncapsulationKeyCheck);
        assert_eq!(
            ErrorKind::from(EncapsulationKeyCheck),
            ErrorKind::InvalidKey
        );
    }

    /// Re-encode a decoded private key with its own version and optional public key.
    /// (`NoKitty` itself only produces v1; this oracle covers accepted v2 inputs too.)
    fn reencode(k: &SeedPrivateKey) -> Vec<u8> {
        let mut body = vec![TAG_INTEGER, 1, k.version];
        body.extend(algorithm_identifier_der(k.algorithm).unwrap());
        let mut choice = Vec::new();
        push_tlv(&mut choice, TAG_SEED, k.seed.expose_secret()).unwrap();
        push_tlv(&mut body, TAG_OCTET_STRING, &choice).unwrap();
        if let Some(pk) = &k.embedded_public_key {
            let mut bits = vec![0u8];
            bits.extend(pk);
            push_tlv(&mut body, TAG_PUBLIC_KEY, &bits).unwrap();
        }
        let mut out = Vec::new();
        push_tlv(&mut out, TAG_SEQUENCE, &body).unwrap();
        out
    }

    #[test]
    fn every_truncation_is_rejected() {
        for alg in KEY_ALGS {
            let p = published_seed_der(alg);
            for n in 0..p.len() {
                assert!(decode_pkcs8_seed(&p[..n]).is_err(), "{alg:?} prefix {n}");
            }
            let s = encode_spki(alg, &zero_key(alg)).unwrap();
            for n in 0..s.len() {
                assert!(decode_spki(&s[..n]).is_err(), "{alg:?} prefix {n}");
            }
        }
    }

    /// Canonicality: every single-byte mutation of a valid encoding is either rejected
    /// or, if accepted, re-encodes to exactly the mutated bytes. There is no input that
    /// decodes and comes back different (no normalization, NK-INV-010).
    #[test]
    fn single_byte_mutations_are_rejected_or_canonical() {
        for alg in KEY_ALGS {
            let p = published_seed_der(alg);
            for i in 0..p.len() {
                for x in [0x01u8, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0xff] {
                    let mut m = p.clone();
                    m[i] ^= x;
                    if let Ok(k) = decode_pkcs8_seed(&m) {
                        assert_eq!(reencode(&k), m, "{alg:?} byte {i} ^ {x:#x}");
                    }
                }
            }
            let s = encode_spki(alg, &zero_key(alg)).unwrap();
            // Header octets plus the first key octets.
            for i in 0..30 {
                for x in [0x01u8, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0xff] {
                    let mut m = s.clone();
                    m[i] ^= x;
                    if let Ok(k) = decode_spki(&m) {
                        assert_eq!(encode_spki(k.algorithm, &k.key).unwrap(), m);
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------ mutation-testing kills
    // Boundaries of the DER length forms (X.690 §8.1.3.5, §10.1) and of the input-size gate.

    #[test]
    fn reader_accepts_minimal_long_form_lengths_and_rejects_non_minimal_ones() {
        let mut der = vec![TAG_OCTET_STRING, 0x81, 0x80];
        der.extend([0u8; 0x80]);
        assert_eq!(
            Reader::new(&der).expect(TAG_OCTET_STRING).unwrap().len(),
            0x80
        );
        assert_eq!(
            Reader::new(&[TAG_OCTET_STRING, 0x81, 0x7f]).expect(TAG_OCTET_STRING),
            Err(FormatError::BadLength)
        );
        let mut der = vec![TAG_OCTET_STRING, 0x82, 0x01, 0x00];
        der.extend([0u8; 0x100]);
        assert_eq!(
            Reader::new(&der).expect(TAG_OCTET_STRING).unwrap().len(),
            0x100
        );
        let mut der = vec![TAG_OCTET_STRING, 0x82, 0x01, 0x23];
        der.extend([0u8; 0x123]);
        assert_eq!(
            Reader::new(&der).expect(TAG_OCTET_STRING).unwrap().len(),
            0x123
        );
        let mut der = vec![TAG_OCTET_STRING, 0x82, 0x00, 0x80];
        der.extend([0u8; 0x80]);
        assert_eq!(
            Reader::new(&der).expect(TAG_OCTET_STRING),
            Err(FormatError::BadLength)
        );
        let mut der = vec![TAG_OCTET_STRING, 0x82, 0x00, 0xff];
        der.extend([0u8; 0xff]);
        assert_eq!(
            Reader::new(&der).expect(TAG_OCTET_STRING),
            Err(FormatError::BadLength)
        );
    }

    #[test]
    fn push_tlv_uses_the_shortest_length_form() {
        for (n, head) in [
            (0x7f_usize, vec![0x04, 0x7f]),
            (0x80, vec![0x04, 0x81, 0x80]),
            (0xff, vec![0x04, 0x81, 0xff]),
            (0x100, vec![0x04, 0x82, 0x01, 0x00]),
        ] {
            let mut out = Vec::new();
            push_tlv(&mut out, 0x04, &vec![0u8; n]).unwrap();
            assert_eq!(&out[..head.len()], head.as_slice(), "content length {n}");
            assert_eq!(out.len(), head.len() + n);
        }
    }

    #[test]
    fn the_size_gate_rejects_only_inputs_above_max_der() {
        let at_limit = vec![0u8; MAX_DER];
        assert_ne!(decode_spki(&at_limit).unwrap_err(), FormatError::TooLarge);
        let above = vec![0u8; MAX_DER + 1];
        assert_eq!(decode_spki(&above).unwrap_err(), FormatError::TooLarge);
    }

    #[test]
    fn pkcs8_version_integer_is_checked_for_minimal_encoding_before_its_value() {
        let version = |v: &[u8]| {
            let mut int = vec![TAG_INTEGER, u8::try_from(v.len()).unwrap()];
            int.extend_from_slice(v);
            let mut der = vec![TAG_SEQUENCE, u8::try_from(int.len()).unwrap()];
            der.extend(int);
            decode_pkcs8_seed(&der).unwrap_err()
        };
        // Non-minimal (first nine bits equal): BadLength.
        assert_eq!(version(&[0x00, 0x01]), FormatError::BadLength);
        assert_eq!(version(&[0xff, 0x80]), FormatError::BadLength);
        // Minimal but neither 0 nor 1: UnsupportedVersion.
        assert_eq!(version(&[0x00, 0x80]), FormatError::UnsupportedVersion);
        assert_eq!(version(&[0xff, 0x7f]), FormatError::UnsupportedVersion);
        assert_eq!(version(&[0x02]), FormatError::UnsupportedVersion);
    }
}
