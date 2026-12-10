//! Strict DER OBJECT IDENTIFIER encode/decode (X.690 §8.19, §10) with
//! resource limits. Used to bind SPKI/PKCS#8 algorithm identifiers to
//! `Algorithm` with exact matching (`KEY_FORMATS.md` §4; NK-INV-010/011).

use crate::ids::Algorithm;

/// Maximum accepted OID content length (bytes). All registered OIDs are <= 11.
pub const MAX_OID_CONTENT: usize = 32;
/// Maximum octets per subidentifier, in both directions (9 x 7 = 63 bits).
const MAX_ARC_BYTES: usize = 9;
/// Largest subidentifier that fits in [`MAX_ARC_BYTES`] octets.
const MAX_ARC_VALUE: u64 = (1 << (7 * MAX_ARC_BYTES)) - 1;

/// OID decode failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OidError {
    /// Not tag 0x06.
    WrongTag,
    /// Long-form or indefinite length, or length mismatch.
    BadLength,
    /// Content longer than `MAX_OID_CONTENT`.
    TooLong,
    /// Empty content.
    Empty,
    /// Arc encoded with a leading 0x80 octet (non-minimal) or truncated.
    NonMinimalOrTruncated,
    /// Arc exceeds limit.
    ArcTooLarge,
    /// Valid OID, not a `NoKitty` algorithm.
    Unknown,
}

/// Encode arcs as a complete DER TLV.
///
/// # Errors
///
/// `Empty` for fewer than two arcs or an invalid first/second arc (X.690 §8.19.4);
/// `ArcTooLarge` if any subidentifier would need more than `MAX_ARC_BYTES` octets, so that
/// [`decode`] accepts everything this function produces; `TooLong` if the content would exceed
/// [`MAX_OID_CONTENT`].
pub fn encode(arcs: &[u64]) -> Result<Vec<u8>, OidError> {
    let valid_head = arcs.len() >= 2 && arcs[0] <= 2 && (arcs[0] == 2 || arcs[1] < 40);
    if !valid_head {
        return Err(OidError::Empty);
    }
    // X.690 §8.19.4: the first subidentifier is arcs[0] * 40 + arcs[1]; for arc 2 the second arc
    // is unbounded, so the sum is checked rather than allowed to wrap.
    let first = (arcs[0] * 40)
        .checked_add(arcs[1])
        .ok_or(OidError::ArcTooLarge)?;
    if std::iter::once(first)
        .chain(arcs[2..].iter().copied())
        .any(|v| v > MAX_ARC_VALUE)
    {
        return Err(OidError::ArcTooLarge);
    }
    let mut body = Vec::new();
    let mut push = |mut v: u64| {
        let mut tmp = [0u8; 10];
        let mut i = tmp.len();
        loop {
            i -= 1;
            tmp[i] = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                break;
            }
        }
        let n = tmp.len();
        for (j, b) in tmp[i..].iter().enumerate() {
            body.push(if i + j + 1 < n { b | 0x80 } else { *b });
        }
    };
    push(first);
    for &a in &arcs[2..] {
        push(a);
    }
    let len = u8::try_from(body.len()).map_err(|_| OidError::TooLong)?;
    if usize::from(len) > MAX_OID_CONTENT {
        return Err(OidError::TooLong);
    }
    let mut out = vec![0x06, len];
    out.extend(body);
    Ok(out)
}

/// Decode a complete DER TLV into arcs (strict; short-form length only).
///
/// # Errors
///
/// An `OidError` for any non-canonical or out-of-limit encoding.
pub fn decode(der: &[u8]) -> Result<Vec<u64>, OidError> {
    if der.first() != Some(&0x06) {
        return Err(OidError::WrongTag);
    }
    let len = *der.get(1).ok_or(OidError::BadLength)? as usize;
    if len & 0x80 != 0 || der.len() != 2 + len {
        return Err(OidError::BadLength);
    }
    if len == 0 {
        return Err(OidError::Empty);
    }
    if len > MAX_OID_CONTENT {
        return Err(OidError::TooLong);
    }
    let body = &der[2..];
    let mut arcs = Vec::new();
    let mut i = 0;
    while i < body.len() {
        if body[i] == 0x80 {
            return Err(OidError::NonMinimalOrTruncated);
        }
        let mut v: u64 = 0;
        let mut n = 0;
        loop {
            let b = *body.get(i).ok_or(OidError::NonMinimalOrTruncated)?;
            n += 1;
            if n > MAX_ARC_BYTES {
                return Err(OidError::ArcTooLarge);
            }
            v = (v << 7) | u64::from(b & 0x7f);
            i += 1;
            if b & 0x80 == 0 {
                break;
            }
        }
        if arcs.is_empty() {
            let (a0, a1) = if v < 40 {
                (0, v)
            } else if v < 80 {
                (1, v - 40)
            } else {
                (2, v - 80)
            };
            arcs.push(a0);
            arcs.push(a1);
        } else {
            arcs.push(v);
        }
    }
    Ok(arcs)
}

/// Map a DER OID to an algorithm by exact arc equality.
///
/// # Errors
///
/// An `OidError`; `Unknown` for a well-formed OID that names no algorithm.
pub fn algorithm_from_der(der: &[u8]) -> Result<Algorithm, OidError> {
    let arcs = decode(der)?;
    Algorithm::ALL
        .iter()
        .copied()
        .find(|a| a.oid() == Some(arcs.as_slice()))
        .ok_or(OidError::Unknown)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: `encode` produced 10-octet subidentifiers that `decode` rejects, and overflowed
    /// on `2 * 40 + arcs[1]` (found by `tests/properties.rs::oid_encode_decode_round_trip`).
    #[test]
    fn encode_rejects_what_decode_would_reject() {
        assert_eq!(encode(&[2, 0, 1 << 63]), Err(OidError::ArcTooLarge));
        assert_eq!(encode(&[2, u64::MAX]), Err(OidError::ArcTooLarge));
        assert_eq!(encode(&[2, u64::MAX - 79]), Err(OidError::ArcTooLarge));
        let max = encode(&[2, 0, MAX_ARC_VALUE]).unwrap();
        assert_eq!(decode(&max).unwrap(), vec![2, 0, MAX_ARC_VALUE]);
        let max_first = encode(&[2, MAX_ARC_VALUE - 80]).unwrap();
        assert_eq!(decode(&max_first).unwrap(), vec![2, MAX_ARC_VALUE - 80]);
    }

    #[test]
    fn matches_externally_published_encodings() {
        // id-sha256: RFC 8017 §9.2 Note 1 DigestInfo prefix contains
        // 06 09 60 86 48 01 65 03 04 02 01.
        assert_eq!(
            encode(Algorithm::Sha256.oid().unwrap()).unwrap(),
            vec![
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01
            ]
        );
        // id-Ed25519: RFC 8410 §3 / Appendix: 06 03 2B 65 70.
        assert_eq!(
            encode(Algorithm::Ed25519.oid().unwrap()).unwrap(),
            vec![0x06, 0x03, 0x2B, 0x65, 0x70]
        );
        // id-X25519: 06 03 2B 65 6E.
        assert_eq!(
            encode(Algorithm::X25519.oid().unwrap()).unwrap(),
            vec![0x06, 0x03, 0x2B, 0x65, 0x6E]
        );
    }

    #[test]
    fn roundtrip_all_registered_oids() {
        for a in Algorithm::ALL {
            if let Some(arcs) = a.oid() {
                let der = encode(arcs).unwrap();
                assert_eq!(decode(&der).unwrap(), arcs);
                assert_eq!(algorithm_from_der(&der), Ok(a));
            }
        }
    }

    #[test]
    fn strictness() {
        assert_eq!(decode(&[0x05, 0x00]), Err(OidError::WrongTag));
        assert_eq!(decode(&[0x06, 0x81, 0x01, 0x2a]), Err(OidError::BadLength));
        assert_eq!(decode(&[0x06, 0x02, 0x2a]), Err(OidError::BadLength));
        assert_eq!(decode(&[0x06, 0x00]), Err(OidError::Empty));
        assert_eq!(
            decode(&[0x06, 0x02, 0x2a, 0x80]),
            Err(OidError::NonMinimalOrTruncated)
        );
        assert_eq!(
            decode(&[0x06, 0x03, 0x2a, 0x80, 0x01]),
            Err(OidError::NonMinimalOrTruncated)
        );
        assert_eq!(
            decode(&[0x06, 0x02, 0x2a, 0x81]),
            Err(OidError::NonMinimalOrTruncated)
        );
        let mut long = vec![0x06, 33];
        long.extend([0x01; 33]);
        assert_eq!(decode(&long), Err(OidError::TooLong));
        let mut big = vec![0x06, 11, 0x2a];
        big.extend([0xff; 9]);
        big.push(0x01);
        assert_eq!(decode(&big), Err(OidError::ArcTooLarge));
    }

    #[test]
    fn unknown_but_wellformed_oid_is_rejected_not_guessed() {
        // 2.16.840.1.101.3.4.4.4 (one past ML-KEM-1024) must not map to anything.
        let der = encode(&[2, 16, 840, 1, 101, 3, 4, 4, 4]).unwrap();
        assert_eq!(algorithm_from_der(&der), Err(OidError::Unknown));
        // Prefix of a real OID must not match.
        let der = encode(&[2, 16, 840, 1, 101, 3, 4, 4]).unwrap();
        assert_eq!(algorithm_from_der(&der), Err(OidError::Unknown));
    }
}
