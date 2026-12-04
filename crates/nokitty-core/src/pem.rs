//! Strict PEM armor for SPKI and seed-only PKCS#8 (`KEY_FORMATS.md` §1, RFC 7468).
//!
//! This is a text encoding, not cryptography. Rules (RFC 7468 §3 "strict" textual encoding, tightened):
//!
//! - exactly one object per input: the `-----BEGIN <label>-----` line is the first line and the
//!   `-----END <label>-----` line is the last, followed by at most one line terminator;
//! - labels are matched exactly and case-sensitively (verified erratum 4508); only `PUBLIC KEY`
//!   (RFC 7468 §13) and `PRIVATE KEY` (§10) exist;
//! - one line terminator style per input, LF or CRLF;
//! - base64 per RFC 4648 §4: standard alphabet, mandatory `=` padding, canonical (unused bits of the
//!   last quantum are zero), no whitespace or other characters inside a line;
//! - every base64 line except the last has exactly 64 characters, and the last has 1 to 64;
//! - no explanatory text, no headers (RFC 1421 style `Proc-Type` is rejected as an invalid line).
//!
//! Output uses LF terminators and 64-character lines and ends with one LF. Decoded private-key bytes
//! are returned in a [`SecretVec`]; every intermediate buffer that held them is zeroized.

use crate::errors::{Error, ErrorKind};
use crate::provider::{Secret, SecretVec};
use zeroize::Zeroize;

/// PEM label for a DER `SubjectPublicKeyInfo` (RFC 7468 §13).
pub const LABEL_PUBLIC_KEY: &str = "PUBLIC KEY";
/// PEM label for a DER `OneAsymmetricKey` (RFC 7468 §10).
pub const LABEL_PRIVATE_KEY: &str = "PRIVATE KEY";
/// Upper bound on accepted PEM text (`RESOURCE_LIMITS.md` §2: 128 KiB).
pub const MAX_PEM: usize = 128 * 1024;

const LINE: usize = 64;
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn malformed() -> Error {
    Error::new(ErrorKind::MalformedEncoding, "malformed PEM encoding")
}

fn b64_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// RFC 4648 §4 base64 encoding with padding.
fn b64_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[((n >> (18 - 6 * i)) & 0x3f) as usize]);
            } else {
                out.push(b'=');
            }
        }
    }
    out
}

/// Strict, canonical RFC 4648 §4 decoding. The output buffer is zeroized on every error path.
fn b64_decode(text: &[u8]) -> Result<Vec<u8>, Error> {
    if text.is_empty() || !text.len().is_multiple_of(4) {
        return Err(malformed());
    }
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let quanta = text.len() / 4;
    for (qi, q) in text.chunks(4).enumerate() {
        let last = qi + 1 == quanta;
        let pad = q.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            out.zeroize();
            return Err(malformed());
        }
        let mut n: u32 = 0;
        for &c in &q[..4 - pad] {
            let Some(v) = b64_value(c) else {
                out.zeroize();
                return Err(malformed());
            };
            n = (n << 6) | u32::from(v);
        }
        n <<= 6 * pad;
        let bytes = [
            ((n >> 16) & 0xff) as u8,
            ((n >> 8) & 0xff) as u8,
            (n & 0xff) as u8,
        ];
        // Canonical form: the bits beyond the encoded bytes must be zero.
        let keep = 3 - pad;
        if bytes[keep..].iter().any(|&b| b != 0) {
            out.zeroize();
            return Err(malformed());
        }
        out.extend_from_slice(&bytes[..keep]);
    }
    Ok(out)
}

/// Encode DER as PEM with the given label. Used for public keys; for private keys use
/// [`encode_private`], which keeps the text secret.
///
/// # Errors
///
/// `MalformedEncoding` if `label` is not one of the two v0.1 labels or `der` is empty.
pub fn encode(label: &str, der: &[u8]) -> Result<String, Error> {
    let s = encode_bytes(label, der)?;
    String::from_utf8(s).map_err(|_| Error::new(ErrorKind::Internal, "PEM output not ASCII"))
}

/// Encode a private key (DER `OneAsymmetricKey`) as PEM `PRIVATE KEY`, returned as a secret.
///
/// # Errors
///
/// `MalformedEncoding` if `der` is empty.
pub fn encode_private(der: &SecretVec) -> Result<SecretVec, Error> {
    encode_bytes(LABEL_PRIVATE_KEY, der.expose_secret()).map(Secret::new)
}

fn encode_bytes(label: &str, der: &[u8]) -> Result<Vec<u8>, Error> {
    if !(label == LABEL_PUBLIC_KEY || label == LABEL_PRIVATE_KEY) || der.is_empty() {
        return Err(malformed());
    }
    let mut body = b64_encode(der);
    let mut out = Vec::with_capacity(body.len() + body.len() / LINE + 64);
    out.extend_from_slice(b"-----BEGIN ");
    out.extend_from_slice(label.as_bytes());
    out.extend_from_slice(b"-----\n");
    for line in body.chunks(LINE) {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out.extend_from_slice(b"-----END ");
    out.extend_from_slice(label.as_bytes());
    out.extend_from_slice(b"-----\n");
    body.zeroize();
    Ok(out)
}

/// Decode a PEM `PUBLIC KEY` object to DER.
///
/// # Errors
///
/// `ResourceLimitExceeded` above [`MAX_PEM`]; `MalformedEncoding` for any rule violation.
pub fn decode_public(text: &[u8]) -> Result<Vec<u8>, Error> {
    decode(LABEL_PUBLIC_KEY, text)
}

/// Decode a PEM `PRIVATE KEY` object to DER, returned as a secret.
///
/// # Errors
///
/// `ResourceLimitExceeded` above [`MAX_PEM`]; `MalformedEncoding` for any rule violation.
pub fn decode_private(text: &SecretVec) -> Result<SecretVec, Error> {
    decode(LABEL_PRIVATE_KEY, text.expose_secret()).map(Secret::new)
}

fn decode(label: &str, text: &[u8]) -> Result<Vec<u8>, Error> {
    if text.len() > MAX_PEM {
        return Err(Error::new(
            ErrorKind::ResourceLimitExceeded,
            "PEM input exceeds the size limit",
        ));
    }
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let crlf = text
        .iter()
        .position(|&b| b == b'\n')
        .is_some_and(|i| i > 0 && text[i - 1] == b'\r');
    let term: &[u8] = if crlf { b"\r\n" } else { b"\n" };

    // Split into lines; the input may end with one terminator and no other trailing data.
    let mut lines: Vec<&[u8]> = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        if let Some(i) = rest.windows(term.len()).position(|w| w == term) {
            lines.push(&rest[..i]);
            rest = &rest[i + term.len()..];
        } else {
            lines.push(rest);
            rest = &[];
        }
    }
    if lines.len() < 3 || lines[0] != begin.as_bytes() || lines[lines.len() - 1] != end.as_bytes() {
        return Err(malformed());
    }
    let body = &lines[1..lines.len() - 1];
    let mut b64 = Vec::with_capacity(body.len() * LINE);
    for (i, line) in body.iter().enumerate() {
        let last = i + 1 == body.len();
        let ok_len = if last {
            (1..=LINE).contains(&line.len())
        } else {
            line.len() == LINE
        };
        // A stray CR (mixed terminators) or any non-alphabet byte is rejected by the decoder or here.
        if !ok_len || line.contains(&b'\r') {
            b64.zeroize();
            return Err(malformed());
        }
        b64.extend_from_slice(line);
    }
    let r = b64_decode(&b64);
    b64.zeroize();
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 4648 §10 test vectors.
    #[test]
    fn rfc4648_vectors() {
        let v: [(&[u8], &[u8]); 7] = [
            (b"", b""),
            (b"f", b"Zg=="),
            (b"fo", b"Zm8="),
            (b"foo", b"Zm9v"),
            (b"foob", b"Zm9vYg=="),
            (b"fooba", b"Zm9vYmE="),
            (b"foobar", b"Zm9vYmFy"),
        ];
        for (plain, enc) in v {
            assert_eq!(b64_encode(plain), enc);
            if !enc.is_empty() {
                assert_eq!(b64_decode(enc).unwrap(), plain);
            }
        }
    }

    #[test]
    fn non_canonical_and_bad_base64_rejected() {
        for bad in [
            &b"Zh=="[..], // unused bits set ("f" is Zg==)
            b"Zm9=",      // unused bits set
            b"Zg=",       // length not multiple of 4
            b"Z===",      // too much padding
            b"Zg==Zg==",  // padding before the end
            b"Zm9v\n",    // whitespace
            b"Zm9-",      // URL-safe alphabet
        ] {
            assert!(b64_decode(bad).is_err(), "{bad:?}");
        }
    }

    fn sample(n: usize) -> Vec<u8> {
        (0..n)
            .map(|i| u8::try_from((i * 7 + 3) % 256).unwrap())
            .collect()
    }

    #[test]
    fn round_trip_all_lengths() {
        for n in 1..200 {
            let der = sample(n);
            let pem = encode(LABEL_PUBLIC_KEY, &der).unwrap();
            assert_eq!(decode_public(pem.as_bytes()).unwrap(), der, "n={n}");
            let crlf = pem.replace('\n', "\r\n");
            assert_eq!(decode_public(crlf.as_bytes()).unwrap(), der, "crlf n={n}");
            let no_final = pem.trim_end_matches('\n');
            assert_eq!(decode_public(no_final.as_bytes()).unwrap(), der);
            let sk = encode_private(&Secret::new(der.clone())).unwrap();
            assert_eq!(
                decode_private(&sk).unwrap().expose_secret(),
                &der,
                "private n={n}"
            );
        }
    }

    #[test]
    fn structural_strictness() {
        let der = sample(100);
        let pem = encode(LABEL_PUBLIC_KEY, &der).unwrap();
        let bad = [
            pem.replace("PUBLIC KEY", "public key"), // case-sensitive label
            pem.replace("PUBLIC KEY", "RSA PUBLIC KEY"), // other label
            format!("junk\n{pem}"),                  // leading text
            format!("{pem}junk\n"),                  // trailing text
            format!("{pem}\n"),                      // extra blank line
            format!("{pem}{pem}"),                   // two objects
            pem.replacen('\n', "\nProc-Type: 4,ENCRYPTED\n", 1), // header line
            pem.replacen('\n', "\n\n", 1),           // blank line in body
            pem.replacen('A', " ", 1),               // whitespace
            pem.replacen('\n', "\r\n", 1),           // mixed terminators
        ];
        for b in &bad {
            assert_eq!(
                decode_public(b.as_bytes()).unwrap_err().kind(),
                ErrorKind::MalformedEncoding,
                "{b:?}"
            );
        }
        // Lines of other widths are rejected (re-wrap at 76 as MIME does).
        let body: String = pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<String>();
        let rewrapped = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n{}\n-----END PUBLIC KEY-----\n",
            &body[..76],
            &body[76..]
        );
        assert!(decode_public(rewrapped.as_bytes()).is_err());
        // A private-key object is not accepted as a public key, and vice versa.
        assert!(
            decode_public(
                encode_private(&Secret::new(der.clone()))
                    .unwrap()
                    .expose_secret()
            )
            .is_err()
        );
        assert!(decode_private(&Secret::new(pem.into_bytes())).is_err());
        // Size limit.
        assert_eq!(
            decode_public(&vec![b'A'; MAX_PEM + 1]).unwrap_err().kind(),
            ErrorKind::ResourceLimitExceeded
        );
    }

    #[test]
    fn label_restricted() {
        assert!(encode("CERTIFICATE", b"x").is_err());
        assert!(encode(LABEL_PUBLIC_KEY, b"").is_err());
    }
}
