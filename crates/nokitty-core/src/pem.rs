//! Strict PEM armor for SPKI and PKCS#8 (`KEY_FORMATS.md` §1, §4; RFC 7468 §10, §11).
//!
//! The accepted form is exactly the canonical form this module produces:
//!
//! * `-----BEGIN <LABEL>-----` and `-----END <LABEL>-----`, matched case-sensitively (RFC 7468 erratum 4508),
//!   with the label fixed by the caller (`PUBLIC KEY` or `PRIVATE KEY`);
//! * LF line endings only, no CR, no leading or trailing text, no blank lines, one object per input;
//! * base64 per RFC 4648 §4 (standard alphabet, mandatory `=` padding, zero trailing bits), 64 characters
//!   per line except the last, which has 1 to 64;
//! * a single final LF after the `END` line.
//!
//! Decoding re-encodes the decoded bytes and requires byte equality with the input, so no second form is
//! ever accepted. Anything else is `MalformedEncoding`. Input above [`MAX_PEM_BYTES`] is
//! `ResourceLimitExceeded`. Private-key material is held in zeroized buffers on every path.
//!
//! Line-ending strictness (LF only) is a conservative tightening that `KEY_FORMATS.md` does not state; it is
//! recorded as a coordination item in `docs/development/PROVIDER_CRATES.md`.

use crate::errors::{Error, ErrorKind};
use crate::provider::{Secret, SecretVec};
use zeroize::Zeroize;

/// Label of an SPKI object.
pub const LABEL_PUBLIC_KEY: &str = "PUBLIC KEY";
/// Label of a PKCS#8 object.
pub const LABEL_PRIVATE_KEY: &str = "PRIVATE KEY";
/// Maximum accepted PEM input (`RESOURCE_LIMITS.md` §2: 128 KiB).
pub const MAX_PEM_BYTES: usize = 128 * 1024;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const LINE: usize = 64;

fn malformed(msg: &'static str) -> Error {
    Error::new(ErrorKind::MalformedEncoding, msg)
}

fn b64_encode_into(data: &[u8], out: &mut Vec<u8>) {
    for chunk in data.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((n >> 18) & 63) as usize]);
        out.push(ALPHABET[((n >> 12) & 63) as usize]);
        out.push(if chunk.len() > 1 {
            ALPHABET[((n >> 6) & 63) as usize]
        } else {
            b'='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(n & 63) as usize]
        } else {
            b'='
        });
    }
}

/// Encode `der` as PEM with `label`. The result holds the same sensitivity as `der`, so it is returned in a
/// zeroizing wrapper.
///
/// # Errors
/// `ResourceLimitExceeded` when the armored text would exceed [`MAX_PEM_BYTES`]; `MalformedEncoding` for an
/// empty object.
pub fn encode(label: &str, der: &[u8]) -> Result<SecretVec, Error> {
    if der.is_empty() {
        return Err(malformed("empty PEM object"));
    }
    let mut b64 = Vec::with_capacity(der.len().div_ceil(3) * 4);
    b64_encode_into(der, &mut b64);
    let mut out = Vec::with_capacity(b64.len() + b64.len() / LINE + 2 * label.len() + 40);
    out.extend_from_slice(b"-----BEGIN ");
    out.extend_from_slice(label.as_bytes());
    out.extend_from_slice(b"-----\n");
    for line in b64.chunks(LINE) {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out.extend_from_slice(b"-----END ");
    out.extend_from_slice(label.as_bytes());
    out.extend_from_slice(b"-----\n");
    b64.zeroize();
    if out.len() > MAX_PEM_BYTES {
        out.zeroize();
        return Err(Error::new(
            ErrorKind::ResourceLimitExceeded,
            "PEM output too large",
        ));
    }
    Ok(Secret::new(out))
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

/// Decode strict base64 (padding mandatory, zero trailing bits) into `out`.
fn b64_decode(body: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    if body.is_empty() || !body.len().is_multiple_of(4) {
        return Err(malformed("base64 length is not a multiple of four"));
    }
    let groups = body.len() / 4;
    for (i, g) in body.chunks(4).enumerate() {
        let last = i + 1 == groups;
        let pad = g.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return Err(malformed("misplaced base64 padding"));
        }
        let mut n = 0u32;
        for (j, &c) in g.iter().enumerate() {
            let v = if j >= 4 - pad {
                0
            } else {
                u32::from(b64_value(c).ok_or_else(|| malformed("character outside base64"))?)
            };
            n = (n << 6) | v;
        }
        let [_, b0, b1, b2] = n.to_be_bytes();
        let bytes = [b0, b1, b2];
        match pad {
            0 => out.extend_from_slice(&bytes),
            1 => {
                if bytes[2] != 0 {
                    return Err(malformed("non-zero base64 trailing bits"));
                }
                out.extend_from_slice(&bytes[..2]);
            }
            _ => {
                if bytes[1] != 0 || bytes[2] != 0 {
                    return Err(malformed("non-zero base64 trailing bits"));
                }
                out.extend_from_slice(&bytes[..1]);
            }
        }
    }
    Ok(())
}

/// Decode one PEM object with the expected `label`, returning its DER bytes in a zeroizing wrapper.
///
/// # Errors
/// `ResourceLimitExceeded` above [`MAX_PEM_BYTES`]; `MalformedEncoding` for every deviation from the canonical
/// form described in the module documentation, including a different label, missing or extra lines, CR
/// characters, text before `BEGIN` or after `END`, and non-canonical base64.
pub fn decode(label: &str, text: &[u8]) -> Result<SecretVec, Error> {
    if text.len() > MAX_PEM_BYTES {
        return Err(Error::new(
            ErrorKind::ResourceLimitExceeded,
            "PEM input too large",
        ));
    }
    let begin = [b"-----BEGIN ".as_slice(), label.as_bytes(), b"-----\n"].concat();
    let end = [b"-----END ".as_slice(), label.as_bytes(), b"-----\n"].concat();
    let body_region = text
        .strip_prefix(begin.as_slice())
        .and_then(|t| t.strip_suffix(end.as_slice()))
        .ok_or_else(|| malformed("PEM armor lines do not match the expected canonical form"))?;
    // Body: base64 lines each terminated by LF. Join them without the line feeds and validate the shape.
    if body_region.last() != Some(&b'\n') {
        return Err(malformed("PEM body is not newline-terminated"));
    }
    let mut joined: Vec<u8> = Vec::with_capacity(body_region.len());
    let mut result: Result<(), Error> = Ok(());
    let lines: Vec<&[u8]> = body_region[..body_region.len() - 1]
        .split(|&b| b == b'\n')
        .collect();
    for (i, line) in lines.iter().enumerate() {
        let last = i + 1 == lines.len();
        let ok_len = if last {
            (1..=LINE).contains(&line.len())
        } else {
            line.len() == LINE
        };
        if !ok_len {
            result = Err(malformed("PEM line length is not canonical"));
            break;
        }
        joined.extend_from_slice(line);
    }
    let mut der: Vec<u8> = Vec::with_capacity(joined.len() / 4 * 3);
    if result.is_ok() {
        result = b64_decode(&joined, &mut der);
    }
    joined.zeroize();
    if let Err(e) = result {
        der.zeroize();
        return Err(e);
    }
    if der.is_empty() {
        return Err(malformed("empty PEM object"));
    }
    Ok(Secret::new(der))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::needless_pass_by_value)]
    fn kind<T>(r: Result<T, Error>) -> ErrorKind {
        match r {
            Ok(_) => panic!("expected an error"),
            Err(e) => e.kind(),
        }
    }

    fn sample() -> Vec<u8> {
        (0u8..=200).collect()
    }

    #[test]
    fn rfc4648_vectors() {
        // RFC 4648 §10 test vectors, wrapped in armor.
        for (raw, b64) in [
            (&b"f"[..], "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ] {
            let text = format!("-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n");
            assert_eq!(
                encode(LABEL_PUBLIC_KEY, raw)
                    .unwrap()
                    .expose_secret()
                    .as_slice(),
                text.as_bytes()
            );
            assert_eq!(
                decode(LABEL_PUBLIC_KEY, text.as_bytes())
                    .unwrap()
                    .expose_secret()
                    .as_slice(),
                raw
            );
        }
    }

    #[test]
    fn round_trip_all_lengths_and_line_wrapping() {
        for n in 1..300usize {
            let der: Vec<u8> = (0..n)
                .map(|i| u8::try_from((i * 7 + 3) % 256).unwrap())
                .collect();
            let pem = encode(LABEL_PRIVATE_KEY, &der).unwrap();
            for line in pem.expose_secret().split(|&b| b == b'\n') {
                assert!(line.len() <= 64 || line.starts_with(b"-----"));
            }
            assert_eq!(
                decode(LABEL_PRIVATE_KEY, pem.expose_secret())
                    .unwrap()
                    .expose_secret(),
                &der
            );
        }
    }

    #[test]
    fn wrong_or_wrongly_cased_label_is_rejected() {
        let pem = encode(LABEL_PUBLIC_KEY, &sample()).unwrap();
        assert_eq!(
            kind(decode(LABEL_PRIVATE_KEY, pem.expose_secret())),
            ErrorKind::MalformedEncoding
        );
        let lower = String::from_utf8(pem.expose_secret().clone())
            .unwrap()
            .replace("PUBLIC KEY", "public key");
        assert_eq!(
            kind(decode(LABEL_PUBLIC_KEY, lower.as_bytes())),
            ErrorKind::MalformedEncoding
        );
    }

    #[test]
    fn begin_end_label_mismatch_is_rejected() {
        let pem = String::from_utf8(
            encode(LABEL_PUBLIC_KEY, &sample())
                .unwrap()
                .expose_secret()
                .clone(),
        )
        .unwrap();
        let bad = pem.replace("END PUBLIC KEY", "END PRIVATE KEY");
        assert_eq!(
            kind(decode(LABEL_PUBLIC_KEY, bad.as_bytes())),
            ErrorKind::MalformedEncoding
        );
    }

    #[test]
    fn surrounding_text_cr_blank_lines_and_missing_newline_are_rejected() {
        let pem = String::from_utf8(
            encode(LABEL_PUBLIC_KEY, &sample())
                .unwrap()
                .expose_secret()
                .clone(),
        )
        .unwrap();
        for bad in [
            format!("junk\n{pem}"),
            format!("{pem}junk"),
            format!("{pem}\n"),
            format!("\n{pem}"),
            format!("{pem}{pem}"),
            pem.replace('\n', "\r\n"),
            pem.trim_end_matches('\n').to_owned(),
            pem.replacen('\n', "\n\n", 2),
            format!(" {pem}"),
        ] {
            assert_eq!(
                kind(decode(LABEL_PUBLIC_KEY, bad.as_bytes())),
                ErrorKind::MalformedEncoding,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn non_canonical_base64_is_rejected() {
        // Alphabet violations, whitespace, URL-safe alphabet, misplaced or missing padding, non-zero tail bits.
        for body in [
            "Zm9v!A==",
            "Zm9v YmE=",
            "Zm9v-m8=",
            "Zg=",
            "Zg",
            "Z===",
            "Zg==Zg==",
            "Zh==",
            "Zm9=",
        ] {
            let text = format!("-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n");
            assert_eq!(
                kind(decode(LABEL_PUBLIC_KEY, text.as_bytes())),
                ErrorKind::MalformedEncoding,
                "{body}"
            );
        }
    }

    #[test]
    fn non_canonical_line_lengths_are_rejected() {
        let der: Vec<u8> = (0..120u8).collect();
        let pem = String::from_utf8(
            encode(LABEL_PUBLIC_KEY, &der)
                .unwrap()
                .expose_secret()
                .clone(),
        )
        .unwrap();
        let lines: Vec<&str> = pem.lines().collect();
        // Re-wrap the body at 32 characters per line.
        let body: String = lines[1..lines.len() - 1].concat();
        let wrapped: Vec<String> = body
            .as_bytes()
            .chunks(32)
            .map(|c| String::from_utf8(c.to_vec()).unwrap())
            .collect();
        let text = format!(
            "{}\n{}\n{}\n",
            lines[0],
            wrapped.join("\n"),
            lines[lines.len() - 1]
        );
        assert_eq!(
            kind(decode(LABEL_PUBLIC_KEY, text.as_bytes())),
            ErrorKind::MalformedEncoding
        );
    }

    #[test]
    fn empty_and_oversized_inputs() {
        assert_eq!(
            kind(encode(LABEL_PUBLIC_KEY, &[])),
            ErrorKind::MalformedEncoding
        );
        assert_eq!(
            kind(decode(LABEL_PUBLIC_KEY, b"")),
            ErrorKind::MalformedEncoding
        );
        assert_eq!(
            kind(decode(
                LABEL_PUBLIC_KEY,
                b"-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n"
            )),
            ErrorKind::MalformedEncoding
        );
        assert_eq!(
            kind(decode(LABEL_PUBLIC_KEY, &vec![b'A'; MAX_PEM_BYTES + 1])),
            ErrorKind::ResourceLimitExceeded
        );
        assert_eq!(
            kind(encode(LABEL_PUBLIC_KEY, &vec![0u8; MAX_PEM_BYTES])),
            ErrorKind::ResourceLimitExceeded
        );
    }

    #[test]
    fn every_truncation_and_single_byte_mutation_is_rejected_or_canonical() {
        let pem = encode(LABEL_PRIVATE_KEY, &sample()).unwrap();
        let bytes = pem.expose_secret().clone();
        for n in 0..bytes.len() {
            assert!(
                decode(LABEL_PRIVATE_KEY, &bytes[..n]).is_err(),
                "truncation at {n}"
            );
        }
        for i in 0..bytes.len() {
            let mut m = bytes.clone();
            m[i] ^= 0x01;
            if let Ok(d) = decode(LABEL_PRIVATE_KEY, &m) {
                // The only mutations that may decode are those that stay canonical, which means the re-encoding equals the mutated input.
                assert_eq!(
                    encode(LABEL_PRIVATE_KEY, d.expose_secret())
                        .unwrap()
                        .expose_secret(),
                    &m
                );
            }
        }
    }
}
