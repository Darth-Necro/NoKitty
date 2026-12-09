//! Bounded PEM extraction for inspection (RFC 7468 shape, tolerant of CRLF).
//!
//! Unlike the strict codecs in `nokitty-core`, an assessment must be able to look at the files people really
//! have, so line endings and wrapping are tolerated. Everything else is bounded: at most [`MAX_OBJECTS`]
//! blocks, and the input is already capped by the caller.

use zeroize::Zeroize;

/// Largest number of PEM blocks inspected from one file (certificate chains are short).
pub(crate) const MAX_OBJECTS: usize = 16;

/// One PEM block.
#[derive(Debug)]
pub(crate) struct Block {
    pub(crate) label: String,
    pub(crate) der: Vec<u8>,
}

impl Drop for Block {
    fn drop(&mut self) {
        self.der.zeroize();
    }
}

/// Result of scanning a file for PEM blocks.
#[derive(Debug, Default)]
pub(crate) struct Scan {
    pub(crate) blocks: Vec<Block>,
    /// Blocks beyond [`MAX_OBJECTS`] that were not decoded.
    pub(crate) skipped: usize,
    /// Number of `BEGIN` armor lines whose body could not be decoded.
    pub(crate) undecodable: usize,
    /// Labels (never bodies) of blocks refused because they hold private material.
    pub(crate) refused_private: Vec<String>,
}

/// Whether a PEM label denotes private or secret material.
pub(crate) fn is_private_label(label: &str) -> bool {
    label.contains("PRIVATE KEY") || label.contains("SECRET") || label.contains("ENCRYPTED")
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

fn b64_decode(body: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(body.len() / 4 * 3);
    let (mut acc, mut bits, mut pad) = (0u32, 0u32, 0usize);
    for &c in body.as_bytes() {
        if c.is_ascii_whitespace() {
            continue;
        }
        if c == b'=' {
            pad += 1;
            continue;
        }
        if pad > 0 {
            return None; // data after padding
        }
        acc = (acc << 6) | u32::from(b64_value(c)?);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
        }
    }
    (pad <= 2 && !out.is_empty()).then_some(out)
}

/// Scan `text` for PEM blocks. Private-key blocks are never decoded.
pub(crate) fn scan(text: &str) -> Scan {
    let mut scan = Scan::default();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let Some(label) = line
            .trim()
            .strip_prefix("-----BEGIN ")
            .and_then(|l| l.strip_suffix("-----"))
        else {
            continue;
        };
        let end = format!("-----END {label}-----");
        let mut body = String::new();
        let mut closed = false;
        for l in lines.by_ref() {
            if l.trim() == end {
                closed = true;
                break;
            }
            if body.len() > text.len() {
                break;
            }
            body.push_str(l.trim());
            body.push('\n');
        }
        if is_private_label(label) {
            body.zeroize();
            scan.refused_private.push(label.to_owned());
            continue;
        }
        if scan.blocks.len() >= MAX_OBJECTS {
            scan.skipped += 1;
            continue;
        }
        match closed.then(|| b64_decode(&body)).flatten() {
            Some(der) => scan.blocks.push(Block {
                label: label.to_owned(),
                der,
            }),
            None => scan.undecodable += 1,
        }
    }
    scan
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_and_tolerates_crlf() {
        let s = scan("-----BEGIN CERTIFICATE-----\r\nAQID\r\n-----END CERTIFICATE-----\r\n");
        assert_eq!(s.blocks.len(), 1);
        assert_eq!(s.blocks[0].der, vec![1, 2, 3]);
    }

    #[test]
    fn private_blocks_are_never_decoded() {
        let s = scan("-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----\n");
        assert!(s.blocks.is_empty());
        assert_eq!(s.refused_private, vec!["PRIVATE KEY".to_owned()]);
        let s = scan(
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAQID\n-----END ENCRYPTED PRIVATE KEY-----\n",
        );
        assert_eq!(s.refused_private.len(), 1);
    }

    #[test]
    fn rejects_bad_base64_and_unterminated_blocks() {
        assert_eq!(
            scan("-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n").undecodable,
            1
        );
        assert_eq!(scan("-----BEGIN CERTIFICATE-----\nAQID\n").undecodable, 1);
        assert_eq!(
            scan("-----BEGIN CERTIFICATE-----\nAQ=D\n-----END CERTIFICATE-----\n").undecodable,
            1
        );
    }

    #[test]
    fn block_count_is_bounded() {
        let one = "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n";
        let s = scan(&one.repeat(MAX_OBJECTS + 3));
        assert_eq!(s.blocks.len(), MAX_OBJECTS);
        assert_eq!(s.skipped, 3);
    }
}
