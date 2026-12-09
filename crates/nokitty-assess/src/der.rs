//! Minimal bounded DER reader used only to *inspect* inputs.
//!
//! This is a reader, not a codec: it never produces DER, never verifies a signature and makes no
//! cryptographic decision. It rejects indefinite lengths, non-minimal lengths, high-tag-number tags and any
//! length that exceeds the remaining input, so no allocation is ever sized from attacker-controlled data
//! (NK-DEF-006).

/// Why a DER structure could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DerError {
    /// The input ended before the structure did.
    Truncated,
    /// A tag was not the one the structure requires.
    UnexpectedTag,
    /// A length was indefinite, non-minimal, or larger than the input.
    BadLength,
    /// A high-tag-number form tag (not used by the supported structures).
    UnsupportedTag,
    /// A value violated a structural rule (for example an empty or negative INTEGER).
    BadValue,
}

pub(crate) const SEQUENCE: u8 = 0x30;
pub(crate) const INTEGER: u8 = 0x02;
pub(crate) const BIT_STRING: u8 = 0x03;
pub(crate) const OCTET_STRING: u8 = 0x04;
pub(crate) const OID: u8 = 0x06;
pub(crate) const BOOLEAN: u8 = 0x01;
pub(crate) const UTC_TIME: u8 = 0x17;
pub(crate) const GENERALIZED_TIME: u8 = 0x18;
/// `[0] EXPLICIT` (certificate version).
pub(crate) const CTX_0: u8 = 0xa0;
/// `[3] EXPLICIT` (certificate extensions).
pub(crate) const CTX_3: u8 = 0xa3;

/// One tag-length-value element.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Tlv<'a> {
    pub(crate) tag: u8,
    pub(crate) content: &'a [u8],
    /// The complete encoding (tag, length and content).
    pub(crate) raw: &'a [u8],
}

/// Sequential reader over a byte slice.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Reader { buf }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub(crate) fn peek_tag(&self) -> Option<u8> {
        self.buf.first().copied()
    }

    pub(crate) fn next(&mut self) -> Result<Tlv<'a>, DerError> {
        let buf = self.buf;
        let tag = *buf.first().ok_or(DerError::Truncated)?;
        if tag & 0x1f == 0x1f {
            return Err(DerError::UnsupportedTag);
        }
        let first = *buf.get(1).ok_or(DerError::Truncated)?;
        let (len, header) = if first < 0x80 {
            (usize::from(first), 2usize)
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 || n > 3 {
                // 0x80 is the indefinite form; more than 3 length octets (16 MiB) is far above any input limit.
                return Err(DerError::BadLength);
            }
            let bytes = buf.get(2..2 + n).ok_or(DerError::Truncated)?;
            if bytes[0] == 0 {
                return Err(DerError::BadLength);
            }
            let len = bytes.iter().fold(0usize, |a, &b| (a << 8) | usize::from(b));
            if len < 0x80 {
                return Err(DerError::BadLength);
            }
            (len, 2 + n)
        };
        let end = header.checked_add(len).ok_or(DerError::BadLength)?;
        if end > buf.len() {
            return Err(DerError::BadLength);
        }
        self.buf = &buf[end..];
        Ok(Tlv {
            tag,
            content: &buf[header..end],
            raw: &buf[..end],
        })
    }

    pub(crate) fn expect(&mut self, tag: u8) -> Result<Tlv<'a>, DerError> {
        let t = self.next()?;
        if t.tag == tag {
            Ok(t)
        } else {
            Err(DerError::UnexpectedTag)
        }
    }
}

/// Number of significant bits of a non-negative DER INTEGER's content (leading zero octets removed).
pub(crate) fn integer_bit_length(content: &[u8]) -> Result<usize, DerError> {
    let first = *content.first().ok_or(DerError::BadValue)?;
    if first & 0x80 != 0 {
        return Err(DerError::BadValue); // negative
    }
    let trimmed = match content {
        [0, rest @ ..] if !rest.is_empty() => rest,
        _ => content,
    };
    let lead = trimmed[0];
    let bits = 8 - usize::try_from(lead.leading_zeros()).unwrap_or(8);
    Ok((trimmed.len() - 1) * 8 + bits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_canonical_lengths() {
        for bad in [
            &[0x30, 0x80, 0x00, 0x00][..],         // indefinite
            &[0x30, 0x81, 0x05, 1, 2, 3, 4, 5],    // long form for a short length
            &[0x30, 0x82, 0x00, 0x90, 0x00],       // leading zero length octet
            &[0x30, 0x84, 0x01, 0x00, 0x00, 0x00], // > 3 length octets
            &[0x30, 0x05, 1, 2],                   // length exceeds input
            &[0x1f, 0x01, 0x00],                   // high tag number
            &[0x30],                               // truncated header
        ] {
            assert!(Reader::new(bad).next().is_err(), "{bad:02x?}");
        }
    }

    #[test]
    fn reads_nested_elements() {
        let der = [0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x07, 0xff];
        let mut r = Reader::new(&der);
        let seq = r.next().unwrap();
        assert_eq!(seq.content.len(), 6);
        assert!(!r.is_empty()); // the trailing byte is visible to callers that care
        let mut inner = Reader::new(seq.content);
        assert_eq!(inner.expect(INTEGER).unwrap().content, &[5]);
        assert_eq!(inner.expect(INTEGER).unwrap().content, &[7]);
        assert!(inner.is_empty());
    }

    #[test]
    fn integer_bit_lengths() {
        assert_eq!(integer_bit_length(&[0x01]), Ok(1));
        assert_eq!(integer_bit_length(&[0x00, 0x80]), Ok(8));
        assert_eq!(integer_bit_length(&[0x00, 0xff, 0xff]), Ok(16));
        assert_eq!(integer_bit_length(&[0x7f, 0xff]), Ok(15));
        assert_eq!(integer_bit_length(&[0x80]), Err(DerError::BadValue));
        assert_eq!(integer_bit_length(&[]), Err(DerError::BadValue));
    }
}
