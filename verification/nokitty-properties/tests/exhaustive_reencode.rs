//! Exhaustive check of the OID re-encode property over a small, complete input domain.
//!
//! Property: every DER OID that `oid::decode` accepts re-encodes, byte for byte, to itself through
//! `oid::encode`. The number of accepted inputs also matches a count derived from X.690 section
//! 8.19 independently of the decoder, so the decoder neither accepts nor rejects extra inputs.
//!
//! Domain: every input `06 L c1 .. cL` with `1 <= L <= 3` and every value of every content byte
//! (256 + 65 536 + 16 777 216 = 16 843 008 inputs). Inputs whose first two bytes are not `06 L`
//! with `L` equal to the content length are rejected before any content is read; that rejection is
//! checked separately by the Kani harness `oid_decode_is_total`
//! (`verification/nokitty-kani/src/lib.rs`), which asserts that an accepted input carries this
//! header. This test complements the Kani proofs: with `oid::encode` in a Kani harness, CBMC ran out
//! of memory even for 3-byte inputs (`verification/nokitty-kani/README.md`). It lives in this crate,
//! not in nokitty-core's tests, because the Miri job runs every nokitty-core test and 16.8 million
//! iterations under Miri exceed its time budget.

use nokitty_core::oid;

fn check(der: &[u8]) -> bool {
    match oid::decode(der) {
        Ok(arcs) => {
            assert!(arcs.len() >= 2, "{der:02x?}: fewer than two arcs");
            let again = oid::encode(&arcs);
            assert_eq!(
                again.as_deref(),
                Ok(der),
                "{der:02x?}: decoded to {arcs:?}, which does not re-encode to itself"
            );
            true
        }
        Err(_) => false,
    }
}

/// Enumerates every content of `len` bytes and returns the number of accepted inputs.
fn enumerate(content_len: u8) -> u64 {
    let len = usize::from(content_len);
    let mut der = vec![0x06, content_len];
    der.resize(2 + len, 0);
    let total: u64 = 1 << (8 * len);
    let mut accepted = 0;
    for n in 0..total {
        der[2..].copy_from_slice(&n.to_le_bytes()[..len]);
        if check(&der) {
            accepted += 1;
        }
    }
    accepted
}

/// Expected acceptance counts, derived from X.690 section 8.19 independently of the decoder: a
/// content is accepted iff it is a sequence of minimal base-128 subidentifiers, i.e. the last byte
/// has bit 8 clear and no subidentifier starts with `0x80`. For one byte: 128 values. For two bytes:
/// either two one-byte subidentifiers (128 * 128) or one two-byte subidentifier whose first byte is
/// in `0x81..=0xff` (127 * 128). For three bytes: compositions 1+1+1, 1+2, 2+1 and 3.
fn expected(len: u8) -> u64 {
    let one = 128u64; // single-octet subidentifier
    let lead = 127u64; // a non-final, non-0x80 leading octet
    let cont = 128u64; // a non-final continuation octet (any of 0x80..=0xff)
    match len {
        1 => one,
        2 => one * one + lead * one,
        3 => one * one * one + one * (lead * one) + (lead * one) * one + lead * cont * one,
        _ => unreachable!(),
    }
}

#[test]
fn every_accepted_oid_of_one_content_byte_reencodes_to_itself() {
    assert_eq!(enumerate(1), expected(1));
}

#[test]
fn every_accepted_oid_of_two_content_bytes_reencodes_to_itself() {
    assert_eq!(enumerate(2), expected(2));
}

#[test]
fn every_accepted_oid_of_three_content_bytes_reencodes_to_itself() {
    assert_eq!(enumerate(3), expected(3));
}
