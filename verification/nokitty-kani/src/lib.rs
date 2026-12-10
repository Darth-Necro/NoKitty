//! Kani bounded model-checking harnesses for the strict decoders of `nokitty-core`.
//!
//! Run with `bash scripts/ci-kani.sh` (kani-verifier 0.68.0). Kani checks every harness for panics,
//! arithmetic overflow, out-of-bounds access and failed assertions, over **all** inputs that the
//! harness admits. A proof covers only its stated bound: longer inputs, other labels and other
//! parameter sets are not covered. The bounds and measured results are in `README.md`.
//!
//! The re-encode property (every accepted input re-encodes to itself) is not checked here: with
//! `oid::encode` in the harness, CBMC ran out of memory on a 15 GB machine even for 3-byte inputs
//! (README.md, "Did not complete"). It is checked by exhaustive enumeration instead, in
//! `verification/nokitty-properties/tests/exhaustive_reencode.rs`.
//!
//! This crate has no non-Kani code; under a normal build it is empty.

#[cfg(kani)]
mod proofs {
    use nokitty_core::fips203::check_encapsulation_key;
    use nokitty_core::ids::Algorithm;
    use nokitty_core::key_formats::{decode_pkcs8_seed, decode_spki};
    use nokitty_core::{oid, pem};

    /// A byte string of any length `0..=N` with arbitrary contents.
    fn bytes<const N: usize>() -> ([u8; N], usize) {
        let buf: [u8; N] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= N);
        (buf, len)
    }

    /// `oid::decode` on every input of at most 8 bytes: no panic, no overflow, no out-of-bounds
    /// access; every accepted input starts with the header `06 L`, where `L` is the content length
    /// and is at least 1, and yields at least two arcs.
    /// Bound: input length <= 8 bytes (content <= 6 bytes).
    #[kani::proof]
    #[kani::unwind(10)]
    fn oid_decode_is_total() {
        let (buf, len) = bytes::<8>();
        if let Ok(arcs) = oid::decode(&buf[..len]) {
            assert!(len >= 3 && buf[0] == 0x06 && usize::from(buf[1]) == len - 2);
            assert!(arcs.len() >= 2);
        }
    }

    /// As `oid_decode_is_total`, for every input of at most 12 bytes (content <= 10 bytes).
    #[kani::proof]
    #[kani::unwind(14)]
    fn oid_decode_is_total_12() {
        let (buf, len) = bytes::<12>();
        if let Ok(arcs) = oid::decode(&buf[..len]) {
            assert!(len >= 3 && buf[0] == 0x06 && usize::from(buf[1]) == len - 2);
            assert!(arcs.len() >= 2);
        }
    }

    /// `oid::encode` then `oid::decode` for every two-arc list with arbitrary `u64` values: encode
    /// never panics or overflows (including `arcs[0] * 40 + arcs[1]`, the Part 0 defect site), and
    /// whatever it accepts decodes to the same arcs.
    /// Bound: exactly two arcs; every `u64` value for each.
    #[kani::proof]
    #[kani::unwind(12)]
    fn oid_encode_decode_round_trip_two_arcs() {
        let arcs: [u64; 2] = kani::any();
        if let Ok(der) = oid::encode(&arcs) {
            let back = oid::decode(&der);
            assert!(back.as_deref() == Ok(arcs.as_slice()));
        }
    }

    /// `pem::decode` with the one-character label `A` on every input of at most 20 bytes: no panic,
    /// no overflow. Bound: label `A`, <= 20 bytes. The shortest output of `pem::encode("A", ..)` is 39
    /// bytes, so this does not reach acceptance; at 40 bytes the proof did not finish in 1200 s.
    #[kani::proof]
    #[kani::unwind(22)]
    fn pem_decode_label_a_is_total() {
        let (buf, len) = bytes::<20>();
        let _ = pem::decode("A", &buf[..len]);
    }

    /// `pem::decode` with the production label `PUBLIC KEY` on every input of at most 24 bytes: no
    /// panic, no overflow. 24 bytes is shorter than any well-formed object with this label, so this
    /// covers rejection paths only. Bound: label `PUBLIC KEY`, <= 24 bytes.
    #[kani::proof]
    #[kani::unwind(26)]
    fn pem_decode_public_key_label_is_total() {
        let (buf, len) = bytes::<24>();
        let _ = pem::decode(pem::LABEL_PUBLIC_KEY, &buf[..len]);
    }

    /// `decode_spki` on every input of at most 12 bytes: no panic, no overflow. Every accepted SPKI
    /// is over 800 bytes, so this covers rejection paths only, including the path that rebuilds the
    /// OID TLV and decodes it. Bound: <= 12 bytes; at 24 bytes the proof did not finish in 1200 s.
    #[kani::proof]
    #[kani::unwind(14)]
    fn decode_spki_is_total() {
        let (buf, len) = bytes::<12>();
        let _ = decode_spki(&buf[..len]);
    }

    /// `decode_spki` on every input of exactly 822 bytes (the length of an ML-KEM-512 SPKI): no
    /// panic, no overflow. Bound: inputs of exactly 822 bytes, every byte value.
    #[kani::proof]
    #[kani::unwind(830)]
    fn decode_spki_mlkem512_length_is_total() {
        let der: [u8; 822] = kani::any();
        let _ = decode_spki(&der);
    }

    /// `decode_pkcs8_seed` on every input of at most 14 bytes: no panic, no overflow. The smallest
    /// accepted encoding is 54 bytes (ML-DSA, 32-byte seed), so this covers rejection paths only,
    /// including the version check and the OID path. Bound: <= 14 bytes; at 90 bytes the proof did
    /// not finish in 1200 s.
    #[kani::proof]
    #[kani::unwind(16)]
    fn decode_pkcs8_seed_is_total() {
        let (buf, len) = bytes::<14>();
        let _ = decode_pkcs8_seed(&buf[..len]);
    }

    /// `check_encapsulation_key` on every 800-byte input for ML-KEM-512: no panic, no overflow, and
    /// it accepts exactly the inputs whose 512 packed 12-bit coefficients are all below 3329
    /// (FIPS 203 section 7.2, modulus check). Bound: ML-KEM-512 only, inputs of exactly 800 bytes.
    #[kani::proof]
    #[kani::unwind(260)]
    fn check_encapsulation_key_mlkem512_is_exact() {
        let ek: [u8; 800] = kani::any();
        let ok = check_encapsulation_key(Algorithm::MlKem512, &ek).is_ok();
        let mut all_below = true;
        for c in ek[..768].chunks_exact(3) {
            let c0 = u16::from(c[0]) | (u16::from(c[1] & 0x0f) << 8);
            let c1 = u16::from(c[1] >> 4) | (u16::from(c[2]) << 4);
            all_below &= c0 < 3329 && c1 < 3329;
        }
        assert!(ok == all_below);
    }
}

/// Compositional harnesses: `oid::algorithm_from_der` is replaced by a stub that may return any
/// algorithm or any `OidError`. The stub admits every result the real function can produce, so a
/// no-panic proof with the stub implies one with the real function, provided the real function does
/// not itself panic on the inputs it receives. That premise is covered by `oid_decode_is_total_12`
/// for the decoding step, for OID TLVs of at most 12 bytes; the 12- and 14-byte bounds below keep
/// every OID TLV the decoders build within 8 bytes.
/// Needs `-Z stubbing` (scripts/ci-kani.sh passes it).
#[cfg(kani)]
mod compositional {
    use nokitty_core::ids::Algorithm;
    use nokitty_core::key_formats::{decode_pkcs8_seed, decode_spki};
    use nokitty_core::oid::OidError;

    fn any_algorithm_from_der(_der: &[u8]) -> Result<Algorithm, OidError> {
        let errors = [
            OidError::WrongTag,
            OidError::BadLength,
            OidError::TooLong,
            OidError::Empty,
            OidError::NonMinimalOrTruncated,
            OidError::ArcTooLarge,
            OidError::Unknown,
        ];
        if kani::any() {
            let i: usize = kani::any();
            kani::assume(i < Algorithm::ALL.len());
            Ok(Algorithm::ALL[i])
        } else {
            let i: usize = kani::any();
            kani::assume(i < errors.len());
            Err(errors[i])
        }
    }

    /// `decode_spki` on every input of at most 12 bytes, with the stub above: no panic, no overflow.
    /// Two SEQUENCE headers take 4 bytes, so the OID TLV rebuilt from a 12-byte input has at most 8
    /// bytes. Bound: <= 12 bytes; rejection paths only (every accepted SPKI is over 800 bytes).
    #[kani::proof]
    #[kani::unwind(14)]
    #[kani::stub(nokitty_core::oid::algorithm_from_der, any_algorithm_from_der)]
    fn decode_spki_is_total_with_oid_stub() {
        let buf: [u8; 12] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 12);
        let _ = decode_spki(&buf[..len]);
    }

    /// `decode_pkcs8_seed` on every input of at most 14 bytes, with the stub above: no panic, no
    /// overflow. A SEQUENCE header, the 3-byte version INTEGER and the AlgorithmIdentifier header take
    /// 7 bytes, so the rebuilt OID TLV has at most 7 bytes. Bound: <= 14 bytes; rejection paths only
    /// (the shortest accepted input is 54 bytes).
    #[kani::proof]
    #[kani::unwind(16)]
    #[kani::stub(nokitty_core::oid::algorithm_from_der, any_algorithm_from_der)]
    fn decode_pkcs8_seed_is_total_with_oid_stub() {
        let buf: [u8; 14] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 14);
        let _ = decode_pkcs8_seed(&buf[..len]);
    }

    /// `decode_spki` on every 822-byte input (the length of an ML-KEM-512 SPKI), with the stub
    /// above: no panic, no overflow, on the acceptance path as well as rejection. This result is
    /// conditional: the rebuilt OID TLV can exceed 12 bytes here, so the premise that the real
    /// `algorithm_from_der` does not panic is proved only up to `oid_decode_is_total_12`'s bound and
    /// is fuzzed beyond it. Bound: inputs of exactly 822 bytes. Did not finish in 1200 s.
    #[kani::proof]
    #[kani::unwind(830)]
    #[kani::stub(nokitty_core::oid::algorithm_from_der, any_algorithm_from_der)]
    fn decode_spki_822_bytes_with_oid_stub() {
        let der: [u8; 822] = kani::any();
        let _ = decode_spki(&der);
    }
}
