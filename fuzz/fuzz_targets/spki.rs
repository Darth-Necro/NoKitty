//! SubjectPublicKeyInfo decoder: never panics; any accepted input is exactly what the encoder
//! produces for the decoded (algorithm, key) pair.
#![no_main]

use libfuzzer_sys::fuzz_target;
use nokitty_core::key_formats::{decode_spki, encode_spki};

fuzz_target!(|data: &[u8]| {
    if let Ok(k) = decode_spki(data) {
        let der = encode_spki(k.algorithm, &k.key).expect("decoded SPKI must re-encode");
        assert_eq!(der, data, "non-canonical SPKI accepted");
    }
});
