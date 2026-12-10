//! Seed-only PKCS#8 decoder (KEY_FORMATS.md section 4 rule 6): never panics; an accepted v1 key
//! carries no public key and is exactly what the encoder produces; an accepted v2 key's embedded
//! public key, when present (RFC 5958 allows v2 without one), has the exact public-key length for
//! its algorithm.
#![no_main]

use libfuzzer_sys::fuzz_target;
use nokitty_core::key_formats::{decode_pkcs8_seed, encode_pkcs8_seed};
use nokitty_core::sizes;

fuzz_target!(|data: &[u8]| {
    if let Ok(k) = decode_pkcs8_seed(data) {
        match k.version {
            0 => {
                assert!(
                    k.embedded_public_key.is_none(),
                    "v1 key carries a public key"
                );
                let der = encode_pkcs8_seed(k.algorithm, k.seed.expose_secret())
                    .expect("decoded seed must re-encode");
                assert_eq!(
                    der.expose_secret().as_slice(),
                    data,
                    "non-canonical PKCS#8 accepted"
                );
            }
            1 => {
                if let Some(pk) = &k.embedded_public_key {
                    let want = sizes::mlkem_sizes(k.algorithm)
                        .map(|(ek, ..)| ek)
                        .or_else(|| sizes::mldsa_sizes(k.algorithm).map(|(pk, ..)| pk));
                    assert_eq!(
                        Some(pk.len()),
                        want,
                        "embedded public key has the wrong length"
                    );
                }
            }
            v => panic!("version {v} accepted"),
        }
    }
});
