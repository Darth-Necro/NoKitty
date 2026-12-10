//! Strict PEM: never panics; any accepted text is exactly the canonical armor of its payload, under
//! the label it was decoded with, and is rejected under the other label.
#![no_main]

use libfuzzer_sys::fuzz_target;
use nokitty_core::pem::{self, LABEL_PRIVATE_KEY, LABEL_PUBLIC_KEY};

fuzz_target!(|data: &[u8]| {
    for (label, other) in [
        (LABEL_PUBLIC_KEY, LABEL_PRIVATE_KEY),
        (LABEL_PRIVATE_KEY, LABEL_PUBLIC_KEY),
    ] {
        if let Ok(der) = pem::decode(label, data) {
            let text =
                pem::encode(label, der.expose_secret()).expect("decoded payload must re-encode");
            assert_eq!(
                text.expose_secret().as_slice(),
                data,
                "non-canonical PEM accepted"
            );
            assert!(
                pem::decode(other, data).is_err(),
                "PEM accepted under both labels"
            );
        }
    }
});
