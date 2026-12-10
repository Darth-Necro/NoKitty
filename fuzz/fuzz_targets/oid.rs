//! OID decoder: never panics; every accepted input is the canonical encoding of its arcs; every
//! accepted arc list re-encodes and decodes back to itself.
#![no_main]

use libfuzzer_sys::fuzz_target;
use nokitty_core::oid;

fuzz_target!(|data: &[u8]| {
    if let Ok(arcs) = oid::decode(data) {
        let der = oid::encode(&arcs).expect("decoded arcs must re-encode");
        assert_eq!(der, data, "non-canonical OID accepted");
        if let Ok(alg) = oid::algorithm_from_der(data) {
            assert_eq!(alg.oid(), Some(arcs.as_slice()));
        }
    }
});
