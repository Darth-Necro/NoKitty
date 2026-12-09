//! Differential fuzzing of the strict decoders: `nokitty-core` against the executable reference
//! model it was ported from (`reference-models/nokitty-refmodel`). For the same bytes, both must
//! accept or both must reject, and accepted values must agree. Any disagreement is either a porting
//! defect or an intended divergence. Intended divergences are listed in `fuzz/README.md`, and are
//! excluded here only by an explicit, commented branch.
#![no_main]

use libfuzzer_sys::fuzz_target;
use nokitty_core as core_;
use nokitty_refmodel as model;

fuzz_target!(|data: &[u8]| {
    // OBJECT IDENTIFIER.
    let c = core_::oid::decode(data).ok();
    let m = model::oid::decode(data).ok();
    assert_eq!(c, m, "oid::decode disagrees");
    let c = core_::oid::algorithm_from_der(data)
        .ok()
        .map(|a| a.canonical_id());
    let m = model::oid::algorithm_from_der(data)
        .ok()
        .map(|a| a.canonical_id());
    assert_eq!(c, m, "oid::algorithm_from_der disagrees");

    // SubjectPublicKeyInfo.
    let c = core_::key_formats::decode_spki(data)
        .ok()
        .map(|k| (k.algorithm.canonical_id(), k.key));
    let m = model::key_formats::decode_spki(data)
        .ok()
        .map(|k| (k.algorithm.canonical_id(), k.key));
    assert_eq!(c, m, "decode_spki disagrees");

    // Seed-only PKCS#8.
    let c = core_::key_formats::decode_pkcs8_seed(data).ok().map(|k| {
        (
            k.algorithm.canonical_id(),
            k.version,
            k.seed.expose_secret().clone(),
            k.embedded_public_key,
        )
    });
    let m = model::key_formats::decode_pkcs8_seed(data).ok().map(|k| {
        (
            k.algorithm.canonical_id(),
            k.version,
            k.seed.expose_secret().clone(),
            k.embedded_public_key,
        )
    });
    assert_eq!(c, m, "decode_pkcs8_seed disagrees");
});
