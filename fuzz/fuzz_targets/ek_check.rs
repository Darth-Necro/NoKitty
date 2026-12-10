//! FIPS 203 section 7.2 encapsulation-key check: never panics, and the SPKI encoder accepts an
//! ML-KEM key exactly when the check does.
#![no_main]

use libfuzzer_sys::fuzz_target;
use nokitty_core::fips203::check_encapsulation_key;
use nokitty_core::ids::Algorithm;
use nokitty_core::key_formats::encode_spki;

const MLKEM: [Algorithm; 3] = [
    Algorithm::MlKem512,
    Algorithm::MlKem768,
    Algorithm::MlKem1024,
];

fuzz_target!(|data: &[u8]| {
    let Some((&selector, ek)) = data.split_first() else {
        return;
    };
    let alg = MLKEM[usize::from(selector) % MLKEM.len()];
    let checked = check_encapsulation_key(alg, ek).is_ok();
    assert_eq!(
        checked,
        encode_spki(alg, ek).is_ok(),
        "ek-check and SPKI encoder disagree"
    );
});
