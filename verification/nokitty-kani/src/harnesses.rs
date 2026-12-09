//! Harness definitions. See the crate documentation for the reporting rules.

use nokitty_core::aead_limits::{
    InvocationBudget, LimitError, NOKITTY_AAD_MAX, NOKITTY_ONE_SHOT_MAX, SP800_38D_MAX_PLAINTEXT,
    SP800_38D_RANDOM_IV_LIMIT, check_sizes,
};
use nokitty_core::fips203::{EkCheckError, check_encapsulation_key};
use nokitty_core::ids::Algorithm;
use nokitty_core::oid;

// -------------------------------------------------------------------------------------------------
// NK-MATH-K01  aead_limits::check_sizes: total and equal to its specification.
// Target: check_sizes(plaintext_or_ct_len, aad_len). Input bounds: all u64 x u64 (unbounded).
// Unwinding: none (no loops). Assumptions: none.
// -------------------------------------------------------------------------------------------------
#[kani::proof]
fn check_sizes_is_total_and_equals_its_specification() {
    let p: u64 = kani::any();
    let a: u64 = kani::any();
    let result = check_sizes(p, a);
    let p_ok = p <= NOKITTY_ONE_SHOT_MAX && p <= SP800_38D_MAX_PLAINTEXT;
    let a_ok = a <= NOKITTY_AAD_MAX;
    if !p_ok {
        assert_eq!(result, Err(LimitError::PlaintextTooLarge));
    } else if !a_ok {
        assert_eq!(result, Err(LimitError::AadTooLarge));
    } else {
        assert_eq!(result, Ok(()));
    }
}

// -------------------------------------------------------------------------------------------------
// NK-MATH-K02  InvocationBudget: reservations never exceed min(limit, SP 800-38D bound); a refused
// reservation consumes nothing; `used` is monotone and exact.
// Target: with_limit, reserve, used. Input bounds: limit is any u64; 4 sequential reservations.
// Unwinding: the CAS loop is entered once per reserve without contention, so default unwind 2 suffices;
// the harness loop runs 4 times, so unwind 6 covers it. Assumptions: single-threaded (the concurrent bound is
// covered by the module's thread test, not by this harness).
// -------------------------------------------------------------------------------------------------
#[kani::proof]
#[kani::unwind(6)]
fn invocation_budget_never_exceeds_its_limit() {
    let limit: u64 = kani::any();
    let effective = limit.min(SP800_38D_RANDOM_IV_LIMIT);
    let b = InvocationBudget::with_limit(limit);
    let mut granted: u64 = 0;
    for _ in 0..4 {
        let before = b.used();
        match b.reserve() {
            Ok(n) => {
                granted += 1;
                assert_eq!(n, before + 1);
                assert!(n <= effective);
            }
            Err(e) => {
                assert_eq!(e, LimitError::KeyExhausted);
                assert_eq!(b.used(), before, "a refused reservation consumes nothing");
                assert!(before >= effective, "refusal only when the budget is spent");
            }
        }
        assert!(b.used() <= effective);
        assert_eq!(b.used(), granted);
    }
}

// -------------------------------------------------------------------------------------------------
// NK-MATH-K03  fips203::check_encapsulation_key (ML-KEM-512, FIPS 203 section 7.2 modulus check):
// accepts exactly the keys whose 256k 12-bit coefficients are all < 3329, and reports the FIRST offender.
// Target: check_encapsulation_key(MlKem512, ek). Input bounds: ek is a fully symbolic 800-byte array
// (the exact length; other lengths are covered by K04). Unwinding: 258 (256 chunk iterations in the
// target; 512 coefficient iterations in the harness oracle are bounded by --default-unwind 520).
// Assumptions: none on the bytes. The oracle below is the independent 12-bit decode.
// -------------------------------------------------------------------------------------------------
fn first_offender_mlkem(ek: &[u8], coefficients: usize) -> Option<usize> {
    for j in 0..coefficients {
        // Coefficient j occupies bits 12j..12j+11, least significant bit first (FIPS 203 Alg. 5).
        let bit = 12 * j;
        let byte = bit / 8;
        let value = if bit % 8 == 0 {
            u16::from(ek[byte]) | (u16::from(ek[byte + 1] & 0x0f) << 8)
        } else {
            u16::from(ek[byte] >> 4) | (u16::from(ek[byte + 1]) << 4)
        };
        if value >= 3329 {
            return Some(j);
        }
    }
    None
}

#[kani::proof]
#[kani::unwind(520)]
fn mlkem512_modulus_check_is_exact_and_reports_the_first_offender() {
    let ek: [u8; 800] = kani::any();
    let result = check_encapsulation_key(Algorithm::MlKem512, &ek);
    match first_offender_mlkem(&ek, 512) {
        None => assert_eq!(result, Ok(())),
        Some(i) => assert_eq!(result, Err(EkCheckError::CoefficientOutOfRange(i))),
    }
}

// -------------------------------------------------------------------------------------------------
// NK-MATH-K04  fips203::check_encapsulation_key: any wrong length is refused, for every algorithm
// (including non-ML-KEM), and never panics.
// Input bounds: length in 0..=40 bytes (all of them wrong for every ML-KEM set), content symbolic.
// Unwinding: 5 (the harness iterates three algorithms). Assumption: the lengths 800, 1184 and 1568 are excluded by construction (< 41).
// -------------------------------------------------------------------------------------------------
#[kani::proof]
#[kani::unwind(5)]
fn encapsulation_key_check_rejects_every_wrong_length_without_panicking() {
    let buf: [u8; 40] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 40);
    for alg in [
        Algorithm::MlKem512,
        Algorithm::MlKem768,
        Algorithm::MlKem1024,
    ] {
        match check_encapsulation_key(alg, &buf[..len]) {
            Err(EkCheckError::WrongLength { actual, .. }) => assert_eq!(actual, len),
            other => panic!("short key not refused with WrongLength: {other:?}"),
        }
    }
    assert_eq!(
        check_encapsulation_key(Algorithm::MlDsa65, &buf[..len]),
        Err(EkCheckError::NotMlKem)
    );
}

// -------------------------------------------------------------------------------------------------
// NK-MATH-K05  oid::decode: total (no panic, no overflow, no out-of-bounds) on every input of length
// <= 6 bytes, and canonical: whatever it accepts, `encode` reproduces byte for byte.
// Input bounds: length 0..=3, content symbolic (tag, short length, at most one content octet). Unwinding: 5.
// The 6-byte bound did not finish in 30 minutes and the 4-byte bound did not finish in 15. Assumptions: none.
// Limitation: the MAX_ARC_BYTES = 9 path needs 9+ content octets and is not reached by this bound; the
// property tests and fuzz targets cover it, and K06 covers the arithmetic of the encoder.
// -------------------------------------------------------------------------------------------------
#[kani::proof]
#[kani::unwind(5)]
fn oid_decode_is_total_and_accepted_encodings_are_canonical() {
    let buf: [u8; 3] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 3);
    let input = &buf[..len];
    if let Ok(arcs) = oid::decode(input) {
        assert!(arcs.len() >= 2);
        let again = oid::encode(&arcs).expect("an accepted OID re-encodes");
        assert_eq!(
            again.as_slice(),
            input,
            "decode then encode is the identity on accepted inputs"
        );
    }
}

// -------------------------------------------------------------------------------------------------
// NK-MATH-K06  oid::encode: total on two-arc inputs. Target: encode(&[a0, a1]).
// Input bounds: every u64 for each of two arcs. Unwinding: 12. Assumptions: none.
// EXPECTED ON THE BASE COMMIT (to be confirmed by a run, see ACCEPTANCE.md): counterexample, arithmetic
// overflow in `arcs[0] * 40 + arcs[1]`, e.g. arcs = [2, u64::MAX]. The base commit's `encode` does not guard the first subidentifier.
// Draft PR #16 fixes it; this harness stays in `KNOWN_COUNTEREXAMPLES` of scripts/math-verify.sh until
// that fix is on the base branch, and the script reports loudly when it starts to verify.
// -------------------------------------------------------------------------------------------------
#[kani::proof]
#[kani::unwind(12)]
fn oid_encode_is_total_on_two_arcs() {
    let a0: u64 = kani::any();
    let a1: u64 = kani::any();
    // Totality only: any panic or arithmetic overflow inside `encode` is a failure. The encoder/decoder
    // agreement property was dropped from this harness because it exhausted memory (8.5M variables).
    let _ = oid::encode(&[a0, a1]);
}

// -------------------------------------------------------------------------------------------------
// NK-MATH-K90  DETECTION CHECK (isolated, non-production). A deliberately defective copy of the size
// gate (off-by-one at the AAD bound) is compared with the same specification as K01. Kani must FIND the
// violation: `#[kani::should_panic]` makes the harness succeed only if the assertion can fail. If this
// harness ever "fails verification", the specification-equivalence assertion has lost its power.
// -------------------------------------------------------------------------------------------------
fn defective_check_sizes(p: u64, a: u64) -> Result<(), LimitError> {
    if p > NOKITTY_ONE_SHOT_MAX || p > SP800_38D_MAX_PLAINTEXT {
        return Err(LimitError::PlaintextTooLarge);
    }
    if a >= NOKITTY_AAD_MAX {
        // defect: should be `>`; the AAD bound itself is wrongly refused
        return Err(LimitError::AadTooLarge);
    }
    Ok(())
}

#[kani::proof]
#[kani::should_panic]
fn detection_check_a_defective_size_gate_is_caught() {
    let p: u64 = kani::any();
    let a: u64 = kani::any();
    let result = defective_check_sizes(p, a);
    let p_ok = p <= NOKITTY_ONE_SHOT_MAX && p <= SP800_38D_MAX_PLAINTEXT;
    let a_ok = a <= NOKITTY_AAD_MAX;
    if !p_ok {
        assert_eq!(result, Err(LimitError::PlaintextTooLarge));
    } else if !a_ok {
        assert_eq!(result, Err(LimitError::AadTooLarge));
    } else {
        assert_eq!(result, Ok(()));
    }
}

// NK-MATH-K91  DETECTION CHECK for the modulus check: a defective copy that accepts a coefficient equal
// to q (`>` instead of `>=`), compared with the same independent first-offender oracle as K03, on a
// reduced-size key (2 coefficients = 3 bytes) so the check is cheap. Kani must find the violation.
fn defective_two_coefficient_check(ek: &[u8; 3]) -> Option<usize> {
    let c0 = u16::from(ek[0]) | (u16::from(ek[1] & 0x0f) << 8);
    let c1 = u16::from(ek[1] >> 4) | (u16::from(ek[2]) << 4);
    if c0 > 3329 {
        Some(0)
    } else if c1 > 3329 {
        // defect: `>` instead of `>=`
        Some(1)
    } else {
        None
    }
}

#[kani::proof]
#[kani::should_panic]
fn detection_check_a_defective_modulus_check_is_caught() {
    let ek: [u8; 3] = kani::any();
    assert_eq!(
        defective_two_coefficient_check(&ek),
        first_offender_mlkem(&ek, 2)
    );
}
