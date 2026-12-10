//! Differential tests: production `nokitty-core` against the independent mathematical reference models
//! in `reference-models/nokitty-mathref` (NK-MATH-004, NK-MATH-010, NK-MATH-014, NK-MATH-015).
//!
//! The reference sources are compiled **into this test binary only** (`#[path]` below). `nokitty-core`
//! does not depend on `nokitty-mathref`, and `scripts/check-math-isolation.sh` fails if any product
//! manifest or non-test source mentions it. Expected values are produced by the reference model's
//! different formulation of the same standard clause, never by the code under test.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::cast_possible_truncation
)]

#[allow(
    dead_code,
    unreachable_pub,
    missing_docs,
    clippy::all,
    clippy::pedantic
)]
#[path = "../../../reference-models/nokitty-mathref/src/zq.rs"]
mod zq;

#[allow(
    dead_code,
    unreachable_pub,
    missing_docs,
    clippy::all,
    clippy::pedantic
)]
#[path = "../../../reference-models/nokitty-mathref/src/probability.rs"]
mod probability;

use nokitty_core::aead_limits::{
    InvocationBudget, LimitError, NOKITTY_AAD_MAX, NOKITTY_ONE_SHOT_MAX, SP800_38D_MAX_PLAINTEXT,
    SP800_38D_RANDOM_IV_LIMIT, check_sizes,
};
use nokitty_core::fips203::{self, EkCheckError};
use nokitty_core::ids::Algorithm;
use nokitty_core::sizes::mlkem_params;

const KEM_SETS: [Algorithm; 3] = [
    Algorithm::MlKem512,
    Algorithm::MlKem768,
    Algorithm::MlKem1024,
];

// ---------------------------------------------------------------------------------------------
// FIPS 203 §7.2 (modulus check): production versus the standard's own formulation.
// ---------------------------------------------------------------------------------------------

/// FIPS 203 Algorithm 6 `ByteDecode_12` on a bit array: coefficient `j` is `sum_i b[12j+i] 2^i`,
/// reduced modulo `q` ("m = 3329 when d = 12"). Deliberately bit-wise, unlike the production code.
fn byte_decode12_reduced(bytes: &[u8]) -> Vec<u32> {
    let bit = |i: usize| u32::from((bytes[i / 8] >> (i % 8)) & 1);
    (0..bytes.len() * 8 / 12)
        .map(|j| {
            zq::MLKEM.reduce(u64::from(
                (0..12).map(|i| bit(12 * j + i) << i).sum::<u32>(),
            ))
        })
        .collect()
}

/// FIPS 203 Algorithm 5 `ByteEncode_12` (bit-wise).
fn byte_encode12(coeffs: &[u32]) -> Vec<u8> {
    let mut out = vec![0_u8; coeffs.len() * 12 / 8];
    for (j, &c) in coeffs.iter().enumerate() {
        for i in 0..12 {
            if (c >> i) & 1 == 1 {
                let pos = 12 * j + i;
                out[pos / 8] |= 1 << (pos % 8);
            }
        }
    }
    out
}

/// The standard's check: `ByteEncode_12(ByteDecode_12(ek[0..384k])) == ek[0..384k]`, plus the index of
/// the first coefficient that decodes (before reduction) to a value `>= q`, for comparison with the
/// production error's `CoefficientOutOfRange(index)`.
fn standard_modulus_check(ek: &[u8], k: usize) -> Result<(), usize> {
    let packed = &ek[..384 * k];
    if byte_encode12(&byte_decode12_reduced(packed)) == packed {
        return Ok(());
    }
    let bit = |i: usize| u32::from((packed[i / 8] >> (i % 8)) & 1);
    let first = (0..256 * k)
        .find(|&j| (0..12).map(|i| bit(12 * j + i) << i).sum::<u32>() >= 3329)
        .expect("a round-trip mismatch implies some coefficient is >= q");
    Err(first)
}

/// Write the 12-bit value `v` as coefficient `pos` of a bit-packed polynomial vector (FIPS 203 Alg. 5 layout).
fn set_coefficient(packed: &mut [u8], pos: usize, v: u16) {
    for i in 0..12 {
        let bit = 12 * pos + i;
        let mask = 1_u8 << (bit % 8);
        if (v >> i) & 1 == 1 {
            packed[bit / 8] |= mask;
        } else {
            packed[bit / 8] &= !mask;
        }
    }
}

/// A key with all coefficients zero except the listed ones, then a fixed unchecked `rho`.
fn ek_with(k: usize, set: &[(usize, u16)]) -> Vec<u8> {
    let mut ek = vec![0_u8; 384 * k + 32];
    for &(pos, v) in set {
        set_coefficient(&mut ek, pos, v);
    }
    ek[384 * k..].fill(0x5A);
    ek
}

fn ek_from_coefficients(k: usize, coeffs: &[u16]) -> Vec<u8> {
    assert_eq!(coeffs.len(), 256 * k);
    let widened: Vec<u32> = coeffs.iter().map(|&c| u32::from(c)).collect();
    let mut ek = byte_encode12(&widened); // 12-bit packing of values up to 4095
    ek.extend_from_slice(&[0x5A; 32]); // rho: unchecked by §7.2
    ek
}

fn production(alg: Algorithm, ek: &[u8]) -> Result<(), usize> {
    match fips203::check_encapsulation_key(alg, ek) {
        Ok(()) => Ok(()),
        Err(EkCheckError::CoefficientOutOfRange(i)) => Err(i),
        Err(e) => panic!("unexpected error {e:?}"),
    }
}

/// The standard's criterion applied to one coefficient `v` (12-bit): does `ByteEncode_12(ByteDecode_12(.))`
/// leave the two-coefficient window `[v, 0]` unchanged? (`ByteDecode_12` reduces each coefficient
/// independently, so the key-level check is the conjunction of these window checks.)
fn standard_accepts_coefficient(v: u32) -> bool {
    let window = byte_encode12(&[v, 0]);
    byte_encode12(&byte_decode12_reduced(&window)) == window
}

#[test]
fn the_standards_formulation_reduces_to_v_below_q_for_every_12_bit_value() {
    // Exhaustive: the equivalence the production code's documentation asserts, checked rather than assumed.
    for v in 0..4096_u32 {
        assert_eq!(standard_accepts_coefficient(v), v < 3329, "v={v}");
    }
}

#[test]
fn production_modulus_check_agrees_with_the_standard_for_every_value_at_boundary_positions() {
    // Every one of the 4096 12-bit values at the first, second, middle and last two coefficient positions
    // of each parameter set (even and odd positions exercise both halves of the shared middle byte),
    // against a neighbour from an edge set. The expected result is derived from the standard's criterion.
    let edge: [u16; 6] = [0, 3328, 3329, 4095, 0x0F0F, 0x00F0];
    let mut cases = 0_u64;
    for alg in KEM_SETS {
        let (k, ..) = mlkem_params(alg).unwrap();
        let n = 256 * k;
        for pos in [0, 1, n / 2, n / 2 + 1, n - 2, n - 1] {
            let partner = if pos % 2 == 0 { pos + 1 } else { pos - 1 };
            // Under Miri (undefined-behaviour checking, ~100x slower) the sweep is thinned to every 1021st
            // value plus the boundary values; the full 4096-value sweep runs in the ordinary test job.
            let step = if cfg!(miri) { 1021 } else { 1 };
            let values = (0..4096_u16)
                .filter(|v| step == 1 || v % step == 0 || [3328, 3329, 4095].contains(v));
            for v in values {
                for &e in &edge {
                    let ek = ek_with(k, &[(pos, v), (partner, e)]);
                    // First offender in index order among the two non-zero positions.
                    let bad = |idx: usize, val: u16| {
                        (!standard_accepts_coefficient(u32::from(val))).then_some(idx)
                    };
                    let expect = match bad(pos.min(partner), if pos < partner { v } else { e })
                        .or_else(|| bad(pos.max(partner), if pos < partner { e } else { v }))
                    {
                        Some(i) => Err(i),
                        None => Ok(()),
                    };
                    assert_eq!(
                        production(alg, &ek),
                        expect,
                        "{alg:?} pos={pos} v={v} neighbour={e}"
                    );
                    cases += 1;
                }
            }
        }
    }
    if !cfg!(miri) {
        assert!(cases > 400_000, "coverage unexpectedly small: {cases}");
    }
}

#[test]
fn production_modulus_check_equals_the_standard_on_pseudo_random_keys() {
    // Fixed LCG, test-vector selector only (never key material). Mixes valid-only and arbitrary 12-bit values.
    let mut state: u64 = 0x1234_5678_9ABC_DEF0;
    let mut next = || {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (state >> 33) as u32
    };
    let (mut ok, mut bad) = (0, 0);
    // Fewer rounds under Miri (see above); the round parity still mixes valid-only and arbitrary keys.
    let rounds = if cfg!(miri) { 2 } else { 60 };
    for round in 0..rounds {
        for alg in KEM_SETS {
            let (k, ..) = mlkem_params(alg).unwrap();
            let all_valid = round % 2 == 0;
            let mut coeffs: Vec<u16> = (0..256 * k)
                .map(|_| {
                    if all_valid {
                        (next() % 3329) as u16
                    } else {
                        (next() % 4096) as u16
                    }
                })
                .collect();
            if !all_valid && round % 4 == 1 {
                // sparse corruption of an otherwise valid key: the realistic malformed-key shape
                for c in &mut coeffs {
                    *c %= 3329;
                }
                let at = (next() as usize) % coeffs.len();
                coeffs[at] = 3329 + (next() % 767) as u16;
            }
            let ek = ek_from_coefficients(k, &coeffs);
            let expect = standard_modulus_check(&ek, k);
            assert_eq!(production(alg, &ek), expect, "{alg:?} round={round}");
            if expect.is_ok() { ok += 1 } else { bad += 1 }
        }
    }
    assert!(
        ok > if cfg!(miri) { 0 } else { 50 } && bad > if cfg!(miri) { 0 } else { 50 },
        "both outcomes must be exercised: ok={ok} bad={bad}"
    );
}

#[test]
fn production_modulus_constant_and_parameters_agree_with_the_model() {
    assert_eq!(u32::from(fips203::Q), zq::MLKEM.value());
    assert!(zq::MLKEM.is_prime());
}

// ---------------------------------------------------------------------------------------------
// Usage limits: production constants against the values derived from their criteria.
// ---------------------------------------------------------------------------------------------

#[test]
fn aead_limit_constants_equal_the_derived_values() {
    // SP 800-38D §8.3 random-IV limit: checked as the largest q whose exact pair bound is <= 2^-33 (a criterion consistent with the standard's fixed limit, not a derivation of it).
    assert_eq!(
        SP800_38D_RANDOM_IV_LIMIT,
        probability::gcm_random_iv_limit().unwrap()
    );
    // SP 800-38D §5.2.1.1 plaintext limit: derived from the 32-bit counter structure.
    assert_eq!(
        SP800_38D_MAX_PLAINTEXT,
        probability::gcm_max_plaintext_bytes()
    );
    // NoKitty's own one-shot limit must lie strictly inside the standard's.
    assert!(NOKITTY_ONE_SHOT_MAX < probability::gcm_max_plaintext_bytes());
}

#[test]
fn production_size_gate_has_no_gap_around_the_derived_standard_limit() {
    // Nothing above the standard's bound may pass, and the gate must refuse before the standard would.
    let std_max = probability::gcm_max_plaintext_bytes();
    for len in [
        std_max,
        std_max + 1,
        std_max - 1,
        u64::MAX,
        NOKITTY_ONE_SHOT_MAX + 1,
    ] {
        assert_eq!(
            check_sizes(len, 0),
            Err(LimitError::PlaintextTooLarge),
            "len={len}"
        );
    }
    assert_eq!(check_sizes(NOKITTY_ONE_SHOT_MAX, 0), Ok(()));
    assert_eq!(check_sizes(0, NOKITTY_AAD_MAX), Ok(()));
    assert_eq!(
        check_sizes(0, NOKITTY_AAD_MAX + 1),
        Err(LimitError::AadTooLarge)
    );
    assert_eq!(check_sizes(0, u64::MAX), Err(LimitError::AadTooLarge));
}

#[test]
fn production_budget_basic_behaviour_with_extreme_limits() {
    // Behaviour at the two extreme limits only. Whether `with_limit(u64::MAX)` is clamped to 2^32 is NOT
    // observable here without 2^32 calls; the clamp is covered by the unit test in `aead_limits.rs`.
    let b = InvocationBudget::with_limit(u64::MAX);
    assert_eq!(b.reserve(), Ok(1));
    assert_eq!(b.used(), 1);
    let tiny = InvocationBudget::with_limit(0);
    assert_eq!(tiny.reserve(), Err(LimitError::KeyExhausted));
    assert_eq!(tiny.used(), 0, "a refused reservation consumes nothing");
}

#[test]
fn fleet_risk_is_not_bounded_by_the_per_key_limit() {
    // Sanity link between the production limit and the fleet calculator: with the production per-key limit,
    // 2^20 keys already give an aggregate pair bound above 2^-14.
    let fleet = probability::aggregate_bound(1 << 20, SP800_38D_RANDOM_IV_LIMIT, 96).unwrap();
    assert!(!fleet.at_most_pow2_neg(14).unwrap());
}
