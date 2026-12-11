//! # `nokitty-mathref`: mathematical reference models for `NoKitty`
//!
//! **Research and verification code. It contains no cryptography and must never become a dependency of
//! a production crate.** It is a standalone Cargo workspace; the product workspace does not list it, and
//! `crates/nokitty-core/tests/math_differential.rs` compiles individual source files of this crate into a
//! *test* binary only (`scripts/check-math-isolation.sh` enforces that no product manifest or non-test
//! source refers to it).
//!
//! | Module | Mathematics | Standard |
//! |---|---|---|
//! | [`zq`] | Exact arithmetic in the prime fields `Z_3329` (ML-KEM) and `Z_8380417` (ML-DSA) | FIPS 203 §2.4, §4; FIPS 204 §2.5 |
//! | [`compress`] | `Compress_d` / `Decompress_d` and their error bound | FIPS 203 §4.2.1, eq. (4.7)-(4.9) |
//! | [`rounding`] | `Power2Round`, `Decompose`, `mod±` | FIPS 204 §2.3, §7.4 (Algs. 35, 36) |
//! | [`ntt`] | NTT and NTT-domain multiplication for ML-KEM (incomplete, q=3329) and ML-DSA (complete, q=8380417) | FIPS 203 Algs. 9-12, App. A; FIPS 204 Algs. 41-42, App. B |
//! | [`probability`] | Exact collision bounds and the largest usage count meeting a bound | SP 800-38D §8.3, §5.2.1.1; Boole's inequality |
//!
//! ## Parameter hygiene
//!
//! ML-KEM and ML-DSA use different moduli, different roots of unity and different rounding functions.
//! Every function takes the modulus or parameters explicitly and refuses values outside its own
//! algorithm's domain; there is no default modulus.
//!
//! ## What is not here
//!
//! * The [`ntt`] module is a scoped research model approved by the owner on 2026-12-10, with its contract
//!   in `specifications/NTT_REFERENCE_MODEL_CONTRACT.md` (status `PROPOSED` until Agent 03 reviews it).
//!   It has no production use.
//! * No sampling, hashing, encoding of whole keys or any operational primitive.
//!
//! ## Verification
//!
//! Expected values come from `tools/gen_fixtures.py` (exact `fractions.Fraction` arithmetic, cross-checked
//! against two third-party pure-Python implementations) and from properties stated in the cited standards.
//! No expected value is produced by this crate. See `docs/assurance/MATH_ASSURANCE_PLAN.md`.

pub mod compress;
pub mod ntt;
pub mod probability;
pub mod rounding;
pub mod zq;
