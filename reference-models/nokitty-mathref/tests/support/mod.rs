#![allow(dead_code)] // each test binary uses a different subset of these helpers
//! Shared helpers: fixture access and a deterministic test-vector selector.
//!
//! The generator below is a fixed linear congruential sequence used only to *select test inputs*.
//! It is not, and must never be used as, a source of cryptographic randomness.

pub const ZQ_FACTS: &str = include_str!("../../fixtures/zq_facts.txt");
pub const INV_MLKEM: &str = include_str!("../../fixtures/inverses_mlkem.txt");
pub const INV_MLDSA: &str = include_str!("../../fixtures/inverses_mldsa_sample.txt");
pub const ROUNDING: &str = include_str!("../../fixtures/mldsa_rounding.txt");
pub const BOUNDS: &str = include_str!("../../fixtures/collision_bounds.txt");
pub const MAXQ: &str = include_str!("../../fixtures/max_invocations.txt");
pub const NTT_MLKEM: &str = include_str!("../../fixtures/ntt_mlkem.txt");
pub const NTT_MLDSA: &str = include_str!("../../fixtures/ntt_mldsa.txt");
pub const APPENDIX_MLKEM: &str = include_str!("../../fixtures/appendix_mlkem.txt");
pub const APPENDIX_MLDSA: &str = include_str!("../../fixtures/appendix_mldsa.txt");
pub const BIRTHDAY: &str = include_str!("../../fixtures/birthday_exact.txt");

pub fn data_lines(s: &str) -> impl Iterator<Item = &str> {
    s.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
}

pub fn fact(key: &str) -> &'static str {
    for l in data_lines(ZQ_FACTS) {
        if let Some((k, v)) = l.split_once('=')
            && k == key
        {
            return v;
        }
    }
    panic!("missing fixture key {key}");
}

pub struct Lcg(pub u64);
impl Lcg {
    pub fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 11
    }
}

pub fn fnv1a64_update(h: &mut u64, bytes: &[u8]) {
    for b in bytes {
        *h = (*h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01B3);
    }
}
pub const FNV_OFFSET: u64 = 0xCBF2_9CE4_8422_2325;

/// Parse a comma-separated list of integers.
pub fn ints<T: std::str::FromStr>(s: &str) -> Vec<T>
where
    T::Err: std::fmt::Debug,
{
    s.split(',').map(|x| x.parse().expect("integer")).collect()
}

/// `[u32; 256]` from a fixture field.
pub fn poly(s: &str) -> [u32; 256] {
    let v: Vec<u32> = ints(s);
    v.try_into().expect("256 coefficients")
}

/// Rows of an NTT fixture: `(name, fields...)`, comment lines skipped.
pub fn ntt_rows(s: &str) -> Vec<Vec<&str>> {
    data_lines(s).map(|l| l.split(' ').collect()).collect()
}

/// A named list from an appendix fixture.
pub fn appendix_list(s: &str, key: &str) -> Vec<i64> {
    for l in data_lines(s) {
        if let Some((k, v)) = l.split_once(' ')
            && k == key
        {
            return ints(v);
        }
    }
    panic!("missing appendix key {key}");
}
