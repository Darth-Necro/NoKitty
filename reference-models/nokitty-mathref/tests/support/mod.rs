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
