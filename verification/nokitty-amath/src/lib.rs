//! # `nokitty-amath`
//!
//! Verification-only crate for the advanced applied-mathematics work packages (NK-AMATH,
//! `docs/assurance/ADVANCED_MATH_ASSURANCE.md`). It is a workspace member so that `cargo test --workspace`
//! and CI run it, and it is never a dependency of a product crate (`tests/isolation.rs` checks this
//! against `Cargo.lock`). Its only dependency is `nokitty-core`, whose production functions the
//! models call directly.
//!
//! | Module | Purpose | Requirement |
//! |---|---|---|
//! | [`nat`], [`ratio`] | Exact arbitrary-precision arithmetic; no floating point anywhere | NK-AMATH-005 |
//! | [`collision`] | Rigorous enclosures of the birthday-bound collision probability | NK-AMATH-004 |
//! | [`budget`] | Advisory, read-only nonce safety-budget calculator | NK-AMATH-006 |
//! | [`explore`] | Explicit-state checker: invariants, step invariants, `AG EF terminal`, shortest counterexamples | NK-AMATH-002, 003 |
//! | [`reliability`] | Minimal cut sets and exact failure probability of threshold recovery | NK-AMATH-009 |
//!
//! The integration tests hold the models and their results: `lifecycle_model.rs` (lifecycle and policy
//! composition), `cas_protocols.rs` (interleavings of the two lock-free CAS loops), `aead_limits_budget.rs`
//! (SP 800-38D numbers and finding F-1), `recovery_reliability.rs` (finding F-2), `collision_bounds.rs`
//! and `collision_reference.rs` (theorems C1 to C3, against an independent Python reference).

#![forbid(unsafe_code)]

pub mod budget;
pub mod collision;
pub mod explore;
pub mod nat;
pub mod ratio;
pub mod reliability;
