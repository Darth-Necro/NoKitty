//! Test-only crate. It holds the property-based tests for `nokitty-core` in `tests/properties.rs`,
//! so that `proptest` never appears in the core crate's dependency closure, which
//! `crates/nokitty-core/tests/dependency_policy.rs` restricts to `zeroize`, development
//! dependencies included. This library is intentionally empty.
