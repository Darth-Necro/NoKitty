//! Kani harnesses over `nokitty-core` (NK-MATH-007). Every harness is `#[cfg(kani)]`: an ordinary
//! `cargo build` of this crate compiles to an empty library.
//!
//! Each harness records, in its doc comment, the property identifier, target, input bounds,
//! unwinding bound and assumptions. `scripts/math-verify.sh` runs them, records tool version, exact
//! command, exit status and runtime in `target/math-evidence/`, and treats anything other than
//! `VERIFICATION:- SUCCESSFUL` as a failure (a timeout, unwinding failure or unsupported construct is
//! not a proof).
//!
//! Scope: bounded model checking of the Rust implementation, for all inputs within the stated bounds.
//! It is not an unrestricted proof and says nothing about the provider or about code outside the bounds.

#[cfg(kani)]
mod harnesses;
