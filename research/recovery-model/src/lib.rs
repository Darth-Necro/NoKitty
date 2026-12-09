//! Exact fault-tree model of recovery readiness.
//!
//! **Research record. Advisory. Not operational.** This crate performs no cryptographic operation, reads no
//! key material, recovers nothing and contacts nothing. It answers one question about a *described*
//! recovery arrangement: given failure probabilities that the analyst supplies, how likely is it that
//! authorized recovery is unavailable, which minimal combinations of failures cause that, and which
//! components are shared single points of failure?
//!
//! The model is a coherent fault tree (AND, OR and k-of-n gates). The primary method finds the minimal cut
//! sets by top-down expansion and combines them by inclusion-exclusion. An independent oracle enumerates
//! every state of the basic events. All arithmetic is exact (128-bit rationals with checked operations); an
//! input whose exact answer does not fit is refused, never rounded.
//!
//! See `README.md` in this directory for the research record: question, assumptions, results, negative
//! results and limitations.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod analysis;
mod error;
mod model;
mod ratio;
mod report;
mod scenario;

pub use analysis::{
    CutSet, MAX_CUT_SETS, birnbaum, cut_set_probability, minimal_cut_sets, oracle_minimal_cut_sets,
    oracle_probability, probability, shared_references, single_points_of_failure, top_occurs,
};
pub use error::Error;
pub use model::{Event, Gate, GateKind, MAX_DENOMINATOR_PRODUCT, MAX_EVENTS, Model, Node, Prob};
pub use ratio::Ratio;
pub use report::{OracleCheck, Report, render, safe_label};
pub use scenario::{MAX_SCENARIO_BYTES, parse};
