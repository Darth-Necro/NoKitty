//! `nokitty-core`: provider-independent core.
//!
//! **Provisional skeleton (coordination item C-1).** `docs/development/OPUS_TO_SONNET_CONTRACT.md`
//! (Agent 03, branch `claude/zealous-ramanujan-g2gesj`) assigns the full port of the reference model to
//! Agent 03 and permits Agent 02 to create the crate skeleton and the provider-trait module first.
//! The modules here are copied from `reference-models/nokitty-refmodel/src/` at commit `e29dcc5`
//! (modules `ids`, `registry`, `key_lifecycle`, `errors`, `policy`, `sizes`, `fips203`, `aead_limits`)
//! without behavioral change. [`provider`] is `contract.rs` with exactly the two substitutions the
//! contract permits (`Secret<T>` zeroizes; `Grant` comes from [`policy`]). Agent 03 owns replacing
//! this skeleton with the full port; nothing here establishes policy or algorithm decisions.
//!
//! No cryptography is implemented in this crate.
#![allow(
    missing_docs,
    clippy::doc_markdown,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::must_use_candidate,
    clippy::enum_glob_use,
    clippy::match_same_arms,
    // Reference-model code is copied verbatim pending C-1; remaining pedantic findings are Agent 03's port.
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::module_name_repetitions,
    clippy::cast_possible_truncation,
    clippy::items_after_statements,
    clippy::struct_excessive_bools,
    unreachable_pub
)]

pub mod aead_limits;
pub mod errors;
pub mod fips203;
pub mod ids;
pub mod kdf_info;
pub mod key_formats;
pub mod key_lifecycle;
pub mod keyfile;
pub mod oid;
pub mod pem;
pub mod policy;
pub mod provider;
pub mod registry;
pub mod sizes;
