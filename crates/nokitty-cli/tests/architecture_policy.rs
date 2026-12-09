//! NK-ARCH-002 (`specifications/ARCHITECTURE_REQUIREMENTS.md`, `FFI_SECURITY.md`, H-2 of
//! `OPUS_TO_HAIKU_CONTRACT.md`): `nokitty-core`, `nokitty` and `nokitty-cli` are `#![forbid(unsafe_code)]`.
//! `nokitty-assess` is listed too, because ADR-0201 names the attribute among its safety measures.
//!
//! The workspace lint `unsafe_code = "deny"` is not enough: a crate can switch it off locally with
//! `#[allow(unsafe_code)]`, whereas `forbid` cannot be overridden anywhere below it. With the attribute at the
//! top of a crate root, the compiler rejects every `unsafe` block in that crate.
//!
//! What this file checks, and what it does not:
//!
//! - It checks the text of each listed crate root: the attribute must be among the leading inner attributes. It
//!   does not run the compiler. The compiler is what enforces the attribute; a successful build of the workspace
//!   is the evidence that no `unsafe` block exists in those crates.
//! - Every crate root counts: the CLI package has a library root and a binary root, and an inner attribute of one
//!   does not apply to the other. A second test fails if a listed package gains a root that is not in the list.
//! - It covers `src/lib.rs`, `src/main.rs` and `src/bin/*.rs`. Integration tests, examples and benchmarks are
//!   separate crates that are not covered; they remain under the workspace `deny`.
//! - It does not cover the other workspace members. `nokitty-openssl` contains the FFI layer (`src/ffi/mod.rs`
//!   opts in with `#![allow(unsafe_code)]`) and uses `unsafe` by design. A new workspace member is not covered
//!   until it is added here.

use std::path::Path;

const ATTRIBUTE: &str = "#![forbid(unsafe_code)]";

/// Packages whose roots must carry the attribute, relative to the `crates` directory.
const PACKAGES: [&str; 4] = ["nokitty-core", "nokitty", "nokitty-assess", "nokitty-cli"];

/// Crate roots that must carry the attribute, relative to the `crates` directory.
const ROOTS: [&str; 5] = [
    "nokitty-core/src/lib.rs",
    "nokitty/src/lib.rs",
    "nokitty-assess/src/lib.rs",
    "nokitty-cli/src/lib.rs",
    "nokitty-cli/src/main.rs",
];

/// True if the attribute is one of the leading inner attributes of `source`.
///
/// Only the head of the file is examined: blank lines, `//` comments (which include `//!` documentation) and other
/// inner attributes may precede the attribute, whether on one line or several. The scan stops at the first line
/// that is anything else. So the text does not count when it is commented out, inside a block comment, inside a
/// string, inside a nested module, or after the first item. `#![allow(unsafe_code)]` and `#![deny(unsafe_code)]`
/// do not match either.
///
/// The match is exact, so `#![forbid( unsafe_code )]` is not recognised. That fails the check, which is the safe
/// direction, and the message names the file.
fn declares_forbid(source: &str) -> bool {
    // Square brackets still open in a multi-line attribute. A line inside one is never taken for the attribute.
    let mut open = 0_i32;
    for line in source.lines().map(str::trim) {
        if open > 0 {
            open += bracket_balance(line);
            continue;
        }
        if line == ATTRIBUTE {
            return true;
        }
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        if line.starts_with("#![") {
            open = bracket_balance(line).max(0);
            continue;
        }
        return false;
    }
    false
}

fn bracket_balance(line: &str) -> i32 {
    line.chars().fold(0, |depth, c| match c {
        '[' => depth + 1,
        ']' => depth - 1,
        _ => depth,
    })
}

#[test]
fn nk_arch_002_core_facade_and_cli_forbid_unsafe_code() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let problems: Vec<String> = ROOTS
        .into_iter()
        .filter_map(|root| match std::fs::read_to_string(crates.join(root)) {
            Ok(text) if declares_forbid(&text) => None,
            Ok(_) => Some(format!(
                "{root}: `{ATTRIBUTE}` is not among the leading inner attributes"
            )),
            Err(e) => Some(format!("{root}: cannot be read: {e}")),
        })
        .collect();
    assert!(problems.is_empty(), "NK-ARCH-002: {problems:#?}");
}

#[test]
fn every_crate_root_of_the_listed_packages_is_in_the_list() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut found: Vec<String> = Vec::new();
    for package in PACKAGES {
        let src = crates.join(package).join("src");
        for name in ["lib.rs", "main.rs"] {
            if src.join(name).is_file() {
                found.push(format!("{package}/src/{name}"));
            }
        }
        if let Ok(entries) = std::fs::read_dir(src.join("bin")) {
            for entry in entries.flatten() {
                let path = entry.path();
                let is_root =
                    path.extension().is_some_and(|e| e == "rs") || path.join("main.rs").is_file();
                if is_root && let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    found.push(format!("{package}/src/bin/{name}"));
                }
            }
        }
    }
    let unlisted: Vec<&String> = found
        .iter()
        .filter(|root| !ROOTS.contains(&root.as_str()))
        .collect();
    assert!(
        unlisted.is_empty(),
        "NK-ARCH-002: add these crate roots to ROOTS, which also puts `{ATTRIBUTE}` on them: {unlisted:?}"
    );
    let missing: Vec<&str> = ROOTS
        .into_iter()
        .filter(|root| !found.iter().any(|f| f == root))
        .collect();
    assert!(
        missing.is_empty(),
        "ROOTS names files that are not crate roots, so the first test would read the wrong thing: {missing:?}"
    );
}

#[test]
fn the_attribute_is_recognised_only_among_the_leading_inner_attributes() {
    let accepted = [
        format!("{ATTRIBUTE}\nmod a;\n"),
        format!("//! doc\n\n{ATTRIBUTE}\nmod a;\n"),
        format!("  {ATTRIBUTE}  \nmod a;\n"),
        format!("#![allow(clippy::pedantic)]\n{ATTRIBUTE}\nmod a;\n"),
        format!(
            "#![allow(\n    clippy::pedantic,\n    clippy::nursery,\n)]\n{ATTRIBUTE}\nmod a;\n"
        ),
        ATTRIBUTE.to_owned(),
    ];
    for source in &accepted {
        assert!(declares_forbid(source), "must be accepted:\n{source}");
    }

    let rejected = [
        // Not there, or weaker than `forbid`.
        String::new(),
        "mod a;\n".to_owned(),
        "#![allow(unsafe_code)]\nmod a;\n".to_owned(),
        "#![deny(unsafe_code)]\nmod a;\n".to_owned(),
        "#![forbid(unsafe_op_in_unsafe_fn)]\nmod a;\n".to_owned(),
        // Present as text only.
        format!("//! doc\n// {ATTRIBUTE}\nmod a;\n"),
        format!("//! ```\n//! {ATTRIBUTE}\n//! ```\nmod a;\n"),
        format!("/*\n{ATTRIBUTE}\n*/\nmod a;\n"),
        format!("const S: &str = \"{ATTRIBUTE}\";\n"),
        // Not at the head: after an item, or inside a module.
        format!("mod a;\n{ATTRIBUTE}\n"),
        format!("mod a {{\n    {ATTRIBUTE}\n}}\n"),
        // Inside a multi-line attribute, so not an attribute of its own.
        format!("#![doc = \"\n{ATTRIBUTE}\n\"]\nmod a;\n"),
    ];
    for source in &rejected {
        assert!(!declares_forbid(source), "must be rejected:\n{source}");
    }
}
