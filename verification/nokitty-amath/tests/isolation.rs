//! NK-AMATH-017 / 018: research isolation, checked against the committed lockfile.
//!
//! `nokitty-amath` must stay a leaf: no product crate may depend on it, and it may depend on nothing but
//! the workspace-internal `nokitty-core` (so it adds no third-party code, no network fetch and no cost).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a failed assertion is the test result"
)]

const LOCKFILE: &str = include_str!("../../../Cargo.lock");
const MANIFEST: &str = include_str!("../Cargo.toml");

/// (name, source line present, dependencies) for every `[[package]]` block.
fn packages() -> Vec<(String, bool, Vec<String>)> {
    LOCKFILE
        .split("[[package]]")
        .skip(1)
        .map(|block| {
            let name = block
                .lines()
                .find_map(|l| l.strip_prefix("name = \""))
                .and_then(|l| l.strip_suffix('"'))
                .expect("package name")
                .to_owned();
            let has_source = block.lines().any(|l| l.starts_with("source = "));
            let deps = block
                .split_once("dependencies = [")
                .map(|(_, rest)| {
                    rest.split(']')
                        .next()
                        .unwrap_or("")
                        .lines()
                        .map(|l| l.trim().trim_end_matches(',').trim_matches('"'))
                        .filter(|l| !l.is_empty())
                        .map(|l| l.split(' ').next().unwrap_or(l).to_owned())
                        .collect()
                })
                .unwrap_or_default();
            (name, has_source, deps)
        })
        .collect()
}

#[test]
fn no_crate_depends_on_the_verification_crate() {
    let pkgs = packages();
    let dependents: Vec<&str> = pkgs
        .iter()
        .filter(|(_, _, deps)| deps.iter().any(|d| d == "nokitty-amath"))
        .map(|(n, _, _)| n.as_str())
        .collect();
    assert!(dependents.is_empty(), "depended on by {dependents:?}");
}

#[test]
fn the_verification_crate_adds_no_third_party_code() {
    let pkgs = packages();
    let (_, has_source, deps) = pkgs
        .iter()
        .find(|(n, _, _)| n == "nokitty-amath")
        .expect("nokitty-amath is in Cargo.lock");
    assert!(!has_source, "nokitty-amath must be workspace-local");
    assert_eq!(deps, &vec!["nokitty-core".to_owned()]);
    // Never published: inherits `publish = false` from the workspace.
    assert!(MANIFEST.contains("publish.workspace = true"));
    assert!(!MANIFEST.contains("[dev-dependencies]"));
}
