//! `RELEASE_V0_1.md` S11: no `serde` or logging dependency in the core crates, checked against the
//! workspace `Cargo.lock` (which also records development dependencies, so the check is the stricter one).
//! The research provider (`nokitty-oqs`) may appear only as the facade's optional `research-oqs`
//! dependency (H-5 (b)); it never reaches the core or the OpenSSL provider, and links no liboqs binding
//! crate. That the release CLI does not resolve it is checked by `nokitty-cli/tests/release_features.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};

/// `[[package]]` name to its `dependencies` (names only; a "name version" entry keeps the name).
fn lock() -> BTreeMap<String, Vec<String>> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock");
    let text = std::fs::read_to_string(path).expect("workspace Cargo.lock");
    let mut out = BTreeMap::new();
    for block in text.split("[[package]]").skip(1) {
        let mut name = None;
        let mut deps = Vec::new();
        let mut in_deps = false;
        for line in block.lines().map(str::trim) {
            if let Some(v) = line.strip_prefix("name = ") {
                name = Some(v.trim_matches('"').to_owned());
            } else if line == "dependencies = [" {
                in_deps = true;
            } else if in_deps && line == "]" {
                in_deps = false;
            } else if in_deps {
                let d = line.trim_end_matches(',').trim_matches('"');
                deps.push(d.split(' ').next().unwrap().to_owned());
            }
        }
        let name = name.expect("package without a name");
        assert!(
            out.insert(name.clone(), deps).is_none(),
            "{name} is locked at two versions"
        );
    }
    out
}

fn closure(lock: &BTreeMap<String, Vec<String>>, root: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut stack = vec![root.to_owned()];
    while let Some(p) = stack.pop() {
        if seen.insert(p.clone()) {
            stack.extend(
                lock.get(&p)
                    .unwrap_or_else(|| panic!("{p} not locked"))
                    .clone(),
            );
        }
    }
    seen
}

fn denied(name: &str) -> bool {
    const EXACT: [&str; 6] = ["log", "env_logger", "tracing", "slog", "oqs", "oqs-sys"];
    const PREFIX: [&str; 5] = ["serde", "tracing-", "slog-", "log4rs", "fern"];
    EXACT.contains(&name) || PREFIX.iter().any(|p| name.starts_with(p))
}

#[test]
fn the_lock_file_parses_and_names_every_product_crate() {
    let l = lock();
    for c in ["nokitty-core", "nokitty-openssl", "nokitty", "nokitty-cli"] {
        assert!(l.contains_key(c), "{c} missing from Cargo.lock");
    }
    // The parser sees edges: the CLI reaches the core through the facade.
    assert!(closure(&l, "nokitty-cli").contains("nokitty-core"));
    assert!(closure(&l, "nokitty-openssl").contains("openssl-sys"));
}

#[test]
fn no_serialization_or_logging_dependency_in_the_product_graph() {
    let l = lock();
    let bad: Vec<_> = l.keys().filter(|n| denied(n)).collect();
    assert!(bad.is_empty(), "denied crates in Cargo.lock: {bad:?}");
    // The predicate itself matches what it is meant to.
    for n in [
        "serde",
        "serde_json",
        "serde_derive",
        "log",
        "tracing",
        "tracing-core",
        "oqs-sys",
    ] {
        assert!(denied(n), "{n}");
    }
    for n in ["zeroize", "libc", "openssl-sys", "nokitty-core"] {
        assert!(!denied(n), "{n}");
    }
}

#[test]
fn the_research_provider_is_confined_to_the_facade_feature() {
    let l = lock();
    for root in ["nokitty-core", "nokitty-openssl"] {
        assert!(
            !closure(&l, root).contains("nokitty-oqs"),
            "{root} reaches nokitty-oqs"
        );
    }
    let dependents: Vec<_> = l
        .iter()
        .filter(|(_, deps)| deps.iter().any(|d| d == "nokitty-oqs"))
        .map(|(n, _)| n.as_str())
        .collect();
    assert_eq!(
        dependents,
        ["nokitty"],
        "only the facade may depend on nokitty-oqs"
    );
    let oqs_closure = closure(&l, "nokitty-oqs");
    assert!(
        !oqs_closure.iter().any(|n| denied(n)),
        "nokitty-oqs pulls a denied crate: {oqs_closure:?}"
    );
}

#[test]
fn the_core_crate_depends_only_on_zeroize() {
    let l = lock();
    let core: BTreeSet<_> = closure(&l, "nokitty-core").into_iter().collect();
    assert_eq!(
        core,
        ["nokitty-core", "zeroize"]
            .into_iter()
            .map(str::to_owned)
            .collect::<BTreeSet<_>>()
    );
}
