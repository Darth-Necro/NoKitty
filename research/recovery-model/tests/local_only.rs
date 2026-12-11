//! Local-operation properties of the research crate: no dependencies, standalone workspace (RC-3), and no
//! network, process-spawning, environment-reading or file-writing API in its sources.
//!
//! These are textual scans. They can be evaded by aliasing an import, and they say nothing about the standard
//! library itself. Each scan has positive controls so that it cannot pass vacuously.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};

/// Tokens whose presence in a source file would mean network access, process creation, environment access,
/// file creation or modification, or unsafe code.
const FORBIDDEN: [&str; 21] = [
    "std::net",
    "TcpStream",
    "TcpListener",
    "UdpSocket",
    "ToSocketAddrs",
    "std::process::Command",
    "Command::new",
    "File::create",
    "fs::write",
    "fs::create_dir",
    "fs::remove",
    "fs::rename",
    "fs::copy",
    "OpenOptions",
    "std::env::var",
    "std::env::set_var",
    "extern \"C\"",
    "unsafe {",
    "unsafe fn",
    "unsafe impl",
    "libc::",
];

fn hits(text: &str) -> Vec<&'static str> {
    FORBIDDEN
        .iter()
        .copied()
        .filter(|token| text.contains(token))
        .collect()
}

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn sources() -> Vec<(PathBuf, String)> {
    let mut found = Vec::new();
    let mut stack = vec![crate_root().join("src")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                found.push((path, text));
            }
        }
    }
    found.sort();
    found
}

fn dependency_sections(manifest: &str) -> Vec<String> {
    manifest
        .lines()
        .map(str::trim)
        .filter(|line| {
            line.starts_with("[dependencies")
                || line.starts_with("[dev-dependencies")
                || line.starts_with("[build-dependencies")
                || line.starts_with("[target.")
                || line.starts_with("[patch")
                || line.starts_with("[replace")
        })
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_scan_detects_what_it_is_looking_for() {
    // Positive controls: planted hostile snippets must be found, and the real sources must be reachable.
    assert!(hits("let s = std::net::TcpStream::connect(addr);").len() >= 2);
    assert!(hits("std::process::Command::new(\"sh\")").contains(&"Command::new"));
    assert!(hits("std::fs::write(path, bytes)").contains(&"fs::write"));
    assert!(hits("unsafe { ptr.read() }").contains(&"unsafe {"));
    assert!(hits("let value = std::env::var(\"HOME\");").contains(&"std::env::var"));
    assert!(hits("fn harmless() -> u8 { 1 }").is_empty());
    let all = sources();
    assert!(all.len() >= 8, "found {} source files", all.len());
    let main = all
        .iter()
        .find(|(p, _)| p.ends_with("main.rs"))
        .map(|(_, text)| text.as_str())
        .unwrap();
    assert!(
        main.contains("File::open"),
        "the scanner is not reading main.rs"
    );
}

#[test]
fn sources_use_no_network_process_environment_write_or_unsafe_api() {
    for (path, text) in sources() {
        let found = hits(&text);
        assert!(
            found.is_empty(),
            "{} uses forbidden API tokens {:?}",
            path.display(),
            found
        );
    }
}

#[test]
fn the_crate_has_no_dependencies_of_any_kind() {
    let manifest = std::fs::read_to_string(crate_root().join("Cargo.toml")).unwrap();
    assert!(
        dependency_sections(&manifest).is_empty(),
        "{:?}",
        dependency_sections(&manifest)
    );
    assert!(
        !dependency_sections("[package]\n[dependencies]\nx = \"1\"\n").is_empty(),
        "positive control"
    );
    assert!(
        !dependency_sections("[target.'cfg(unix)'.dependencies]\nx = \"1\"\n").is_empty(),
        "positive control"
    );

    let lock = std::fs::read_to_string(crate_root().join("Cargo.lock")).unwrap();
    let packages = lock.matches("[[package]]").count();
    assert_eq!(packages, 1, "Cargo.lock lists {packages} packages");
    assert!(lock.contains("name = \"nokitty-recovery-model\""));
    assert!(
        !lock.contains("source ="),
        "a locked package comes from a registry or git source"
    );
}

#[test]
fn the_crate_is_a_standalone_workspace_and_not_a_product_member() {
    let manifest = std::fs::read_to_string(crate_root().join("Cargo.toml")).unwrap();
    assert!(
        manifest.lines().any(|l| l.trim() == "[workspace]"),
        "research charter RC-3: a research crate is its own workspace root"
    );
    assert!(manifest.contains("publish = false"));
    // When the crate sits inside the full repository, the product workspace must not list it.
    let product = crate_root().join("../../Cargo.toml");
    if Path::new(&product).exists() {
        let root = std::fs::read_to_string(&product).unwrap();
        assert!(
            !root.contains("recovery-model") && !root.contains("\"research"),
            "the product workspace references the research crate"
        );
    }
}
