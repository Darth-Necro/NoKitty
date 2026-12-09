//! The assertions of H-6 (`OPUS_TO_HAIKU_CONTRACT.md`) for NK-INV-019 / NK-CRYPTO-016 / NK-CRYPTO-021
//! (`RANDOMNESS.md` section 5) and NK-INV-004:
//! - the feature set a release build of the CLI resolves contains none of `research`, `research-oqs`,
//!   `kat-internal` or `diagnostics`. Checked with `cargo tree` over the release edge kinds (normal and
//!   build, no dev-dependencies). A positive control shows that the same query sees `kat-internal` where a
//!   test build enables it, so the check is not vacuous;
//! - the CLI binary has no dynamic dependency on liboqs (`ldd`). Linkage does not depend on the profile,
//!   so the binary Cargo built for these tests stands in for the release binary.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::Command;

fn features(package: &str, edges: &str) -> String {
    let out = Command::new(env!("CARGO"))
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .args([
            "tree",
            "--locked",
            "--offline",
            "-p",
            package,
            "-e",
            edges,
            "--prefix",
            "none",
        ])
        .output()
        .expect("run cargo tree");
    assert!(
        out.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// The features H-6 forbids in a release build.
const FORBIDDEN: [&str; 4] = ["research", "research-oqs", "kat-internal", "diagnostics"];

/// Every `feature "<name>"` that `cargo tree -e features` lists.
fn feature_names(tree: &str) -> Vec<&str> {
    tree.match_indices("feature \"")
        .map(|(i, m)| {
            let rest = &tree[i + m.len()..];
            &rest[..rest.find('"').expect("closing quote")]
        })
        .collect()
}

#[test]
fn the_release_cli_does_not_resolve_kat_internal() {
    let release = features("nokitty-cli", "normal,build,features");
    assert!(
        release.contains("nokitty-openssl"),
        "the CLI's release graph must contain the provider:\n{release}"
    );
    let names = feature_names(&release);
    assert!(
        names.contains(&"openssl"),
        "parser sees features: {names:?}"
    );
    let bad: Vec<_> = names.iter().filter(|n| FORBIDDEN.contains(n)).collect();
    assert!(
        bad.is_empty(),
        "forbidden features resolved in the release CLI: {bad:?}\n{release}"
    );
    assert!(
        !release.contains("kat-internal"),
        "kat-internal resolved in the release CLI:\n{release}"
    );
    assert!(
        !release.contains("nokitty-oqs"),
        "the research provider is in the release CLI graph:\n{release}"
    );
}

/// The dynamic-library listing tool and the system C library it must report: `ldd` on Linux,
/// `otool -L` on macOS (which has no `ldd`).
#[cfg(target_os = "macos")]
const LINKAGE: (&str, &[&str], &str) = ("otool", &["-L"], "libSystem");
#[cfg(not(target_os = "macos"))]
const LINKAGE: (&str, &[&str], &str) = ("ldd", &[], "libc.so");

#[test]
fn the_cli_binary_does_not_link_liboqs() {
    let (tool, args, libc) = LINKAGE;
    let out = Command::new(tool)
        .args(args)
        .arg(env!("CARGO_BIN_EXE_nokitty"))
        .output()
        .unwrap_or_else(|e| panic!("run {tool}: {e}"));
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "{tool} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains(libc), "{tool} output not understood:\n{text}");
    assert!(!text.contains("liboqs"), "the CLI links liboqs:\n{text}");
}

#[test]
fn the_check_sees_kat_internal_where_a_test_build_enables_it() {
    let test_build = features("nokitty", "normal,build,dev,features");
    assert!(
        test_build.contains("nokitty-openssl feature \"kat-internal\""),
        "positive control failed:\n{test_build}"
    );
    assert!(feature_names(&test_build).contains(&"kat-internal"));
}
