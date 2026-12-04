//! NK-INV-019 / NK-CRYPTO-016 / NK-CRYPTO-021 (`RANDOMNESS.md` section 5): the provider's fixed-randomness
//! hooks (`kat-internal`) are never in the feature set a release build of the CLI resolves. Checked with
//! `cargo tree` over the release edge kinds (normal and build, no dev-dependencies). A positive control
//! shows the same query does see the feature where a test build enables it, so the check is not vacuous.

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

#[test]
fn the_release_cli_does_not_resolve_kat_internal() {
    let release = features("nokitty-cli", "normal,build,features");
    assert!(
        release.contains("nokitty-openssl"),
        "the CLI's release graph must contain the provider:\n{release}"
    );
    assert!(
        !release.contains("kat-internal"),
        "kat-internal resolved in the release CLI:\n{release}"
    );
}

#[test]
fn the_check_sees_kat_internal_where_a_test_build_enables_it() {
    let test_build = features("nokitty", "normal,build,dev,features");
    assert!(
        test_build.contains("nokitty-openssl feature \"kat-internal\""),
        "positive control failed:\n{test_build}"
    );
}
