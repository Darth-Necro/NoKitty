//! `cargo test` entry point: every probe must pass; any FAIL fails the build.
//! (Probes are grouped into one test because OpenSSL/liboqs global init is shared.)
use nokitty_provider_probes::probes::{self, Category, Status};

#[test]
fn all_probes_pass() {
    let rep = probes::run_all();
    let fails: Vec<String> = rep.failures().iter().map(|o| o.to_string()).collect();
    assert!(fails.is_empty(), "probe failures:\n{}", fails.join("\n"));
    // Guard against a silently empty suite.
    assert!(
        rep.outcomes
            .iter()
            .filter(|o| o.category == Category::KnownAnswer && o.status == Status::Pass)
            .count()
            >= 40
    );
    assert!(
        rep.outcomes
            .iter()
            .filter(|o| o.category == Category::Interop && o.status == Status::Pass)
            .count()
            >= 24
    );
}

#[test]
fn secret_is_redacted() {
    let s = nokitty_provider_probes::secret::Secret::new(vec![0xAB; 32]);
    let d = format!("{s:?}");
    assert!(!d.to_lowercase().contains("ab") || d.contains("redacted"));
    assert_eq!(d, "Secret(<redacted, 32 bytes>)");
}
