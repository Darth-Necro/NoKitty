//! Static part of the digital-sovereignty verification: `NK-ARCH-010` ("no mandatory external service; no
//! network access by any v0.1 crate"), hardening item H-5(a) ("no network crates"), and the requirements
//! `NK-LONG-010`, `NK-LONG-011` and `NK-LONG-022` of `docs/roadmap/NK-LONG_TRACEABILITY.md`.
//!
//! What these tests establish, and what they do not, is stated in `docs/security/DIGITAL_SOVEREIGNTY.md`.
//! In short: they bound the code that can run (the resolved dependency universe, the product sources, the
//! native API surface the provider binds, and the dynamic imports and libraries of the built CLI binary).
//! They do not observe a running process; `scripts/verify-offline.sh` does that.
//!
//! Every scanner has a positive control (`the_*_detects_*` tests): a check that cannot fail proves nothing.

#![allow(
    clippy::print_stdout,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------------

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// Package name to the names of the packages it depends on, from a `Cargo.lock` text. A package locked at
/// two versions contributes the union of both dependency lists.
fn parse_lock(text: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for block in text.split("[[package]]").skip(1) {
        let mut name = None;
        let mut deps = BTreeSet::new();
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
                deps.insert(d.split(' ').next().unwrap().to_owned());
            }
        }
        out.entry(name.expect("package without a name"))
            .or_default()
            .extend(deps);
    }
    out
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Every `Cargo.lock` below `base`, as `/`-separated paths relative to it, sorted. `.git` and Cargo build
/// directories are not entered; a build directory is recognised by the `CACHEDIR.TAG` file Cargo writes into
/// it, not by its name, so a lock file cannot hide in a directory merely because it is called `target`.
/// Symbolic links are not followed.
fn locks_under(base: &Path) -> Vec<String> {
    fn walk(dir: &Path, base: &Path, out: &mut Vec<String>) {
        if dir.file_name().is_some_and(|n| n == ".git") || dir.join("CACHEDIR.TAG").is_file() {
            return;
        }
        for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
            let path = entry.unwrap().path();
            let kind = std::fs::symlink_metadata(&path).unwrap().file_type();
            if kind.is_dir() {
                walk(&path, base, out);
            } else if kind.is_file() && path.file_name().is_some_and(|n| n == "Cargo.lock") {
                let rel = path.strip_prefix(base).unwrap();
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    let mut out = Vec::new();
    walk(base, base, &mut out);
    out.sort();
    out
}

// ---------------------------------------------------------------------------------------------------
// 1. The dependency universe
// ---------------------------------------------------------------------------------------------------

/// Every package the workspace lock resolves, reviewed for network, telemetry and service capability.
/// The rationale for each entry is the table in `docs/security/DIGITAL_SOVEREIGNTY.md` section 4.
/// A change to this list is a change to the network surface of the project and needs that review.
const REVIEWED_UNIVERSE: [&str; 14] = [
    "cc",
    "find-msvc-tools",
    "libc",
    "nokitty",
    "nokitty-assess",
    "nokitty-cli",
    "nokitty-core",
    "nokitty-openssl",
    "nokitty-oqs",
    "openssl-sys",
    "pkg-config",
    "shlex",
    "vcpkg",
    "zeroize",
];

/// Crate names that implement or imply network I/O, a remote service, telemetry, host fingerprinting or a
/// commercial AI provider client. Matching is by exact name or by prefix. The list is a diagnostic aid; the
/// exact-universe test is the control.
const NETWORK_EXACT: &[&str] = &[
    "reqwest",
    "ureq",
    "curl",
    "curl-sys",
    "isahc",
    "surf",
    "attohttpc",
    "minreq",
    "hyper",
    "h2",
    "h3",
    "http",
    "http-body",
    "httparse",
    "mio",
    "socket2",
    "tokio",
    "async-std",
    "async-io",
    "smol",
    "polling",
    "native-tls",
    "openssl-probe",
    "rustls",
    "webpki",
    "webpki-roots",
    "tungstenite",
    "tonic",
    "quinn",
    "s2n-tls",
    "boring",
    "c-ares",
    "dns-lookup",
    "libp2p",
    "zmq",
    "nng",
    "ssh2",
    "russh",
    "lettre",
    "git2",
];
const NETWORK_PREFIX: &[&str] = &[
    "hyper-",
    "tokio-",
    "rustls-",
    "trust-dns",
    "hickory-",
    "tungstenite",
    "aws-",
    "azure_",
    "azure-",
    "google-cloud",
    "firebase",
    "reqwest-",
    "curl-",
];
const TELEMETRY_EXACT: &[&str] = &[
    "sentry",
    "opentelemetry",
    "posthog-rs",
    "mixpanel",
    "segment",
    "amplitude",
    "rudderstack",
    "statsd",
    "cadence",
    "prometheus",
    "newrelic",
    "bugsnag",
    "rollbar",
    "honeycomb",
    "human-panic",
    "machine-uid",
    "mac_address",
];
const TELEMETRY_PREFIX: &[&str] = &[
    "sentry-",
    "opentelemetry-",
    "tracing-opentelemetry",
    "metrics-exporter-",
    "datadog-",
];
const AI_SERVICE_EXACT: &[&str] = &[
    "anthropic",
    "anthropic-sdk",
    "async-openai",
    "openai",
    "openai-api-rs",
    "ollama-rs",
    "llm",
    "rig-core",
    "genai",
];

/// The category of service capability a crate name implies, if any.
fn service_crate(name: &str) -> Option<&'static str> {
    let by = |exact: &[&str], prefix: &[&str]| {
        exact.contains(&name) || prefix.iter().any(|p| name.starts_with(p))
    };
    if by(NETWORK_EXACT, NETWORK_PREFIX) {
        Some("network")
    } else if by(TELEMETRY_EXACT, TELEMETRY_PREFIX) {
        Some("telemetry")
    } else if AI_SERVICE_EXACT.contains(&name) {
        Some("commercial AI service client")
    } else {
        None
    }
}

#[test]
fn the_resolved_dependency_universe_is_exactly_the_reviewed_set() {
    let lock = parse_lock(&read("Cargo.lock"));
    let got: BTreeSet<&str> = lock.keys().map(String::as_str).collect();
    let want: BTreeSet<&str> = REVIEWED_UNIVERSE.into_iter().collect();
    let added: Vec<_> = got.difference(&want).collect();
    let removed: Vec<_> = want.difference(&got).collect();
    assert!(
        added.is_empty() && removed.is_empty(),
        "Cargo.lock no longer matches the reviewed dependency universe.\n  added: {added:?}\n  removed: \
         {removed:?}\nReview each added package for network, telemetry and service capability \
         (docs/security/DIGITAL_SOVEREIGNTY.md section 4), then update REVIEWED_UNIVERSE."
    );
}

/// Lock files the project is known to carry. The scan below does not use this list to decide what to read
/// (the first version did, and silently skipped `research/recovery-model/Cargo.lock` when that crate was
/// added: a locked `reqwest` there passed every test); it uses it to prove the directory walk is not vacuous.
const KNOWN_LOCK_FILES: [&str; 5] = [
    "Cargo.lock",
    "crates/nokitty-oqs/Cargo.lock",
    "reference-models/nokitty-refmodel/Cargo.lock",
    "research/provider-probes/Cargo.lock",
    "research/recovery-model/Cargo.lock",
];

#[test]
fn no_network_telemetry_or_ai_service_crate_is_locked_anywhere_in_the_repository() {
    let locks = locks_under(&root());
    for rel in &locks {
        let lock = parse_lock(&read(rel));
        assert!(!lock.is_empty(), "{rel}: no packages parsed");
        let bad: Vec<_> = lock
            .keys()
            .filter_map(|n| service_crate(n).map(|why| format!("{n} ({why})")))
            .collect();
        assert!(bad.is_empty(), "{rel}: service-capable crates: {bad:?}");
    }
}

#[test]
fn the_lock_file_walk_finds_every_known_lock_and_enters_no_build_directory() {
    let locks = locks_under(&root());
    for want in KNOWN_LOCK_FILES {
        assert!(
            locks.iter().any(|l| l == want),
            "{want} was not found by the walk; found {locks:?}"
        );
    }
    // Build output is never part of the reviewed tree, whatever it contains.
    assert!(
        !locks
            .iter()
            .any(|l| l.split('/').any(|part| part == "target")),
        "a lock file inside a build directory was reported: {locks:?}"
    );

    // Positive control on a synthetic tree: a lock file hidden in a directory merely named `target` is
    // found; one inside a real Cargo build directory (it carries `CACHEDIR.TAG`) and one inside `.git` are
    // not; a symbolic link to a directory is not followed.
    let tree = std::env::temp_dir().join(format!("nokitty-lock-walk-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tree);
    for dir in ["a", "b/target", "c/target", "d/.git", "e", "f"] {
        std::fs::create_dir_all(tree.join(dir)).unwrap();
    }
    for file in [
        "a/Cargo.lock",
        "b/target/Cargo.lock",
        "c/target/Cargo.lock",
        "c/target/CACHEDIR.TAG",
        "d/.git/Cargo.lock",
        "e/Cargo.lock",
        "f/other.txt",
    ] {
        std::fs::write(tree.join(file), b"x").unwrap();
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(tree.join("a"), tree.join("f/link")).unwrap();
    let got = locks_under(&tree);
    std::fs::remove_dir_all(&tree).unwrap();
    assert_eq!(
        got,
        ["a/Cargo.lock", "b/target/Cargo.lock", "e/Cargo.lock"],
        "the walk must find locks in ordinary and merely-named-target directories only"
    );
}

#[test]
fn the_service_crate_predicate_detects_what_it_is_meant_to_detect() {
    for n in [
        "reqwest",
        "hyper-util",
        "tokio-rustls",
        "sentry-core",
        "opentelemetry-otlp",
        "async-openai",
        "anthropic",
        "hickory-resolver",
        "aws-sdk-s3",
        "openssl-probe",
    ] {
        assert!(service_crate(n).is_some(), "{n} must be detected");
    }
    for n in [
        "zeroize",
        "libc",
        "openssl",
        "openssl-sys",
        "nokitty-core",
        "cc",
        "pkg-config",
        "shlex",
        "vcpkg",
        "find-msvc-tools",
    ] {
        assert!(service_crate(n).is_none(), "{n} must not be flagged");
    }
}

// ---------------------------------------------------------------------------------------------------
// 2. Product sources
// ---------------------------------------------------------------------------------------------------

/// Tokens whose presence in executable product code means network access, name resolution, or the launch of
/// another program (which could itself reach the network).
const FORBIDDEN_SOURCE: &[(&str, &str)] = &[
    ("std::net", "standard-library sockets"),
    ("TcpStream", "TCP client socket"),
    ("TcpListener", "TCP server socket"),
    ("UdpSocket", "UDP socket"),
    ("ToSocketAddrs", "name resolution"),
    ("getaddrinfo", "name resolution"),
    ("gethostbyname", "name resolution"),
    ("libc::socket", "raw socket"),
    ("libc::connect", "raw connect"),
    ("Command::new", "launches another program"),
    ("BIO_new_connect", "OpenSSL network BIO"),
    ("BIO_new_accept", "OpenSSL network BIO"),
    ("BIO_s_connect", "OpenSSL network BIO"),
    ("OSSL_HTTP_", "OpenSSL HTTP client"),
    ("OCSP_sendreq", "OCSP over the network"),
    ("SSL_connect", "TLS client"),
    ("SSL_accept", "TLS server"),
];

/// The part of a line outside a trailing `//` comment (a `//` inside a string literal does not count).
fn code_part(line: &str) -> &str {
    let t = line.trim_start();
    if t.starts_with("//") || t.starts_with('*') || t.starts_with("/*") {
        return "";
    }
    let bytes = line.as_bytes();
    let mut quotes = 0usize;
    let mut i = 0;
    while i + 1 < bytes.len() {
        match bytes[i] {
            b'\\' => i += 1,
            b'"' => quotes += 1,
            b'/' if bytes[i + 1] == b'/' && quotes.is_multiple_of(2) => return &line[..i],
            _ => {}
        }
        i += 1;
    }
    line
}

/// Line numbers (1-based) and tokens of forbidden constructs in a source text.
fn scan_source(text: &str) -> Vec<(usize, &'static str)> {
    let mut hits = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let code = code_part(line);
        for (token, _) in FORBIDDEN_SOURCE {
            if code.contains(token) {
                hits.push((n + 1, *token));
            }
        }
    }
    hits
}

/// The `src` directory of every workspace member, read from the root manifest. A crate added to the workspace
/// is scanned without anyone remembering to list it here: the first version of these tests named four crates
/// by hand and silently skipped `nokitty-assess` when it was merged (`every_reviewed_workspace_crate_is_source_scanned`
/// is the control for that).
fn product_source_dirs() -> Vec<PathBuf> {
    let manifest = read("Cargo.toml");
    let start = manifest
        .find("members = [")
        .expect("workspace members list")
        + "members = [".len();
    let end = start
        + manifest[start..]
            .find(']')
            .expect("end of the workspace members list");
    manifest[start..end]
        .lines()
        .map(|l| l.trim().trim_end_matches(',').trim_matches('"'))
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|member| root().join(member).join("src"))
        .collect()
}

#[test]
fn every_reviewed_workspace_crate_is_source_scanned() {
    let dirs = product_source_dirs();
    for name in REVIEWED_UNIVERSE {
        // `nokitty-oqs` is the research provider: outside the workspace, with its own lock, and reachable only
        // through the non-default `research-oqs` feature (NK-INV-004, H-5, H-6).
        if name.starts_with("nokitty") && name != "nokitty-oqs" {
            let want = root().join("crates").join(name).join("src");
            assert!(
                dirs.contains(&want),
                "{name} is in the reviewed universe but its sources are not scanned"
            );
        }
    }
    for dir in &dirs {
        assert!(
            dir.is_dir(),
            "{} is a workspace member without a src directory",
            dir.display()
        );
    }
    assert!(
        dirs.len() >= 5,
        "only {} workspace members found",
        dirs.len()
    );
}

#[test]
fn product_sources_contain_no_network_process_or_resolver_api() {
    let mut files = Vec::new();
    for dir in product_source_dirs() {
        rust_files(&dir, &mut files);
    }
    // Non-vacuity: the walk reached the code that matters.
    assert!(files.len() >= 20, "only {} source files found", files.len());
    assert!(
        files.iter().any(|f| f.ends_with("ffi/mod.rs")),
        "the owned FFI module was not scanned"
    );
    let mut report = Vec::new();
    for f in &files {
        let text = std::fs::read_to_string(f).unwrap();
        for (line, token) in scan_source(&text) {
            report.push(format!("{}:{line}: {token}", f.display()));
        }
    }
    assert!(
        report.is_empty(),
        "network, resolver or process-launch constructs in product sources:\n{}",
        report.join("\n")
    );
}

#[test]
fn the_source_scanner_detects_what_it_is_meant_to_detect() {
    let bad = "fn f() { let _ = std::net::TcpStream::connect(\"example.org:443\"); }";
    let hits = scan_source(bad);
    assert!(hits.iter().any(|(_, t)| *t == "std::net"), "{hits:?}");
    assert!(hits.iter().any(|(_, t)| *t == "TcpStream"), "{hits:?}");
    assert!(
        !scan_source("let c = std::process::Command::new(\"curl\");").is_empty(),
        "program launch must be detected"
    );
    // Comments and doc comments are not code.
    assert!(scan_source("// std::net is not used here").is_empty());
    assert!(scan_source("/// Never opens a `TcpStream`.").is_empty());
    assert!(scan_source("let x = 1; // TcpStream").is_empty());
    // A `//` inside a string literal does not hide what follows it.
    assert!(!scan_source("let u = \"http://x\"; let s = std::net::TcpStream::x();").is_empty());
}

/// Constructs that can modify the filesystem, change a file's attributes or launch a program.
/// `nokitty-assess` is documented as read-only (`docs/development/ASSESSMENT.md` section 2), so none may appear
/// in its sources. The check is textual: it does not see an aliased import (`use std::fs::write as w`). The
/// runtime check (`scripts/verify-offline.sh`, phase 2) observes the system calls actually made and does not
/// depend on how a call is spelled; each layer covers the other's blind spot.
const WRITE_CAPABLE_SOURCE: &[&str] = &[
    "OpenOptions",
    "File::create",
    "File::options",
    "fs::write",
    "fs::remove_file",
    "fs::remove_dir",
    "fs::create_dir",
    "fs::rename",
    "fs::copy",
    "fs::hard_link",
    "fs::soft_link",
    "set_permissions(",
    ".set_len(",
    ".set_modified(",
    "Command::new",
    "std::process",
];

fn write_capable_hits(text: &str) -> Vec<(usize, &'static str)> {
    let mut hits = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let code = code_part(line);
        for token in WRITE_CAPABLE_SOURCE {
            if code.contains(token) {
                hits.push((n + 1, *token));
            }
        }
    }
    hits
}

#[test]
fn the_assessment_crate_contains_no_write_capable_filesystem_or_process_api() {
    let mut files = Vec::new();
    rust_files(&root().join("crates/nokitty-assess/src"), &mut files);
    let all: String = files
        .iter()
        .map(|f| std::fs::read_to_string(f).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    // Non-vacuity: the walk reached the code that opens files and reads their metadata.
    assert!(files.len() >= 8, "only {} source files found", files.len());
    for needed in ["symlink_metadata", "File::open", "MetadataExt"] {
        assert!(all.contains(needed), "the scan did not reach {needed}");
    }
    let mut report = Vec::new();
    for f in &files {
        for (line, token) in write_capable_hits(&std::fs::read_to_string(f).unwrap()) {
            report.push(format!("{}:{line}: {token}", f.display()));
        }
    }
    assert!(
        report.is_empty(),
        "write-capable or process-launching constructs in the read-only assessment crate:\n{}",
        report.join("\n")
    );
}

#[test]
fn the_write_capable_scanner_detects_what_it_is_meant_to_detect() {
    for bad in [
        "let f = std::fs::File::create(p);",
        "std::fs::write(p, b\"x\");",
        "OpenOptions::new().write(true).open(p)",
        "std::fs::remove_file(p)",
        "std::fs::rename(a, b)",
        "std::fs::set_permissions(p, m)",
        "f.set_len(0)",
        "std::process::exit(1)",
    ] {
        assert!(
            !write_capable_hits(bad).is_empty(),
            "{bad} must be detected"
        );
    }
    for ok in [
        "let m = std::fs::symlink_metadata(p);",
        "let f = std::fs::File::open(p);",
        "let m = std::fs::metadata(d);",
        "// File::create is not used here",
        "let mode = meta.permissions().mode();",
    ] {
        assert!(
            write_capable_hits(ok).is_empty(),
            "{ok} must not be flagged"
        );
    }
}

/// Violations of "`unsafe` code exists only in the owned FFI module" in one source text: the `unsafe`
/// keyword in code, or an `unsafe_code` lint level that grants permission instead of restricting it. The scan
/// is textual and deliberately conservative: a string literal containing the word would be reported too.
fn unsafe_violations(text: &str) -> Vec<(usize, &'static str)> {
    let mut hits = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let code = code_part(line);
        if code
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|t| t == "unsafe")
        {
            hits.push((n + 1, "the unsafe keyword"));
        }
        for (i, _) in code.match_indices("unsafe_code") {
            let before = &code[..i];
            if !(before.ends_with("forbid(") || before.ends_with("deny(")) {
                hits.push((
                    n + 1,
                    "an unsafe_code lint level that is not forbid or deny",
                ));
            }
        }
    }
    hits
}

#[test]
fn unsafe_code_is_confined_to_the_owned_ffi_module() {
    let mut files = Vec::new();
    for dir in product_source_dirs() {
        rust_files(&dir, &mut files);
    }
    let in_ffi = |f: &Path| f.to_string_lossy().contains("nokitty-openssl/src/ffi/");
    let ffi: Vec<_> = files.iter().filter(|f| in_ffi(f)).collect();
    let rest: Vec<_> = files.iter().filter(|f| !in_ffi(f)).collect();
    // Non-vacuity: the exempt module really contains unsafe code (so the scanner works on real input and the
    // exemption is what the rest of the test depends on), and a substantial body of code is checked.
    assert!(!ffi.is_empty(), "the owned FFI module was not found");
    let ffi_hits: usize = ffi
        .iter()
        .map(|f| unsafe_violations(&std::fs::read_to_string(f).unwrap()).len())
        .sum();
    assert!(
        ffi_hits >= 20,
        "the scanner found only {ffi_hits} unsafe uses in the FFI module"
    );
    assert!(
        rest.len() >= 15,
        "only {} non-FFI source files found",
        rest.len()
    );
    let mut report = Vec::new();
    for f in rest {
        for (line, what) in unsafe_violations(&std::fs::read_to_string(f).unwrap()) {
            report.push(format!("{}:{line}: {what}", f.display()));
        }
    }
    assert!(
        report.is_empty(),
        "unsafe code or an unsafe_code allowance outside crates/nokitty-openssl/src/ffi/:\n{}",
        report.join("\n")
    );
}

#[test]
fn the_unsafe_scanner_detects_what_it_is_meant_to_detect() {
    for bad in [
        "unsafe { f() }",
        "pub unsafe fn f() {}",
        "unsafe impl Send for X {}",
        "unsafe extern \"C\" { fn syscall(n: i64, ...) -> i64; }",
        "#![allow(unsafe_code)]",
        "#[expect(unsafe_code)]",
        "#![warn(unsafe_code)]",
    ] {
        assert!(!unsafe_violations(bad).is_empty(), "{bad} must be detected");
    }
    for ok in [
        "#![forbid(unsafe_code)]",
        "#![deny(unsafe_code)]",
        "/// `unsafe` is confined to the ffi module",
        "// unsafe is not used here",
        "let unsafe_count = 1;",
        "fn safe() {}",
    ] {
        assert!(unsafe_violations(ok).is_empty(), "{ok} must not be flagged");
    }
}

// ---------------------------------------------------------------------------------------------------
// 3. The native API surface the provider binds
// ---------------------------------------------------------------------------------------------------

/// Families of OpenSSL entry points the provider crate may bind. All are algorithm and context APIs; none
/// performs I/O. A symbol outside these families is a new native capability and needs review (a BIO,
/// SSL, X509, OCSP or HTTP symbol would be a network capability).
const ALLOWED_NATIVE_PREFIXES: [&str; 7] = [
    "EVP_",
    "OSSL_PARAM",
    "OSSL_LIB_CTX",
    "OSSL_PROVIDER",
    "OPENSSL_version_",
    "RAND_bytes_ex",
    "ERR_clear_error",
];

/// Names bound through `sys::NAME` paths and through `unsafe extern "C"` blocks.
fn native_symbols(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let ident = |s: &str| -> String {
        s.chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect()
    };
    for (i, _) in text.match_indices("sys::") {
        let name = ident(&text[i + 5..]);
        if !name.is_empty() {
            out.insert(name);
        }
    }
    let mut rest = text;
    while let Some(start) = rest.find("extern \"C\" {") {
        let body = &rest[start..];
        let end = body.find("\n}").unwrap_or(body.len());
        for (i, _) in body[..end].match_indices("fn ") {
            let name = ident(&body[i + 3..]);
            if !name.is_empty() {
                out.insert(name);
            }
        }
        rest = &body[end..];
    }
    out
}

fn native_symbol_allowed(name: &str) -> bool {
    ALLOWED_NATIVE_PREFIXES.iter().any(|p| name.starts_with(p))
}

#[test]
fn the_provider_ffi_surface_stays_inside_the_reviewed_openssl_families() {
    let mut files = Vec::new();
    rust_files(&root().join("crates/nokitty-openssl/src"), &mut files);
    let mut symbols = BTreeSet::new();
    for f in &files {
        symbols.extend(native_symbols(&std::fs::read_to_string(f).unwrap()));
    }
    // Non-vacuity: the extractor sees both binding mechanisms.
    for expected in [
        "EVP_DigestInit_ex",
        "RAND_bytes_ex",
        "OSSL_PARAM_construct_utf8_string",
    ] {
        assert!(
            symbols.contains(expected),
            "extractor missed {expected}: {symbols:?}"
        );
    }
    // The measurement quoted in docs/security/DIGITAL_SOVEREIGNTY.md section 5; visible with `-- --nocapture`.
    let by_family: Vec<String> = ALLOWED_NATIVE_PREFIXES
        .iter()
        .map(|p| {
            let n = symbols.iter().filter(|s| s.starts_with(p)).count();
            format!("{p}={n}")
        })
        .collect();
    println!(
        "native surface: {} identifiers; {}",
        symbols.len(),
        by_family.join(" ")
    );
    let outside: Vec<_> = symbols
        .iter()
        .filter(|s| !native_symbol_allowed(s))
        .collect();
    assert!(
        outside.is_empty(),
        "native symbols outside the reviewed OpenSSL families: {outside:?}\nReview each for I/O and network \
         capability (docs/security/DIGITAL_SOVEREIGNTY.md section 5), then extend ALLOWED_NATIVE_PREFIXES."
    );
}

#[test]
fn the_ffi_extractor_detects_what_it_is_meant_to_detect() {
    let sample = "let c = sys::BIO_new_connect(h);\nunsafe extern \"C\" {\n    fn SSL_connect(s: *mut u8) -> i32;\n    \
                  fn EVP_DigestInit_ex(c: *mut u8) -> i32;\n}\nlet _ = sys::EVP_MD_fetch(a);";
    let got = native_symbols(sample);
    for s in [
        "BIO_new_connect",
        "SSL_connect",
        "EVP_DigestInit_ex",
        "EVP_MD_fetch",
    ] {
        assert!(got.contains(s), "{s} not extracted: {got:?}");
    }
    assert!(!native_symbol_allowed("BIO_new_connect"));
    assert!(!native_symbol_allowed("SSL_connect"));
    assert!(!native_symbol_allowed("OSSL_HTTP_open"));
    assert!(!native_symbol_allowed("X509_STORE_new"));
    assert!(native_symbol_allowed("EVP_DigestInit_ex"));
    assert!(native_symbol_allowed("OSSL_LIB_CTX_new"));
}

// ---------------------------------------------------------------------------------------------------
// 4. The built CLI binary (ELF inspection; Linux)
// ---------------------------------------------------------------------------------------------------

/// Dynamic imports that perform socket I/O or name resolution.
fn network_import(symbol: &str) -> bool {
    matches!(
        symbol,
        "socket"
            | "socketpair"
            | "connect"
            | "bind"
            | "listen"
            | "accept"
            | "accept4"
            | "send"
            | "sendto"
            | "sendmsg"
            | "sendmmsg"
            | "recv"
            | "recvfrom"
            | "recvmsg"
            | "recvmmsg"
            | "getsockname"
            | "getpeername"
            | "getsockopt"
            | "setsockopt"
            | "shutdown"
            | "getaddrinfo"
            | "freeaddrinfo"
            | "getnameinfo"
            | "gethostbyname"
            | "gethostbyname2"
            | "gethostbyname_r"
            | "gethostbyaddr"
            | "gethostbyaddr_r"
            | "getservbyname"
            | "getservbyport"
            | "getprotobyname"
            | "getifaddrs"
            | "if_nameindex"
            | "res_init"
            | "res_query"
            | "res_search"
    )
}

/// Shared libraries the CLI may name as `NEEDED`: the provider's libcrypto, the C runtime and the loader.
/// Notably absent: libssl, libcurl, libnss, libgnutls, libresolv and any other network or TLS library.
fn needed_library_reviewed(lib: &str) -> bool {
    lib.starts_with("libcrypto.so.")
        || lib.starts_with("ld-linux")
        || matches!(
            lib,
            "libc.so.6" | "libgcc_s.so.1" | "libm.so.6" | "libdl.so.2" | "libpthread.so.0"
        )
}

#[cfg(target_os = "linux")]
fn run_tool(tool: &str, args: &[&str]) -> String {
    let out = std::process::Command::new(tool)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{tool} is required for ELF inspection: {e}"));
    assert!(
        out.status.success(),
        "{tool} {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[cfg(target_os = "linux")]
#[test]
fn the_cli_binary_imports_no_socket_or_resolver_entry_points() {
    let bin = env!("CARGO_BIN_EXE_nokitty");
    let text = run_tool("nm", &["-D", "--undefined-only", bin]);
    let imports: BTreeSet<String> = text
        .lines()
        .filter_map(|l| l.split_whitespace().last())
        .map(|s| s.split('@').next().unwrap().to_owned())
        .collect();
    // Non-vacuity: the import table was parsed and contains both the provider API and the C runtime.
    assert!(
        imports.contains("EVP_DigestInit_ex"),
        "parser sees: {imports:?}"
    );
    assert!(imports.contains("malloc"), "parser sees: {imports:?}");
    let bad: Vec<_> = imports.iter().filter(|s| network_import(s)).collect();
    assert!(
        bad.is_empty(),
        "socket or resolver imports in the CLI binary: {bad:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn the_cli_binary_links_no_network_or_tls_library() {
    let bin = env!("CARGO_BIN_EXE_nokitty");
    let text = run_tool("readelf", &["-d", bin]);
    let needed: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("(NEEDED)"))
        .filter_map(|l| l.split('[').nth(1))
        .filter_map(|l| l.split(']').next())
        .collect();
    assert!(
        needed.iter().any(|l| l.starts_with("libcrypto.so.")),
        "parser sees: {needed:?}"
    );
    let unreviewed: Vec<_> = needed
        .iter()
        .filter(|l| !needed_library_reviewed(l))
        .collect();
    assert!(
        unreviewed.is_empty(),
        "shared libraries outside the reviewed set: {unreviewed:?} (full list: {needed:?})"
    );
    assert!(
        !needed.iter().any(|l| l.starts_with("libssl")),
        "the CLI must not link the TLS protocol library: {needed:?}"
    );
}

#[test]
fn the_binary_predicates_detect_what_they_are_meant_to_detect() {
    for s in [
        "socket",
        "connect",
        "getaddrinfo",
        "gethostbyname_r",
        "sendmsg",
        "res_query",
    ] {
        assert!(network_import(s), "{s} must be detected");
    }
    for s in [
        "malloc",
        "EVP_DigestInit_ex",
        "read",
        "write",
        "open64",
        "syscall",
        "getenv",
    ] {
        assert!(!network_import(s), "{s} must not be flagged");
    }
    for l in [
        "libcrypto.so.3",
        "libcrypto.so.4",
        "libc.so.6",
        "ld-linux-x86-64.so.2",
        "libgcc_s.so.1",
    ] {
        assert!(needed_library_reviewed(l), "{l} is reviewed");
    }
    for l in [
        "libssl.so.3",
        "libcurl.so.4",
        "libnss3.so",
        "libgnutls.so.30",
        "libresolv.so.2",
        "liboqs.so.9",
    ] {
        assert!(!needed_library_reviewed(l), "{l} must be flagged");
    }
}
