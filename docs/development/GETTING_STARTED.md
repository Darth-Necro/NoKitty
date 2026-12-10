# Getting Started

This guide lets a contributor clone NoKitty, build the CLI, and run its checks. It requires no
paid subscription, AI account, cloud account, API key, Grey Hat Cartel account, or proprietary
compiler. The first build downloads a small number of crates from crates.io (`openssl-sys`,
`zeroize` and their build dependencies; the full list is in `Cargo.lock`).

## 1. Supported platform

| Platform | Status |
|---|---|
| Linux x86_64 (Ubuntu 24.04 is the CI runner) | Supported; verified by CI |
| macOS (arm64) | Built and tested in a non-blocking CI job against Homebrew OpenSSL. Not a support claim until that job is blocking. |
| Windows | Not verified. Not in the CI matrix. |
| Android, iOS | Not supported. Rust cross-compilation capability is not a support claim. |

## 2. Required tools

| Tool | Version | Notes |
|---|---|---|
| `git` | any current | Repository access |
| `rustup` | current | Installs the pinned toolchain automatically |
| Rust toolchain | **1.97.0** (pinned in `rust-toolchain.toml`) | Components `rustfmt`, `clippy` |
| `bash` | 4 or later | For `scripts/*.sh` |

Install `rustup` from <https://rustup.rs> if it is not present. Then, inside the repository,
`rustup` reads `rust-toolchain.toml` and installs the pinned version on first use.

Building needs a C toolchain and `pkg-config` for `openssl-sys`. **Running** the cryptographic
operations, and the tests marked `#[ignore]`, needs OpenSSL 3.5.x or 4.0/4.1. Many distributions
ship 3.0.x, which the provider refuses at initialization. Build a pinned, signature-verified release
into a prefix of your choice:

```bash
# version, SHA-256 of the official tarball (the same pins as .github/workflows/ci.yml), prefix
bash scripts/ci-build-openssl.sh 3.5.10 \
  809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03 "$HOME/.local/openssl-3.5"
export OPENSSL_DIR="$HOME/.local/openssl-3.5" LD_LIBRARY_PATH="$HOME/.local/openssl-3.5/lib"
```

## 3. Clone

```bash
git clone https://github.com/Darth-Necro/NoKitty.git
cd NoKitty
```

## 4. Build

```bash
cargo build --workspace --locked
```

`--locked` makes Cargo fail rather than update `Cargo.lock`. Always use it.

## 5. Run the CLI

```bash
cargo run --locked -p nokitty-cli -- --help
cargo run --locked -p nokitty-cli -- --version
```

The built binary is at `target/debug/nokitty`.

Exit statuses:

| Condition | Exit status |
|---|---|
| Success, including `--help` and `--version` | 0 |
| Usage error | 2 |
| Invalid signature | 3 |
| Authentication failure (AEAD) | 4 |
| Denied by policy (algorithm, provider, key usage, key state, budget) | 5 |
| Unsupported algorithm, operation or format version | 6 |
| Invalid key, input length or encoding | 7 |
| Resource limit exceeded | 8 |
| Provider unavailable, rejected version or provider failure | 9 |
| Invalid policy | 10 |
| Internal error | 70 |

The mapping is `ErrorKind::exit_code` in `crates/nokitty-core/src/errors.rs`, and it is tested in
`crates/nokitty-cli/tests/exit_codes.rs`. `crates/nokitty/src/tests/error_contract.rs` checks this table
and the "Exit" column of `specifications/ERROR_CONTRACT.md` against the code.

## 6. Test

```bash
cargo test --workspace --locked                          # no OpenSSL 3.5+ needed; provider tests are skipped
cargo test --workspace --locked -- --include-ignored     # everything; needs OPENSSL_DIR as in section 2
```

## 7. Format and static analysis

```bash
cargo fmt --all            # apply formatting
cargo fmt --all -- --check # verify formatting (CI)
cargo clippy --workspace --all-targets --locked -- -D warnings
```

## 8. Documentation

```bash
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
```

The output is at `target/doc/nokitty_cli/index.html`.

## 9. Documentation link and required-file check

```bash
bash scripts/check-docs.sh
```

## 10. Dependency policy and SBOM

Install the pinned tool versions once:

```bash
cargo install cargo-deny --version 0.22.3 --locked
cargo install cargo-cyclonedx --version 0.5.10 --locked
```

Run the policy check:

```bash
cargo deny --locked check advisories bans licenses sources
```

Generate the SBOM (written as `crates/nokitty-cli/nokitty-sbom.json`; move it into `sbom/`
if you want to keep it, which is git-ignored):

```bash
cargo cyclonedx --format json --spec-version 1.5 --all-features --override-filename nokitty-sbom
```

## 11. Run everything

```bash
bash scripts/verify.sh
```

This runs the steps above in order and stops at the first failure.

## Lint policy

The workspace lint policy is in the root `Cargo.toml` under `[workspace.lints]`.

- `unsafe_code = "deny"`. Any future `unsafe` requires a crate-level exception with a justification,
  an explicit `// SAFETY:` comment for each block (enforced by `undocumented_unsafe_blocks`), and
  test coverage. Each exception is reviewed under `GOVERNANCE.md`.
- Clippy `all` and `pedantic` are enabled. `unwrap_used`, `expect_used`, `panic`, `todo`,
  `unimplemented`, `dbg_macro`, `print_stdout`, and `print_stderr` are warnings, and CI denies
  warnings. Tests use `Result`-returning functions rather than `expect`.
- Lint exceptions are scoped and commented at the point of use: `#![allow(unsafe_code)]` only in
  `crates/nokitty-openssl/src/ffi/mod.rs` (and the research `nokitty-oqs` FFI module), and
  `missing_errors_doc`/`must_use_candidate` in the facade crate root.
- Lint compliance is a code-quality control. It does not establish cryptographic security.

## Expected limitations of this environment

- The first build downloads the Rust standard components for the pinned toolchain.
- `cargo deny` requires network access to fetch the RustSec advisory database.
- The verification script does not run GitHub Actions. CI results are recorded in `ACCEPTANCE.md` only
  after an actual run.
