# Getting Started

This guide lets a contributor clone NoKitty, build the CLI, and run its checks. It requires no
paid subscription, AI account, cloud account, API key, Grey Hat Cartel account, or proprietary
compiler. Ordinary dependency downloads are required only if the workspace has dependencies; at
M0 it has none.

## 1. Supported platform

| Platform | Status at M0 |
|---|---|
| Linux x86_64 (Ubuntu 24.04 is the CI runner) | Supported; verified by CI |
| macOS, Windows | Not yet verified. Not in the CI matrix. Declared as a future target. |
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

No system libraries are required for the current workspace.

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
| `--help`, `-h`, no arguments, `--version`, `-V` | 0 |
| Unrecognized argument | 2 |

## 6. Test

```bash
cargo test --workspace --locked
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
- The workspace has no lint exceptions at M0. Adding one requires a comment in `Cargo.toml` stating
  the reason and the scope.
- Lint compliance is a code-quality control. It does not establish cryptographic security.

## Expected limitations of this environment

- The first build downloads the Rust standard components for the pinned toolchain.
- `cargo deny` requires network access to fetch the RustSec advisory database.
- The verification script does not run GitHub Actions. CI results are recorded in `ACCEPTANCE.md` only
  after an actual run.
