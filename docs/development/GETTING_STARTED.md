# Getting Started

This guide lets a contributor clone NoKitty, build the CLI, and run its checks. It requires no
paid subscription, AI account, cloud account, API key, Grey Hat Cartel account, or proprietary
compiler. The first build downloads a small number of crates from crates.io (`openssl-sys`,
`zeroize` and their build dependencies; the full list is in `Cargo.lock`).

## Quickstart (Linux x86-64)

The shortest path from an empty directory to a working, installed CLI. Sections 1 to 11 explain each
step. The record of the run that these commands were taken from, with its commit, tool versions and
results, is in [ACCEPTANCE.md](../../ACCEPTANCE.md), "Clean-clone quickstart record (2026-12-10)".

Prerequisites: `git`, `curl`, `gpg`, `perl`, `make`, a C compiler, `pkg-config` and `rustup`.
Nothing is installed system-wide, and the system OpenSSL is not replaced.

```bash
# --branch main: until the owner changes the GitHub default branch (PROJECT_STATUS.md, B-1), a plain
# clone checks out an older branch that lacks `nokitty assess` and this quickstart.
git clone --branch main https://github.com/Darth-Necro/NoKitty.git
cd NoKitty

# 1. A supported OpenSSL in a private prefix (about ten minutes on four cores).
bash scripts/ci-build-openssl.sh 3.5.10 \
  809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03 "$HOME/.local/openssl-3.5"
export OPENSSL_DIR="$HOME/.local/openssl-3.5" LD_LIBRARY_PATH="$HOME/.local/openssl-3.5/lib"

# 2. Build, then ask the CLI what it is.
cargo build --workspace --locked
./target/debug/nokitty --help
./target/debug/nokitty --version       # nokitty 0.1.0

# 3. Provider discovery: prints "provider openssl: OpenSSL 3.5.10, class Operational, ..." and exits 0.
./target/debug/nokitty providers

# 4. Read-only health check of two repository fixtures (needs no provider).
./target/debug/nokitty assess cert --now 1796860800 \
  crates/nokitty-assess/tests/fixtures/rsa2048-sha256.cert.pem    # exit 0: no weakness finding
./target/debug/nokitty assess cert --now 1796860800 \
  crates/nokitty-assess/tests/fixtures/rsa1024-sha256.cert.pem    # exit 20: NKA-KEY-001, RSA 1024

# 5. Clean-install verification: installs into a temporary root and runs the installed binary
#    from outside the source tree through sign, verify and KEM workflows.
bash scripts/verify-install.sh         # ends with "verify-install.sh: all steps passed"

# 6. Optional: install for your own account and call it the way a user would.
cargo install --path crates/nokitty-cli --locked --root "$HOME/.local"
"$HOME/.local/bin/nokitty" providers
```

Platform assumptions, as tested:

- The OpenSSL prefix has the layout that `scripts/ci-build-openssl.sh` produces: headers in
  `<prefix>/include`, shared libraries in `<prefix>/lib` (the script passes `--libdir=lib`; a prefix
  that uses `lib64` does not match what `scripts/verify-install.sh` and
  `scripts/ci-provider-openssl.sh` put on `LD_LIBRARY_PATH`), and the `openssl` program in
  `<prefix>/bin`.
- The binary is linked dynamically and carries no run path. `LD_LIBRARY_PATH` must name
  `<prefix>/lib` every time it runs, the installed binary included. Without it the loader picks the
  system `libcrypto.so.3`; where that is OpenSSL 3.0.x, every cryptographic command stops with
  `error: cryptographic provider version not accepted` and exit status 9.
- `nokitty assess`, `--help` and `--version` do not use the provider and work in either case.
- `scripts/ci-build-openssl.sh` downloads from `github.com` (the OpenSSL release) and
  `keyserver.ubuntu.com` (the release key), and Cargo downloads from crates.io.

Not verified by that run: OpenSSL 4.0 and 4.1 locally (4.1.1 is exercised only by CI), macOS, Linux
AArch64 and Windows, and a prefix supplied by a distribution package.

## 1. Supported platform

| Platform | Status |
|---|---|
| Linux x86_64 (Ubuntu 24.04 is the CI runner) | Supported; verified by CI |
| macOS (arm64) | Built and tested in a non-blocking CI job against OpenSSL 3.5.10 built from the pinned source tarball (not Homebrew's `openssl@3`). Not a support claim until that job is blocking. |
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
git clone --branch main https://github.com/Darth-Necro/NoKitty.git
cd NoKitty
```

`--branch main` is needed while the GitHub default branch is not `main` (`PROJECT_STATUS.md`, B-1).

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

`nokitty assess` reports its result with its own exit statuses, which are not in the table above
because they are not error kinds: 0 (inspection complete, no confirmed or potential weakness at medium
severity or above), 20 (at least one such weakness), 21 (none, but at least one file was not completely
inspected) and 2 (usage error). Syntax, scope and worked examples are in
[ASSESSMENT.md](ASSESSMENT.md) §10; the statuses are tested in
`crates/nokitty-cli/tests/assess_cli.rs`.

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
