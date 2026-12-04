# Testing

Status: M0. This document separates what is executable now from what is a future requirement.

## 1. Executable now

| Category | What it verifies | Location | Command |
|---|---|---|---|
| Unit: argument handling | `run()` returns the correct text and exit status for each argument form; unknown arguments are rejected; control characters are escaped | `crates/nokitty-cli/src/lib.rs` (`mod tests`) | `cargo test --workspace --locked` |
| Unit: identity and maturity text | The help text declares project name, tagline, organization, maturity, and the absence of cryptographic operations | same | same |
| Integration: compiled binary | The `nokitty` binary exits 0 for `--help`, `-h`, `--version`, `-V`, and no arguments; exits 2 for unknown and positional arguments; prints the expected version string | `crates/nokitty-cli/tests/cli.rs` | same |
| Static analysis | Clippy with warnings denied across all targets | workspace | `cargo clippy --workspace --all-targets --locked -- -D warnings` |
| Formatting | `rustfmt` check | workspace | `cargo fmt --all -- --check` |
| Documentation | Rustdoc builds with warnings denied | workspace | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` |
| Documentation integrity | Required files exist; relative Markdown links resolve | `scripts/check-docs.sh` | `bash scripts/check-docs.sh` |
| Dependency policy | Advisories, bans, licenses, sources | `deny.toml` | `cargo deny --locked check advisories bans licenses sources` |
| Lockfile consistency | `Cargo.lock` matches the manifests | workspace | `cargo metadata --locked --format-version 1` |

The current test suite contains **17 tests** (8 unit, 9 integration). These test behavior that
exists. They do not test any cryptographic property, because none is implemented.

### Test-design rules

- A test must exercise code behavior. Assertions that compare a constant to itself are not tests.
- No placeholder cryptographic tests exist. Do not add them.
- Integration tests execute the real compiled binary through `CARGO_BIN_EXE_nokitty`.
- Tests return `Result` and use `?` rather than `unwrap` or `expect`, consistent with the lint policy.

## 2. Future requirements (not executable; not implemented)

These categories are required before any cryptographic functionality is considered for release.
None of them has test code today. Their presence in this list does not indicate that any test
vector, oracle, or harness exists.

| Category | Requirement | Gating milestone |
|---|---|---|
| Known-answer tests (KAT) | Algorithm outputs compared with published vectors. Vectors must come from the standard or a reviewed upstream source; they must not be fabricated. | M3 |
| Differential testing | Outputs compared across independent implementations (for example, OpenSSL and liboqs) for the same inputs. | M3 |
| Interoperability testing | Exchange with third-party implementations of the same format or protocol. | M3 |
| Negative testing | Rejection of invalid keys, tags, lengths, and parameters. | M3 |
| Malformed-input testing | Behavior on truncated, oversized, and structurally invalid inputs. | M3 |
| Property-based testing | Round-trip and invariant properties over generated inputs. | M3 |
| Fuzzing | Coverage-guided fuzzing of parsers and decoders. | M3 |
| Side-channel assessment | Evaluation of timing and cache behavior, with methodology recorded. | M3 |
| Memory-safety testing | Sanitizers and Miri where applicable to safe code and to any reviewed `unsafe` code. | M3 |
| Downgrade-resistance testing | Verification that a weaker algorithm or format cannot be selected by an attacker. | M4 |
| Key lifecycle verification | Generation, storage, rotation, destruction, and zeroization behavior. | M4 |
| Migration verification | Correct and reversible migration of data between algorithms or formats. | M6 |
| Trust recovery verification | Independently authorized recovery; rejection of unauthorized recovery attempts. | M6 |

## 3. Regression rules

- Every fixed defect gets a test that fails before the fix and passes after, where practical.
- Tests are not weakened to pass. If a test is wrong, the change to it is explained in the PR.
- CI runs the same commands as `scripts/verify.sh`.

## 4. Evidence

Results are recorded in `ACCEPTANCE.md` with the exact command and exit status. A requirement is
`VERIFIED_LOCAL` only after a command has run successfully in an environment and the result is
recorded. It is `VERIFIED_CI` only after a GitHub Actions run for the same commit has passed.
