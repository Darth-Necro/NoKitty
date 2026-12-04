# ADR-0002: Development toolchain selection

- **Status:** Accepted (owner approval, 2026-12-04)
- **Date:** 2026-12-04
- **Author:** Agent 01 (Foundation)
- **Review required from:** owner

## Context

The assignment requires a supported stable Rust toolchain, explicit control for reproducible development, and
no invented minimum supported Rust version. The execution environment provides `cargo 1.97.0` and
`rustc 1.97.0` (verified with `cargo --version` and `rustc --version` on 2026-12-04).

## Decision

- `rust-toolchain.toml` pins `channel = "1.97.0"` with components `rustfmt` and `clippy`, profile `minimal`.
- Edition: 2024.
- `rust-version = "1.97.0"` in the workspace manifest records the **tested** floor. It is not a claim that
  older toolchains work. They are untested.
- Dependency resolution uses resolver 3.
- Every build, test, and CI command passes `--locked`.

## Alternatives considered

1. **Floating `stable`.** Rejected. Results vary by date; reproducibility is lost.
2. **An older toolchain such as 1.85 (the first edition-2024 release).** Not chosen. It was not tested here,
   and the environment provides 1.97.0. Lowering the floor requires a test run recorded in ACCEPTANCE.md.
3. **`dtolnay/rust-toolchain` GitHub action.** Not used. Third-party action surface is avoided; `rustup`
   honors `rust-toolchain.toml` on the runner.

## Security implications

A pinned toolchain limits silent compiler changes. The pin is not a security control on its own; an attacker who
can alter the pinned version through a pull request is still subject to review. None otherwise identified.

## Licensing implications

None identified.

## Consequences

- Updating the toolchain is a reviewed pull request that updates `rust-toolchain.toml`, `rust-version`, and the
  ADR.
- CI relies on `rustup` installing the pinned version on the runner. Runner availability of that version is an
  external dependency; if it fails, the failure is recorded as an external blocker.

## Review requirements

Owner review.
