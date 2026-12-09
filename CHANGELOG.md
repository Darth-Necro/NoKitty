# Changelog

All notable changes to NoKitty are recorded here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) principles. Versioning is
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) once a release is published.

## [Unreleased]

### Changed
- README rewritten for readability and personality. Project status, build and test commands, and
  security limitations are unchanged and remain visible. Contributing and roadmap introductions
  reworded; requirement identifiers and milestone content are unchanged.

### Added
- `nokitty-assess` crate and `nokitty assess cert|pubkey|keyfile`: read-only, local, bounded health check with
  evidence-based findings (text and JSON), post-quantum classification, synthetic fixtures and accuracy corpus
  (NK-DEF-004 to NK-DEF-009, 017, 018; ADR-0201 accepted).
- Cargo workspace with pinned toolchain (`rust-toolchain.toml`, Rust 1.97.0).
- `nokitty-cli` executable with `--help` and `--version`. It performs no cryptographic operations.
- Automated tests: unit tests for argument handling and integration tests that run the compiled binary.
- GitHub Actions workflows for verification (`ci.yml`) and supply-chain checks (`supply-chain.yml`).
- `deny.toml` dependency policy and CycloneDX SBOM generation.
- Governance, security policy, licensing documents, requirements registry, and architecture decision records.
