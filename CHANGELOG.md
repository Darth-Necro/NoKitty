# Changelog

All notable changes to NoKitty are recorded here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) principles. Versioning is
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) once a release is published.

## [Unreleased]

### Changed
- README rewritten for readability and personality. Project status, build and test commands, and
  security limitations are unchanged and remain visible. Contributing and roadmap introductions
  reworded; requirement identifiers and milestone content are unchanged.

### Fixed
- Command-line arguments that are not valid UTF-8 are refused with exit status 2 and a message that shows the
  argument escaped. They used to be converted with U+FFFD replacement characters, which could read or create a
  file other than the one named. File names that are not valid UTF-8 are therefore not supported.
- A path that is not a regular file (FIFO, socket, device, directory) is refused before it is opened, by the CLI
  readers, the private-key reader and `nokitty assess cert|pubkey`. A FIFO that has no writer no longer blocks
  the process.
- A command that writes a public output and a secret output now creates the public file first and removes what
  it created if a later step fails, so no secret key is left without its public key and no partial signature or
  ciphertext is left behind. Write errors that only surface at flush are reported, and the message says whether
  the partial file could be removed.
- `nokitty assess` text and JSON reports write control, bidirectional-formatting, DEL and C1 characters in file
  names and PEM labels as escapes, so an input file cannot start a terminal control sequence or forge a line of
  the report.
- `nokitty`, `nokitty-cli` (library and binary) and `nokitty-assess` declare `#![forbid(unsafe_code)]`, and a
  test fails if a crate root loses it (NK-ARCH-002).
- `scripts/check-no-research.sh` (H-5, H-6) inspects the binary that cargo built when `CARGO_TARGET_DIR` is set.
  It used to read `target/release/nokitty` regardless, so it failed with "not built" in a clean checkout or
  examined a stale file.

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
