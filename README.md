# NoKitty

**Not your keys. Not your data. Not your pot pie.**

A chicken pot pie is cooling on the kitchen counter. It is valuable, unguarded, and the
operator has just left the room. Somewhere in the house, a cat has started planning.

The cat is not stupid. It waits for the right moment, it has no interest in your threat model
beyond walking across it, and it has never once respected an access control. The cat is a
fictional adversary, designated KITTY-001. Its real-world counterpart is the problem this
project is about: attackers improve, algorithms weaken, and a system with one hard-coded
defense has to be rebuilt when the defense falls. NoKitty's intended scope is replaceable
cryptographic defenses. That scope is a plan, not a feature. The pot pie is not yet protected.

NoKitty is an open-source cryptographic engineering and research project developed by
Grey Hat Cartel LLC. It is licensed under the Apache License 2.0. The fictional threat
intelligence file is [docs/community/KITTY-001.md](docs/community/KITTY-001.md). It is humor and is
not a security disclosure.

> **Status: Experimental development (milestone M0, Foundation).**
> NoKitty does not yet provide any cryptographic functionality. Do not use it to protect
> sensitive data. It is not audited, not FIPS validated, and not approved for
> production-sensitive use. See [SECURITY.md](SECURITY.md) and
> [docs/security/SECURITY_LIMITATIONS.md](docs/security/SECURITY_LIMITATIONS.md).

## Why cryptographic resilience matters

Systems that depend on a single cryptographic algorithm, a single provider, or an undocumented
inventory of cryptographic dependencies are difficult to migrate when an algorithm weakens or a
standard changes. NoKitty's long-term intent is to provide infrastructure for cryptographic
agility, policy enforcement, dependency discovery, key lifecycle management, and migration.
That intent is a roadmap, not a current capability. See [ROADMAP.md](ROADMAP.md).

## Mission

Provide independently usable, openly verifiable infrastructure for cryptographic resilience,
without dependence on commercial adoption, subscriptions, telemetry, or a single external
provider.

## Implemented today (M0)

| Capability | Status | Evidence |
|---|---|---|
| Rust workspace with pinned toolchain | Implemented | `Cargo.toml`, `rust-toolchain.toml` |
| `nokitty --help` | Implemented | `crates/nokitty-cli`, integration tests |
| `nokitty --version` | Implemented | `crates/nokitty-cli`, integration tests |
| Formatting, Clippy, tests, docs in CI | Implemented (CI status: see [ACCEPTANCE.md](ACCEPTANCE.md)) | `.github/workflows/ci.yml` |
| Dependency policy (advisories, licenses, bans, sources) | Implemented | `deny.toml`, `.github/workflows/supply-chain.yml` |
| CycloneDX SBOM generation | Implemented | `.github/workflows/supply-chain.yml` |

## Planned, not implemented

Every item below is a proposed capability. None is implemented, and none has an approved
cryptographic specification.

- Cryptographic provider integration (OpenSSL as the standardized provider; liboqs for research
  and comparative verification). See [docs/development/PROVIDER_READINESS.md](docs/development/PROVIDER_READINESS.md).
- Policy enforcement, algorithm agility, authenticated envelopes, key lifecycle, signatures,
  discovery, inventory (CBOM), migration, and trust recovery.
- The full list and crate boundaries are in [docs/architecture/SUBSYSTEMS.md](docs/architecture/SUBSYSTEMS.md).

The cryptographic architecture, threat model, and data formats are reserved for architectural
review before any implementation.

## Build

Requirements: a Rust toolchain. `rustup` will install the version pinned in
`rust-toolchain.toml` automatically. No account, API key, or paid service is required.

```bash
git clone https://github.com/Darth-Necro/NoKitty.git
cd NoKitty
cargo build --workspace --locked
```

Full setup, including the verification script, is in
[docs/development/GETTING_STARTED.md](docs/development/GETTING_STARTED.md).

## Run the CLI

```bash
cargo run --locked -p nokitty-cli -- --help
cargo run --locked -p nokitty-cli -- --version
```

## Test

```bash
cargo test --workspace --locked
```

What is and is not tested, and the planned test categories, are documented in
[docs/development/TESTING.md](docs/development/TESTING.md).

## Contribute

Read [CONTRIBUTING.md](CONTRIBUTING.md) and [GOVERNANCE.md](GOVERNANCE.md). Security-sensitive
changes follow the review rules in those documents. Report vulnerabilities privately as described
in [SECURITY.md](SECURITY.md); do not open public issues for them.

## Licensing

Original NoKitty code and documentation: Apache License 2.0 ([LICENSE](LICENSE), [NOTICE](NOTICE)).
Third-party material and the status of pending legal reviews:
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) and [docs/legal/LICENSING.md](docs/legal/LICENSING.md).
Project branding is not licensed under Apache 2.0; see [branding/BRAND_GUIDELINES.md](branding/BRAND_GUIDELINES.md).

## Security limitations

See [docs/security/SECURITY_LIMITATIONS.md](docs/security/SECURITY_LIMITATIONS.md).

## Project documents

[REQUIREMENTS.md](REQUIREMENTS.md) · [ACCEPTANCE.md](ACCEPTANCE.md) · [PROJECT_STATUS.md](PROJECT_STATUS.md) ·
[ROADMAP.md](ROADMAP.md) · [AGENTS.md](AGENTS.md) · [CHANGELOG.md](CHANGELOG.md)
