# Subsystem Registry

Status: current for `main` as of 2026-12-06. The crate boundaries follow
[CRATE_ARCHITECTURE.md](CRATE_ARCHITECTURE.md) and ADR-0101 to ADR-0111, which the owner accepted on
2026-12-04.

## Implemented crates (workspace members)

| Crate | Responsibility | Status |
|---|---|---|
| `nokitty-core` | Algorithm registry and identifiers, policy engine, provider contract, error contract, DER/SPKI/PKCS#8/PEM/OID codecs, FIPS 203 ek-check, AEAD budgets, KDF info encoding, key lifecycle, migration and recovery state machines. No cryptographic primitives. `#![forbid(unsafe_code)]`. | Implemented, experimental |
| `nokitty` | Public facade. `Context` gates every operation behind a policy grant before any provider call. | Implemented, experimental |
| `nokitty-openssl` | Operational provider (OpenSSL 3.5.x or 4.0/4.1). The only workspace crate with `unsafe`, which is confined to `src/ffi/`. | Implemented, experimental |
| `nokitty-cli` | The `nokitty` command-line interface. | Implemented, experimental |
| `nokitty-assess` | Read-only cryptographic health check (certificates, public keys, key-file permissions, post-quantum classification). Contains no cryptographic primitive. | Implemented, experimental ([ADR-0201](../decisions/ADR-0201-assessment-crate.md), accepted) |

## Verification crates (workspace members, never dependencies of a product crate)

| Crate | Responsibility | Requirement | Status |
|---|---|---|---|
| `verification/nokitty-properties` | Property-based tests (proptest) of canonical encodings, policy and lifecycle | `TESTING.md` §1 | Implemented, test-only |
| `verification/nokitty-amath` | Exact-arithmetic collision bounds, the advisory AES-GCM safety-budget calculator, an explicit-state checker for the two CAS loops and the lifecycle, recovery cut sets ([ADVANCED_MATH_ASSURANCE.md](../assurance/ADVANCED_MATH_ASSURANCE.md)). Depends only on `nokitty-core`; `tests/isolation.rs` enforces that no crate depends on it. | NK-AMATH-002 to -006, -009, -011, -017 | Implemented, verification only |

## Research crates (not workspace members)

| Crate | Responsibility | Status |
|---|---|---|
| `crates/nokitty-oqs` | liboqs research provider, reached only through the facade's non-default `research-oqs` feature | Research only |
| `reference-models/nokitty-refmodel` | Executable reference model that `nokitty-core` was ported from | Reference, tested in CI |
| `research/provider-probes` | Provider compatibility probes with recorded evidence | Research tool |

### Reference model as differential oracle

`fuzz/fuzz_targets/diff_refmodel.rs` runs `nokitty-core` and `nokitty-refmodel` on the same input and
fails on any disagreement in the OID, SPKI and seed-only PKCS#8 decoders, in `oid::encode` (within the
core's accepted domain) and in `Policy::evaluate` of the default profile. It runs in the `fuzz` matrix of
`.github/workflows/assurance.yml`. What is compared, what is not, and every intended divergence (D-1 to
D-7) with its justification are listed in
[reference-models/nokitty-refmodel/README.md](../../reference-models/nokitty-refmodel/README.md).

## Deferred subsystems (not implemented)

These are scoped in `specifications/` and are explicitly outside v0.1
(`specifications/RELEASE_V0_1.md` §2). No code exists for them.

| Subsystem | Specification | Notes |
|---|---|---|
| Encrypted envelope / file format | `specifications/ENCRYPTED_DATA_FORMATS.md` | Format decisions belong to Agent 03 |
| Key vault and storage | `specifications/KEY_LIFECYCLE.md` | The lifecycle state machine exists in core; storage does not |
| Hybrid KEM and signatures | `specifications/HYBRID_CRYPTOGRAPHY.md` | Deferred by `RELEASE_V0_1.md` §2 |
| SLH-DSA | `specifications/ALGORITHM_REGISTRY.md` | Planned for v0.2 (THREAT_MODEL R-7) |
| Signed policies and trust anchors | `specifications/TRUST_MANAGEMENT.md` | |
| Discovery, inventory (CBOM), intelligence | `specifications/DISCOVERY_AND_INVENTORY.md`, `specifications/CRYPTOGRAPHIC_INTELLIGENCE.md` | No CBOM is produced |
| Operational migration and recovery | `specifications/MIGRATION_ENGINE.md`, `specifications/RECOVERY_ENGINE.md` | The state machines exist in core; no operational tooling does |

## Dependency rules

- `nokitty-core` depends only on `zeroize`. A test in `crates/nokitty-core/tests/dependency_policy.rs` enforces this
  from `Cargo.lock`.
- Provider crates are reached only through the facade. Provider dependencies are added only through ADRs.
- The default `nokitty-cli` build contains no liboqs code (`scripts/check-no-research.sh`,
  `crates/nokitty-cli/tests/release_features.rs`).
- No crate may depend on a Grey Hat Cartel repository outside NoKitty.

## SBOM and CBOM

- **SBOM**: generated in CI by `cargo-cyclonedx` (CycloneDX 1.5). Implemented.
- **CBOM**: not implemented. Do not claim one exists.
