# Subsystem Registry

Status: **proposed**. Crate names and boundaries are provisional until reviewed by Agent 03.
No subsystem below is implemented, except `nokitty-cli`, which contains no cryptographic code.

No placeholder crates exist for these subsystems. None are registered as Cargo workspace members.

| Proposed crate | Responsibility | Status | Milestone |
|---|---|---|---|
| `nokitty-core` | Common cryptographic interfaces and foundational types | Not started. No approved contract. | M1 |
| `nokitty-openssl` | OpenSSL provider integration | Not started. Provider contract pending. | M2 |
| `nokitty-oqs` | Open Quantum Safe provider integration | Not started. Provider contract pending. | M2 (research role only, pending Agent 03) |
| `nokitty-policy` | Deterministic cryptographic policy enforcement | Not started. | M4 |
| `nokitty-agility` | Controlled cryptographic mechanism selection | Not started. | M4 |
| `nokitty-envelope` | Authenticated encrypted data formats | Not started. Format decisions reserved for Agent 03. | M3 |
| `nokitty-keys` | Key lifecycle interfaces | Not started. Reserved for Agent 03. | M3 |
| `nokitty-signatures` | Digital signature operations | Not started. Reserved for Agent 03. | M3 |
| `nokitty-discovery` | Cryptographic dependency discovery | Not started. | M5 |
| `nokitty-inventory` | Cryptographic inventory generation (CBOM) | Not started. No CBOM is produced. | M5 |
| `nokitty-intelligence` | Cryptographic advisories and algorithm intelligence | Not started. | M5 |
| `nokitty-migration` | Cryptographic migration operations | Not started. | M6 |
| `nokitty-recovery` | Cryptographic trust recovery | Not started. Reserved for Agent 03. | M6 |
| `nokitty-assess` | Read-only cryptographic health check (certificates, public keys, key-file permissions, post-quantum classification) | **Implemented, experimental** ([ADR-0201](../decisions/ADR-0201-assessment-crate.md), accepted). Contains no cryptographic primitive. | D2 |
| `nokitty-cli` | User-facing command-line interface | **Implemented** (`--help`, `--version` only). | M0 |

## Dependency rules

- `nokitty-cli` depends on no other NoKitty crate at M0.
- Provider crates must not become mandatory for building the foundation. Provider dependencies are
  added only through ADRs.
- No crate may depend on a Grey Hat Cartel repository outside NoKitty.

## SBOM and CBOM

- **SBOM** (Software Bill of Materials): a list of software components and their relationships.
  Generated in CI by `cargo-cyclonedx` in CycloneDX format. Implemented at M0.
- **CBOM** (Cryptography Bill of Materials): an inventory of cryptographic assets, algorithms, and
  their usage. Not implemented. Planned under `nokitty-inventory` (M5). Do not claim a CBOM exists.
