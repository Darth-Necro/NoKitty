# Architectural Decision Records

ADRs record material technical decisions. Template: `ADR-0000-template.md`.

Statuses: `Proposed`, `Accepted`, `Superseded`, `Rejected`. Owner acceptance of ADR-0001 to ADR-0006 was given by the project owner on 2026-12-04. An ADR becomes `Accepted` only after the
owner approves it where `GOVERNANCE.md` requires owner approval. An agent does not accept its own ADR.

| ADR | Title | Status | Date |
|---|---|---|---|
| [ADR-0001](ADR-0001-workspace-organization.md) | Rust workspace organization | Accepted (owner, 2026-12-04) | 2026-12-04 |
| [ADR-0002](ADR-0002-toolchain.md) | Development toolchain selection | Accepted (owner, 2026-12-04) | 2026-12-04 |
| [ADR-0003](ADR-0003-github-actions-baseline.md) | GitHub Actions baseline | Accepted (owner, 2026-12-04) | 2026-12-04 |
| [ADR-0004](ADR-0004-dependency-security-tooling.md) | Dependency security tooling | Accepted (owner, 2026-12-04) | 2026-12-04 |
| [ADR-0005](ADR-0005-proposed-licensing.md) | Proposed licensing | Accepted (owner, 2026-12-04) | 2026-12-04 |
| [ADR-0006](ADR-0006-experimental-classification.md) | Experimental development classification | Accepted (owner, 2026-12-04) | 2026-12-04 |
| [ADR-0101](ADR-0101-provider-strategy-and-binding.md) | Operational provider strategy and Rust binding | Proposed (Agent 03) | 2026-12-04 |
| [ADR-0102](ADR-0102-initial-algorithm-set.md) | Initial algorithm set and classifications | Proposed (Agent 03) | 2026-12-04 |
| [ADR-0103](ADR-0103-provider-interface-and-public-api.md) | Provider interface and public API shape | Proposed (Agent 03) | 2026-12-04 |
| [ADR-0104](ADR-0104-secret-representation.md) | Secret representation | Proposed (Agent 03) | 2026-12-04 |
| [ADR-0105](ADR-0105-error-contract.md) | Error contract | Proposed (Agent 03) | 2026-12-04 |
| [ADR-0106](ADR-0106-key-representation.md) | Key representation and encodings | Proposed (Agent 03) | 2026-12-04 |
| [ADR-0107](ADR-0107-policy-model.md) | Deterministic policy model | Proposed (Agent 03) | 2026-12-04 |
| [ADR-0108](ADR-0108-crate-architecture.md) | Crate architecture for v0.1 | Proposed (Agent 03) | 2026-12-04 |
| [ADR-0109](ADR-0109-agility-boundaries.md) | Cryptographic agility boundaries | Proposed (Agent 03) | 2026-12-04 |
| [ADR-0110](ADR-0110-initial-release-scope.md) | v0.1 release scope freeze | Proposed (Agent 03) | 2026-12-04 |
| [ADR-0111](ADR-0111-operational-experimental-separation.md) | Separation of operational and experimental cryptography | Proposed (Agent 03) | 2026-12-04 |

ADR-0001 to ADR-0006 approve no cryptographic protocol, algorithm, parameter, or format. ADR-0101 to
ADR-0111 are Agent 03's cryptographic architecture decisions. They are **Proposed** and take effect when
the owner accepts them. ADR numbers 0101 and above are used by Agent 03 to avoid collisions with
Agent 01's sequence.
