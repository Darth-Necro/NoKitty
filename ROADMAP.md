# Roadmap

Where the pot pie defenses are headed, and in what order. These are proposed milestones and only
**M0** is authorized. Listing a milestone here does not
authorize implementation of its subsystems. Status of each milestone is in
[PROJECT_STATUS.md](PROJECT_STATUS.md).

## M0 — Foundation (authorized, in progress)

Repository initialization, development environment, governance, CI/CD, and supply-chain
infrastructure. Requirements: NK-FND-001 through NK-FND-023 in [REQUIREMENTS.md](REQUIREMENTS.md).

## M1 — Cryptographic Architecture (not started)

Approved threat model, provider contracts, security invariants, algorithm requirements, and
technical specifications. Owner: Agent 03.

## M2 — Provider Engineering (not started)

Functional integration of approved cryptographic providers. Blocked until M1 contracts are
approved. Owner: Agent 02.

## M3 — Cryptographic Operations (not started)

Verified standardized cryptographic operations, with known-answer, interoperability, and negative
testing as defined in [docs/development/TESTING.md](docs/development/TESTING.md).

## M4 — Policy and Agility (not started)

Deterministic cryptographic policy enforcement and controlled algorithm selection.

## M5 — Discovery and Inventory (not started)

Cryptographic dependency identification and standardized inventories (CBOM). A CBOM is not
produced by any current capability. See [docs/architecture/SUBSYSTEMS.md](docs/architecture/SUBSYSTEMS.md).

## M6 — Migration and Recovery (not started)

Controlled migration and independently authorized trust recovery.

## M7 — Research Laboratory (not started)

Isolated experimental cryptography and reproducible research. Experimental output is never
presented as production functionality.

## M8 — Release Verification (not started)

Independent assessment, documentation, testing, and release preparation. Requires owner
authorization under [GOVERNANCE.md](GOVERNANCE.md).

## Dependencies between milestones

M1 gates M2 through M8 for any work that touches cryptographic behavior. M0 does not depend on
M1. Foundation work (tooling, CI, documentation) may continue in parallel with M1.
