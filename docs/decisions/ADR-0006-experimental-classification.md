# ADR-0006: Experimental development classification

- **Status:** Accepted (owner approval, 2026-12-04)
- **Date:** 2026-12-04
- **Author:** Agent 01 (Foundation)
- **Review required from:** owner; cryptographic architecture reviewer for any cryptographic claim

## Context

NoKitty must not claim capabilities it does not have. The assignment sets the initial maturity classification to
"Experimental development" with version 0.1.0.

## Decision

- Maturity: **Experimental development** (declared in `nokitty-cli` help output, README, SECURITY.md, and
  PROJECT_STATUS.md).
- Version: 0.1.0 (workspace manifest). Not a supported production release.
- Stable/experimental/planned labels are used in documentation. No feature is labeled stable at M0.
- Cryptographic functionality, when added, is disabled by default and labeled unreviewed until independently
  reviewed.

## Alternatives considered

1. **Alpha or beta classification.** Rejected. These terms imply a release trajectory and feature completeness that
   the project has not established.
2. **No classification.** Rejected. Users must be able to determine maturity.

## Security implications

Explicit maturity labels reduce the risk of misuse. None identified otherwise.

## Licensing implications

None identified.

## Consequences

- A release that changes maturity requires owner authorization and an ADR update.

## Review requirements

Owner review. Cryptographic architecture review for any capability claim that touches cryptography.
