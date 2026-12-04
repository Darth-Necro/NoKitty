# ADR-0005: Proposed licensing

- **Status:** Accepted (owner approval, 2026-12-04)
- **Date:** 2026-12-04
- **Author:** Agent 01 (Foundation)
- **Review required from:** owner; counsel for items L-2 and L-3 in `docs/legal/LICENSING.md`

## Context

The assignment proposes Apache License 2.0 for original code and requires an unmodified license text and a
distinction between original code, dependencies, incorporated third-party code, modified upstream components,
research publications, contributor IP, and branding.

## Decision

- Original NoKitty code and documentation: Apache-2.0, using the unmodified text in `LICENSE`.
- `NOTICE` contains only original-material notices.
- Branding is excluded from Apache-2.0 and documented in `branding/BRAND_GUIDELINES.md`.
- Contributors retain their IP. No CLA or assignment is required at M0.

## Alternatives considered

1. **MIT.** Not chosen. The assignment selected Apache-2.0. Its Section 3 (text in `LICENSE`) contains an express
   patent license from contributors.
2. **GPL family.** Rejected. Copyleft would constrain distribution alongside Apache-2.0 upstream components and
   is not proposed by the assignment.
3. **Dual licensing.** Not considered at M0; no commercial licensing exists.

## Security implications

None identified. License choice does not affect cryptographic properties.

## Licensing implications

- `LICENSE` SHA-256 matches the Apache Software Foundation text (see `docs/legal/LICENSING.md`).
- OpenSSL (Apache-2.0) and liboqs (MIT) are compatible for inclusion with Apache-2.0 subject to notice obligations.
- Export-control review (L-3) and trademark clearance (L-2) remain open. This ADR does not resolve them.

## Consequences

- Any incorporated component requires a `THIRD_PARTY_LICENSES.md` entry and notice compliance.

## Review requirements

Owner approval is required before this ADR is `Accepted`. Counsel review is required for L-2 and L-3.
