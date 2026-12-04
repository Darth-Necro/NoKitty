# Licensing

Status: M0 licensing preparation. Last reviewed 2026-12-04. **This document is an engineering
analysis, not legal advice and not legal clearance.** Items requiring owner or counsel review are
listed in section 7.

## 1. Categories

| Category | Definition | Current NoKitty status |
|---|---|---|
| Original NoKitty source code | Code written for NoKitty in this repository | Licensed Apache-2.0 (`LICENSE`). Copyright Grey Hat Cartel LLC (`NOTICE`). |
| External dependencies | Crates or libraries fetched by the package manager at build time | None at M0. |
| Incorporated third-party source code | Third-party code copied or vendored into the repository | None. |
| Modified upstream components | Upstream code altered and distributed | None. |
| Research publications | Papers, specifications, or reports produced by the project | None. No publication exists. |
| Contributor-owned intellectual property | Contributions retained by their authors | Contributors retain ownership under `CONTRIBUTING.md`. No assignment is required. |
| Original project branding | Name, logo, mascot, tagline, and design assets | Not licensed under Apache-2.0. See `branding/BRAND_GUIDELINES.md`. |

## 2. Original code: Apache License 2.0

- The file `LICENSE` is the unmodified Apache License, Version 2.0 text, retrieved from
  `https://www.apache.org/licenses/LICENSE-2.0.txt` on 2026-12-04. SHA-256
  `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`. Git blob hash
  `d645695673349e3947e8e5ae42332d0ac3164cd7`.
- `NOTICE` contains only the project name and copyright line for original material.
- Apache-2.0 is the proposed license in the project assignment. The decision record is
  `docs/decisions/ADR-0005-proposed-licensing.md`, status `Proposed`. Owner acceptance is pending (item L-1).

## 3. Dependencies

- The workspace has no external Cargo dependencies at M0.
- A dependency enters the project only with an entry in `deny.toml`'s allow-list (if its license is new)
  and a row in `THIRD_PARTY_LICENSES.md`.
- Build-time tools (cargo-deny, cargo-cyclonedx) are not distributed with NoKitty.

## 4. Upstream cryptographic providers

| Upstream | License | Readiness |
|---|---|---|
| OpenSSL | Apache-2.0 | `docs/development/PROVIDER_READINESS.md` |
| liboqs | MIT, with listed subcomponent licenses | `docs/development/PROVIDER_READINESS.md` |

Neither is incorporated. Before incorporation, the following apply:

1. Reproduce the upstream license and notices in `THIRD_PARTY_LICENSES.md`.
2. Enumerate subcomponent licenses from source.
3. Record any modification and comply with the license's modification-notice terms.
4. Obtain owner approval via ADR.

Neither upstream is modified by NoKitty. NoKitty does not claim ownership of any upstream code.

## 5. Copyleft policy

Copyleft licenses (for example GPL, LGPL, AGPL, MPL) are **not** on the allow-list. Adding a
copyleft dependency requires an ADR and counsel review. The allow-list is in `deny.toml`.

## 6. Branding

Branding is not licensed under Apache-2.0. No trademark registration exists or is claimed. Trademark
clearance has not been performed. See `branding/BRAND_GUIDELINES.md`.

## 7. Open items requiring owner or counsel review

| ID | Item | Owner |
|---|---|---|
| L-1 | Confirm the Apache-2.0 license choice and the copyright holder line in `NOTICE` | Project owner |
| L-2 | Trademark clearance for "NoKitty" and the mascot concept, in the relevant jurisdictions | Project owner and counsel |
| L-3 | Cryptographic export obligations for publishing source code and any compiled cryptographic functionality, under applicable export regulations | Project owner and counsel |
| L-4 | Review whether NoKitty's name or imagery could imply affiliation with any third party. The original concept is documented as unaffiliated. | Project owner and counsel |
| L-5 | Contributor agreement policy: currently none required. Confirm whether a CLA or DCO will be adopted. | Project owner |
| L-6 | Full license-text verification of each tooling dependency (cargo-deny, cargo-cyclonedx) against their repositories | Agent 01 when network allows |

Per the assignment, these pending reviews do not block ordinary repository development. They do
block any public release of cryptographic functionality.
