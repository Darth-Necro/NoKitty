# Security Policy

## Current status

**NoKitty is experimental development software (maturity level M-0, `docs/security/SECURITY_CLAIMS.md`).
Read this before use.**

- NoKitty is **not independently cryptographically audited**.
- NoKitty is **not approved for production-sensitive cryptographic use**.
- NoKitty is **not FIPS validated**.
- NoKitty is **not guaranteed to resist all quantum attacks**.
- NoKitty is **not guaranteed to resist future AI-assisted or classical cryptanalysis**.
- No security certification is implied by this repository.
- The library and CLI perform real cryptographic operations (ML-KEM-768/1024, ML-DSA-65/87,
  SHA-2, SHA-3, HKDF, AES-256-GCM). Every primitive is delegated to OpenSSL 3.5.x or 4.0/4.1; NoKitty
  implements policy, encodings, validation and secret containment around it. None of this has had
  independent review.

Actual present limitations are recorded in
[docs/security/SECURITY_LIMITATIONS.md](docs/security/SECURITY_LIMITATIONS.md).

## Supported versions

| Version | Supported |
|---|---|
| Unreleased `main` and development branches | Not supported for production use. Security fixes are applied on a best-effort basis. |
| 0.1.0 | Not a production release. Supported only as an experimental reference build. |

No version of NoKitty is currently a supported production version. This table will be updated
when a release is authorized under [GOVERNANCE.md](GOVERNANCE.md).

## Reporting a vulnerability

**Do not open a public issue, pull request, or discussion for a suspected vulnerability.**

Use a private channel:

- GitHub private vulnerability reporting for `Darth-Necro/NoKitty`, at
  <https://github.com/Darth-Necro/NoKitty/security/advisories/new>. **Verified disabled on 2026-12-04**
  (`GET repos/Darth-Necro/NoKitty/private-vulnerability-reporting` returned `enabled: false`). Enabling it is an
  owner action; see `PROJECT_STATUS.md`, "Owner actions".
- If private reporting is not enabled, contact the project owner, Grey Hat Cartel LLC, through
  the channel the owner designates. **No dedicated security contact address has been configured.**
  This is an open item that must be resolved before any public security-sensitive release.

Include: affected version or commit, component, reproduction steps, observed and expected
results, and your assessment of impact. Do not include real private keys, credentials, or
confidential plaintext. If you must demonstrate exposure, use synthetic data.

## Response expectations

No service-level commitment exists for this experimental project. The owner intends to:

1. Acknowledge receipt when a private channel is available.
2. Assess the report and classify its severity.
3. Coordinate a fix and a disclosure timeline with the reporter.
4. Credit the reporter, if the reporter wishes.

These are intentions, not guarantees.

## Scope

In scope: this repository's code, build and CI configuration, documentation that makes security
claims, and dependency policy configuration.

Out of scope: third-party projects (report to their maintainers), and findings that depend on
using NoKitty to protect data while the documented limitations apply.

## Safe harbor

Good-faith security research against NoKitty's own code, performed without accessing data that
does not belong to you and without degrading service for others, is welcome. The project does not
currently have legal authority to grant a safe harbor for other parties' systems.
