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
| 0.1.0 | Not released. `0.1.0` is the workspace version that `nokitty --version` prints for any build of the source; no tag, release or published artifact exists. |

No version of NoKitty is currently a supported production version. This table will be updated
when a release is authorized under [GOVERNANCE.md](GOVERNANCE.md).

## Reporting a vulnerability

**Do not open a public issue, pull request, or discussion for a suspected vulnerability.**

**No private reporting route is confirmed to work yet.** Both candidates are pending an owner action
(`PROJECT_STATUS.md`, blocker B-2):

- GitHub private vulnerability reporting for `Darth-Necro/NoKitty`, at
  <https://github.com/Darth-Necro/NoKitty/security/advisories/new>. **Disabled when last checked, on
  2026-12-10** (`GET repos/Darth-Necro/NoKitty/private-vulnerability-reporting` returned `enabled: false`; the
  same result as on 2026-12-04). Until the owner enables it, that link does not accept a report.
- A security contact designated by the project owner, Grey Hat Cartel LLC. **None has been designated; this
  repository contains no security contact address.**

Until one of the two exists, the project has no working private route, and how to reach the owner in the
meantime is an owner decision that has not been made. This gap must be closed before any release or public
preview announcement.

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

## Verifying a release

No release has been published. Releases are owner-authorized only ([GOVERNANCE.md](GOVERNANCE.md)).
When one is published, it is built by `.github/workflows/release.yml`. Each artifact
(`nokitty-<tag>-<target>.tar.gz`, `nokitty-cli-sbom.json` and `SHA256SUMS`) has a Sigstore bundle
`<file>.sigstore.json` and SLSA build provenance. With [cosign](https://github.com/sigstore/cosign)
v3 and the [GitHub CLI](https://cli.github.com/), for tag `vX.Y.Z`:

```bash
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/Darth-Necro/NoKitty/.github/workflows/release.yml@refs/tags/vX.Y.Z" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
sha256sum --check SHA256SUMS
gh attestation verify nokitty-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz --repo Darth-Necro/NoKitty
```

The first command proves that `SHA256SUMS` was signed by the release workflow for that tag. The second
checks the artifacts against it. The third checks the build provenance. Each artifact can also be
verified on its own with its own `.sigstore.json` bundle. A valid signature shows where and how a file was
built. It does not show that the code is secure ("Current status" above).

## Scope

In scope: this repository's code, build and CI configuration, documentation that makes security
claims, and dependency policy configuration.

Out of scope: third-party projects (report to their maintainers), and findings that depend on
using NoKitty to protect data while the documented limitations apply.

## Safe harbor

Good-faith security research against NoKitty's own code, performed without accessing data that
does not belong to you and without degrading service for others, is welcome. The project does not
currently have legal authority to grant a safe harbor for other parties' systems.
