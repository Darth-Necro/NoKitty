# Security Limitations

Status: M0, 2026-12-04. This document records **present** limitations. It does not state
speculative guarantees. The full cryptographic threat model belongs to Agent 03 and does not yet exist.

## 1. Present functionality

The `nokitty` executable prints help and version text. It performs no cryptographic operation. It
does not read, write, encrypt, decrypt, sign, verify, hash, or generate keys. It does not access the
network. It does not write files.

## 2. Limitations of the current release

| ID | Limitation | Consequence |
|---|---|---|
| SL-1 | Experimental cryptographic operations exist (OpenSSL-backed ML-KEM, ML-DSA, hashing, AES-256-GCM through the facade). They are unreviewed. There is no file-encryption command or envelope format. | Do not use NoKitty to protect sensitive data. Corrected 2026-12-09: the earlier text ("no cryptographic functionality") predated the provider work. |
| SL-2 | No independent cryptographic audit has been performed. | No security property has external review. |
| SL-3 | Not FIPS validated. No module is validated, and no FIPS claim is made. | Do not use NoKitty where FIPS validation is required. |
| SL-4 | No quantum-resistance claim is made. ML-KEM and ML-DSA are standardized algorithms (FIPS 203, 204); this implementation of them is unreviewed. | Do not assume quantum resistance. |
| SL-5 | No claim of resistance to future cryptanalysis, including AI-assisted cryptanalysis. | None. |
| SL-6 | No supported production release exists. | Behavior and interfaces may change without notice. |
| SL-7 | The lint policy and test suite do not establish cryptographic security. | Passing CI is a code-quality result only. |
| SL-8 | Dependency policy covers the workspace's crate graph only. No provider (OpenSSL, liboqs) is a dependency. | Provider risk is not yet assessed in code. |
| SL-9 | The vulnerability reporting channel is not fully configured. See `SECURITY.md`. | Reports should use the channels described there when configured; otherwise contact the owner through the designated channel. |
| SL-10 | Windows and macOS builds are not verified in CI. | Behavior on those platforms is unknown. |
| SL-11 | The SBOM is generated from Cargo metadata. It contains no cryptographic inventory (CBOM). | Cryptographic assets are not enumerated. |
| SL-12 | `nokitty assess` reads declared fields only: it verifies no signature, builds no chain, checks no revocation, and has not been fuzzed or independently reviewed. Its thresholds are cited from memory and await reviewer confirmation (`docs/development/ASSESSMENT.md` §4). | A clean report is not a statement that a certificate or key is trustworthy or secure. |

## 3. Limitations of the upstream providers (as stated by upstream)

Recorded from `docs/development/PROVIDER_READINESS.md`. Upstream statements, not NoKitty claims.

- liboqs: "WE DO NOT CURRENTLY RECOMMEND RELYING ON THIS LIBRARY IN A PRODUCTION ENVIRONMENT OR TO
  PROTECT ANY SENSITIVE DATA."
- liboqs: "has not received the level of auditing and analysis that would be necessary to rely on it
  for high security use."
- liboqs: algorithm support "is informed by the NIST PQC standardization project"; non-standardized
  algorithm names "are subject to change."
- OpenSSL: the FIPS module status must be confirmed independently. NoKitty makes no FIPS claim.

## 4. Process limitations

- Agents have not yet produced any cryptographic specification approved by Agent 03.
- No threat model exists.
- No key-handling policy, zeroization policy, or secret-handling test exists.
- Secret-bearing output is prohibited by convention (`CONTRIBUTING.md`) and is not enforced by a
  test at M0.

## 5. Developer-facing risks

- Dependency updates are reviewed by humans; Dependabot opens pull requests that require review.
- GitHub Actions run with read-only repository permissions. Workflows do not use
  `pull_request_target` and do not expose secrets to pull requests.
- The SBOM artifact is retained for 30 days. It is generated from Cargo metadata and is expected to contain component metadata only.

## 6. When this document changes

This document changes when any limitation is resolved with evidence, or when a new limitation is
identified. A limitation is never removed without verification evidence recorded in `ACCEPTANCE.md`.
