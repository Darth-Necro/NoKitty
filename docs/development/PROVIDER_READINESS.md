# Provider Readiness Report: OpenSSL and Open Quantum Safe (liboqs)

**Date of verification:** 2026-12-04
**Prepared by:** Agent 01 (Foundation) for Agent 02 (Sonnet) and Agent 03 (Opus)
**Scope:** Factual integration readiness only. This report selects no provider interface, no
algorithm, no parameter set, and no binding mechanism. Those decisions belong to Agent 03.
No upstream source tree was downloaded or vendored. No upstream project was modified.

## 0. How to read this report

Each statement is tagged with one of:

- **[V]** Verified: read directly from the cited upstream file during this session.
- **[U]** Unverified: listed as an open item. The source was not reachable from this environment, or
  the claim depends on information outside the fetched files.
- **[A]** Assumption or inference by Agent 01. Not a fact. Included only to flag a question.

Sources were fetched via `raw.githubusercontent.com` on 2026-12-04. The OpenSSL website
(`openssl-library.org`, `openssl.org`) returned HTTP 403 through this environment's network proxy and
could not be read. The GitHub REST API could not be used for these repositories from this session.
Repository files were read as raw text.

## 1. Sources

| ID | Source | Location | Used for |
|---|---|---|---|
| S1 | OpenSSL README | `https://raw.githubusercontent.com/openssl/openssl/master/README.md` | Release listing, license, documentation, build pointers |
| S2 | OpenSSL providers README | `https://raw.githubusercontent.com/openssl/openssl/master/README-PROVIDERS.md` | Fetched (5,459 bytes). Not analyzed in this report; provider-interface facts are deferred to Agent 03 (U-4). |
| S3 | OpenSSL LICENSE | `https://raw.githubusercontent.com/openssl/openssl/master/LICENSE.txt` | License identity |
| S4 | liboqs README | `https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/README.md` | Algorithms, tiers, platforms, build requirements, warnings |
| S5 | liboqs LICENSE | `https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/LICENSE.txt` | License identity |
| S6 | Apache License 2.0 | `https://www.apache.org/licenses/LICENSE-2.0.txt` | Used as the NoKitty `LICENSE`; SHA-256 `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` |
| S7 | OpenSSL support documentation | `https://raw.githubusercontent.com/openssl/openssl/master/SUPPORT.md` | Points commercial support to `openssl.org/support/contracts.html`; no release-support policy text |

Files retrieved and inspected during this session are stored outside the repository and are not
committed. Their contents are reproduced here only where cited.

## 2. OpenSSL (`openssl/openssl`)

| Item | Finding | Tag | Source |
|---|---|---|---|
| Official repository | `github.com/openssl/openssl` | V | S1 |
| Official documentation | Manual pages for `master`, `4.1`, `4.0`, `3.5` are linked from the README at `docs.openssl.org/<version>/` | V | S1 |
| Current releases listed | Upstream README lists manual pages for 4.1, 4.0, and 3.5 as "current stable releases". Release tarballs are published at `openssl-library.org/source/`. | V (listing); U (exact patch versions and support dates) | S1 |
| Release-support policy (LTS, end-of-life dates) | Not verified. The policy document was not retrievable; `openssl.org` was blocked. | U-1 | — |
| License | Apache License 2.0 | V | S1, S3 |
| Additional component licensing | Not enumerated in the fetched README. Must be reviewed per component at incorporation time. | U-2 | — |
| Supported operating systems | README: "on Linux and other Unix operating systems ... link against the precompiled shared libraries provided by the distributor"; binaries exist for Windows via third parties listed on the wiki. Platform notes exist for UNIX-like, Android, Windows, DJGPP, OpenVMS. | V | S1 |
| Native build dependencies | Perl is referenced (`NOTES-PERL.md`). Exact build prerequisites were not retrieved. | U-3 | S1 |
| FIPS | README states the toolkit "also includes a cryptographic module validated to conform with FIPS standards" and points to `README-FIPS.md`. **This report makes no claim of FIPS validation status, certificate number, or applicability to any NoKitty build.** Validation status must be confirmed against NIST's CMVP listing by Agent 03 before any claim. | V (existence of module statement); U (current validation status) | S1 |
| Post-quantum algorithm support | Not verified from OpenSSL's own source. Upstream PQC support in OpenSSL was not in the fetched files. | U-4 | — |
| Production suitability statements | README: "For Production Use ... Source code tarballs of the official releases can be downloaded..."; OpenSSL does not distribute binaries itself. It does not make an audit or certification claim in the fetched README. | V | S1 |
| Known integration limitations | Not verified. | U-5 | — |
| Release maintenance information | Not verified beyond the listed manual versions. | U-1 | — |
| Source verification mechanisms | Not verified (signature or checksum files at `openssl-library.org/source/` were unreachable). | U-6 | — |

### 2.1 OpenSSL integration questions for Agent 03

1. Which OpenSSL release line is the baseline (3.5, 4.0, or 4.1)? Upstream README lists all three as current.
2. Which FIPS-module configuration, if any, is required, and what validation claim, if any, may be made?
3. Which PQC algorithms OpenSSL exposes in the chosen release, and through which provider interface?
4. Does the integration link dynamically to a distributor-provided library, or build OpenSSL from a pinned source tarball?

## 3. Open Quantum Safe / liboqs (`open-quantum-safe/liboqs`)

| Item | Finding | Tag | Source |
|---|---|---|---|
| Official repository | `github.com/open-quantum-safe/liboqs` | V | S4 |
| Official documentation | `README.md`, `ALGORITHMS.md`, `CONFIGURE.md`, and `docs/algorithms/` are referenced by the README. Only the README was fetched. | V (references); U (contents of the referenced files) | S4 |
| Current releases | Not verified. No release tag was retrieved. | U-7 | — |
| License | MIT License for liboqs overall. Some subcomponents carry other licenses, listed in S4 (Apache-2.0, BSD-3-Clause, ISC, CC0/public domain, MIT, BSD-like CRYPTOGAMS). | V | S4, S5 |
| Additional component licensing | Listed in S4 "License" section. Must be honored (notice and text) if any component is incorporated. | V | S4 |
| Supported operating systems | README "Quickstart": Linux and macOS (cmake, ninja, gcc, libssl-dev, etc.), and Windows (Visual Studio 2019 with CMake Tools). Cross-compilation is documented in the project wiki (not fetched). | V | S4 |
| Native build dependencies | Linux: `cmake gcc ninja-build libssl-dev unzip xsltproc doxygen graphviz valgrind` (the last several are for documentation and testing). macOS: `cmake ninja openssl@3 wget doxygen graphviz valgrind`. Python 3 virtual environment is used for test suites. | V | S4 |
| Compiler requirements | "at least v7.1.0 of the GNU compiler is required" | V | S4 |
| OpenSSL dependency | OpenSSL 3.0 or newer is required only if liboqs is to use OpenSSL for symmetric primitives such as AES and SHA-2. | V | S4 |
| Post-quantum algorithm support | See section 3.1. | V | S4 |
| Production suitability statement | Verbatim in S4: "**WE DO NOT CURRENTLY RECOMMEND RELYING ON THIS LIBRARY IN A PRODUCTION ENVIRONMENT OR TO PROTECT ANY SENSITIVE DATA.** This library is meant to help with research and prototyping." | V | S4 |
| Audit status | S4 states the library "has not received the level of auditing and analysis that would be necessary to rely on it for high security use." | V | S4 |
| Support limitations | S4: "This project is not commercially supported." Best-effort contributions by academic and volunteer contributors. | V | S4 |
| Known integration limitations | S4 "Platform limitations": not all algorithms are equally well supported on all platforms; not all compilers are equally well supported. The `sntrup761` implementation "is only included for interop testing." | V | S4 |
| Default build | S4: by default liboqs "is built supporting every algorithm in the table, including experimental ones." `OQS_ALGS_ENABLED` controls which algorithms are built. | V | S4 |
| Source verification mechanisms | Not verified. Per-algorithm upstream commit pins are listed in S4 (for example `pq-code-package/mlkem-native@d1b2fe7`). Signed-release or checksum mechanisms were not verified. | V (pins listed); U-8 (release verification) | S4 |
| Potential Rust integration approaches | Not evaluated. No Rust binding was inspected. | U-9 | — |

### 3.1 Algorithm support as stated in the liboqs README (snapshot 2026-12-04)

Tiers and maintenance status are quoted from the README table. "Tier 1 (Core)" and similar are the
project's own labels; their definitions are in `ALGORITHMS.md` (not fetched; U-10).

| Family | Algorithm | Standardization status (as stated) | Upstream maintenance (as stated) | OQS tier (as stated) |
|---|---|---|---|---|
| KEM | ML-KEM | Standardized by NIST, FIPS 203 | Actively maintained (`mlkem-native`) | Tier 1 (Core) |
| KEM | HQC | Selected by NIST for upcoming standardization | Actively maintained | Tier 2 (Supported) |
| KEM | FrodoKEM | Under ISO consideration | Best effort | Tier 2 (Supported) |
| KEM | Classic McEliece | Under ISO consideration | No active maintenance (per PQClean) | Tier 3 (Community) |
| KEM | BIKE | Not selected by NIST | TBD | Tier 3 (Community) |
| KEM | Kyber | Basis for ML-KEM; liboqs entry is pre-standard | Actively maintained (statement linked) | Tier 3 (Community) |
| KEM | NTRU, NTRU-Prime | Not selected by NIST | Actively maintained | Tier 3 (Community) |
| Signature | ML-DSA | Standardized by NIST, FIPS 204 | Actively maintained (`mldsa-native`) | Tier 2 (Supported) |
| Signature | SLH-DSA | Standardized by NIST, FIPS 205 | Best effort | Tier 3 (Community) |
| Signature | Falcon | Selected by NIST for upcoming standardization | TBD | Tier 3 (Community) |
| Signature | MAYO, CROSS, FAEST, MQOM, QR-UOV, SDitH, SNOVA, SQIsign, UOV | Under NIST consideration (various) | Various | Tier 3 (Community) |
| Stateful signature | LMS | Standardized by IRTF (RFC 8554); approved by NIST (SP 800-208) | Best effort | Tier 2 (Supported) |
| Stateful signature | XMSS | Standardized by IRTF (RFC 8391); approved by NIST (SP 800-208) | Best effort | Tier 2 (Supported) |

The README names the NIST documents for ML-KEM, ML-DSA, and SLH-DSA as FIPS 203, 204, and 205.
It states: "Names of algorithms standardized by NIST — ML-KEM, ML-DSA, and SLH-DSA — are stable; if
NIST changes the implementation details, liboqs will adjust." It also states: "All other names are
subject to change."

The README's security section also says: "caution is advised when deploying quantum-safe algorithms"
and recommends **hybrid** constructions for pre-standard deployment. NoKitty must not treat that
recommendation as a design decision; it is recorded here as an upstream statement.

### 3.2 liboqs integration questions for Agent 03

1. Is liboqs a **research-only** dependency, or will any runtime path depend on it? The upstream
   project's own production statement is negative. This is the central open architectural question.
2. Which algorithms are in scope, given that only ML-KEM (Tier 1) and ML-DSA (Tier 2) are standardized and
   actively maintained among the families listed above?
3. Build configuration: `OQS_ALGS_ENABLED` must restrict the build to the intended set. Is that restriction
   acceptable to Agent 03 as a configuration control?
4. Whether to use liboqs's own OpenSSL 3 provider (`oqs-provider`, referenced in S4, not fetched; U-11)
   or call liboqs directly.

## 4. Licensing summary for provider integration

| Component | License | Effect on NoKitty (Apache-2.0) | Status |
|---|---|---|---|
| OpenSSL | Apache-2.0 | Compatible with Apache-2.0. Notice and license-text obligations apply on distribution. | Not incorporated |
| liboqs | MIT | Compatible with Apache-2.0 for inclusion. Notice obligation applies. | Not incorporated |
| liboqs subcomponents | Multiple (see S4) | Each must be checked individually; several are public domain or CC0, some Apache-2.0, some BSD-3-Clause. | Not incorporated |
| Export controls on cryptographic software | Not reviewed in this report. | Owner legal review required (see `docs/legal/LICENSING.md`). | Open (U-12) |

Compatibility statements above concern license text only. They are not legal advice and are not legal clearance.

## 5. Unresolved items

| ID | Item | Required action | Owner |
|---|---|---|---|
| U-1 | OpenSSL release-support policy and end-of-life dates | Retried 2026-12-04: `openssl-library.org` and `docs.openssl.org` refused by the egress proxy (HTTP 403, host not allowed). GitHub `VERSION_STRATEGY` paths returned 404. `SUPPORT.md` on `master` fetched; it contains no release-support dates. Requires owner decision on network allowlist. | Owner (network allowlist), then Agent 01 |
| U-2 | OpenSSL component-level licenses | Enumerate from source at incorporation time | Agent 01 at incorporation |
| U-3 | OpenSSL build prerequisites (Perl version, compiler minimums) | Read `NOTES-UNIX.md` and `NOTES-PERL.md` | Agent 02 when integrating |
| U-4 | OpenSSL PQC algorithm exposure per release | Read release notes and provider documentation for the selected baseline | Agent 03 |
| U-5 | OpenSSL known integration limitations | Review upstream issue tracker and provider documentation | Agent 03 |
| U-6 | OpenSSL source and release signature verification | Obtain signature/checksum files from `openssl-library.org/source/` | Agent 01 at integration |
| U-7 | Current liboqs release tags | Read the GitHub releases list | Agent 01 when network allows |
| U-8 | liboqs release verification mechanism | Check release assets and documentation | Agent 01 |
| U-9 | Rust binding approaches | Evaluate existing bindings or an owned FFI layer | Agent 03 decides; Agent 02 evaluates |
| U-10 | Definitions of liboqs tiers | Read `ALGORITHMS.md` | Agent 03 |
| U-11 | liboqs OpenSSL 3 provider (`oqs-provider`) status | Read its repository | Agent 03 |
| U-12 | Cryptographic export obligations for the project | Owner legal review | Project owner |
| U-13 | OpenSSL FIPS module validation status and applicability | Confirm on NIST CMVP listing | Agent 03 |

None of these items blocks M0 foundation work. Each blocks the corresponding provider integration.

## 6. Blockers and constraints at this time

- No provider is a dependency. M0 does not require either provider to build or test.
- Network restrictions in this environment prevented verification of U-1, U-6, U-7, and parts of U-3 and U-10.
- The upstream liboqs statement (section 3) is a hard constraint on any runtime use of liboqs.
  Any runtime use requires an approved architecture decision that addresses it.

## 7. Items deliberately not claimed

- No NoKitty FIPS status.
- No post-quantum security level for any NoKitty construction.
- No interoperability with any OpenSSL or liboqs build.
- No benchmark or performance figure.
- No algorithm-selection recommendation.
