# Intellectual-Property and Licensing Architecture

| Field | Value |
|---|---|
| Author | Agent 03 (cryptographic architecture view) |
| Status | PROPOSED (pending owner acceptance). **Engineering analysis, not legal advice.** Agent 01 owns license verification (`docs/legal/LICENSING.md`). This document records the IP consequences of the cryptographic architecture so that they are decided, not discovered. |
| Date | 2026-12-04 |
| Covers | PROMPT CODE 003 §51 |

## 1. What NoKitty's architecture incorporates

| Item | How it enters NoKitty | License (as recorded) | Distribution consequence |
|---|---|---|---|
| OpenSSL 3.5 / 4.x | Linked at build time (dynamic by default) | Apache-2.0 (Agent 02 verified `LICENSE.txt` at tag 4.1.1) | Compatible with Apache-2.0. Binary distributions that bundle `libcrypto` must carry its license and NOTICE (S17). |
| `openssl` crate | Cargo dependency | Apache-2.0 | Compatible |
| `openssl-sys` crate | Cargo dependency | MIT | Compatible; notice required |
| `zeroize` | Cargo dependency | Apache-2.0 OR MIT | Compatible |
| liboqs 0.16.0 | Research feature only; never in a default build | MIT, with subcomponents under MIT / Apache-2.0 / ISC (mlkem-native), CC0 / Apache-2.0 (ML-DSA code), CC0 with BSD-3 and CRYPTOGAMS exceptions (XKCP), per the upstream README | Research builds that redistribute liboqs need a per-file audit (Agent 02 NK-PROV-006 gap; Agent 01) |
| NIST ACVP vectors | Test data | NIST notice; US-Government work (17 U.S.C. §105) as stated in the repository | Redistribution as test data is expected to be permitted; record the notice in the provenance manifest |
| OpenSSL test data (secondary vectors) | Test data | Apache-2.0 | Attribution in the provenance manifest |
| RFC text and examples | Cited, test vectors | IETF Trust legal provisions | Code components in RFCs are available under the Revised BSD License per the IETF Trust's provisions. Short test vectors are copied with attribution. |

## 2. Patent considerations for the algorithm set

NoKitty implements no algorithm itself. It calls OpenSSL. Patent exposure is nonetheless a property of the
algorithms it chooses:

- **ML-KEM.** NIST's FIPS 203 process included announced patent agreements intended to allow royalty-free
  use of ML-KEM (as publicly reported during standardization in 2022). The agreements' exact terms
  were **not verified in this session**.
- **ML-DSA, SLH-DSA, AES, SHA-2, SHA-3, HKDF.** No known patent encumbrance is recorded here. This is
  "not known to this analysis", not a clearance.
- **Hybrid and composite constructions.** Not used in v0.1. Each candidate's IPR disclosures on the IETF
  datatracker must be checked before admission (`HYBRID_CRYPTOGRAPHY.md`).

Action: owner or counsel review (proposed item L-6 for `docs/legal/LICENSING.md`, to be added by Agent 01
if accepted).

## 3. Original project material

| Material | Status |
|---|---|
| Specifications, ADRs and threat model in this PR | Original work. Apache-2.0 with the repository (Agent 01's `LICENSE`, ADR-0005). |
| Reference model (`reference-models/nokitty-refmodel`) | Original code, Apache-2.0, `publish = false` |
| Research outputs | Original. Publication under the repository license unless the owner decides otherwise. |
| Branding | Excluded from Apache-2.0 (Agent 01, `branding/BRAND_GUIDELINES.md`). The architecture uses no third-party marks or imagery. |

The architecture introduces no proprietary component, no mandatory external service and no
closed-source dependency, consistent with the mission constraints.

## 4. Export control

Publishing open-source cryptographic source code and distributing compiled cryptographic functionality
may carry notification or classification obligations in some jurisdictions. This is Agent 01's open
item L-3 (owner and counsel). The architecture adds nothing that changes that analysis. ML-KEM and ML-DSA
are standard, publicly available algorithms.

## 5. Contributions

Contributor terms are governed by `CONTRIBUTING.md` (item L-5). Cryptographic contributions additionally
follow `research/RESEARCH_CHARTER.md` §3. No original algorithm becomes operational on a contributor's
assertion alone.
