# Standards Register

| Field | Value |
|---|---|
| Author | Agent 03 |
| Status | PROPOSED (pending owner acceptance). Re-verify before every release (H-9, NK-VERIFY-040). |
| Date | 2026-12-04 |
| Scope | Every standard, specification, draft and upstream artifact that a NoKitty specification relies on or deliberately excludes |

## 0. How to read this register

**Document types are kept distinct.**

| Type | Status |
|---|---|
| FIPS | Federal standard |
| NIST SP | Recommendation |
| NIST IR / CSWP | Report |
| RFC | Standards Track, Informational or Experimental, as stated |
| Internet-Draft | **Not** a standard. Expires. Always cited with its revision number. |
| IRTF draft | Research-group work, not IETF consensus |

No Internet-Draft is ever cited as an RFC.

**Verification methods.** Each entry records how its status was established in this session.

| Code | Method | Confidence |
|---|---|---|
| **P** | Primary source fetched and read in this session | High |
| **S** | Web-search results that quote or link the primary source (title, number, date). The primary site was not fetched, because `csrc.nist.gov`, `rfc-editor.org`, `datatracker.ietf.org` and `openssl-library.org` were unreachable through the session proxy. | Medium. Re-verify at the primary source. |
| **G** | Upstream git repository (tags, NEWS, README, source), read by Agent 02 or Agent 03 | High for the facts read |
| **C** | Crate source code from crates.io, read in this session | High |
| **K** | Model knowledge, not independently verified in this session | Low. Must be verified before reliance. |
| **U** | Unverified or unknown | — |

**Usage codes.**

| Code | Meaning |
|---|---|
| N | Normative for v0.1 (NoKitty conforms to it) |
| I | Informative (guidance consulted) |
| D | Deferred (relevant to a later release) |
| X | Explicitly excluded in v0.1 |

## 1. NIST FIPS

| Standard | Title (short) | Status as verified | Method | Usage | Where used |
|---|---|---|---|---|---|
| FIPS 203 | ML-KEM | Final, 2024-08-13. A reported issue/errata note dated 2025-11-17 was seen in search results; its content was not read. | S | N | `KEY_ESTABLISHMENT.md` (U-KEM-1) |
| FIPS 204 | ML-DSA | Final, 2024-08-13. Errata reported revised 2026-07-31; content not read. | S | N | `DIGITAL_SIGNATURES.md` (U-SIG-1) |
| FIPS 205 | SLH-DSA | Final, 2024-08-13 | S | D (v0.2) | `ALGORITHM_REGISTRY.md` |
| FIPS 206 | FN-DSA (Falcon-based) | Under development; no final standard verified | S | X | Falcon is not registered (→ Unknown → denied) |
| FIPS 197 | AES | FIPS 197-upd1, 2023-05-09 | S | N | `AUTHENTICATED_ENCRYPTION.md` |
| FIPS 180-4 | SHA-2 | Final. NIST announced (2023) a decision to revise to 180-5. | S | N | Registry |
| FIPS 202 | SHA-3, SHAKE | Final. Decision to update announced 2025-03-12. | S | N | Registry |
| FIPS 198-1 | HMAC | Final (2008) | K | N (via HKDF) | `KEY_DERIVATION.md` |
| FIPS 140-3 | Module validation | Final | K | X | No FIPS claim (`SECURITY_CLAIMS.md`) |

## 2. NIST Special Publications

| Standard | Status as verified | Method | Usage | Note |
|---|---|---|---|---|
| SP 800-38D | Final (2007). Rev. 1 is at pre-draft stage; second call for comments 2026-06-01, which discusses a wider-block variant (wGCM). | S | N | Nonce limits §8.3, tag lengths §5.2.1.2 |
| SP 800-56A Rev. 3, 56B Rev. 2, 56C Rev. 2 | Final. Decision announced 2026-01-06 to update 56A and revise 56C. | S | I | HKDF is used per RFC 5869. NoKitty claims no SP 800-56C conformance. |
| SP 800-57 Part 1 | Rev. 5 final; Rev. 6 initial public draft 2025-12-05 | S | I | Lifecycle states (`KEY_LIFECYCLE.md`) |
| SP 800-90A | Rev. 1 final; Rev. 2 pre-draft | S | I | Provider DRBG (U-RND-2) |
| SP 800-90B | Final (2018) | S | I | Entropy sources (provider/OS) |
| SP 800-90C | Final, 2025-09-25 | S | I | **No conformance claim** (`RANDOMNESS.md`) |
| SP 800-227 | Final, 2025-09-18 (KEM recommendations) | S | I | KEM usage guidance |
| SP 800-208 | Final (stateful hash-based signatures) | S | X | LMS/XMSS not in scope |
| SP 800-232 | Final, 2025-08-13 (Ascon) | S | X | Not in registry |
| SP 800-185 | Rev. 1 initial public draft 2026-10-08 | S | X | cSHAKE/KMAC not used |

## 3. NIST reports

| Document | Status | Method | Usage |
|---|---|---|---|
| NIST IR 8547 | Final, 2026-10-27. Transition to PQC: quantum-vulnerable algorithms deprecated after 2030 and disallowed after 2035 (as summarized in search results). | S | I: basis for X25519 Disabled and Ed25519 LegacyReadOnly |
| NIST IR 8545 | Fourth-round report; HQC selected (2025-03-11) | S | D: HQC is not standardized yet |
| CSWP 39 | "Considerations for Achieving Crypto Agility: Strategies and Practices", final 2025-12-19; update 1 on 2026-06-29 | S | I (`CRYPTO_AGILITY.md`) |
| PQC Call for Proposals (2016) | Security categories 1–5 | K | N (`MATHEMATICAL_SECURITY_MODEL.md` §2) |

## 4. IETF RFCs

| RFC | Title (short) | Category / status | Method | Usage |
|---|---|---|---|---|
| RFC 2119, RFC 8174 | Requirement keywords | BCP 14 | K | N |
| RFC 5869 | HKDF | Informational | S | N |
| RFC 5958 | Asymmetric Key Packages (PKCS#8 v2) | Standards Track; obsoletes RFC 5208 | S | N |
| RFC 5280 | X.509 / SPKI | Standards Track | K | N (SPKI structure only) |
| RFC 7468 | Textual encodings (PEM) | Standards Track | K | N |
| RFC 9881 | ML-DSA in X.509 | Published October 2025 (S). ASN.1 module and example keys read from the working group's source, `lamps-wg/dilithium-certificates` (G, 2026-12-04). | S, G | N (`KEY_FORMATS.md`) |
| RFC 9935 | ML-KEM in X.509 | Published March 2026 (S). ASN.1 module and example keys read from `lamps-wg/kyber-certificates` (G, 2026-12-04). | S, G | N |
| RFC 9936 | ML-KEM in CMS | Published March 2026 | S | D (`ENCRYPTED_DATA_FORMATS.md`) |
| RFC 9909 | SLH-DSA in X.509 | Published December 2025 | S | D |
| RFC 9629 | CMS KEMRecipientInfo | Published | K | D |
| RFC 7748 | X25519/X448 | Informational | S | X (Disabled) |
| RFC 8032 | EdDSA | Informational | S | X (LegacyReadOnly, unused in v0.1) |
| RFC 8410 | Ed25519/X25519 in X.509 | Standards Track | K | Test data only (OID encodings in `oid.rs`) |
| RFC 8017 | PKCS #1 | Informational | K | Test data only (SHA-256 OID bytes in `oid.rs`) |
| RFC 9180 | HPKE | Informational | S | D |
| RFC 10024 | X25519MLKEM768 for TLS 1.3 (as reported, August 2026) | Reported published | S | X (TLS is out of scope; informs `HYBRID_CRYPTOGRAPHY.md`) |

The RFC numbers 9881, 9935, 9936, 9909 and 10024 are recorded from search results (method S). They
MUST be confirmed on `rfc-editor.org` before v0.1 is tagged (H-9). If a number is wrong, the format
specification still stands, because NoKitty's encodings are tested against OpenSSL's output (Level 4),
but the citation must be corrected.

## 5. Internet-Drafts and IRTF work (not standards)

| Draft | Revision seen | Method | Usage |
|---|---|---|---|
| draft-ietf-lamps-pq-composite-sigs | -19 (reported in the RFC Editor queue) | S | D: composite signatures after RFC publication |
| draft-ietf-lamps-pq-composite-kem | -23 | S | D |
| draft-connolly-cfrg-xwing-kem | -11 (independent stream) | S | Research only (`x25519-ml-kem-768` is ResearchOnly) |
| draft-ietf-hpke-pq | -05 | S | D (v0.3 envelope candidate) |
| draft-irtf-cfrg-hybrid-kems | -12 | S | I (combiner analysis) |

## 6. Test-vector and data sources

| Source | Status | Method | Usage |
|---|---|---|---|
| NIST ACVP-Server, `gen-val/json-files` | Public repository with NIST notice | S | N: primary KAT source (`VERIFICATION_STRATEGY.md` §4) |
| OpenSSL `test/recipes/30-test_evp_data` at tag `openssl-4.1.1` | Apache-2.0 | G (Agent 02) | Secondary vectors |
| NIST CSOR algorithm registration (OIDs 2.16.840.1.101.3.4.*) | Registry | K, plus external encodings tested | N: OID table; re-verify (H-9) |
| C2SP Wycheproof | Public | U for ML-KEM/ML-DSA coverage | Optional |
| IETF LAMPS WG example keys (`lamps-wg/dilithium-certificates` `examples/`, `lamps-wg/kyber-certificates` `example/`), fetched 2026-12-04 from the `main` branch; commit not resolved (GitHub API for that organization unreachable); per-file SHA-256 in `key_formats.rs` | IETF contribution (BCP 78) | G | N: key-format vectors (seed-only DER reproduced exactly; header octets only for SPKI, `expandedKey`, `both`) |

## 7. Upstream implementations (version facts)

| Artifact | Fact | Method | Usage |
|---|---|---|---|
| OpenSSL 3.5 | First line with ML-KEM, ML-DSA, SLH-DSA (test data gated `>=3.5.0`); 3.5.0 released 2025-04-08; LTS with EOL 2030-04-08 (endoflife.date data, official page unreachable); latest seen 3.5.10 | G (Agent 02) + S | N: accepted range [3.5.0, 3.6.0) |
| OpenSSL 3.6 | 3.6.0 2025-10-01; EOL 2026-11-01 (as reported) | G + S | X: rejected |
| OpenSSL 4.0 / 4.1 | 4.0.0 2026-04-14; 4.1.0 2026-10-23; 4.1.1 2026-12-01 | G (Agent 02) | N: accepted ranges [4.0.0, 4.1.x] |
| OpenSSL 3.0 | No PQC (system 3.0.13 checked) | G | X: rejected |
| CMVP certificate #5586 | Reported for the OpenSSL FIPS provider 3.5.9; scope not verified | S | X: no FIPS claim |
| liboqs 0.16.0 | Latest release (commit `5a1a854b…`); upstream production disclaimer; 0.17.0-rc1 seen | G (Agent 02) + S | Research only |
| `openssl` crate 0.10.82 / `openssl-sys` 0.9.118 | Seed import (`PKey::private_key_from_seed`, lib-ctx and property query aware), seed export (`seed_into`), `PkeyCtx::set_context_string`, all `cfg(ossl350)`. No safe encapsulate/decapsulate. `openssl-sys` declares `EVP_PKEY_encapsulate*`/`decapsulate*` but not `EVP_PKEY_CTX_new_from_pkey`. | C | N: binding choice (ADR-0101) |
| `oqs` / `oqs-sys` 0.11.0 | Bundles liboqs 0.13.0 | G (Agent 02) | X: banned |
| `openssl-src` | Vendored 3.5 lags upstream patch releases | S | X for release builds (H-3) |

## 8. Security advisories consulted

| Advisory | Affected | Method | Relevance |
|---|---|---|---|
| CVE-2025-15469, CVE-2026-2673 | OpenSSL application/TLS code (as reported) | S | No NoKitty code path affected; recorded for H-3 version floor review |
| CVE-2024-36405 (secret-dependent timing in Kyber decapsulation introduced by some Clang optimization levels, as reported), CVE-2024-54137, CVE-2025-48946, CVE-2025-52473 | liboqs (various) | S | Reinforce research-only classification |
| Agent 02 finding F1 | liboqs 0.16.0 SLH-DSA verify over-reads signatures shorter than n bytes (reads R before the length check) | G (reproduced by Agent 02; bounded by Agent 03, `research/provider-probes/evidence/short-sig-guard-page.txt`) | Fixed upstream in public by upstream commit `98e0db3c` (liboqs PR #2587, merged 2026-11-24; first tag `0.17.0-rc1`); not yet in a final release. No report needed (`SECURITY_CLAIMS.md` §6). |

## 9. Maintenance

- **Owner:** Agent 03 for content; Agent 01 runs H-9, the CI reminder to re-verify method-S and
  method-K entries before a release.
- **Trigger events:** new FIPS or SP final; RFC publication of a draft in §5; OpenSSL release-line change;
  new advisory against a pinned component.
- Every change to a row records the method used. An entry is never upgraded from S or K to P without
  the primary source having been read.
