# Security Limitations

Status: current for `main` as of 2026-12-06. This document records **present** limitations. It
does not state speculative guarantees.

Sources: the residual risks in [THREAT_MODEL.md](../../THREAT_MODEL.md) §8 and the claim rules in
[SECURITY_CLAIMS.md](SECURITY_CLAIMS.md), as `specifications/RELEASE_V0_1.md` S15 requires. Where
this document and those two disagree, the more restrictive statement applies.

## 1. Present functionality

The `nokitty` library and CLI perform real cryptographic operations: ML-KEM-768/1024 key
generation, encapsulation and decapsulation; ML-DSA-65/87 key generation, signing and verification;
SHA-2 and SHA-3 digests; HKDF; and AES-256-GCM. **Every primitive is executed by OpenSSL.** OpenSSL
must be 3.5.x or 4.0/4.1 at runtime, and any other version is refused at initialization.

NoKitty's own code is the policy engine, the algorithm registry, input validation, the DER, SPKI,
PKCS#8, PEM and OID codecs, the error contract, and secret containment in Rust memory.

The CLI reads and writes key, signature, ciphertext and shared-secret files that you name. Private
key and secret files are created with mode 0600 using `O_CREAT | O_EXCL`. Private key files with
any group or other permission bit set are refused. The CLI does not access the network.

Maturity: **M-0, Experimental development** ([SECURITY_CLAIMS.md](SECURITY_CLAIMS.md) §2).

## 2. Limitations of the current code

| ID | Limitation | Consequence | Source |
|---|---|---|---|
| SL-1 | No independent cryptographic review of any NoKitty code. | No security property has external review. Do not use NoKitty to protect sensitive data. | TM R-2 |
| SL-2 | Not FIPS validated. A provider's CMVP certificate does not transfer to NoKitty. | Do not use NoKitty where FIPS validation is required. | Claims §4.1 |
| SL-3 | No claim of being "quantum-proof" or of resistance to future cryptanalysis, AI-assisted or otherwise. The lattice assumptions behind ML-KEM and ML-DSA are younger than those behind RSA and ECC. | The permitted claim is only "uses the NIST-standardized algorithms ML-KEM (FIPS 203) and ML-DSA (FIPS 204)". | TM R-7, Claims §4.2–4.3 |
| SL-4 | Memory disclosure to a privileged local attacker is out of scope. Zeroization covers Rust-owned buffers only, not copies inside OpenSSL, swap, core dumps or registers. | Never describe NoKitty as "zeroizes all secrets". | TM R-1, R-5 |
| SL-5 | Side-channel behavior (timing, cache) is inherited from OpenSSL and is not tested by NoKitty. | No constant-time claim is made. | TM R-3 |
| SL-6 | DRBG fork safety rests on a documented provider assumption (C-4). One fork test exists, but this is not proof. | Avoid forking after `Context` initialization in security-relevant code. | TM R-4 |
| SL-7 | There is no public-key authentication (PKI, trust anchors). | Applications must bind keys to identities themselves. | TM R-8 |
| SL-8 | Blocking CI runs on Linux x86-64 (Ubuntu 24.04) only. Linux AArch64 (Ubuntu 24.04) runs the native provider suite as a non-blocking job: first green run 48253460129, 280 mandatory tests passed on OpenSSL 3.5.10. macOS arm64 is non-blocking; it passed on `main` at `1cc83b5` (CI run 48642823159, 2026-12-10). | Behavior on Windows is untested; macOS is tested only on arm64 with OpenSSL 3.5.10 and outside the blocking gate; AArch64 is tested only on OpenSSL 3.5.10 and outside the blocking gate. | TM R-6 |
| SL-9 | Hand-written decoders (DER, PEM, OID) are covered by unit, negative and property tests and by fuzz targets, but have no long-running fuzzing campaign. | Robustness on arbitrary input is not claimed (SECURITY_CLAIMS §3 requires Level-6 fuzzing duration and corpus). | Claims §3 |
| SL-10 | The OpenSSL FFI boundary relies on 5 hand-written `unsafe impl Send/Sync` (4 more in the research `nokitty-oqs` crate) and 61 `unsafe` blocks, reviewed in `FFI_REVIEW.md`. The provider and facade tests, including multi-threaded stress tests on one shared `Context`, pass under AddressSanitizer with leak detection and under ThreadSanitizer with a rebuilt std and a TSan-instrumented OpenSSL 3.5.10 (`ACCEPTANCE.md` B3, B4). Two of the five declarations rest on general guidance in openssl-threads(7), not on a statement about the specific object (`UNSAFE_INVENTORY.md` T-1, T-2). A sanitizer run shows the absence of reports for the interleavings that occurred, not the absence of races. One libcrypto race (T-5) is suppressed; it is not reachable through the provider. | Concurrent use is tested, not proven. Results cover Linux x86-64 and OpenSSL 3.5.10 only. | `UNSAFE_INVENTORY.md` |
| SL-11 | The SBOM lists Cargo components only. There is no cryptographic inventory (CBOM). | Cryptographic assets are not enumerated by tooling. | — |
| SL-12 | No supported production release exists, and the API is not stable. | Behavior and interfaces may change without notice. | Claims §2 |
| SL-13 | GitHub private vulnerability reporting is disabled and no security contact is designated (owner action B-2; rechecked 2026-12-10). | There is no confirmed private reporting route; `SECURITY.md` records the state. | — |
| SL-14 | `nokitty assess` reads declared fields only: it verifies no signature, builds no chain, checks no revocation, and has not been fuzzed or independently reviewed. Its thresholds are cited from memory and await reviewer confirmation (`docs/development/ASSESSMENT.md` §4). | A clean report is not a statement that a certificate or key is trustworthy or secure. | — |

## 3. Limitations of the upstream providers (as stated by upstream)

These are upstream statements, recorded from `docs/development/PROVIDER_READINESS.md`. They are not
NoKitty claims.

- liboqs: "WE DO NOT CURRENTLY RECOMMEND RELYING ON THIS LIBRARY IN A PRODUCTION ENVIRONMENT OR TO
  PROTECT ANY SENSITIVE DATA." NoKitty uses liboqs only behind the non-default `research-oqs`
  feature, and it is never part of the default build (`scripts/check-no-research.sh`).
- OpenSSL: the FIPS module status must be confirmed independently. NoKitty makes no FIPS claim.

## 4. Developer-facing controls (not security properties)

- The lint policy and test suite are code-quality controls. Passing CI does not establish
  cryptographic security.
- GitHub Actions run with read-only repository permissions, pin every action by commit SHA, and do
  not use `pull_request_target`.
- Dependabot opens pull requests, and a human reviews each one.

## 5. When this document changes

This document changes when a limitation is resolved with evidence or a new one is found. A
limitation is never removed without verification evidence recorded in `ACCEPTANCE.md`.
