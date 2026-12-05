# Security Claims and Maturity

| Field | Value |
|---|---|
| Author | Agent 03 |
| Status | PROPOSED (pending owner acceptance). Complements Agent 01's `SECURITY_LIMITATIONS.md` (what is *not* true) by defining what *may* be claimed and on what evidence. |
| Date | 2026-12-04 |
| Covers | PROMPT CODE 003 §53 (maturity and claims) |

## 1. Principle

A security claim is a statement that a property holds. NoKitty makes a claim only if:

- the property is precisely stated;
- the evidence is of the required type (§3);
- the evidence is recorded and reproducible;
- the claim names its assumptions (`THREAT_MODEL.md` §4) and limits.

Absence of a claim means "not established". It never means "false".

## 2. Maturity levels

| Level | Name | Entry criteria | Permitted wording |
|---|---|---|---|
| M-0 | Experimental development | ADR-0006 (owner-accepted). No release obligations. | "experimental", "unreviewed", "do not use to protect sensitive data" |
| M-1 | Development preview | All `RELEASE_V0_1.md` §1 criteria evidenced; owner authorization | "development preview"; individual verified properties, each with its evidence reference |
| M-2 | Reviewed beta | M-1, plus independent cryptographic review of `nokitty-core` and the provider binding with findings closed, plus Level-6 fuzzing in CI for ≥ 90 days without open crash findings | "reviewed by <reviewer>, <date>, <scope>" |
| M-3 | Production candidate | M-2, plus a stable API (SemVer ≥ 1.0), documented security-update process, supported-platform matrix in CI, and an owner decision | "production candidate for <platforms>" |

**v0.1 ships at M-0** (`RELEASE_V0_1.md`). It reaches M-1 only when the owner authorizes the release
against evidence. No level is skipped. A level is never claimed for a subset of the product without
naming the subset.

## 3. Claim types and required evidence

| Claim type | Example | Required evidence | Not sufficient |
|---|---|---|---|
| Functional conformance | "ML-KEM-768 encapsulation matches FIPS 203 for the ACVP encapDecap vectors at revision R" | Level 3 run, provenance manifest, commit | Self-consistency round trips |
| Interoperability | "NoKitty SPKI for ML-DSA-65 is parsed by OpenSSL 4.1.1 `pkey`" | Level 4 recorded output | Spec reading |
| Negative behavior | "Tampered GCM ciphertexts yield `AuthenticationFailed` and no plaintext" | Level 5 tests asserting exact kinds | "Errors are returned" |
| Decision-logic property | "No provider call without a grant" | Level 2 invariant tests, compile-fail tests; Level 7 where available | Code review alone |
| Robustness | "DER parser does not panic on arbitrary input" | Level 6 fuzzing duration and corpus | Unit tests |
| Cryptographic security | "IND-CCA2" | Cite the standard and the literature. The claim is about the *algorithm*, conditional on assumptions A1–A3. | Any NoKitty test |
| Side-channel resistance | "Constant-time" | Level 8 evaluation by qualified reviewers | Inherited reputation of the provider |
| Validation or certification | "FIPS 140-3 validated" | A certificate naming NoKitty's module | A provider's certificate |

## 4. Claims prohibited at every level until explicitly established

1. "FIPS validated", "FIPS compliant" or "FIPS certified" for NoKitty. A provider's CMVP certificate (for example
   the reported #5586 for the OpenSSL FIPS provider 3.5.9, scope unverified) does not transfer.
2. "Quantum-proof", "quantum-safe" or "unbreakable". Permitted instead: "uses the NIST-standardized
   post-quantum algorithms ML-KEM (FIPS 203) and ML-DSA (FIPS 204)", plus the category.
3. "Resistant to AI-assisted cryptanalysis" (`AI_RESEARCH_BOUNDARY.md` §3).
4. "Audited" or "reviewed" without naming the reviewer, date and scope.
5. "Production-ready" below M-3.
6. "Secure" without an object and a notion ("secure against what, under which model").
7. Any claim about liboqs-backed functionality beyond "research use" (upstream disclaimer).
8. "Zeroizes all secrets" (residual risk R-1).

## 5. Wording rules for documentation and CLI output

- State algorithms by their standard names and parameter sets.
- Cite the evidence file or test name next to each verified property in release notes.
- The CLI help text keeps Agent 01's maturity statement ("Experimental development … Do not use NoKitty
  to protect sensitive data") until M-1. At M-1 it changes to the M-1 wording, together with a link to
  `SECURITY_LIMITATIONS.md`.

## 6. Vulnerability findings in dependencies

| Finding | Component | Status | Decision needed |
|---|---|---|---|
| F1 (Agent 02) | liboqs 0.16.0 SLH-DSA (pure) verify reads the n-byte randomizer R from the signature before it checks `signature_len`. A signature shorter than n bytes (16 for the 128-bit sets) is over-read by up to n bytes; with an unmapped buffer this is a SIGSEGV. Signatures shortened by 1 or 100 bytes are rejected without an over-read. | Reproduced by Agent 02 (`research/provider-probes/tools/short_sig_experiment.sh`). Bounded by Agent 03 on 2026-12-05 with a guard-page test (`tools/short_sig_guard_page.c`, `research/provider-probes/evidence/short-sig-guard-page.txt`). | **Already fixed upstream, in public:** upstream commit `98e0db3c` (liboqs PR #2587, merged 2026-11-24; first tag `0.17.0-rc1`), which takes the slhdsa-c fix (pq-code-package/slhdsa-c#48). The guard-page test shows no over-read at liboqs `main` `c6afe36`. No private report is needed; the 2026-12-04 decision to file one is superseded because the fix is public. Still affects the 0.16.0 release, which NoKitty's research pin uses; the wrapper's exact-length check prevents the call. |

NoKitty is not exposed in its operational build (liboqs is research-only, and every FFI entry point
checks exact lengths first). That does not reduce the upstream obligation.

## 7. Maintenance

- This document is updated whenever a maturity level changes, a claim is added, or a prohibited claim
  is found in any project text.
- Agent 01's CI MAY grep public documentation for the prohibited phrases in §4 (proposal; not required for v0.1).
