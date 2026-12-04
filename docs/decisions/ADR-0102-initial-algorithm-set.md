# ADR-0102: Initial algorithm set and classifications

- **Status:** Proposed (Agent 03 recommendation; owner acceptance required; an agent does not accept its own ADR)
- **Date:** 2026-12-04
- **Author:** Agent 03 (cryptographic architecture)
- **Review required from:** owner

## Context

PROMPT CODE 003 requires an initial algorithm set and a classification model. Standards status
(`docs/architecture/STANDARDS_REGISTER.md`): FIPS 203/204/205 final 2024-08-13; FIPS 206 not final;
hybrid constructions are RFC only for TLS (RFC 10024, as reported) or are Internet-Drafts; NIST IR 8547
deprecates quantum-vulnerable public-key algorithms after 2030 and disallows them after 2035.

## Decision

Registry `nokitty-registry-v0.1.0` (`specifications/ALGORITHM_REGISTRY.md` §3, `registry.rs`):

- **Approved, in the default policy:** ML-KEM-768, ML-KEM-1024, ML-DSA-65, ML-DSA-87 (pure), AES-256-GCM,
  SHA-256/384/512, SHA3-256/512, HKDF-SHA-256/384/512.
- **Approved-restricted:** ML-KEM-512, ML-DSA-44, SHAKE128, SHAKE256.
- **Disabled (release scope):** HashML-DSA, all SLH-DSA, X25519.
- **Legacy read-only:** Ed25519.
- **Research-only:** `x25519-ml-kem-768`.
- **Unknown, therefore denied:** everything else, including FN-DSA/Falcon, HQC and every non-NIST PQ
  algorithm.

The default profile uses `min_category = 3`. The strict profile uses 5.

## Alternatives considered

1. **Include SLH-DSA in v0.1.** Deferred, not rejected: Agent 02 has keygen KATs only, with no signing KATs
   (Findings §2.3), and the v0.1 scope is frozen. Target v0.2.
2. **Default to category 1 (ML-KEM-512, ML-DSA-44).** Rejected: the thinnest margin, for a project whose
   purpose is long-term resilience. Kept as restricted for interoperability.
3. **Approve X25519MLKEM768 as a general hybrid.** Rejected: its RFC specifies it for TLS 1.3 only.
   Outside TLS it would be an improvised combiner (`HYBRID_CRYPTOGRAPHY.md`).
4. **Include classical signatures (Ed25519) as Approved.** Rejected: quantum-vulnerable (NIST IR 8547).
   Read-only classification allows future verification of legacy artifacts.

## Rationale

Only final FIPS algorithms are executable, and the defaults are category 3 or above. Everything else is
fail-closed. Classification bases (Security / ReleaseScope / NoFinalSpecification) record *why* an
algorithm is not approved, so that reclassification is evidence-driven.

## Security implications

Minimal executable set; no quantum-vulnerable producing operation; no research algorithm in operational policies.

## Compatibility implications

Interoperable with RFC 9881/9935 encodings and OpenSSL ≥ 3.5. No classical fallback, so peers without PQC cannot interoperate (by design).

## Licensing implications

No licensing consequence. Patent note for ML-KEM: `IP_AND_LICENSING_ARCHITECTURE.md` §2.

## Verification

`registry::tests::*` (classification snapshot, defaults only Approved, quantum-vulnerable never Approved); Level 3 KATs for every executable algorithm.

## Consequences

NK-CRYPTO-001..036. Raising any classification later needs an ADR plus evidence (`ALGORITHM_REGISTRY.md` §6).

## Reconsideration conditions

- SLH-DSA signing KATs and interop evidence exist (v0.2).
- FIPS 206 becomes final.
- A hybrid KEM is published as a general-purpose RFC.
- Cryptanalysis reduces the margin of an approved parameter set.

## Review requirements

Owner acceptance of the registry and of the default category floor.
