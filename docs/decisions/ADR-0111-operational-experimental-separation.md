# ADR-0111: Separation of operational and experimental cryptography

- **Status:** Proposed (Agent 03 recommendation; owner acceptance required; an agent does not accept its own ADR)
- **Date:** 2026-12-04
- **Author:** Agent 03 (cryptographic architecture)
- **Review required from:** owner; Agent 01 (CI enforcement)

## Context

liboqs is valuable for cross-implementation testing (Agent 02 executed ML-KEM/ML-DSA/SLH-DSA interop
with OpenSSL) but carries an upstream production disclaimer. It also has defects relevant to
in-process use:

- F1: SLH-DSA verify ignores `signature_len`;
- F2: RNG failure calls `exit`;
- F3: no buffer-length validation;
- F7: static co-linking with `libcrypto.a` fails.

ADR-0006 (owner-accepted) classifies the project as experimental development; this ADR separates
*experimental cryptography* inside it.

## Decision

1. liboqs is a **research-class provider** in `nokitty-oqs`. It is reachable only through the non-default
   feature `research-oqs` of `nokitty`.
2. Research algorithms are RESEARCH_ONLY in the registry. They execute only under research-mode
   policies, which form separate lineages.
3. Research builds link liboqs dynamically (F7), compiled `OQS_ALGS_ENABLED=STD`, `OQS_USE_OPENSSL=OFF`.
4. Research tools that use liboqs run as separate processes from any operational component (F1, F2).
5. Every liboqs call is preceded by exact-length validation (F1, F3).
6. CI checks (H-5, H-6) prove the absence of research code from release builds.

## Alternatives considered

1. **Exclude liboqs entirely.** Rejected: it loses independent cross-implementation evidence (Level 4b).
2. **liboqs as a fallback provider.** Rejected: fallback is prohibited (NK-INV-003), and liboqs is not production-grade.
3. **In-process research provider without process isolation.** Rejected for tools: F2 can terminate the
   host process. Acceptable inside test binaries only.
4. **Use oqs-provider inside OpenSSL.** Rejected: it would bring research code into the operational
   library context. The private context and property query exist precisely to prevent this.

## Rationale

Preserve research value with zero operational exposure, enforced by types (classes, modes), build features and CI.

## Security implications

NK-INV-004, NK-INV-019; T-05, T-27, T-28.

## Compatibility implications

Research APIs are unstable (`PUBLIC_API.md` §1).

## Licensing implications

liboqs MIT plus subcomponent licenses; a per-file audit is needed before any redistribution of research builds (H-14).

## Verification

`nk_inv_004_research_cannot_enter_operational`; H-4, H-5, H-6.

## Consequences

NK-CRYPTO-057, NK-ARCH-009; `research/RESEARCH_CHARTER.md` RC-1..RC-6.

## Reconsideration conditions

If liboqs removes its production disclaimer and fixes F1–F3, it could be re-evaluated as a second operational provider, through a new ADR with full Level 3–6 evidence.

## Review requirements

Owner acceptance; Agent 01 implements H-4..H-6.
