# Hybrid Cryptography

| Field | Value |
|---|---|
| Author | Agent 03 |
| Status | PROPOSED (pending owner acceptance). **No hybrid construction is approved in v0.1.** |
| Date | 2026-12-04 |
| Registry | `x25519-ml-kem-768`: RESEARCH_ONLY (NoFinalSpecification). `x25519`: DISABLED (ReleaseScope). |

## 1. Why hybrids are considered at all

A hybrid KEM combines a post-quantum KEM with a classical one, so that the result is secure if *either*
component is secure. The motivation is risk R-7 (`THREAT_MODEL.md`): lattice assumptions have less
cryptanalytic history than discrete-logarithm assumptions. NIST IR 8547 accepts hybrids during the
transition period. They are a deployment choice, not a requirement.

## 2. Why no hybrid is approved in v0.1

| Candidate | Specification status (`STANDARDS_REGISTER.md`) | Assessment |
|---|---|---|
| X25519MLKEM768 for TLS 1.3 | RFC 10024 (reported) | Specified **for the TLS 1.3 key schedule**. The TLS transcript and key schedule supply the binding that makes simple concatenation sufficient there. NoKitty has no TLS, so using the TLS combiner outside TLS would be improvisation. |
| X-Wing | `draft-connolly-cfrg-xwing-kem-11` (independent-stream Internet-Draft) | Well-analyzed general-purpose KEM. Not an RFC; the draft can still change. Research-only. |
| Composite ML-KEM (LAMPS) | `draft-ietf-lamps-pq-composite-kem-23` | Internet-Draft. Deferred. |
| Composite ML-DSA (LAMPS) | `draft-ietf-lamps-pq-composite-sigs-19`, reported in the RFC Editor queue | Close to publication. Deferred to after the RFC is published. |
| Generic combiners (CFRG) | `draft-irtf-cfrg-hybrid-kems-12` | IRTF draft. Informative for analysis. |
| HPKE with PQ / hybrid KEMs | `draft-ietf-hpke-pq-05` | Internet-Draft. Envelope candidate (`ENCRYPTED_DATA_FORMATS.md`). |

Rule (registry `NoFinalSpecification` basis): NoKitty does not approve a construction whose
specification can still change in a way that breaks interoperability or security, and NoKitty does not
design its own combiner for operational use.

## 3. Security requirements for a future hybrid KEM

Any hybrid admitted to the registry MUST satisfy all of the following:

1. **Robust combiner.** The derived key depends on both shared secrets *and* on enough of the
   public context that the combination is IND-CCA2 secure if either component is. Concatenation then
   a KDF over the shared secrets alone is not robust in general. The combiner must bind the ciphertexts,
   or the public keys, as the chosen specification proves (the X-Wing design binds the X25519
   ciphertext and public key and relies on ML-KEM's own ciphertext binding).
2. **Specification and proof.** A published RFC (or an equivalent final standard) with a security
   analysis. No in-house combiner.
3. **Component isolation.** Component keys are generated for the hybrid only and never used alone
   (NK-INV-008).
4. **Classical-component validation.** X25519 all-zero or low-order outputs are rejected as the
   specification requires. Agent 02 observed OpenSSL 4.1.1 rejecting the all-zero peer key (Findings
   §2.4). The wrapper MUST still test it.
5. **Identifier.** One canonical identifier per hybrid construction and parameter set, never a pair of
   component identifiers.
6. **Category.** The hybrid's category is that of its post-quantum component, because the classical
   component contributes no quantum security.

## 4. Composite signatures (future)

Composite signatures (ML-DSA plus a classical signature) require both component signatures to verify.
They protect against a break of either algorithm, at the cost of size and complexity. Admission
requires the same conditions as §3 items 2, 3 and 5, plus a non-separability argument: a composite
signature must not be strippable into a valid single-algorithm signature that some verifier accepts.

## 5. Research use

In research mode, `x25519-ml-kem-768` may be exercised through a research-class provider to evaluate
interoperability and performance (`research/RESEARCH_CHARTER.md`). Results are research evidence only.
