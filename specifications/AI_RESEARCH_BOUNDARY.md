# AI and Research Boundary

| Field | Value |
|---|---|
| Author | Agent 03 |
| Status | PROPOSED (pending owner acceptance) |
| Date | 2026-12-04 |
| Applies to | Any AI or machine-learning component, now or later, inside NoKitty or in its development process |

## 1. Position

NoKitty contains no AI component in v0.1, and none is planned for the operational path. AI may be
used as a **research and engineering aid**:

- literature review;
- test generation;
- code review assistance;
- cryptanalysis experiments.

It is used under the boundary below. (This architecture itself was drafted by an AI agent, and is
subject to the same rule: it carries no authority until accepted by the owner.)

## 2. The boundary (normative)

| ID | Rule |
|---|---|
| AI-1 | No AI component constructs, modifies, signs or installs an operational policy, a registry classification, a trust anchor or a key-state change. |
| AI-2 | No AI component is in the runtime path of a cryptographic operation: no AI-selected algorithm, parameter, nonce, key or provider. |
| AI-3 | AI-generated test vectors are never used as expected values (NK-VERIFY-020). AI-generated *negative* inputs (fuzz seeds, malformed encodings) are acceptable, because their oracle is a specification property, not a value. |
| AI-4 | AI-generated code enters the repository only through the normal review process, and is held to the same verification levels as any code. |
| AI-5 | An AI-produced security claim (for example "this construction is secure") has no standing. Claims need the evidence types in `SECURITY_CLAIMS.md`. |
| AI-6 | AI outputs used in research are labeled as such in research records, with the model or tool name, so that reviewers can weigh them. |
| AI-7 | No secret material, private keys or non-public vulnerability details are sent to an external AI service. |

## 3. AI-assisted cryptanalysis (threat, not capability)

`THREAT_MODEL.md` ADV-10 treats AI-assisted cryptanalysis as a faster-arriving instance of the
algorithm-break threat. NoKitty:

- makes **no claim of resistance** to AI-assisted cryptanalysis (`docs/security/SECURITY_LIMITATIONS.md` SL-5);
- relies on agility (`CRYPTO_AGILITY.md`) and on conservative parameter choices (category-3 default,
  category-5 strict profile) as mitigation.

## 4. Research use of AI

Research under `research/RESEARCH_CHARTER.md` may study AI-assisted analysis of lattice parameter
selection, side-channel trace classification, or fuzzing guidance. Results are research artifacts. They
reach the operational registry only through the change process with independent, non-AI evidence.
