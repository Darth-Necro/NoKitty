# NoKitty Research Charter

| Field | Value |
|---|---|
| Author | Agent 03 (cryptographic research authority) |
| Status | PROPOSED (pending owner acceptance) |
| Date | 2026-12-04 |
| Applies to | Everything under `research/`, the `research` and `research-oqs` features, research-mode policies, and `reference-models/` |

## 1. Purpose

Research in NoKitty explores questions that operational code must not answer by guessing:

- new standards;
- candidate constructions;
- provider behavior;
- cryptanalytic risk;
- verification methods.

Research produces **evidence and proposals**, never operational behavior.

## 2. Separation from operational code (normative)

| ID | Rule | Enforcement |
|---|---|---|
| RC-1 | Research code is never a dependency of an operational crate's default feature set | H-5 (`cargo tree`), `CRATE_ARCHITECTURE.md` §3 |
| RC-2 | Research algorithms are classified RESEARCH_ONLY and execute only under research-mode policies with research-class providers | NK-INV-004, gates G2/G3 |
| RC-3 | Research directories (`research/*`, `reference-models/*`) are standalone Cargo workspaces, not members of the product workspace | Directory layout; Agent 01 CI |
| RC-4 | Research binaries that load liboqs run as separate processes from any operational component (liboqs RNG failure calls `exit`, F2; SLH-DSA over-read, F1) | Process boundary |
| RC-5 | liboqs is linked dynamically in research builds (static linking of both `libcrypto.a` and `liboqs.a` fails with duplicate Keccak symbols, F7) | Build configuration (H-4) |
| RC-6 | Research results are labeled with their evidence category (capability, self-consistency, KAT, interop, negative, observation), as in Agent 02's findings | Review |

## 3. Original cryptography

NoKitty does not design new cryptographic primitives or constructions for operational use. An original
construction proposed in research:

1. is documented with a specification, a security argument and its assumptions;
2. is implemented only behind a research feature;
3. is never classified above RESEARCH_ONLY without **external** expert review and publication, an ADR,
   and owner authorization;
4. carries an explicit "unreviewed" label in every artifact.

## 4. Research agenda (initial)

| Topic | Question | Output | Priority |
|---|---|---|---|
| R-A | Encrypted data format for v0.3: CMS KEMRecipientInfo profile versus HPKE-PQ (`ENCRYPTED_DATA_FORMATS.md` §3) | Comparative evaluation; prototype; independent vectors | High |
| R-B | Hybrid KEM admission criteria once X-Wing or composite KEMs are published as RFCs (`HYBRID_CRYPTOGRAPHY.md`) | Readiness report | Medium |
| R-C | SLH-DSA integration for v0.2: parameter selection (`s` versus `f`), signing KATs (not yet executed by Agent 02) | KAT and interop evidence | High |
| R-D | Constant-time evaluation of provider decapsulation and signing (residual risk R-3) | dudect-style measurements with caveats | Medium |
| R-E | Kani proofs for `nokitty-core` codecs and `check_grant` (`VERIFICATION_STRATEGY.md` §2.6) | Proof harnesses | Medium |
| R-F | Persistent monotonic storage for policy high-water marks (`DOWNGRADE_RESISTANCE.md` §4.3) | Design note | v0.2 |
| R-G | FN-DSA (FIPS 206) readiness when final | Registry proposal | Watch |
| R-H | HQC (selected 2025-03-11) readiness when standardized | Registry proposal | Watch |

## 5. Ethics and disclosure

- Vulnerabilities found in third-party code are reported to the upstream project through its published
  security policy. The owner decides timing.
- Agent 02 finding F1 (liboqs SLH-DSA length handling) needs no report: upstream fixed it in public in
  `98e0db3c` (PR #2587) before it was filed (`SECURITY_CLAIMS.md` §6).
- Research does not attack systems NoKitty does not own.

## 6. Publication

Research documents carry: date, author, evidence category, reproducibility instructions, and a
"not operational" statement. Negative results are published as well.
