# Post-Quantum Defensive Research Register

| Field | Value |
|---|---|
| Requirement | NK-MATH-013 |
| Status | PROPOSED. Entries marked K are model knowledge and are **not** verified against the primary source in this session. |
| Date | 2026-12-09 |
| Purpose | Separate established results, assumptions and conjectures behind NoKitty's post-quantum choices, for defensive engineering. No tooling for attacking third-party keys exists or is planned. |

Verification codes follow `docs/architecture/STANDARDS_REGISTER.md` §0 (P primary read, S search result quoting
the source, G upstream repository, C crate source, K model knowledge, U unknown) plus **E** (executed in this
session; the command is named).

## 1. Classification of statements

| Class | Meaning |
|---|---|
| Theorem | Proved in a cited paper under stated assumptions. |
| Assumption | A computational hardness hypothesis that is unproven and may be false. |
| Conjecture / estimate | Best published cost estimate for attacks; changes with cryptanalysis. |
| Engineering decision | A NoKitty choice, not a mathematical fact. |

## 2. Register

| # | Statement | Class | Source | Code | NoKitty consequence |
|---|---|---|---|---|---|
| R1 | ML-KEM is built from a Module-LWE-based IND-CPA scheme (K-PKE) with a Fujisaki-Okamoto transform with implicit rejection; IND-CCA2 follows from IND-CPA and correctness in the ROM (Hofheinz-Hovelmanns-Kiltz 2017) and in the QROM with looser bounds (Jiang et al. 2018; Bindel et al. 2019) | Theorem under assumptions (ROM/QROM, Module-LWE) | `specifications/MATHEMATICAL_SECURITY_MODEL.md` §3.1 | K (inherited from that document) | Provider output passed through unchanged; no explicit-rejection signal added. |
| R2 | Module-LWE hardness for the ML-KEM parameters | Assumption | FIPS 203 §8 and its references | K | Security categories are ordinal claims (cat 1/3/5), not bit-security statements. |
| R3 | ML-DSA is a Fiat-Shamir-with-aborts scheme; security in the QROM reduces to Module-LWE and a Module-SIS variant (Kiltz-Lyubashevsky-Schaffner 2018) | Theorem under assumptions | MATHEMATICAL_SECURITY_MODEL §3.2 | K | Mandatory signing context (NK-INV-008). |
| R4 | No polynomial-time quantum algorithm for LWE or SIS on structured lattices is known | Statement of present knowledge, not a theorem | Literature survey | K | Do not claim "quantum resistant" without this qualifier; no claim of permanence. |
| R5 | Concrete costs of lattice attacks (e.g. core-SVP estimates) differ between estimators and have been revised; NIST categories were assigned from them | Estimate | FIPS 203/204 security discussion; peer-reviewed estimator papers | K | NoKitty uses NIST categories only, via `min_category`; it does not compute or publish bit-security numbers. |
| R6 | ML-KEM decryption-failure probability `delta`: FIPS 203 §8 gives about `2^-139`, `2^-164`, `2^-174` for ML-KEM-512, -768, -1024 (the finer values `2^-138.8`, `2^-164.8`, `2^-174.8` in `MATHEMATICAL_SECURITY_MODEL.md` §3.1 come from the Kyber submission analysis) | Computed bound in the standard | FIPS 203 §8 | K | Not independently recomputed here: it needs the exact noise-convolution computation, which is a Kyber/ML-KEM specification-level calculation. Recorded as a deferred research item (plan §7). |
| R7 | "Harvest now, decrypt later": ciphertexts recorded today can be attacked later by a future adversary, so confidentiality lifetime matters for the KEM choice | Threat model statement | NIST migration guidance (K) | K | Long-term-confidentiality data should use a PQ KEM now; this is a policy matter for operators. NoKitty makes no claim about any specific data lifetime. |
| R8 | Grover search gives at most a quadratic speed-up for generic key search; AES-256 is category 5 by definition | Established generic result; categories are NIST's definition | NIST PQC call for proposals (2016), §4.A.5 | K | AES-256-GCM is the only AEAD. |
| R9 | Standards change: FIPS 203's page carries a planning note dated 2025-11-17 stating that an issue has been identified that will be corrected in a future update, and points to an "Errata (potential updates)" spreadsheet; its content was read on 2026-12-10: two entries, neither affecting NoKitty models (see MATH_STANDARDS_AND_ASSUMPTIONS.md §1.2) | Monitoring item | https://csrc.nist.gov/pubs/fips/203/final | S | Spreadsheet read. Re-run the ACVP/KAT vectors when NIST publishes the corrected edition, and re-read FIPS 204 errata (updated 2026-07-31) and the SP 800-38D revision (announced 2024-03-06; announcement page unread) before any release (NK-MATH-015). |
| R10 | SP 800-227 (Recommendations for Key-Encapsulation Mechanisms) was finalized 2025-09-18 | Published recommendation | https://csrc.nist.gov/pubs/sp/800/227/final | S | KEM usage conditions (key-reuse, shared-secret handling, combining) must be reconciled with NoKitty's KEM-KDF-AEAD path; deferred to Agent 03 (plan §7). |

## 3. Algorithm agility and migration

Established facts about the repository (not external claims): algorithms are named by explicit identifiers,
the registry classifies each, policy is default-deny with no wildcards, and downgrade ordering is a
preorder checked by `migration::check_not_weaker` (`MATHEMATICAL_SECURITY_MODEL.md` §5). These give a
mechanism for migration. They do not make any particular migration safe: that depends on the protocol
using them, which is outside v0.1.

## 4. Statements NoKitty must not make

- "Quantum-proof", "unbreakable", "guaranteed permanent confidentiality", "proven secure against all future
  computers".
- Any bit-security figure for ML-KEM or ML-DSA not taken from, and cited to, a standard.
- Any claim that passing known-answer or ACVP vectors establishes FIPS 140-3 validation or any certification.

## 5. Out of scope

Tools to recover third-party private keys, break encryption, or perform unauthorized cryptanalysis are not
developed. Published research is used to inform defensive parameter and policy decisions only.
