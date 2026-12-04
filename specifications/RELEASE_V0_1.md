# NoKitty v0.1 — Frozen Release Scope

| Field | Value |
|---|---|
| Status | **PROPOSED by Agent 03 — FROZEN pending owner authorization** (ADR-0110). Scope is owner authority (PROMPT CODE 003 §5). |
| Maturity at release | *Experimental development* (ADR-0006, owner-accepted; `SECURITY_CLAIMS.md` §2). Not production-suitable. |
| Date | 2026-12-04 |

## 1. In scope (complete list)

| # | Capability | Acceptance criteria (all mandatory) | Req. IDs |
|---|---|---|---|
| S1 | Functional Rust workspace | Agent 01 CI green on the release commit (fmt, clippy `-D warnings`, test, doc, deny) | NK-VERIFY-001 |
| S2 | Installable CLI | `cargo install --path crates/nokitty-cli --locked` works. The commands in `PUBLIC_API.md` §6 work. Exit codes are as specified. | NK-VERIFY-002 |
| S3 | Provider abstraction | `nokitty-core` contract identical to `contract.rs` (allowed substitutions only). Grants unforgeable (compile-fail tests ported). | NK-CRYPTO-040..045 |
| S4 | Verified OpenSSL integration | Runtime version gate. Private library context with property queries. Self-tested capabilities. Level 3 KATs pass for every S6–S8 algorithm. | NK-CRYPTO-050..058 |
| S5 | Capability discovery | `nokitty providers` reports self-tested capabilities. Capability ≠ authorization (port of `nk_inv_002_*`). | NK-INV-002, NK-INV-017 |
| S6 | ML-KEM-768/1024 (512 restricted) | KeyGen, Encaps, Decaps, import/export (SPKI, PKCS#8 seed-only). §7.2 checks. Implicit rejection test. ACVP keyGen and encapDecap pass. | NK-CRYPTO-010..016 |
| S7 | ML-DSA-65/87 (44 restricted) | KeyGen, hedged Sign, Verify with context, import/export. ACVP keyGen, sigGen (deterministic, KAT build) and sigVer pass. | NK-CRYPTO-020..027 |
| S8 | SHA-2, SHA-3, AES-256-GCM, HKDF | Digests (ACVP or FIPS example vectors). AES-GCM (ACVP or SP 800-38D vectors, tamper suite). HKDF (RFC 5869 Appendix A). Invocation budget. Imported-key seal gate. | NK-CRYPTO-030..036 |
| S9 | Deterministic authorization | Policy engine ported from the reference model. All `nk_pol_*` and `nk_inv_*` tests ported and passing against `nokitty-core`. | NK-POL-001..012 |
| S10 | Operational/experimental separation | `research` and `research-oqs` features off by default. CI asserts the release binary contains neither (H-6). | NK-INV-004, NK-INV-016 |
| S11 | Secret-safe API | `Secret<T>` with zeroize. Compile-fail tests. Redaction test. No `serde` or logging dependencies in the core crates. | NK-INV-007 |
| S12 | Negative cryptographic tests | Level-5 suite (`VERIFICATION_STRATEGY.md` §3) | NK-VERIFY-010 |
| S13 | Authoritative test vectors | Provenance manifest for every vector file (`VERIFICATION_STRATEGY.md` §4) | NK-VERIFY-020 |
| S14 | Interoperability where supported | (a) NoKitty ↔ `openssl` CLI on SPKI/PKCS#8 and signatures, as recorded results. (b) OpenSSL ↔ liboqs ML-KEM/ML-DSA cross-tests in the research CI job, **non-blocking** for release. | NK-VERIFY-030 |
| S15 | Accurate limitations | `SECURITY_LIMITATIONS.md` (Agent 01) updated from `THREAT_MODEL.md` §8 and `SECURITY_CLAIMS.md` | NK-ARCH-013 |
| S16 | Reproducible build instructions | A documented pinned OpenSSL build (version, SHA-256 of the tarball, signature check) and toolchain pin | NK-VERIFY-040 |
| S17 | Dependency and licensing verification | `cargo deny` green. OpenSSL and liboqs attribution in `THIRD_PARTY_LICENSES.md`. | NK-VERIFY-041 |

## 2. Explicitly deferred (not v0.1)

| Capability | Reason | Earliest |
|---|---|---|
| Persistent encrypted file format | No final standard for PQ HPKE (`draft-ietf-hpke-pq-05` is an Internet-Draft). CMS KEMRecipientInfo (RFC 9629) with ML-KEM (RFC 9936) is a candidate that needs evaluation (`ENCRYPTED_DATA_FORMATS.md`). | v0.3 |
| Persistent key vault, encrypted PKCS#8 | Needs a password-KDF and storage design | v0.2 |
| Hybrid KEM / composite signatures | No final general-purpose specification (`HYBRID_CRYPTOGRAPHY.md`) | v0.3 (after RFC publication) |
| SLH-DSA | Release scope only | v0.2 |
| Externally supplied, signed policies | Needs policy-authority key custody and monotonic storage | v0.2 |
| Automated migration, trust recovery | Specified as architecture only (`MIGRATION_ENGINE.md`, `RECOVERY_ENGINE.md`) | v0.4+ |
| Discovery, inventory scanning, CBOM | `DISCOVERY_AND_INVENTORY.md` | v0.3+ |
| Intelligence feed | `CRYPTOGRAPHIC_INTELLIGENCE.md` | Later |
| Network services, GUI, mobile, language bindings | Out of mission scope for the first release | — |
| AI integration | `AI_RESEARCH_BOUNDARY.md` | Research only |
| Original cryptographic algorithms | `research/RESEARCH_CHARTER.md` | Research only; never operational without external review |
| Ed25519 verification | Classified, not needed for v0.1 | v0.2 if requested |
| FIPS-provider mode | No NoKitty FIPS claim is possible; the CMVP scope is unverified | Owner decision |

## 3. liboqs in v0.1

Included **only** as a research-class provider behind the feature `research-oqs`. It is used by a
separate, non-blocking CI job for Level-4 cross-implementation tests. It never blocks the release and is
never linked into the default build.

## 4. Freeze rules

Any scope change requires all four of:

1. a written technical justification;
2. acceptance criteria in the form of §1;
3. the affected requirement IDs;
4. **owner authorization**, recorded in the PR.

Research questions, future-architecture refinements and "nice to have" items are **not** release
blockers. Only a failure of an §1 criterion blocks the release.

## 5. Release gate

v0.1 may be tagged when every §1 criterion is evidenced in `ACCEPTANCE.md` (Agent 01 ledger), with
command, commit and result, and the owner authorizes. Agent 03 signs off on S3, S4, S6–S11 against
this document.
