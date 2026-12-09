# Defensive engineering plan (independent assessment, 2026-12-09)

Reconciled against the repository at `b0d4884` on branch `claude/wizardly-cannon-ms4uwy`. This is a plan and a
status record, not a verification claim; evidence lives in [ACCEPTANCE.md](../../ACCEPTANCE.md).

## 1. Existing state (D0)

| Capability | State | Source |
|---|---|---|
| Policy engine (deterministic, grant-based), algorithm registry | Implemented, unit-tested; CI-verified on the merged tree per PROJECT_STATUS | `nokitty-core::policy`, `registry` |
| Key lifecycle, migration and recovery *state machines* | Implemented in core as models; no CLI, no storage | `key_lifecycle.rs`, `migration.rs`, `recovery.rs` |
| Strict SPKI / PKCS#8 / PEM codecs, key-file permission read/write | Implemented, tested | `key_formats.rs`, `pem.rs`, `keyfile.rs` |
| OpenSSL provider (ML-KEM, ML-DSA, SHA-2/3, HKDF, AES-256-GCM) | Implemented; native tests in CI | `nokitty-openssl` |
| liboqs research provider | Isolated, non-default | ADR-0111 |
| CLI: providers, policy, registry, hash, sign, kem | Implemented | `nokitty-cli` |
| ACVP, fuzzing, mutation testing, Kani, sanitizers | **Not present** (Miri/ASan/fuzzing gap recorded in PROVIDER_REQUIREMENTS) | grep, PROVIDER_REQUIREMENTS |
| CBOM, dependency discovery, file encryption, migration execution | Not started; blocked on Agent 03 contracts and owner authorization | SUBSYSTEMS.md, ADR-0110 |
| Open PRs | Not enumerated: GitHub reads are limited to this branch's checkout in this session | |

Nothing in this plan restarts, replaces or lowers an existing acceptance criterion.

## 2. Recommendation and ranking

Ranked by public defensive benefit, feasibility, risk and fit with ADR-0108/0110.

| Rank | Work package | Why | Agent | Owner authorization |
|---|---|---|---|---|
| 1 | **WP-1 Health check (certs, keys, key files)**: *done in this change* | Immediate value, no trust in experimental crypto, small attack surface | 01 | ADR-0201 acceptance |
| 2 | **WP-2 Fuzz target and mutation run for `nokitty-assess` parser** | Closes the main recorded gap; free (local or scheduled CI) | 01 | none for local; CI schedule uses free runners |
| 3 | **WP-3 Policy-property tests** (denied operation never reaches provider; unknown algorithm never enabled; no fallback) using mock providers and proptest-style generation without new dependencies first, Kani later | Verifies the central security claim; mostly test code | 01 + review by 03 | none |
| 4 | **WP-4 Verification report command** (`nokitty verify` wrapper over existing hash/sign verify with explicit "integrity vs. signature vs. trusted signer" output) | Fixes a UX trust-confusion risk; no new crypto | 01 under 02's CLI contract | none |
| 5 | **WP-5 Dependency-manifest inspection** (explicit `Cargo.lock`/`package-lock.json` paths; algorithm-library inventory) | Fills the "inventory completeness" gap | 01 | needs its own ADR |
| 6 | **WP-6 CBOM output** | Standard format, but contract-gated | 03 contract, then 02 | Agent 03 contract + owner |
| 7 | **WP-7 English/Spanish message catalog** | After contracts stabilize | 01 | none |

**Rejected:** a numeric "quantum readiness score" (no defensible method); remote/network scanning (unauthorized
inspection risk); new crates per subsystem (ADR-0108 stands); a GUI (premature); any new file-encryption format
(no approved contract; part 11 deferral stands).
**Deferred:** CBOM, migration execution, trust recovery, protected backups, encrypted-envelope work.

## 3. Milestone status

| Milestone | Status |
|---|---|
| D0 Reconciliation | Done for the local checkout; open-PR inventory not possible from this session |
| D1 Foundations | Privacy analysis, findings contract, threat notes, synthetic dataset: done for the assessment scope (`ASSESSMENT.md`, `ASSESSMENT_PRIVACY.md`). Project-identity reconciliation across all docs: **not done** (README tone and mission are owner decisions) |
| D2 First utility | Done and locally verified |
| D3 Post-quantum readiness | Classification implemented. Methodology cites FIPS 203/204/205; NIST IR 8547 primary text **not read** |
| D4 Inventory | Blocked (Agent 03 contract) |
| D5 Authenticity and policy | Not started (WP-3, WP-4) |
| D6 Advanced protection | Deferred by design |
| D7 Accessibility | Output is plain text/JSON with no colour dependence; no tests, no Spanish |
| D8 Independent closeout | **Not possible by an agent**: no agent may approve its own work as independent review |

## 4. Threat model for the health check

Assets: user files, the user's machine. Adversary: a hostile file supplied for inspection (malformed DER/PEM,
oversize, symlink, private-key lure) and a hostile report consumer. Mitigations are in `ASSESSMENT.md` §2.
Misuse: the tool reveals what a *user-supplied* certificate declares; it offers nothing an `openssl x509 -text`
call does not, and gives no capability against third-party systems (no network, no discovery).

## 5. Costs

No workflow was added or changed. Existing `cargo test --workspace` already runs the new tests. No dependency was
added (one workspace-internal package entry in `Cargo.lock`). Recurring cost: none.
