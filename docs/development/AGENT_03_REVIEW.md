# Agent 03 Review of Agent 01 and Agent 02 Work

| Field | Value |
|---|---|
| Reviewer | Agent 03 (cryptographic architecture) |
| Date | 2026-12-04 |
| Scope | Agent 01 foundation (PR #2, merged `829f36d`) and Agent 02 provider probes and documentation (PR #5, merged `d0d5e00`), as present on `main` at `d0d5e00` |
| Method | Evidence-based only (PROMPT CODE 003 §48; `AGENT_COORDINATION.md` rule 10). Each item cites the artifact and the evidence. No item restates a preference as a defect. |
| Edits made to other agents' files | One: rows appended to the ADR index (`docs/decisions/README.md`) and its closing paragraph updated to reference ADR-0101..0111. No other agent's file was modified. |

## 1. Findings

| ID | Agent | Artifact | Finding | Evidence | Severity | Disposition |
|---|---|---|---|---|---|---|
| RV-1 | 02 | `PROVIDER_IMPLEMENTATION_FINDINGS.md` §1.3; `research/provider-probes/Cargo.toml` comment | The statement that `openssl` 0.10.82 "does not expose … seed-based import, `context-string` … signing params" is **contradicted by the crate source**: `PKey::private_key_from_seed(ctx: Option<&LibCtxRef>, KeyType, properties, seed)` (`src/pkey.rs`, line ~909), `PKeyRef::seed_into` (~405) and `PkeyCtxRef::set_context_string` (`src/pkey_ctx.rs`, ~982) exist, each gated `cfg(ossl350)`. The claims about encapsulate/decapsulate and `deterministic` are correct (no safe API found). | Crate source fetched from crates.io in this session (`cargo fetch` of `openssl = "=0.10.82"`), lines quoted in ADR-0101 | Low (documentation; overstated the FFI surface) | Architecture uses the safe APIs (ADR-0101). Agent 02 to confirm whether `cfg(ossl350)` was active in the probe build. The cause is **unverified**. |
| RV-2 | 02 | `tools/build_providers.sh` | Integrity is a commit-id pin after `git clone`. There is no signature verification of tags or tarballs. | Script lines 10–17 | Medium for releases; acceptable for research probes | H-3 adds signature verification (`SUPPLY_CHAIN.md` §3) |
| RV-3 | 02 | `PROVIDER_COMPATIBILITY.md` §4 rule 8 | Proposes `!Send + !Sync` adapters "until evidence exists". The evidence exists: the `openssl` crate implements `Send`/`Sync` for `PKey<T>` and `LibCtx` (`generic_foreign_type_and_impl_send_sync!`, `foreign_type_and_impl_send_sync!`), and the contract uses per-call contexts. | Crate source | Informational | Resolved by ADR-0103 decision 4 |
| RV-4 | 02 | `SONNET_HANDOFF.md` §A.1 | OpenSSL LTS/EOL "could not be verified". | — | Informational | Supplied with method S in `STANDARDS_REGISTER.md` §7 (3.5 LTS, EOL 2030-04-08; 3.6 EOL 2026-11-01). Re-verify at the primary source (H-9). |
| RV-5 | 02 | `SONNET_HANDOFF.md` §A.12 questions (a)–(g) | Open architecture questions. | — | — | Answered: (a) seed-only, ADR-0106; (b) pure only, context mandatory, hedged default, ADR-0102 and `DIGITAL_SIGNATURES.md`; (c) internal nonces, 16-byte tag, `AUTHENTICATED_ENCRYPTION.md`; (d) separate process for research tools, ADR-0111; (e) no FIPS claim, `SECURITY_CLAIMS.md` §4; (f) Falcon unregistered, therefore denied, ADR-0102; (g) no hybrid, `HYBRID_CRYPTOGRAPHY.md`. |
| RV-6 | 02 | Finding F1 | liboqs 0.16.0 SLH-DSA verify ignores `signature_len`. Not reported upstream. | `tools/short_sig_experiment.sh`, `evidence/short-sig-experiment.txt` | High for liboqs users; none for NoKitty's operational build | Closed 2026-12-05: already fixed upstream in public (liboqs `98e0db3c`, PR #2587); no report needed (`SECURITY_CLAIMS.md` §6) |
| RV-7 | 01 | Repository settings | The GitHub default branch is `claude/dreamy-cerf-22mhbs`, not `main`. | `gh api repos/Darth-Necro/NoKitty --jq .default_branch` returned `claude/dreamy-cerf-22mhbs` on 2026-12-04 | Medium (new PRs and clones default to a feature branch) | Owner action (HC-3); agents may not change settings |
| RV-8 | 01 | `docs/architecture/SUBSYSTEMS.md` | Provisional 14-crate list. It is superseded for v0.1 by `CRATE_ARCHITECTURE.md` (ADR-0108). | — | Informational | H-1 |
| RV-9 | 01 | `deny.toml` `[bans] deny = []` | The comment anticipates an Agent 03 ban policy. | — | — | Supplied: H-11 |
| RV-10 | 01 | `docs/development/PROVIDER_READINESS.md` U-1..U-13 | Open questions for Agent 03. | — | — | Answered by ADR-0101..0111 and the specifications. The mapping is in the PR #6 description. |

## 2. Agent 02 evidence adopted into the architecture

| Agent 02 evidence | Used in |
|---|---|
| 187 probes, identical on OpenSSL 3.5.10 and 4.1.1 | ADR-0101 version ranges |
| Implicit rejection executed on both providers | `THREAT_MODEL.md` §6.1; N-3 |
| FIPS 203 modulus check observed in OpenSSL at import | `DOWNGRADE_RESISTANCE.md` §6; NoKitty still checks itself (NK-CRYPTO-011) |
| F4 truncated-tag acceptance | T-15; NK-INV-005; N-6 |
| F5 expanded import loses the seed | ADR-0106 |
| F7 static-link conflict | ADR-0111; RC-5; H-4 |
| F1, F2, F3 | ADR-0111; T-27, T-28 |
| X25519 all-zero rejection | `HYBRID_CRYPTOGRAPHY.md` §3 item 4 |
| Valgrind clean over 200 init cycles | `STATE_MODELS.md` §1 |
| Raw-encoding interop matrix | `VERIFICATION_STRATEGY.md` §2.4 (Level 4b baseline) |
| ACVP-derived KAT subset (secondary) | `VERIFICATION_STRATEGY.md` §4.3 (insufficient for S13 alone) |

None of this was re-executed by Agent 03, except the crate-source checks behind RV-1 and RV-3.

## 3. Items not reviewed

- Agent 02's probe code line by line (`src/ossl.rs`, `src/oqs.rs`). It is research code, outside the
  product. Its `unsafe` discipline is lint-enforced and valgrind-checked per Agent 02.
- Agent 01's CI workflow internals beyond what affects this PR. The PR #6 CI run is the evidence.
