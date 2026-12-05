# Crate Architecture

Status: PROPOSED (ADR-0108; governing ADR accepted by the owner 2026-12-04; this document itself is not separately accepted). Supersedes the provisional subsystem list proposed in PROMPT CODE 003
§43 for v0.1. Workspace scaffolding is Agent 01's (ADR-0001). This document fixes *boundaries*.

## 1. Review of the proposed 14 crates

| Proposed | Decision | Reason |
|---|---|---|
| nokitty-core | **Keep**: types, errors, secrets, registry, **policy engine**, provider contract, DER/PEM codecs | Grants must be unforgeable. Rust has no "friend crates", so the issuer (policy) and the type (`Grant`) must share a crate. |
| nokitty-policy | **Merge into core** | Same reason |
| nokitty-openssl | **Keep** (operational provider) | The only operational crate allowed `unsafe` (FFI module) |
| nokitty-oqs | **Keep** (research provider, feature-gated) | Isolation of research code |
| nokitty-agility | **Do not create** | In v0.1, agility = policy versioning + provider binding (core) |
| nokitty-envelope | **Do not create** (deferred) | No approved format |
| nokitty-keys | **Merge into core** (`core::keys`, codecs only) | Key material lives in providers. Codecs are provider-independent. |
| nokitty-signatures | **Merge into facade** | No separate responsibility |
| nokitty-discovery, nokitty-inventory | **Defer; one crate later** (`nokitty-discovery`) | Not v0.1. One responsibility, not two. |
| nokitty-intelligence | **Defer** | Not v0.1 |
| nokitty-migration, nokitty-recovery | **Defer** | Architecture only. The models live in `reference-models/`. |
| nokitty-cli | **Keep** | Agent 01 scaffold, Agent 02 function |
| *(new)* nokitty | **Add**: public facade | The only crate applications depend on |

## 2. v0.1 crates

| Crate | Responsibility | Public interface | Allowed NoKitty deps | Prohibited deps | Secret ownership | `unsafe` | Owner |
|---|---|---|---|---|---|---|---|
| `nokitty-core` | Identifiers, registry, policy engine and `Grant`, provider traits, `Secret<T>`, `Error`, DER/PEM/OID codecs, FIPS 203 §7.2 check, KDF `info` encoding, AEAD budget | Types and traits in `PROVIDER_CONTRACT.md` §5 and `POLICY_ENGINE.md` | none | Any provider crate; `openssl*`; `oqs*`; `serde`; `log`/`tracing`; network crates | Defines `Secret`; holds none | `forbid` | Agent 03 (port of reference model), with Agent 02 review |
| `nokitty-openssl` | OpenSSL provider | `OpenSsl::initialize(Config) -> Result<Arc<dyn Provider>>` | core | facade, cli, oqs | Native key objects; seeds on export | Only in `src/ffi/` (ADR-0101) | Agent 02 |
| `nokitty-oqs` | liboqs research provider | `Oqs::initialize` (class `Research`) | core | facade (no reverse dependency), cli | Same | Only in `src/ffi/` | Agent 02 |
| `nokitty` | Facade: `Context`, typed keys, enforcement path | `PUBLIC_API.md` §2 | core; openssl (default feature `openssl`); oqs (feature `research-oqs`) | — | Typed wrappers own handles and `Secret`s | `forbid` | Agent 02 |
| `nokitty-cli` | CLI | Commands in `PUBLIC_API.md` §6 | nokitty | core internals, provider crates directly | Transient | `forbid` | Agent 02 (function), Agent 01 (scaffold) |

## 3. Dependency graph (authoritative, acyclic)

```
nokitty-cli ──► nokitty ──► nokitty-core
                   │  └──[feature openssl, default]──► nokitty-openssl ──► nokitty-core
                   └──[feature research-oqs]────────► nokitty-oqs ─────► nokitty-core
```

Rules:

- `nokitty-core` depends on no NoKitty crate.
- Provider crates depend only on `nokitty-core`.
- No crate depends on `nokitty-cli`.
- `nokitty-oqs` is reachable only through a non-default feature.

CI check H-5 verifies the graph with `cargo tree` (`OPUS_TO_HAIKU_CONTRACT.md`).

## 4. Error model and verification obligations

| Crate | Error model | Verification |
|---|---|---|
| core | Defines `Error` | Ported invariant suite; compile-fail tests; codec fuzzing (DER, PEM, OID) |
| openssl | Maps native → `Error` (`PROVIDER_CONTRACT.md` §6) | KATs (Level 3), negative tests (Level 5), FFI lifecycle tests, `UNSAFE_INVENTORY.md` |
| oqs | Same | Cross-provider tests (Level 4) |
| nokitty | Passes through; conservative normalization | Enforcement-path tests with a mock provider (as in `tests/invariants.rs`) |
| cli | Maps `ErrorKind` → exit code | Exit-code table tests |

## 5. `reference-models/`

`reference-models/nokitty-refmodel` is outside the product workspace: it is its own `[workspace]` root
with no dependencies. It is the executable specification. After the port to `nokitty-core`, the model
remains as the oracle. Agent 01 adds a CI step that runs its tests (H-10). The model never becomes a
dependency of a product crate.
