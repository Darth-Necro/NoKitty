# Cryptographic Policy Engine

Status: PROPOSED (ADR-0107; governing ADR accepted by the owner 2026-12-04; this document itself is not separately accepted). Executable form: `reference-models/nokitty-refmodel/src/policy.rs`.
Tests: `tests/invariants.rs` (`nk_pol_*`, `nk_inv_002/004/013/016/017/018`, `nk_arch_004`).

## 1. Distinctions the engine enforces

| Concept | Source of truth | Can be changed by |
|---|---|---|
| Algorithm availability | Provider capability report (self-tested) | Provider build only |
| Algorithm authorization | Registry classification ∧ policy rule | Registry: release. Rules: policy version. |
| Provider availability | Loaded providers | Configuration |
| Provider authorization | Policy `providers` list (id, class, accepted versions) | Policy version |
| Operation authorization | Rule `operations` list, constrained by family applicability and classification direction | Policy version |
| Parameter authorization | Parameter set is part of the algorithm id; `min_category` | Policy version |
| Key-usage authorization | Key's bound algorithm, lifecycle state and origin | Key lifecycle |
| Research authorization | Policy `mode = Research` ∧ Research-class provider | A separate policy lineage |

## 2. Inputs and outputs

```
evaluate(policy: &Policy, req: &Request) -> Decision
Request  = { algorithm, operation, provider: &ProviderDescriptor, key: Option<KeyContext>, now: Option<u64> }
Decision = Allow(Grant) | Deny(DenyReason)
```

`evaluate` is a **pure function**. It reads no clock, file, environment variable, network or
randomness. Time is an explicit input, required only when the policy has `not_after`. The same inputs
always yield the same decision (test `nk_arch_004_evaluation_is_deterministic`, exhaustive over
algorithm × operation × key state) [NK-ARCH-004].

## 3. Policy document

| Field | Meaning | Validation |
|---|---|---|
| `id` | Lineage identifier | Non-empty |
| `version` | Monotonic within the lineage | Enforced by `PolicyStore::install` |
| `mode` | `Operational` or `Research` | Immutable within a lineage |
| `min_category` | Floor for algorithms that have a NIST category | 1..=5 |
| `providers` | Ordered list of (id, class, accepted version ranges) | Non-empty. No duplicates. Class must match mode. Ranges non-empty. |
| `rules` | (effect, algorithm, operations) | See §4 |
| `allow_seal_with_imported_symmetric_key` | Imported AES keys may encrypt | Default `false` |
| `not_after` | Optional expiry (Unix seconds, exclusive) | — |

**Rules never use wildcards.** Each rule names one concrete algorithm, so a future registry entry can
never become authorized implicitly.

**Named defaults** (`PolicyDefaults`, attached with `Policy::with_defaults`). These are optional. A policy
may name a default KEM and a default signature algorithm, which callers read through `default_kem()` and
`default_signature()` and then pass explicitly (`PUBLIC_API.md` §4 rule 3). A default is rejected
(`InvalidDefault`) unless it belongs to the right family and the policy's own gates G1, G2, G4 and G5
authorize it:
- a default KEM needs `GenerateKey`, `Encapsulate` and `Decapsulate`;
- a default signature algorithm needs `GenerateKey`, `Sign` and `Verify`.

`evaluate` never reads the defaults, so they cannot authorize anything. A document built with
`Policy::new` has none.

## 4. Validation (reject ambiguous or impossible configurations)

A policy document is rejected **as a whole** (`InvalidPolicy`) if any of the following holds:

- empty id;
- `min_category` outside 1..=5;
- no providers;
- a duplicate provider;
- a provider class that does not match the mode;
- an empty version list;
- an empty rule;
- an operation not applicable to the algorithm's family;
- the same (algorithm, operation) both allowed and denied (**conflict**);
- the same (algorithm, operation, effect) twice (**duplicate**);
- an Allow for a `DISABLED` or `UNKNOWN` algorithm;
- an Allow for a `RESEARCH_ONLY` algorithm in Operational mode;
- an Allow of a non-consuming operation for a `LEGACY_READ_ONLY` or `DEPRECATED` algorithm.

Operation direction (`ids.rs`):

- **Producing:** GenerateKey, Encapsulate, Sign, Seal, Digest, Derive, Agree.
- **Consuming:** Decapsulate, Verify, Open, ImportPublicKey.
- **KeyManagement:** ImportPrivateKey, ExportPublicKey, ExportPrivateKey.

## 5. Evaluation order (normative; precedence = first failing gate)

| Gate | Check | Deny reason |
|---|---|---|
| G0 | Validity window: if `not_after` is set, `now` must be present and `< not_after` | `TimeRequired`, `PolicyExpired` |
| G1 | Operation applies to the family | `OperationNotApplicable` |
| G2 | Registry classification: Disabled/Unknown → deny. ResearchOnly outside Research mode → deny. Legacy/Deprecated with a non-consuming operation → deny. | `AlgorithmNotExecutable`, `ResearchOnlyAlgorithm`, `LegacyAlgorithmProducing` |
| G3 | Provider is listed, its class equals the listed class, and its runtime version is in an accepted range | `ProviderNotAuthorized`, `ProviderClassMismatch`, `ProviderVersionRejected` |
| G4 | `security_category ≥ min_category` (asymmetric algorithms with a category) | `BelowMinimumCategory` |
| G5 | Rules: any matching Deny → deny (**deny overrides**). No matching Allow → deny (**default deny**). | `ExplicitDeny`, `NoApplicableRule` |
| G6 | Key gate: key present exactly when needed; key algorithm equals requested; lifecycle state permits; imported AES key with Seal needs the policy flag | `KeyPresenceMismatch`, `KeyAlgorithmMismatch`, `KeyStateForbids`, `ImportedSymmetricKeySealForbidden` |
| G7 | Bound provider reports the capability | `ProviderLacksCapability` (→ `UnsupportedAlgorithm`; **never** a fallback) |
| — | All gates passed | `Allow(Grant)` |

**Why this order.**

- G0–G2 are properties of the request and the registry. They are cheapest, and independent of
  configuration that an attacker might influence.
- G3 runs before G5, so an unauthorized provider is reported as such even when the rules would allow
  the algorithm.
- G7 comes last, so "unauthorized" is never masked as "unsupported". The two have different remedies.

**No applicable rule:** deny. **Multiple rules:** conflicts are rejected at validation; at evaluation,
Deny overrides Allow (defense in depth).

## 6. Grants

`Allow` carries a `Grant { policy_id, policy_version, algorithm, operation, provider }` with:

- private fields and no public constructor, so it is issued only by `evaluate`;
- no `Clone`;
- consumption by reference in exactly one provider call, which checks `covers(own_id, alg, op)`.

The grant type and the engine both live in `nokitty-core` (`CRATE_ARCHITECTURE.md`), which makes
grants unforgeable outside the engine [NK-INV-002].

## 7. Untrusted metadata [NK-INV-009]

The request's `algorithm` comes from the caller's **typed API**: a key handle bound at import, or an
explicit `expected` parameter. It never comes from fields of an attacker-supplied message. A ciphertext
or signature that "says" it uses some algorithm has no effect on the decision.

## 8. Built-in profiles (v0.1)

| Profile | Contents |
|---|---|
| `nokitty-default` v1 | Operational mode. `min_category = 3`. Provider `openssl` with versions [3.5.0, 3.6.0) ∪ [4.0.0, 4.2.0). Allow every applicable operation for each `in_default_policy` algorithm (`ALGORITHM_REGISTRY.md` §3.1). Imported-key seal: false. Defaults: KEM `ml-kem-768`, signature `ml-dsa-65`. |
| `nokitty-strict` v1 | As default, but `min_category = 5`. KEM `ml-kem-1024` only; signatures `ml-dsa-87` only; hashes SHA-384/512 and SHA3-512; HKDF-SHA-384/512. Defaults: KEM `ml-kem-1024`, signature `ml-dsa-87`. |
| `nokitty-research` v1 (feature `research`) | Research mode, provider `liboqs` (Research class). Rules name ML-KEM and ML-DSA sets plus `x25519-ml-kem-768`. A separate lineage, so it can never be installed over an operational policy (`InstallError::ModeChange` / `LineageMismatch`). |

v0.1 accepts **no externally supplied policy files**. Applications construct policies through the
typed Rust API. That is trusted, in-process configuration. The CLI selects a built-in profile by name.

## 9. Policy updates (v0.2+)

- An external policy MUST be an ML-DSA-87 signature over a canonical encoding, by a
  policy-authorization key that is distinct from all data keys (`TRUST_MANAGEMENT.md` §3).
- `PolicyStore::install` already enforces three properties:
  - same lineage;
  - same mode;
  - strictly increasing version, which rejects rollback and replay of older versions (test
    `nk_inv_016_policy_store_is_monotonic_and_mode_preserving`).
- Persisting the highest seen version across restarts needs monotonic storage, a v0.2 decision
  (`DOWNGRADE_RESISTANCE.md` §4.3).

## 10. AI boundary

No AI component may construct, modify or install an operational policy (`AI_RESEARCH_BOUNDARY.md`).
