# Migration Engine

| Field | Value |
|---|---|
| Author | Agent 03 |
| Status | PROPOSED (pending owner acceptance). **Architecture only**: no implementation before v0.4 (`RELEASE_V0_1.md` §2). |
| Date | 2026-12-04 |
| Executable form | `reference-models/nokitty-refmodel/src/migration.rs` (authoritative state machine) |
| Invariants | NK-INV-014, NK-INV-015 |

## 1. Purpose

A migration moves protected assets from one cryptographic suite to another, for example:

- re-signing artifacts under a new signature algorithm;
- re-encapsulating data keys to new KEM keys;
- replacing a provider;
- rotating keys within one algorithm.

The engine exists so that migrations are planned, authorized, resumable, verifiable and free of silent
downgrade.

## 2. Migration kinds

| Kind (`migration::Kind`) | Example | Typical trigger |
|---|---|---|
| Key rotation | New ML-DSA-65 key replacing an old one | Cryptoperiod end |
| Parameter change | ML-KEM-768 → ML-KEM-1024 | Policy tightening |
| Algorithm replacement | ML-DSA → SLH-DSA | Registry reclassification |
| Provider replacement | OpenSSL 3.5 → 4.1 | Provider EOL |
| Construction change | Single → hybrid KEM | New approved construction |

The kind is recorded for audit. The state machine is identical for every kind.

## 3. State machine

Normative: `STATE_MODELS.md` §6 and `migration.rs`. Phases:

1. **Proposed.**
2. **ImpactAssessed:** inventory of affected items (`DISCOVERY_AND_INVENTORY.md`).
3. **ReplacementValidated:** target eligible; not compromised; not weaker, or flagged for an
   exception.
4. **Authorized:** bound, non-replayable authorization.
5. **KeysEstablished:** new keys generated and activated.
6. **TransitionPrepared.**
7. **Executing:** idempotent per-item operations.
8. **Verified:** every item re-validated under the target suite.
9. **PreviousRetired:** old keys moved to Retired.
10. **Completed.**

Side exits: Failed (resumable), Aborted (only before execution), RolledBack (only before retirement,
and only to an uncompromised, eligible source).

## 4. Design rules

| Rule | Rationale | Model check |
|---|---|---|
| M-1. Validate the target before authorization | Authorities approve a checked plan, not an intention | Phase order |
| M-2. A downgrade requires `downgrade_exception = true` in the authorization; an ineligible target is never allowed | NK-INV-015 | `nk_inv_015_migration_downgrade_requires_explicit_exception_and_is_never_to_ineligible` |
| M-3. An authorization binds id, from, to and sequence; the sequence must exceed the ledger | Replay resistance | `nk_inv_015_replayed_authorization_rejected` |
| M-4. Per-item execution is idempotent | Resume after crash without double effects | `execute_item` sets a flag |
| M-5. Verify every item before retiring old keys | Never destroy the only working path | `verify` requires all items done |
| M-6. No rollback to a compromised or ineligible source; no rollback after retirement | NK-INV-014 | `nk_inv_014_compromised_mechanism_not_reactivated_by_rollback` |
| M-7. No abort after partial execution | A partially migrated state must be completed or rolled back | `nk_inv_014_partially_executed_migration_cannot_be_aborted` |
| M-8. A compromised target is rejected at validation | Never migrate into a known-bad mechanism | `CompromisedTarget` |

## 5. Dual operation during transition

Between KeysEstablished and PreviousRetired, both suites are live:

- **Producing operations** use the target suite only.
- **Consuming operations** accept both. The old keys are in Retiring, then Retired, which permit
  consuming operations (`KEY_LIFECYCLE.md` §3).

This window is the only time two suites coexist. The policy for the window is an explicit policy
version, not a runtime merge.

## 6. Durability (implementation requirements, v0.4+)

- Migration state and the ledger are persisted with atomic writes before each phase transition is
  acknowledged.
- The ledger's `last_sequence` is monotonic storage (same options as `DOWNGRADE_RESISTANCE.md` §4.3).
- Each item records its result. Verification re-reads the stored artifact, not a cached copy.

## 7. Out of scope

- Re-encrypting data whose plaintext NoKitty cannot access (the data owner must run the migration).
- Migrating keys held by third parties.
