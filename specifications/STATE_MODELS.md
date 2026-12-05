# State Models

| Field | Value |
|---|---|
| Author | Agent 03 |
| Status | PROPOSED (pending owner acceptance) |
| Date | 2026-12-04 |
| Authority | Where an executable model exists in `reference-models/nokitty-refmodel`, **the code is authoritative**. This document restates it. A disagreement is a documentation defect to be fixed here. |

Every stateful object in NoKitty is a finite state machine with:

- an explicit initial state;
- an explicit set of terminal states;
- a total transition function that returns an error for every undefined (state, event) pair.

There are no implicit transitions, no transitions based on time alone, and no transitions triggered by
untrusted input without authorization.

## 1. Provider lifecycle (v0.1, normative)

This refines `PROVIDER_CONTRACT.md` §4. The state names are the contract's. `Initializing` is split
into its ordered sub-steps.

| State | Meaning |
|---|---|
| `Unloaded` | Object not constructed |
| `Initializing.ContextCreated` | Private `OSSL_LIB_CTX` exists; only the `default` provider is loaded into it |
| `Initializing.VersionChecked` | Runtime version (`OpenSSL_version_num()`) read and inside the provider crate's compiled-in allowlist [3.5.0, 3.6.0) ∪ [4.0.0, 4.2.0). The policy re-checks its own accepted ranges at gate G3 (defense in depth). |
| `Initializing.SelfTested` | Known-answer self-tests run; capability set = the tests that passed |
| `Ready` | Usable |
| `Released` | Dropped; native objects freed (terminal) |
| `Failed` | Initialization failed (terminal) |

```
Unloaded ─► ContextCreated ─► VersionChecked ─► SelfTested ─► Ready ─drop─► Released
               │                  │                 │
               └──────────────────┴─────────────────┴──► Failed
```

Rules:

1. `initialize` returns either a `Ready` provider or an error. A partially initialized provider is never
   returned.
2. A self-test failure for one (algorithm, operation) pair removes that capability. Initialization fails
   (`ProviderInitialization`) only if *no* capability passes (`PROVIDER_CONTRACT.md` §4 step 2).
3. There is no transition out of `Failed` or `Released`. Retrying means constructing a new provider
   object.
4. `Ready` has no internal mutable state that affects authorization. Repeated initialization is
   safe (Agent 02 executed 200 init/use/free cycles of both providers under valgrind with no definite
   leaks: Findings §2.4).

## 2. Context (facade)

| State | Transition | Condition |
|---|---|---|
| Builder | `build()` → Context | Policy valid; each listed provider is either supplied and authorized (G3 passes for its descriptor), or absent; at least one provider bound |
| Builder | `build()` → error | Otherwise (`InvalidPolicy`, `ProviderNotAuthorized`, `ProviderVersionRejected`) |
| Context | — | Immutable. Changing the policy or the providers means building a new `Context` (`CRYPTO_AGILITY.md` §2.1). |

## 3. Policy store

| State | Event | Next | Error |
|---|---|---|---|
| Empty | `install(P)` | Active(P) | — |
| Active(P) | `install(Q)` with id(Q) = id(P), mode(Q) = mode(P), ver(Q) > ver(P) | Active(Q) | — |
| Active(P) | id differs | Active(P) | `LineageMismatch` |
| Active(P) | mode differs | Active(P) | `ModeChange` |
| Active(P) | ver(Q) ≤ ver(P) | Active(P) | `NonMonotonicVersion` |

Model: `policy.rs` (`PolicyStore`). Invariant NK-INV-016.

## 4. AEAD key and invocation budget

| State | Event | Next |
|---|---|---|
| Fresh(n = 0) | `reserve` | Fresh(n + 1) if n + 1 ≤ L |
| Fresh(n) | `reserve` with n = L | Exhausted (error `KeyInvocationLimitReached`) |
| Exhausted | `reserve` | Exhausted (error) |
| any | seal fails after `reserve` | No refund. The counter never decreases. |

L = 2^32 (SP 800-38D §8.3). `reserve` is an atomic compare-and-swap, so concurrent callers never
exceed L. Model: `aead_limits.rs`. Invariant NK-INV-020.

## 5. Key lifecycle

Normative source: `key_lifecycle.rs` (`is_edge`, `transition`, `permits`). Formal properties:
`MATHEMATICAL_SECURITY_MODEL.md` §6. Operational meaning: `KEY_LIFECYCLE.md`.

Edges (`is_edge`):

| From | To |
|---|---|
| Generated | Active, Compromised, Destroyed |
| Active | Retiring, Retired, Revoked, Compromised |
| Retiring | Retired, Revoked, Compromised |
| Retired | Revoked, Compromised, Destroyed |
| Revoked | Compromised, Destroyed |
| Compromised | Destroyed |

Who may take an edge depends on the target state (`transition`):

| Target state | Allowed actors | Rationale |
|---|---|---|
| Active | Owner | The only permissive edge |
| Retiring, Retired, Destroyed | Owner | Planned lifecycle decisions belong to the key owner |
| Revoked | Owner, TrustAuthority | Revocation is a trust decision that an authority may impose |
| Compromised | Owner, TrustAuthority, RecoveryAuthority | Anyone trusted who learns of a compromise must be able to contain it |

An `Untrusted` actor can take no edge. The exact actor rules are in `transition`, and they are
authoritative.

## 6. Migration (architecture; v0.4+ implementation)

Model: `migration.rs`.

```
Proposed ─assess─► ImpactAssessed ─validate─► ReplacementValidated ─authorize─► Authorized
  ─establish_keys─► KeysEstablished ─prepare─► TransitionPrepared ─execute_item*─► Executing
  ─verify─► Verified ─retire_previous─► PreviousRetired ─complete─► Completed
```

| Event | Allowed from | Effect |
|---|---|---|
| `validate` | ImpactAssessed | Rejects a compromised target (`CompromisedTarget`). Rejects ineligible, wrong-family or slot-dropping targets. A weaker-but-eligible target sets the "exception required" flag. |
| `authorize` | ReplacementValidated | Checks the id/from/to binding, a registered authority, the sequence > ledger (anti-replay), and the exception flag. Advances the ledger sequence. |
| `execute_item(i)` | TransitionPrepared, Executing | Idempotent per item |
| `verify` | TransitionPrepared, Executing | All items done, else `Incomplete` |
| `fail` | Any non-terminal | Records `failed_at` |
| `resume` | Failed | Returns to `failed_at` |
| `abort` | Effective phase ≤ TransitionPrepared (including Failed with `failed_at` ≤ TransitionPrepared) | → Aborted. A partially executed migration cannot be abandoned. |
| `rollback` | Effective phase ∈ {TransitionPrepared, Executing, Verified} | → RolledBack, only if every source algorithm is uncompromised and still eligible. Never after `PreviousRetired`. |

Terminal states: Completed, Aborted, RolledBack.

Tests:

- `nk_inv_014_compromised_mechanism_not_reactivated_by_rollback`;
- `nk_inv_014_partially_executed_migration_cannot_be_aborted`;
- `nk_inv_015_*`.

## 7. Recovery (architecture; v0.4+ implementation)

Model: `recovery.rs` (`is_edge`).

```
Detected ─► Contained ─► Authorized ─► ReplacementEstablished ─► Verified ─► Restored
                │
                └──────► Unrecoverable
```

- Containment precedes authorization: the compromised key is moved to `Compromised` (§5) before any
  recovery approval is collected.
- `Authorized` requires a threshold of distinct, uncompromised authorities (NK-INV-012).
- Terminal states: Restored, Unrecoverable.

## 8. CLI private-key file creation (v0.1, normative)

| Step | Requirement |
|---|---|
| 1 | Open with `O_CREAT \| O_EXCL \| O_WRONLY` and mode 0600 (`OpenOptions::create_new(true)` plus `mode(0o600)` on Unix). An existing file → refusal (exit 7). |
| 2 | Write the PEM in full. |
| 3 | `fsync` the file. |
| 4 | On any failure after creation, remove the partial file and return the error. |

No temporary-then-rename scheme is used in v0.1. It would need a 0600 temporary file in the same
directory, which adds complexity without benefit for a single write.

Reading (`PUBLIC_API.md` §6) refuses any file with `mode & 0o077 != 0`. The permission check and the
read use the **same open file descriptor** (`fstat` on the opened file), which avoids a
time-of-check-to-time-of-use race between `stat` and `open`.
