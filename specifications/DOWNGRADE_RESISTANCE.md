# Downgrade Resistance

| Field | Value |
|---|---|
| Author | Agent 03 |
| Status | PROPOSED (pending owner acceptance) |
| Date | 2026-12-04 |
| Executable form | `reference-models/nokitty-refmodel/src/migration.rs` (`check_not_weaker`, `Authorization`, `Ledger`), `policy.rs` (`PolicyStore`), `kdf_info.rs` |
| Invariants | NK-INV-001, 003, 009, 014, 015, 016 |

A *downgrade* is any event that makes a cryptographic operation use a weaker mechanism than the one that
was authorized or expected. Weaker can mean another algorithm, a lower parameter set, a lower
classification, a research or legacy mechanism, an older policy, or an unauthorized provider. NoKitty
treats downgrade resistance as a structural property, not a runtime negotiation.

## 1. Downgrade vectors

| ID | Vector | Example | Defense | Section |
|---|---|---|---|---|
| D-1 | In-band algorithm selection | A message header says "ml-dsa-44" to a verifier expecting ML-DSA-87 | Algorithm from typed key or `expected` only | §3.1 |
| D-2 | Fallback on failure | Provider error triggers a retry with another provider or algorithm | No fallback | §3.2 |
| D-3 | Alias or unknown identifier | "kyber768" maps to something | Exact identifiers | §3.3 |
| D-4 | Policy rollback | An older policy with weaker rules reinstalled | Monotonic versions | §4 |
| D-5 | Migration to a weaker suite | ML-KEM-1024 → ML-KEM-512 | `check_not_weaker` plus explicit exception | §5 |
| D-6 | Provider downgrade | OpenSSL 3.0 or a lookalike provider loaded | Version allowlist, private library context, property query | §6 |
| D-7 | Key reuse across parameter sets or algorithms | A seed for ML-KEM-1024 reused for ML-KEM-512 | Key binding; KDF `info` binding | §5.4 |
| D-8 | Mode confusion | Pre-hash signature accepted as pure | Separate identifiers and domain bytes | §3.4 |
| D-9 | Reactivation of a compromised or revoked key or mechanism | Rollback of a migration whose source was compromised | Monotone lifecycle | §5.3 |
| D-10 | Research mechanism in operational use | Research policy installed over operational | Mode immutability per lineage | §4.2 |

## 2. Definition of "not weaker"

For suites s, t (one algorithm per family slot), `s ⪯ t` ("t is not weaker than s") is defined in
`MATHEMATICAL_SECURITY_MODEL.md` §5. In summary, for every slot:

- the target keeps every slot the source has;
- the target's classification is eligible (Approved or ApprovedRestricted);
- the target's classification rank is ≥ the source's;
- the target's NIST category is ≥ the source's.

This is a preorder, not a total order. Suites that are incomparable require an explicit downgrade
exception to move between them in the "losing" direction.

**Why classification rank and category, not "bit security".** The registry's classification is the
project's reviewed judgment (`ALGORITHM_REGISTRY.md`). The NIST categories are the only
standard-defined ordinal comparison for post-quantum parameter sets. Neither is a precise security
estimate. Combining them as a product order avoids inventing a scalar that the standards do not
define.

## 3. Structural defenses at the API

### 3.1 No in-band negotiation [NK-INV-009]

NoKitty v0.1 has no protocol and therefore no negotiation. Every operation's algorithm is fixed by the
caller's typed key or by an explicit `expected` argument. A future protocol or format MUST:

- authenticate the algorithm identifiers it carries (include them in the signed or MACed transcript,
  or in KDF `info` per §5.4);
- check carried identifiers against local policy, never follow them.

### 3.2 No fallback [NK-INV-003]

One request, one provider call. Unsupported → `UnsupportedAlgorithm`. Failure → the error.

### 3.3 Exact identifiers [NK-INV-001]

No aliases, no case folding, no prefix matching.

### 3.4 Mode separation

Pure ML-DSA and HashML-DSA have different identifiers. FIPS 204 separates them by the domain byte
0x00 versus 0x01 in M′. HashML-DSA is Disabled in v0.1.

## 4. Policy downgrade

### 4.1 Monotonic versions [NK-INV-016]

`PolicyStore::install(new)` requires:

- the same lineage id;
- the same mode;
- `new.version > active.version`.

Replay of an old policy, or reinstallation of the current one, is rejected (`NonMonotonicVersion`).

### 4.2 Mode immutability

Operational and research policies are separate lineages. No installation changes mode.

### 4.3 Persistence of the high-water mark (v0.2 decision)

In v0.1 policies are constructed in-process and the store is in memory. After a restart, an application
could construct an older policy. This is not an attack in v0.1, because the application *is* the policy
author (trusted in-process configuration, `POLICY_ENGINE.md` §8).

Once external policies exist (v0.2), the highest accepted version per lineage MUST be persisted in
storage that the policy source cannot roll back. Options, for owner decision at v0.2:

| Option | Mechanism | Strength | Weakness |
|---|---|---|---|
| 1 | Version floor compiled into the release | Simple; no storage | Floor moves only by release |
| 2 | Signed, monotonic version file under a separate authority key | Works offline | File deletion resets the floor unless combined with option 1 |
| 3 | OS-backed monotonic counter (TPM NV counter) | Rollback-resistant | Platform-specific; not portable |
| 4 | Policy `not_after` expiry plus a short validity window | Bounds the replay window without state | Needs a trusted clock; G0 already supports `not_after` |

Recommendation: options 1 + 4 for v0.2. Option 1 is a hard floor. Option 4 limits the window in which an
old but valid policy can be replayed. Option 3 is a later hardening.

## 5. Migration and key-level downgrade

### 5.1 Not-weaker check [NK-INV-015]

`Migration::validate` calls `check_not_weaker(from, to)`. On failure, the migration proceeds only if
the authorization carries `downgrade_exception = true`. Even then the target must be eligible
(`IneligibleTarget` is never overridable).

### 5.2 Authorization binding and replay

An `Authorization` binds:

- `migration_id`;
- a `sequence` strictly greater than the ledger's last sequence;
- the exact `from` and `to` suites;
- the approving `authority`, which must be registered in the ledger (authority compromise is handled by removing it from the ledger; see `RECOVERY_ENGINE.md`);
- the downgrade exception flag.

Any mismatch or replay → `MigrationError`.

### 5.3 No rollback to compromise [NK-INV-014]

`rollback` is allowed only from the phases `TransitionPrepared`, `Executing` or `Verified` (or from
`Failed`, if the failure occurred in one of them). In particular it is not allowed once the previous keys
have been retired. It is forbidden (`RollbackForbidden`) if any source algorithm:

- is in the ledger's compromised set; or
- is no longer eligible (Approved or ApprovedRestricted) in the current registry.

### 5.4 Key-level binding

Two mechanisms prevent cross-parameter or cross-algorithm reuse of key material:

1. **Seeds are bound to one algorithm.** A key object records its algorithm at creation or import
   (NK-INV-008). Seed-only PKCS#8 carries the algorithm OID, which is checked against `expected` on
   import (`KEY_FORMATS.md`).
2. **Derived keys are bound to their context.** The KDF `info` includes the canonical identifiers of the
   KEM and of the target algorithm, the protocol version and the output length (`KEY_DERIVATION.md`).
   An AEAD key derived under ML-KEM-768 therefore differs from one derived under ML-KEM-1024 from the
   same shared-secret bytes. A downgrade of the KEM changes every derived key, so it cannot go unnoticed
   in an authenticated protocol.

## 6. Provider downgrade

- **Version allowlist.** G3 accepts only versions in [3.5.0, 3.6.0) ∪ [4.0.0, 4.2.0). Unknown future
  lines are rejected until evaluated (fail closed). This prevents silently running against a system
  OpenSSL without PQC (Agent 02 observed OpenSSL 3.0.13 as the system library on the Ubuntu 24.04 development host: Findings §0).
- **Private library context and property query.** Algorithms are fetched only from the `default`
  provider loaded into NoKitty's own `OSSL_LIB_CTX`, with property query `provider=default`
  (`PROVIDER_CONTRACT.md` §4). A third-party provider loaded into the global context by another
  component cannot capture NoKitty's fetches.
- **Self-test.** A capability is reported only after a known-answer self-test passes. A provider that
  claims ML-KEM but computes something else fails closed.

## 7. Verification

| Defense | Test |
|---|---|
| §3.1 | `nk_inv_009_verifier_expected_algorithm_overrides_key_metadata` |
| §3.2 | `nk_inv_003_*` |
| §3.3 | `nk_inv_001_*`, `ids::tests::parse_is_exact_no_aliases` |
| §4.1, §4.2 | `nk_inv_016_policy_store_is_monotonic_and_mode_preserving` |
| §5.1 | `nk_inv_015_migration_downgrade_requires_explicit_exception_and_is_never_to_ineligible` |
| §5.2 | `nk_inv_015_replayed_authorization_rejected` |
| §5.3 | `nk_inv_014_compromised_mechanism_not_reactivated_by_rollback` |
| §5.4 | `kdf_info::tests::injective_over_adversarial_corpus`, `nk_inv_008_key_algorithm_binding` |
| §6 | `nk_inv_017_*`; Level 5 test 7 against the real provider (pending implementation) |
