# Cryptographic Agility

| Field | Value |
|---|---|
| Author | Agent 03 |
| Status | PROPOSED (ADR-0109 accepted by the owner 2026-12-04; this document itself is not separately accepted) |
| Date | 2026-12-04 |
| Guidance | NIST CSWP 39, "Considerations for Achieving Crypto Agility: Strategies and Practices" (final 2025-12-19; update 1 2026-06-29), consulted as informative guidance (`STANDARDS_REGISTER.md`, method S) |
| Invariants | NK-INV-001, 002, 003, 015, 016 |

## 1. Definition used by NoKitty

Cryptographic agility is the ability to replace a cryptographic mechanism (algorithm, parameter set,
implementation or provider) **without changing application code**, **without silent behavior change**,
and **without opening a downgrade path**.

The last condition is what separates agility from negotiation. NoKitty provides agility through
versioned, explicit configuration, never through runtime choice by untrusted parties.

## 2. Agility boundaries

### 2.1 Implementation agility (v0.1)

Replacing the *implementation* of a fixed algorithm, for example OpenSSL 3.5.x → 4.1.x, or a future
second operational provider:

- **Mechanism:** a new `Context` built with a new policy version that lists the new provider and its
  accepted versions. Contexts are immutable (`STATE_MODELS.md` §2).
- **Keys:** handles are bound to their provider (NK-INV-017). Keys move through seed export and import,
  as an explicit step.
- **Guarantee:** the algorithm and its encodings are unchanged, so stored artifacts (signatures,
  SPKI, PKCS#8) remain valid. Level 3 KATs and Level 4 interoperability tests prove equivalence
  *for the tested vectors*.

### 2.2 Parameter agility (v0.1)

Moving between parameter sets of one algorithm (ML-KEM-768 → ML-KEM-1024):

- the identifier includes the parameter set, so this is an algorithm change at the API level;
- policy rules name parameter sets individually (no wildcards);
- an increase is never a downgrade (`DOWNGRADE_RESISTANCE.md` §2). A decrease needs a migration exception.

### 2.3 Algorithm agility (v0.1 registry; migration v0.4+)

Replacing an algorithm with another of the same family (for example ML-DSA → SLH-DSA in v0.2):

- a registry release adds the new algorithm with a classification;
- a policy version allows it;
- existing keys migrate under `MIGRATION_ENGINE.md`;
- old artifacts stay verifiable under a consume-only classification for as long as policy allows.

### 2.4 Construction agility (v0.3+)

Changing a *construction*, for example classical-only → hybrid, or a new envelope format version:

- formats carry a version and authenticated algorithm identifiers (`ENCRYPTED_DATA_FORMATS.md`);
- every construction change needs a specification, an ADR and test vectors before it enters the registry.

### 2.5 What is deliberately not agile

| Fixed element | Reason |
|---|---|
| The `Grant` mechanism and gate order | Security architecture, not a mechanism choice |
| Exact identifier parsing | Agility must not create aliases |
| Seed-only private-key format | Interoperability and minimal secret surface (`KEY_FORMATS.md`) |
| KDF `info` layout v1 | Changing it changes every derived key. A new layout needs a new version byte (`KEY_DERIVATION.md`). |
| AEAD tag length (128) | Security floor |

## 3. Agility mechanisms and their failure modes

| Mechanism | Where | Failure mode it must avoid | Control |
|---|---|---|---|
| Registry classification | `nokitty-core::registry`, release | Reactivating a withdrawn algorithm | Raising a classification needs an ADR; lowering one is allowed on security grounds alone (`ALGORITHM_REGISTRY.md` §6) |
| Policy rules | `Policy` | Wildcards that admit future algorithms | No wildcards (`POLICY_ENGINE.md` §3) |
| Provider binding | `Context` | Call-time fallback | Bind once (NK-INV-003) |
| Provider version ranges | Policy | Silent major-version upgrade | Unknown lines rejected (fail closed) |
| Identifiers in data | Future formats | In-band downgrade | Identifiers authenticated and checked, never followed (`DOWNGRADE_RESISTANCE.md` §3.1) |

## 4. Agility readiness metrics (for owner reporting)

These are observable properties, not claims:

1. **Algorithm references outside the registry:** the number of places in product code that name an
   algorithm outside `nokitty-core::ids` or a typed constant. Target 0. Checked by review and grep in CI.
2. **Default changes without a policy version:** target 0. Enforced structurally: defaults live only in
   versioned built-in policies.
3. **Time to deprecate an algorithm:** one registry release plus one policy version. Measured at the
   first real deprecation.
4. **Artifacts without algorithm identification:** v0.1 raw signatures and raw KEM ciphertexts carry no
   identifier. That is acceptable only because the verifier supplies `expected`. A future format MUST
   identify its algorithms.

## 5. Response to a cryptographic break

See `THREAT_MODEL.md` §7. Agility is the mitigation for assumptions A1 and A2 failing. NoKitty does not
claim resistance to future cryptanalysis, quantum or AI-assisted (`SECURITY_CLAIMS.md`). It claims
only that the replacement path exists and is free of silent downgrade.
