# Key Lifecycle

| Field | Value |
|---|---|
| Author | Agent 03 |
| Status | PROPOSED (pending owner acceptance) |
| Date | 2026-12-04 |
| Executable form | `reference-models/nokitty-refmodel/src/key_lifecycle.rs` (authoritative for states, edges, actors and permitted operations) |
| Guidance | NIST SP 800-57 Part 1 Rev. 5 (key states and cryptoperiods). The state names here are NoKitty's; §5 maps them to SP 800-57. |
| Invariants | NK-INV-008, NK-INV-013, NK-INV-014 |

## 1. Scope in v0.1

v0.1 has **no persistent key store**. Keys exist:

- as in-memory handles inside a `Context`;
- as files written by the CLI (PKCS#8 seed-only, SPKI).

The lifecycle state of a key is therefore supplied by the application on each request (`KeyContext`,
`POLICY_ENGINE.md` §2) and enforced by gate G6. Persistent state tracking is v0.2+ work. The state
model is fixed now so that the API does not change when storage arrives.

## 2. Key roles (separation of duties)

Every key pair has exactly one role. A key is never reused across roles, algorithms or parameter sets
(NK-INV-008).

| Role | Algorithm (v0.1) | Usage | Who holds it | v0.1 |
|---|---|---|---|---|
| Data signing | ML-DSA-65/87 (44 restricted) | Sign application data | Application | Yes |
| Data key establishment | ML-KEM-768/1024 (512 restricted) | Decapsulate | Application | Yes |
| Derived AEAD key | AES-256-GCM | Seal/Open under one derivation context | Ephemeral, in memory | Yes |
| Policy authorization | ML-DSA-87 | Sign external policy documents | Policy authority | v0.2 (`TRUST_MANAGEMENT.md` §3) |
| Trust anchor | ML-DSA-87 | Sign key-binding statements | Trust authority | v0.2+ |
| Recovery authority | ML-DSA-87 | Approve recovery actions | Each recovery authority | v0.4+ (`RECOVERY_ENGINE.md`) |
| Release signing | Owner's decision (`docs/architecture/SUPPLY_CHAIN.md` §5) | Sign release artifacts | Owner | Release process |

**Why distinct keys per role.** A compromise of one role must not imply a compromise of another. A
policy-authorization key that also signs data could be induced (through an application-level signing
oracle) to sign a document that parses as a policy. Distinct keys plus distinct signature contexts
(`DIGITAL_SIGNATURES.md` §3) close both paths.

## 3. States

| State | Meaning | Permitted operations (`KeyState::permits`) |
|---|---|---|
| Generated | Created but not yet in service | Export (public and private) only |
| Active | In service | All applicable |
| Retiring | Scheduled for retirement; still in service | All applicable |
| Retired | Out of service for new protection | Decapsulate, Verify, Open, ExportPublicKey, ImportPublicKey |
| Revoked | Withdrawn by authority or owner; not known to be compromised | Decapsulate, Open (data recovery only) |
| Compromised | Private key known or suspected to be exposed | Decapsulate, Open (data recovery only) |
| Destroyed | Key material erased | Nothing |

Verify is denied for Revoked and Compromised keys. v0.1 has no trusted timestamps, so a signature
cannot be shown to predate the revocation. Decapsulate and Open stay available to the owner, because the
adversary of a compromised key already has this capability, and denying the owner only harms
availability.

## 4. Transitions

Edges and actor rules: `STATE_MODELS.md` §5 and `key_lifecycle.rs`. Summary:

- Only the Owner activates a key: the single permissive edge.
- Every other edge restricts use.
- Any trusted actor may declare a compromise.
- No edge leads back to Active or Retiring from Retired, Revoked, Compromised or Destroyed
  (`MATHEMATICAL_SECURITY_MODEL.md` Lemma 9).

## 5. Mapping to NIST SP 800-57 Part 1

| NoKitty | SP 800-57 Part 1 Rev. 5 key state | Note |
|---|---|---|
| Generated | Pre-activation | |
| Active | Active | |
| Retiring | Active (end of originator-usage period approaching) | NoKitty makes the end of the period an explicit state, so that policy can warn before it denies |
| Retired | Deactivated | Processing-only use |
| Revoked | Deactivated (revoked by authority) | SP 800-57 has no separate "revoked" state; NoKitty separates authority action from normal retirement |
| Compromised | Compromised | |
| Destroyed | Destroyed | Earlier revisions of SP 800-57 also had a "Destroyed Compromised" state. NoKitty records the history in the event log (v0.2+) instead. |
| — | Suspended | Not used. A suspended key in NoKitty is modelled as Retiring or Revoked, so that no edge returns to Active. |

SP 800-57 Part 1 Rev. 6 is at initial public draft (2025-12-05, `STANDARDS_REGISTER.md`). Changes are
evaluated when it is final.

## 6. Cryptoperiods

v0.1 enforces no cryptoperiod, because there is no store and no trusted clock. The policy's `not_after`
is a *policy* expiry, not a key expiry. Recommended application defaults, as guidance only and following
SP 800-57 Part 1 Table 1 ranges for comparable roles:

| Role | Originator-usage period (recommendation) |
|---|---|
| Data signing | ≤ 1–3 years |
| Key establishment (static) | ≤ 1–2 years |
| Policy authorization, trust anchor | Long-lived; rotation by planned migration |

These ranges are cited as orders of magnitude from SP 800-57 and are not NoKitty requirements. The
exact table values were not re-read in this session (`STANDARDS_REGISTER.md`, method K for table
content).

## 7. Generation, import, export, destruction

| Event | Rule |
|---|---|
| Generation | Inside the provider, from its DRBG. The seed is retained (`ml-kem.retain_seed`, `ml-dsa.retain_seed`) so that seed-only export is possible. |
| Import | PKCS#8 seed-only, or SPKI. Expanded or `both` private-key forms are rejected (`KEY_FORMATS.md`). Agent 02 finding F5 shows that expanded imports lose the seed. Imported AES keys are marked `Imported` and cannot seal by default. |
| Export | Explicit, separately named method; policy operation `ExportPrivateKey`; written 0600 by the CLI |
| Destruction | Drop of the handle zeroizes Rust-held copies. Native clearing depends on C-5. The CLI does not securely delete files: on journaling or copy-on-write file systems and SSDs, overwrite-in-place is not reliable, so deletion is the operator's responsibility. |

## 8. Future: persistent state (v0.2+)

Requirements for the key store design:

- state changes are append-only events, signed by the actor;
- the store is monotonic: no event removal;
- the current state is the fold of events over the edge relation, and an event that is not a valid edge is rejected;
- a compromise event propagates to every key derived from, or protected by, the compromised key
  (dependency graph).
