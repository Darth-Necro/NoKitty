# Trust Management

| Field | Value |
|---|---|
| Author | Agent 03 |
| Status | PROPOSED (pending owner acceptance). v0.1: §1–§2 normative. §3–§6: architecture for v0.2+. |
| Date | 2026-12-04 |
| Invariants | NK-INV-012, NK-INV-014, NK-INV-016 |

## 1. What NoKitty trusts in v0.1

| Trusted | Basis |
|---|---|
| The application process that builds the `Context` and its policy | In-process configuration (`POLICY_ENGINE.md` §8) |
| The pinned OpenSSL build | Supply-chain controls (`docs/architecture/SUPPLY_CHAIN.md`); assumption A3 |
| The registry compiled into the release | Release review |
| The operating system's file permissions | Assumption A6 |

Not trusted: every input byte (B1), every public key, every signature, every ciphertext, every file.

## 2. Identity binding is out of scope for v0.1

A valid signature proves only that the holder of the corresponding private key signed the message
under the context. NoKitty v0.1 provides **no** mechanism to establish who that holder is: no
certificates, no trust anchors, no key directory, no web of trust (residual risk R-8).

Applications MUST bind public keys to identities themselves, for example:

- by distributing SPKI files over an authenticated channel;
- by pinning a SPKI fingerprint (SHA-256 of the DER SPKI) in configuration;
- by using an X.509 PKI outside NoKitty. NoKitty's SPKI encodings follow RFC 9881/9935, so they can
  appear in certificates issued by other tools.

NoKitty does not parse or validate X.509 certificates in v0.1. Certificate-path validation is a large,
error-prone surface, and it is not within the v0.1 scope.

## 3. Policy authorization (v0.2)

External policies (deferred, `RELEASE_V0_1.md` §2) require:

1. **A policy-authorization key.** ML-DSA-87, used only for policy documents (`KEY_LIFECYCLE.md` §2).
2. **Canonical encoding.** A deterministic binary encoding of the policy document. The signature covers
   the encoding, the lineage id and the version. The design follows the KDF `info` principle:
   length-prefixed fields in a fixed order, with an injectivity test.
3. **Signature context.** `"nokitty.policy.v1"`, so that a policy signature can never verify as a data
   signature, and vice versa.
4. **Monotonic installation.** `PolicyStore::install` (NK-INV-016) plus the persisted high-water mark
   (`DOWNGRADE_RESISTANCE.md` §4.3).
5. **Anchor distribution.** The policy-authorization public key is compiled into the application or
   configured out of band. It is never taken from the policy document itself.

## 4. Trust anchors (v0.2+)

A trust anchor is a public key that the application accepts without further proof. Requirements:

- anchors are configured, never discovered;
- every anchor has a role (`KEY_LIFECYCLE.md` §2) and an algorithm bound at configuration;
- replacing an anchor is a migration (`MIGRATION_ENGINE.md`), authorized by the current anchor or, after a
  compromise, by recovery (`RECOVERY_ENGINE.md`);
- a compromised anchor's statements made after the compromise declaration are rejected. Statements made
  before it cannot be distinguished without trusted timestamps, so they are rejected too unless
  re-attested.

## 5. Revocation (v0.2+)

Without a persistent store, v0.1 relies on the application supplying the key state. A later revocation
mechanism needs:

- signed revocation statements under the trust-anchor role;
- freshness: a statement validity window, or a monotonic sequence;
- fail-closed behavior when the revocation status cannot be determined, configurable only toward *more*
  restrictive.

## 6. Interaction with intelligence and AI

Neither an intelligence record (`CRYPTOGRAPHIC_INTELLIGENCE.md`) nor an AI component
(`AI_RESEARCH_BOUNDARY.md`) can create, modify, revoke or install a trust anchor, a policy or a key
state. They can only produce recommendations for a human authority.
