# Trust Recovery Engine

| Field | Value |
|---|---|
| Author | Agent 03 |
| Status | PROPOSED (pending owner acceptance). **Architecture only**: no implementation before v0.4. |
| Date | 2026-12-04 |
| Executable form | `reference-models/nokitty-refmodel/src/recovery.rs` |
| Invariants | NK-INV-012, NK-INV-014 |

## 1. Purpose

Recovery restores a trustworthy state after a key or authority compromise, without letting the attacker
who caused the compromise steer the recovery.

## 2. Phases

Normative: `STATE_MODELS.md` §7.

1. **Detected:** a compromise is reported (by a trusted actor, an intelligence record, or an operator).
2. **Contained:** the affected keys move to Compromised (`KEY_LIFECYCLE.md`). Producing operations stop
   immediately. Containment needs **no quorum**: any trusted actor may restrict, but only a quorum may
   restore.
3. **Authorized:** a threshold of recovery authorities approves a specific replacement.
4. **ReplacementEstablished:** the replacement key is generated and bound.
5. **Verified:** the replacement is tested (sign/verify, encaps/decaps) and its binding is confirmed by
   the authorities.
6. **Restored.**

Alternative terminal state: **Unrecoverable**. If no quorum can be formed, the system stays contained.
It does not fall back to a weaker authorization.

## 3. Quorum rules (`recovery::Config`, `authorize`)

| Rule | Check |
|---|---|
| R-1 | Threshold t ≥ 2: no single-authority recovery (`ThresholdTooLow`) |
| R-2 | t ≤ n (`ThresholdUnreachable`) |
| R-3 | No duplicate authorities in the configuration (`DuplicateAuthority`) |
| R-4 | Approvals are counted once per distinct authority, and only if they reference this request id |
| R-5 | An authority is *ineligible* if its own key is compromised, or if the key that registered it is compromised (compromise of the registrar taints everything it registered). Ineligible approvals do not count. |
| R-6 | If fewer than t authorities remain eligible, the request fails immediately with `Unrecoverable`, before approvals are counted |
| R-7 | The replacement key is not a compromised key (`CompromisedReplacement`) |
| R-8 | The replacement key is not a recovery-authority key (`ReplacementIsRecoveryKey`): separation of roles |
| R-9 | Fewer than t valid approvals → `InsufficientApprovals` |

The configuration is established **before** any compromise. It is never edited as part of the recovery
it governs.

Test: `nk_inv_012_recovery_requires_independent_quorum`.

## 4. Independence

The model checks identity distinctness only. Real independence is organizational:

- authorities in different administrative domains;
- keys generated and held separately;
- no shared credentials or shared hardware;
- out-of-band confirmation of a recovery request.

The deployment guide for v0.4 must state these as operator requirements. NoKitty cannot verify them.

## 5. Approval mechanism (v0.4 design constraints)

- Each approval is an ML-DSA-87 signature by an authority key, under context `"nokitty.recovery.v1"`,
  over a canonical encoding of (recovery id, compromised key fingerprint, replacement key fingerprint,
  sequence).
- Approvals are counted, not aggregated. No threshold-signature scheme is used, because none is
  standardized for ML-DSA. Counting t independent signatures reduces to the SUF-CMA security of each
  authority key.
- A recovery request has an expiry and a sequence number (replay resistance, as in migration).

## 6. Recovery of authorities themselves

If a recovery authority is compromised, it is removed by a recovery action whose quorum excludes it. If
the number of uncompromised authorities falls below t, the configuration is Unrecoverable for
authority-replacement purposes. The owner must re-establish the authority set out of band. This
document records that limit instead of hiding it.
