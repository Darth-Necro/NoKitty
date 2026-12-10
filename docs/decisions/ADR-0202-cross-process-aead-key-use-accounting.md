# ADR-0202: Accounting for AEAD key use across processes and restarts

- **Status:** Proposed. Drafted at the owner's request (2026-12-10). An agent does not accept its own ADR:
  acceptance needs Agent 03 (cryptographic architecture) and the owner. No code, parameter or format
  changes with this document.
- **Date:** 2026-12-10
- **Author:** Agent 01 area, mathematical assurance lane (NK-MATH-010)
- **Review required from:** Agent 03; owner; independent reviewer

## Context

`InvocationBudget` (`crates/nokitty-core/src/aead_limits.rs`) caps the number of `Seal` calls per AEAD key at
`2^32`, the SP 800-38D §8.3 limit for random 96-bit IVs (read in the standard on 2026-12-10, see
`docs/assurance/MATH_STANDARDS_AND_ASSUMPTIONS.md` §1.1). Its guarantee is exactly this:
**within one process, one key wrapper object, never more than `2^32` reservations.** It is not a
guarantee across restarts, forks, snapshots, restores, copies of an imported key, or several processes.
`specifications/AUTHENTICATED_ENCRYPTION.md` §2 items 3 to 5 already confine the exposure: keys
NoKitty generates are not cloneable or exportable in v0.1, so one budget covers them; sealing with an
imported key is denied unless a policy sets `allow_seal_with_imported_symmetric_key`, and then the caller owns
the global bound.

The residual risk is therefore the imported-key opt-in, plus any future key vault or export (out of v0.1 scope).

### Quantified risk

With `q` independent uniform 96-bit IVs under one key, the probability of any repeated IV is at most
`q(q-1)/2^97` (union bound over pairs; exact arithmetic in `nokitty-mathref::probability`, Lean theorem
`gcm_pair_bound_strict`). At `q = 2^32` this is below `2^-33`. The bound grows quadratically in the number of
uses per key and **linearly in the number of keys**: `k` keys each used `2^32` times give at most `k * 2^-33`
(`k = 2^20` gives about `2^-13`, Lean theorem `fleet_bound_exceeds_2_pow_neg_14`). The standard's per-key limit
therefore does not bound fleet risk, and a counter that resets on restart can let one key exceed `2^32` uses
unnoticed: with `m` restarts each allowed `2^32`, the bound is `(m * 2^32)(m * 2^32 - 1)/2^97`, about `m^2 * 2^-33`.
A repeated IV under GCM exposes the authentication subkey and lets an attacker forge (Joux 2006, cited in
SP 800-38D reference [5]); this is a hard failure, not a gradual degradation.

## Decision options (none decided here)

**A. Status quo, documented.** Keep the in-process budget and the imported-key opt-in; state the limits in
user documentation. Cost: nothing. Residual: the caller must enforce the global bound; NoKitty cannot detect
violation.

**B. Keep imported-key sealing denied; require durable accounting only when a key vault or key export ships.**
No new mechanism now; the future feature carries the obligation. Cost: nothing now. Residual: the opt-in flag
remains available meanwhile (same as A) unless it is removed.

**C. Durable write-ahead reservation per key.** A per-key state record holds a monotonically increasing
`reserved_through` counter. Before using invocations `n+1 .. n+B`, the process durably raises
`reserved_through` by `B` (write to a temporary file, `fsync`, atomic rename, `fsync` of the directory), then
serves those `B` invocations from memory. After a crash the next process starts from `reserved_through`, so up
to `B - 1` invocations are forfeited but none is repeated: the error is always in the safe direction. Required
properties:
- ownership: exactly one state record per key identifier, writable by one process at a time (advisory lock held
  for the process lifetime; a second process is refused, not queued);
- atomicity: the rename is the commit point; a torn write leaves the previous record valid;
- crash recovery: restart rounds up to `reserved_through`; never trusts an in-memory value;
- reset: only by replacing the key (new identifier), never by editing the record;
- rollback: restoring an old record (backup, VM snapshot) lowers the counter and silently allows reuse. A local
  file cannot detect this. Mitigation requires a monotonic anchor outside the file system (hardware counter, remote
  service); without one, the property must be stated as **not** rollback-safe;
- multi-process and multi-host: not provided by a local file. Two hosts holding the same imported key remain the
  caller's problem.
Cost: persistent state, a new failure mode (cannot persist, so cannot seal), platform-specific `fsync`
semantics, and a larger reviewable surface in a crate that today performs no I/O.

**D. Deterministic IV construction (SP 800-38D §8.2.1).** A fixed field plus a counter instead of random IVs,
so uniqueness follows from the counter and not a probability. Requires changing who draws the IV (today the
provider does, behind the AEAD interface) and a uniqueness guarantee for the fixed field across devices. Needs an
ADR-0103 interface amendment, Agent 02 and Agent 03 work, and the same durable counter as C. Not recommended.

**E. Fresh subkey per message for imported keys.** Derive each message key as `HKDF(imported_key, salt)` with a
fresh random salt carried in the envelope, so each subkey is used once and the `2^32` bound applies per subkey
(unused). Collisions then require repeating a 128-bit or longer salt under one imported key, with probability at
most `q(q-1)/2^(s+1)` for an `s`-bit salt (`s = 256` is negligible for any feasible `q`). No durable state, and
it works across processes and hosts. Cost: a new envelope field and a KDF use, which is a protocol and format
decision for Agent 03 (it must also fix the `info` string and domain separation; see Lemma 1 of
`MATHEMATICAL_SECURITY_MODEL.md`), and it adds a derivation to every seal. It does not apply to keys used
outside NoKitty's envelope.

## Recommendation (for Agent 03 and the owner to accept or reject)

1. Keep **B** now: no persistent state while there is no vault or export. Reword the opt-in documentation to say
   plainly that the budget is per process and that a restart, a copy of the key, or a second process each
   re-open the exposure.
2. If sealing with imported keys is wanted as a supported feature, choose **E** over **C**: it removes the
   dependence on state that a snapshot or restore can roll back, and it is the only option that holds across
   hosts. Treat **C** as a stopgap whose rollback limit is documented.
3. Do not choose **D**.
4. Whatever is chosen, claim nothing stronger than what is built: not "nonces never repeat", but "within one process
   the count never exceeds `2^32`" (today), or the specific property of the option adopted.

## Verification plan if an option is adopted

- C: model the state machine (reserve, crash at each step, restart, concurrent writers) and check the
  no-reuse invariant by exhaustive exploration over a small state space before implementation; Kani on the
  rounding-up recovery arithmetic; fault-injection tests that kill the process between each durable step;
  a negative test that a rolled-back record is **not** detected (documenting the limit).
- E: the collision bound above in exact arithmetic (extend `nokitty-mathref::probability`); a differential test
  of the derivation against an independent HKDF implementation; negative tests for salt reuse handling and
  `info` injectivity.

## Security implications

Options C and D add persistent secret-adjacent state and a new denial-of-service condition (cannot persist).
Option E adds a protocol field. Option A and B leave the documented exposure. None changes the algorithm set.

## Consequences

Nothing changes until this ADR is accepted and a contract is written by Agent 03. Production behavior, public
API and the policy contract are untouched.
