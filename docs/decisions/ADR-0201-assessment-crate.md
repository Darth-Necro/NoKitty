# ADR-0201: `nokitty-assess` crate for the read-only health check

- **Status:** Accepted (owner, 2026-12-09, recorded from the owner's reply "accepted" in the session).
  Covers the new workspace member, the `assess` CLI command and the public interface. Independent review is
  still outstanding and is not implied by acceptance.
- **Date:** 2026-12-09
- **Author:** Agent 01 area (non-cryptographic defensive assessment engineering), under the owner's
  defensive-engineering directive
- **Review required from:** owner; Agent 03 (confirm that no cryptographic decision is taken); independent reviewer

## Context

ADR-0108 froze v0.1 at five crates and listed discovery and inventory as deferred. The directive asks for a
local, read-only assessment capability that needs no trust in experimental cryptography. That capability reads
untrusted files and has a different risk profile from `nokitty-core`, which performs no file parsing of
real-world formats.

## Decision

Add one crate, `nokitty-assess`, that depends only on `nokitty-core` (OID decoding and the algorithm table)
and `zeroize` (already in the lockfile, same pinned version). It contains no cryptographic primitive, makes no
authorization decision, never depends on a provider crate, and is reached from `nokitty-cli` only through the
new `assess` command.

## Alternatives considered

1. **Module inside `nokitty-core`.** Rejected: core's contract is strict codecs for NoKitty's own formats;
   mixing in a lenient reader of third-party formats would blur the boundary Agent 03 designed and enlarge the
   reviewable core.
2. **Module inside `nokitty-cli`.** Rejected: untestable as a library, and a future GUI must reuse the same
   backend (directive part 18).
3. **Third-party X.509 crate (for example `x509-parser`).** Rejected for now: a large transitive graph for a
   dozen fixed fields, plus a licensing and advisory surface to maintain. Revisit if required fields grow.
4. **Shell out to `openssl x509`.** Rejected: executes external code on user-selected files and depends on the
   installed OpenSSL's behavior.

## Rationale

A separate crate gives a build, dependency and review boundary around the one component that parses
attacker-influenced bytes, without touching the provider architecture.

## Security implications

New parsing surface for untrusted input; mitigated by strict bounds, no recursion, the tests listed in
`docs/development/ASSESSMENT.md` §2, and `#![forbid(unsafe_code)]`. **Gap:** no fuzz target yet.

## Compatibility implications

Additive. No existing public interface changes. `Cargo.lock` gains one workspace package entry; no external
dependency is added.

## Licensing implications

None; Apache-2.0 like the rest of the workspace.

## Verification

Requirements NK-DEF-004 to NK-DEF-009, NK-DEF-017, NK-DEF-018; commands in ACCEPTANCE.md.

## Consequences

`docs/architecture/SUBSYSTEMS.md` gains a row. Further assessment subsystems (dependency inspection, CBOM)
need their own ADRs and Agent 03 contracts.

## Reconsideration conditions

If parsing needs outgrow a bounded reader, or Agent 03 requires the assessment tables to derive from the
algorithm registry mechanically.

## Review requirements

Owner acceptance; independent parser review before any claim beyond "experimental".
