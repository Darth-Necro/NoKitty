# Project Status

Engineering coordination ledger. Not a promotional document. Last updated 2026-12-04.

## Current milestone

**M0 — Foundation**, in progress. Requirements: NK-FND-001 through NK-FND-023 (see [REQUIREMENTS.md](REQUIREMENTS.md)).
Per-requirement status: [ACCEPTANCE.md](ACCEPTANCE.md).

## Current repository state

- Default branch `main` did **not exist** at the start of this assignment. The repository had no commits and no
  branches (verified 2026-12-04 via `git ls-remote origin` returning no refs and the GitHub REST API returning
  "This repository is empty").
- PR #2 (draft): https://github.com/Darth-Necro/NoKitty/pull/2 (head `2e2a775`, mergeable, CI green).
- Foundation work is on branch `claude/dreamy-cerf-22mhbs`, the branch assigned to this session. The assignment
  named `haiku/001-foundation`; the deviation is recorded in the M0 final report.
- No pull request existed at the start of this assignment.

## Active agents

| Agent | Assignment | State |
|---|---|---|
| Agent 01 (Haiku) | M0 foundation | Active |
| Agent 02 (Sonnet) | Functional implementation | Not started. Awaiting approved contracts. |
| Agent 03 (Opus) | Cryptographic architecture | Not started. Awaiting assignment of M1 work. |
| Owner | Release authority and decisions | Active |

## Completed requirements

See [ACCEPTANCE.md](ACCEPTANCE.md) for statuses and evidence. Completed means the acceptance condition is recorded
with evidence and a status of `VERIFIED_LOCAL` or `VERIFIED_CI`.

## Pending requirements

Requirements not yet at `VERIFIED_CI` are listed in `ACCEPTANCE.md`.

## Verification evidence

Recorded in `ACCEPTANCE.md` (per requirement) and in the M0 final report.

## Known blockers

| ID | Blocker | Type | Required action | Owner |
|---|---|---|---|---|
| B-1 | Resolved 2026-12-04: `main` created as a README-only base commit (`27bc49a`); PR #2 opened against it. Owner to confirm this base. | Resolved; base confirmed by owner 2026-12-04 | Project owner | Project owner |
| B-2 | No security reporting channel has been configured. | External | Enable GitHub private vulnerability reporting or designate a contact | Project owner |
| B-3 | Upstream OpenSSL release-support policy not verified (network restriction). | External (environment) | Verify when network allows | Agent 01 |
| B-4 | Export-control and trademark review not performed. | Legal | Counsel review | Project owner |
| B-5 | Windows and macOS not verified in CI. | Scope | Add to matrix when verified | Agent 01 |

## Open architectural decisions (awaiting Agent 03 or owner)

1. Provider integration mechanism for OpenSSL (binding choice; owned FFI layer or existing binding).
2. Runtime role of liboqs (research-only or runtime-capable), given the upstream production statement.
3. Provider trait or interface contract, including error and secret-handling rules.
4. Key, envelope, and signature formats.
5. Minimum algorithm set and deprecation policy.
6. Cryptographic threat model and security invariants.
7. Whether `unsafe` is permitted in any cryptographic crate.

## Current release maturity

**Experimental development.** Version 0.1.0. No supported production release exists.

## Next integration dependencies

1. Owner acceptance of ADR-0001 through ADR-0006.
2. Agent 03 approval of a provider contract (M1) before Agent 02 begins provider work (M2).
3. Agent 03 decision on liboqs runtime role (blocks any liboqs integration).
4. Owner decision on the `main` base branch (B-1).
