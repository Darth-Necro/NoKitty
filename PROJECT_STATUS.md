# Project Status

Engineering coordination ledger. Not a promotional document. Last reconciled 2026-12-04 (PROMPT CODE 004).

## Current milestone

**M0 — Foundation.** Implemented and CI-verified. Owner closeout actions pending (section "Owner actions").
Per-requirement status: [ACCEPTANCE.md](ACCEPTANCE.md).

## Repository state (verified via GitHub API, 2026-12-04)

| Item | Current state | Verified by |
|---|---|---|
| Repository | `Darth-Necro/NoKitty`, public | `GET repos/Darth-Necro/NoKitty` |
| Default branch | `claude/dreamy-cerf-22mhbs` (session branch). **Not yet `main`.** Owner action B-1. | `default_branch` field |
| `main` | `829f36d`, merge of PR #2 (foundation). CI on that commit: CI, SBOM, cargo-deny, Verify all success. | `GET branches`, check runs |
| Foundation PR #2 head (merged) | `47b9b81` (owner acceptance of ADRs and base confirmation); merged into `main` as `829f36d` | `GET pulls/2`, `git ls-remote` |
| PR #2 (foundation) | **Merged** into `main` at 2026-12-04 13:35:24Z (merge commit `829f36d`) by account `Darth-Necro`. Not merged by this agent. Marked ready for review at 13:35:04Z by the same account. | PR #2 API (`merged: true`) |
| CI on `47b9b81` | CI and Supply chain, push and pull_request: all success | Actions runs 47345070392, 47345070041, 47345080666, 47345080795 |
| Session branch head | Carries post-merge status documents not yet on `main`. Submitted as draft PR #4 to `main` (CI green on PR #4 head `cb1555f`, the pre-reconciliation head). | `git ls-remote`; `GET pulls/4` |
| PR #1 (Dependabot) | `actions/upload-artifact` 6.0.0 → 7.0.2. Base: `main` (retargeted from the session branch on 2026-12-04). CI success on head `2773bb3`. Not merged. | `GET pulls/1`; check runs |
| PR #3 (Dependabot) | `actions/checkout` 6.0.3 → 7.0.1. Base: `main` (retargeted from the session branch on 2026-12-04). CI success on head `b7e37e7`. Not merged. | `GET pulls/3`; check runs |
| Private vulnerability reporting | **Disabled** (`enabled: false`) | `GET repos/Darth-Necro/NoKitty/private-vulnerability-reporting` |
| Repository description and topics | Not set. Owner-specified values were not applied; the proxy refused the settings write. | `GET repos/Darth-Necro/NoKitty` |

## Active agents and assignments

Assignment is distinct from verified implementation.

| Agent | Assignment | Status | Verified implementation |
|---|---|---|---|
| Agent 01 (Haiku) | M0 foundation (PROMPT CODE 001, 004) | IMPLEMENTED; merged into `main`; CI-verified on `829f36d` | `main` at `829f36d` |
| Agent 02 (Sonnet) | PROMPT CODE 002: provider engineering | ASSIGNED. No branch visible on the remote as of 2026-12-04. | None in repository |
| Agent 03 (Opus) | PROMPT CODE 003: cryptographic architecture | IN_PROGRESS. Remote branch `claude/zealous-ramanujan-g2gesj` (commit `e29dcc5`, "Add executable architectural reference model") exists. Not on `main`; not reviewed or verified by Agent 01; not modified by Agent 01. | Reference model on a remote branch only. Not integrated. |
| Owner | Release authority, default branch, repository settings | ACTIVE | — |

## Completed requirements

Per-requirement status: [ACCEPTANCE.md](ACCEPTANCE.md). Foundation requirements NK-FND-001 through NK-FND-023 are
implemented. Those at `VERIFIED_CI` have a green run on `8beab83` or on `47b9b81`.

## Pending requirements

- NK-FND-013 (security disclosure) remains `IMPLEMENTED`: the policy is complete, but the reporting channel is disabled.
- NK-FND-020 is `VERIFIED_CI`. Integration into the permanent default branch is a separate owner action.

## Known blockers

| ID | Blocker | Type | Required action | Owner |
|---|---|---|---|---|
| B-1 | Default branch is still the session branch. `main` (`829f36d`) holds the foundation but is not the default. | Owner action | Change default branch to `main` (see "Owner actions") | Project owner |
| B-2 | Private vulnerability reporting is disabled. | Owner action | Enable it (see "Owner actions") | Project owner |
| B-3 | OpenSSL release-support policy unverifiable: `openssl-library.org` and `docs.openssl.org` refused by the egress proxy (HTTP 403). | External (environment) | Owner decides on a network allowlist change | Project owner |
| B-4 | Trademark and export-control review not performed. | Legal | Counsel review | Project owner |
| B-5 | Windows and macOS are not in the CI matrix. | Scope (optional) | Owner decision | Project owner |
| B-6 | Repository description and topics not applied; the proxy refused the settings write. | Owner action | Apply values (see "Owner actions") | Project owner |
| B-7 | Upstream release notes for `actions/checkout` v7.0.1 and `actions/upload-artifact` v7.0.2 unreachable (HTTP 403). Compatibility is established by CI results only. | External (environment) | Owner review of release notes, or accept CI evidence | Project owner |

Resolved since the last reconciliation: B-1 of the earlier ledger (`main` created as a base commit, PR #2 opened against it).
Owner acceptance of ADR-0001 to ADR-0006 and confirmation of `main` as the base were recorded in commit `47b9b81`.

## Open architectural decisions (awaiting Agent 03 or the owner)

1. OpenSSL integration mechanism (binding choice, or an owned FFI layer).
2. Runtime role of liboqs (research-only, or runtime-capable), given the upstream production statement.
3. Provider trait or interface contract, including error and secret-handling rules.
4. Key, envelope, and signature formats.
5. Minimum algorithm set and deprecation policy.
6. Cryptographic threat model and security invariants.
7. Whether `unsafe` is permitted in any cryptographic crate.

## Owner actions

These cannot be done from this agent session. Exact steps:

**B-1 — default branch.** Settings → Branches → Default branch → select `main` → Update → confirm. Pull requests #1 and #3 were retargeted to `main` on 2026-12-04. Nothing further is required for them under B-1.
Equivalent API (requires admin): `gh api -X PATCH repos/Darth-Necro/NoKitty -f default_branch=main`

**B-2 — private vulnerability reporting.** Settings → Code security → Private vulnerability reporting → Enable.
Equivalent API (requires admin): `gh api -X PUT repos/Darth-Necro/NoKitty/private-vulnerability-reporting`

**B-6 — description and topics.** Settings → General → Description, and the "Topics" field on the main page. Values:
- Description: `Open-source post-quantum cryptography and cryptographic resilience engineering in Rust. Experimental development.`
- Topics: `cryptography`, `post-quantum-cryptography`, `crypto-agility`, `cryptographic-research`, `rust`, `openssl`, `liboqs`, `cybersecurity`, `open-source`

**PR #2.** Merged by the owner's account at 13:35:24Z. Nothing further required for it.

**ADRs.** Accepted by the owner on 2026-12-04 (commit `47b9b81`).

## Current release maturity

**Experimental development.** Version 0.1.0. No published release exists.

## Next integration dependencies

1. Owner default-branch change to `main` (B-1).
2. Merge of the post-merge status PR (draft PR #4, base `main`) into `main`. Owner approval required.
3. Dependabot PRs #1 and #3 (base `main`): owner review and decision. Not auto-merged.
4. Agent 03 decision on the liboqs runtime role (blocks any liboqs integration).
5. Agent 03 branch `claude/zealous-ramanujan-g2gesj` is not integrated. Integration requires an accepted ADR or contract and a pull request under AGENT_COORDINATION.md. Sonnet: no branch visible on the remote.
