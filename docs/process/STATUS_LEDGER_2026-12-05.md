# Project Status Ledger (archived 2026-12-06)

Archived verbatim from the root `PROJECT_STATUS.md`. Superseded by the current [PROJECT_STATUS.md](../../PROJECT_STATUS.md).


Engineering coordination ledger. Not a promotional document. Last reconciled 2026-12-04 (PROMPT CODE 004).

## Current milestone

**M0 — Foundation.** Implemented and CI-verified. Owner closeout actions pending (section "Owner actions").
Per-requirement status: [ACCEPTANCE.md](../../ACCEPTANCE.md).

## Repository state (verified via GitHub API, 2026-12-04)

| Item | Current state | Verified by |
|---|---|---|
| Repository | `Darth-Necro/NoKitty`, public | `GET repos/Darth-Necro/NoKitty` |
| Default branch | `claude/dreamy-cerf-22mhbs` (session branch). **Not yet `main`.** Owner action B-1. The agent attempt on 2026-12-05 was refused: "Repository settings writes are not permitted through this proxy." (HTTP 403). | `default_branch` field |
| `main` | `5f4788d` (merge of PR #14). Deleted after PR #13 merged (absent from `git ls-remote` at 2026-12-05 14:50Z). Recreated by Agent 03 at owner request on 2026-12-05, by pushing the default-branch head `5f4788d`; at that point `main` and `claude/dreamy-cerf-22mhbs` are the same commit. | `git ls-remote --heads` |
| Foundation PR #2 head (merged) | `47b9b81` (owner acceptance of ADRs and base confirmation); merged into `main` as `829f36d` | `GET pulls/2`, `git ls-remote` |
| PR #2 (foundation) | **Merged** into `main` at 2026-12-04 13:35:24Z (merge commit `829f36d`) by account `Darth-Necro`. Not merged by this agent. Marked ready for review at 13:35:04Z by the same account. | PR #2 API (`merged: true`) |
| CI on `47b9b81` | CI and Supply chain, push and pull_request: all success | Actions runs 47345070392, 47345070041, 47345080666, 47345080795 |
| PR #4 (status and community docs) | **Merged** into `main` at 2026-12-04 14:51:55Z (merge commit `f5778a6`) by account `Darth-Necro`. Head at merge: `fc3816a`. CI on `f5778a6`: all success. | `GET pulls/4`; check runs |
| PR #1 (Dependabot) | `actions/upload-artifact` 6.0.0 → 7.0.2. Base `main`. Open, not a draft. CI success on head `2773bb3`. Owner decision. | `GET pulls/1`; check runs |
| PR #3 (Dependabot) | `actions/checkout` 6.0.3 → 7.0.1. **Merged** into `main` at 2026-12-04 14:52:43Z by account `Darth-Necro`. | `GET pulls/3`; check runs |
| PR #6 (Agent 03, cryptographic architecture) | **Merged** into `main` at 2026-12-05 14:27:30Z (merge commit `6ac197c`) by account `Darth-Necro`. CI on `6ac197c`: all seven jobs success. | `GET pulls/6`; check runs |
| PR #7 (Agent 02, provider crates) | **Merged** into `main` at 2026-12-04 21:14:52Z (merge commit `119f0c2`) by account `Darth-Necro`. | `GET pulls/7` |
| PR #8 (status ledger) | **Merged** into `main` at 2026-12-05 14:49:36Z (merge commit `06ee1cc`). Its conflict resolution kept the old `ACCEPTANCE.md` and `PROJECT_STATUS.md` text, which removed later records; restored by the PR that carries this row. | `GET pulls/8` |
| PR #12 (OpenSSL tarball pin) | **Merged** into `main` at 2026-12-05 14:45:28Z (merge commit `c46eff4`). | `GET pulls/12` |
| PR #14 (evidence restoration) | **Merged** into `claude/dreamy-cerf-22mhbs` at 2026-12-05 14:53:14Z (merge commit `5f4788d`). Head `221650f`: all required checks succeeded; the non-blocking research job finished after the merge. | `GET pulls/14`; check runs |
| PR #13 (`main` into the default branch) | **Merged** at 2026-12-05 14:49:50Z (merge commit `12684f1`). | `GET pulls/13` |
| PR #9 (public-facing docs) | **Merged** into `main` at 2026-12-04 21:13:43Z (merge commit `d7a7be7`) by account `Darth-Necro`. | `GET pulls/9` |
| Private vulnerability reporting | **Disabled** (`enabled: false`) | `GET repos/Darth-Necro/NoKitty/private-vulnerability-reporting` |
| Repository description and topics | Not set. Owner-specified values were not applied; the proxy refused the settings write. | `GET repos/Darth-Necro/NoKitty` |

## Active agents and assignments

Assignment is distinct from verified implementation.

| Agent | Assignment | Status | Verified implementation |
|---|---|---|---|
| Agent 01 (Haiku) | M0 foundation (PROMPT CODE 001, 004, 005-A) | IMPLEMENTED; merged into `main`; CI-verified on `main` at `24ca7ae` | `main` at `24ca7ae` |
| Agent 02 (Sonnet) | PROMPT CODE 002: provider engineering | IN_PROGRESS. PR #7 merged into `main` (`119f0c2`). | On `main` |
| Agent 03 (Opus) | PROMPT CODE 003: cryptographic architecture | IN_PROGRESS. PR #6 merged into `main` (`6ac197c`); ADR-0101 to ADR-0111 accepted by the owner on 2026-12-04 (`docs/decisions/README.md`). | On `main` |
| Owner | Release authority, default branch, repository settings | ACTIVE | — |

## Completed requirements

Per-requirement status: [ACCEPTANCE.md](../../ACCEPTANCE.md). Foundation requirements NK-FND-001 through NK-FND-023 are
implemented. Those at `VERIFIED_CI` have a green run on `8beab83` or on `47b9b81`.

## Pending requirements

- NK-FND-013 (security disclosure) remains `IMPLEMENTED`: the policy is complete, but the reporting channel is disabled.
- NK-FND-020 is `VERIFIED_CI`. Integration into the permanent default branch is a separate owner action.

## Known blockers

| ID | Blocker | Type | Required action | Owner |
|---|---|---|---|---|
| B-1 | Default branch is still the session branch. `main` (`5f4788d`) is identical to it but is not the default. | Owner action | Change default branch to `main` (see "Owner actions") | Project owner |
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
2. Owner decision on PR #1 (Dependabot, upload-artifact 7.0.2). Not auto-merged.
3. PR #6 (Agent 03) and PR #7 (Agent 02): merged into `main` by the owner (see the table above).
4. Agent 03 decision on the liboqs runtime role (blocks any liboqs integration).
5. Agent 03 branch `claude/zealous-ramanujan-g2gesj`: integrated through PR #6.
