# ADR-0003: GitHub Actions baseline

- **Status:** Accepted (owner approval, 2026-12-04)
- **Date:** 2026-12-04
- **Author:** Agent 01 (Foundation)
- **Review required from:** owner

## Context

CI must verify formatting, compilation, Clippy, tests, documentation, and CLI smoke tests, with minimum
privilege and no exposure of secrets to untrusted code.

## Decision

- Workflows: `ci.yml` (verification) and `supply-chain.yml` (dependency policy and SBOM).
- Triggers: `push` to `main`, `claude/**`, and `haiku/**`; `pull_request`; `workflow_dispatch`. No
  `pull_request_target`. No `secrets` are referenced.
- Permissions: `contents: read` at workflow level. No write permissions.
- Third-party actions pinned to full commit SHAs with the release tag in a comment:
  - `actions/checkout@df4cb1c069e1874edd31b4311f1884172cec0e10` (v6.0.3)
  - `Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0` (v2.9.3)
  - `actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f` (v6.0.0)
  SHAs were resolved on 2026-12-04 with `git ls-remote --tags` against `github.com/<owner>/<repo>`, using the
  peeled commit for annotated tags.
- `persist-credentials: false` on checkout.
- Concurrency: one run per workflow and ref; in-progress runs cancelled.
- Timeouts: 30 minutes (CI) and 45 minutes (supply chain).
- Platform: Linux (`ubuntu-24.04`) only. macOS and Windows are deferred.
- Tools installed by `cargo install ... --locked` at pinned versions rather than third-party installer actions.

## Alternatives considered

1. **Third-party toolchain action (`dtolnay/rust-toolchain`).** Not used; see ADR-0002.
2. **Tag-pinned actions (`@v6`).** Rejected. Tags are mutable. Pinned SHAs are immutable references.
3. **Full OS matrix now.** Deferred. Windows and macOS builds are not verified, and adding them without evidence
   would be a false support claim.
4. **Prebuilt cargo tool binaries from a third-party action.** Rejected to reduce supply-chain surface. Source
   builds are slower but pinned.

## Security implications

- Read-only token limits the effect of a compromised step.
- No secrets are consumed. Pull requests from forks cannot access secrets (default GitHub behavior, and no
  `pull_request_target` is used).
- Pinned SHAs reduce tag-rewrite risk. The SHAs must be re-verified when bumped.

## Licensing implications

None identified. Actions are invoked, not distributed.

## Consequences

- CI execution is not evidence until a run is observed. ACCEPTANCE.md records CI status only from an actual run.
- Upgrading an action requires a new SHA resolution recorded in a pull request.

## Review requirements

Owner review. Any change to workflow permissions or triggers requires owner approval under GOVERNANCE.md.
