# Contributing to NoKitty

More guardians are welcome. NoKitty is a hobby-scale open-source project with a serious subject:
a replaceable-cryptography toolkit that is still experimental and has not been independently
reviewed. You do not need to be a cryptographer to help. Documentation fixes, test cases, build
reports, and careful questions are all useful.

The one hard rule: cryptography here is not improvised. Algorithms, formats, and trust logic come
from approved specifications, and every contribution is reviewed for correctness and security
before merge.

## Ground rules

1. Read [GOVERNANCE.md](GOVERNANCE.md), [AGENTS.md](AGENTS.md), and the requirement identifiers in
   [REQUIREMENTS.md](REQUIREMENTS.md).
2. Do not implement cryptographic algorithms, protocols, parameters, key or data formats, or
   trust-anchor mechanisms. These require approved architectural contracts (see
   `docs/process/AGENT_COORDINATION.md`). Pull requests that do so will be closed or held.
3. Do not add telemetry, advertising, subscriptions, or mandatory external services.
4. Do not add a dependency without a rationale in the pull request and passing `cargo deny` results.
5. Never include secrets, private keys, tokens, or real confidential data in code, tests, fixtures,
   issues, or commits.

## Workflow

1. Work from `main`. It is the canonical branch, but it is not yet the GitHub default branch
   (`PROJECT_STATUS.md`, blocker B-1), so a plain `git clone` checks out an older session branch.
   Switch first:

   ```bash
   git clone https://github.com/Darth-Necro/NoKitty.git
   cd NoKitty
   git switch main
   git switch -c my-change
   ```

2. Make one logical change per pull request.
3. Run the local verification script before pushing. It needs only the pinned Rust toolchain, which
   `rustup` installs from `rust-toolchain.toml` on first use (see
   [docs/development/GETTING_STARTED.md](docs/development/GETTING_STARTED.md)):

   ```bash
   bash scripts/verify.sh
   ```

   It runs the same format, compile, Clippy, test, rustdoc, documentation and dependency-policy
   steps as the `Verify` and `Dependency policy` CI jobs. It prints a note for anything it skipped:
   `cargo deny` when `cargo-deny` is not installed, and the tests marked `#[ignore]`, which need
   OpenSSL 3.5.x or 4.0/4.1. Timings and what CI runs beyond it are in
   [docs/maintenance/CI_AND_DEPENDENCIES.md](docs/maintenance/CI_AND_DEPENDENCIES.md).
4. Open a pull request **with base branch `main`**. GitHub preselects the default branch; change it.
   Use the template in `.github/pull_request_template.md`. Fill in every section; write
   "Not applicable" where a section does not apply.
5. Security-sensitive changes require review by the project owner and, once one exists, by an
   assigned security reviewer. Do not claim a review that did not occur.

## Where to start

- What is tested on which platform: [docs/maintenance/SUPPORT_MATRIX.md](docs/maintenance/SUPPORT_MATRIX.md).
- What the project is working towards and what is blocked:
  [docs/maintenance/NEXT_MILESTONE.md](docs/maintenance/NEXT_MILESTONE.md).
- Dependency updates, including the native OpenSSL and liboqs pins, follow
  [docs/maintenance/CI_AND_DEPENDENCIES.md](docs/maintenance/CI_AND_DEPENDENCIES.md).

## Commit and code standards

- Rust formatting is enforced by `rustfmt` (`rustfmt.toml`).
- Clippy warnings are errors (`-D warnings`). Do not add `#[allow(...)]` without a comment that
  states the reason and the scope.
- `unsafe` code is denied workspace-wide. Any future `unsafe` block requires an explicit, reviewed
  exception with a `// SAFETY:` comment and tests covering it. See `docs/decisions/` for the
  approach being adopted.
- Application code must not use `unwrap`, `expect`, `panic!`, `todo!`, or `unimplemented!`.
- Error results must be handled explicitly. Security-relevant errors must not be discarded.
- Do not print secret-bearing values in logs, errors, or debug output.
- Do not weaken or delete tests to obtain a passing result.

## Documentation

- Document every user-visible behavior change in `CHANGELOG.md` under "Unreleased".
- Keep implemented and planned capabilities separate in `README.md`.
- Do not state a cryptographic property that is not backed by a cited, reviewed source.

## Licensing of contributions

Contributions are accepted under the Apache License 2.0 (see [LICENSE](LICENSE)). By submitting a
contribution, you state that you have the right to submit it under that license. Contributors keep
ownership of their contributions unless a separate written agreement says otherwise. The project
does not currently require a contributor license agreement, and none is established by this file.

## Conduct

All participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Reporting vulnerabilities

Do not report vulnerabilities in public issues or pull requests. Follow [SECURITY.md](SECURITY.md).
