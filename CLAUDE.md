# CLAUDE.md — Operating instructions for Claude Code in this repository

Read [AGENTS.md](AGENTS.md) and [docs/governance/AGENT_COORDINATION.md](docs/governance/AGENT_COORDINATION.md)
first.

## Commands

| Purpose | Command |
|---|---|
| Full local verification | `bash scripts/verify.sh` |
| Format check | `cargo fmt --all -- --check` |
| Compile all targets | `cargo check --workspace --all-targets --locked` |
| Clippy (warnings denied) | `cargo clippy --workspace --all-targets --locked -- -D warnings` |
| Tests | `cargo test --workspace --locked` |
| Documentation | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` |
| Document and link check | `bash scripts/check-docs.sh` |
| Dependency policy | `cargo deny --locked check advisories bans licenses sources` |

Always pass `--locked`. Do not regenerate `Cargo.lock` unless a dependency change is part of the
assigned task.

## Boundaries

- Do not implement cryptographic algorithms, protocols, parameters, key formats, envelope formats,
  or trust-anchor logic. These belong to Agent 03 and require an approved contract.
- Do not add dependencies on OpenSSL or liboqs without an approved ADR.
- Do not add Grey Hat Cartel security-ecosystem repositories as dependencies. NoKitty is separate.
- Do not add telemetry, advertising, subscriptions, or mandatory external services.
- Do not modify GitHub repository permissions, branch protection, or secrets.
- Do not force-push, and do not delete remote branches.

## Conventions

- Report verification results verbatim, including failures. Do not mark a requirement verified
  without a command that was run and its result recorded in `ACCEPTANCE.md`.
- Keep `README.md` limited to implemented capabilities, with planned items labeled as planned.
- Do not include model identifiers in commit messages, pull request titles or bodies, code comments,
  or repository files.
- Do not place credentials, tokens, or private keys anywhere in the repository.
