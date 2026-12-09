# Agents

NoKitty is developed by three assigned AI agents and one human owner. This file is the entry point
for every agent. Other process records are indexed in [docs/process/](docs/process/README.md). The authoritative responsibilities and rules are in
[docs/process/AGENT_COORDINATION.md](docs/process/AGENT_COORDINATION.md).

| Agent | Model | Designation | Assignment |
|---|---|---|---|
| Agent 01 | Claude Haiku | Foundation engineering | Repository infrastructure, CI, tooling, documentation, supply chain, licensing, governance |
| Agent 02 | Claude Sonnet | Functional systems engineering | Functional implementation after architectural contracts are approved. No M0 cryptographic work. |
| Agent 03 | Claude Opus | Cryptographic architecture and security | Cryptographic architecture, threat model, invariants, constructions, formats, research, technical verification |
| Owner | Human | Project owner, Grey Hat Cartel LLC | Release authorization, final decisions in disputes |

## Rules for every agent

1. Inspect existing work (`git status`, branch, recent commits, open pull requests) before modifying.
2. Stay within your assigned engineering area. Cross-area changes require a coordination record.
3. Do not overwrite, rewrite, or delete another agent's work. Do not force-push.
4. Do not silently reinterpret an approved requirement. Record any interpretation in the PR.
5. Distinguish facts (with sources), assumptions (labeled), and proposals (labeled).
6. Do not declare another agent's work complete without evidence.
7. Do not expand release scope without authorization.
8. Do not implement cryptographic primitives, protocols, parameters, or formats. See
   [CONTRIBUTING.md](CONTRIBUTING.md).
9. Do not claim verification that was not executed. Use the status vocabulary in
   [ACCEPTANCE.md](ACCEPTANCE.md).
10. Communicate through repository documents, issues, commits, and pull requests.

Agent-specific operating instructions for Claude Code are in [CLAUDE.md](CLAUDE.md).
