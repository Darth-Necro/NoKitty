# Process documents

NoKitty is built by three AI agents under a human owner's authority. These documents record how
that work is coordinated, handed off and reconciled. They are kept for auditability: they explain
why the engineering record looks the way it does. Reviewers of the code and its security
properties do not need them. Start from the [README](../../README.md) instead.

| Document | Content |
|---|---|
| [AGENT_COORDINATION.md](AGENT_COORDINATION.md) | Authority matrix, rules and handoff protocol for the agents and the owner |
| [SONNET_HANDOFF.md](SONNET_HANDOFF.md) | Agent 02's provider-engineering handoff |
| [AGENT_03_REVIEW.md](AGENT_03_REVIEW.md) | Agent 03's review of the Agent 02 handoff |
| [STATUS_LEDGER_2026-12-05.md](STATUS_LEDGER_2026-12-05.md) | Archived PR-by-PR status reconciliation through 2026-12-05 |

The normative engineering contracts between agents stay in `docs/development/`
(`OPUS_TO_SONNET_CONTRACT.md`, `OPUS_TO_HAIKU_CONTRACT.md`), because code, tests and specifications
cite them by path.
