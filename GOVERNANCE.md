# Governance

Status: effective at milestone M0 (Foundation). Last reviewed 2026-12-04.

## Maintainer

Grey Hat Cartel LLC is the initial project maintainer and the owner of the NoKitty repository
(`Darth-Necro/NoKitty`). No external maintainers exist at this time. This document does not
imply that any external maintainer, reviewer, or security auditor has been appointed.

## Decision authority

| Decision | Authority |
|---|---|
| Release authorization, including any tag, version publication, or claim of release maturity | Project owner |
| Scope of a milestone | Project owner, on recommendation from the responsible agent |
| Cryptographic architecture, constructions, parameters, data and key formats, trust-anchor protocols | Assigned cryptographic architecture reviewer (Agent 03 at M0); owner approval required |
| Foundational engineering, tooling, CI, documentation | Assigned foundation engineer (Agent 01 at M0); owner review required |
| Functional implementation under an approved contract | Assigned implementation engineer (Agent 02 at M0); architecture reviewer review required |

Agent roles are defined in [AGENTS.md](AGENTS.md) and `docs/governance/AGENT_COORDINATION.md`.
Automated agents are subject to the same review rules as human contributors.

## Technical decision-making

1. Material technical decisions are recorded as Architectural Decision Records in
   `docs/decisions/` before or with the change that implements them.
2. An ADR has one of these statuses: `Proposed`, `Accepted`, `Superseded`, `Rejected`.
3. A decision is not final until its status is `Accepted` and the owner has approved it, where the
   owner's approval is required by the table above.
4. Disagreements are resolved by written argument in the relevant ADR or pull request. If that does
   not resolve it, the project owner decides.

## Contribution review

- Every change lands through a pull request. Direct pushes to the default branch are reserved for
  the owner for emergency repair and must be documented afterward.
- A pull request requires: the PR template completed; passing CI; a reviewer other than the author
  for any change touching cryptographic code, security controls, CI permissions, or dependencies.
- An author must not approve their own security-sensitive change.

## Security-sensitive change review

The following require review by the cryptographic architecture reviewer and owner approval before
merge:

- Any cryptographic primitive, construction, parameter set, or algorithm combination.
- Key, envelope, signature, or serialization formats.
- Trust-anchor, recovery, or downgrade-resistance logic.
- Changes to `unsafe` code, FFI boundaries, or cryptographic provider integration.
- New dependencies with cryptographic or native-code content.
- Changes to CI permissions, secrets handling, or release automation.

## Architectural decision records

ADRs use the template in `docs/decisions/ADR-0000-template.md`. The index is
`docs/decisions/README.md`.

## Stable and experimental functionality

- Every release declares its maturity. Currently: `Experimental development`.
- Features are labeled `stable`, `experimental`, or `planned` in documentation.
- Experimental cryptographic functionality, if ever added, must be disabled by default and must be
  labeled as unreviewed.
- No functionality is labeled stable without independent review evidence. None exists yet.

## Conflict resolution

Conflicts between agents or contributors follow the procedure in the decision-making section.
Conflicts over ownership of work are resolved by the owner. No agent may overwrite or delete
another agent's work.

## Release approval

Releases require: all required requirements in `ACCEPTANCE.md` at `VERIFIED_CI` or a documented
`BLOCKED_EXTERNAL` status accepted by the owner; updated `CHANGELOG.md`; updated `SECURITY.md`
supported-version table; and explicit owner authorization. Automated release publication is not
configured and is not permitted by this document.

## Responsible vulnerability disclosure

Vulnerabilities are handled as described in [SECURITY.md](SECURITY.md). Reporters are asked to
keep details private until a fix is available or the owner agrees to a disclosure date.

## Contributor intellectual property

Contributors retain ownership of their contributions. The project does not require transfer of
intellectual property. Any future requirement to do so requires explicit owner approval and a
published policy.

## Amendments

This document changes through a pull request approved by the project owner.
