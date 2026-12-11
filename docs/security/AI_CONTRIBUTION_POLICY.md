# AI contribution policy

| Field | Value |
|---|---|
| Status | PROPOSED. Pending owner acceptance (question Q-6 in [docs/roadmap/NK-LONG_TRACEABILITY.md](../roadmap/NK-LONG_TRACEABILITY.md)). Until accepted it states intended practice and is not a project rule. |
| Date | 2026-12-09 |
| Author | AI-assisted drafting (Agent 01 responsibility area). No human has reviewed this text. |
| Requirement | NK-LONG-024 (AI transparency) in [REQUIREMENTS.md](../../REQUIREMENTS.md); status in [ACCEPTANCE.md](../../ACCEPTANCE.md) |
| Relationship | Complements [AGENTS.md](../../AGENTS.md), [CLAUDE.md](../../CLAUDE.md) and [GOVERNANCE.md](../../GOVERNANCE.md). Where they differ, they take precedence. |

## 1. Purpose

NoKitty is developed with AI-assisted engineering. This policy says how that is described, reviewed and held
accountable, so that readers and contributors can judge the project's claims correctly. Its objective is
accountability, not concealment. It does not forbid useful AI assistance, from the project's agents or from
outside contributors.

## 2. Terms

| Term | Meaning |
|---|---|
| AI-authored | Produced mostly or wholly by an AI agent working from a human's instruction. |
| AI-reviewed | Examined by an AI agent. This is a check. It is **not** independent review, an audit or a certification. |
| Owner-accepted | Accepted by the project owner where [GOVERNANCE.md](../../GOVERNANCE.md) requires it. It records the owner's decision. It does not record technical independence. |
| Independent human review | Review by a named human, or by a pseudonym the owner can vouch for, who did not author the work. The record states the reviewer's relevant expertise, the date and the scope, and is attached as evidence. |
| Published peer review | Review by an external publication venue. No NoKitty artifact has had any. |

Only independent human review and published peer review may be called independent review. Review by an AI
agent, including one that did not write the work, never qualifies.

## 3. Rules

| ID | Rule |
|---|---|
| R1 | **A human is accountable.** The owner, or a named human contributor, is accountable for every change that is merged. AI agents are contributors with assigned responsibilities ([AGENTS.md](../../AGENTS.md)). They are not legal persons and not reviewers of record. An AI agent does not merge, accept its own ADR, or approve its own security-sensitive change. |
| R2 | **No misrepresentation.** AI agents are not presented as human employees, as qualified professional auditors, or as certifiers. No document claims human review, independent review or certification that a record does not support. No contributor, affiliation or endorsement is invented. |
| R3 | **Review is stated with its class.** A document that records review says which class in section 2 applies. The assurance-case validator (`tools/check_evidence.py`) refuses a case that claims completed review without a named reviewer, a date, a scope and counted review evidence, and refuses a reviewer name that matches an AI agent or tool. |
| R4 | **Evidence over assertion.** A security claim, a verification result or a requirement status needs a recorded command and its result (see [CLAUDE.md](../../CLAUDE.md) and the rules in [ACCEPTANCE.md](../../ACCEPTANCE.md)). Output produced by an AI agent is treated as a claim to be checked, exactly like any other contribution. |
| R5 | **Research integrity.** A derivation, proof or analysis produced by an AI agent is labelled as such. It is not counted as independent reproduction. A citation produced by an AI agent is unverified until a person or tool has checked it against the source, and an unchecked citation is flagged where it appears (see [research/recovery-model/README.md](../../research/recovery-model/README.md), section 3). Proofs are checked mechanically where a checker exists. |
| R6 | **Licensing and provenance.** The contributor is responsible for the licence of what they submit, however it was produced. Nothing is submitted that reproduces third-party code or text beyond what its licence permits. Third-party material that is incorporated is attributed in `NOTICE` or `THIRD_PARTY_LICENSES.md`. |
| R7 | **Reproducible without the session.** A result produced during an AI session must be reproducible from the repository alone: commands recorded, fixtures committed, tool versions noted. A session transcript is not an artifact. |
| R8 | **Security-sensitive changes keep their gates.** Cryptographic algorithms, parameters, formats, envelopes and trust anchors need an approved Agent 03 contract and owner approval. AI authorship changes none of that. |
| R9 | **No secrets or private data go to AI tools.** Keys, credentials, confidential plaintext and personal data are not given to an AI tool and are not committed. |
| R10 | **No dependence on an AI provider.** Building, testing and running NoKitty does not require any AI service (NK-LONG-022). The sovereignty tests check that no network, telemetry or AI-service crate is locked. |
| R11 | **Disclosure by role, not by model name.** Pull requests state whether AI assistance was used and in which role (authoring, review, test generation). Following the repository rule in [CLAUDE.md](../../CLAUDE.md), commit messages, pull request titles and bodies, code comments and repository files do not record model identifiers. Whether to keep a model-identity log outside the repository is an open owner question. |
| R12 | **Outside contributors.** Contributors may use AI assistance. They say so in the pull request description in a sentence, they remain responsible for what they submit, and a maintainer may ask for the steps that reproduce a result. |

## 4. What exists today

| Mechanism | Rule it supports | Status |
|---|---|---|
| `tools/check_evidence.py` requires every assurance case to state `review_status`, refuses `completed` without a named reviewer, a date, a scope and counted review evidence, and refuses a reviewer name that matches an AI agent or tool. The name check is a heuristic: the tool cannot establish who a reviewer is | R3 | Implemented; tests in `tools/tests/test_check_evidence.py` |
| Status vocabulary and recorded-command requirement in `ACCEPTANCE.md` | R4 | Existing |
| Research records state author class, review status and unverified citations | R5 | First record: `research/recovery-model/README.md` |
| `crates/nokitty-cli/tests/sovereignty.rs` checks that no network, telemetry or AI-service crate is locked | R10 | Implemented; passing is recorded in the sovereignty evidence file |
| Rule on model identifiers in `CLAUDE.md` | R11 | Existing rule; not mechanically checked |
| Pull request template asks whether AI assistance was used | R11, R12 | **Not implemented.** Proposed only; changing the template is an owner decision |

## 5. What this policy does not do

It is not a certification and does not make any AI output correct. It does not establish that any review has
happened. It does not claim that any particular change was reviewed line by line by a human: that is
established only by a record in the pull request, an ADR or `ACCEPTANCE.md`, and the absence of such a record
means the review did not happen.

## 6. Open questions for the owner

1. Accept, change or reject this policy (Q-6).
2. Whether to keep a provenance log of the model used for each AI-assisted change outside the repository, given
   the existing rule against recording model identifiers inside it.
3. Whether to add a disclosure line to the pull request template.
