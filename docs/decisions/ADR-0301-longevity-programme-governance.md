# ADR-0301: Longevity programme governance (one traceability annex, no competing backlog)

- **Status:** Proposed. An agent does not accept its own ADR; owner acceptance is pending (question Q-6 in
  [docs/roadmap/NK-LONG_TRACEABILITY.md](../roadmap/NK-LONG_TRACEABILITY.md)).
- **Date:** 2026-12-09
- **Author:** Agent 01 area (verification infrastructure and scientific artifact tooling), under the owner's
  NK-LONGEVITY directive. No human has reviewed this text.
- **Review required from:** owner; Agent 03 (confirm that no cryptographic decision is taken); independent
  reviewer for the assurance-case method

## Context

The NK-LONGEVITY directive adds thirty acceptance requirements (NK-LONG-001 to NK-LONG-030), seven
discipline labels (NK-SCI, NK-INTEROP, NK-PRESERVE, NK-SOV, NK-ASSURE, NK-HUMAN, NK-SUSTAIN) and phases A to
G to a project that already has GOAL 1, the v0.1 acceptance rows S1 to S17, NK-FND, NK-PRO, NK-DEF, ADR-0001
to ADR-0111 and ADR-0201, and two open assurance pull requests (the assurance programme and NK-MATH). The
directive forbids a competing backlog, a restart, silent replacement of requirements, and letting long-term
research postpone the experimental release. It also requires every work package to be classified and every
security-relevant claim to be traceable to evidence.

Facts established while reading the repository: the acceptance ledger already has a status vocabulary and a
rule that VERIFIED_LOCAL needs a recorded command and result; there is no workflow that would run new checks,
and CI spend is a hard constraint; NK-AMATH is referred to by the directive, is not defined on `main`, and is
defined by open draft pull request 19.

## Decision

1. Register NK-LONG-001 to NK-LONG-030 in `REQUIREMENTS.md` (one added section) and track their status only in
   `ACCEPTANCE.md`, using the existing vocabulary. Nothing is marked verified without a recorded command and an
   evidence file.
2. `docs/roadmap/NK-LONG_TRACEABILITY.md` is the single annex: reconciliation with existing programmes,
   classification of every work package, authorization boundaries and open owner questions. It holds no
   separate backlog. The seven discipline names are labels, not programmes or repositories.
3. Structured assurance cases are version-controlled TOML in `docs/assurance/cases/`, validated by
   `tools/check_evidence.py`, which checks that every cited test or function exists, that pins match, that
   orphan evidence is rejected, and that a completed review names a reviewer, a date and a scope and does not
   name an AI agent or tool.
4. Research records use the fifteen-field format of the directive's Part 4 on top of the research charter
   (RC-6 evidence labels). The recovery-model README is the first.
5. The AI contribution policy and `CITATION.cff` are proposed alongside this ADR.
6. No new dependency, no workflow change, no external service. Every new check runs locally from
   `scripts/verify.sh`.

## Alternatives considered

1. **A separate longevity roadmap with its own IDs and backlog.** Rejected: it is exactly the competing
   backlog the directive forbids, and it would duplicate GOAL 1 and the S-rows.
2. **Extend `ROADMAP.md` directly.** Rejected for now: the open assurance pull request edits the same file.
   The annex carries the intended pointer, to be added after that pull request merges. Revisit then.
3. **Labels only, no new requirement IDs.** Rejected: the thirty conditions are distinct acceptance
   conditions, the validator needs stable IDs, and labels alone lose the traceability the directive asks for.
4. **An external assurance platform or a graphical argument tool.** Rejected: the directive asks for a
   transparent, version-controlled representation and no complex platform; it would add infrastructure,
   privacy surface and maintenance, and would not be readable in a diff.

## Rationale

Reusing the existing ledger keeps one source of status and avoids a second place where a requirement can be
marked done. Putting the evidence rules in a validator, rather than in prose, means a stale reference fails a
command instead of waiting for a reader to notice. Everything is plain text under version control, so a new
maintainer needs only Python and the Rust toolchain already required.

## Security implications

None for product code. The validator reads repository files only, opens no network connection and executes no
repository content. The main risk is false assurance: an assurance case can read as stronger than its
evidence. Mitigations: every case must state its `review_status` (the cases written for this programme state
`outstanding`), must list limitations and unresolved items, and are rejected when a cited test disappears. Every
rule of the validator has a negative control in `tools/tests/test_check_evidence.py`, and
`tools/check_rule_controls.py` enforces that by removing each rule in turn and requiring a test to fail. A case written by an AI agent is labelled as such and is not independent
review.

## Compatibility implications

Additive. `REQUIREMENTS.md` and `ACCEPTANCE.md` gain rows and lose none; the diff checks are recorded in the
change-set evidence file. `scripts/verify.sh` gains two local steps and needs Python 3.11 or later for one of
them (it reports "not run", exit 77, never a pass, when that is missing).

## Licensing implications

None. New files are Apache-2.0 like the rest of the repository and contain no third-party material. The
literature in the recovery-model record is cited, not copied, and is flagged as unverified.

## Verification

NK-LONG-028 (existing requirement preservation): the change-set checks recorded in
`docs/development/evidence/longevity-change-set-checks.txt`. NK-LONG-014 and NK-LONG-015: the validator run
recorded in `docs/development/evidence/assurance-validator-run.txt`.

## Consequences

* The annex needs a pointer in `ROADMAP.md` once the assurance pull request has merged.
* NK-AMATH is defined by open pull request 19, not on `main`. The recovery-model record stays filed under
  NK-LONG-016 and touches none of that pull request's files; where it lives after that pull request merges is
  question Q-1 (annex section 10.1).
* Acceptance of this ADR does not accept any NK-LONG requirement as verified.
* Affected requirement IDs: NK-LONG-001 to NK-LONG-030.

## Reconsideration conditions

If the owner decides that NK-AMATH covers more or less than pull request 19 defines; if the merge of the open assurance or
NK-MATH pull requests changes the document structure the annex relies on; if an independent reviewer requires
a different assurance-case representation.

## Review requirements

Owner acceptance. Independent human review of the assurance-case method before any claim beyond
"experimental" is made on the strength of these cases. Agent 03 confirmation that no cryptographic decision
is taken by this ADR.
