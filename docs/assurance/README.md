# Structured Assurance Cases

| Field | Value |
|---|---|
| Author | Agent 01 role, AI-assisted engineering session. No human has reviewed this document. |
| Status | PROPOSED (pending owner acceptance). Describes files and a validator that exist in this repository. |
| Date | 2026-12-09 |
| Covers | `NK-LONG-014` (structured assurance cases), `NK-LONG-015` (evidence traceability); see [the traceability annex](../roadmap/NK-LONG_TRACEABILITY.md) |
| Validator | [`tools/check_evidence.py`](../../tools/check_evidence.py), run by [`scripts/check-evidence.sh`](../../scripts/check-evidence.sh) and by `scripts/verify.sh` |
| Maturity | M-0 (see [SECURITY_CLAIMS.md](../security/SECURITY_CLAIMS.md)). Nothing here upgrades that. |

## 1. What an assurance case is here, and what it is not

An assurance case in this repository is one TOML file that states a **bounded claim**, the **scope** in which it
is made, the **arguments** that connect the claim to evidence, the **assumptions** the arguments rest on, the
**limitations** of the claim, what is **unresolved**, and the **review status**. Each argument cites
**evidence items**, and each evidence item is a reference that a machine can resolve: a file, a named test, a
quoted string, a recorded run.

The validator establishes that a case **cannot go stale silently** and **cannot claim more than its evidence**.
It does not establish that the claim is true.

| A case marked `SUPPORTED` means | It does **not** mean |
|---|---|
| Every evidence reference resolves: the file exists, a named test function is still defined in it, a quoted string still occurs somewhere in the file, a pinned file still has its recorded digest | That the cited tests pass. The validator never runs them. Passing comes from a recorded run, which a case cites as a `record` |
| Evidence of the kind the claim type requires is present and counted | That the evidence is sufficient for the claim, or that the tests assert what the claim says (that is what review is for) |
| Every argument cites at least one counted evidence item | That any person other than the author has read the case |

`review_status` is `none`, `outstanding` or `completed`. A case may be `completed` only with a named reviewer, a
date and a scope, and the validator refuses a reviewer name that matches a fixed list of AI names (limitation 3):
AI analysis is not independent review ([AI_CONTRIBUTION_POLICY.md](../security/AI_CONTRIBUTION_POLICY.md)). Every case in this
tree is authored by an AI-assisted session and has `review_status = "outstanding"`.

Evidence that does not exist yet is written down as **outstanding evidence** with a reason. It is never counted.
An argument that rests only on outstanding evidence is unsupported, and the case that contains it is `INCOMPLETE`.
A claim whose evidence is missing is therefore visible in the validator's output instead of absent from it.

## 2. Representation: options considered

| # | Option | Logic for | Logic against | Decision |
|---|---|---|---|---|
| 1 | One TOML file per case, validated by a standard-library Python script | Version-controlled, diff-able, no dependency beyond Python 3.11 (`tomllib`), readable without a tool, machine-checkable references | A graph (the argument structure) is flattened into lists. No picture | **Adopted** |
| 2 | Goal Structuring Notation diagrams, from a drawing or modelling tool | Established notation; communicates structure to safety reviewers | A picture cannot detect a renamed test. Tools are either proprietary or add a toolchain to maintain. A diagram that is not generated from the evidence drifts | Not adopted. Section 6 maps the fields to GSN terms, so a diagram can be generated later from these files |
| 3 | Prose in Markdown | Lowest friction | Nothing checks that a cited test still exists; the argument and the evidence cannot be told apart by a tool | Rejected: this is the failure mode the directive names ("do not use assurance-case documentation as a substitute for evidence") |
| 4 | A dedicated assurance-case platform (hosted or desktop) | Rich review workflows | A mandatory external service or a maintained tool; data outside the repository; recurring cost or lock-in | Rejected by the digital-sovereignty and zero-recurring-cost requirements |

## 3. File format

Cases are `docs/assurance/cases/AC-NNN-<slug>.toml`. The file name starts with the case identifier.

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | `AC-NNN` |
| `title`, `claim`, `scope` | yes | The claim in one or two sentences, and the exact scope in which it is made |
| `claim_type` | yes | One of the claim types of section 5 |
| `status` | yes | `SUPPORTED` or `INCOMPLETE`. Must equal the status the validator computes |
| `review_status` | yes | `none`, `outstanding`, `completed` (with `reviewer`, `review_date`, `review_scope`) |
| `requirements` | yes, non-empty | Identifiers that must exist in `REQUIREMENTS.md`, `ACCEPTANCE.md` or `specifications/` |
| `limitations` | yes, non-empty | What the claim does not cover. A claim without limitations is not a bounded claim |
| `unresolved` | no | Open questions and missing evidence, in words |
| `context` | no | Where the claim comes from |
| `[[assumptions]]` | no | `id` and `text`: what the arguments rest on |
| `[[argument]]` | at least one | `id`, `text`, `evidence`: the ids of the evidence items it cites |
| `[[evidence]]` | yes | `id`, `kind`, `ref`, and optionally `contains`, `pin`, `outstanding` and `reason` |

Evidence kinds: `test`, `script`, `record`, `document`, `vector-run`, `fuzz`, `review`, `standard`,
`certificate`. A `ref` is a repository path, optionally followed by `::symbol` for a function that must still be
defined in that file. `contains` names a string that must still occur somewhere in the file (a whole-file
substring test: an occurrence in a comment or in an unrelated place also satisfies it). `pin` is `sha256:<hex>`
of the file as it was when the pin was written; no human review of any argument has taken place. A changed file
is reported so that the argument is re-read. `outstanding = true` requires a `reason` and removes the item from the count. A `standard`
reference must be named in the [standards register](../architecture/STANDARDS_REGISTER.md).

An evidence item that no argument cites is an error: evidence that supports nothing is noise.

## 4. What the validator checks, and what it does not

| Checked | Not checked |
|---|---|
| File exists; named function is defined in it (`fn name(` or `def name(`); quoted string occurs in the file; pin matches | That the function is a test, is not `#[ignore]`d, or passes; that the quoted string is code rather than a comment |
| Computed status equals declared status; required evidence kind is counted; every argument has counted evidence | That the evidence is relevant to the argument |
| Requirements exist; limitations non-empty; no duplicate ids; no orphan evidence | That the requirement is the right one |
| A completed review names a reviewer, date and scope, and the reviewer is not an AI agent (a heuristic on the name) | That the reviewer exists or was independent |
| The NK-LONG ledger agrees across `REQUIREMENTS.md`, `ACCEPTANCE.md` and the annex: the same 30 identifiers, the acceptance condition text equal to the requirement text, vocabularies, cited paths and assurance cases that exist, and no verified status without some recorded run that exists | That a recorded run is genuine, or that the cited record concerns that row. Truth comes from re-running the cited commands |

The validator has its own tests (`tools/tests/`: 36 for the validator, 5 for the mutation check below, 10 for
`CITATION.cff`). Two further controls stop those tests from being decorative:

* **Rule controls.** Every rule of the validator is one `report.error(...)` call. `tools/check_rule_controls.py`
  removes each of the 49 calls in turn from a temporary copy and requires a unit test to fail; a rule whose
  removal no test notices is reported as unguarded and the check exits 1. Measured on the first version of the
  validator (revision 7b76bc1, 28 tests, 48 rules) it found 21 of 48 rules unguarded: 20 whose error call no test
  executed, and one (the completed-review evidence rule) that tests executed without asserting. Controls were
  added for all 21. One rule was added later (the acceptance condition must repeat the requirement text), with
  its own test, and the check now reports 49 of 49 guarded. The harness has its own tests, including one in
  which a rule is deliberately left unguarded and must be reported.
* **Stale-reference negative control.** `scripts/check-evidence.sh` ends by renaming, on a temporary copy of the
  tree, one test that a case cites, and requires the validator to fail for that reason.

A validator that cannot fail proves nothing. "Guarded" means a unit test fails when the rule is removed; it does
not mean the rule is the right rule (limitation 5 below).

Several cited tests are `#[ignore]`d because they need a native OpenSSL at runtime. They count only through a
recorded run that includes them (for example
[native-tests-openssl-3.5.10.txt](../development/evidence/native-tests-openssl-3.5.10.txt)), which the case cites
as a `record`. The validator does not enforce this rule: it does not read `#[ignore]` (limitation 2), so keeping
it is the case author's duty and the reviewer's check.

A case pins each recorded run it cites by SHA-256 (`pin`), so a record edited after the case was written is
reported as changed. A record is a captured run and is never edited; a new run is added as a new file.

## 5. Claim types and the evidence each requires

From [SECURITY_CLAIMS.md](../security/SECURITY_CLAIMS.md) section 3, restated as the validator enforces it. At
least one counted evidence item of the listed kind must exist.

| `claim_type` | Required kind | Note |
|---|---|---|
| `functional-conformance` | `vector-run` | Self-consistency round trips are not sufficient |
| `interoperability` | `record` | A recorded run against an independent implementation |
| `negative-behavior` | `test` | A test asserting the exact error kind |
| `decision-logic` | `test` | Invariant and compile-fail tests; code review alone is not sufficient |
| `robustness` | `fuzz` | Unit tests are not sufficient |
| `cryptographic-security` | `standard` | The claim is about the algorithm, conditional on its assumptions |
| `side-channel` | `review` | Qualified human review |
| `validation` | `certificate` | A certificate naming the NoKitty module |

## 6. Mapping to Goal Structuring Notation

The vocabulary below is that of the GSN community standard as the author recalls it. The standard itself was not
fetched (section 11).

| GSN element | Field here |
|---|---|
| Goal | `claim` |
| Context | `scope`, `context` |
| Strategy / argument | `[[argument]]` |
| Assumption | `[[assumptions]]` |
| Solution | `[[evidence]]` |
| Undeveloped goal | An argument whose evidence is outstanding; `status = "INCOMPLETE"` |
| Limitations, open issues | `limitations`, `unresolved` |

## 7. The cases and their coverage

The assignment text this work was given lists 13 candidate claims (that text is not stored in the repository, so
the number is the author's reading of it and cannot be checked from the tree). Six cases exist. Five are `SUPPORTED` and one is `INCOMPLETE`. All six
are authored by an AI-assisted session, and independent review of every one is outstanding.

| Case | Claim type | Status | Candidate claims addressed |
|---|---|---|---|
| [AC-001](cases/AC-001-policy-enforcement-and-no-fallback.toml) | decision-logic | SUPPORTED | 1 cryptographic policy enforcement; 2 approved provider selection (no fallback) |
| [AC-002](cases/AC-002-research-provider-isolation.toml) | negative-behavior | SUPPORTED | 3 research-provider isolation |
| [AC-003](cases/AC-003-privacy-and-local-operation.toml) | negative-behavior | SUPPORTED | 12 privacy and local operation; 13 read-only defensive assessment behaviour |
| [AC-004](cases/AC-004-dependency-integrity.toml) | negative-behavior | SUPPORTED | 9 dependency integrity |
| [AC-005](cases/AC-005-authentication-failure-behavior.toml) | negative-behavior | SUPPORTED | 8 authentication failure behaviour |
| [AC-006](cases/AC-006-decoder-safety.toml) | robustness | **INCOMPLETE** | 4 decoder safety (fuzzing evidence outstanding) |

Not started: 5 canonical encoding, 6 secret-handling boundaries, 7 cryptographic input validation (overlaps
AC-006), 10 reproducible builds, 11 release artifact authenticity. Eight of the 13 candidates are therefore
addressed, none of them completely, and `NK-LONG-015` stays `IN_PROGRESS` in
[ACCEPTANCE.md](../../ACCEPTANCE.md).

## 8. Adding or changing a case

1. State the claim in one or two sentences and name the scope. If the claim cannot be bounded, it is not ready.
2. Find the requirement identifiers it supports. A claim that supports no requirement is a candidate for deletion.
3. List the evidence that exists. For each item that does not exist, write an outstanding item with a reason.
4. Write the limitations before the arguments. They are the part a reader most needs.
5. Declare the status the validator will compute, run `bash scripts/check-evidence.sh`, and correct the case or
   the evidence until the declared and computed statuses agree. Never weaken a limitation to reach `SUPPORTED`.
6. When a cited file changes, the validator reports a stale reference or a changed pin. Re-read the argument, then
   update the case. A pin is updated only after the argument has been re-read.
7. A case becomes `completed` only after a named human reviewer has read it, and the reviewer, date and scope are
   written in it.

## 9. Running

```bash
bash scripts/check-evidence.sh                 # unit tests, rule controls, validator, negative control (Python 3.11+)
python3 -I tools/check_evidence.py             # the validator alone, with a one-line summary per case
```

`scripts/check-evidence.sh` exits 77 when no Python 3.11 is found; `scripts/verify.sh` reports that as a step that
did not run, never as a pass.

## 10. Limitations of this mechanism

1. **Existence is not truth.** A test can exist, be named correctly, and be vacuous. The validator cannot tell.
2. **Name and string matching.** A function is "defined" if `fn name(` occurs in the file, including inside a
   comment or a string, and a `contains` string is satisfied by any occurrence in the file. The check catches
   renames and deletions, not every form of rot, and it does not read `#[ignore]`.
3. **Heuristic reviewer check.** The refusal of AI reviewers is a pattern on the reviewer's name, matching only
   the tokens `agent NN`, `claude`, `chatgpt`, `gpt`, `llm`, `language model`, `copilot`, `gemini`, `ai-assisted`
   and `automated`. A name such as "an AI agent", the name of a model family, or the name of a company that
   builds models is not refused (measured by the second-pass audit of this branch). A person can defeat it, and
   it is not a substitute for the owner confirming who reviewed what.
4. **Six cases.** Eight of the 13 candidate claims are addressed, and the unaddressed ones may be the weakest.
5. **Single author.** The cases and the validator were written by the same session. The unit tests, the rule
   controls and the negative control reduce the risk that the validator accepts bad input, not the risk that
   both are wrong in the same way. The rule controls also cannot detect a rule that is missing altogether.
6. **No formal semantics.** The arguments are prose. The validator checks references, not logic.

## 11. References

These were **not fetched** (the egress policy of the verification host blocks them). They are named so a reviewer
can check them; the author's statements about them come from memory and should be treated as unverified.

| Reference | Used for |
|---|---|
| GSN Community Standard, version 3, Assurance Case Working Group of the Safety-Critical Systems Club (2021) | Vocabulary of section 6 |
| ISO/IEC/IEEE 15026-2, Systems and software engineering: systems and software assurance, part 2: assurance case | The general structure of claim, argument and evidence |
| Bishop and Bloomfield, claims-arguments-evidence (CAE) approach, Adelard | An alternative structure with the same three parts |
| OMG Structured Assurance Case Metamodel (SACM) | A machine-readable interchange model, not adopted |
| TOML 1.0.0 specification; Python `tomllib` (3.11 and later) documentation | File format. `tomllib` behaviour was exercised on the verification host (Python 3.13) |
| [SECURITY_CLAIMS.md](../security/SECURITY_CLAIMS.md) | Claim types and required evidence (repository document) |
