"""Unit tests for tools/check_evidence.py. Every rule has a positive case and a negative control: a validator
that has never been seen to reject a bad input proves nothing. tools/check_rule_controls.py enforces the
claim by removing each rule in turn and requiring a test in this file to fail.

Run: python3 -I -m unittest discover -s tools/tests -v   (from the repository root)
"""

import contextlib
import hashlib
import io
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import check_evidence as ce  # noqa: E402


def dedent(text: str) -> str:
    return textwrap.dedent(text).lstrip("\n")


def swap(text: str, old: str, new: str) -> str:
    """str.replace that fails when nothing matches, so a test cannot pass because its edit did not apply."""
    assert old in text, f"fixture edit did not apply: {old!r}"
    return text.replace(old, new)


BASE_CASE = dedent(
    '''
    id = "AC-001"
    title = "Example"
    claim_type = "negative-behavior"
    claim = "Operation X is rejected."
    scope = "Facade only."
    status = "SUPPORTED"
    review_status = "outstanding"
    requirements = ["NK-INV-002"]
    limitations = ["Applies to the facade only."]

    [[argument]]
    id = "S1"
    text = "A test asserts the rejection."
    evidence = ["E1"]

    [[evidence]]
    id = "E1"
    kind = "test"
    ref = "crates/a/tests/t.rs::rejects_x"
    '''
)


def edit_file(path: Path, old: str, new: str) -> None:
    path.write_text(swap(path.read_text(encoding="utf-8"), old, new), encoding="utf-8")


class Repo:
    """A throwaway repository tree."""

    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.write("crates/a/tests/t.rs", "#[test]\nfn rejects_x() {}\n")
        self.write("REQUIREMENTS.md", "| NK-INV-002 | requirement text |\n")
        self.write("ACCEPTANCE.md", "")
        self.write("docs/architecture/STANDARDS_REGISTER.md", "FIPS 203 is registered here.\n")

    def write(self, rel: str, text: str) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def case(self, text: str, name: str = "AC-001-example.toml") -> Path:
        return self.write(f"{ce.CASES_DIR}/{name}", text)

    def validate(self, path: Path) -> tuple[ce.Report, dict | None]:
        report = ce.Report()
        row = ce.validate_case(self.root, path, report, {})
        return report, row

    def close(self) -> None:
        self._tmp.cleanup()


class CaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = Repo()
        self.addCleanup(self.repo.close)

    def check(self, text: str) -> tuple[ce.Report, dict | None]:
        return self.repo.validate(self.repo.case(text))

    def assert_error(self, report: ce.Report, fragment: str) -> None:
        self.assertTrue(
            any(fragment in e for e in report.errors),
            f"expected an error containing {fragment!r}, got {report.errors}",
        )

    def test_a_valid_case_is_accepted_and_computes_supported(self) -> None:
        report, row = self.check(BASE_CASE)
        self.assertEqual(report.errors, [])
        self.assertEqual(row["status"], "SUPPORTED")

    def test_missing_file_is_a_stale_reference(self) -> None:
        report, _ = self.check(swap(BASE_CASE, "crates/a/tests/t.rs", "crates/a/tests/gone.rs"))
        self.assert_error(report, "missing file")

    def test_a_renamed_test_is_detected(self) -> None:
        report, _ = self.check(swap(BASE_CASE, "rejects_x", "rejects_y"))
        self.assert_error(report, "no longer defines 'rejects_y'")

    def test_a_python_symbol_is_resolved_by_def(self) -> None:
        self.repo.write("tools/tests/t.py", "def test_ok(self):\n    pass\n")
        text = swap(BASE_CASE, "crates/a/tests/t.rs::rejects_x", "tools/tests/t.py::test_ok")
        report, _ = self.check(text)
        self.assertEqual(report.errors, [])
        report, _ = self.check(swap(text, "test_ok", "test_missing"))
        self.assert_error(report, "no longer defines")

    def test_quoted_text_must_still_be_present(self) -> None:
        self.repo.write("docs/rec.txt", "all steps passed\n")
        text = swap(BASE_CASE, 'kind = "test"', 'kind = "record"')
        text = swap(text, 'ref = "crates/a/tests/t.rs::rejects_x"', 'ref = "docs/rec.txt"\ncontains = "all steps passed"')
        text = swap(text, '"negative-behavior"', '"interoperability"')
        report, _ = self.check(text)
        self.assertEqual(report.errors, [])
        self.repo.write("docs/rec.txt", "something else\n")
        report, _ = self.check(text)
        self.assert_error(report, "no longer contains the quoted text")

    def test_a_pinned_file_that_changed_is_stale(self) -> None:
        path = self.repo.write("docs/rec.txt", "v1\n")
        pin = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
        text = swap(BASE_CASE, 'kind = "test"', 'kind = "record"')
        text = swap(text, 'ref = "crates/a/tests/t.rs::rejects_x"', f'ref = "docs/rec.txt"\npin = "{pin}"')
        text = swap(text, '"negative-behavior"', '"interoperability"')
        report, _ = self.check(text)
        self.assertEqual(report.errors, [])
        path.write_text("v2\n", encoding="utf-8")
        report, _ = self.check(text)
        self.assert_error(report, "changed since it was pinned")

    def test_status_cannot_exceed_the_evidence(self) -> None:
        text = swap(
            BASE_CASE,
            'ref = "crates/a/tests/t.rs::rejects_x"',
            'outstanding = true\nreason = "not yet written"',
        )
        report, row = self.check(text)
        self.assertEqual(row["status"], "INCOMPLETE")
        self.assert_error(report, "declared status SUPPORTED but the evidence supports only INCOMPLETE")
        report, _ = self.check(swap(text, 'status = "SUPPORTED"', 'status = "INCOMPLETE"'))
        self.assertEqual(report.errors, [])

    def test_outstanding_evidence_needs_a_reason(self) -> None:
        text = swap(BASE_CASE, 'ref = "crates/a/tests/t.rs::rejects_x"', "outstanding = true")
        report, _ = self.check(swap(text, 'status = "SUPPORTED"', 'status = "INCOMPLETE"'))
        self.assert_error(report, "must state a reason")

    def test_the_claim_type_decides_which_evidence_kind_counts(self) -> None:
        # SECURITY_CLAIMS.md section 3: robustness is not established by unit tests.
        text = swap(BASE_CASE, '"negative-behavior"', '"robustness"')
        report, row = self.check(text)
        self.assertEqual(row["status"], "INCOMPLETE")
        self.assert_error(report, "declared status SUPPORTED but the evidence supports only INCOMPLETE")

    def test_an_unknown_claim_type_is_rejected(self) -> None:
        report, _ = self.check(swap(BASE_CASE, '"negative-behavior"', '"vibes"'))
        self.assert_error(report, "claim_type")

    def test_an_undefined_requirement_is_rejected(self) -> None:
        report, _ = self.check(swap(BASE_CASE, "NK-INV-002", "NK-INV-999"))
        self.assert_error(report, "is not defined in REQUIREMENTS.md")

    def test_a_requirement_id_must_match_whole(self) -> None:
        self.repo.write("REQUIREMENTS.md", "| NK-INV-0020 | longer id |\n")
        report, _ = self.check(BASE_CASE)
        self.assert_error(report, "is not defined")

    def test_limitations_are_mandatory(self) -> None:
        report, _ = self.check(swap(BASE_CASE, 'limitations = ["Applies to the facade only."]', "limitations = []"))
        self.assert_error(report, "limitations")

    def test_orphan_evidence_and_dangling_references_are_rejected(self) -> None:
        orphan = BASE_CASE + '\n[[evidence]]\nid = "E2"\nkind = "test"\nref = "crates/a/tests/t.rs::rejects_x"\n'
        report, _ = self.check(orphan)
        self.assert_error(report, "orphan")
        report, _ = self.check(swap(BASE_CASE, 'evidence = ["E1"]', 'evidence = ["E1", "E9"]'))
        self.assert_error(report, "unknown evidence 'E9'")

    def test_duplicate_ids_are_rejected(self) -> None:
        seen: dict[str, Path] = {}
        first = self.repo.case(BASE_CASE, "AC-001-a.toml")
        second = self.repo.case(BASE_CASE, "AC-001-b.toml")
        report = ce.Report()
        ce.validate_case(self.repo.root, first, report, seen)
        ce.validate_case(self.repo.root, second, report, seen)
        self.assert_error(report, "duplicate case id AC-001")

    def test_path_escape_and_absolute_paths_are_rejected(self) -> None:
        for bad in ("../outside.rs::x", "/etc/passwd::x"):
            report, _ = self.check(swap(BASE_CASE, "crates/a/tests/t.rs::rejects_x", bad))
            self.assert_error(report, "escapes the repository")

    def test_a_standard_must_be_in_the_register(self) -> None:
        text = swap(BASE_CASE, '"negative-behavior"', '"cryptographic-security"')
        text = swap(text, 'kind = "test"\nref = "crates/a/tests/t.rs::rejects_x"', 'kind = "standard"\nref = "FIPS 203"')
        report, row = self.check(text)
        self.assertEqual(report.errors, [])
        self.assertEqual(row["status"], "SUPPORTED")
        report, _ = self.check(swap(text, "FIPS 203", "FIPS 999"))
        self.assert_error(report, "not named in docs/architecture/STANDARDS_REGISTER.md")

    def test_completed_review_needs_a_named_human_reviewer(self) -> None:
        completed = swap(BASE_CASE, 'review_status = "outstanding"', 'review_status = "completed"')
        report, _ = self.check(completed)
        self.assert_error(report, "must name reviewer, review_date")
        with_review = (
            swap(completed, 'limitations =', 'reviewer = "{who}"\nreview_date = "2026-12-09"\nreview_scope = "AC-001"\nlimitations =')
            + '\n[[evidence]]\nid = "E2"\nkind = "review"\nref = "crates/a/tests/t.rs"\n'
            + '\n[[argument]]\nid = "S2"\ntext = "reviewed"\nevidence = ["E2"]\n'
        )
        report, _ = self.check(with_review.format(who="Dr. A. Reviewer, Example University"))
        self.assertEqual(report.errors, [])
        for ai in ("Agent 03", "Claude Code", "an LLM", "GPT-5", "AI-assisted review", "Copilot"):
            report, _ = self.check(with_review.format(who=ai))
            self.assert_error(report, "AI agent or tool")

    def test_invalid_toml_and_bad_ids_are_reported(self) -> None:
        report, row = self.check("this is = = not toml")
        self.assertIsNone(row)
        self.assert_error(report, "not valid TOML")
        report, row = self.check(swap(BASE_CASE, 'id = "AC-001"', 'id = "case-1"'))
        self.assertIsNone(row)
        self.assert_error(report, "must match AC-NNN")

    def test_a_completed_review_needs_review_evidence_not_only_a_name(self) -> None:
        completed = swap(BASE_CASE, 'review_status = "outstanding"', 'review_status = "completed"')
        named = swap(
            completed,
            "limitations =",
            'reviewer = "Dr. A. Reviewer, Example University"\nreview_date = "2026-12-09"\nreview_scope = "AC-001"\nlimitations =',
        )
        report, row = self.check(named)
        self.assert_error(report, "completed review needs counted evidence of kind 'review'")
        self.assertEqual(row["status"], "INCOMPLETE")

    def test_a_case_file_name_must_start_with_the_case_id(self) -> None:
        report, _ = self.repo.validate(self.repo.case(BASE_CASE, "AC-009-wrong.toml"))
        self.assert_error(report, "file name must start with AC-001-")

    def test_each_structural_rule_rejects_its_own_bad_input(self) -> None:
        """One bad input per remaining rule, each asserted by a fragment unique to that rule.

        tools/check_rule_controls.py removes each rule in turn and requires a failure here, so a rule added
        to the validator without a case in this table is reported as unguarded.
        """
        evidence_block = '[[evidence]]\nid = "E1"\nkind = "test"\nref = "crates/a/tests/t.rs::rejects_x"\n'
        argument_block = '[[argument]]\nid = "S1"\ntext = "A test asserts the rejection."\nevidence = ["E1"]\n'
        extra_argument = '\n[[argument]]\nid = "S1"\ntext = "again"\nevidence = ["E1"]\n'
        bare_argument = '\n[[argument]]\nid = "S2"\ntext = "bare assertion"\nevidence = []\n'
        anonymous_evidence = '\n[[evidence]]\nkind = "test"\nref = "crates/a/tests/t.rs::rejects_x"\n'
        duplicate_evidence = '\n[[evidence]]\nid = "E1"\nkind = "test"\nref = "crates/a/tests/t.rs::rejects_x"\n'
        blank_assumption = '\n[[assumptions]]\nid = "A1"\ntext = ""\n'
        twice_assumption = '\n[[assumptions]]\nid = "A1"\ntext = "one"\n[[assumptions]]\nid = "A1"\ntext = "two"\n'
        table = [
            ("evidence kind", swap(BASE_CASE, 'kind = "test"', 'kind = "vibes"'), "unknown evidence kind 'vibes'"),
            ("evidence ref", swap(BASE_CASE, 'ref = "crates/a/tests/t.rs::rejects_x"', ""), "evidence has no ref"),
            ("empty title", swap(BASE_CASE, 'title = "Example"', 'title = ""'), "missing or empty 'title'"),
            ("empty claim", swap(BASE_CASE, 'claim = "Operation X is rejected."', 'claim = " "'), "missing or empty 'claim'"),
            ("empty scope", swap(BASE_CASE, 'scope = "Facade only."', 'scope = ""'), "missing or empty 'scope'"),
            ("review status", swap(BASE_CASE, '"outstanding"', '"sure"'), "review_status must be one of"),
            ("requirements", swap(BASE_CASE, 'requirements = ["NK-INV-002"]', "requirements = []"), "at least one requirement identifier"),
            ("assumption text", BASE_CASE + blank_assumption, "each assumption needs an id and text"),
            ("assumption id", BASE_CASE + twice_assumption, "duplicate assumption id A1"),
            ("evidence id", BASE_CASE + anonymous_evidence, "evidence needs an id"),
            ("evidence duplicate", BASE_CASE + duplicate_evidence, "duplicate evidence id"),
            ("no evidence", swap(BASE_CASE, evidence_block, ""), "a case needs at least one evidence item"),
            ("no argument", swap(BASE_CASE, argument_block, ""), "a case needs at least one argument node"),
            ("argument text", swap(BASE_CASE, 'text = "A test asserts the rejection."', 'text = ""'), "argument needs an id and text"),
            ("argument duplicate", BASE_CASE + extra_argument, "duplicate argument id"),
            ("argument bare", BASE_CASE + bare_argument, "argument cites no evidence"),
            ("case status", swap(BASE_CASE, 'status = "SUPPORTED"', 'status = "DONE"'), "status must be one of"),
        ]
        for name, text, fragment in table:
            with self.subTest(rule=name):
                report, _ = self.check(text)
                self.assert_error(report, fragment)


def ledger_repo(statuses: dict[str, str] | None = None, classes: dict[str, str] | None = None) -> Repo:
    """A repository with consistent NK-LONG rows in the three files; overrides inject faults."""
    repo = Repo()
    repo.write("docs/development/evidence/run.txt", "recorded run\n")
    repo.write("scripts/x.sh", "#!/bin/sh\n")
    statuses = statuses or {}
    classes = classes or {}
    req = ["| ID | Requirement |", "|---|---|"]
    acc = ["| ID | Condition | Method | Evidence | Status | Responsible |", "|---|---|---|---|---|---|"]
    annex = ["| ID | Discipline | Classification | Mapping |", "|---|---|---|---|"]
    for nid in ce.LONG_IDS:
        status = statuses.get(nid, "IN_PROGRESS")
        req.append(f"| {nid} | cond |")
        acc.append(f"| {nid} | cond | method | `scripts/x.sh` | {status} | Agent 01 |")
        annex.append(f"| {nid} | NK-SCI | {classes.get(nid, 'REQUIRED NOW')} | NK-FND-001 |")
    repo.write("REQUIREMENTS.md", "\n".join(req) + "\n| NK-INV-002 | x |\n")
    repo.write("ACCEPTANCE.md", "\n".join(acc) + "\n")
    repo.write("docs/roadmap/NK-LONG_TRACEABILITY.md", "\n".join(annex) + "\n")
    return repo


class LedgerTests(unittest.TestCase):
    def validate(self, repo: Repo) -> ce.Report:
        self.addCleanup(repo.close)
        report = ce.Report()
        ce.validate_ledger(repo.root, set(), report)
        return report

    def test_a_consistent_ledger_is_accepted(self) -> None:
        self.assertEqual(self.validate(ledger_repo()).errors, [])

    def test_verified_local_needs_a_recorded_run_that_exists(self) -> None:
        repo = ledger_repo({"NK-LONG-010": "VERIFIED_LOCAL"})
        report = self.validate(repo)
        self.assertTrue(any("NK-LONG-010" in e and "requires a recorded run" in e for e in report.errors), report.errors)
        # Citing the recorded run makes it acceptable.
        acc = repo.root / "ACCEPTANCE.md"
        edit_file(acc, "| NK-LONG-010 | cond | method | `scripts/x.sh` |", "| NK-LONG-010 | cond | method | `docs/development/evidence/run.txt` |")
        self.assertEqual(self.validate(repo).errors, [])

    def test_a_stale_path_in_the_evidence_column_is_detected(self) -> None:
        repo = ledger_repo()
        acc = repo.root / "ACCEPTANCE.md"
        edit_file(acc, "| NK-LONG-001 | cond | method | `scripts/x.sh` |", "| NK-LONG-001 | cond | method | `scripts/gone.sh` |")
        report = self.validate(repo)
        self.assertTrue(any("does not exist (stale reference)" in e for e in report.errors), report.errors)

    def test_verified_ci_needs_a_run_url(self) -> None:
        repo = ledger_repo({"NK-LONG-011": "VERIFIED_CI"})
        acc = repo.root / "ACCEPTANCE.md"
        edit_file(acc, "| NK-LONG-011 | cond | method | `scripts/x.sh` |", "| NK-LONG-011 | cond | method | `docs/development/evidence/run.txt` |")
        report = self.validate(repo)
        self.assertTrue(any("VERIFIED_CI requires a GitHub Actions run URL" in e for e in report.errors), report.errors)

    def test_unknown_status_and_classification_are_rejected(self) -> None:
        report = self.validate(ledger_repo({"NK-LONG-001": "DONE"}))
        self.assertTrue(any("acceptance vocabulary" in e for e in report.errors), report.errors)
        report = self.validate(ledger_repo(classes={"NK-LONG-002": "SOMEDAY"}))
        self.assertTrue(any("classification 'SOMEDAY'" in e for e in report.errors), report.errors)

    def test_a_deferred_requirement_cannot_be_verified(self) -> None:
        repo = ledger_repo({"NK-LONG-003": "VERIFIED_LOCAL"}, {"NK-LONG-003": "DEFERRED"})
        acc = repo.root / "ACCEPTANCE.md"
        edit_file(acc, "| NK-LONG-003 | cond | method | `scripts/x.sh` |", "| NK-LONG-003 | cond | method | `docs/development/evidence/run.txt` |")
        report = self.validate(repo)
        self.assertTrue(any("DEFERRED requirement cannot be VERIFIED_LOCAL" in e for e in report.errors), report.errors)

    def test_missing_and_extra_identifiers_are_reported(self) -> None:
        repo = ledger_repo()
        req = repo.root / "REQUIREMENTS.md"
        edit_file(req, "| NK-LONG-030 | cond |\n", "| NK-LONG-031 | cond |\n")
        report = self.validate(repo)
        self.assertTrue(any("missing NK-LONG-030" in e for e in report.errors), report.errors)
        self.assertTrue(any("unexpected identifiers NK-LONG-031" in e for e in report.errors), report.errors)

    def test_an_assurance_case_cited_by_a_row_must_exist(self) -> None:
        repo = ledger_repo()
        acc = repo.root / "ACCEPTANCE.md"
        edit_file(acc, "| NK-LONG-001 | cond | method | `scripts/x.sh` |", "| NK-LONG-001 | cond | method | `scripts/x.sh`, AC-777 |")
        report = self.validate(repo)
        self.assertTrue(any("cites assurance case AC-777" in e for e in report.errors), report.errors)

    def test_an_acceptance_condition_must_repeat_the_requirement_text(self) -> None:
        repo = ledger_repo()
        acc = repo.root / "ACCEPTANCE.md"
        edit_file(acc, "| NK-LONG-008 | cond | method |", "| NK-LONG-008 | a broader condition | method |")
        report = self.validate(repo)
        self.assertTrue(any("NK-LONG-008" in e and "does not repeat the requirement text" in e for e in report.errors), report.errors)
        self.assertEqual(sum("does not repeat the requirement text" in e for e in report.errors), 1, report.errors)
        # Spacing and a final full stop are not a difference of wording.
        repo = ledger_repo()
        edit_file(repo.root / "REQUIREMENTS.md", "| NK-LONG-009 | cond |", "|  NK-LONG-009  |  cond.  |")
        self.assertEqual(self.validate(repo).errors, [])

    def test_an_annex_row_with_too_few_columns_is_rejected(self) -> None:
        repo = ledger_repo()
        annex = repo.root / "docs/roadmap/NK-LONG_TRACEABILITY.md"
        edit_file(annex, "| NK-LONG-004 | NK-SCI | REQUIRED NOW | NK-FND-001 |", "| NK-LONG-004 | NK-SCI |")
        report = self.validate(repo)
        self.assertTrue(any("annex NK-LONG-004" in e and "expected columns" in e for e in report.errors), report.errors)

    def test_an_annex_discipline_outside_the_seven_labels_is_rejected(self) -> None:
        repo = ledger_repo()
        annex = repo.root / "docs/roadmap/NK-LONG_TRACEABILITY.md"
        edit_file(annex, "| NK-LONG-005 | NK-SCI |", "| NK-LONG-005 | NK-FOO |")
        report = self.validate(repo)
        self.assertTrue(any("annex NK-LONG-005" in e and "discipline 'NK-FOO'" in e for e in report.errors), report.errors)

    def test_an_acceptance_row_must_have_six_columns(self) -> None:
        repo = ledger_repo()
        acc = repo.root / "ACCEPTANCE.md"
        edit_file(acc, "| NK-LONG-006 | cond | method | `scripts/x.sh` | IN_PROGRESS | Agent 01 |", "| NK-LONG-006 | cond | method | `scripts/x.sh` | IN_PROGRESS |")
        report = self.validate(repo)
        self.assertTrue(any("NK-LONG-006" in e and "expected 6 columns, found 5" in e for e in report.errors), report.errors)

    def test_implemented_needs_an_existing_artifact_path(self) -> None:
        repo = ledger_repo({"NK-LONG-007": "IMPLEMENTED"})
        self.assertEqual(self.validate(repo).errors, [])
        acc = repo.root / "ACCEPTANCE.md"
        edit_file(acc, "| NK-LONG-007 | cond | method | `scripts/x.sh` |", "| NK-LONG-007 | cond | method | prose only |")
        report = self.validate(repo)
        self.assertTrue(any("NK-LONG-007" in e and "IMPLEMENTED requires at least one existing artifact path" in e for e in report.errors), report.errors)


class RunTests(unittest.TestCase):
    def test_run_returns_nonzero_on_any_error_and_zero_when_clean(self) -> None:
        repo = ledger_repo()
        self.addCleanup(repo.close)
        repo.case(BASE_CASE)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(ce.run(repo.root, quiet=True), 0)
        self.assertIn("consistent", out.getvalue())
        self.assertEqual(err.getvalue(), "")
        repo.case(swap(BASE_CASE, "rejects_x", "rejects_y"))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(ce.run(repo.root, quiet=True), 1)
        self.assertIn("no longer defines 'rejects_y'", err.getvalue())
        self.assertNotIn("consistent", out.getvalue())


if __name__ == "__main__":
    unittest.main()
