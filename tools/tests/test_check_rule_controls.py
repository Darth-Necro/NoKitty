"""Unit tests for tools/check_rule_controls.py: the mutation check must itself be seen to report an unguarded
rule, to refuse a broken baseline, and to refuse an empty rule set. A checker that has never been seen to fail
proves nothing.

Run: python3 -I -m unittest discover -s tools/tests -v   (from the repository root)
"""

import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import check_rule_controls as crc  # noqa: E402

TOOL = textwrap.dedent(
    '''
    class Report:
        def __init__(self):
            self.errors = []

        def error(self, where, message):
            self.errors.append(f"{where}: {message}")


    def check(value, report):
        if value < 0:
            report.error("v", "negative")
        if value > 100:
            report.error("v", "too large")
    '''
).lstrip("\n")

TEST = textwrap.dedent(
    '''
    import sys
    import unittest
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    import tool_mod as m


    class T(unittest.TestCase):
        def test_negative_is_rejected(self):
            report = m.Report()
            m.check(-1, report)
            self.assertEqual(report.errors, ["v: negative"])
    '''
).lstrip("\n")


class Scratch:
    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def write(self, name: str, text: str) -> Path:
        path = self.root / name
        path.write_text(text, encoding="utf-8")
        return path

    def close(self) -> None:
        self._tmp.cleanup()


class RuleControlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)

    def test_a_guarded_rule_is_killed_and_an_unguarded_rule_is_reported(self) -> None:
        tool = self.scratch.write("tool_mod.py", TOOL)
        test = self.scratch.write("test_tool_mod.py", TEST)
        outcomes = crc.check_rules(tool, test)
        by_text = {o.text: o for o in outcomes}
        self.assertEqual(len(outcomes), 2)
        negative = by_text['report.error("v", "negative")']
        self.assertTrue(negative.killed)
        self.assertEqual(negative.killed_by, "T.test_negative_is_rejected")
        too_large = by_text['report.error("v", "too large")']
        self.assertFalse(too_large.killed, "the rule that no test exercises must be reported as unguarded")

    def test_a_failing_baseline_is_refused_not_reported(self) -> None:
        tool = self.scratch.write("tool_mod.py", TOOL)
        test = self.scratch.write("test_tool_mod.py", TEST.replace('["v: negative"]', '["v: wrong"]'))
        with self.assertRaises(crc.HarnessError) as ctx:
            crc.check_rules(tool, test)
        self.assertIn("unmutated validator does not pass", str(ctx.exception))

    def test_an_empty_rule_set_is_refused(self) -> None:
        tool = self.scratch.write("tool_mod.py", "class Report:\n    pass\n")
        test = self.scratch.write("test_tool_mod.py", "import unittest\n")
        with self.assertRaises(crc.HarnessError) as ctx:
            crc.check_rules(tool, test)
        self.assertIn("no report.error call found", str(ctx.exception))

    def test_a_rule_used_inside_an_expression_is_refused(self) -> None:
        source = "def f(report):\n    return report.error('w', 'm')\n"
        with self.assertRaises(crc.HarnessError) as ctx:
            crc.rule_statements(source)
        self.assertIn("inside an expression", str(ctx.exception))

    def test_removal_keeps_the_rest_of_the_line_and_file_intact(self) -> None:
        source = "def f(report, x):\n    if x:  report.error('w', 'm')  # tail\n    return 1\n"
        (statement,) = crc.rule_statements(source)
        mutated = crc.remove_statement(source, statement)
        self.assertEqual(mutated, "def f(report, x):\n    if x:  None  # tail\n    return 1\n")
        compile(mutated, "<mutant>", "exec")


if __name__ == "__main__":
    unittest.main()
