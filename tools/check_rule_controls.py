#!/usr/bin/env python3
"""Mutation check for the rules of tools/check_evidence.py.

Every rule of the evidence validator is a call to `report.error(...)`. For each such call this script builds
a copy of the validator in which that one call does nothing, runs the validator's unit tests against the
copy, and requires at least one test to fail. A rule whose removal no test notices has no negative control:
the validator could silently stop enforcing it and every check would stay green.

The unmutated copy must pass first; if it does not, the harness itself is broken and nothing is reported.

Standard library only. Reads tools/check_evidence.py and tools/tests/test_check_evidence.py, writes only to a
temporary directory and opens no network connection. It runs the unit-test file in a child interpreter
(`python -B -I -m unittest`) and executes nothing else from the repository.

Exit status: 0 every rule is guarded by a failing test when removed; 1 at least one rule is unguarded;
2 the harness cannot give an answer (unmutated baseline fails, no rule found, unsupported call shape).
"""

from __future__ import annotations

import argparse
import ast
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

TIMEOUT_SECONDS = 120
FAILED_TEST = re.compile(r"^(?:FAIL|ERROR): (\S+) \(([^)]*)\)", re.MULTILINE)


class HarnessError(Exception):
    """The check cannot give an answer; this is never a pass."""


@dataclass(frozen=True)
class Outcome:
    line: int
    text: str
    killed: bool
    killed_by: str  # first failing test when killed, otherwise ""


def is_rule_call(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "error"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "report"
    )


def rule_statements(source: str) -> list[ast.Expr]:
    """Every `report.error(...)` that is a bare statement, in source order.

    A call used inside a larger expression cannot be replaced by `None` without changing the program, so the
    check refuses it rather than skipping it silently.
    """
    tree = ast.parse(source)
    statements = [n for n in ast.walk(tree) if isinstance(n, ast.Expr) and is_rule_call(n.value)]
    every_call = [n for n in ast.walk(tree) if is_rule_call(n)]
    if len(statements) != len(every_call):
        raise HarnessError("a report.error call is used inside an expression; the mutation harness cannot remove it safely")
    if not statements:
        raise HarnessError("no report.error call found; refusing to report success for an empty rule set")
    return sorted(statements, key=lambda n: (n.lineno, n.col_offset))


def remove_statement(source: str, node: ast.Expr) -> str:
    """The source with one expression statement replaced by `None` (valid in every position a statement is)."""
    lines = source.splitlines(keepends=True)
    first, last = node.lineno - 1, node.end_lineno - 1
    head = lines[first].encode("utf-8")[: node.col_offset].decode("utf-8")
    tail = lines[last].encode("utf-8")[node.end_col_offset :].decode("utf-8")
    return "".join(lines[:first]) + head + "None" + tail + "".join(lines[last + 1 :])


def run_unit_tests(workdir: Path, test_name: str) -> tuple[bool, str]:
    """Run one unit-test file in a child interpreter. Returns (all passed, combined output)."""
    try:
        done = subprocess.run(
            [sys.executable, "-B", "-I", "-m", "unittest", "discover", "-s", str(workdir / "tests"), "-p", test_name],
            cwd=workdir,
            capture_output=True,
            text=True,
            timeout=TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise HarnessError(f"unit tests did not finish within {TIMEOUT_SECONDS} s") from exc
    return done.returncode == 0, done.stdout + done.stderr


def check_rules(tool: Path, test: Path) -> list[Outcome]:
    """Remove each rule of `tool` in turn and report whether `test` notices."""
    source = tool.read_text(encoding="utf-8")
    statements = rule_statements(source)
    outcomes: list[Outcome] = []
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        (work / "tests").mkdir()
        (work / "tests" / test.name).write_text(test.read_text(encoding="utf-8"), encoding="utf-8")
        copy = work / tool.name
        copy.write_text(source, encoding="utf-8")
        passed, output = run_unit_tests(work, test.name)
        if not passed:
            raise HarnessError("the unmutated validator does not pass its own unit tests:\n" + output.strip()[-2000:])
        for node in statements:
            copy.write_text(remove_statement(source, node), encoding="utf-8")
            passed, output = run_unit_tests(work, test.name)
            failing = FAILED_TEST.findall(output)
            if passed:
                killed_by = ""
            elif failing:
                killed_by = ".".join(failing[0][1].split(".")[-2:])
            else:
                raise HarnessError(f"line {node.lineno}: tests failed without naming a test:\n{output.strip()[-1000:]}")
            snippet = " ".join(ast.get_source_segment(source, node.value).split())
            outcomes.append(Outcome(node.lineno, snippet, not passed, killed_by))
        copy.write_text(source, encoding="utf-8")
    return outcomes


def main(argv: list[str]) -> int:
    here = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--tool", type=Path, default=here / "check_evidence.py")
    parser.add_argument("--tests", type=Path, default=here / "tests" / "test_check_evidence.py")
    parser.add_argument("--quiet", action="store_true", help="print only unguarded rules and the summary")
    args = parser.parse_args(argv)
    try:
        outcomes = check_rules(args.tool, args.tests)
    except HarnessError as exc:
        print(f"check_rule_controls: cannot give an answer: {exc}", file=sys.stderr)
        return 2
    survivors = [o for o in outcomes if not o.killed]
    for o in outcomes:
        if o.killed and args.quiet:
            continue
        verdict = f"killed by {o.killed_by}" if o.killed else "UNGUARDED (no unit test fails when this rule is removed)"
        print(f"  {args.tool.name}:{o.line:<4} {verdict}\n      {o.text[:140]}")
    guarded = len(outcomes) - len(survivors)
    print(f"check_rule_controls: {guarded} of {len(outcomes)} rules of {args.tool.name} are guarded by a failing test when removed")
    return 1 if survivors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
