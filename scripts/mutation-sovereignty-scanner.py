#!/usr/bin/env python3
"""Mutation check for the scanner logic in crates/nokitty-cli/tests/sovereignty.rs: the test-module exclusion
(S1 to S14) and the workspace-member control (S15, S16).

The source scanners of the sovereignty tests skip inline test modules (`#[cfg(test)] mod tests { .. }`), because a
unit test may launch a helper such as `mkfifo` and that is not product behaviour. The exclusion is also the one
place where a scanner mistake could hide product code, so each part of it has a control. This script proves that
the controls bite: it applies one small defect at a time to a copy of the exclusion logic, runs the scanner tests,
and requires every defect to make a test fail.

Run on demand (about one minute); it is not part of `scripts/verify.sh`:

    python3 -B -I scripts/mutation-sovereignty-scanner.py

Exit status: 0 every mutant was killed; 1 at least one survived; 2 the harness could not run (the unmutated tests
fail, a pattern is not found exactly once, a mutant does not compile).

The test file is restored in a `finally` block, byte for byte, whatever happens. Do not edit it while this runs.
"""

import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TARGET = ROOT / "crates/nokitty-cli/tests/sovereignty.rs"
TESTS = [
    "only_inline_test_modules",
    "the_source_scanner",
    "product_sources",
    "the_assessment_crate",
    "every_reviewed_workspace_crate",
]

# (name, text that must occur exactly once, replacement). The names S1 to S16 are not the M1 to M16 of
# scripts/mutation-sovereignty.sh, which mutate product code; these mutate the scanners' own logic.
MUTANTS = [
    ("S1  any predicate containing the word test counts as test-only",
     'if p == "test" {\n        return true;\n    }',
     'if p.contains("test") {\n        return true;\n    }'),
    ("S2  all(..) needs every conjunct to be test-only",
     "return split_top_level(inner).into_iter().any(cfg_is_test_only);",
     "return split_top_level(inner).into_iter().all(cfg_is_test_only);"),
    ("S3  any(..) needs only one test-only alternative",
     "return !parts.is_empty() && parts.into_iter().all(cfg_is_test_only);",
     "return !parts.is_empty() && parts.into_iter().any(cfg_is_test_only);"),
    ("S4  string literals are not recognized",
     "            b'\"' => {\n                i = string_literal_end(b, i);\n                continue;\n            }\n",
     ""),
    ("S5  line comments are not recognized",
     "            b'/' if b.get(i + 1) == Some(&b'/') => {",
     "            b'/' if false => {"),
    ("S6  character literals are not recognized",
     "            b'\\'' => {\n                i = char_literal_end(text, i);\n                continue;\n            }\n",
     ""),
    ("S7  newlines are dropped, so line numbers move",
     ".map(|c| if c == '\\n' { '\\n' } else { ' ' })",
     ".map(|_| ' ')"),
    ("S8  any item after the attribute is treated as a module",
     "let is_module = m < starts.len()",
     "let is_module = true || m < starts.len()"),
    ("S9  a brace on a later part of a `mod x;` line is accepted",
     ".filter(|b| !header[..*b].contains(';'))",
     ".filter(|_| true)"),
    ("S10 no attribute is ever test-only",
     ".is_some_and(cfg_is_test_only);",
     ".is_some_and(|_| false);"),
    ("S11 every cfg attribute is test-only",
     ".is_some_and(cfg_is_test_only);",
     ".is_some_and(|_| true);"),
    ("S12 a closing brace does not lower the depth",
     "                depth -= 1;\n",
     "                depth += 0;\n"),
    ("S13 raw strings are not recognized",
     "    let raw = k > 0\n",
     "    let raw = false && k > 0\n"),
    ("S14 block comments do not nest",
     "                        nest += 1;\n                        i += 2;",
     "                        i += 2;"),
    ("S15 a workspace member is left out of the scanned set",
     ".filter(|l| !l.is_empty() && !l.starts_with('#'))\n        .map(|member| {",
     ".filter(|l| !l.is_empty() && !l.starts_with('#') && !l.ends_with(\"nokitty-assess\"))\n        .map(|member| {"),
    ("S16 a registry package is counted as built from this repository",
     "            } else if line.starts_with(\"source = \") {\n                sourced = true;",
     "            } else if line.starts_with(\"source = \") {\n                sourced = false;"),
]


def run_tests() -> tuple[int, str]:
    cmd = ["cargo", "test", "-p", "nokitty-cli", "--locked", "--test", "sovereignty", "--", *TESTS]
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=False)
    return r.returncode, r.stdout + r.stderr


def main() -> int:
    original = TARGET.read_bytes()
    text = original.decode("utf-8")
    code, out = run_tests()
    if code != 0:
        sys.stdout.write("harness error: the unmutated tests fail\n" + out[-2000:] + "\n")
        return 2
    sys.stdout.write("baseline: the unmutated tests pass\n")
    survivors = 0
    try:
        for name, old, new in MUTANTS:
            count = text.count(old)
            if count != 1:
                sys.stdout.write(f"HARNESS ERROR  {name}: the pattern occurs {count} times\n")
                return 2
            TARGET.write_text(text.replace(old, new), encoding="utf-8")
            code, out = run_tests()
            if "could not compile" in out:
                sys.stdout.write(f"HARNESS ERROR  {name}: the mutant does not compile\n")
                return 2
            if code == 0:
                survivors += 1
                sys.stdout.write(f"SURVIVED       {name}\n")
            else:
                sys.stdout.write(f"killed         {name}\n")
    finally:
        TARGET.write_bytes(original)
    sys.stdout.write(f"{len(MUTANTS) - survivors} of {len(MUTANTS)} mutants killed\n")
    return 1 if survivors else 0


if __name__ == "__main__":
    sys.exit(main())
