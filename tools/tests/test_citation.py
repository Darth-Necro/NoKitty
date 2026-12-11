"""Consistency tests for CITATION.cff. Citation metadata is easy to get quietly wrong (an invented version, a
DOI that does not exist, an author nobody named), so these tests tie it to the facts the repository already
records and keep unverifiable fields out. Each rule has a negative control.

Run: python3 -I -m unittest discover -s tools/tests -v   (from the repository root; needs Python 3.11 or later)
"""

import re
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent

REQUIRED_KEYS = ("cff-version", "message", "title", "authors")
# Fields that nothing in the repository can support today. Adding one needs the supporting fact first.
UNSUPPORTED_KEYS = (
    "version",
    "date-released",
    "commit",
    "doi",
    "identifiers",
    "references",
    "preferred-citation",
    "contact",
)
UNSUPPORTED_WORDS = ("orcid", "affiliation", "email")


def code_lines(text: str) -> str:
    """The file without comment lines."""
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def top_level_keys(text: str) -> list:
    return re.findall(r"^([A-Za-z][A-Za-z-]*):", code_lines(text), flags=re.M)


def scalar(text: str, key: str):
    match = re.search(rf'^{re.escape(key)}:\s*"?([^"\n]+?)"?\s*$', code_lines(text), flags=re.M)
    return match.group(1) if match else None


def author_names(text: str) -> list:
    block = re.search(r"^authors:\n((?:[ ]+.*\n?)+)", code_lines(text) + "\n", flags=re.M)
    if not block:
        return []
    return re.findall(r'^\s+-\s+name:\s*"?([^"\n]+?)"?\s*$', block.group(1), flags=re.M)


def problems(text: str, workspace: dict) -> list:
    """Every way the citation file disagrees with the repository's own records."""
    found = []
    keys = top_level_keys(text)
    for key in REQUIRED_KEYS:
        if key not in keys:
            found.append(f"missing required key {key!r}")
    if scalar(text, "cff-version") != "1.2.0":
        found.append("cff-version must be 1.2.0")
    for key in UNSUPPORTED_KEYS:
        if key in keys:
            found.append(f"{key!r} is not supported by anything in the repository yet")
    lowered = code_lines(text).lower()
    for word in UNSUPPORTED_WORDS:
        if re.search(rf"\b{word}\b", lowered):
            found.append(f"{word!r} would name an individual that the owner has not named")
    if scalar(text, "license") != workspace["license"]:
        found.append("license differs from Cargo.toml")
    if scalar(text, "repository-code") != workspace["repository"]:
        found.append("repository-code differs from Cargo.toml")
    if author_names(text) != workspace["authors"]:
        found.append(f"authors {author_names(text)} differ from Cargo.toml {workspace['authors']}")
    return found


def workspace_package() -> dict:
    manifest = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    return manifest["workspace"]["package"]


GOOD = """\
# comment that mentions version, doi and orcid is not a field
cff-version: 1.2.0
message: "cite me"
title: "NoKitty"
authors:
  - name: "Grey Hat Cartel LLC"
repository-code: "https://github.com/Darth-Necro/NoKitty"
license: Apache-2.0
"""

WORKSPACE = {
    "license": "Apache-2.0",
    "repository": "https://github.com/Darth-Necro/NoKitty",
    "authors": ["Grey Hat Cartel LLC"],
}


class RealCitationFile(unittest.TestCase):
    def test_the_citation_file_agrees_with_the_repository(self):
        text = (ROOT / "CITATION.cff").read_text(encoding="utf-8")
        self.assertEqual(problems(text, workspace_package()), [])

    def test_the_workspace_facts_it_is_compared_with_are_the_expected_ones(self):
        package = workspace_package()
        self.assertEqual(package["authors"], ["Grey Hat Cartel LLC"])
        self.assertEqual(package["license"], "Apache-2.0")

    def test_the_notice_names_the_same_organization(self):
        notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
        self.assertIn("Grey Hat Cartel LLC", notice)


class NegativeControls(unittest.TestCase):
    """A check that has never been seen to fail proves nothing."""

    def test_the_good_fixture_is_accepted(self):
        self.assertEqual(problems(GOOD, WORKSPACE), [])

    def test_comments_are_not_fields(self):
        self.assertIn("version", GOOD)
        self.assertEqual(problems(GOOD, WORKSPACE), [])

    def test_each_unsupported_key_is_rejected(self):
        for key in UNSUPPORTED_KEYS:
            with self.subTest(key=key):
                bad = GOOD + f'{key}: "x"\n'
                self.assertTrue(any(repr(key) in p for p in problems(bad, WORKSPACE)), key)

    def test_each_individual_identifying_word_is_rejected(self):
        for word in UNSUPPORTED_WORDS:
            with self.subTest(word=word):
                bad = GOOD.replace('  - name: "Grey Hat Cartel LLC"\n', f'  - name: "Grey Hat Cartel LLC"\n    {word}: "x"\n')
                self.assertNotEqual(bad, GOOD)
                self.assertTrue(any(repr(word) in p for p in problems(bad, WORKSPACE)), word)

    def test_a_missing_required_key_is_rejected(self):
        for key in REQUIRED_KEYS:
            with self.subTest(key=key):
                bad = re.sub(rf"^{re.escape(key)}:.*\n(?:[ ]+.*\n)*", "", GOOD, flags=re.M)
                self.assertNotEqual(bad, GOOD)
                self.assertTrue(any(repr(key) in p for p in problems(bad, WORKSPACE)), key)

    def test_a_wrong_format_version_is_rejected(self):
        bad = GOOD.replace("cff-version: 1.2.0", "cff-version: 1.1.0")
        self.assertIn("cff-version must be 1.2.0", problems(bad, WORKSPACE))

    def test_drift_from_the_manifest_is_rejected(self):
        bad = GOOD.replace("Apache-2.0", "MIT")
        self.assertIn("license differs from Cargo.toml", problems(bad, WORKSPACE))
        bad = GOOD.replace("Darth-Necro/NoKitty", "someone/else")
        self.assertIn("repository-code differs from Cargo.toml", problems(bad, WORKSPACE))
        bad = GOOD.replace("Grey Hat Cartel LLC", "A. Person")
        self.assertTrue(any("authors" in p for p in problems(bad, WORKSPACE)))
        bad = GOOD.replace('  - name: "Grey Hat Cartel LLC"\n', '  - name: "Grey Hat Cartel LLC"\n  - name: "A. Person"\n')
        self.assertTrue(any("authors" in p for p in problems(bad, WORKSPACE)))


if __name__ == "__main__":
    unittest.main()
