#!/usr/bin/env python3
"""Evidence-reference validator for structured assurance cases and the NK-LONG requirement ledger.

What it establishes
-------------------
* every evidence reference in an assurance case resolves: the file exists, a named test function is still
  defined in it, a quoted string still occurs somewhere in the file, a pinned file still has the recorded
  digest (the matches are whole-file substring tests: an occurrence in a comment also satisfies them);
* the status a case declares equals the status computed from its evidence, so a case cannot claim more
  support than it has, and evidence marked outstanding is never counted;
* the evidence kinds the claim type requires (docs/security/SECURITY_CLAIMS.md section 3) are present;
* a case that claims completed independent review names a reviewer, a date and a scope, and the reviewer is
  not on a fixed list of AI names (a name pattern, not proof of who reviewed: AI analysis is not independent
  review);
* the NK-LONG requirement rows agree across REQUIREMENTS.md, ACCEPTANCE.md and the traceability annex: the
  same 30 identifiers, the acceptance condition text equal to the requirement text, the vocabularies, cited
  paths that exist, and no verified status without some recorded run that exists. It does not check that a
  cited record concerns the row that cites it.

What it does not establish
--------------------------
That the evidence is true, sufficient, or independently reviewed. Truth comes from re-running the cited
commands. Sufficiency and independence come from human review, which this tool can only record as outstanding.

Usage: python3 -I tools/check_evidence.py [--root DIR] [--quiet]
Exit status: 0 when no error is found, 1 otherwise. Needs Python 3.11 or later (tomllib); standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

CASE_STATUSES = ("INCOMPLETE", "SUPPORTED")
REVIEW_STATUSES = ("none", "outstanding", "completed")
EVIDENCE_KINDS = (
    "test",
    "script",
    "record",
    "document",
    "vector-run",
    "fuzz",
    "review",
    "standard",
    "certificate",
)
# docs/security/SECURITY_CLAIMS.md section 3: the evidence a claim type requires. At least one counted
# (resolved, not outstanding) evidence item of one of the listed kinds must exist.
CLAIM_TYPES = {
    "functional-conformance": ("vector-run",),
    "interoperability": ("record",),
    "negative-behavior": ("test",),
    "decision-logic": ("test",),
    "robustness": ("fuzz",),
    "cryptographic-security": ("standard",),
    "side-channel": ("review",),
    "validation": ("certificate",),
}
ACCEPTANCE_STATUSES = (
    "NOT_STARTED",
    "IN_PROGRESS",
    "IMPLEMENTED",
    "VERIFIED_LOCAL",
    "VERIFIED_CI",
    "BLOCKED_EXTERNAL",
    "FAILED",
    "NOT_APPLICABLE",
)
CLASSIFICATIONS = (
    "REQUIRED NOW",
    "REQUIRED AFTER EXISTING DEPENDENCIES",
    "LONG-TERM RESEARCH",
    "AUTHORIZATION REQUIRED",
    "DEFERRED",
    "REJECTED",
)
DISCIPLINES = (
    "NK-SCI",
    "NK-INTEROP",
    "NK-PRESERVE",
    "NK-SOV",
    "NK-ASSURE",
    "NK-HUMAN",
    "NK-SUSTAIN",
)
LONG_IDS = tuple(f"NK-LONG-{n:03d}" for n in range(1, 31))
EVIDENCE_DIR = "docs/development/evidence/"
CASES_DIR = "docs/assurance/cases"
# A reviewer that is an AI agent or tool cannot provide independent review.
AI_REVIEWER = re.compile(
    r"\b(agent\s*0?\d+|claude|chatgpt|gpt-?\d*|llm|language model|copilot|gemini|ai[- ]assisted|automated)\b",
    re.IGNORECASE,
)
PATH_TOKEN = re.compile(r"`([^`]+)`")
ROOT_FILE = re.compile(r"^[A-Za-z0-9_.-]+\.(md|toml|sh|rs|txt|py|yml|yaml|json|cff)$")
CASE_ID = re.compile(r"^AC-\d{3}$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


@dataclass
class Report:
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def error(self, where: str, message: str) -> None:
        self.errors.append(f"{where}: {message}")

    def note(self, message: str) -> None:
        self.notes.append(message)


@dataclass
class Resolved:
    ok: bool
    counts: bool  # resolved and not outstanding


def safe_path(root: Path, rel: str) -> Path | None:
    """The path under root, or None when it is absolute or escapes the repository."""
    if not rel or rel.startswith("/") or "\\" in rel:
        return None
    candidate = (root / rel).resolve()
    try:
        candidate.relative_to(root.resolve())
    except ValueError:
        return None
    return candidate


def file_digest(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def symbol_defined(text: str, name: str, suffix: str) -> bool:
    pattern = r"\bdef\s+" if suffix == ".py" else r"\bfn\s+"
    return re.search(pattern + re.escape(name) + r"\s*\(", text) is not None


def resolve_evidence(root: Path, where: str, ev: dict, report: Report) -> Resolved:
    """Resolve one evidence item; every failure is recorded as an error with the reason."""
    kind = ev.get("kind")
    if kind not in EVIDENCE_KINDS:
        report.error(where, f"unknown evidence kind {kind!r} (allowed: {', '.join(EVIDENCE_KINDS)})")
        return Resolved(False, False)
    if ev.get("outstanding", False):
        if not str(ev.get("reason", "")).strip():
            report.error(where, "outstanding evidence must state a reason")
        return Resolved(True, False)
    ref = ev.get("ref")
    if not isinstance(ref, str) or not ref:
        report.error(where, "evidence has no ref (mark it outstanding with a reason if it does not exist yet)")
        return Resolved(False, False)
    if kind == "standard":
        register = root / "docs/architecture/STANDARDS_REGISTER.md"
        if not register.is_file() or ref not in register.read_text(encoding="utf-8"):
            report.error(where, f"standard {ref!r} is not named in docs/architecture/STANDARDS_REGISTER.md")
            return Resolved(False, False)
        return Resolved(True, True)
    path_part, _, symbol = ref.partition("::")
    path = safe_path(root, path_part)
    if path is None:
        report.error(where, f"ref {ref!r} is absolute or escapes the repository")
        return Resolved(False, False)
    if not path.is_file():
        report.error(where, f"missing file {path_part!r} (stale or never existed)")
        return Resolved(False, False)
    text = path.read_text(encoding="utf-8", errors="replace")
    ok = True
    if symbol and not symbol_defined(text, symbol, path.suffix):
        report.error(where, f"{path_part!r} no longer defines {symbol!r} (renamed or removed: stale)")
        ok = False
    contains = ev.get("contains")
    if contains is not None and contains not in text:
        report.error(where, f"{path_part!r} no longer contains the quoted text {contains!r} (stale)")
        ok = False
    pin = ev.get("pin")
    if pin is not None and file_digest(path) != pin:
        report.error(where, f"{path_part!r} changed since it was pinned ({pin}); re-review the argument, then update the pin")
        ok = False
    return Resolved(ok, ok)


def requirement_known(root: Path, req: str) -> bool:
    candidates = [root / "REQUIREMENTS.md", root / "ACCEPTANCE.md"]
    spec_dir = root / "specifications"
    if spec_dir.is_dir():
        candidates.extend(sorted(spec_dir.glob("*.md")))
    pattern = re.compile(r"(?<![A-Za-z0-9-])" + re.escape(req) + r"(?![A-Za-z0-9])")
    return any(p.is_file() and pattern.search(p.read_text(encoding="utf-8")) for p in candidates)


def as_list(value: object) -> list:
    return value if isinstance(value, list) else []


def validate_case(root: Path, path: Path, report: Report, seen_ids: dict[str, Path]) -> dict | None:
    """Validate one case file. Returns a summary row, or None when the file cannot be read as a case."""
    rel = path.relative_to(root).as_posix()
    try:
        case = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        report.error(rel, f"not valid TOML: {exc}")
        return None

    cid = case.get("id", "")
    if not isinstance(cid, str) or not CASE_ID.match(cid):
        report.error(rel, f"id {cid!r} must match AC-NNN")
        return None
    if not path.name.startswith(cid + "-"):
        report.error(rel, f"file name must start with {cid}-")
    if cid in seen_ids:
        report.error(rel, f"duplicate case id {cid} (also {seen_ids[cid].relative_to(root).as_posix()})")
    seen_ids[cid] = path

    for key in ("title", "claim", "scope"):
        if not isinstance(case.get(key), str) or not case[key].strip():
            report.error(rel, f"missing or empty {key!r}")
    claim_type = case.get("claim_type")
    if claim_type not in CLAIM_TYPES:
        report.error(rel, f"claim_type {claim_type!r} not in {sorted(CLAIM_TYPES)} (SECURITY_CLAIMS.md section 3)")
    if case.get("review_status") not in REVIEW_STATUSES:
        report.error(rel, f"review_status must be one of {REVIEW_STATUSES}")
    if not as_list(case.get("limitations")):
        report.error(rel, "a claim without stated limitations is not a bounded claim: 'limitations' must be non-empty")

    requirements = as_list(case.get("requirements"))
    if not requirements:
        report.error(rel, "'requirements' must list at least one requirement identifier")
    for req in requirements:
        if not requirement_known(root, str(req)):
            report.error(rel, f"requirement {req!r} is not defined in REQUIREMENTS.md, ACCEPTANCE.md or specifications/")

    assumption_ids: set[str] = set()
    for a in as_list(case.get("assumptions")):
        aid = a.get("id") if isinstance(a, dict) else None
        if not aid or not str(a.get("text", "")).strip():
            report.error(rel, "each assumption needs an id and text")
        elif aid in assumption_ids:
            report.error(rel, f"duplicate assumption id {aid}")
        else:
            assumption_ids.add(aid)

    if case.get("review_status") == "completed":
        reviewer = str(case.get("reviewer", "")).strip()
        if not reviewer or not DATE.match(str(case.get("review_date", ""))) or not str(case.get("review_scope", "")).strip():
            report.error(rel, "completed review must name reviewer, review_date (YYYY-MM-DD) and review_scope")
        elif AI_REVIEWER.search(reviewer):
            report.error(rel, f"reviewer {reviewer!r} is an AI agent or tool; AI analysis is not independent review")

    evidence: dict[str, Resolved] = {}
    kinds: dict[str, str] = {}
    for i, ev in enumerate(as_list(case.get("evidence"))):
        eid = ev.get("id") if isinstance(ev, dict) else None
        where = f"{rel} evidence[{eid or i}]"
        if not eid:
            report.error(where, "evidence needs an id")
            continue
        if eid in evidence:
            report.error(where, "duplicate evidence id")
            continue
        evidence[eid] = resolve_evidence(root, where, ev, report)
        kinds[eid] = str(ev.get("kind"))
    if not evidence:
        report.error(rel, "a case needs at least one evidence item")

    referenced: set[str] = set()
    arguments_supported = True
    argument_ids: set[str] = set()
    arguments = as_list(case.get("argument"))
    if not arguments:
        report.error(rel, "a case needs at least one argument node")
    for arg in arguments:
        aid = arg.get("id") if isinstance(arg, dict) else None
        where = f"{rel} argument[{aid}]"
        if not aid or not str(arg.get("text", "")).strip():
            report.error(where, "argument needs an id and text")
            arguments_supported = False
            continue
        if aid in argument_ids:
            report.error(where, "duplicate argument id")
        argument_ids.add(aid)
        refs = as_list(arg.get("evidence"))
        if not refs:
            report.error(where, "argument cites no evidence")
        for r in refs:
            if r not in evidence:
                report.error(where, f"cites unknown evidence {r!r}")
            referenced.add(r)
        if not any(evidence.get(r, Resolved(False, False)).counts for r in refs):
            arguments_supported = False
    for eid in evidence:
        if eid not in referenced:
            report.error(rel, f"evidence {eid} is not cited by any argument node (orphan)")

    required = CLAIM_TYPES.get(claim_type, ())
    counted_kinds = {kinds[e] for e, r in evidence.items() if r.counts}
    required_ok = any(k in counted_kinds for k in required)
    if required and not required_ok:
        report.note(f"{cid}: claim type {claim_type!r} requires counted evidence of kind {' or '.join(required)}; none present")
    if case.get("review_status") == "completed" and "review" not in counted_kinds:
        report.error(rel, "completed review needs counted evidence of kind 'review'")
        required_ok = False
    computed = "SUPPORTED" if (required_ok and arguments_supported) else "INCOMPLETE"
    declared = case.get("status")
    if declared not in CASE_STATUSES:
        report.error(rel, f"status must be one of {CASE_STATUSES}")
    elif declared != computed:
        report.error(rel, f"declared status {declared} but the evidence supports only {computed}")

    outstanding = sum(1 for ev in as_list(case.get("evidence")) if isinstance(ev, dict) and ev.get("outstanding"))
    return {
        "id": cid,
        "type": str(claim_type),
        "status": computed,
        "review": str(case.get("review_status")),
        "evidence": len(evidence),
        "outstanding": outstanding,
        "unresolved": len(as_list(case.get("unresolved"))),
    }


def split_row(line: str) -> list[str]:
    return [c.strip() for c in line.strip().strip("|").split("|")]


def condition_key(cell: str) -> str:
    """A requirement sentence with whitespace collapsed and the final full stop removed, for exact comparison."""
    return " ".join(cell.split()).rstrip(".")


def long_rows(path: Path) -> dict[str, list[str]]:
    rows: dict[str, list[str]] = {}
    if not path.is_file():
        return rows
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^\|\s*(NK-LONG-\d{3})\s*\|", line)
        if m:
            rows[m.group(1)] = split_row(line)
    return rows


def path_tokens(cell: str) -> list[str]:
    """Backticked tokens in a table cell that look like repository paths (not commands or globs)."""
    out = []
    for token in PATH_TOKEN.findall(cell):
        base = re.split(r"::|#", token, maxsplit=1)[0]
        if " " in base or "*" in base or base.startswith(("http", "-")):
            continue
        if "/" in base or ROOT_FILE.match(base):
            out.append(base)
    return out


def validate_ledger(root: Path, case_ids: set[str], report: Report) -> None:
    req_rows = long_rows(root / "REQUIREMENTS.md")
    acc_rows = long_rows(root / "ACCEPTANCE.md")
    annex_rows = long_rows(root / "docs/roadmap/NK-LONG_TRACEABILITY.md")
    for name, rows in (("REQUIREMENTS.md", req_rows), ("ACCEPTANCE.md", acc_rows), ("docs/roadmap/NK-LONG_TRACEABILITY.md", annex_rows)):
        missing = [i for i in LONG_IDS if i not in rows]
        extra = [i for i in rows if i not in LONG_IDS]
        if missing:
            report.error(name, f"missing {', '.join(missing)}")
        if extra:
            report.error(name, f"unexpected identifiers {', '.join(sorted(extra))}")

    for nid in LONG_IDS:
        req_cols, acc_cols = req_rows.get(nid), acc_rows.get(nid)
        if req_cols is None or acc_cols is None or len(req_cols) < 2 or len(acc_cols) < 2:
            continue
        if condition_key(req_cols[1]) != condition_key(acc_cols[1]):
            report.error(
                f"ACCEPTANCE.md {nid}",
                "acceptance condition does not repeat the requirement text of REQUIREMENTS.md; "
                "qualifiers such as 'applicable' and 'selected' bound a claim and must not be dropped or added",
            )

    for nid, cols in annex_rows.items():
        where = f"annex {nid}"
        if len(cols) < 4:
            report.error(where, "expected columns: ID | discipline | classification | mapping | ...")
            continue
        if cols[1] not in DISCIPLINES:
            report.error(where, f"discipline {cols[1]!r} not in {DISCIPLINES}")
        if cols[2] not in CLASSIFICATIONS:
            report.error(where, f"classification {cols[2]!r} not in {CLASSIFICATIONS}")

    for nid, cols in acc_rows.items():
        where = f"ACCEPTANCE.md {nid}"
        if len(cols) != 6:
            report.error(where, f"expected 6 columns, found {len(cols)}")
            continue
        status, evidence_cell = cols[4], cols[3]
        if status not in ACCEPTANCE_STATUSES:
            report.error(where, f"status {status!r} not in the acceptance vocabulary")
            continue
        for token in path_tokens(evidence_cell):
            target = safe_path(root, token)
            if target is None or not target.exists():
                report.error(where, f"evidence path {token!r} does not exist (stale reference)")
        for ac in re.findall(r"\bAC-\d{3}\b", evidence_cell):
            if ac not in case_ids:
                report.error(where, f"cites assurance case {ac}, which does not exist")
        recorded = [t for t in path_tokens(evidence_cell) if t.startswith(EVIDENCE_DIR) and (root / t).is_file()]
        if status in ("VERIFIED_LOCAL", "VERIFIED_CI") and not recorded:
            report.error(where, f"{status} requires a recorded run under {EVIDENCE_DIR} that exists; documentation alone is not verification")
        if status == "VERIFIED_CI" and not re.search(r"actions/runs/\d+", evidence_cell):
            report.error(where, "VERIFIED_CI requires a GitHub Actions run URL for the same commit")
        if status == "IMPLEMENTED" and not path_tokens(evidence_cell):
            report.error(where, "IMPLEMENTED requires at least one existing artifact path")
        annex = annex_rows.get(nid)
        classification = annex[2] if annex is not None and len(annex) > 2 else ""
        if status in ("VERIFIED_LOCAL", "VERIFIED_CI") and classification in ("REJECTED", "DEFERRED"):
            report.error(where, f"a {classification} requirement cannot be {status}")


def run(root: Path, quiet: bool = False) -> int:
    report = Report()
    summaries: list[dict] = []
    seen: dict[str, Path] = {}
    cases_dir = root / CASES_DIR
    for path in sorted(cases_dir.glob("AC-*.toml")) if cases_dir.is_dir() else []:
        row = validate_case(root, path, report, seen)
        if row:
            summaries.append(row)
    validate_ledger(root, set(seen), report)

    if not quiet:
        print(f"{'case':<8} {'claim type':<24} {'status':<11} {'review':<12} {'evidence':>8} {'outstanding':>11} {'unresolved':>10}")
        for s in summaries:
            print(f"{s['id']:<8} {s['type']:<24} {s['status']:<11} {s['review']:<12} {s['evidence']:>8} {s['outstanding']:>11} {s['unresolved']:>10}")
        for n in report.notes:
            print(f"note: {n}")
    for e in report.errors:
        print(f"ERROR {e}", file=sys.stderr)
    if report.errors:
        print(f"check_evidence: {len(report.errors)} error(s)", file=sys.stderr)
        return 1
    print(f"check_evidence: {len(summaries)} assurance case(s) and {len(LONG_IDS)} NK-LONG requirement(s) consistent")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--quiet", action="store_true", help="print errors and the final line only")
    args = parser.parse_args(argv)
    return run(args.root.resolve(), args.quiet)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
