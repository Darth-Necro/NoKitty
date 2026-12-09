#!/usr/bin/env python3
"""Independent cross-check of the recovery-model reports. Standard library only.

This script shares no code with the Rust implementation. It re-implements the scenario format and the
fault-tree semantics from the written specification (README.md, "Model and definitions") with exact
rational arithmetic (fractions.Fraction) and exhaustive enumeration of every state of the basic events.

For every scenario it recomputes

  * P(top event);
  * the minimal cut sets, as the failing states that have no failing proper sub-state;
  * the probability of each cut set, the single points of failure and the shared dependencies;
  * the Birnbaum importance of each event, as P(top | p_e = 1) - P(top | p_e = 0);
  * the 12-digit truncated decimal expansions printed in the report;

and compares each of them with the committed report (scenarios/NAME.report.txt) and, when --binary is
given, with the live output of the Rust binary. P(top) is also compared with an independent HAND
derivation (README.md, "Hand derivations") recorded below.

Before anything else a self-test corrupts a report in several ways and requires every corruption to be
detected, so that a comparison that can never fail cannot pass unnoticed.

Exit status: 0 every check passed, 1 at least one mismatch, 2 usage or environment error.
Usage: python3 -B -I tools/crosscheck.py [--binary PATH]
"""

import re
import subprocess
import sys
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCENARIOS = ROOT / "scenarios"
DECIMAL_DIGITS = 12

# P(top event) derived by hand, see README.md "Hand derivations". Not produced by any program.
HAND = {
    "three-of-five-custodians": Fraction(107, 12500),
    "archive-with-shared-site": Fraction(1417903, 25000000),
    "beta-factor-pair": Fraction(821, 31250),
    "quorum-with-shared-provider": Fraction(17743, 625000),
    "shared-registrar-quorum": Fraction(5004876047, 500000000000),
}


def to_fraction(token):
    num, den = token.split("/")
    assert num.isdigit() and den.isdigit(), token
    value = Fraction(int(num), int(den))
    assert 0 <= value <= 1, token
    return value


def parse_scenario(text):
    """Returns (events, gates, top). events: [(name, p)], gates: {name: (kind, k, [inputs])}."""
    events, gates, top = [], {}, None
    for raw in text.splitlines():
        tokens = raw.split("#", 1)[0].split()
        if not tokens:
            continue
        keyword, rest = tokens[0], tokens[1:]
        if keyword == "event":
            name, p = rest
            events.append((name, to_fraction(p)))
        elif keyword == "gate":
            name, kind, *inputs = rest
            k = None
            if kind == "atleast":
                k, *inputs = inputs
                k = int(k)
            assert kind in ("and", "or", "atleast"), kind
            gates[name] = (kind, k, inputs)
        elif keyword == "beta":
            # Standard beta-factor decomposition as specified in the README: one shared event with
            # probability beta*p, one independent event per member with (1-beta)*p, and each member is the
            # OR of its independent event and the shared event.
            group, beta, p, *members = rest
            beta, p = to_fraction(beta), to_fraction(p)
            events.append((f"{group}.ccf", beta * p))
            for member in members:
                events.append((f"{member}.ind", (1 - beta) * p))
                gates[member] = ("or", None, [f"{member}.ind", f"{group}.ccf"])
        elif keyword == "top":
            (top,) = rest
        else:
            raise ValueError(f"unknown keyword {keyword!r}")
    assert top is not None
    return events, gates, top


def failing_states(events, gates, top):
    index = {name: i for i, (name, _) in enumerate(events)}

    def value(node, state, memo):
        if node in index:
            return bool(state >> index[node] & 1)
        if node not in memo:
            kind, k, inputs = gates[node]
            values = [value(i, state, memo) for i in inputs]
            if kind == "and":
                memo[node] = all(values)
            elif kind == "or":
                memo[node] = any(values)
            else:
                memo[node] = sum(values) >= k
        return memo[node]

    return [value(top, state, {}) for state in range(1 << len(events))]


def probability(fails, probs):
    total = Fraction(0)
    for state, fails_here in enumerate(fails):
        if not fails_here:
            continue
        term = Fraction(1)
        for i, p in enumerate(probs):
            term *= p if state >> i & 1 else 1 - p
        total += term
    return total


def minimal_cut_sets(fails):
    out = []
    for state, fails_here in enumerate(fails):
        if not fails_here:
            continue
        sub, minimal = state, True
        while sub:
            sub = (sub - 1) & state
            if fails[sub]:
                minimal = False
                break
        if minimal:
            out.append(state)
    return out


def truncated(value):
    scaled = (value.numerator * 10**DECIMAL_DIGITS) // value.denominator
    whole, frac = divmod(scaled, 10**DECIMAL_DIGITS)
    return f"{whole}.{frac:0{DECIMAL_DIGITS}d}"


def analyse(text):
    events, gates, top = parse_scenario(text)
    names = [name for name, _ in events]
    probs = [p for _, p in events]
    fails = failing_states(events, gates, top)
    cuts = minimal_cut_sets(fails)
    uses = {}
    for _, _, inputs in gates.values():
        for node in inputs:
            uses[node] = uses.get(node, 0) + 1
    birnbaum = {}
    for i, name in enumerate(names):
        hi = probability(fails, probs[:i] + [Fraction(1)] + probs[i + 1 :])
        lo = probability(fails, probs[:i] + [Fraction(0)] + probs[i + 1 :])
        birnbaum[name] = hi - lo
    cut_info = []
    for mask in cuts:
        members = [names[i] for i in range(len(names)) if mask >> i & 1]
        p = Fraction(1)
        for i in range(len(names)):
            if mask >> i & 1:
                p *= probs[i]
        cut_info.append((len(members), p, frozenset(members)))
    return {
        "events": len(events),
        "gates": len(gates),
        "top": top,
        "p_top": probability(fails, probs),
        "cuts": cut_info,
        "spof": [names[i] for i in range(len(names)) if (1 << i) in cuts],
        "shared": sorted(((n, c) for n, c in uses.items() if c >= 2), key=lambda x: (-x[1], x[0])),
        "birnbaum": birnbaum,
    }


RATIO = r"(\d+(?:/\d+)?)"


def parse_ratio(token):
    return Fraction(token) if "/" in token else Fraction(int(token))


def check_report(label, scenario_text, report, expected_hand=None):
    """Returns a list of mismatch descriptions (empty when the report agrees with the recomputation)."""
    errors = []
    want = analyse(scenario_text)
    lines = report.splitlines()

    def expect(ok, message):
        if not ok:
            errors.append(f"{label}: {message}")

    expect(lines[:1] == ["recovery-model report (advisory; NOT operational)"], "banner line")
    expect(f"scenario: {label}.txt" in lines, "scenario label line")
    expect(
        f"basic events: {want['events']}   gates: {len(want_gate_names(scenario_text))}   top: {want['top']}" in lines,
        "event/gate/top summary line",
    )

    m = next((re.fullmatch(rf"P\(top event\) = {RATIO}(?: = (\d+\.\d+) \(truncated\))?", l) for l in lines if l.startswith("P(top event)")), None)
    if m is None:
        errors.append(f"{label}: no parsable P(top event) line")
    else:
        got = parse_ratio(m.group(1))
        expect(got == want["p_top"], f"P(top) reported {got}, recomputed {want['p_top']}")
        expect(m.group(2) == truncated(want["p_top"]), f"P(top) decimal {m.group(2)!r} != {truncated(want['p_top'])!r}")
        if expected_hand is not None:
            expect(got == expected_hand, f"P(top) {got} differs from the hand derivation {expected_hand}")
            expect(want["p_top"] == expected_hand, "independent enumeration differs from the hand derivation")

    cuts = want["cuts"]
    max_order = max((c[0] for c in cuts), default=0)
    hist = " ".join(f"{o}:{sum(1 for c in cuts if c[0] == o)}" for o in range(1, max_order + 1))
    expect(f"minimal cut sets: {len(cuts)} (order:count {hist})" in lines, "cut-set count or order histogram")

    listed = []
    for line in lines:
        m = re.fullmatch(rf"  order (\d+)  p={RATIO}  \{{(.*)\}}", line)
        if m:
            listed.append((int(m.group(1)), parse_ratio(m.group(2)), frozenset(m.group(3).split(", "))))
    expect(sorted(listed, key=lambda c: (c[0], c[1], sorted(c[2]))) == sorted(cuts, key=lambda c: (c[0], c[1], sorted(c[2]))), "listed cut sets differ from the recomputed minimal cut sets")
    expect(all((a[0], -a[1]) <= (b[0], -b[1]) for a, b in zip(listed, listed[1:])), "cut sets are not listed by (order ascending, probability descending)")

    spof = ", ".join(want["spof"]) if want["spof"] else "none"
    expect(f"single points of failure: {spof}" in lines, f"single points of failure (expected {spof})")
    shared = ", ".join(f"{n} ({c} gates)" for n, c in want["shared"]) if want["shared"] else "none"
    expect(f"shared dependencies (used by more than one gate): {shared}" in lines, f"shared dependencies (expected {shared})")

    start = next((i for i, l in enumerate(lines) if l.startswith("importance (Birnbaum")), None)
    expect(start is not None, "importance header")
    reported = []
    for line in lines[(start or 0) + 1 :]:
        m = re.fullmatch(rf"  (\S+)\s+{RATIO}(?: = (\d+\.\d+) \(truncated\))?", line)
        if m:
            reported.append((m.group(1), parse_ratio(m.group(2)), m.group(3)))
    expect({r[0]: r[1] for r in reported} == want["birnbaum"] and len(reported) == len(want["birnbaum"]), "Birnbaum importances differ from the recomputation")
    expect(all(d == truncated(v) for _, v, d in reported), "an importance decimal expansion is not the truncation of its ratio")
    expect([r[0] for r in reported] == [n for n, _ in sorted(want["birnbaum"].items(), key=lambda kv: (-kv[1], kv[0]))], "importance ranking order")

    expect(any(l.endswith("): agrees") and l.startswith("oracle cross-check") for l in lines), "oracle cross-check line")
    expect(not any("DISAGREES" in l for l in lines), "report contains a disagreement")
    return errors


def want_gate_names(scenario_text):
    return parse_scenario(scenario_text)[1]


def self_test(label, scenario_text, report):
    """Every corruption below must be detected, otherwise the comparison is vacuous."""
    mutations = {
        "P(top) numerator changed": lambda r: re.sub(r"(P\(top event\) = )(\d+)", lambda m: f"{m.group(1)}{int(m.group(2)) + 1}", r, count=1),
        "P(top) decimal changed": lambda r: re.sub(r"(= \d\.)(\d)", lambda m: f"{m.group(1)}{(int(m.group(2)) + 1) % 10}", r, count=1),
        "a cut set removed": lambda r: re.sub(r"\n  order \d+  p=[^\n]*", "", r, count=1),
        "a cut-set member renamed": lambda r: re.sub(r"\{(\w)", r"{x_\1", r, count=1),
        "single points of failure altered": lambda r: re.sub(r"single points of failure: [^\n]*", "single points of failure: bogus", r),
        "shared dependencies altered": lambda r: re.sub(r"shared dependencies \(used by more than one gate\): [^\n]*", "shared dependencies (used by more than one gate): bogus (9 gates)", r),
        "an importance value changed": lambda r: re.sub(r"(\n  \S+\s+)(\d+)(/\d+ = )", lambda m: f"{m.group(1)}{int(m.group(2)) + 1}{m.group(3)}", r, count=1),
        "the oracle line removed": lambda r: re.sub(r"\noracle cross-check[^\n]*", "", r),
        "a disagreement injected": lambda r: r.replace("): agrees", "): DISAGREES"),
    }
    missed = []
    for name, mutate in mutations.items():
        corrupted = mutate(report)
        if corrupted == report:
            missed.append(f"{name} (the mutation did not change the report; the self-test is out of date)")
        elif not check_report(label, scenario_text, corrupted):
            missed.append(name)
    return missed


def main(argv):
    binary = None
    if argv[1:] == []:
        pass
    elif len(argv) == 3 and argv[1] == "--binary":
        binary = argv[2]
    else:
        print(__doc__.split("Usage:")[1].strip(), file=sys.stderr)
        return 2

    scenario_files = sorted(p for p in SCENARIOS.glob("*.txt") if not p.name.endswith(".report.txt"))
    if sorted(p.stem for p in scenario_files) != sorted(HAND):
        print(f"scenario set {[p.stem for p in scenario_files]} differs from the hand-derived set {sorted(HAND)}", file=sys.stderr)
        return 2

    failures, checks = [], 0
    for path in scenario_files:
        label = path.stem
        scenario_text = path.read_text(encoding="utf-8")
        golden = (SCENARIOS / f"{label}.report.txt").read_text(encoding="utf-8")

        missed = self_test(label, scenario_text, golden)
        failures += [f"{label}: self-test did not detect: {m}" for m in missed]
        checks += 9

        errors = check_report(label, scenario_text, golden, HAND[label])
        failures += errors
        checks += 1
        if binary is not None:
            run = subprocess.run([binary, "--check", str(path)], capture_output=True, text=True, check=False)
            live_ok = run.returncode == 0 and run.stdout == golden and run.stderr == ""
            checks += 1
            if not live_ok:
                failures.append(f"{label}: live binary output differs from the committed report (exit {run.returncode})")
            failures += check_report(label, scenario_text, run.stdout, HAND[label]) if run.returncode == 0 else []
        status = "OK" if not errors and not missed else "MISMATCH"
        want = analyse(scenario_text)
        print(f"{label}: {status}  P(top) = {want['p_top']} = {truncated(want['p_top'])}  minimal cut sets: {len(want['cuts'])}")

    if failures:
        print(f"\n{len(failures)} problem(s):", file=sys.stderr)
        for line in failures:
            print(f"  {line}", file=sys.stderr)
        return 1
    print(f"crosscheck: all {checks} check groups passed over {len(scenario_files)} scenarios")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
