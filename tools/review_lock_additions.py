#!/usr/bin/env python3
"""Static capability review of the packages that a merge adds to the Cargo.lock dependency universe.

`crates/nokitty-cli/tests/sovereignty.rs` pins the exact set of package names that the root `Cargo.lock` resolves
(`REVIEWED_UNIVERSE`) and fails on any addition or removal, so that no package enters the build without a review for
network, telemetry and service capability. This tool prepares that review. It compares the lock with the pin, then
reports, for every added registry package that is in the local cargo cache: the lock edges, the licence, the build
script, the target-gated dependency tables, and the lines of its Rust sources that use networking, process, file or
device APIs.

What it is: a reading aid. What it is not: a proof of absence (the scan is a set of regular expressions over source
text, it sees neither macros nor generated code, and it does not execute anything), a licence review, or a
vulnerability review (`cargo deny` does those). A person still reads the output and decides.

Reads only `Cargo.lock`, the pin, and the sources already in the cargo cache. No network access, nothing is
modified. Run `cargo fetch --locked` first for packages that are not cached.

    python3 -B -I tools/review_lock_additions.py [--tree DIR]     review the lock of DIR (default: this repository)
    python3 -B -I tools/review_lock_additions.py --self-test      positive controls of the scanner

Exit status: 0 the review was produced for every added package; 1 usage error or the pin cannot be read; 2 at least
one added registry package could not be inspected (not cached); 3 self-test failure.
"""

import glob
import os
import re
import sys
import tomllib

NETWORK = re.compile(
    r"std::net\b|TcpStream|TcpListener|UdpSocket|ToSocketAddrs|getaddrinfo|gethostbyname|"
    r"libc::(?:socket|connect|bind|listen|accept|send|sendto|recv|recvfrom)\b"
)
PROCESS = re.compile(r"std::process::Command|\bCommand::new\b")
FILES = re.compile(
    r"std::fs::|\bfs::(?:read|write|create|remove|rename|copy|set|File|OpenOptions|DirBuilder)\w*|\bOpenOptions\b|"
    r"\bFile::(?:open|create)\b|/dev/u?random|/proc/"
)
SERVICE_NAME = re.compile(
    r"^(reqwest|hyper|hyper-.*|tokio|tokio-.*|rustls|rustls-.*|native-tls|curl|curl-.*|ureq|isahc|surf|attohttpc|h2|"
    r"tonic|tungstenite|socket2|mio|async-std|smol|sentry|sentry-.*|opentelemetry|opentelemetry-.*|human-panic|"
    r"machine-uid|mac_address|posthog-rs|anthropic.*|openai.*|async-openai|ollama-rs|trust-dns.*|hickory-.*|"
    r"dns-lookup|git2|ssh2|russh|lettre)$"
)
PIN = "crates/nokitty-cli/tests/sovereignty.rs"


def pin_names(text):
    m = re.search(r"const REVIEWED_UNIVERSE: \[&str; \d+\] = \[\n((?:    \"[^\"\n]+\",\n)+)\];", text)
    if not m:
        raise ValueError("REVIEWED_UNIVERSE not found in the pin file")
    return set(re.findall(r'"([^"]+)"', m.group(1)))


def scan_text(text):
    """Counts of network, process and file/device API uses in the non-comment lines of one Rust source text."""
    out = {"network": [], "process": [], "files": []}
    for number, line in enumerate(text.splitlines(), 1):
        code = line.strip()
        if code.startswith("//"):
            continue
        for key, pattern in (("network", NETWORK), ("process", PROCESS), ("files", FILES)):
            if pattern.search(line):
                out[key].append((number, code[:110]))
    return out


def cache_dirs():
    home = os.environ.get("CARGO_HOME", os.path.expanduser("~/.cargo"))
    return glob.glob(os.path.join(home, "registry", "src", "*"))


def manifest_facts(text, directory):
    lic = re.search(r'^license\s*=\s*"([^"]+)"', text, re.M)
    build = re.search(r"^build\s*=\s*(.+)$", text, re.M)
    has_build = os.path.exists(os.path.join(directory, "build.rs")) or (
        build is not None and build.group(1).strip() not in ("false", '""')
    )
    links = re.search(r'^links\s*=\s*"([^"]+)"', text, re.M)
    gated = sorted(set(re.findall(r"^\[target\.'?([^\]]+?)'?\.(?:dev-|build-)?dependencies", text, re.M)))
    return (lic.group(1) if lic else "?"), has_build, (links.group(1) if links else "-"), gated


def review(tree):
    lock = tomllib.load(open(os.path.join(tree, "Cargo.lock"), "rb"))
    packages = {}
    for p in lock["package"]:
        packages.setdefault(p["name"], []).append(p)
    pin = pin_names(open(os.path.join(tree, PIN), encoding="utf-8").read())
    added = sorted(set(packages) - pin)
    removed = sorted(pin - set(packages))
    print(f"lock packages: {len(packages)}; pinned names: {len(pin)}")
    print(f"added to the lock (not in the pin): {added}")
    print(f"removed from the lock (in the pin): {removed}")
    service = sorted(n for n in packages if SERVICE_NAME.match(n))
    print(f"service-class package names anywhere in the lock: {service}")
    status = 0
    roots = cache_dirs()
    for name in added:
        for p in packages[name]:
            print(f"\n== package {name} {p['version']} ({'registry' if 'source' in p else 'workspace member'})")
            print(f"   depends on: {p.get('dependencies', [])}")
            users = sorted({f"{q['name']} {q['version']}" for q in lock['package'] for d in q.get('dependencies', []) if d.split(' ')[0] == name})
            print(f"   depended on by: {users}")
            if "source" not in p:
                print("   workspace member: its sources are read by the source scans of sovereignty.rs")
                continue
            directory = next((os.path.join(r, f"{name}-{p['version']}") for r in roots if os.path.isdir(os.path.join(r, f"{name}-{p['version']}"))), None)
            if directory is None:
                print("   NOT IN THE LOCAL CACHE: not inspected (run `cargo fetch --locked`)")
                status = 2
                continue
            lic, has_build, links, gated = manifest_facts(open(os.path.join(directory, "Cargo.toml"), encoding="utf-8").read(), directory)
            print(f"   license: {lic}; build script: {'yes' if has_build else 'no'}; links: {links}")
            if gated:
                print(f"   target-gated dependency tables: {len(gated)}")
                for g in gated:
                    print(f"      {g[:140]}")
            hits = {"network": [], "process": [], "files": []}
            for base, _, names in os.walk(directory):
                for f in sorted(names):
                    if f.endswith(".rs"):
                        rel = os.path.relpath(os.path.join(base, f), directory)
                        text = open(os.path.join(base, f), encoding="utf-8", errors="replace").read()
                        for key, found in scan_text(text).items():
                            hits[key].extend((rel, n, c) for n, c in found)
            for key in ("network", "process", "files"):
                print(f"   {key} API lines: {len(hits[key])}")
                for rel, n, c in hits[key][:6]:
                    print(f"      {rel}:{n}: {c}")
    return status


def self_test():
    sample = "use std::net::TcpStream;\n// std::net::UdpSocket in a comment\nlet c = std::process::Command::new(\"x\");\nlet f = std::fs::File::open(\"/dev/urandom\");\nfs::remove_file(p).ok(); let o = OpenOptions::new();\n"
    found = scan_text(sample)
    assert [n for n, _ in found["network"]] == [1], found
    assert [n for n, _ in found["process"]] == [3], found
    assert [n for n, _ in found["files"]] == [4, 5], found
    assert SERVICE_NAME.match("reqwest") and SERVICE_NAME.match("hyper-util") and SERVICE_NAME.match("sentry-core")
    assert not SERVICE_NAME.match("cfg-if") and not SERVICE_NAME.match("libc")
    pin = 'const REVIEWED_UNIVERSE: [&str; 2] = [\n    "a",\n    "b",\n];\n'
    assert pin_names(pin) == {"a", "b"}
    try:
        pin_names("no pin here")
    except ValueError:
        pass
    else:
        raise AssertionError("a missing pin was accepted")
    facts = manifest_facts('license = "MIT"\nbuild = false\n[target.\'cfg(unix)\'.dependencies.libc]\n', "/nonexistent")
    assert facts == ("MIT", False, "-", ["cfg(unix)"]), facts
    print("self-test: 5 groups of positive and negative controls passed")


def main(argv):
    if argv == ["--self-test"]:
        try:
            self_test()
        except AssertionError as e:
            print(f"self-test FAILED: {e}")
            return 3
        return 0
    tree = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    if argv[:1] == ["--tree"] and len(argv) == 2:
        tree = argv[1]
    elif argv:
        print(__doc__)
        return 1
    try:
        return review(tree)
    except (OSError, ValueError, KeyError) as e:
        print(f"error: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
