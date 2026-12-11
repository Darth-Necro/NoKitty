#!/usr/bin/env python3
"""Informational audit of third-party crate sources for network APIs and process launches.

For every package in the locked dependency graph that comes from a registry (not first-party), counts the
occurrences in its Rust sources of (a) network or name-resolution APIs and (b) `Command::new` (a launch of
another program). First-party crates are covered by crates/nokitty-cli/tests/sovereignty.rs and are skipped.

This is a textual measurement, not a proof of absence: it does not see macro-generated code, build-script
output or non-Rust sources, and a declaration of a network function (as in `libc`) is not a call. It exists so
that the review table in docs/security/DIGITAL_SOVEREIGNTY.md section 4 can be reproduced and re-checked when
the lock changes. Output is a table on standard output; the exit status is 0 unless `cargo metadata` fails.

Usage: python3 tools/audit_dependency_sources.py   (needs the locked sources in the local cargo registry:
       run `cargo fetch --locked` once while online)
"""

import json
import os
import re
import subprocess
import sys

NET = re.compile(
    r"std::net\b|TcpStream|TcpListener|UdpSocket|ToSocketAddrs|getaddrinfo|gethostbyname|libc::socket|libc::connect"
)
SPAWN = re.compile(r"Command::new")


def main() -> int:
    proc = subprocess.run(
        ["cargo", "metadata", "--locked", "--offline", "--format-version", "1"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        return proc.returncode
    packages = sorted(json.loads(proc.stdout)["packages"], key=lambda p: p["name"])
    print(f"{'crate':<16} {'version':<9} {'.rs files':>9} {'net-api hits':>13} {'Command::new':>13}  files with net-api hits")
    for p in packages:
        if p["source"] is None:  # first-party
            continue
        root = os.path.dirname(p["manifest_path"])
        files = net = spawn = 0
        hit_files = []
        for dirpath, _, names in os.walk(root):
            for name in names:
                if not name.endswith(".rs"):
                    continue
                path = os.path.join(dirpath, name)
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
                files += 1
                n = len(NET.findall(text))
                if n:
                    hit_files.append(os.path.relpath(path, root))
                net += n
                spawn += len(SPAWN.findall(text))
        shown = ", ".join(sorted(hit_files)[:3]) if net else ""
        print(f"{p['name']:<16} {p['version']:<9} {files:>9} {net:>13} {spawn:>13}  {shown}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
