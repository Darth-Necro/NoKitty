# Reproducing the mathematical-assurance evidence

Requirement: NK-MATH-017, NK-MATH-018. One entry point: `bash scripts/math-verify.sh`. It does not replace
`scripts/verify.sh`.

## Toolchain (exact versions used for the recorded results)

| Tool | Version | How obtained |
|---|---|---|
| Rust | 1.97.0 | `rust-toolchain.toml` |
| Python | 3.13 (stdlib only for the oracle; run with `-I`) | system |
| `kyber-py`, `dilithium-py` | 1.2.0, 1.5.1 | `pip install kyber-py==1.2.0 dilithium-py==1.5.1`. Used only as third-party cross-checks inside `gen_fixtures.py`; `write` mode refuses to run without them, `check` mode records that they were absent. |
| Kani | 0.68.0 (CBMC 6.11.0; bundles nightly-2026-08-21) | `cargo install kani-verifier --locked --version 0.68.0 && cargo kani setup` |
| Lean | 4.20.0 | tarball https://github.com/leanprover/lean4/releases/download/v4.20.0/lean-4.20.0-linux.tar.zst, SHA-256 `f3b058430f87dd9569c7ebd269f0af1be7b010b754849b543ee6cf9ccc08d4f0`; extract and put `bin/` on `PATH` |

Lean uses core only (no Mathlib, no downloads at build time).

## Commands

| Purpose | Command |
|---|---|
| Everything | `bash scripts/math-verify.sh` |
| Without Kani / Lean | `bash scripts/math-verify.sh --skip-kani --skip-lean` (skips are printed and recorded as SKIPPED, never as passed) |
| Regenerate fixtures | `python3 -I reference-models/nokitty-mathref/tools/gen_fixtures.py write` (about 35 s) |
| Check fixtures | `python3 -I reference-models/nokitty-mathref/tools/gen_fixtures.py check` |
| Model mutation check | `python3 -I reference-models/nokitty-mathref/tools/mutation_check.py` |
| One Kani harness | `cd verification/nokitty-kani-math && cargo kani --harness <name>` |
| Isolation check | `bash scripts/check-math-isolation.sh` |

## Evidence produced (`target/math-evidence/`)

`steps.tsv` (step, exit status, seconds, command), per-step logs, `kani-<harness>.log`, `lean-axioms.txt`
(`#print axioms` of every theorem), `MANIFEST.txt` (revision, tool versions, SHA-256 of fixtures, generator,
proof sources, harness sources). `reference-models/nokitty-mathref/fixtures/PROVENANCE.txt` records the generator
digest, library versions and the digest of every fixture.

## Determinism and seeds

No wall-clock or host data enters any fixture. The only pseudo-random sequences are fixed LCGs that select test
inputs in `gen_fixtures.py` and in two Rust test files. They are labelled as test-vector selectors and feed no
cryptographic operation.

## Exit status rules

A Kani harness counts as proven only on `VERIFICATION:- SUCCESSFUL`. A timeout, an unwinding-assertion failure
or an unsupported construct is a failure. Detection harnesses must succeed *because* Kani found the planted
defect. A harness on the known-counterexample list must fail with an overflow report; if it starts to verify, the
script says so so it can be promoted.
