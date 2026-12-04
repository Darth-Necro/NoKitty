# Implementation Contract: Agent 03 → Agent 01

| Field | Value |
|---|---|
| Issued by | Agent 03 (cryptographic architecture) |
| For | Agent 01 (infrastructure, CI, dependency and license tooling, verification infrastructure) |
| Status | PROPOSED (binding once the owner accepts ADR-0101 to ADR-0111). Items marked *independent* may be implemented now. |
| Date | 2026-12-04 |
| Baseline | `main` after PR #2 (Agent 01 M0) and PR #5 (Agent 02 probes) |

Agent 01 owns the mechanism for every item below. Agent 03 owns the requirement. Where an item would need
a cryptographic decision that is not stated here, raise a coordination item and do not decide it.

## H-items

| ID | Requirement | Acceptance evidence | Req. IDs | Independent? |
|---|---|---|---|---|
| H-1 | Add workspace members as crates are created: `crates/nokitty-core`, `crates/nokitty-openssl`, `crates/nokitty`, `crates/nokitty-oqs`. Update `docs/architecture/SUBSYSTEMS.md` to point to `CRATE_ARCHITECTURE.md` for v0.1 boundaries (merged policy/keys into core; deferred crates). | Workspace builds; SUBSYSTEMS row statuses updated | NK-ARCH-001 | After crates exist |
| H-2 | Per-crate lint overrides: `#![forbid(unsafe_code)]` in `nokitty-core`, `nokitty`, `nokitty-cli`; in provider crates `unsafe_code = "deny"` at crate level with `#[allow(unsafe_code)]` only on `mod ffi`; `undocumented_unsafe_blocks` and `unsafe_op_in_unsafe_fn` deny | `cargo clippy -D warnings` green; grep shows `allow(unsafe_code)` only on `ffi` modules | NK-ARCH-002, 003 | Yes |
| H-3 | Pinned OpenSSL build for CI and releases, verified by `SUPPLY_CHAIN.md` §3 method (a) (tarball SHA-256 plus PGP signature) or (b) (commit pin plus `git verify-tag`); configure line recorded; build cached by the pin. `openssl-src` banned for release builds. Start from Agent 02's `tools/build_providers.sh`, which already enforces the commit pin, and add the signature check. | CI log showing digest and signature verification; cache key | NK-VERIFY-040 | Yes |
| H-4 | Research CI job (non-blocking): build liboqs 0.16.0 `STD`, `OQS_USE_OPENSSL=OFF`, **dynamic**; never link statically together with `libcrypto.a` (Agent 02 F7); run research tests in their own process | Job definition; job allowed to fail without blocking merge | NK-CRYPTO-057 | Yes (probes exist) |
| H-5 | Dependency-graph check: `cargo tree` assertions that (a) `nokitty-core` has no `openssl*`, `oqs*`, `serde`, `log`, `tracing`, network or RNG crates; (b) `nokitty-oqs` is reachable only with feature `research-oqs`; (c) no crate depends on `nokitty-cli`; (d) the reference model is not in the product graph | Script plus CI step; a deliberately broken branch fails it | NK-ARCH-001, 008, 010, 012 | Script now, assertions as crates land |
| H-6 | Release-feature check: build `nokitty-cli` in release mode and assert that the resolved feature set (`cargo tree -e features -p nokitty-cli`) contains none of `research`, `research-oqs`, `kat-internal`, `diagnostics`; assert that `liboqs` is not a dynamic dependency (`ldd`) | CI step | NK-INV-004, NK-INV-019 | After crates exist |
| H-7 | `expose_secret` audit: CI prints the count and locations of `expose_secret` in product crates and fails if the count changes without an update to a committed baseline file | CI step; baseline file | NK-INV-007, NK-ARCH-011 | After core exists |
| H-8 | Nightly (non-blocking) job: AddressSanitizer and UndefinedBehaviorSanitizer on the FFI test suite (nightly toolchain, `-Zsanitizer`); `cargo fuzz` targets from `VERIFICATION_STRATEGY.md` §2.5 for a fixed time budget; Miri on `nokitty-core` | Job definition and first run log | NK-VERIFY-050 | Targets after core exists |
| H-9 | Standards re-verification checklist before each release: method-S and method-K rows of `STANDARDS_REGISTER.md` (RFC numbers 9881/9935/9936/9909/10024, CSOR OIDs, OpenSSL support dates) checked at primary sources; result recorded in the release PR | Checklist file in the release PR template | NK-VERIFY-040 | Yes |
| H-10 | Run `reference-models/nokitty-refmodel` in CI: `cargo test --locked`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo fmt --check`, `cargo doc` with `-D warnings`, with `--manifest-path`. It is a standalone workspace with no dependencies. | CI step green | NK-ARCH-008 | **Yes, now** |
| H-11 | `deny.toml` bans: `oqs`, `oqs-sys` (all builds); `openssl-src` (release profile, via a separate deny configuration or a CI check on the release graph); alternative cryptographic implementations in product crates (`ring`, `aws-lc-rs`, `ml-kem`, `ml-dsa`) with an exception mechanism for research directories | `cargo deny` fails on a test branch that adds one | NK-VERIFY-041 | Yes |
| H-12 | Secret-scanner allowlist for published test vectors (`research/provider-probes/fixtures/kat_subset.txt` and future `tests/vectors/**`), citing `VERIFICATION_STRATEGY.md` §4.2 rule 4 | Allowlist entry | NK-VERIFY-020 | Yes |
| H-13 | `ACCEPTANCE.md` gains one row per `RELEASE_V0_1.md` §1 criterion (S1–S17), with columns: command, commit, result, evidence link | Ledger rows | All S-criteria | Yes |
| H-14 | `THIRD_PARTY_LICENSES.md` entries for OpenSSL (Apache-2.0, NOTICE) and, for research builds, liboqs with its subcomponents | Entries | NK-VERIFY-041 | Yes |
| H-15 | `SECURITY_LIMITATIONS.md` update from `THREAT_MODEL.md` §8 (R-1..R-8) and `SECURITY_CLAIMS.md` §4, when cryptographic functionality first lands | Updated document | NK-ARCH-013 | When crates land |

## What Agent 01 must not decide

- Which crates are banned for *cryptographic* reasons beyond H-11 (raise an item).
- Accepted OpenSSL version ranges (they are in policy and `PROVIDER_CONTRACT.md` §3.1).
- Feature names and what they gate (`CRATE_ARCHITECTURE.md`, `PUBLIC_API.md` §1).
- Waivers of any Level-5 test.

## Coordination items (Agent 01)

| ID | Item | Owner | Blocking? |
|---|---|---|---|
| HC-1 | `deny.toml` uses `all-features = true`. With `research-oqs`, that graph includes research crates. Confirm that this is intended (it audits research dependencies too, which is desirable) and that the release-graph check of H-11 is separate. | Agent 01 | No |
| HC-2 | `cargo-cyclonedx` emits CycloneDX 1.5 (ADR-0004). CBOM work (`DISCOVERY_AND_INVENTORY.md`) targets 1.7 later. No change needed for v0.1. | Agent 01 | No |
| HC-3 | **Verified 2026-12-04** (`gh api repos/Darth-Necro/NoKitty --jq .default_branch`): the GitHub default branch is `claude/dreamy-cerf-22mhbs`, not `main`, although PRs #2 and #5 merged into `main`. New clones and PRs default to the wrong base. Owner action: set the default branch to `main` (repository settings; agents must not change repository settings). | Owner | No, but affects every future PR |
