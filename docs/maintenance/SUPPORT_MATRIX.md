# Support matrix

What is tested, on what, and by which evidence. State of `main` at `1cc83b5` on 2026-12-10.

"Supported" in this file means only "tested by the named evidence". NoKitty is experimental
(maturity M-0, [SECURITY.md](../../SECURITY.md)); no row is a production-support statement, and no
release exists. A row without a CI job, a reproducible test or a dated record is marked
**unverified**.

CI evidence below is run 48642823159 of `ci.yml` (push to `main`, commit `1cc83b5`, 2026-12-10)
unless a row names another run. A job marked non-blocking has `continue-on-error: true`: its failure
does not fail the workflow. `main` has no branch protection that an agent can read
(`PROJECT_STATUS.md`, B-7), so "blocking" means "fails the workflow", not "prevents a merge".

## 1. Platforms

| Operating system | Architecture | Provider under test | Class | Evidence |
|---|---|---|---|---|
| Ubuntu 24.04 (`ubuntu-24.04` runner) | x86-64 | OpenSSL 3.5.10 | Current. Tested on every pull request, blocking | Job `Native providers (OpenSSL 3.5.10)`: `scripts/ci-provider-openssl.sh` (all tests including `#[ignore]`, facade examples, mandatory-test gate) and `scripts/verify-install.sh`; success |
| Ubuntu 24.04 | x86-64 | OpenSSL 4.1.1 | Current. Tested on every pull request, blocking | Job `Native providers (OpenSSL 4.1.1)`: same scripts; success |
| Ubuntu 24.04 (`ubuntu-24.04-arm` runner) | AArch64 | OpenSSL 3.5.10 | Experimental. Tested on every pull request, non-blocking | Job `Native provider (Linux arm64, OpenSSL 3.5.10, non-blocking)`: `scripts/ci-provider-openssl.sh`; success |
| macOS 15 (`macos-15` runner) | arm64 | OpenSSL 3.5.10 built from the pinned tarball | Experimental. Tested on every pull request, non-blocking | Job `Native provider (macOS arm64, OpenSSL 3.5.10, non-blocking)`: `scripts/ci-provider-openssl.sh`; success in this run and in run 48646163599. `docs/security/SECURITY_LIMITATIONS.md` SL-8 records that it had not passed by 2026-12-09. |
| Linux AArch64 or macOS with OpenSSL 4.x | | OpenSSL 4.0.x, 4.1.x | **Unverified.** No job. | |
| macOS x86-64 | | any | **Unverified.** No job. | |
| Windows | any | any | Planned (`ROADMAP.md`, priority 3). **Unverified.** No job; never built. | |
| Other Linux distributions, musl, BSD | any | any | **Unverified.** No job. | |
| Android, iOS | any | any | Not supported (`docs/development/GETTING_STARTED.md`). | |

Tests that need no OpenSSL at run time (job `Verify (ubuntu-24.04)`, `scripts/verify.sh`) run on
Ubuntu 24.04 x86-64 only. Local record: `bash scripts/verify.sh` exited 0 on Ubuntu 24.04.5 x86-64
at `1cc83b5` on 2026-12-10.

## 2. Rust toolchain

| Toolchain | Class | Evidence |
|---|---|---|
| Rust 1.97.0 | Current. The only tested stable version; pinned in `rust-toolchain.toml` and recorded as `rust-version` | Every `ci.yml` job installs it from the pin |
| Any other stable version, older or newer | **Unverified.** `rust-version` is the tested floor, not a compatibility claim (`ADR-0002`) | |
| `nightly-2026-12-05` | Tooling only: fuzzing, Miri, sanitizers, public-API snapshot. Not a way to build the product | `assurance.yml`, run 48637641546 |

## 3. OpenSSL (operational provider)

The provider checks the OpenSSL version it finds at run time and refuses anything outside
`[3.5.0, 3.6.0)` and `[4.0.0, 4.2.0)` (`crates/nokitty-core/src/policy.rs`).

| OpenSSL at run time | Class | Evidence |
|---|---|---|
| 3.5.10 | Current. Tested | Section 1; ASan, TSan and coverage in `assurance.yml` also use 3.5.10 (run 48637641546); `docs/development/evidence/provider-verify-openssl-3.5.10.txt` |
| 4.1.1 | Current. Tested on Linux x86-64 only | Section 1; `docs/development/evidence/provider-verify-openssl-4.1.1.txt` |
| Other 3.5.x and 4.1.x patch releases | Accepted by the version gate. **Unverified**: no job builds them | |
| 4.0.x | Accepted by the version gate. **Unverified**: no job and no record | |
| 3.0.x to 3.4.x, including the 3.0.13 that Ubuntu 24.04 ships | Refused at provider initialization. The workspace still compiles against these headers; only the non-provider tests run | Local record 2026-12-10, Ubuntu 24.04.5, OpenSSL 3.0.13: `nokitty providers` printed `error: cryptographic provider version not accepted: OpenSSL runtime version not accepted` and exited 9 |
| 3.6 and later 3.x, 4.2 and later | Refused. Extending the range needs an ADR | `policy.rs` ranges; **refusal itself unverified** against a real 3.6 or 4.2 library |
| LibreSSL, BoringSSL, AWS-LC | **Unverified.** Not a target | |

OpenSSL is linked dynamically. Tested builds use OpenSSL built from the official tarball by
`scripts/ci-build-openssl.sh` with `./Configure --libdir=lib shared` and the default provider only.
A distribution's OpenSSL 3.5 package, a FIPS-provider configuration, and static linking are all
**unverified**.

## 4. liboqs (research provider, opt-in)

`crates/nokitty-oqs` is outside the workspace, off by default, and absent from the default CLI build
(`scripts/check-no-research.sh`, job `Verify`). It is for cross-checking only.

| liboqs | Class | Evidence |
|---|---|---|
| 0.16.0 (commit `5a1a854b0dc9f2141bdc771c555ee60c37950183`), `OQS_ALGS_ENABLED=STD`, shared, `OQS_USE_OPENSSL=OFF`, with OpenSSL 4.1.1, Linux x86-64 | Experimental. Tested on every pull request, non-blocking | Job `Research liboqs cross-provider (non-blocking)`: `scripts/ci-provider-research.sh`; success |
| Any other liboqs version, any other platform, or together with OpenSSL 3.5.x | **Unverified** | |

## 5. Ways to obtain NoKitty

| Method | Class | Evidence |
|---|---|---|
| `git clone`, `git switch main`, `cargo build --workspace --locked` | Current | Job `Verify`; local `scripts/verify.sh` record in section 1 |
| `cargo install --path crates/nokitty-cli --locked` | Current, Linux x86-64 | `scripts/verify-install.sh` in both `Native providers` jobs |
| Prebuilt archive for `x86_64-unknown-linux-gnu` or `aarch64-unknown-linux-gnu` | Planned. `release.yml` builds them but has never run; no tag, release or artifact exists | **Unverified** |
| crates.io | Not published. Not planned for the preview | |
| Distribution packages, containers | None | |

## 6. Keeping this file true

Change a row in the same pull request that changes the job, pin or range behind it. A new positive
row needs a CI job name with a run id, a test that anyone can run, or a dated record.
