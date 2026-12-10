# CI, dependency updates and the default-branch switch

State of `main` at `1cc83b5`, measured on 2026-12-10. Workflow files are in `.github/workflows/`.

## 1. Before you open a pull request

```bash
bash scripts/verify.sh
```

Measured on 2026-12-10 at `1cc83b5`: exit 0 in 93 s with an empty target directory and two build
jobs (Ubuntu 24.04, x86-64, 4 cores, Rust 1.97.0, `cargo-deny` installed, system OpenSSL 3.0.13).
Repeated in a fresh clone with this file's change applied and the dependencies already compiled:
exit 0 in 57 s.
The script stops at the first failing step. It runs, in order: `git diff --check`, `cargo fmt`,
`cargo check`, Clippy with warnings denied, `cargo test`, rustdoc with warnings denied, two CLI smoke
runs, `scripts/check-docs.sh`, `scripts/check-vector-provenance.sh`, the collision reference check,
and `cargo deny`.

What CI runs that the script does not:

| CI step | Run it locally with |
|---|---|
| Tests marked `#[ignore]` (need OpenSSL 3.5.x or 4.0/4.1) | Build OpenSSL with `scripts/ci-build-openssl.sh` (`docs/development/GETTING_STARTED.md`), then `OPENSSL_DIR=<prefix> bash scripts/ci-provider-openssl.sh` |
| `scripts/check-no-research.sh` (job `Verify`) | `bash scripts/check-no-research.sh` |
| Reference model format, Clippy, tests, rustdoc (job `Reference model`) | The four `cargo ... --manifest-path reference-models/nokitty-refmodel/Cargo.toml` commands in `ci.yml` |
| Fuzzing, Miri, sanitizers, Kani, public API, coverage (`Assurance`) | The scripts named in `assurance.yml`; they need the pinned nightly |

## 2. What CI costs: measured job durations

Source: `GET repos/Darth-Necro/NoKitty/actions/runs/<id>/jobs`, read on 2026-12-10. Durations are
`completed_at - started_at` for each job, with warm caches. One run per workflow is one sample, not
an average.

| Workflow (run) | Trigger | Job | Duration |
|---|---|---|---|
| CI (48642823159, push to `main`, `1cc83b5`) | every pull request; push to `main` | Verify (ubuntu-24.04) | 0 m 57 s |
| | | Native providers (OpenSSL 3.5.10) | 0 m 32 s |
| | | Native providers (OpenSSL 4.1.1) | 0 m 34 s |
| | | Native provider (Linux arm64, non-blocking) | 2 m 41 s |
| | | Native provider (macOS arm64, non-blocking) | 2 m 27 s |
| | | Research liboqs (non-blocking) | 0 m 19 s |
| | | Reference model | 0 m 18 s |
| Supply chain (48642823168, push to `main`) | every pull request; push to `main`; weekly | Dependency policy (cargo-deny) | 0 m 24 s |
| | | CycloneDX SBOM | 0 m 30 s |
| | | Reproducible CLI build | 0 m 19 s |
| CodeQL (48642823277, push to `main`) | pull requests that touch Rust or workflows; push to `main`; weekly | CodeQL (rust) | 4 m 39 s |
| | | CodeQL (actions) | 0 m 43 s |
| Scorecard (48642823194, push to `main`) | pull requests that touch workflows, fuzzing or `SECURITY.md`; push to `main`; weekly | Scorecard analysis | 0 m 13 s, **failed** (section 5) |
| Assurance (48637641546, pull request #16) | pull requests that touch Rust code, `Cargo.lock`, `api/` or the assurance scripts; weekly | Miri (nokitty-core) | 31 m 03 s |
| | | Kani bounded proofs | 6 m 25 s |
| | | Fuzz, six targets | 1 m 41 s to 2 m 04 s each |
| | | Coverage | 1 m 42 s |
| | | AddressSanitizer | 1 m 16 s |
| | | ThreadSanitizer | 1 m 16 s |
| | | Fuzz corpus coverage | 0 m 52 s |
| | | Public API snapshot | 0 m 30 s |
| | | Mutation testing | skipped on pull requests |
| ClusterFuzzLite PR fuzzing (48645031667, pull request #17) | pull requests that touch `nokitty-core`, the reference model or `fuzz/` | ClusterFuzzLite (code change) | 6 m 28 s |

Totals from those samples:

| Change | Workflows that run | Sum of job time | Time to the last result |
|---|---|---|---|
| Documentation only | CI, Supply chain | about 9 min | about 3 min (arm64 or macOS job) |
| Workflow file other than `assurance.yml` or `cflite_pr.yml` | CI, Supply chain, CodeQL, Scorecard | about 15 min | about 5 min (CodeQL rust) |
| Rust code in `crates/` | all six | about 75 min | about 31 min (Miri) |

Findings:

- The cheap checks are not late. Formatting is the first check in `Verify`, and `Verify` finishes
  in under a minute. No job was reordered.
- Miri is the long pole: 31 of the roughly 54 job-minutes of `Assurance`, against a 60-minute limit.
  It runs every `nokitty-core` test. It was left as it is, because shortening it means removing
  tests from Miri, which weakens a control.
- The native provider jobs (OpenSSL 3.5.10 and 4.1.1, x86-64) take about half a minute each with a
  cached OpenSSL prefix and stay on every pull request.
- Path filters and the `pull_request`-only trigger already keep documentation changes away from
  `Assurance`, CodeQL and fuzzing.

No timing after this change exists: the workflow steps changed here (section 6) have not run on
GitHub. The first CI run on the pull request that adds this file is the "after" measurement for
`Supply chain`; `Release` has never run at all.

## 3. Dependency updates

| What | Where it is pinned | Updated by | Checks an update must pass |
|---|---|---|---|
| Workspace crates | `Cargo.toml`, `Cargo.lock`; `openssl`, `openssl-sys`, `zeroize` pinned exactly | Dependabot, `cargo` group | `Verify`, both `Native providers` jobs, `Dependency policy (cargo-deny)`, `Assurance` (it triggers on `Cargo.lock`) |
| Standalone crates with their own lockfile: `crates/nokitty-oqs`, `fuzz`, `research/provider-probes`, `verification/nokitty-bench`, `verification/nokitty-kani` | Each directory's `Cargo.toml` and `Cargo.lock` | Dependabot, same `cargo` group (added 2026-12-10; they had no update source before) | `Assurance` for `fuzz/`, `crates/` and `verification/`; `Research liboqs` for `nokitty-oqs`. `cargo deny` reads only the workspace lockfile, so these five lockfiles have **no** advisory or license check. |
| GitHub Actions | Full commit SHA with the tag in a comment, in every workflow | Dependabot, `actions` group | All workflows whose files change; `CodeQL (actions)`; `Scorecard` |
| OpenSSL 3.5.10 and 4.1.1 (version and tarball SHA-256) | `ci.yml` (matrix and three other jobs), `assurance.yml` and `release.yml` (`OPENSSL_VERSION`, `OPENSSL_SHA256`); release-key fingerprint in `scripts/ci-build-openssl.sh`; examples in `docs/development/GETTING_STARTED.md` | **Manual.** Agent 01 (foundation and CI, `docs/process/AGENT_COORDINATION.md`) prepares the pull request; the owner authorizes any release that follows | Procedure below |
| liboqs 0.16.0 (tag and commit) | `scripts/ci-build-liboqs.sh`; cache keys and paths in `ci.yml` job `research-oqs` | **Manual.** Agent 01; research only, never in a release build | `Research liboqs cross-provider` |
| Rust toolchain 1.97.0 | `rust-toolchain.toml`, `rust-version` in `Cargo.toml` | Manual, by ADR (`ADR-0002`) | Everything |
| Nightly `nightly-2026-12-05` and the `cargo install` tool versions (cargo-fuzz, cargo-llvm-cov, cargo-public-api, cargo-mutants, kani-verifier, cargo-deny, cargo-cyclonedx, cosign) | `env` blocks in `assurance.yml`, `supply-chain.yml`, `release.yml` | Manual. Agent 01 | The job that uses the tool |
| ClusterFuzzLite base image | Digest in `.clusterfuzzlite/Dockerfile` | Manual. Agent 01. Dependabot cannot update an image pinned by digest without a tag | `ClusterFuzzLite PR fuzzing` |

### 3.1 Dependabot settings and their cost

`.github/dependabot.yml`: monthly, one group per ecosystem, at most one open pull request per
ecosystem. That is at most two update pull requests a month. A `cargo` pull request and an `actions`
pull request each run the full pipeline once, about 75 job-minutes by section 2. The settings before
2026-12-10 were weekly, ungrouped, with up to five open pull requests per ecosystem.

Pull request titles start with `deps(cargo)` or `deps(actions)`, so the affected component is in
the title. Dependabot pull requests are reviewed like any other change and are not auto-merged
(`AGENT_COORDINATION.md`). The pull request template's "Dependency changes" section still applies:
version, license, reason and the `cargo deny` result.

Dependabot security updates are a separate repository setting. Whether it is enabled could not be
read (`GET .../automated-security-fixes` is refused for the agent token). Independently of that
setting, `Dependency policy (cargo-deny)` runs weekly and on every pull request and fails on a new
advisory against the workspace lockfile.

### 3.2 Updating an OpenSSL pin (manual)

Trigger: a new patch release in an accepted line (3.5.x, 4.0.x or 4.1.x), or an OpenSSL advisory.
`SUPPLY_CHAIN.md` section 6 says where native advisories are tracked.

1. Download the release tarball and its `.sha256` and `.asc` from the OpenSSL release page. Run
   `VERIFY_ONLY=1 bash scripts/ci-build-openssl.sh <version> <sha256> /tmp/unused`; it must print
   `verified: SHA-256 and OpenPGP signature`.
2. Replace the version and SHA-256 everywhere the old pair appears:
   `grep -rn '<old version>\|<old sha256>' .github scripts docs/development/GETTING_STARTED.md`.
   The pair is repeated in step names and cache keys, so the count of replaced lines matters; there
   must be no remaining match outside historical records.
3. Build it and run `OPENSSL_DIR=<prefix> bash scripts/ci-provider-openssl.sh` and
   `OPENSSL_DIR=<prefix> bash scripts/verify-install.sh`.
4. Open one pull request titled `deps(openssl): <old> to <new>`. It changes `ci.yml` and
   `assurance.yml`, so the native provider jobs, ASan, TSan and coverage all run against the new
   version.
5. A new minor line (for example 3.6 or 4.2) is not a pin update. The accepted version ranges are in
   `crates/nokitty-core/src/policy.rs` and belong to Agent 03; it needs an ADR.

### 3.3 Updating the liboqs pin (manual)

Change `tag` and `sha` in `scripts/ci-build-liboqs.sh` and the version in the cache key, path and
step names of the `research-oqs` job. The job is non-blocking, so read its result; a red result does
not fail the pull request.

## 4. CI privileges (reviewed 2026-12-10)

| Control | State | Evidence |
|---|---|---|
| Token permissions | Every workflow sets a read-only default (`contents: read` or `read-all`). Write scopes are granted per job only: `security-events: write` (CodeQL `analyze`, Scorecard `analysis`), `id-token: write` (Scorecard `analysis`, Release `sign`), `attestations: write` (Release `sign`), `contents: write` (Release `draft-release`). | `grep -n -A4 'permissions:' .github/workflows/*.yml` |
| Action pins | All 13 distinct `uses:` references are full 40-character commit SHAs with the tag in a comment. Each SHA equals the commit that the upstream tag points to (table below). | `git ls-remote` on 2026-12-10 |
| Untrusted pull-request input | No `pull_request_target` or `workflow_run` trigger. No `github.event.*` text (title, body, branch name) is expanded inside a `run:` script; the `${{ }}` expansions in scripts are static matrix values, `env` constants and `runner.temp`. The release tag reaches the shell through an environment variable. | `grep -n 'pull_request_target\|workflow_run\|github.event\|head_ref' .github/workflows/*.yml` returns only the ClusterFuzzLite concurrency group (pull request number) and four event-name comparisons |
| Secrets | Only the automatic `GITHUB_TOKEN`. No repository secret is referenced. Every checkout sets `persist-credentials: false`. | `grep -n 'secrets\.' .github/workflows/*.yml` returns four `secrets.GITHUB_TOKEN` lines, all in the ClusterFuzzLite workflows |
| Write and publish jobs | `sign` and `draft-release` run only from `release.yml` (a pushed `v*` tag or a manual dispatch); the release is created as a draft. Nothing publishes on a pull request. Scorecard publishes only when the event is not a pull request. | `release.yml`, `scorecard.yml` |
| Validation | `actionlint` 1.7.12 on all eight workflow files: exit 0, no findings. Its shellcheck integration was off (`-shellcheck=`), because shellcheck is not installed here. | 2026-12-10 |

Left as they are, on purpose:

- `cflite_pr.yml` and `cflite_batch.yml` use `permissions: read-all`, as ClusterFuzzLite documents.
  It grants no write scope. Narrowing it to `contents: read` and `actions: read` is possible but
  cannot be checked for the batch workflow until it can run (section 5).
- The Scorecard job holds `id-token: write` on pull requests from branches of this repository,
  although it publishes nothing there. Pull requests from forks get a read-only token whatever the
  file says.

Action pins, each compared with `git ls-remote https://github.com/<owner>/<repo> refs/tags/<tag>
refs/tags/<tag>^{}` (the peeled commit for annotated tags) on 2026-12-10:

| Action | Tag | Pinned SHA | Upstream tag commit | Result |
|---|---|---|---|---|
| `actions/checkout` | v7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` | same | match |
| `actions/cache` | v6.1.0 | `55cc8345863c7cc4c66a329aec7e433d2d1c52a9` | same | match |
| `actions/upload-artifact` | v6.0.0 | `b7c566a772e6b6bfb58ed0dc250532a479d7789f` | same | match |
| `actions/download-artifact` | v8.0.2 | `9000827ccba6bdab643e8b6fd33ac0654aef8333` | same | match |
| `actions/attest-build-provenance` | v4.2.2 | `4d101475d8b20a2381f78447822ac1eab6504dd8` | same | match |
| `Swatinem/rust-cache` | v2.9.3 | `d1527c8f67ef9af357290475d4af4b0fab8f12e0` | same (annotated tag, peeled) | match |
| `github/codeql-action` (`init`, `analyze`, `upload-sarif`) | v4.39.5 | `915412ff23e8b7659517e607487dbeae018f2934` | same (annotated tag, peeled) | match |
| `google/clusterfuzzlite` (`build_fuzzers`, `run_fuzzers`) | v1 | `884713a6c30a92e5e8544c39945cd7cb630abcd1` | same (annotated tag, peeled) | match; `v1` is a moving tag, so this shows where it pointed on 2026-12-10 |
| `ossf/scorecard-action` | v2.6.0 | `23f22cd43608bae7a1f1fa2603d7314dee9538a5` | same (annotated tag, peeled) | match |
| `sigstore/cosign-installer` | v4.1.4 | `881c63bd87e38389154debd8331404ce7ca8a3ab` | same | match |

## 5. The default branch and what depends on it

`main` is the canonical branch. The GitHub default branch is still `claude/dreamy-cerf-22mhbs` at
`b0d4884` (`PROJECT_STATUS.md`, B-1). Nothing under `.github/` or in `CONTRIBUTING.md` on `main`
names that branch; every `push` trigger names `main`. The mismatch is in the repository setting, and
these GitHub features follow the setting, not the files on `main`:

| Feature | What happens today | Evidence (2026-12-10) |
|---|---|---|
| Dependabot | Reads `.github/dependabot.yml` from the default branch (the old weekly, ungrouped file) and opens pull requests against it. | Pull request #1 has base `claude/dreamy-cerf-22mhbs` and no labels |
| Scheduled runs | Run the workflow files of the default branch. That branch has only `ci.yml`, `crypto-provider.yml` and `supply-chain.yml`, so the weekly `Assurance` (mutation testing), `CodeQL`, `Scorecard` and ClusterFuzzLite batch runs have never happened. | The only `schedule` run in the Actions history is `Supply chain` 47765593921 on `b0d4884` |
| `workflow_dispatch` and workflow registration | A workflow with only `schedule` and `workflow_dispatch` triggers is not registered until it is on the default branch. `ClusterFuzzLite batch fuzzing` and `Release` are not in the workflow list; `Release` cannot be dispatched. | `GET .../actions/workflows` lists Assurance, ClusterFuzzLite PR fuzzing, CI, CodeQL, Crypto provider, Math assurance, Scorecard, Supply chain and Dependabot Updates; neither of those two |
| ClusterFuzzLite PR fuzzing | Runs, but has no stored corpus to start from, because the batch workflow that stores it has never run. | Follows from the row above |
| Scorecard on push to `main` | Fails: scorecard-action accepts non-pull-request runs only on the default branch. | Run 48642823194, conclusion `failure` |
| New pull requests and `git clone` | Preselect or check out the old branch. | `git clone` on 2026-12-10 checked out `claude/dreamy-cerf-22mhbs` at `b0d4884` |

Order of operations:

1. Merge the open documentation and maintenance pull requests into `main` (base `main`, as now).
   Nothing in them needs the switch first.
2. **Owner:** switch the default branch to `main` (B-1). No file change is needed before or after:
   `dependabot.yml` sets no `target-branch`, so Dependabot follows the switch. Setting
   `target-branch: main` beforehand would do nothing, because the file is read from the default
   branch only; afterwards it would be redundant, and an entry with `target-branch` is not applied
   to Dependabot security updates.
3. Close Dependabot pull request #1 (it is against the old branch). Dependabot opens grouped pull
   requests against `main` at its next monthly run; the `actions/upload-artifact` update it
   proposed will be part of the `actions` group.
4. Check the first scheduled runs on `main`: `Scorecard` no longer fails with "Only the default
   branch is supported"; `ClusterFuzzLite batch fuzzing` and `Release` appear in the workflow list.
   The batch run is the largest scheduled cost: its limit is 240 minutes and it fuzzes for 10800
   seconds once a week. That run has never been measured.
5. Dispatch `Release` once with `dry_run` true. It has never run; section 6 lists a step in it that
   is new.

`PROJECT_STATUS.md` keeps the owner-action list for B-1; this section is the CI detail behind it.

## 6. Changes made with this record (2026-12-10)

| File | Change | Verified by |
|---|---|---|
| `.github/dependabot.yml` | Monthly, grouped, one open pull request per ecosystem; five standalone lockfile directories added; non-existent labels removed; title prefix added | YAML parse. Dependabot itself validates the file only once it is on the default branch: **not verified against GitHub.** |
| `.github/workflows/supply-chain.yml`, job `sbom` | The step moved every member's SBOM to one file name, so the uploaded artifact held one crate's SBOM. Each member now keeps its own file and the step fails if the count differs from the number of workspace members. | The step's script run locally at `1cc83b5` with cargo-cyclonedx 0.5.10: seven files for seven members, exit 0. The old script run the same way left one file (`nokitty-openssl`). |
| `.github/workflows/release.yml`, job `build` | Writes `BUILD-INFO.txt` into the archive ([PROVENANCE.md](PROVENANCE.md)) | actionlint; the shell block run locally. **Never run on GitHub**, like the rest of `release.yml`. |
| `.github/ISSUE_TEMPLATE/`, `.github/pull_request_template.md`, `CONTRIBUTING.md` | Environment fields, redaction checklist, security contact link, base branch `main` | `scripts/check-docs.sh` |
