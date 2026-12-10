# Provenance, SBOM and reproducibility record

What exists on `main` at `1cc83b5` (2026-12-10), what each mechanism covers, and what it leaves out.
The design is in [docs/architecture/SUPPLY_CHAIN.md](../architecture/SUPPLY_CHAIN.md); this file
records the implementation. No release, tag or published artifact exists, and `release.yml` has
never run, so every statement about release artifacts describes what the workflow file would do.

## 1. What exists

| Mechanism | Where | Covers | Has it run? |
|---|---|---|---|
| Workspace SBOM (CycloneDX 1.5 JSON, cargo-cyclonedx 0.5.10, all features) | `supply-chain.yml`, job `sbom`; artifact `nokitty-sbom-cyclonedx`, kept 30 days | One file per workspace member: the crates.io and path dependencies of that crate. With all features the CLI's file includes `nokitty-oqs`. | Yes, on every pull request. Until 2026-12-10 the artifact held one member's file only (section 4). |
| Release SBOM | `release.yml`, job `sbom`; `nokitty-cli-sbom.json` | The crate graph of `nokitty-cli` with default features, which is the graph of the released binary | Never |
| Checksums | `release.yml`, job `sign`; `SHA256SUMS` over the archives and the SBOM | Integrity of the files | Never |
| Signatures | `release.yml`, job `sign`; Sigstore keyless, one `.sigstore.json` bundle per file, verified in the same job | That a file was signed by `release.yml` at a given ref of this repository | Never |
| Build provenance | `release.yml`, job `sign`; `actions/attest-build-provenance` | SLSA provenance for the archives and the SBOM: repository, workflow, commit, runner | Never |
| Build-environment record | `release.yml`, job `build`; `BUILD-INFO.txt` inside each archive (added 2026-12-10) | Commit, target, `rustc -V`, SHA-256 of `Cargo.lock`, the OpenSSL version and tarball SHA-256 compiled against, the configure options, linkage, SHA-256 of the binary | Never on GitHub. The shell block was run locally. |
| Reproducibility check | `supply-chain.yml`, job `reproducible`; `scripts/check-reproducible.sh` | Two release builds of the CLI on one runner, from two different paths, give the same SHA-256 | Yes, on every pull request (run 48642823168: success) |
| Dependency policy | `supply-chain.yml`, job `deny`; `deny.toml` | Advisories, licenses, bans and sources for the workspace `Cargo.lock` | Yes, on every pull request and weekly |
| Native source verification | `scripts/ci-build-openssl.sh`, `scripts/ci-build-liboqs.sh` | OpenSSL: pinned tarball SHA-256, upstream `.sha256`, OpenPGP signature against a pinned key fingerprint. liboqs: pinned commit of the release tag. | Yes, whenever the cached prefix is rebuilt |
| Test-vector provenance | `scripts/check-vector-provenance.sh` | Each vector file's SHA-256 against its `.provenance.toml` | Yes, job `Verify` |

## 2. How the native provider is identified

NoKitty does not contain OpenSSL. It links `libcrypto` dynamically and uses whichever library the
loader finds. Its identity therefore exists at three separate points:

| Point | Representation | Limits |
|---|---|---|
| Build time | `OPENSSL_DIR` selects the headers and library. In CI and in `release.yml` that is OpenSSL built from the pinned tarball (3.5.10, SHA-256 `809c7302...ca03`; 4.1.1, `cb6a1080...fc62`). `BUILD-INFO.txt` records the pair for a release archive. | The record names what the binary was compiled against. It says nothing about the library on the user's machine. |
| Run time | `OpenSslProvider::initialize` reads the library's version and refuses anything outside `[3.5.0, 3.6.0)` and `[4.0.0, 4.2.0)`. The accepted version is kept in `ProviderIdentity` (`implementation`, `implementation_version`, `contract_version`, `class`). | A version number, not an identity: a modified or vendor-patched `libcrypto` that reports an accepted version passes. No digest of the loaded library is taken. |
| User-visible | `nokitty providers` prints `provider <id>: OpenSSL <major.minor.patch>, class Operational, bound by policy: ...`, a `build:` line (`runtime <version>; private library context; default provider only`) and the self-tested capabilities. `nokitty policy show` prints the accepted ranges. | This is the only place the run-time version is reported. Neither the SBOM nor the provenance contains it. |

The research provider reports `runtime <liboqs version>` in the same field. It is never in a release
build (`scripts/check-no-research.sh`, and the string check in `release.yml`).

## 3. Omissions

| Omission | Consequence | Would close it |
|---|---|---|
| OpenSSL is not a component of either SBOM. The files list the Rust crate `openssl-sys`, not the native library or its version. | A scanner reading the SBOM does not see the cryptographic library that does all the work. | A hand-written CycloneDX `library` component for OpenSSL, or the CBOM planned under M5 |
| liboqs is likewise absent from the workspace SBOM. | Same, for the research build | Same |
| The Rust toolchain, the C compiler and the runner image are in no SBOM. | Build tools are identified only by `BUILD-INFO.txt` (`rustc -V`) and the provenance attestation (runner) | Not planned |
| The standalone crates (`fuzz`, `crates/nokitty-oqs`, `research/provider-probes`, `verification/nokitty-bench`, `verification/nokitty-kani`) have no SBOM and no `cargo deny` run. | Test and research tooling is outside the dependency policy | A loop over their manifests in the `deny` job |
| The reproducibility check is one machine, twice. | It shows the build does not depend on the checkout path or wall-clock time. It is not an independent rebuild. | A second builder, or comparing the two release runners' outputs for the same target |
| The reproducibility check builds against the runner's system OpenSSL headers, not the pinned 3.5.10 that `release.yml` uses. | The compared binaries are not the release configuration | Passing `OPENSSL_DIR` to the job |
| Reproducibility of the release archive (`tar`, `gzip`) is not checked by any job. | Unknown across two runs of `release.yml`. Local record, 2026-12-10, GNU tar with gzip 1.12: the `Package` step's `tar` command line run twice, two seconds apart, on the same input gave the same SHA-256. | A comparison of two `Release` dry runs |
| The OpenSSL release-key fingerprint was taken from a key server and not cross-checked against openssl.org (`scripts/ci-build-openssl.sh` header). | The signature check proves the tarball matches that key, not that the key is OpenSSL's | An owner check from an unrestricted machine (`PROJECT_STATUS.md`, B-3 is related) |
| No signature, attestation or checksum has ever been produced, so the verification commands in `SECURITY.md` have never been run against a real artifact. | The release path is untested end to end | A `Release` dry run after the default-branch switch |
| Source commits and tags are not signed. | Provenance starts at the GitHub commit id | Owner decision (`SUPPLY_CHAIN.md` section 5, "Later") |

## 4. Corrections made with this record

- **Workspace SBOM artifact.** The `sbom` job moved every member's `nokitty-sbom.json` to the same
  path, so the uploaded artifact contained one crate's SBOM, whichever `find` listed last.
  Reproduced locally at `1cc83b5` with cargo-cyclonedx 0.5.10: seven files were generated and one
  remained, describing `nokitty-openssl` with nine components. The job now keeps one file per member
  (`<crate directory>-sbom.json`) and fails if the number of files differs from the number of
  workspace members. Run locally with the new script: seven files, exit 0.
- **Build-environment record.** `SUPPLY_CHAIN.md` section 4 requires release builds to record the
  toolchain version, the `Cargo.lock` hash, the OpenSSL tarball SHA-256, the configure line and the
  binary's SHA-256. `release.yml` recorded none of them. The `Package` step now writes them to
  `BUILD-INFO.txt` in the archive. No tool was added.
