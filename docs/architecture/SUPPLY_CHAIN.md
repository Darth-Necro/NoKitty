# Supply-Chain Security Architecture

| Field | Value |
|---|---|
| Author | Agent 03 (architecture). Implementation and CI are Agent 01's (ADR-0003, ADR-0004). |
| Status | PROPOSED (pending owner acceptance) |
| Date | 2026-12-04 |
| Covers | PROMPT CODE 003 §52 |
| Threats | ADV-8; T-20, T-22, T-26 (`THREAT_MODEL.md`) |

## 1. Components and their trust

| Component | Origin | Integrity mechanism | Owner |
|---|---|---|---|
| NoKitty source | This repository | Git history (SHA-256 object format), reviewed PRs, protected `main` (owner setting) | Owner |
| Rust toolchain | rustup, pinned in `rust-toolchain.toml` (1.97.0) | rustup channel signatures | Agent 01 |
| Crates | crates.io only (`deny.toml` `[sources]`) | `Cargo.lock` checksums; exact pins for cryptographic crates; `cargo deny` | Agent 01 |
| OpenSSL | openssl.org release tarball | SHA-256 pinned in the build script; PGP signature verified against the OpenSSL release keys | Agent 01 (H-3) |
| liboqs | GitHub release tag | Commit id pinned (`5a1a854b…` for 0.16.0) | Agent 01 (H-4), research only |
| Test vectors | ACVP-Server, RFCs | Provenance manifests with SHA-256 (`VERIFICATION_STRATEGY.md` §4) | Agent 02 |
| CI | GitHub Actions | Actions pinned by full commit id (ADR-0003) | Agent 01 |

## 2. Rust dependencies

1. **Cryptographic and FFI crates are pinned exactly** (`=x.y.z`): `openssl`, `openssl-sys`, `zeroize`.
   Updates are deliberate PRs that re-run Levels 3–5.
2. **Bans** (proposal for `deny.toml`, Agent 01 to implement, H-11):

   | Crate | Ban scope | Reason |
   |---|---|---|
   | `oqs`, `oqs-sys` | Entirely | They bundle liboqs 0.13.0; NoKitty's research provider uses its own FFI against a pinned liboqs |
   | `openssl-src` | Release builds | Its vendored 3.5 lags upstream security releases; releases build against the pinned, verified tarball |
   | `ring`, `aws-lc-rs`, RustCrypto `ml-kem`/`ml-dsa` | Product crates | A second, unreviewed cryptographic implementation in the operational graph would violate the single-provider model. Research use only. |

3. **No `serde`, `log` or `tracing` in `nokitty-core`** (`CRATE_ARCHITECTURE.md` §2). This prevents
   accidental serialization or logging of secrets.
4. **Licenses** follow `deny.toml`'s allow-list. OpenSSL (Apache-2.0) and liboqs (MIT plus
   subcomponents) are native libraries and need entries in `THIRD_PARTY_LICENSES.md` (S17).

## 3. OpenSSL build (H-3)

| Requirement | Detail |
|---|---|
| Version | Latest patch release of an accepted line at release time (3.5.x LTS or 4.1.x). Agent 02's builds of 3.5.10 and 4.1.1 both passed all 187 probes. |
| Source verification | One of two accepted methods. Either failure aborts the build. (a) **Tarball:** SHA-256 compared with the value committed in the build script, **and** the detached PGP signature verified against the published release keys. (b) **Git:** clone of the release tag, commit id compared with the committed pin (Agent 02's current method), **and** `git verify-tag` against the release keys. Method (a) is preferred for releases because the tarball is the artifact upstream signs for distribution. |
| Configuration | `./Configure --prefix=… --libdir=lib shared` (add `enable-fips` only if the owner chooses a FIPS profile; NoKitty makes no FIPS claim). No `enable-weak-ssl-ciphers`; no legacy provider loaded. |
| Linking | Dynamic by default. If static linking is chosen, never together with a static liboqs (F7). |
| Runtime check | `nokitty-openssl` verifies the runtime version against its allowlist (`STATE_MODELS.md` §1), which detects a different `libcrypto` loaded through the library path. |
| Caching | CI caches the build keyed on the tarball SHA-256 and the configuration string. |

Agent 02's `research/provider-probes/tools/build_providers.sh` is the starting point. It clones the
release tags and aborts if the commit id differs from the pin (OpenSSL `e6d19b7e…`, liboqs `5a1a854b…`).
Agent 02 verified it end to end (handoff §B). It does not verify tag or tarball signatures. That is the
H-3 gap. Git commit ids in these upstream repositories are SHA-1 (collision-detection hardened in Git).
A signature check adds publisher authentication, which the pin alone does not give: the pin was itself
taken from the network.

## 4. Reproducibility

- Toolchain pinned; `--locked` on every cargo invocation (`CLAUDE.md`).
- `SOURCE_DATE_EPOCH` set for release builds.
- Release builds record: toolchain version, `Cargo.lock` hash, OpenSSL tarball SHA-256, configure line,
  and the SHA-256 of the produced binaries.
- `scripts/check-reproducible.sh` builds `-p nokitty-cli --release --locked` twice, each in an empty
  target directory, with `SOURCE_DATE_EPOCH` set to the commit time and
  `--remap-path-prefix` for the checkout and Cargo home. The second build runs from a copy of the
  checkout at a different absolute path. The check passes only if the two `nokitty` binaries have the
  same SHA-256. It runs in the `reproducible` job of `supply-chain.yml`. On 2026-12-09 both local
  builds were identical (`ACCEPTANCE.md` C20). Scope: one machine and toolchain, run twice; that is not
  an independent rebuild on other hardware or by another party. The binary links `libcrypto`
  dynamically, so the OpenSSL library is not part of what is compared.
- Duplicate crate versions are denied (`deny.toml`, `[bans] multiple-versions = "deny"`).

## 5. Release artifacts and signing

| Item | v0.1 requirement | Later |
|---|---|---|
| Source release | Git tag on a reviewed commit | Signed tags |
| Checksums | `SHA256SUMS` for every artifact | — |
| Signature over checksums | **Owner decision (2026-12-04): (a) Sigstore keyless signing in CI.** Not yet implemented; no release is authorized. Options considered: (a) Sigstore keyless; (b) offline maintainer key; (c) both; (d) none for v0.1 | ML-DSA release signatures once verification tooling is common |
| SBOM | Agent 01's CycloneDX SBOM | CBOM (`DISCOVERY_AND_INVENTORY.md`) |
| Provenance | Build-environment record (§4) | SLSA provenance attestation |

Release-signing keys are never generated or stored in a development or CI environment that the owner
does not control (PROMPT CODE 003 constraint). The release key is distinct from every other NoKitty key role
(`KEY_LIFECYCLE.md` §2). The recommended option is (a) for v0.1, since it needs no long-lived secret,
and (c) once a maintainer key ceremony exists.

## 6. Vulnerability intake

- **NoKitty:** `SECURITY.md` (Agent 01).
- **Dependencies:** `cargo deny check advisories` in CI. Native advisories (OpenSSL, liboqs) are
  tracked manually in `STANDARDS_REGISTER.md` §8 until the intelligence feed exists.
- **A patch release of OpenSSL in an accepted line** triggers a NoKitty patch release when the advisory
  affects any function NoKitty calls.
