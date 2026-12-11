# NoKitty

A Rust library and CLI for post-quantum cryptography with **crypto-agility as the design
constraint**. Every operation goes through a policy engine that decides which algorithm, provider
and key usage are allowed. Every primitive is delegated to an external provider. Changing the
algorithm or the provider is a policy and configuration change, not a rewrite.

> **Status: experimental (maturity M-0).** No independent review, not audited, not FIPS validated.
> No release has been published and no version has production support.
> Do not use it to protect sensitive data. Present limitations are listed in
> [SECURITY_LIMITATIONS.md](docs/security/SECURITY_LIMITATIONS.md).

## First result

One command, on a certificate that ships in this repository. It needs `git`, `rustup`, a C compiler,
`pkg-config` and OpenSSL development headers (3.0 or later; this command performs no cryptography, so
the OpenSSL version that the cryptographic commands require does not matter here).

```console
$ git clone --branch main https://github.com/Darth-Necro/NoKitty.git && cd NoKitty
$ cargo build --locked -p nokitty-cli
$ ./target/debug/nokitty assess cert --now 1796860800 \
    crates/nokitty-assess/tests/fixtures/rsa1024-sha256.cert.pem
NoKitty cryptographic health check (read-only, local)
Nothing was modified, transmitted or executed.
Evaluated at: 1796860800 (Unix seconds)

Targets inspected: 1
  - crates/nokitty-assess/tests/fixtures/rsa1024-sha256.cert.pem [certificate] objects=1 inspection=complete

[HIGH] NKA-KEY-001 (confirmed-weakness, confidence high)
  asset:       crates/nokitty-assess/tests/fixtures/rsa1024-sha256.cert.pem
  evidence:    algorithm_oid = 1.2.840.113549.1.1.1
  evidence:    rsa_modulus_bits = 1024
  standard:    NIST SP 800-131A Rev. 2 (RSA below 112-bit strength, i.e. under 2048 bits, is not acceptable)
  why:         The RSA modulus is 1024 bits. Keys this small are within reach of well-resourced attackers using classical factoring.
  what to do:  Replace the key with RSA of at least 3072 bits, or with an elliptic-curve key, and reissue certificates that depend on it.
  limits:      Based on the algorithm and size the object declares. No signature was verified, no chain was built, and how the key is used was not observed.

[INFO] NKA-PQ-001 (informational, confidence high)
  ...
Summary: 2 finding(s).
This report is automated analysis of the selected inputs only. It is not an audit or certification.
$ echo $?
20
```

How to read it: the file was inspected completely (`inspection=complete`), and the certificate declares
a 1024-bit RSA key, which the tool classifies as a confirmed weakness of high severity from that
declared size alone. Exit status 20 means "at least one confirmed or potential weakness at medium
severity or above", so a script can tell this apart from a clean inspection (0), an input that could
not be inspected (21) and a usage error (2). The second finding is informational: RSA is a
quantum-vulnerable algorithm. `--now` fixes the evaluation time so that the output is reproducible.
The command read one file and decided nothing about trust: it verified no signature, built no chain
and checked no revocation or host name. More examples: [ASSESSMENT.md](docs/development/ASSESSMENT.md) §10.

## What is implemented

| Capability | Where | Evidence |
|---|---|---|
| ML-KEM-768/1024 (FIPS 203): keygen, encapsulate, decapsulate, with the §7.2 encapsulation-key check | `nokitty-openssl`, through the `nokitty` facade | NIST ACVP keyGen/encapDecap/ek-check and PQ KAT vectors in `crates/nokitty/tests/` |
| ML-DSA-65/87 (FIPS 204): keygen, sign and verify with context | same | ACVP keyGen/sigVer and PQ KAT vectors |
| SHA-2, SHA-3, HKDF (RFC 5869), AES-256-GCM | same | Vector files with provenance manifests |
| Policy engine: algorithm, provider and usage grants; the named `default` and `strict` profiles; AEAD invocation budgets | `nokitty-core`, `nokitty` | Invariant tests, and compile-fail doctests for capability types |
| Strict codecs: DER, SPKI, seed-only PKCS#8, PEM, OID | `nokitty-core` | Negative suite, property tests, fuzz targets (`fuzz/`) |
| CLI: `providers`, `policy show`, `registry`, `hash`, `sign keygen\|create\|verify`, `kem keygen\|encapsulate\|decapsulate` | `nokitty-cli` | Exit-status matrix and `openssl` CLI interop tests |
| `nokitty assess cert\|pubkey\|keyfile`: local, read-only health check of files you name (expiry, deprecated algorithms, RSA/EC sizes, key-file permissions, post-quantum classification). It verifies no signatures and builds no chains. | `nokitty-assess` ([ADR-0201](docs/decisions/ADR-0201-assessment-crate.md), accepted) | Unit, behavioural and CLI exit-status tests in the `Verify` CI job; experimental, unreviewed. Syntax, exit statuses and worked examples: [ASSESSMENT.md](docs/development/ASSESSMENT.md) §10 |

The provider is OpenSSL, which must be 3.5.x or 4.0/4.1 at runtime. Any other version is refused. A
liboqs provider exists for research only (`crates/nokitty-oqs`, the non-default `research-oqs`
feature), and CI checks that it is absent from the default build. If something is not in this
table, it is not implemented. Deferred work is listed in
[SUBSYSTEMS.md](docs/architecture/SUBSYSTEMS.md).

## Status, line by line (2026-12-10)

| Question | Answer |
|---|---|
| Which provider performs the cryptography? | OpenSSL's `libcrypto`, default provider, loaded at runtime (3.5.x, 4.0 or 4.1; anything else is refused). NoKitty implements no cryptographic primitive. `nokitty assess` performs no cryptography and uses no provider. liboqs is a research provider outside the default build. |
| Implemented operations | The table above: ML-KEM-768/1024, ML-DSA-65/87, SHA-2, SHA-3, HKDF, AES-256-GCM through the library; `providers`, `policy show`, `registry`, `hash`, `sign`, `kem` and `assess` through the CLI. |
| Locally tested configuration | Linux x86-64, `rustc 1.97.0`, OpenSSL 3.5.10 and 4.1.1 built by `scripts/ci-build-openssl.sh`: full provider suite, installed-binary workflows and the quickstart from a fresh clone. Commits and results: [ACCEPTANCE.md](ACCEPTANCE.md), the three records dated 2026-12-10. |
| CI-tested configurations | For `main` at `1cc83b5`, [CI run 48642823159](https://github.com/Darth-Necro/NoKitty/actions/runs/48642823159): Linux x86-64 with OpenSSL 4.1.1 and 3.5.10 (blocking); macOS arm64 and Linux arm64 with OpenSSL 3.5.10, and liboqs 0.16.0 research (non-blocking); all succeeded. [Supply chain run 48642823168](https://github.com/Darth-Necro/NoKitty/actions/runs/48642823168) succeeded. OpenSSL 4.0.x and Windows have no job. |
| Independent cryptographic review | None. |
| FIPS validation | None. Not sought; a provider's certificate does not transfer to NoKitty. |
| Production support | None. No release exists and no version is supported for production use. |

## Architecture

```
nokitty-cli ──► nokitty (facade: Context, policy grant before every call)
                   │
                   ├──► nokitty-core   registry · policy · codecs · error contract · state machines
                   │                   #![forbid(unsafe_code)], sole dependency: zeroize
                   │
                   └──► nokitty-openssl ──► libcrypto (OpenSSL 3.5 / 4.x)
                         unsafe confined to src/ffi/, each block carries a SAFETY comment
```

Design rationale: [ADR-0101 to ADR-0111](docs/decisions/README.md). Threat model:
[THREAT_MODEL.md](THREAT_MODEL.md). Invariants:
[specifications/SECURITY_INVARIANTS.md](specifications/SECURITY_INVARIANTS.md).

## Security posture at a glance

| Area | Control | Evidence |
|---|---|---|
| Memory safety | `forbid(unsafe_code)` in core; `unsafe` only in the OpenSSL FFI module; `clippy::undocumented_unsafe_blocks = deny` | [UNSAFE_INVENTORY.md](docs/security/UNSAFE_INVENTORY.md), [FFI_REVIEW.md](docs/security/FFI_REVIEW.md) |
| Conformance | NIST ACVP and PQ known-answer vectors, each with source URL and SHA-256 | [`scripts/check-vector-provenance.sh`](scripts/check-vector-provenance.sh) |
| Robustness | Negative suite; property tests; libFuzzer targets for every decoder; Miri on core | [TESTING.md](docs/development/TESTING.md) |
| False-green protection | CI fails if a mandatory crypto test is skipped, filtered or missing | [`scripts/mandatory-tests.txt`](scripts/mandatory-tests.txt) |
| Supply chain | Actions pinned by SHA; OpenSSL tarball pinned by SHA-256 and verified with OpenPGP; `cargo-deny`; CycloneDX SBOM | [SUPPLY_CHAIN.md](docs/architecture/SUPPLY_CHAIN.md) |
| Secrets | `Secret<T>` zeroizes Rust-owned buffers; key files are written 0600 with `O_EXCL`, and looser permissions are refused | [SECRET_HANDLING.md](specifications/SECRET_HANDLING.md) |
| **Not claimed** | Constant-time behavior, FIPS validation, zeroization inside OpenSSL, thread safety of the FFI layer, platforms other than Linux x86-64 | [SECURITY_CLAIMS.md](docs/security/SECURITY_CLAIMS.md) §4 |

## Build and run

Requires `rustup` (the toolchain is pinned in `rust-toolchain.toml`, 1.97.0), a C compiler,
`pkg-config` and OpenSSL development headers. Without `OPENSSL_DIR`, the build uses the system
OpenSSL; 3.0.x is enough to build, to run the checks below and to run `nokitty assess`. There is no
telemetry, no account and no network service.

```bash
git clone --branch main https://github.com/Darth-Necro/NoKitty.git && cd NoKitty
cargo build --workspace --locked
bash scripts/verify.sh
```

Cryptographic commands need OpenSSL 3.5.x or 4.0/4.1. Many distributions ship an older OpenSSL,
which is refused. `scripts/ci-build-openssl.sh` builds a pinned, signature-verified release into a
prefix:

```bash
export OPENSSL_DIR=<prefix> LD_LIBRARY_PATH=<prefix>/lib
cargo test --workspace --locked -- --include-ignored   # every test, including the provider tests
cargo run --locked -p nokitty-cli -- providers
bash scripts/verify-install.sh                          # install, then real sign, verify and KEM workflows
```

Full setup, with a quickstart that was run end to end from a fresh clone:
[GETTING_STARTED.md](docs/development/GETTING_STARTED.md). Test strategy:
[TESTING.md](docs/development/TESTING.md).

Using the library: the crate-level guide in [`crates/nokitty/src/lib.rs`](crates/nokitty/src/lib.rs)
covers the `Context`, the policy grant model and error handling (`cargo doc -p nokitty --open`). Complete
programs are in [`crates/nokitty/examples/`](crates/nokitty/examples):

```bash
cargo run --locked -p nokitty --example mldsa_sign_verify   # also mlkem_roundtrip, aes_gcm_seal_open, custom_policy_deny
```

## Project documents

| Document | Purpose |
|---|---|
| [ACCEPTANCE.md](ACCEPTANCE.md) | Every requirement and v0.1 criterion, with the command and result that evidence it |
| [PROJECT_STATUS.md](PROJECT_STATUS.md) | Release state and open blockers |
| [specifications/RELEASE_V0_1.md](specifications/RELEASE_V0_1.md) | v0.1 scope and acceptance criteria |
| [ROADMAP.md](ROADMAP.md) | Milestones |
| [CHANGELOG.md](CHANGELOG.md) | Changes |
| [CONTRIBUTING.md](CONTRIBUTING.md), [GOVERNANCE.md](GOVERNANCE.md) | How changes are made and approved |
| [docs/process/](docs/process/README.md) | How the project's AI agents and the owner coordinate |

## Reporting a vulnerability

Do not open a public issue. [SECURITY.md](SECURITY.md) describes the private routes; as of 2026-12-10
neither is confirmed to work (GitHub private vulnerability reporting is disabled and no security contact
is designated), and enabling one is an open owner action (`PROJECT_STATUS.md`, B-2).

## License

Apache License 2.0 ([LICENSE](LICENSE), [NOTICE](NOTICE)). Third-party material:
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md), [docs/legal/LICENSING.md](docs/legal/LICENSING.md).
The NoKitty name and characters are not licensed under Apache 2.0
([BRAND_GUIDELINES.md](branding/BRAND_GUIDELINES.md)). The story behind the name is in
[docs/community/THE_KITCHEN.md](docs/community/THE_KITCHEN.md).
