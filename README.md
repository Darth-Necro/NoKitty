# NoKitty

**Not your keys. Not your data. Not your pot pie.**

There is a chicken pot pie on the counter.

There is a cat.

The cat wants the pot pie. The cat is not authorized to have the pot pie. The cat has never once
respected an access control, and lately it has been borrowing better computers.

NoKitty is an open-source cryptographic engineering and research project from Grey Hat Cartel LLC.
It asks a practical question: when the cat gets smarter, how do you swap out the lock without
rebuilding the kitchen?

> **Current status: the kitchen is built and the first locks are on the door.**
> The foundation (M0) is done, and an experimental v0.1 candidate is on `main`: an OpenSSL-backed
> provider, a policy-enforcing core and facade, and a CLI that performs real ML-KEM, ML-DSA, hashing
> and AES-256-GCM operations. It has had **no independent review**, is not audited, is not FIPS
> validated, and the architecture decisions behind it (ADR-0101..0111) are still proposals. Please do
> not entrust your actual pot pie to it. Details in
> [Things the Kitty can still do](#things-the-kitty-can-still-do).

## The Kitty is getting smarter

Cryptographic algorithms age. Mathematical assumptions get challenged. Computers improve. Standards
get revised. None of that means today's encryption has collapsed. It means that a system with one
hard-coded defense, one provider, and no inventory of where cryptography is used is expensive to
fix on the day something changes.

NoKitty investigates the unglamorous part of that problem, which is replacement:

- **Post-quantum cryptography.** NIST has standardized ML-KEM (FIPS 203) and ML-DSA (FIPS 204)
  as quantum-resistant mechanisms. NoKitty intends to use those standardized algorithms, not
  invent new ones.
- **Cryptographic agility.** Swap algorithms, providers, and keys without rewriting the system
  around them.
- **Policy.** A written, enforceable answer to "which algorithms are allowed here, and who says so?"
- **Migration and recovery.** Moving off a weakened mechanism is hard. Recovering trust after one
  falls is harder. Both are in scope as research.

The pot pie is your data. The Kitty is any adversary, including the ones who have not been born
yet. The Guardian is NoKitty. The Kitchen is wherever it runs. The Recipe is the set of approved
standards and configurations. The Backup Oven is independently authorized recovery. The metaphors
explain; the algorithms keep their real names.

## What works today

| Capability | Status |
|---|---|
| Rust workspace, pinned toolchain | Works. `Cargo.toml`, `rust-toolchain.toml` |
| `nokitty` CLI: `providers`, `policy show`, `registry`, `hash`, `sign keygen/create/verify`, `kem keygen/encapsulate/decapsulate` | Works against OpenSSL 3.5.x or 4.0/4.1 at runtime. `crates/nokitty-cli`. KEM commands are primitive-level, not file encryption. |
| ML-KEM-768/1024, ML-DSA-65/87, SHA-2, SHA-3, HKDF, AES-256-GCM through OpenSSL | Implemented in `crates/nokitty-openssl`, reached only through the policy-enforcing `nokitty` facade. Experimental, unreviewed. |
| Policy enforcement, strict DER/SPKI/seed-only PKCS#8/PEM key handling | Implemented in `crates/nokitty-core` and `crates/nokitty`. Experimental, unreviewed. |
| `nokitty assess cert\|pubkey\|keyfile`: local, read-only health check of files you name (expiry, deprecated algorithms, RSA/EC sizes, key-file permissions, post-quantum classification) | Implemented and locally verified; experimental, unreviewed, no CI evidence yet. It verifies no signatures and builds no chains. `crates/nokitty-assess`, [docs](docs/development/ASSESSMENT.md) |
| Native tests in CI on OpenSSL 4.1.1 and 3.5.10 | Works. Known-answer, negative, `openssl` CLI interop and installed-binary checks run in the native jobs. |
| Format, Clippy, tests, docs in CI | Works. See [ACCEPTANCE.md](ACCEPTANCE.md) |
| Dependency policy: advisories, licenses, sources | Works. `deny.toml` |
| CycloneDX SBOM generation | Works. `.github/workflows/supply-chain.yml` |

Not done yet: the full ACVP vector sets and any independent review. The liboqs research provider (`crates/nokitty-oqs`) is isolated behind the
non-default `research-oqs` feature and is never part of the default build. If it is not in the table,
it is not implemented.

## Future pie defenses

Everything below is planned, unfinished, or in an open pull request.

- **Architecture, threat model and security invariants** for v0.1 are under review in
  [PR #6](https://github.com/Darth-Necro/NoKitty/pull/6). Until the owner accepts ADR-0101..0111
  there, the contract the provider implements is a proposal.
- **Policy enforcement, algorithm agility, key lifecycle, signatures, discovery and inventory
  (CBOM), migration, trust recovery.** Scope is in
  [docs/architecture/SUBSYSTEMS.md](docs/architecture/SUBSYSTEMS.md); order is in
  [ROADMAP.md](ROADMAP.md).

## The shape of the plan

This is the intended design, not a description of running code.

```
  YOUR DATA  ->  THE POT PIE
                     |
                  NOKITTY
                     |-- cryptographic protection (standardized algorithms)
                     |-- algorithm authorization (policy)
                     |-- provider abstraction (OpenSSL; liboqs for research)
                     |-- migration when a mechanism weakens
                     '-- independently authorized recovery
                     |
                     v
              ACCESS DENIED, KITTY
```

## Enter the kitchen

You need a Rust toolchain. `rustup` installs the version pinned in `rust-toolchain.toml` for you.
No account, API key, or paid service is involved, and there is no telemetry.

```bash
git clone https://github.com/Darth-Necro/NoKitty.git
cd NoKitty
cargo build --workspace --locked
cargo run --locked -p nokitty-cli -- --help
cargo run --locked -p nokitty-cli -- --version
```

The cryptographic commands need OpenSSL 3.5.x or 4.0/4.1 at runtime; the system OpenSSL on many distributions
is older and is refused. `scripts/ci-build-openssl.sh` builds a pinned release into a prefix you choose. Then:

```bash
export OPENSSL_DIR=<prefix> LD_LIBRARY_PATH=<prefix>/lib
cargo run --locked -p nokitty-cli -- providers
bash scripts/verify-install.sh        # installs the CLI and runs real sign, verify and KEM workflows
```

Fuller setup: [docs/development/GETTING_STARTED.md](docs/development/GETTING_STARTED.md).

## Inspecting the kitchen

```bash
cargo test --workspace --locked   # unit and integration tests
bash scripts/verify.sh            # the local verification sequence (fmt, clippy, tests, docs, deny)
```

What is and is not tested: [docs/development/TESTING.md](docs/development/TESTING.md).

## Things the Kitty can still do

- Walk across anything NoKitty does not yet protect, which is currently everything.
- Exploit the fact that no part of NoKitty has been independently reviewed.
- Take advantage of any cryptographic claim you assume rather than verify. This README makes
  none. Read [SECURITY.md](SECURITY.md) and
  [docs/security/SECURITY_LIMITATIONS.md](docs/security/SECURITY_LIMITATIONS.md) before relying
  on anything here.

[KITTY-001](docs/community/KITTY-001.md) is a fictional threat dossier about the cat. It is humor
and not a security disclosure.

## More guardians welcome

Read [CONTRIBUTING.md](CONTRIBUTING.md) and [GOVERNANCE.md](GOVERNANCE.md). The short version: one
logical change per pull request, run `bash scripts/verify.sh` first, and do not implement
cryptographic algorithms or formats without an approved specification.

## The Kitty found a way in

Report vulnerabilities privately, following [SECURITY.md](SECURITY.md). Please do not open a public
issue for one.

## The pie is open source

Original NoKitty code and documentation are under the Apache License 2.0
([LICENSE](LICENSE), [NOTICE](NOTICE)). Third-party material and pending legal reviews:
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md), [docs/legal/LICENSING.md](docs/legal/LICENSING.md).
The name and characters are original to this project, are not affiliated with or endorsed by any
third party's work, and are not licensed under Apache 2.0; see
[branding/BRAND_GUIDELINES.md](branding/BRAND_GUIDELINES.md).

There are no subscriptions, advertisements, accounts, or cloud services, and there are not going to
be. If nobody uses this, that is fine. Cryptography is interesting and building it in the open is fun.

*Serious cryptography. Questionable threat actor.*

**Project documents:** [REQUIREMENTS.md](REQUIREMENTS.md) · [ACCEPTANCE.md](ACCEPTANCE.md) ·
[PROJECT_STATUS.md](PROJECT_STATUS.md) · [ROADMAP.md](ROADMAP.md) · [AGENTS.md](AGENTS.md) ·
[CHANGELOG.md](CHANGELOG.md)
