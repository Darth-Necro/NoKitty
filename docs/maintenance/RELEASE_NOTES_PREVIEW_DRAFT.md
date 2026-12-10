# Release notes, experimental preview (DRAFT)

**Status: draft. Nothing has been released.** There is no tag, no GitHub release and no artifact
(`GET repos/Darth-Necro/NoKitty/tags` and `/releases` returned empty lists on 2026-12-10), and the
release workflow has never run. The owner has not authorized a release ([GOVERNANCE.md](../../GOVERNANCE.md)).
This file is the text that would accompany a first experimental preview of `main`; it was written
against commit `1cc83b5`. The version in `Cargo.toml` is `0.1.0`, which is the workspace version,
not a release, and the v0.1 release criteria are not met ([ROADMAP.md](../../ROADMAP.md)).

## Maturity

| Question | Answer |
|---|---|
| Classification | Experimental preview. Maturity M-0, experimental development (`docs/security/SECURITY_CLAIMS.md`). |
| Independent cryptographic review | None. None is claimed. |
| FIPS validation | None. None is claimed, and none was sought. Using a FIPS-validated OpenSSL does not make NoKitty validated. |
| Production support | None. No version is supported for production use. Do not protect data that matters with it. |
| Stability | None promised. The CLI, the public API (`api/`), key files and exit statuses may change without a compatibility period. |
| Security response | Best effort, no commitment. No private reporting route was confirmed to work on 2026-12-10 ([SECURITY.md](../../SECURITY.md)). |

## What changed

There is no earlier release to compare with, so this is what the preview contains. The dated list is
in [CHANGELOG.md](../../CHANGELOG.md).

- A Rust library (`nokitty`, `nokitty-core`) and a CLI (`nokitty`) for ML-KEM-768/1024,
  ML-DSA-65/87, SHA-2, SHA-3, HKDF and AES-256-GCM. NoKitty implements none of these algorithms:
  every primitive is performed by OpenSSL. NoKitty adds a policy engine that decides which
  algorithm, provider and key use is allowed, plus encodings, validation and secret handling.
- An operational OpenSSL provider that refuses to start unless the OpenSSL it finds at run time is
  3.5.x, 4.0.x or 4.1.x.
- `nokitty assess`, which inspects certificate, public-key and key files named on the command line
  and reports their algorithms against a policy. It does not validate signatures, chains or trust.
- An opt-in liboqs research provider for cross-checking. It is not part of the default build.
- Tests, fuzzing, sanitizer runs, bounded model checking and a dependency policy in CI. What each
  one does and does not show is in `ACCEPTANCE.md` and `docs/security/SECURITY_LIMITATIONS.md`.

## Does it affect me?

| If you | Then |
|---|---|
| Want to experiment with post-quantum algorithms behind a policy layer, on Linux | This preview is for you. Start with `docs/development/GETTING_STARTED.md`. |
| Need to protect real data, meet a compliance requirement, or depend on a stable API | Do not use it. Nothing here has been independently reviewed. |
| Run Ubuntu 24.04 (OpenSSL 3.0.13) or another system whose OpenSSL is older than 3.5 | It builds, but every cryptographic command exits with status 9 until you provide OpenSSL 3.5.x or 4.0/4.1 (`scripts/ci-build-openssl.sh`). |
| Run macOS on Apple silicon or Linux on AArch64 | Tested in CI against OpenSSL 3.5.10 in non-blocking jobs only. |
| Run Windows | Untested. It has never been built there. |
| Already hold key files written by an earlier commit of `main` | No compatibility is promised between commits. Regenerate them. |

The tested combinations are in [SUPPORT_MATRIX.md](SUPPORT_MATRIX.md).

## How to verify

There is no artifact to verify. Verify the source instead:

```bash
git clone https://github.com/Darth-Necro/NoKitty.git
cd NoKitty
git switch main            # main is not the default branch yet
git rev-parse HEAD         # compare with the commit this preview names
bash scripts/verify.sh     # format, lints, tests, docs, dependency policy
```

`scripts/verify.sh` prints what it skipped. To run the provider tests as well, build the pinned
OpenSSL (the script checks the tarball's SHA-256 and OpenPGP signature) and run the provider script:

```bash
bash scripts/ci-build-openssl.sh 3.5.10 \
  809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03 "$HOME/.local/openssl-3.5"
OPENSSL_DIR="$HOME/.local/openssl-3.5" bash scripts/ci-provider-openssl.sh
```

To see which OpenSSL your build actually uses: `nokitty providers`.

If the owner later publishes signed archives, the commands in `SECURITY.md`, "Verifying a release",
apply. They have never been exercised against a real artifact ([PROVENANCE.md](PROVENANCE.md)).

## Recovery

| Problem | What to do |
|---|---|
| A command exits with status 9 (`provider version not accepted`) | The OpenSSL found at run time is outside the accepted range. Set `OPENSSL_DIR` and `LD_LIBRARY_PATH` (macOS: `DYLD_LIBRARY_PATH`) to a 3.5.x or 4.0/4.1 installation and rebuild. |
| You want to stop using the preview | Remove the checkout and, if you installed the CLI, run `cargo uninstall nokitty-cli`. NoKitty installs no service, and its crates contain no network code and no configuration-directory lookup (`grep -rn 'std::net\|home_dir\|XDG' crates/*/src` returns nothing). |
| You encrypted or signed something with the preview and need it later | Keep the exact commit and OpenSSL version you used. There is no migration tool and no format-stability promise. ML-KEM and ML-DSA keys are SPKI and PKCS#8 (seed-only) encodings, and the interoperability tests exchange them and ML-DSA signatures with the `openssl` command (`crates/nokitty-cli/tests/interop.rs`; `ACCEPTANCE.md`, S14). The CLI has no encryption command; AES-256-GCM is available through the library only. |
| A private key may have been exposed | Treat it as compromised. Generate a new key and stop trusting the old one. NoKitty has no revocation mechanism. |
| You found a vulnerability | Do not open a public issue. Follow `SECURITY.md`. |

## Owner steps still pending

A preview announcement depends on these. An agent cannot do any of them.

1. Make `main` the default branch (`PROJECT_STATUS.md`, B-1).
2. Enable private vulnerability reporting or designate a security contact (B-2).
3. Decide whether the preview is a tag with artifacts or a pointer to a commit. A tag runs
   `release.yml` for the first time; do a dry run first
   ([CI_AND_DEPENDENCIES.md](CI_AND_DEPENDENCIES.md), section 5).
4. Authorize the preview under `GOVERNANCE.md`, and replace this draft's commit id, date and status
   line.
