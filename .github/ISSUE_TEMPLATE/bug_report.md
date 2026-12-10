---
name: Bug report
about: Report a defect in NoKitty behavior, build, or CI
title: "[bug] "
labels: ["bug"]
---

> Found something broken in the kitchen? Good. Tell us below. First, what **not** to post here:
>
> **Do not post any of the following in this issue:**
> - Private cryptographic keys, key material, or seeds
> - Credentials, passwords, or authentication tokens
> - Confidential plaintext or any data you are not authorized to share
> - Sensitive personal information
> - Undisclosed exploitable vulnerabilities. Report those privately; see `SECURITY.md`.
>
> If you have posted any of these, delete them and rotate the affected secret immediately.
> Nobody on this project will ask you for a private key or a credential.

## Summary

<!-- One or two sentences. -->

## Environment

- NoKitty commit (`git rev-parse HEAD`) and `nokitty --version` output:
- Operating system, version and CPU architecture (`uname -srm`):
- How NoKitty was built or installed (for example `cargo build --locked`,
  `cargo install --path crates/nokitty-cli --locked`; no release artifact exists yet):
- Rust toolchain (`rustc -V`):
- Provider: OpenSSL (operational) or liboqs (research, `research-oqs` feature):
- OpenSSL version loaded at run time (`openssl version` of the library on your library path) and
  how it was obtained (distribution package, `scripts/ci-build-openssl.sh`, other):
- `nokitty providers` output, if the command runs:

## Steps to reproduce

<!-- The smallest sequence of commands that shows the problem. Use only public inputs: keys you
     generate for this report with `nokitty` or `openssl` and then discard, the fixtures under
     `crates/*/tests/fixtures/` and `crates/*/tests/vectors/`, or synthetic data. -->

1.
2.
3.

## Expected result

## Observed result

<!-- The exact command, its exit status (`echo $?`), and the relevant output. -->

## Redaction checklist

- [ ] The report contains no private key, seed, shared secret, password or token. Public keys,
      certificates and signatures made with throwaway keys are fine.
- [ ] Paths, host names and user names that I do not want public are replaced with placeholders.
- [ ] This is not a suspected vulnerability. (If it might be one, stop and follow `SECURITY.md`.)

## Additional context

<!-- Logs or related issues. Redact as above. -->
