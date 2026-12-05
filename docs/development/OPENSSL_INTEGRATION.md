# OpenSSL Integration (Rust) — verified procedure and constraints

Scope: development/research integration used by `research/provider-probes`. Not a frozen architecture.

## 1. Versions exercised

| Version | Commit | Build | Probe result |
|---|---|---|---|
| OpenSSL **4.1.1** (1 Dec 2026) | `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39` | source, `shared enable-fips` | 187 probes: 178 PASS, 0 FAIL, 9 OBSERVED |
| OpenSSL **3.5.10** | tag `openssl-3.5.10` | source, `shared` | identical outcomes (178 PASS, 0 FAIL, 9 OBSERVED) |
| System OpenSSL 3.0.13 | distro | package | no ML-KEM/ML-DSA/SLH-DSA; not used |

Packaged system OpenSSL on Ubuntu 24.04 is therefore **insufficient**: NoKitty must build or vendor a ≥3.5 library.
`openssl` CLI and the linked library were both checked (the probe prints `OpenSSL::version()` of the *linked* library and its numeric id; `cap.versions`).

## 2. Native build

```bash
git clone --depth 1 --branch openssl-4.1.1 https://github.com/openssl/openssl
git -C openssl rev-parse HEAD   # must equal e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39
cd openssl && ./Configure --prefix=$PREFIX --libdir=lib shared enable-fips && make -j"$(nproc)" && make install_sw install_ssldirs
```

Requirements: C compiler (gcc 13.3 used), Perl 5 + `Text::Template`, make. Build time was not precisely measured (several minutes on 4 vCPU). Automated and SHA-pinned in
`research/provider-probes/tools/build_providers.sh`. `--libdir=lib` matters: the default may be `lib64`, which breaks the rpath in `build.rs`.

## 3. Rust integration approach

| Layer | Crate | Used for |
|---|---|---|
| Linkage + constants + most FFI declarations | `openssl-sys =0.9.118` | locates the library (`OPENSSL_DIR`, `OPENSSL_LIB_DIR`); detects 4.x correctly |
| Safe API | `openssl =0.10.82` | hashes, AES-GCM, X25519, Ed25519, HKDF |
| Hand-written unsafe adapter | `src/ossl.rs` | ML-KEM encapsulate/decapsulate, seed keygen, `fromdata` import, context-string/deterministic signing, SHAKE XOF; plus two symbols missing from `openssl-sys` (`ERR_error_string_n`, `EVP_PKEY_CTX_new_from_pkey`) |

Environment for building:

```bash
export OPENSSL_DIR=$PREFIX NK_LIBOQS_DIR=…   # build.rs embeds an rpath; no LD_LIBRARY_PATH needed
```

Linking: dynamic (default) and static (`OPENSSL_STATIC=1`, uses `libcrypto.a`) both verified with all probes passing.
Static OpenSSL **plus** static liboqs fails to link (duplicate Keccak symbols) — see findings F7.

## 4. API facts established by execution

* Key-management names: `ML-KEM-512|768|1024`, `ML-DSA-44|65|87`, `SLH-DSA-{SHA2,SHAKE}-{128,192,256}{s,f}`, `X25519`, `ED25519`.
* `EVP_PKEY_CTX_new_from_name(NULL, name, NULL)` is a capability test (non-NULL ⇒ the default provider offers the algorithm). Capability ≠ NoKitty authorization.
* ML-KEM: `EVP_PKEY_encapsulate` sizes via a NULL-buffer query call; `ikme` octet-string param sets deterministic entropy (KAT only). `EVP_PKEY_decapsulate` returns **error for wrong-length input** and **success with a pseudorandom secret for a modified well-formed ciphertext** (implicit rejection).
* Import/export via `"pub"`, `"priv"` (expanded) and `"seed"` octet-string params. ML-DSA `priv` import re-derives the public key (verified equal to liboqs-generated public keys). Expanded import carries no seed (F5). ML-KEM/ML-DSA `seed` works through `EVP_PKEY_fromdata`; SLH-DSA seed works only via `EVP_PKEY_CTX_set_params` on a keygen context (F6).
* Signatures: `EVP_DigestSignInit(…, NULL md, …)` selects pure mode; `context-string` (≤255 B) and `deterministic` are set with `EVP_PKEY_CTX_set_params` on the returned `EVP_PKEY_CTX`. `EVP_DigestVerify` returns 1 / 0 / negative: 0 ⇒ "does not verify", negative ⇒ malformed input — the adapter maps these to `Ok(true)`, `Ok(false)`, `Err`.
* Errors: all failures push to the thread error queue; the adapter drains it on every failure (`lifecycle.error-queue-clean`). Messages contain library/reason text only.
* Randomness: OpenSSL's default provider DRBG seeded from the OS (`Seeding source: os-specific` in `openssl version -a`); entropy failures surface as error returns. Not forced in tests.
* AES-GCM: `symm::decrypt_aead` accepts tags shorter than 16 bytes (F4). X25519 derive rejects the all-zero peer key.

## 5. CLI evidence (exact commands; exit statuses in the evidence file)

`openssl version -a`, `list -providers`, `list -kem-algorithms`, `list -signature-algorithms`, `list -cipher-algorithms`, `list -digest-algorithms`,
`list -kdf-algorithms`, `list -key-managers` — all supported by 4.1.1 and exit 0: `research/provider-probes/evidence/openssl-4.1.1-cli.txt`.
`openssl --version` is not a valid invocation (use `openssl version`); system 3.0.13 output in `openssl-system-3.0.13-cli.txt`.

## 6. Dependency record (NK-PROV-005/006)

| Package | Version | Purpose | License | Upstream | Notes |
|---|---|---|---|---|---|
| OpenSSL | 4.1.1 / 3.5.10 | native provider | Apache-2.0 | github.com/openssl/openssl | build-time Perl |
| `openssl` | =0.10.82 | safe bindings | Apache-2.0 | github.com/rust-openssl/rust-openssl | pulls `bitflags`, `cfg-if`, `foreign-types`, `libc`, `openssl-macros` |
| `openssl-sys` | =0.9.118 | FFI | MIT | same | build deps: `cc`, `pkg-config`, `vcpkg` |
| `zeroize` | =1.9.2 | zeroize-on-drop | Apache-2.0 OR MIT | github.com/RustCrypto/utils | no default-feature extras used |

Full tree: `evidence/cargo-tree.txt`; per-crate licenses: `evidence/crate-licenses.txt`. All are MIT/Apache-2.0 compatible with the proposed Apache-2.0 project license; no Git dependencies; no async/serde/network crates. `cargo audit`/`cargo deny` were **not available** in the environment — advisory scanning is left to Haiku's dependency policy tooling.
Alternatives considered: pure-Rust `ml-kem`/`ml-dsa` crates and `aws-lc-rs` (not evaluated; out of scope for this prompt's declared providers).
