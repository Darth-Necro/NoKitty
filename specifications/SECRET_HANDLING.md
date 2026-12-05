# Secret-Handling Architecture

Status: PROPOSED (ADR-0104; governing ADR accepted by the owner 2026-12-04; this document itself is not separately accepted). Normative type text: `reference-models/nokitty-refmodel/src/contract.rs` (`Secret<T>`).

## 1. Secret inventory

| Secret | Where it lives | Crosses into NoKitty-managed memory? | Type |
|---|---|---|---|
| ML-KEM decapsulation key (expanded) | Inside the provider (`EVP_PKEY`) | Never | `Box<dyn KeyHandle>` |
| ML-KEM seed (d‖z, 64 B) | Provider. Exported only on explicit `ExportPrivateKey`. | On export or import only | `Secret<[u8; 64]>` |
| ML-DSA signing key (expanded) | Provider | Never | `Box<dyn KeyHandle>` |
| ML-DSA seed ξ (32 B) | Provider. Export or import only. | On export or import only | `Secret<[u8; 32]>` |
| AES-256 key | Provider (`KeyHandle`). Import from caller bytes. | On import only (v0.1 has no export) | `Secret<[u8; 32]>` |
| KEM shared secret (32 B) | Returned to NoKitty: callers need it for the KDF | Yes | `SharedSecret = Secret<[u8; 32]>` |
| HKDF output | Returned | Yes | `Secret<Vec<u8>>` |
| HKDF intermediate PRK | Inside the provider only (one-shot extract-then-expand) | Never | — |
| Decrypted plaintext | Returned only after tag verification | Yes | `Secret<Vec<u8>>` |
| AES-GCM per-call cipher context | Provider, freed per call | Never | — |

**Design rule.** Secrets stay inside provider objects unless the caller explicitly needs the bytes.
Shared secrets, KDF output and plaintext are the minimal set that must cross [NK-ARCH-011].

## 2. `Secret<T>` contract

| Property | Requirement | Verification |
|---|---|---|
| Ownership | `Secret::new(value)` takes ownership. Callers pass owned arrays or `Vec`s; NoKitty never copies into a `Secret` from a borrowed buffer that it does not then clear. | Review |
| `Clone` / `Copy` | Not implemented | Compile-fail doctest (E0599) |
| `Display` | Not implemented | Compile-fail doctest (E0277) |
| `Debug` | Manual impl printing `Secret([REDACTED])`. Never derived. | `nk_inv_007_secret_debug_is_redacted` |
| Serialization (`serde`) | Not implemented. Encodings of secret keys go through explicit `export_*` functions only. | Review; `cargo tree` must show no `serde` feature on `nokitty-core` |
| Access | Only through `expose_secret(&self) -> &T`. The name is deliberately greppable. CI counts call sites (`OPUS_TO_HAIKU_CONTRACT.md` H-7). | CI grep |
| Zeroization | `T: Zeroize`; `Secret<T>: ZeroizeOnDrop`, using `zeroize` ≥ 1.8 (Apache-2.0 OR MIT). This is a production substitution permitted in `contract.rs`. | Unit test using `zeroize`'s own trait contract; review |
| Equality | No `PartialEq`. A comparison of secrets, if ever needed, uses a constant-time comparison (`subtle::ConstantTimeEq`) and needs an ADR. | Review |
| Error inclusion | `Error` carries `&'static str` context only, so it cannot carry a secret | Type structure (`errors.rs`) |
| Logging | Secret types cannot be formatted except as `[REDACTED]`. The crates do not log at all in v0.1 (no `log` or `tracing` dependency in `nokitty-core`, `nokitty-openssl` or `nokitty`). | `cargo tree` check |

## 3. Movement rules

1. **Moving** a `Secret` is permitted. A move is a bitwise copy, and the source location is not
   cleared by Rust. To limit stale copies, `Secret<[u8; N]>` values SHOULD be boxed when they are
   returned through more than one call frame (`Secret<Box<[u8; N]>>` is acceptable). This is a known
   residual risk, recorded in §6.
2. **Borrowing** (`&Secret<T>`) is preferred for every call that consumes a secret.
3. **Temporary buffers.** Any `Vec<u8>` or stack array that held secret bytes inside NoKitty or
   provider glue MUST be zeroized before release. On the plaintext path in `AeadOps::open`, the
   provider allocates the output buffer as a `Zeroizing<Vec<u8>>`, decrypts into it and verifies the tag.
   Only then does it move the buffer into `Secret`. On tag failure the buffer is dropped, and dropping it
   zeroizes it.
4. **No temporary files.** NoKitty never writes secrets to temporary files. The CLI writes private-key
   files only to the path the user names. It creates them with mode `0600` and `O_CREAT|O_EXCL`
   (no overwrite), and on Unix refuses to read key files that are group- or world-readable
   (`PUBLIC_API.md` §6).
5. **Process boundaries.** Secrets never cross a process boundary except as CLI output files that the
   user explicitly requested.

## 4. Provider-managed memory

- OpenSSL 3 clears private key material when `EVP_PKEY_free` releases it. That is the behavior of its
  key-management free functions (`OPENSSL_clear_free` / `OPENSSL_secure_clear_free` in the ML-KEM and
  ML-DSA implementations). Agent 02 MUST confirm this for ML-KEM and ML-DSA against the pinned source
  (`crypto/ml_kem/ml_kem.c`, `crypto/ml_dsa/`) and record the result in the provider documentation.
- OpenSSL's secure heap (`CRYPTO_secure_malloc_init`) is **not** enabled by NoKitty in v0.1. Enabling
  it is process-global and changes behavior for the host application. Revisit in v0.2 with an ADR.
- Seeds exported from OpenSSL are copied into a NoKitty `Secret` buffer. The glue code MUST clear the
  intermediate `Vec` that the binding returns (`PKeyRef::seed_into` writes into a caller-provided
  buffer: use a `Secret`-owned buffer directly).

## 5. Debug, diagnostics and panics

- `Debug` for `KeyHandle` implementors prints the algorithm and provider id only.
- Panics in NoKitty crates MUST NOT format secret values. `clippy::unwrap_used` and
  `clippy::expect_used` are warnings, denied in CI, in the product workspace. Their message strings
  are static.
- With `panic = "abort"` or `panic = "unwind"`, destructors may or may not run. Zeroization on panic
  is therefore best-effort (§6).

## 6. Limitations (stated, not mitigated)

Zeroization reduces the lifetime of secrets in memory that NoKitty controls. It does **not**
guarantee removal from every layer:

| Layer | Why zeroization cannot reach it |
|---|---|
| Compiler | Moves, spills and register allocation can leave copies. `zeroize` defeats dead-store elimination for the buffer it clears, but not for copies the compiler made earlier. |
| Native provider | Internal temporaries in OpenSSL are cleared only where OpenSSL chooses to clear them. |
| OS paging | Memory can be swapped to disk. NoKitty does not `mlock` in v0.1, because of process-wide resource limits and portability. |
| Crash dumps / core files | They capture memory at crash time. The CLI SHOULD call `prctl(PR_SET_DUMPABLE, 0)` on Linux (v0.2 hardening item; not in v0.1). |
| Hardware | CPU registers, caches, and DRAM remanence (cold-boot) |
| Compromised process | Arbitrary code in the process reads everything (`THREAT_MODEL.md` §8) |

No NoKitty document may claim complete erasure of secrets.
