# liboqs Integration (Rust) — verified procedure and constraints

Designation: **research / comparative-verification provider only** (upstream README disclaims production use).

## 1. Version and build

* liboqs **0.16.0**, tag `0.16.0`, commit `5a1a854b0dc9f2141bdc771c555ee60c37950183`, MIT.
* Verified configuration (Release, Ubuntu 24.04, gcc 13.3, cmake 3.28.3, ninja 1.11.1):

```bash
cmake -S liboqs -B build -GNinja -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=ON -DOQS_USE_OPENSSL=OFF -DOQS_BUILD_ONLY_LIB=ON \
  -DOQS_ALGS_ENABLED=STD -DOQS_DIST_BUILD=ON -DCMAKE_INSTALL_PREFIX=$PREFIX/liboqs-0.16.0-STD
cmake --build build && cmake --install build
```

| Option | Why |
|---|---|
| `OQS_ALGS_ENABLED=STD` | only NIST-standardized algorithms enabled (22 enabled identifiers vs **262** with the default `All`, measured via `OQS_*_alg_is_enabled`). Kyber/BIKE/HQC/Frodo/McEliece/MAYO/CROSS/sntrup761 report `enabled=false`. |
| `OQS_USE_OPENSSL=OFF` | liboqs uses its own AES/SHA-2/SHA-3 and RNG; no shared OpenSSL ABI coupling (also avoids dual-OpenSSL confusion in one process). Consequence: `OQS_randombytes_switch_algorithm("OpenSSL")` unavailable. |
| `OQS_DIST_BUILD=ON` | runtime CPU-feature dispatch; portable binary. `OQS_OPT_TARGET` non-default builds were not tested. |
| `OQS_BUILD_ONLY_LIB=ON` | skips test/doc targets. |

CMake minimum 3.15 (some features 3.18), GCC ≥ 7.1.0 (upstream); versions above are what was *executed*. Build time not precisely measured (short on 4 vCPU).
A static build (`-DBUILD_SHARED_LIBS=OFF`) produces `liboqs.a` and links (verified) — but see the static+static conflict with `libcrypto.a`.
`STD` also keeps Falcon (FN-DSA precursor) enabled; the probes do not exercise it.

## 2. Rust integration

* `oqs`/`oqs-sys` on crates.io are at 0.11.0 wrapping **liboqs 0.13.0** (three minor versions behind 0.16.0; no `slh_dsa` feature). Not adopted; not built.
* Adopted for the probes: **hand-written FFI** (`src/oqs.rs`) against the installed 0.16.0 headers, mirroring only the *prefix* of `OQS_KEM`/`OQS_SIG` structs (name, version, NIST level, flags, length fields). The prefix layout was checked against `src/kem/kem.h` and `src/sig/sig.h` at the pinned commit; a layout change in a later liboqs release would silently break it → pin the commit and re-check headers on every upgrade (an `OQS_*_alg_*`-based or bindgen approach is the safer long-term alternative; bindgen was not evaluated).
* `build.rs` links `liboqs` from `NK_LIBOQS_DIR` and embeds an rpath; `NK_LIBOQS_STATIC=1` links `liboqs.a`.

## 3. Runtime facts established

| Topic | Fact (evidence) |
|---|---|
| Init | `OQS_init()` idempotent; 200 repeated init/create/free cycles clean (valgrind: 0 errors, 0 leaks) |
| Enumeration | `OQS_KEM_alg_count/identifier/is_enabled`, same for SIG. `OQS_KEM_new(name)` returns NULL if disabled |
| Identifiers | `ML-KEM-512/768/1024`, `ML-DSA-44/65/87`, `SLH_DSA_PURE_{SHA2,SHAKE}_{128,192,256}{S,F}` (note underscores/`PURE`; mapped in `probes::oqs_sig_name`) |
| Sizes | identical to OpenSSL for all shared sets (`PROVIDER_COMPATIBILITY.md`) |
| Seeds | ML-KEM keypair seed 64 B (d‖z), encaps seed 32 B (`OQS_KEM_keypair_derand`, `OQS_KEM_encaps_derand`). Kyber research versions report seed length 0. No derand keygen for signatures. |
| Contexts | `OQS_SIG_sign_with_ctx_str` / `verify_with_ctx_str` (`sig_with_ctx_support` = true for ML-DSA, SLH-DSA) |
| Memory | caller allocates every buffer; no library-owned secret objects; `OQS_MEM_cleanse` / `OQS_MEM_secure_free` exist (declared, not required by the probes because `Secret` zeroizes via `zeroize`) |
| Length checks | **none in the C API** — wrapper validates; SLH-DSA verify can SEGV on a zero-length signature with a non-readable pointer (F1) |
| Randomness | system `getentropy`/`/dev/urandom`; failure ⇒ `exit(EXIT_FAILURE)` (F2); custom callback via `OQS_randombytes_custom_algorithm` (test isolation possible, not used) |
| Threads | `OQS_init` + stateless KEM/SIG objects; no thread-safety claim verified → no `Send`/`Sync` asserted; `OQS_thread_stop` exists for OpenSSL-linked builds |
| CPU optimizations | dispatch at runtime (`OQS_DIST_BUILD`); CPU = Xeon @2.1 GHz with AVX-512 flags; which implementation variant was selected was not recorded |
| Provenance | ML-KEM: mlkem-native@0ba906c; ML-DSA: mldsa-native@9b0ee84; SLH-DSA: slhdsa-c@a0fc1ff (best-effort maintenance) |

## 4. Historical vs standardized variants (evidence `evidence/kyber-vs-mlkem-all-build.txt`)

With the default `All` build, `Kyber512/768/1024` exist next to `ML-KEM-*` with **identical pk/sk/ct/ss sizes** — yet cross-use (ML-KEM encapsulation to a Kyber key, and the reverse) yields **different shared secrets in every case (6/6 disagree)**. Name or size equality does not imply interoperability. Dilithium/SPHINCS+ research variants were not exercised (the 0.16.0 `All` build was not checked for their presence).

## 5. Research isolation

See `PROVIDER_COMPATIBILITY.md` §5. Summary: build with `STD`, keep the provider behind a default-off cargo feature and a separate crate/process, never register in default selection, and expose algorithms only from an explicit allow-list.

## 6. Dependency record (NK-PROV-005/006)

liboqs 0.16.0 (MIT; component licenses: MIT/Apache-2.0/ISC (mlkem-native), CC0/Apache-2.0 (pqcrystals ML-DSA), CC0 + BSD-3/CRYPTOGAMS exceptions (XKCP), Apache-2.0 (Falcon aarch64, MAYO)). Native build dependencies: cmake, ninja or make, C compiler. No OpenSSL needed with `OQS_USE_OPENSSL=OFF`. Redistribution requires shipping `LICENSE.txt` and the per-subfolder licenses (Haiku to automate).
No upstream security advisory list was retrievable in this session (GitHub API outside scope).
