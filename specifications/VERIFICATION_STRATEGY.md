# Verification Strategy

| Field | Value |
|---|---|
| Author | Agent 03 |
| Status | PROPOSED (pending owner acceptance) |
| Date | 2026-12-04 |
| Applies to | Every NoKitty crate, the reference model, and every release (`RELEASE_V0_1.md` §5) |
| Requirement IDs | NK-VERIFY-001, 002, 010, 020, 030, 040, 041 (`ARCHITECTURE_REQUIREMENTS.md`) |

## 1. Principles

1. **Evidence categories are not interchangeable.** A passing self-consistency test (sign then verify
   with the same implementation) is not a known-answer test. A known-answer test is not an
   interoperability test. None of them is a security proof. Each result is reported in its own
   category. This follows the discipline already used in Agent 02's findings.
2. **Expected values never come from the implementation under test** (NK-VERIFY-020).
3. **Negative tests assert the exact error kind**, and zero provider calls or zero output where
   applicable. "It returned an error" is not sufficient.
4. **A level is reported only for what was executed**, with the command, the commit and the result.
   An unexecuted level is reported as such, never as "passing".
5. **Verification evidence is part of the release gate.** It is recorded in `ACCEPTANCE.md` (Agent 01's
   ledger), one row per criterion.

## 2. Levels

| Level | Name | What it establishes | Mechanism | Owner | v0.1 required? |
|---|---|---|---|---|---|
| 1 | Static assurance | Code compiles under the strict lint set; no undocumented `unsafe`; dependency policy | `cargo fmt`, `clippy -D warnings` (all + pedantic), `cargo deny`, `UNSAFE_INVENTORY.md`, `check-docs.sh` | Agent 01 | Yes (S1, S17) |
| 2 | Unit, property and invariant tests | The decision logic matches the specification | Ported refmodel tests (`nk_inv_*`, `nk_pol_*`, `nk_arch_*`), module tests, compile-fail doctests | Agent 03 port, Agent 02 consumes | Yes (S3, S9, S11) |
| 3 | Known-answer tests | The provider computes the standard functions | §4 sources, run through the NoKitty API with `kat-internal` where determinism is needed | Agent 02 | Yes (S4, S6–S8) |
| 4 | Cross-implementation and interoperability | Two independent implementations agree; NoKitty encodings are read by OpenSSL tooling | NoKitty ↔ `openssl pkey`/`genpkey`/`pkeyutl` CLI; OpenSSL ↔ liboqs research job | Agent 02, Agent 01 (CI) | (a) yes; (b) non-blocking (S14) |
| 5 | Negative and adversarial tests | Malformed, tampered and unauthorized inputs fail as specified | §3 suite | Agent 02 (provider), Agent 03 (core) | Yes (S12) |
| 6 | Fuzzing and sanitizers | Parsers and FFI do not crash, over-read or leak on arbitrary input | `cargo fuzz` targets for DER, PEM, OID, KDF `info`; ASan, UBSan and LSan nightly on FFI tests; Miri on `nokitty-core` | Agent 01 (infrastructure), Agent 03 (targets) | Targets defined; nightly job non-blocking for v0.1 |
| 7 | Model checking and formal methods | Exhaustive or bounded proofs of the decision logic and codecs | Exhaustive tests in the refmodel (state × operation × algorithm); bounded model checking (Kani) of the codecs and `check_grant` | Agent 03 | Refmodel exhaustive tests yes; Kani is research |
| 8 | Side-channel and external review | Timing independence of secret-dependent paths; independent expert review | dudect-style statistical timing tests on decapsulation, signing, GCM open; third-party audit | Owner (engagement), Agent 03 (scope) | No. Required before any maturity above *Experimental development* (`SECURITY_CLAIMS.md`) |

### 2.1 Level 1 details

- The workspace lint set is Agent 01's (root `Cargo.toml`): `unsafe_code = "deny"` and
  `undocumented_unsafe_blocks = "deny"` workspace-wide. This architecture adds `#![forbid(unsafe_code)]`
  in `nokitty-core`, `nokitty` and `nokitty-cli` (`CRATE_ARCHITECTURE.md` §2), with the exception for
  `ffi/` modules granted by ADR-0101.
- `cargo deny` checks advisories, bans, licenses and sources. The ban list includes `oqs` and `oqs-sys`
  (they bundle liboqs 0.13.0, which is stale: Agent 02 Findings §1.3) and `openssl-src` for release
  builds (H-3).
- `UNSAFE_INVENTORY.md` lists every `unsafe` block with file, line, function called and the items of
  `FFI_SECURITY.md` §2 that its SAFETY comment discharges.

### 2.2 Level 2 details

The refmodel's 68 tests (35 unit, 29 invariant, 4 compile-fail doctests, at the head of PR #6) are the
oracle. Port rule: the ported test is byte-for-byte identical except for crate paths. A divergence
needs a written justification in the PR. The refmodel itself keeps running in CI (H-10).

### 2.3 Level 3 details

KATs run through the NoKitty provider API, not through raw OpenSSL calls, so that they cover the
binding. Determinism hooks (`ikme`, `seed`, `deterministic`) are compiled only with `kat-internal`
(NK-INV-019). C-3 confirms the availability of these parameters in the pinned OpenSSL. Agent 02 executed them
on 3.5.10 and 4.1.1 in the probe crate (Findings §2.3), which is strong evidence for closing C-3.

### 2.4 Level 4 details

- **Operational interop (blocking).** For each S6/S7 parameter set:
  - export SPKI and PKCS#8 seed-only from NoKitty and parse them with `openssl pkey -in … -text`
    from the pinned build;
  - generate with `openssl genpkey`, import into NoKitty;
  - sign with NoKitty and verify with `openssl pkeyutl -verify` with the same context, and the reverse.
- **Research interop (non-blocking).** OpenSSL ↔ liboqs raw-encoding exchange, as Agent 02 executed
  (Findings §2.5), rerun through `nokitty-oqs`.
- Results are recorded as observed outputs. A disagreement is a finding, not a test to be adjusted.

### 2.5 Level 6 details

| Target | Input | Oracle |
|---|---|---|
| `fuzz_oid` | arbitrary bytes | Never panics. Decode ∘ encode = identity on accepted inputs. |
| `fuzz_spki`, `fuzz_pkcs8` | arbitrary bytes | Never panics. Accepted ⇒ re-encodes byte-identically (canonical DER). |
| `fuzz_pem` | arbitrary bytes | Never panics. Accepts only RFC 7468 strict labels. |
| `fuzz_kdf_info` | structured fields | Injectivity over pairs. Never panics. |
| `fuzz_ek_check` | arbitrary 800/1184/1568-byte strings | Agrees with an independent coefficient decode written in the test. |
| FFI under ASan | Level-5 suite | No sanitizer report |

### 2.6 Level 7 details

The refmodel already performs exhaustive checks where the domain is finite:

- determinism over algorithm × operation × key state;
- lifecycle reachability;
- classification snapshot.

Kani harnesses are proposed for:

- `check_grant` (no input pair other than the issued triple passes);
- `oid::decode` (no out-of-bounds access, for all inputs ≤ 32 bytes);
- the `InvocationBudget` CAS loop (never exceeds its limit).

Kani is research tooling here. Its results are evidence, not release gates, in v0.1.

### 2.7 Level 8 details

Constant-time behavior is inherited from the provider (residual risk R-3). A research job MAY run
dudect-style tests, but a statistical timing test on a shared CI runner is weak evidence and MUST be
reported with that caveat. External review is an owner decision.

## 3. Level 5: negative and adversarial suite (normative)

Each test asserts:

- the exact `ErrorKind`;
- for authorization failures, zero provider calls (mock counter, facade tests);
- for decryption failures, zero plaintext bytes;
- for implicit rejection, `Ok` with a shared secret different from the honest one, and deterministic
  across repeated decapsulations.

| # | Area | Cases | Expected |
|---|---|---|---|
| N-1 | Lengths | ML-KEM `ek`, `dk`-seed, `ct`; ML-DSA `pk`, seed, `sig`; AES key, nonce, tag: length L−1, L+1, 0 | `InvalidInputLength` (`InvalidSignature` for signatures in `verify`) |
| N-2 | FIPS 203 §7.2 | `ek` with coefficient 3329 at index 0 and at the last index; 4095 in the middle | `InvalidKey`, provider not called |
| N-3 | Implicit rejection | One bit flipped in `ct` at the start, middle, end | `Ok(K′)`, K′ ≠ K, K′ stable across calls |
| N-4 | Signature tamper | Wrong context; wrong message; flipped bit at start, middle, end; all-zero signature of correct length | `InvalidSignature` |
| N-5 | Parameter confusion | ML-DSA-65 key with `expected = MlDsa87`; ML-KEM-768 key with ML-KEM-1024 ciphertext length | `KeyUsageViolation` (zero calls) or `InvalidInputLength` |
| N-6 | AEAD tamper | Flip each region (nonce, ciphertext, tag, AAD); truncated tag to 15, 12, 1, 0 bytes; truncated ciphertext; wrong key; AAD present versus absent | `AuthenticationFailed`, zero plaintext |
| N-7 | Budget | Key with a small test limit; limit + 1 seals; concurrent reservation | `KeyInvocationLimitReached`; exactly `limit` successes |
| N-8 | Imported AES key | Seal with an imported key under the default policy | `PolicyDenied` |
| N-9 | Policy | Denied algorithm; research algorithm; disabled algorithm; below `min_category` | Kind per `From<DenyReason>`; zero calls |
| N-10 | Provider version | Provider reports 3.0.13, 3.6.0, 4.2.0 | `ProviderVersionRejected` |
| N-11 | Provider mismatch | Handle from provider A used with provider B | `ProviderMismatch` |
| N-12 | DER | Truncated; trailing byte; indefinite length; non-minimal length; NULL parameters; unknown OID; wrong inner OCTET STRING length; expanded or `both` private-key form | `MalformedEncoding` or `InvalidKey` |
| N-13 | PEM | Wrong label; missing end line; non-base64 content; data before or after the block | `MalformedEncoding` |
| N-14 | CLI | Private-key file mode 0644; output file exists (`O_EXCL`); input of limit + 1 bytes | `InvalidKey` (exit 7); refusal (exit 7); `ResourceLimitExceeded` (exit 8) |
| N-15 | Lifecycle | Producing operations with Retired, Revoked, Compromised, Destroyed keys | `KeyStateViolation` |

## 4. Test vectors and provenance (normative)

### 4.1 Sources, in order of preference

| Algorithm | Primary source | Secondary source |
|---|---|---|
| ML-KEM keyGen, encapDecap | NIST ACVP-Server, `gen-val/json-files`, directories for ML-KEM keyGen and encapDecap (FIPS 203) | OpenSSL `test/recipes/30-test_evp_data/evppkey_ml_kem_keygen.txt` and `evppkey_ml_kem_encap_decap.txt`, derived from ACVP per their headers (used by Agent 02) |
| ML-KEM decapsulation edge cases | ACVP encapDecap "decapsulation" groups | BoringSSL-derived vectors in OpenSSL test data (used by Agent 02) |
| ML-DSA keyGen, sigGen, sigVer | ACVP-Server ML-DSA directories (FIPS 204) | OpenSSL `evppkey_ml_dsa_keygen.txt`, `evppkey_ml_dsa_siggen.txt` (ACVP-derived) |
| SHA-2, SHA-3, SHAKE | ACVP-Server SHA2/SHA3/SHAKE directories; or the FIPS 180-4 / FIPS 202 example values published by NIST CSRC | OpenSSL test data |
| AES-256-GCM | ACVP-Server AES-GCM directory | McGrew–Viega GCM specification test cases (TC13–TC18 are AES-256) |
| HKDF | RFC 5869 Appendix A (A.1–A.3 for SHA-256) | ACVP KDA HKDF where available |
| SPKI and PKCS#8 encodings | Example keys of RFC 9881 / RFC 9935 (to be confirmed at rfc-editor.org, H-9) | IETF LAMPS working-group source repositories (used by the reference model, `key_formats.rs`); OpenSSL seed-only output (Level 4) |

Wycheproof (C2SP) vector sets MAY be added for negative coverage once their presence for ML-KEM and ML-DSA
is confirmed at pin time. Their presence is not asserted here.

### 4.2 Provenance manifest

Every vector file in the repository has a sibling `*.provenance.toml`:

```toml
source        = "https://github.com/usnistgov/ACVP-Server"   # canonical location
path          = "gen-val/json-files/<directory>/internalProjection.json"
revision      = "<full commit id>"                            # pinned
retrieved     = "YYYY-MM-DD"
sha256        = "<digest of the retrieved upstream file>"
license       = "NIST public-domain notice (17 U.S.C. §105), as stated in the repository"
transformation = "tools/extract_vectors.py --alg ML-KEM-768 --groups all"   # or "none"
derived_sha256 = "<digest of the committed file>"
reviewed_by   = "<agent or person>"
```

Rules:

1. `sha256` is computed on the upstream bytes at `revision`. A reviewer can re-fetch and compare.
2. Every transformation is a committed script. It is deterministic and only reformats or selects.
   It never computes an expected value.
3. Vectors obtained second-hand (for example from OpenSSL's test data) record **both** the
   intermediate source and the claimed original. They are labeled `secondary`. S13 requires at least
   one primary source per algorithm, or a recorded reason why none is available.
4. Published test private keys are not secrets. Files that contain them are listed in the secret-scanner
   allowlist, with this rule cited (Agent 02 handoff §B).
5. No expected value is ever produced by NoKitty, by the provider under test, or by another
   implementation that is then used as the oracle for itself.

### 4.3 Status of existing vectors

`research/provider-probes/fixtures/kat_subset.txt` (Agent 02) is a first-record-per-algorithm subset
taken from OpenSSL 4.1.1 test data. It is labeled secondary (Findings §3). It is suitable for the
probes. For S13 it is **not sufficient**: it lacks a primary-source manifest and full group coverage.
The direct ACVP-Server fetch was not performed in either agent's session (Findings §3; network limits
recorded in the final report).

## 5. Release criteria mapping

| `RELEASE_V0_1.md` criterion | Levels |
|---|---|
| S1 | 1 |
| S2 | 1, 2 (CLI exit codes), 5 (N-14) |
| S3 | 2 |
| S4 | 3, 5 (N-10, N-11) |
| S5 | 2 |
| S6, S7 | 3, 4a, 5 |
| S8 | 3, 5 |
| S9 | 2 |
| S10 | 1 (H-5, H-6) |
| S11 | 2 |
| S12 | 5 |
| S13 | §4 |
| S14 | 4 |
| S16, S17 | 1 |

## 6. What verification here does not establish

- Correctness of the provider beyond the tested vectors (assumption A3).
- Constant-time behavior.
- Security of the algorithms themselves. That is the subject of the cited literature
  (`MATHEMATICAL_SECURITY_MODEL.md`).
- Behavior on untested platforms.
