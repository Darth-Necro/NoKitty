# nokitty-kani

Kani bounded model-checking harnesses for the strict decoders in `nokitty-core`. This is a
standalone, test-only workspace with its own `Cargo.lock`, like `fuzz/`. Under a normal build it is
empty. Kani is research tooling in v0.1 (`specifications/VERIFICATION_STRATEGY.md` §2.6, research
item R-E): its results are evidence, not release gates.

```bash
cargo install --locked kani-verifier --version 0.68.0
cargo kani setup
bash scripts/ci-kani.sh <out-dir>     # from the repository root; runs the harnesses CI runs
```

For each harness, Kani checks every input that the harness admits for panics, arithmetic overflow,
out-of-bounds access and failed assertions. **A proof covers only its bound.** It says nothing about
longer inputs, other labels or other parameter sets. The bounds below are the whole claim.

## Results

Tool: kani-verifier 0.68.0, CBMC 6.11.0. The local machine has 4 cores and 15 GB. CI runs on
`ubuntu-24.04` (job `kani` in `.github/workflows/assurance.yml`). Times are wall clock. ACCEPTANCE.md
rows C50 to C58 record the runs. `oid_decode_is_total` (the same property, at most 8 bytes) is
kept in `src/lib.rs` as a quick local check; CI runs the 12-byte harness.

### Verified, and run in CI

| Harness | Property | Bound | Result |
|---|---|---|---|
| `oid_decode_is_total_12` | `oid::decode`: no panic, no overflow, no out-of-bounds access. Every accepted input starts with `06 L`, where `L` is the content length and is at least 1, and yields at least two arcs | every input of at most 12 bytes (content up to 10 bytes, so one arc of up to 9 octets, the decoder's limit, is reachable) | verified (local: 0 of 385 checks failed, 527 s) |
| `pem_decode_public_key_label_is_total` | `pem::decode` with label `PUBLIC KEY`: no panic, no overflow | every input of at most 24 bytes. This is shorter than any accepted object, so it covers rejection paths only | verified (CI: 0 of 1094 failed, 5 s) |
| `check_encapsulation_key_mlkem512_is_exact` | `fips203::check_encapsulation_key` for ML-KEM-512: no panic, no overflow, and it accepts **exactly** the inputs whose 512 packed 12-bit coefficients are all below 3329 (FIPS 203 §7.2) | every 800-byte input (all 2^6400 of them), ML-KEM-512 only | verified (CI: 0 of 164 failed, 50 s) |
| `compositional::decode_spki_is_total_with_oid_stub` | `decode_spki`: no panic, no overflow, with `oid::algorithm_from_der` replaced by a stub that may return any algorithm or error (see below) | every input of at most 12 bytes; rejection paths only | verified (local: 0 of 622 failed, 25 s) |
| `compositional::decode_pkcs8_seed_is_total_with_oid_stub` | `decode_pkcs8_seed`: as above | every input of at most 14 bytes; rejection paths only | verified (local: 0 of 825 failed, 43 s) |

ML-KEM-768 and ML-KEM-1024 are not covered by a harness. The `PRIVATE KEY` label and any PEM input
long enough to be accepted are not covered either.

**Stubbed harnesses.** The stub admits every result the real `algorithm_from_der` can return, so a
no-panic proof with the stub carries over to the real function, provided the real function does not
itself panic on the TLV it receives. For the decoding step, that premise is covered by
`oid_decode_is_total_12` for TLVs of at most 12 bytes. Within the bounds above, the rebuilt TLV is at
most 8 bytes (SPKI) and 7 bytes (PKCS#8). `algorithm_from_der` also compares the decoded arcs with `Algorithm::oid()`, and that
comparison is not separately proved.

### Did not complete (not run in CI)

| Harness | Bound tried | Outcome |
|---|---|---|
| re-encode: `oid::decode` then `oid::encode` gives back the input | exactly 3 bytes; exactly 6; up to 6; up to 12 | out of memory at 3 bytes (699 s); over 1500 s at exactly 6 and at up to 6; at up to 12 the process was killed for memory after more than 1200 s |
| `oid_encode_decode_round_trip_two_arcs`: `oid::encode` then `oid::decode` gives back the arcs | two arcs, every `u64` value | CBMC out of memory (529 s) |
| `pem_decode_label_a_is_total` | label `A`, at most 40 and at most 20 bytes | over 1200 s and over 1800 s |
| `decode_spki_is_total` (no stub) | at most 24 and at most 12 bytes | over 1200 s; out of memory (477 s) |
| `decode_spki_mlkem512_length_is_total` | exactly 822 bytes | over 1200 s |
| `decode_pkcs8_seed_is_total` (no stub) | at most 90 and at most 14 bytes | over 1200 s; out of memory (621 s) |
| `compositional::decode_spki_822_bytes_with_oid_stub` | exactly 822 bytes, with the stub | over 1200 s |

The common factor is heap allocation. Each of these harnesses reaches a `Vec` whose length depends on
the symbolic input: the output of `oid::encode`, the arcs from `oid::decode` passed on to
`oid::encode`, the TLV rebuilt in `key_formats::algorithm_identifier`, or the PEM base64 buffer. The
harnesses with a `Vec` that do finish, `oid_decode_is_total` and `oid_decode_is_total_12`, only fill
and drop it. With `oid::algorithm_from_der` stubbed, the SPKI and PKCS#8 rejection proofs finish in
under a minute. `oid::decode` alone verifies at 12 bytes, so the cost arises where its result is
used inside the decoders (`algorithm_from_der`, called from `algorithm_identifier`); this was not
narrowed further. These
harnesses remain in `src/lib.rs` so that the attempts can be repeated on a larger machine or a later
Kani.

## What covers the gaps instead (not proofs)

- **Re-encode and round trip:** `verification/nokitty-properties/tests/exhaustive_reencode.rs`
  enumerates every OID TLV with 1 to 3 content bytes (16 843 008 inputs). It checks that each accepted
  input re-encodes to itself, and that the number accepted equals a count derived from X.690 §8.19
  without using the decoder. This is a complete check of that domain, by execution and not by a
  model checker. Longer inputs are covered by property tests and fuzzing (`fuzz/README.md`), which
  sample and do not prove.
- **Decoders above the bounds:** the `oid`, `pem`, `spki` and `pkcs8` fuzz targets, plus property
  tests.

## Proposed in VERIFICATION_STRATEGY §2.6 and not done here

- `oid::decode` up to 32 bytes: proved here to 12 bytes only (the 12-byte run took 527 s).
- `check_grant`: no input pair other than the issued triple passes.
- The `InvocationBudget` compare-and-swap loop never exceeds its limit.
