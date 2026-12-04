# Vector provenance (NK requirement: every vector file has a provenance manifest)

| File | Source | Transformation | License |
|---|---|---|---|
| `kat_subset.txt` | Extracted by `research/provider-probes/tools/extract_vectors.py` from `openssl/openssl` tag `openssl-4.1.1` (commit `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`), directory `test/recipes/30-test_evp_data`. Underlying vectors: NIST ACVP-Server (public domain), BoringSSL KATs, RFC 5869 Appendix A, RFC 8032, RFC 7748, McGrew-Viega GCM test case 16. | First matching record per algorithm; fields lower-cased; grammar `kind|alg|key=hex|...`. Byte-identical copy of `research/provider-probes/fixtures/kat_subset.txt`. | Apache-2.0 (OpenSSL test data); underlying NIST vectors public domain |

Expected values were never produced by the code under test. The ACVP keygen records here include private
keys and seeds: they are **published test vectors, not secrets**; allow-list this file in secret scanners.
Gap: contract section 14 names NIST ACVP-Server `gen-val/json-files` directly; that host was not fetched in
this session, so these vectors are relayed through OpenSSL's test data (source is cited above).
