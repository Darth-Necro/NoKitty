# nokitty-refmodel: executable reference model and differential oracle

`nokitty-refmodel` is the executable reference model (Agent 03) that `crates/nokitty-core` was ported from
(commit 9dcea1e, coordination item C-1). It is not a workspace member, is not a dependency of any product
crate, and is never linked into the CLI or the facade. Its own tests run in the `refmodel` job of
`.github/workflows/ci.yml`.

## Role as differential oracle

`fuzz/fuzz_targets/diff_refmodel.rs` links both crates and asserts that, for the same input, they agree:

| Function | What is compared |
|---|---|
| `oid::decode`, `oid::algorithm_from_der` | Accept/reject and the decoded arcs or algorithm |
| `key_formats::decode_spki` | Accept/reject, algorithm and key bytes |
| `key_formats::decode_pkcs8_seed` | Accept/reject, algorithm, version, seed and embedded public key |
| `oid::encode` | Encoded bytes, wherever the core accepts the arcs (divergence D-1), plus decode(encode(x)) = x |
| `policy::default_operational().evaluate` | Allow/deny for an input-chosen algorithm, operation, key context, provider version and capability set; grants field by field, denials by reason |

Run it (pinned nightly, as in `.github/workflows/assurance.yml`):

```bash
cd fuzz && cargo +nightly-2026-12-05 fuzz run -O diff_refmodel -- -max_total_time=300
```

## Not compared

- `pem` and `keyfile`: core only; the model has no PEM or key-file codec, so there is no oracle for them.
- The model's `contract` and `dispatch` modules against the core's `provider` module and the facade:
  their structure differs, and no differential harness exists for them.
- `migration`, `recovery`, `key_lifecycle`, `aead_limits`, `kdf_info`, `fips203`: compared by source
  review only (table below), not executed side by side.

## Divergences between this model and `nokitty-core`

Compared on 2026-12-09 at the commit that adds this file, with comments, attributes and whitespace removed
before diffing. `registry`, `sizes`, `fips203`, `kdf_info` and `recovery` have no code difference.

| Id | Module | Difference | Justification |
|---|---|---|---|
| D-1 | `oid` | Core `encode` returns `Result` and rejects a first subidentifier that overflows and any arc needing more than 9 octets; the model asserts, and computes `arcs[0] * 40 + arcs[1]` unchecked | Defect found by `oid_encode_decode_round_trip` on 2026-12-06 and fixed in the core only (`fuzz/README.md` Findings). The model was not changed (Agent 03 owns it); see finding RM-1 |
| D-2 | `key_formats` | Core encoders return `FormatError::TooLarge`/`MalformedOid` where the model's encoders `expect` | Same inputs, same output wherever the model does not panic. Decoders are identical |
| D-3 | `policy` | Core adds `PolicyDefaults`, `with_defaults`, `default_kem`, `default_signature`, `rules_permit`, `strict_operational` and `STRICT_ALGORITHMS` | `PUBLIC_API.md` §4 rule 3, `POLICY_ENGINE.md` (named defaults; `nokitty-strict` v1 row), ADR-0103 amendment A1 item 2 (b7a28b3, proposed, owner decision pending), a57ef0e. `evaluate` never reads the defaults; the fuzz target compares `evaluate` of the default profile |
| D-4 | `errors`, `ids` | `ErrorKind`, `Algorithm`, `Operation` are `#[non_exhaustive]` in the core | `PUBLIC_API.md` §5 rule 1, ADR-0105 (ee07da3). No behavioral effect |
| D-5 | `aead_limits` | Core adds `InvocationBudget::used()` | Read-only accessor (62ae745). No behavioral effect |
| D-6 | `key_lifecycle` | `transition` match arms reordered and merged | Equivalent: the same (state, actor) pairs map to the same result |
| D-7 | `migration` | Core replaces `check_not_weaker(..).unwrap_err()` with an `if let Err` guard | Equivalent: `exception` is set only when `check_not_weaker` failed for the same `from`/`to` |

No difference without a justification was found.

## Findings

| Id | Finding | Owner |
|---|---|---|
| RM-1 | `oid::encode` in this model still panics on a malformed head and wraps or panics on an overflowing first subidentifier (D-1). The model is therefore not a valid oracle for `encode` outside the core's accepted domain, which is why the fuzz target calls it only there | Agent 03 (port the core fix or record the model's contract for `encode`) |
