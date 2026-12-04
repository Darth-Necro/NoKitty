# Cryptographic Error Contract

Status: PROPOSED (ADR-0105; governing ADR accepted by the owner 2026-12-04; this document itself is not separately accepted). Executable form: `reference-models/nokitty-refmodel/src/errors.rs`.

## 1. Representation

```rust
#[non_exhaustive]
pub enum ErrorKind { /* §2 */ }

pub struct Error {
    kind: ErrorKind,
    context: &'static str,              // fixed text chosen at the call site
    #[cfg(feature = "diagnostics")]
    diag: Option<(u32, u32)>,           // numeric provider (lib, reason) only; never data
}
```

- `Error` contains no `String`, `Vec`, slice or reference to input data. It is therefore structurally
  impossible for an error to carry secret-dependent or attacker-chosen bytes [NK-INV-007].
- `Display` is `"{kind.description()}: {context}"`. Both strings are static.
- `Error: std::error::Error + Send + Sync + 'static + Copy`.

## 2. Taxonomy

The CLI exit code is in the "Exit" column (`PUBLIC_API.md` §6). Exit codes 0 (success) and 2 (usage
error; owned by the CLI argument parser, the Agent 01 baseline) are never produced by an `ErrorKind`.

| Kind | Meaning | Retry? | Exit |
|---|---|---|---|
| `ProviderUnavailable` | No authorized provider is loaded | After configuration change | 9 |
| `ProviderInitialization` | Provider failed to initialize, or the contract version mismatched | No | 9 |
| `ProviderVersionRejected` | Runtime version outside the accepted ranges | After upgrade | 9 |
| `ProviderNotAuthorized` | Provider id or class is not authorized by the policy | No | 5 |
| `ProviderMismatch` | Key handle belongs to another provider | No | 9 |
| `UnsupportedAlgorithm` | Authorized, but the bound provider lacks the capability | No | 6 |
| `UnauthorizedAlgorithm` | Registry classification forbids it (disabled, unknown, research, or legacy used for producing) | No | 5 |
| `UnsupportedOperation` | Operation not applicable to the family, or seed not retained | No | 6 |
| `InvalidKey` | Key encoding or validation failure (length, FIPS 203 §7.2/§7.3 checks, DER structure) | No | 7 |
| `KeyUsageViolation` | Key bound to another algorithm, or the protocol expected another algorithm | No | 5 |
| `KeyStateViolation` | Lifecycle state forbids the operation | No | 5 |
| `KeyInvocationLimitReached` | AES-GCM per-key budget exhausted | With a new key | 5 |
| `InvalidInputLength` | Length outside exact or permitted bounds | No | 7 |
| `MalformedEncoding` | DER, PEM or structure parse failure | No | 7 |
| `UnknownAlgorithmIdentifier` | Unknown OID or identifier string | No | 6 |
| `UnsupportedFormatVersion` | Recognized format, unknown version | No | 6 |
| `AuthenticationFailed` | AEAD tag mismatch. No plaintext is released. | No | 4 |
| `InvalidSignature` | Signature did not verify, or verification could not complete | No | 3 |
| `RandomnessFailure` | DRBG or entropy failure | No (the process SHOULD terminate the operation) | 9 |
| `ResourceLimitExceeded` | Size or allocation limit | No | 8 |
| `InternalProviderFailure` | Unclassified provider failure | No | 9 |
| `InvalidPolicy` | Policy failed validation | No | 10 |
| `PolicyDenied` | Policy evaluation denied the request | No | 5 |
| `PolicyExpired` | Outside the policy validity window | After a policy update | 5 |
| `UnauthorizedMigration` | Migration authorization failed | No | 5 |
| `UnauthorizedRecovery` | Recovery authorization failed | No | 5 |
| `Internal` | NoKitty bug | No | 70 |

The `DenyReason` → `ErrorKind` mapping is implemented and exhaustively tested in `errors.rs`
(`nk_inv_018_every_denial_maps_to_a_nonzero_failure`).

## 3. Security-sensitive rules

1. **No success from failure.** No code path converts an `Err` into an `Ok` [NK-INV-018]. In
   particular, the facade maps every provider error during `verify` to `InvalidSignature`
   (`nk_inv_006_invalid_signature_never_succeeds`).
2. **Implicit rejection is preserved.** `decapsulate` with a correctly sized ciphertext returns `Ok`
   whether or not the ciphertext is valid. There is no error kind for "invalid KEM ciphertext", and
   none may be added [NK-CRYPTO-012].
3. **Uniform AEAD failure.**
   - Any tag mismatch is `AuthenticationFailed`, with the same context string, whatever its cause:
     wrong key, wrong nonce, modified AAD or modified ciphertext.
   - Length checks that precede decryption (ciphertext over the limit, nonce or tag of the wrong size)
     are distinct kinds. They depend only on public lengths.
4. **No oracle-enabling detail.** Errors never state which byte, coefficient or field failed. The
   reference model's `EkCheckError::CoefficientOutOfRange(i)` is internal to the model; production maps
   it to `InvalidKey` with a fixed context. The encapsulation key is public, so the index is not secret,
   but the rule keeps the contract uniform.
5. **Logging.** NoKitty library crates do not log. The CLI prints `Display` of the error to stderr and
   nothing else.
6. **Retry semantics.** NoKitty never retries internally. "Retry?" in §2 describes what a *caller* may
   reasonably do.

## 4. Propagation

`?` propagation is permitted. Conversions from provider-native errors happen only in provider crates
(`PROVIDER_CONTRACT.md` §6). The facade adds no information. It may replace a kind only by a
*more conservative* kind, for example any verify failure becoming `InvalidSignature`.
