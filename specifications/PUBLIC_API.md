# Public API and SDK Contract (Rust)

Status: PROPOSED (ADR-0103; governing ADR accepted by the owner 2026-12-04; this document itself is not separately accepted) for v0.1 shape. Enforcement model: `reference-models/nokitty-refmodel/src/dispatch.rs`.

## 1. Interface tiers

| Tier | Crate / path | Stability in v0.1 |
|---|---|---|
| Public | `nokitty` (facade) | Development maturity. SemVer applies only from the first stable release. |
| Provider contract | `nokitty-core::provider` | Internal. Versioned by `CONTRACT_VERSION`. |
| Policy / registry | `nokitty-core::{policy, registry}` | Public read access (inspection); construction through typed builders |
| Provider-specific | `nokitty-openssl`, `nokitty-oqs` | Internal. Not re-exported by `nokitty`. |
| Research | `nokitty::research` (feature `research`) | Unstable. Never in `default` features. |
| Diagnostics | `nokitty::diagnostics` (feature `diagnostics`) | Unstable. Numeric codes only. |
| Future compatibility | None reserved | Bindings for C, Python and other languages are **out of v0.1 scope**. The Rust API is not shaped for them. |

## 2. Facade shape

```rust
let ctx = nokitty::Context::builder()
    .policy(nokitty::policy::Builtin::Default)     // or a typed Policy
    .provider(nokitty_openssl::OpenSsl::initialize(Default::default())?)
    .build()?;                                     // validates policy against providers

// Signatures
let kp  = ctx.signature().generate(Algorithm::MlDsa65)?;         // SigningKey + VerifyingKey
let c   = SignatureContext::new(b"example.app.v1")?;
let sig = ctx.signature().sign(&kp.signing, msg, &c)?;           // Signature (exact-length bytes)
ctx.signature().verify(Algorithm::MlDsa65, &kp.verifying, msg, &c, &sig)?;   // Ok(()) or Err(InvalidSignature)

// KEM
let kp      = ctx.kem().generate(Algorithm::MlKem768)?;
let (ct, k) = ctx.kem().encapsulate(&kp.encapsulation)?;         // (Vec<u8>, KemSharedSecret)
let k2      = ctx.kem().decapsulate(&kp.decapsulation, &ct)?;    // SharedSecret (implicit rejection)

// KDF -> AEAD
let key = ctx.kdf().derive_aead_key(Algorithm::HkdfSha256, k, None, &info_fields)?; // consumes k
let sealed = ctx.aead().seal(&key, aad, plaintext)?;             // nonce chosen internally
let pt  = ctx.aead().open(&key, &sealed, aad)?;                  // Secret<Vec<u8>>, after tag check only

// Inspection
ctx.capabilities();   ctx.policy().document();   ctx.provider_identity(Algorithm::MlKem768);
```

`KemSharedSecret` has no public constructor and is not `Clone`; `derive_aead_key` consumes it. A key
derived from an encapsulation secret has origin `Generated` and may seal under the default policy; a key
derived from a decapsulation secret (reproducible from the ciphertext) has origin `Imported` and may only
open unless the policy sets `allow_seal_with_imported_symmetric_key` (`AUTHENTICATED_ENCRYPTION.md` §2).

Every typed key exposes `state()` and `transition(to)`. The facade activates a key on creation; later
transitions use the `KEY_LIFECYCLE.md` state machine with the owner as actor, and the current state is
part of every policy request.

Typed wrappers: `SigningKey`, `VerifyingKey`, `EncapsulationKey`, `DecapsulationKey`, `AeadKey`
(owns the `InvocationBudget`), `KemSharedSecret`, `Sealed`.

KEM ciphertexts and signatures are plain `Vec<u8>` in v0.1, and their exact lengths are checked:
- `sign` checks the length the provider returns;
- `verify` checks the signature length before the provider is called;
- `encapsulate` checks the length the provider returns;
- `decapsulate` checks the ciphertext length before the provider is called.

None of these types implements `Clone` where it holds secret capability: `SigningKey`,
`DecapsulationKey`, `AeadKey`. They have no `serde` and a redacted `Debug`.

## 3. Enforcement path (normative)

Every public operation runs these steps, in this order:

1. Derive the algorithm from the typed key or the explicit `expected` argument. Never from data.
2. Run length checks against the standards' exact sizes (`RESOURCE_LIMITS.md`).
3. Evaluate the policy, which yields a `Grant` (`POLICY_ENGINE.md`).
4. For AEAD seal, reserve one unit of the invocation budget.
5. Make exactly one provider call, the bound provider, with the grant.
6. Normalize the error conservatively (`ERROR_CONTRACT.md` §4).

There is no provider search at call time, no retry and no fallback
(`nk_inv_003_provider_failure_is_not_retried_elsewhere`).

## 4. Rules for security-sensitive parameters

1. **No string algorithm selection in the public API.** `Algorithm` is an enum. Strings are parsed only
   at the CLI or configuration edge, through `Algorithm::from_canonical_id`, which is exact.
2. **No nonce parameters.**
3. **No "auto" or "best available" selection.** The caller names the algorithm, or uses the policy's
   explicit default *as a named policy value* (`ctx.policy().default_kem()`,
   `ctx.policy().default_signature()`; `POLICY_ENGINE.md` §3), which is visible (`nokitty policy show`)
   and versioned with the policy.
4. **Verification needs an expected algorithm** (`DIGITAL_SIGNATURES.md` §5).
5. **The signature context is mandatory.** Empty contexts come only through the explicitly named
   constructor.
6. **Private-key export is a separate, explicitly named method** (`export_private_key_pkcs8_seed`).
   It is subject to policy `ExportPrivateKey`.

## 5. API evolution rules

1. `ErrorKind`, `Algorithm` and `Operation` are `#[non_exhaustive]`.
2. Adding an algorithm is additive. It never changes a default without a new policy version.
3. Removing or downgrading an algorithm changes the registry version and needs an ADR.
4. No API takes a provider-specific type.
5. Bindings for other languages, when authorized, wrap this API. They do not reshape it.

## 6. CLI (v0.1)

`nokitty-cli` is owned by Agent 02 for function and by Agent 01 for scaffolding. Commands:

| Command | Function |
|---|---|
| `nokitty providers` | Identity, runtime version, class, and self-tested capabilities of each provider |
| `nokitty policy show [--profile default\|strict]` | Prints the effective policy and the registry version |
| `nokitty registry` | Prints the classification table |
| `nokitty hash --alg <id> [FILE]` | Streaming digest |
| `nokitty sign keygen --alg ml-dsa-65\|ml-dsa-87 --out-key K --out-pub P` | PKCS#8 seed-only PEM (mode 0600, O_EXCL) + SPKI PEM |
| `nokitty sign create --key K --context STR --in FILE --out SIG` | Detached raw signature |
| `nokitty sign verify --alg ID --pub P --context STR --in FILE --sig SIG` | Exit 0 (valid) or 3 (invalid) |
| `nokitty kem keygen --alg ml-kem-768\|ml-kem-1024 --out-key K --out-pub P` | Primitive-level, for interoperability testing |
| `nokitty kem encapsulate --pub P --out-ct CT --out-secret S` | The secret is written to a 0600 file, **never stdout**. Help text states that this is not encryption. |
| `nokitty kem decapsulate --key K --in-ct CT --out-secret S` | As above |

There is no AEAD or file-encryption command in v0.1 (`ENCRYPTED_DATA_FORMATS.md`). Exit codes:

- 0 success;
- 2 usage (CLI parser);
- 3 invalid signature;
- 4 authentication failed;
- 5 policy or authorization denied;
- 6 unsupported;
- 7 invalid input or key;
- 8 resource limit;
- 9 provider failure;
- 10 invalid policy;
- 70 internal.

These come from `ERROR_CONTRACT.md`.

**Key-file permissions (Unix).** The CLI refuses to read a private-key file with any group or other
permission bit set (`mode & 0o077 != 0`) and returns `InvalidKey` with the context
`"private key file permissions too open"`. There is no override flag in v0.1.
