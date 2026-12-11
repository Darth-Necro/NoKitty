# Defensive cryptographic health check (`nokitty assess`)

Status: **implemented, locally verified, experimental.** Not independently reviewed. Requirement identifiers
NK-DEF-001 to NK-DEF-030; evidence in [ACCEPTANCE.md](../../ACCEPTANCE.md). Crate: `crates/nokitty-assess`
([ADR-0201](../decisions/ADR-0201-assessment-crate.md), accepted). Privacy analysis:
[ASSESSMENT_PRIVACY.md](../security/ASSESSMENT_PRIVACY.md).

## 1. Purpose and scope

A person can point NoKitty at a certificate, a public key or a private-key file *they own* and learn, locally
and without handing anything to experimental cryptography: which algorithm and size it declares, whether it
has expired, whether it uses a deprecated algorithm, whether a key file is readable by other accounts, and
which public-key algorithms would need to migrate for post-quantum reasons.

Commands (each takes one or more explicit files; no directory is ever searched):

```
nokitty assess cert    [--format text|json] [--paths show|redact] [--now UNIX] FILE...
nokitty assess pubkey  [--format text|json] [--paths show|redact] [--now UNIX] FILE...
nokitty assess keyfile [--format text|json] [--paths show|redact] [--now UNIX] FILE...
```

`--now` fixes the evaluation time (reproducible reports). The default is the system clock; a wrong clock changes
expiry findings, and each such finding says so.

**Not in scope** (rejected or deferred, with reasons in §8): network scanning, filesystem discovery, dependency
manifest parsing, CBOM output, signature or chain validation, automatic remediation, scoring, a GUI.

## 2. Safety properties (each is tested; see ACCEPTANCE.md)

| Property | Mechanism | Test |
|---|---|---|
| Read-only | No write, rename, chmod or exec call exists in the crate; the only filesystem calls are `symlink_metadata`, `open` (read) and `metadata`. | `inspection_never_modifies_its_inputs` |
| Explicit targets | The API takes a path per target; there is no walker. The CLI rejects zero files. | `usage_errors_exit_two` |
| No network | `nokitty-assess` depends only on `nokitty-core` and `zeroize`; neither uses sockets. | `cargo tree -p nokitty-assess` (§6) |
| Bounded input | 256 KiB per file (`MAX_INPUT_BYTES`), `take(limit+1)` read, at most 16 PEM blocks, DER lengths capped at 3 length octets and checked against the remaining input, no recursion, no allocation sized from input fields. | `file_bounds_and_symlinks`, `deeply_nested_or_huge_lengths...`, truncation/bit-flip test |
| Symlinks and special files refused | `lstat` first. A symbolic link is refused, and so is anything that is not a regular file (FIFO, socket, device, directory), *before* the path is opened, because opening a FIFO that has no writer blocks forever. The opened descriptor must then be the same device and inode. A path swapped for a FIFO between the `lstat` and the `open` can still block; closing that window needs `O_NONBLOCK`, which `std` does not expose. | `file_bounds_and_symlinks`, `a_fifo_or_a_device_is_refused_without_blocking_in_open`, `key_file_permissions` |
| Output safe to print | File names and PEM labels are chosen by whoever supplied the file. Control characters (newline and escape included), DEL, the C1 range, line and paragraph separators, bidirectional formatting characters and six invisible format characters (U+00AD, U+200B to U+200D, U+2060, U+FEFF) are written as `\u{..}` escapes in the text report, and as `\uXXXX` in JSON. The text report writes a backslash as two, so a name that holds the text `\u{1b}` and a name that holds the escape character print differently and the output can be decoded back to the name. Names without a backslash or an unsafe character are unchanged. Not covered: other format characters (for example U+2061 to U+2064, variation selectors, tag characters). A legitimate zero width non-joiner or joiner is shown as an escape. | `reports_cannot_carry_terminal_control_sequences_or_forged_lines`, `invisible_characters_and_backslashes_are_written_out_in_both_report_formats`, `two_names_that_differ_only_in_an_invisible_character_or_a_backslash_print_differently`, `a_hostile_file_name_cannot_inject_terminal_control_sequences`, `invisible_characters_and_backslashes_in_a_file_name_are_written_as_escapes`, `report::tests` |
| Never panics on hostile input | Every truncation of every fixture and every single-byte flip of a synthetic certificate is parsed. | `every_truncation_and_byte_flip_is_handled_without_panic` |
| Private keys not read | PEM blocks whose label contains `PRIVATE KEY`, `SECRET` or `ENCRYPTED` are never base64-decoded; `keyfile` checks never open the file. | `private_key_blocks_are_never_decoded_or_echoed`, `key_file_permissions` |
| Buffers cleared | Input and decoded buffers are zeroized on drop. Best effort: the allocator and OS may retain copies (see SECURITY_LIMITATIONS). | review |

## 3. Findings contract

### 3.1 Fields

`id`, `asset`, `classification`, `severity`, `confidence`, `evidence` (ordered key/value pairs), `standard`,
`explanation`, `remediation`, `limitations`. All are present in both output formats (JSON schema version 1).

### 3.2 Identifiers

Stable `NKA-<area>-<nnn>`. Never renumbered or reused; a withdrawn check keeps its identifier reserved.

| ID | Statement | Class (typical) |
|---|---|---|
| NKA-KEY-001 | RSA modulus under 2048 bits | confirmed, high |
| NKA-KEY-002 | EC curve below 112-bit (confirmed, medium) or exactly 112-bit (potential, low) | |
| NKA-KEY-003 | DSA key | confirmed, medium |
| NKA-KEY-004 | Unclassified public-key algorithm or curve | unsupported, info |
| NKA-SIG-001 | MD2/MD5 signature (informational for a self-signed CA) | confirmed, high |
| NKA-SIG-002 | SHA-1 signature (informational for a self-signed CA) | confirmed, medium |
| NKA-SIG-003 | Unclassified signature algorithm | unsupported, info |
| NKA-SIG-004 | RSASSA-PSS: hash in unparsed parameters | unknown, info |
| NKA-CERT-001 | Expired | confirmed, medium |
| NKA-CERT-002 | Not yet valid | confirmed, low |
| NKA-CERT-003 | Expires within 30 days | potential, low |
| NKA-CERT-004 | Inner and outer signature algorithm differ | confirmed, medium |
| NKA-CERT-005 | notAfter earlier than notBefore | confirmed, low |
| NKA-PQ-001 | Quantum-vulnerable public-key algorithm | informational |
| NKA-PQ-003 | Standardized post-quantum algorithm (FIPS 203/204/205) | informational |
| NKA-KEYFILE-001 | Key file accessible to group or others | potential, high |
| NKA-KEYFILE-002 | Key path is a symbolic link (not followed) | potential, medium |
| NKA-KEYFILE-003 | Parent directory world-writable without sticky bit | potential, low |
| NKA-KEYFILE-004 | Key file could not be inspected | incomplete |
| NKA-KEYFILE-005 | Platform not supported (non-Unix) | unsupported |
| NKA-INPUT-001 | Input could not be parsed (reason in evidence) | incomplete |
| NKA-INPUT-002 | Private-key block present in the file; not decoded | informational |

(`NKA-PQ-002` is reserved and unused.)

### 3.3 Classifications

`confirmed-weakness` (follows from parsed fields), `potential-weakness` (depends on context the tool cannot
see), `informational`, `unsupported-configuration`, `unknown`, `incomplete-inspection`. A report with no
findings states that this is not a statement that the targets are secure.

### 3.4 Exit status

`0` complete inspection, no confirmed or potential weakness at medium or above. `20` at least one such finding.
`21` none, but at least one target was not completely inspected. `2` usage error. (`ERROR_CONTRACT.md` §6 codes
are not reused.) Warnings (findings) and errors (usage) go to stdout and stderr respectively.

## 4. Inspection methodology and its limits

* Parser: a minimal DER reader (`der.rs`): definite, minimal lengths only; no high-tag-number tags. It reads
  `Certificate`, `TBSCertificate` (version, algorithm identifiers, validity, SubjectPublicKeyInfo, and the
  `basicConstraints` extension to recognize a self-signed CA) and `SubjectPublicKeyInfo` (RSA modulus size,
  EC named-curve OID).
* **No signature is verified; no chain is built; no revocation is checked; names, serials and extension values
  are not reported.** A valid-looking certificate may be forged, and a flagged one may be intentional.
* Time follows RFC 5280 §4.1.2.5 (`UTCTime` with the 1950 pivot, `GeneralizedTime`); dates are Zulu only.
* Identifier tables (`oids.rs`) are *reporting* tables, not an algorithm registry and not authorization. An
  identifier not in a table is reported as `unsupported-configuration`; the tool never guesses by proximity
  (`post_quantum_certificate...`, `unsupported_and_unknown...`). Post-quantum identifiers come from
  `nokitty-core`'s registry (FIPS 203/204/205 OIDs).
* Thresholds and their sources: RSA < 2048 bits (NIST SP 800-131A Rev. 2); EC < 112-bit security (same);
  DSA (FIPS 186-5: not approved for signature generation); SHA-1 and MD5/MD2 signatures (SP 800-131A Rev. 2;
  RFC 6151; CA/Browser Forum Baseline Requirements). These were not re-fetched in this session: the egress
  environment is restricted and the standards were cited from the author's knowledge. **Reviewer action:**
  confirm each citation against the primary text before relying on a threshold.
* Self-signed CA exception: a weak hash on a self-signed CA's own signature is reported as informational,
  because clients do not rely on that signature. This is a judgment recorded here so it can be challenged.

## 5. Post-quantum readiness methodology

Question answered: *is this public-key algorithm a standardized post-quantum algorithm, or does its security
rest on integer factorization or (elliptic-curve) discrete logarithms?*

| Class | Members | Basis |
|---|---|---|
| `standardized-post-quantum` | ML-KEM-512/768/1024, ML-DSA-44/65/87, SLH-DSA (all twelve parameter sets) | NIST FIPS 203, 204, 205 (August 2024) |
| `quantum-vulnerable-public-key` | RSA, RSASSA-PSS keys, DSA, EC (any curve), Ed25519, Ed448, X25519, X448 | Shor's algorithm solves factoring and discrete logarithms in polynomial time on a sufficiently large fault-tolerant quantum computer |
| `unknown` | everything else | not classified |

Deliberately **not** done: symmetric algorithms and hash functions are not classified (they are not public-key
algorithms); nothing is scored; no deadline is encoded. NIST IR 8547 sets transition dates. A web search on
2026-12-09 returned secondary reports that a final version was published on 27 October 2026 (replacing the
November 2024 draft), but the primary document was not read and the secondary reports disagreed on details
of the schedule, so the findings cite the report without dates. **Reviewer action:** read
`csrc.nist.gov/pubs/ir/8547/final` and decide whether to add dated guidance. Each finding states that the
threat is projected, not a present-day compromise, and that urgency depends on how long the data or signature
must remain trustworthy (long-lived confidentiality is exposed to "harvest now, decrypt later"; signatures on
already-validated artifacts are not retroactively forgeable).

Replacing a key does not protect data an adversary already captured.

## 6. Reproducing the evidence

```bash
bash scripts/gen-assess-fixtures.sh        # optional: regenerate synthetic fixtures (public objects only)
cargo test -p nokitty-assess --locked      # unit, behavioural, accuracy and privacy tests
cargo test -p nokitty-cli --locked --test assess_cli
cargo tree -p nokitty-assess --locked      # dependency boundary: nokitty-core, zeroize only
cargo run -q -p nokitty-cli -- assess cert --now 1796860800 crates/nokitty-assess/tests/fixtures/rsa1024-sha256.cert.pem
```

## 7. Detection accuracy

`tests/accuracy.rs` scores 24 labelled synthetic inputs (valid, deprecated, expired, malformed,
unsupported, and harmless look-alikes such as a SHA-1 self-signed root). Recorded result: 15 true positives,
0 false positives, 0 false negatives, 24/24 completeness classifications correct.

This is agreement with the specification on a small corpus written by the same author as the checks. It is
**not** an accuracy measurement on real certificates and must not be quoted as one. Known gaps: the corpus has no
real-world certificates beyond seven OpenSSL-generated fixtures, no extensions beyond basicConstraints, no
name-constraint, policy or SCT content, and no certificates from other generators (for example Go, Java,
BoringSSL). Contributions of cited, labelled cases are welcome.

## 8. Rejected, deferred and simplified

| Proposal | Decision | Reason |
|---|---|---|
| Recursive filesystem discovery | Deferred | Violates the explicit-target safety rule; needs a privacy and threat review first. |
| Network scanning / remote TLS inspection | Rejected for this crate | Unauthorized-inspection risk; no defensive need that local files do not meet. |
| Readiness "score" | Rejected | No defensible methodology; the directive forbids arbitrary scores. |
| X.509 parsing via a third-party crate | Rejected | New dependency surface for a few fixed fields; a bounded reader is smaller and fuzzable. Revisit if fields beyond §4 are needed. |
| CBOM (CycloneDX) output | Deferred | Needs Agent 03's approved inventory contract (NK-PRO-011) and owner authorization. |
| Dependency-manifest and configuration inspection | Deferred | Needs a defined input set and a redaction design; separate work package. |
| HTML report, i18n | Deferred | Stable contracts first; JSON and plain text are accessible by construction (no colour dependence). |
| Chain and signature validation | Deferred | Trust decisions belong to the trust architecture (Agent 03). |

## 9. Independent review

None has occurred. Requested before any claim beyond "experimental": a cryptographer's check of §4 thresholds
and §5 citations; a parser review (fuzzing is not yet set up for this crate: **gap**, recorded in ACCEPTANCE.md).

## 10. Using the command: syntax, results and worked examples

Everything in this section was observed on `main` at `1cc83b5` (2026-12-10) with the binary built by
`cargo build --workspace --locked`. The command needs no cryptographic provider, so it runs with any OpenSSL
the build links against, including one that `nokitty providers` refuses.

### 10.1 Syntax as implemented

* `nokitty assess cert|pubkey|keyfile [OPTIONS] FILE...`. At least one `FILE` is required. Any other word
  after `assess` (or none) is a usage error that names the three subcommands.
* Options take the form `--name value`, may appear before or after the files, and may each be given once:
  `--format text|json` (default `text`), `--paths show|redact` (default `show`; `redact` replaces each path
  with `target-N`), `--now UNIX` (integer seconds; default is the system clock).
* Not accepted: `--name=value`, `--` as an end-of-options marker, `--help` after `assess`, and a repeated
  option. Each is a usage error. A file whose name begins with `--` must be written with a path prefix
  (`./--name`).
* Inputs: `cert` reads one DER certificate or a PEM file with up to 16 `CERTIFICATE` blocks; `pubkey` reads
  one DER `SubjectPublicKeyInfo` or PEM `PUBLIC KEY` blocks; `keyfile` reads only the file's metadata
  (Unix permission bits, and the parent directory's) and never opens the file. Each file is limited to
  256 KiB. A PEM block whose label does not match the subcommand is not inspected.
* Output: the report goes to standard output in both formats; usage errors go to standard error with no
  report.

### 10.2 What is and is not evaluated

| Question | Evaluated? |
|---|---|
| Declared public-key algorithm, RSA modulus size, EC named curve | Yes |
| Declared signature algorithm (inner and outer), and whether they agree | Yes, as identifiers only |
| Validity period against `--now` or the system clock | Yes |
| Whether the certificate is a self-issued CA (issuer and subject bytes equal, and `basicConstraints` CA; used only to report a weak hash on such a certificate as informational) | Yes |
| Key-file permission bits and a world-writable parent directory | Yes (`keyfile`, Unix only) |
| The certificate's signature | **No.** No signature is verified. |
| A chain to an issuer or to any trust anchor | **No.** No chain is built; each certificate in a bundle is read on its own. |
| Revocation (CRL, OCSP) | **No.** |
| Host name, subject or issuer identity, subject alternative names, key usage, name constraints | **No.** Not evaluated and not reported. |
| Whether a key file actually holds a key, or matches a certificate | **No.** |

`nokitty assess` therefore inspects certificate and key *files*. It does not validate trust: a report with
exit status 0 does not mean that a certificate is authentic, issued by whom it names, unrevoked or right for
a given host.

### 10.3 What the result means

A *finding* is one statement about one selected file, with the evidence it rests on (§3). Its classification
says how far it goes: `confirmed-weakness` follows from the parsed fields alone; `potential-weakness` depends
on context the tool cannot see; `informational` asks for no action (every RSA, EC or EdDSA key produces
`NKA-PQ-001`); `incomplete-inspection` means the file was not assessed, and the absence of other findings for
it means nothing.

| Exit status | Meaning | Observed with |
|---|---|---|
| 0 | Every target was inspected completely, and no confirmed or potential weakness is at medium severity or above. Informational and low-severity findings may be present. | §10.4 (a) |
| 20 | At least one confirmed or potential weakness at medium severity or above. This takes precedence over 21 when both apply. | §10.4 (b) |
| 21 | No such weakness, but at least one target was not completely inspected: missing or unreadable file, directory, symbolic link, file over 256 KiB, undecodable or mislabelled PEM, malformed DER. For `keyfile`, a symbolic link is instead the medium finding `NKA-KEYFILE-002` and gives 20. | §10.4 (c) |
| 2 | Usage error. No file is read. | §10.4 (d) |

Corrected defect: on `1cc83b5` a FIFO (named pipe) with no writer given to `assess cert` or `assess pubkey`
blocked the process (`timeout 5 nokitty assess cert <fifo>` ended with status 124). Pull request #20, merged to
`main` on 2026-12-10, checks the file type before opening. Re-observed on the merge of `main` at `367e20a` into
this branch: the same command returns at once with `NKA-INPUT-001`, `reason = not-a-regular-file`, status 21.

### 10.4 Worked examples with repository fixtures

Run from the repository root; `nokitty` stands for `target/debug/nokitty` or an installed binary. Example
(a) is the complete output. In (b) and (c) a line of `...` stands for report lines that (a) already shows.
`assess` performs no cryptographic operation and loads no provider; the cryptographic commands of the CLI
delegate every primitive to OpenSSL.

(a) A certificate with no weakness finding (`rsa2048-sha256.cert.pem`). No repository certificate fixture
produces an empty report, because each uses a quantum-vulnerable key and so carries the informational
`NKA-PQ-001`.

```console
$ nokitty assess cert --now 1796860800 crates/nokitty-assess/tests/fixtures/rsa2048-sha256.cert.pem
NoKitty cryptographic health check (read-only, local)
Nothing was modified, transmitted or executed.
Evaluated at: 1796860800 (Unix seconds)

Targets inspected: 1
  - crates/nokitty-assess/tests/fixtures/rsa2048-sha256.cert.pem [certificate] objects=1 inspection=complete

[INFO] NKA-PQ-001 (informational, confidence high)
  asset:       crates/nokitty-assess/tests/fixtures/rsa2048-sha256.cert.pem
  evidence:    algorithm_oid = 1.2.840.113549.1.1.1
  evidence:    quantum_class = quantum-vulnerable-public-key
  evidence:    signature_algorithm = sha256WithRSAEncryption
  evidence:    signature_quantum_class = quantum-vulnerable-public-key
  standard:    NIST IR 8547 (transition to post-quantum cryptography); FIPS 203, 204, 205
  why:         The certificate's public key relies on factoring or discrete logarithms, which Shor's algorithm would solve on a sufficiently large fault-tolerant quantum computer. No such computer is known to exist today, so this is not a present-day compromise. It matters in proportion to how long the protected data or signature must stay trustworthy.
  what to do:  No change is required to this object today. Record where it is used, check whether your software and certificate authority can support the standardized post-quantum algorithms, and schedule migration according to your data's required lifetime.
  limits:      Classification of the algorithm only. It is not a score, does not say the key is misused, and says nothing about symmetric algorithms or hashes.

Summary: 1 finding(s).
This report is automated analysis of the selected inputs only. It is not an audit or certification.
$ echo $?
0
```

(b) A certificate with a confirmed weakness (`rsa1024-sha256.cert.pem`). The report has the same header and
also the `NKA-PQ-001` finding shown in (a).

```console
$ nokitty assess cert --now 1796860800 crates/nokitty-assess/tests/fixtures/rsa1024-sha256.cert.pem
...
[HIGH] NKA-KEY-001 (confirmed-weakness, confidence high)
  asset:       crates/nokitty-assess/tests/fixtures/rsa1024-sha256.cert.pem
  evidence:    algorithm_oid = 1.2.840.113549.1.1.1
  evidence:    rsa_modulus_bits = 1024
  standard:    NIST SP 800-131A Rev. 2 (RSA below 112-bit strength, i.e. under 2048 bits, is not acceptable)
  why:         The RSA modulus is 1024 bits. Keys this small are within reach of well-resourced attackers using classical factoring.
  what to do:  Replace the key with RSA of at least 3072 bits, or with an elliptic-curve key, and reissue certificates that depend on it.
  limits:      Based on the algorithm and size the object declares. No signature was verified, no chain was built, and how the key is used was not observed.
...
Summary: 2 finding(s).
$ echo $?
20
```

(c) An incomplete inspection: a certificate file given to the public-key check.

```console
$ nokitty assess pubkey crates/nokitty-assess/tests/fixtures/ec-p256.cert.pem
...
Targets inspected: 1
  - crates/nokitty-assess/tests/fixtures/ec-p256.cert.pem [public-key] objects=0 inspection=INCOMPLETE

[LOW] NKA-INPUT-001 (incomplete-inspection, confidence high)
  asset:       crates/nokitty-assess/tests/fixtures/ec-p256.cert.pem
  evidence:    reason = pem-label-does-not-match-requested-check
  standard:    NoKitty assessment methodology, docs/development/ASSESSMENT.md section 2
  why:         The input could not be parsed as the expected object, so it was not assessed. The absence of other findings for it means nothing.
  what to do:  Check that the file is a single DER or PEM certificate or public key and is not truncated or corrupted.
  limits:      The parser is intentionally strict about structure and bounded in size; unusual but valid encodings may be reported here.

Summary: 1 finding(s).
This report is automated analysis of the selected inputs only. It is not an audit or certification.
$ echo $?
21
```

A path that does not exist gives the same finding with `reason = not-found`, and a directory gives
`reason = not-a-regular-file`; both exit with 21.

(d) Usage errors.

```console
$ nokitty assess cert
error: at least one FILE is required (no directory is searched)
$ echo $?
2
$ nokitty assess cert --format xml x
error: unknown --format "xml"
$ echo $?
2
```
