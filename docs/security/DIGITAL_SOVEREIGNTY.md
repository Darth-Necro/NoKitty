# Digital Sovereignty: Measurable Properties and How They Are Verified

| Field | Value |
|---|---|
| Author | Agent 01 role, AI-assisted engineering session. No human has reviewed this document. |
| Status | PROPOSED (pending owner acceptance). Describes tests and scripts that exist in this repository; makes no claim beyond their evidence. |
| Date | 2026-12-09 |
| Covers | `NK-ARCH-010`, hardening item H-5(a) of [OPUS_TO_HAIKU_CONTRACT.md](../development/OPUS_TO_HAIKU_CONTRACT.md), `NK-DEF-004`, `NK-DEF-007` and `NK-DEF-018` (the runtime observations of the assessment commands only), `NK-LONG-010`, `NK-LONG-011`, `NK-LONG-017`, `NK-LONG-019` (scope only), `NK-LONG-022` (see [the traceability annex](../roadmap/NK-LONG_TRACEABILITY.md)) |
| Evidence record | [offline-verification-openssl-3.5.10.txt](../development/evidence/offline-verification-openssl-3.5.10.txt) |
| Maturity | M-0 (see [SECURITY_CLAIMS.md](SECURITY_CLAIMS.md)). Nothing here upgrades that. |

## 1. Scope and non-claims

This document turns the digital-sovereignty principles of the NK-LONGEVITY directive into properties that a
machine can check, states which check establishes which property, and states what no check establishes.

It does **not** claim that NoKitty is secure, private in every environment, or free of network behaviour in
every build. It claims only what section 2 lists, for the platform and workflow stated there. Absence of a
claim means "not established", never "false" (SECURITY_CLAIMS.md section 1).

Adversary model for these checks: accidental and ordinary regressions (a new dependency that carries an HTTP
client, a telemetry call, a convenience feature that spawns a helper program, a configuration file written
behind the user's back) and supply-chain drift in the dependency set. They are **not** designed to expose a
maintainer who deliberately evades observation (for example a binary that detects `ptrace`). That adversary is
the concern of independent review (section 11) and of reproducible builds (work package WP-L9 of the traceability annex, not started).

## 2. Principles, the property tested, and the evidence

| Principle (directive Part 9) | Property that is tested | Verified by | Status of the evidence |
|---|---|---|---|
| Privacy, data ownership: no unnecessary transfer; local processing by default | The CLI makes zero network-class system calls across a workflow that exercises every command, including error paths | Runtime phase 1; static `sovereignty.rs` (imports, linked libraries, sources, dependencies, native symbols) | Recorded run on one platform (section 9) |
| No accounts, no remote authorization, no mandatory service | Identical exit statuses and output digests with and without a network; no access to name-resolution, certificate-store, credential or user-configuration paths | Runtime phases 2 and 3 | Recorded run |
| No telemetry, no hidden state | Nothing is created outside the explicit output paths when `HOME` and the XDG directories are empty and proxy variables point at a dead address; no telemetry or service-client crate in any lock file | Runtime phase 4; static lock tests | Recorded run |
| Technological independence (no commercial AI provider for ordinary operation) | No AI-service client crate in any lock; zero network syscalls (the stronger, behavioural result) | `sovereignty.rs`; runtime phase 1 | Recorded run |
| Verifiability and recoverability: rebuild without the project's infrastructure | A cold `cargo build --release --locked --offline` of the CLI succeeds inside an empty network namespace from the local registry cache | Runtime phase 5 | Recorded run. Bit-for-bit reproducibility is **not** established |
| Portability: standard formats | Keys, signatures and ciphertexts interoperate with the `openssl` command line in both directions | Existing `crates/nokitty-cli/tests/interop.rs` (native, `#[ignore]`d); not re-implemented here | Existing evidence, re-run in the recorded verification. The command line calls the same OpenSSL library that the provider calls, so this is **not** independent interoperability evidence (`NK-LONG-004` stays `NOT_STARTED`) |
| Key ownership: no escrow, no vendor recovery | The command set is closed and contains no export, escrow or recovery command; private keys are written only to the path the user names, mode 0600, never overwritten | CLI help text; `scripts/verify-install.sh`; artifact modes in the runtime workflow | By inspection plus the listed tests. No test searches for "escrow" by name; absence of the feature is the evidence |
| Read-only local assessment (`nokitty assess`; `NK-DEF-004`, `NK-DEF-007`) | Over 7 workflow steps the command makes no path-based call that modifies the file system and no open for writing, opens neither of the two private-key files it is given (their permissions are read by metadata calls only), and leaves its 6 input files and the 2 directories that hold them unchanged (content digest, mode and modification time) | Runtime phases 1 and 2 and the input re-hash; static `the_assessment_crate_contains_no_write_capable_filesystem_or_process_api`; the crate's own `inspection_never_modifies_its_inputs` | Recorded run. The static layer cannot tell which path is opened (mutant M11, section 8). The trace filter `%file` lists calls that take a path; a modifying call made on an already-open descriptor (for example `fchmod`) is not traced, and only the before and after fingerprint of the inputs would show its effect on them |
| Accessibility (core functionality freely usable; plain text) | Fixed output is ASCII with no control or colour sequences; text the program echoes from its arguments cannot inject control or display-altering characters, and file names and PEM labels in `nokitty assess` reports cannot inject control characters, directional overrides, line separators or zero-width characters (section 3, item 4) | `plain_output.rs` | Property of the current output. **Not** an accessibility assessment (section 7) |

## 3. Verification architecture

Two layers, each with controls that prove the detectors can fail.

```text
static layer  (cargo test; no native OpenSSL needed except for the binary inspections)
    Cargo.lock universe == reviewed set (31 packages)       sovereignty.rs  section 4
    no network / telemetry / AI-service crate in ANY lock   sovereignty.rs  walks the whole repository
    product sources: no network, resolver or spawn API      sovereignty.rs  every workspace member
    assessment crate: no write-capable fs / process API     sovereignty.rs
    unsafe code only in nokitty-openssl/src/ffi/            sovereignty.rs  confinement test
    native symbols inside 7 reviewed OpenSSL families       sovereignty.rs  section 5
    binary: no socket / resolver imports (nm -D)            sovereignty.rs  (Linux)
    binary: no libssl / libcurl / resolver NEEDED           sovereignty.rs  (Linux)
    output contract, including assess output                plain_output.rs

runtime layer (scripts/verify-offline.sh; needs OPENSSL_DIR >= 3.5, strace, Linux)
    phase 0  detector controls (each detector fires on known-positive input)
    phase 1  strace -f: network-class and io_uring syscalls over every step
    phase 2  strace -f: one execve per step; denied paths; unreviewed paths;
             no modifying call and no key-file open in the assess steps
    phase 3  empty network namespace: same exit statuses and output digests
    phase 4  empty HOME, XDG and dead proxies: nothing created
    phase 5  cold offline build

controls      scripts/mutation-sovereignty.sh injects 16 violations into a copy of the tree
              scripts/mutation-sovereignty-scanner.py injects 16 defects into the scanners' own
              test-module exclusion and workspace-member control
```

The layers are complementary on purpose. The static layer bounds the code that *can* run, including paths no
test executes. The runtime layer observes what *does* run on the exercised paths and catches what the static
layer cannot see (a read of a denied path, a file opened that must only be inspected, a write outside the working directory, a silent network attempt whose failure is ignored).
Section 8 lists which injected violation each layer catches and which it does not.

## 4. The dependency universe

`Cargo.lock` resolves exactly 31 packages. `the_resolved_dependency_universe_is_exactly_the_reviewed_set`
fails when that set changes, so that every addition must be reviewed against this table before the test is updated. No review of the current set by anyone other than the author of this table is recorded.

The first 14 rows are the set the test was written for. The last 17 rows were added on 2026-12-10, after pull request 16
(which contains pull request 19) merged into `main` and this branch was synchronised with it: two first-party
verification crates (`verification/nokitty-amath`, `verification/nokitty-properties`) and the 15 registry packages of the
dependency closure of `proptest`, which only `nokitty-properties` (a test-only crate) declares, as a dev-dependency. "Test
closure only" in the Class column means that the package is on no normal or build edge of any workspace member:
`cargo tree --locked --workspace --edges normal,build` lists none of the 15, and `cargo tree --locked -p nokitty-cli
--edges normal,build` shows only packages of the original 14. Those packages are compiled by `cargo test` and
`cargo check --all-targets`, not by a build of the product. The numbers in the Review column of the 17 rows are the output
of `tools/review_lock_additions.py` (described below), which was read by the author of this table and by nobody else; the
output and the two `cargo tree` commands are recorded in `docs/development/evidence/post-merge-sync-20261210.txt`.

| Package | Version | Role | Class | Review |
|---|---|---|---|---|
| nokitty-cli | 0.1.0 | CLI binary | first-party, runtime | Sources scanned by `sovereignty.rs` |
| nokitty | 0.1.0 | facade | first-party, runtime | same |
| nokitty-core | 0.1.0 | registry, policy, provider contract | first-party, runtime | same; `#![forbid(unsafe_code)]` |
| nokitty-assess | 0.1.0 | read-only health check of certificates, public keys and key files (`nokitty assess`) | first-party, runtime | Sources scanned by `sovereignty.rs`; no write-capable file-system or process API (static); no modifying call and no key-file open in the traced steps (runtime phase 2) |
| nokitty-openssl | 0.1.0 | provider over OpenSSL | first-party, runtime | same; unsafe confined to `src/ffi/`; native symbols allow-listed (section 5) |
| nokitty-oqs | 0.1.0 | liboqs research provider | first-party, optional (`research-oqs`, never default) | Absent from the default build (`cargo tree`); `scripts/check-no-research.sh` |
| zeroize | 1.9.2 | memory wiping | third-party, runtime | 0 network-API hits, 0 process launches (audit below) |
| openssl-sys | 0.9.118 | FFI declarations for OpenSSL | third-party, runtime | The one text hit is a bindgen blocklist entry for `BIO_gethostbyname`, which *prevents* a binding. 4 `Command::new` calls, all in its build scripts (`bindgen`, `pkg-config`). The binary names no `libssl`, `libcurl` or resolver library in `NEEDED`: `libcrypto`, the C runtime and the loader only |
| libc | 0.2.191 | C library declarations | third-party, runtime | Declares socket and resolver functions for many targets (8 hits, none called by product code). The binary imports none of them (`nm -D` check). 5 `Command::new` calls, all in `build.rs` |
| cc | 1.13.0 | build script helper | third-party, **build-time only** | 0 network-API hits; launches the C compiler (22 `Command::new`) |
| shlex | 2.0.1 | build script helper (via cc) | third-party, build-time only | 0 hits |
| find-msvc-tools | 0.1.17 | Windows toolchain discovery (via cc) | third-party, build-time only | 0 network hits; 3 `Command::new` calls (MSVC tool discovery); compiled on Linux but used by `cc` for MSVC targets (not exercised here) |
| pkg-config | 0.3.34 | build script helper | third-party, build-time only | 0 network hits; launches `pkg-config` (2 `Command::new`) |
| vcpkg | 0.2.15 | build script helper | third-party, build-time only | 0 hits |
| nokitty-amath | 0.1.0 | exact-arithmetic and explicit-state verification models (`verification/nokitty-amath`) | first-party, verification only; no product crate depends on it | Sources scanned by `sovereignty.rs` (a workspace member); its one dependency is `nokitty-core` |
| nokitty-properties | 0.1.0 | property-based tests of `nokitty-core` (`verification/nokitty-properties`) | first-party, test only | same; its one normal dependency is `nokitty-core`; `proptest` is a dev-dependency |
| proptest | 1.12.0 | property-based test runner (pinned `=1.12.0`, default features off, feature `std`) | third-party, **dev-dependency only** (of `nokitty-properties`) | 3 network-API lines, all `use std::net::*` imports in `src/arbitrary/_std/net.rs` (the `Arbitrary` implementations for `std::net` types); 0 process lines; 9 file-API lines, of which the review lists six: a `DirBuilder` import and uses of `OpenOptions`, `File` and `remove_file` in `src/test_runner/`. The repository contains no `proptest-regressions` file |
| autocfg | 1.5.1 | compiler feature probe (build dependency of `num-traits`) | third-party, test closure only; build-time | 0 network-API lines; 7 process lines (`Command::new` on `rustc` to read its version); 3 file-API lines (one `remove_file`; two in its own tests) |
| bitflags | 2.13.2 | bit-flag types (via `proptest`) | third-party, test closure only | 0 hits |
| cfg-if | 1.0.5 | `cfg` macro helper | third-party, test closure only | 0 hits |
| chacha20 | 0.10.2 | ChaCha stream-cipher random-number generator (a dependency of `proptest`) | third-party, test closure only | 0 hits; 1 target-gated dependency table (`x86`, `x86_64`, for `cpufeatures`). Not a NoKitty cryptographic component: no workspace crate depends on it |
| core_detect | 1.0.0 | CPU feature detection (a dependency of `proptest`) | third-party, test closure only | 0 hits |
| cpufeatures | 0.3.1 | CPU feature detection (via `chacha20`) | third-party, test closure only | 0 hits; 4 target-gated dependency tables (`aarch64` on Android, Linux and Apple; `loongarch64` on Linux); depends on `libc` (already in this table) |
| getrandom | 0.4.3 | operating-system random bytes (via `rand`) | third-party, test closure only; has a build script | 0 network-API lines, 0 process lines; 2 file-API lines, the paths `/dev/urandom` and `/dev/random` of its file backend; 11 target-gated dependency tables |
| num-traits | 0.2.19 | numeric traits (via `proptest`) | third-party, test closure only; has a build script (uses `autocfg`) | 0 hits |
| r-efi | 6.0.0 | UEFI protocol definitions, reached through `getrandom` for `target_os = "uefi"` only | third-party, test closure only; not in `cargo tree` on the Linux x86-64 host | 0 hits; licence expression `MIT OR Apache-2.0 OR LGPL-2.1-or-later` |
| rand | 0.10.4 | random-number generation (via `proptest`) | third-party, test closure only | 0 hits |
| rand_core | 0.10.1 | random-number generator traits | third-party, test closure only | 0 hits |
| rand_xorshift | 0.5.0 | xorshift random-number generator (via `proptest`) | third-party, test closure only | 0 hits |
| regex-syntax | 0.8.12 | regular-expression parser (a dependency of `proptest`; the manifest of `nokitty-properties` records that regex support is not used) | third-party, test closure only | 0 hits |
| unarray | 0.1.4 | array construction helper (via `proptest`) | third-party, test closure only | 0 hits |

The same test file also checks every other lock file in the repository. The check walks the tree from the
repository root and reads each `Cargo.lock` it finds (eight at revision `dd95532`: the product lock, the research provider,
the reference model, the provider probes and the recovery model, which were the five when the check was written, and
`fuzz`, `verification/nokitty-bench` and `verification/nokitty-kani`, which pull request 16 added; section 7A of
`docs/development/evidence/post-merge-sync-20261210.txt` shows the test binary opening all eight), skipping `.git` and any Cargo build
directory (recognised by the `CACHEDIR.TAG` file, not by its name). The first version read a list of four
names; section 8.1 records what that missed.

Runtime versus build-time classification comes from `cargo tree --locked -p nokitty-openssl --edges
normal,build`. The textual source audit is reproducible with:

```bash
python3 -I tools/audit_dependency_sources.py
```

That audit is a measurement, not a proof of absence: it does not see macro-generated code or build-script output,
and a declaration of a network function (as in `libc`) is not a call. The proof that the *binary* does not call
them is the import-table test and the system-call trace.

Build-time crates run arbitrary code in `build.rs` on the developer's machine. Phase 5 shows that the real build
completes without a network once the locked sources are cached; it does not show that those scripts never
attempt a connection. `cargo-deny` (sources limited to crates.io, advisories, licenses) is the existing control
on what enters the lock.

When the pin fails because a merge added or removed packages, the review is prepared with

```bash
cargo fetch --locked
python3 -B -I tools/review_lock_additions.py
```

The tool lists, for each added registry package, the lock edges, licence, build script, target-gated dependency tables
and the lines that use networking, process, file or device APIs, and exits 2 when a package is not in the local cache.
It is a reading aid over source text (regular expressions; no macros, no generated code), not a proof, and it does not
edit the pin: a person reads the output and then updates `REVIEWED_UNIVERSE`. `python3 -B -I tools/review_lock_additions.py
--self-test` runs its positive and negative controls. It is not part of `scripts/verify.sh`.

## 5. The native API surface

`nokitty-openssl` binds 68 distinct identifiers (functions, opaque types and constants) from OpenSSL, through
`sys::` paths and through the owned `unsafe extern "C"` block in `src/ffi/mod.rs`:

| Family | Count | Purpose |
|---|---|---|
| `EVP_` | 53 | digests, ciphers, KDFs, key generation, encapsulation, signing |
| `OSSL_PARAM` | 4 | parameter arrays |
| `OSSL_LIB_CTX` | 3 | the private library context |
| `OSSL_PROVIDER` | 3 | loading the `default` provider into that context |
| `OPENSSL_version_` | 3 | the runtime version gate |
| `RAND_bytes_ex` | 1 | randomness |
| `ERR_clear_error` | 1 | error queue hygiene |

`the_provider_ffi_surface_stays_inside_the_reviewed_openssl_families` fails on any identifier outside those
families. A `BIO_`, `SSL_`, `X509_`, `OCSP_`, `OSSL_HTTP_` or `OSSL_STORE_` symbol would therefore need a review
of its I/O behaviour before it can enter. `libcrypto` itself contains network-capable code (socket BIOs, an HTTP
client, OCSP); the claim is that the product cannot reach it through the bound surface, and that the observed
workflow does not touch the network. Reviewing `libcrypto` is outside this repository.

## 6. Runtime observation

`scripts/verify-offline.sh` runs one reference workflow of 26 steps. It exercises each of the 11 command forms
in the CLI help (`hash` from a file and from standard input; `assess` on a clean certificate, a certificate with
weak findings, JSON output, a public key, a missing file, and key files of mode 0600 and 0644), plus error paths
and two failing verifications. Every step has an expected exit status that the script asserts. The same
workflow is used by every phase so that all phases observe the same behaviour; the step list is printed in the
evidence record. Around the `assess` steps the script fingerprints (content digest, mode and modification time) the 6 input
files and the 2 directories that hold them, and requires the 8 fingerprints unchanged afterwards.

| Phase | Mechanism | Establishes | Does not establish |
|---|---|---|---|
| 0 | Positive controls (0a to 0e): a real `connect(2)` to the loopback discard port, a real child program, synthetic hostile trace lines, a changed transcript, and a real writer plus synthetic modifying, open and metadata lines for the write, open and metadata detectors | Each detector fires on known-positive input before it is trusted | Anything about the product |
| 1 | `strace -f -qq -e trace=%network,io_uring_setup,io_uring_enter,io_uring_register` per step; the trace file must be empty; the traced transcript must equal the untraced one | No socket, connect, send, receive, name-resolution transport or io_uring call by the exercised paths | Behaviour on paths the workflow does not exercise |
| 2 | `strace -f -e trace=execve,execveat,%file` per step | Exactly one program launch (the binary itself); no access to resolver, certificate-store, credential, network-configuration or user-state paths; every accessed path is in the reviewed set (loader, `libcrypto`, `openssl.cnf`, `/proc/self/maps`, the named operands). In the `assess` steps additionally: no attempted modification (create, mkdir, unlink, rename, link, chmod, chown, truncate, utime, mknod, extended-attribute change, or an open for writing, whether or not it succeeded) and no open of either key file | Contents read or written; modifications by a child process that is not traced (there is none: one program launch per step) |
| 3 | Same workflow in `unshare -rn` (empty network namespace) | Identical exit status, stdout digest, stderr digest and artifact sizes with only `lo` present: no dependence on remote reachability | A network attempt whose failure the program ignores (phase 1 covers that) |
| 4 | Empty `HOME`, XDG directories, `TMPDIR`; `http_proxy` family pointed at `127.0.0.1:9` | No state or configuration file is created or required; proxy variables have no effect | State written to paths named by the user |
| 5 | Cold `cargo build --release --locked --offline` in the empty namespace | The product can be rebuilt from cached locked sources with no network | Bit-reproducibility of the result; a populated cache requires an earlier online `cargo fetch --locked` |

A phase that cannot run is reported `SKIPPED` and the script exits 77, never 0. A reduced-privilege host
without `unshare -rn` falls back to `sudo -n unshare -n`; if neither works, phases 3 and 5 are skipped and the
run is reported incomplete.

The recorded run, its environment, the binary digest, the distinct path set and the per-phase results are in
[the evidence record](../development/evidence/offline-verification-openssl-3.5.10.txt).

## 7. Plain-text output and accessibility scope

`crates/nokitty-cli/tests/plain_output.rs` verifies, on the real binary:

1. Fixed output (help, version, tables, fixed error text) is ASCII, contains no ESC, carriage return, NUL or
   other control character, has no trailing whitespace, ends in a line feed, and no line exceeds 160
   columns (the longest today is 126, in `policy show`).
2. A failure writes nothing to standard output and its standard-error text begins with `error: `; a success
   writes nothing to standard error.
3. An argument that the program echoes may contain printable non-ASCII characters (a user sees their own
   input) but never a control character or a display-altering format character. The tested set covers C0 and C1
   controls, zero-width and directional marks, bidirectional overrides and isolates, the byte-order mark, and
   the line and paragraph separators. An argument that is not valid UTF-8 cannot panic the program or reach the
   terminal raw. How such an argument is treated is deliberately not asserted: `main` on `main` decodes it
   lossily, and PR #20 refuses it with exit status 2 (its finding F-002). The first version of this test required
   the lossy form and failed on a tree that contained PR #20 (section 8.1, row 4).
4. In `nokitty assess` reports, file names, evidence values and PEM labels read from the input cannot contain
   a C0 or C1 control character (ESC, CR, LF, NUL, DEL included), a line or paragraph separator, a
   bidirectional override or isolate, or a zero-width character (U+200B to U+200D, U+2060, U+FEFF); they appear
   as `\u{..}` escapes, and the JSON report uses `\uXXXX`. The report writer is the one of PR #20 at its head
   `dbe793f`, adopted byte for byte (section 8.1, row 1). **Not asserted by this suite:** that the text report
   writes a backslash as two and that its mapping is injective (two different names never print alike); PR #20's
   unit tests in `report.rs` assert both and run in this tree. **Not covered by either:** the other Unicode
   format characters, which PR #20's own documentation lists as U+2061 to U+2064, variation selectors and tag
   characters, and the soft hyphen U+00AD, which the writer escapes and the oracle of this suite does not look
   for.

Items 3 and 4 were written for the arguments of the original commands. Extending them to `nokitty assess` found
a real defect in already-merged code (section 8.1): file names and PEM labels read from untrusted files were
printed verbatim.

What this supports: screen readers, serial consoles, pipes and log aggregators receive text with no
information carried by colour or cursor control. What it does not support: any statement of assistive-technology
compatibility, readability, localization quality or conformance to an accessibility standard. No assessment by
a person or by an accredited body has been performed. English is the only output language; the Spanish
documentation and glossary work of the directive is not started (traceability annex, `NK-LONG-020`).

## 8. Detector controls

A detector that has never been seen to fire proves nothing. `scripts/mutation-sovereignty.sh` copies the working
tree to a scratch directory, injects each violation below, and requires the named detector to fail for the
stated reason. It first requires the unmutated copy to pass everything. The source scanners skip inline test
modules (section 8.1, row 5); because that exclusion is the one place where a scanner mistake could hide product
code, `scripts/mutation-sovereignty-scanner.py` injects 16 defects (S1 to S14 into the exclusion logic, S15 and S16 into
the workspace-member control of row 6) and requires a scanner test to fail for each.

| Mutant | Violation | Detected by | Not detected by (documented gap) |
|---|---|---|---|
| M1 | `TcpStream::connect` to `127.0.0.1:9` | source scanner; binary import test; runtime phase 1 | |
| M2 | `Command::new("/usr/bin/true")` | source scanner; runtime phase 2 (execve count 2); the binary import test also fires, incidentally, because the spawn path imports socket-pair and message functions | |
| M3 | reads `/etc/resolv.conf` | runtime phase 2 (denied path) | static layer (file paths are not scanned) |
| M4 | writes `~/.nokitty-id` | runtime phase 4 | static layer |
| M5 | `syscall(SYS_socket)` through a raw `unsafe extern` | unsafe-confinement test; runtime phase 1 | import-table test and source scanner (the import is `syscall`) |
| M6 | ANSI escape in help text | `plain_output` | |
| M7 | non-ASCII character in help text | `plain_output` | |
| M8 | OpenSSL network BIO symbol in the provider crate | native-symbol allow-list; source scanner | |
| M9 | `reqwest` added to `Cargo.lock` | universe test; service-crate test | |
| M10 | `nokitty-assess` writes a file | write-capable-API scan; runtime phase 2 (modification detector) | |
| M11 | the key-file check opens the file it must only `stat` | runtime phase 2 (key-file open detector) | static layer (`File::open` is legitimately used for certificates, so only the runtime layer can see which path is opened) |
| M12 | `nokitty-assess` opens a TCP connection (a crate the first source-scan list skipped) | source scanner; binary import test; runtime phase 1 | |
| M13 | text report prints file names without escaping | `plain_output` (hostile file name) | |
| M14 | text report prints PEM labels read from the input without escaping | `plain_output` (hostile file content) | |
| M15 | JSON report escapes only C0 controls and the two separators (the original behaviour) | `plain_output` (JSON escaping) | |
| M16 | `reqwest` locked in `research/recovery-model/Cargo.lock` (a lock the first version of the scan did not name) | lock walk (`no_network_telemetry_or_ai_service_crate_is_locked_anywhere_in_the_repository`) | the first version of the test (section 8.1) |

M3, M4 and M11 show why the runtime layer exists: the static layer cannot see them. M5 shows the opposite limit: a raw `syscall(2)` passes the import-table test and the source scanner and is caught by the unsafe-confinement test and by the runtime layer. In the
recorded campaign the unmutated copy passed everything, the 16 mutants produced 24 detections by the named
layers, the 3 documented static gaps (M3, M4, M11) were each detected at runtime, and no expected detection was
missed. The full output is in the evidence record. The run of `scripts/mutation-sovereignty-scanner.py` is section 7
of the same record: all 16 scanner mutants (S1 to S16) were killed, and the file the script edits was restored byte
for byte (the clone shows no tracked-file change afterwards).

### 8.1 Defects and blind spots found while building these checks

These are negative results of this work, recorded because a reviewer should know which of the checks were
first wrong. The first was in code merged before this work; rows 2 and 3 were blind spots in the checks written
for it; rows 4 and 5 were found by merging the open PR #20 into a scratch copy of this branch and running the
whole test suite (`docs/development/evidence/integration-trial-pr20.txt`), and row 6 by doing the same with PR #19
(`docs/development/evidence/integration-trials-open-prs.txt`). Rows 4 to 6 are mistakes in this work's own tests,
not in those pull requests. Row 7 was found by the continuous-integration run of the pushed branch, not by a local run,
and is also a mistake in this work's own test.

| # | Finding | How it was found | State |
|---|---|---|---|
| 1 | `nokitty assess` printed file names and PEM labels read from untrusted files verbatim. An ESC, BEL, CR or newline in a file name reached the terminal (colour and cursor control, window retitle, forged report lines); the JSON report escaped C0 controls but passed DEL, the C1 controls and bidirectional and zero-width characters. | The tests and the fix arrived in one commit (`abda17d`), so no earlier failing run exists. The recorded run [plain-output-on-main-report.txt](../development/evidence/plain-output-on-main-report.txt) puts `main`'s `report.rs` under the tests of revision `969c3ae` (2026-12-09): 3 of 13 fail with `ESC at byte 192` (file name), `ESC at byte 410` (label read from a file) and `control U+0085 at byte 158` (JSON) | Fixed. Commit `abda17d` fixed it with a stricter writer that also escapes zero-width characters and doubles backslashes. PR #20 fixes the same defect (its finding F-013) in the same function: first with a narrower character set (head `336b7e8`), then in its head `dbe793f` (2026-12-10 23:25 UTC) with six invisible format characters written as escapes and the backslash doubled, which its commit message attributes to the owner's decision D-8 (not verified here). This branch carries PR #20's `report.rs` of `dbe793f` byte for byte, so the two changes cannot conflict (`git diff` of the file against that head is empty), and the list of hostile names holds a name with the zero-width characters. The same tests fail 3 of 13 against the writer of `336b7e8` (negative control, [sync-main-and-report-writer-20261210.txt](../development/evidence/sync-main-and-report-writer-20261210.txt)). M13 to M15 restore each original behaviour and require the tests to fail |
| 2 | The source scan named four crates by hand and silently skipped `nokitty-assess` after it was merged | Merging `main` brought in `nokitty-assess`; reviewing the scan against the workspace members showed it was not scanned (commit `b837ed9`) | Fixed: the scanned directories are derived from the workspace manifest; `every_reviewed_workspace_crate_is_source_scanned` is the control; M12 injects a violation into the formerly skipped crate |
| 3 | The lock-file test read a hard-coded list of four files although it is named "anywhere in the repository". A locked `reqwest` in `research/recovery-model/Cargo.lock` passed all 15 tests | Found by reviewing the test against the files that exist; reproduced on a copy of the tree before the change (all 15 passed), and the same injection fails the corrected test (see the evidence record) | Fixed: the test walks the repository; `the_lock_file_walk_finds_every_known_lock_and_enters_no_build_directory` is the control; M16 |
| 4 | `invalid_utf8_arguments_are_decoded_lossily_and_cannot_panic` required the program to decode a non-UTF-8 argument lossily (the behaviour of `main`). PR #20 changes that behaviour on purpose: the lossy form lets a command read or create a file other than the one named (its finding F-002). Merged with PR #20 the test failed with the new message `argument 1 is not valid UTF-8`, whichever side supplied `report.rs`. | Trial merge of this branch with PR #20 and a full test run (evidence record above) | Fixed: the test is now `invalid_utf8_arguments_cannot_panic_or_reach_the_terminal` and asserts only what both behaviours satisfy: exit status 2, empty standard output, plain-text standard error, no panic |
| 5 | `product_sources_contain_no_network_process_or_resolver_api` flagged `Command::new` in two inline unit tests that PR #20 adds (`fileio.rs` and `keyfile.rs` run `mkfifo`). The scan read whole files, so test-only code counted as product code, and merging PR #20 would have turned the build red | The same trial merge | Fixed: the source scans skip inline test modules (`#[cfg(test)]`, `all(test, ..)`) and nothing else; any shape that is not recognized, and any text whose braces do not balance, stays in the scan. The first draft of the logic let `mod tests;` swallow the next braced item and a control that could not fail had not noticed; the next draft's controls let 6 of 14 deliberate defects of the exclusion logic survive (one was unreachable code, since simplified). Both were corrected before this commit, and `scripts/mutation-sovereignty-scanner.py` now kills 14 of 14 (S1 to S14) |
| 6 | The control of row 2, `every_reviewed_workspace_crate_is_source_scanned`, looked for `crates/<name>/src` for every reviewed crate whose name starts with `nokitty`. The workspace members that PR #16 and PR #19 add live in `verification/`, so the pin update that merging them requires would have turned this control red with a false "sources are not scanned" | Trial merge with PR #19: after the pin update the pre-fix control failed with "nokitty-amath is in the reviewed universe but its sources are not scanned" (`docs/development/evidence/integration-trials-open-prs.txt`, probe at commit `bc304c5`) | Fixed: the control reads each member's package name from its manifest and requires the lock's path packages (minus the research provider) to equal the scanned members; mutants S15 (a member left out of the scan) and S16 (a registry package counted as a path package) are killed |
| 7 | `the_cli_binary_imports_no_socket_or_resolver_entry_points` accepted the import table as parsed only if it listed `malloc` among the undefined dynamic symbols of the CLI binary. A binary built with a sanitizer defines `malloc` itself (the runtime is linked into the executable), so in that build the test failed at its own non-vacuity condition and never reached the network-import assertion | The AddressSanitizer job of the Assurance workflow on the pushed head `c5a9cfd` (run 48652213787, job 149530357648): 16 passed, 1 failed. The 127 names that the job printed include `EVP_DigestInit_ex` and `__libc_start_main`, not `malloc`, and none of the 36 names that the assertion flags. No local step had built the CLI with a sanitizer. The failure reproduces locally with the stable toolchain's bundled sanitizer runtime ([asan-import-table-fix-20261210.txt](../development/evidence/asan-import-table-fix-20261210.txt)) | Fixed at `f8f4600`: the condition names `EVP_DigestInit_ex` (the provider API) and `__libc_start_main` (the C-runtime start-up symbol); both are among the 127 names that the CI job printed. `the_binary_predicates_detect_what_they_are_meant_to_detect` now accepts a sanitizer-shaped import set and a plain one, and rejects an empty set and sets that lack the provider symbol or the runtime symbol. The fixed test passes under the local sanitizer build. The result of CI for the fix is not recorded here |


## 9. Limitations

1. **Platform.** Linux x86-64 only. The ELF, `ptrace` and network-namespace mechanisms are Linux-specific.
   Behaviour on macOS and Windows is not verified. The static source and dependency tests contain no platform-specific code but have been run only on Linux x86-64;
   the binary inspections are compiled only on Linux.
2. **Exercised paths.** Runtime results hold for the reference workflow. Unexercised paths are covered only by
   the static layer.
3. **Trusted environment.** The process loads `libcrypto` and reads its configuration file, so `LD_LIBRARY_PATH`,
   `LD_PRELOAD` and `OPENSSL_CONF` are inputs the program trusts. A hostile environment is outside these checks.
   (The runtime version gate rejects an unaccepted OpenSSL version; it does not validate configuration contents.)
4. **Observer-aware adversary.** See section 1.
5. **Name-based review.** The universe test matches package names. Version integrity is carried by the lock
   file checksums and `cargo-deny`, not by this test.
6. **Textual scanners.** The source scanners are textual and conservative: a forbidden token inside a string
   literal is reported; macro-generated code is not seen. They are bounded by the other layers, not replaced.
7. **No quantitative privacy claim.** Absence of network I/O is not a privacy proof: a program that makes no
   network calls can still write sensitive data to disk. File-content behaviour is outside this document.
8. **Not accessibility, not localization, not usability.** See section 7 and `NK-LONG-018`, `NK-LONG-019`,
   `NK-LONG-020` in the annex.
9. **Lock scan by file name.** The walk reads files named `Cargo.lock`. A dependency list kept in a file with
   another name (a vendored manifest, a generated lock) is not read.
10. **Assessment steps.** The runtime assessment checks cover the 7 `assess` steps of the workflow: two key
    files, certificates with and without findings, a public key, a missing file. Large inputs, symbolic links
    and malformed encodings are covered by the crate's own tests, not by the system-call traces.
11. **Sensitivity of the import-table test to the build.** The test reads the undefined dynamic symbols of the test-profile CLI binary and counts the table as parsed only if it lists `EVP_DigestInit_ex` and `__libc_start_main`. That holds for the default build and, after the fix, for a local sanitizer build; it is not tested for a statically linked C runtime or another C library. If the condition fails, the test fails (finding 7 in section 8.1 is the case that did); it does not pass silently. The sanitizer build of the Assurance workflow uses a pinned nightly toolchain that is not installed in the environment that produced the evidence, so the local sanitizer build is not identical to it.

## 10. Reproduction

Prerequisites: Linux x86-64, the toolchain pinned in `rust-toolchain.toml`, `strace`, `nm` and `readelf`
(binutils), and an OpenSSL in `[3.5.0, 3.6.0)` or `[4.0.0, 4.2.0)` (for example from
`scripts/ci-build-openssl.sh`). One online `cargo fetch --locked` populates the registry cache for phase 5.

```bash
export OPENSSL_DIR=/path/to/openssl-prefix
export LD_LIBRARY_PATH="$OPENSSL_DIR/lib"
cargo test -p nokitty-cli --locked --test sovereignty --test plain_output -- --include-ignored
cargo test -p nokitty-cli --locked --test sovereignty the_provider_ffi_surface -- --nocapture   # section 5 counts
bash scripts/verify-offline.sh
bash scripts/mutation-sovereignty.sh
python3 -B -I scripts/mutation-sovereignty-scanner.py
python3 -I tools/audit_dependency_sources.py
```

The first command also runs inside `cargo test --workspace --locked` (the `#[ignore]`d provider-dependent test
excepted). `scripts/verify.sh` runs the runtime script when `OPENSSL_DIR` and `strace` are available and
prints an explicit note when they are not.

## 11. Open decisions and owner actions

Recorded with alternatives in [ADR-0301](../decisions/ADR-0301-longevity-programme-governance.md):

1. Whether and where `scripts/verify-offline.sh` runs in CI. Adding it changes a workflow file, which is
   owner-controlled; no workflow is modified by this work.
2. Whether macOS and Windows parity is a goal for these properties.
3. Whether the reviewed-universe list and the native-symbol families remain test constants (friction on every
   dependency change, by design) or move to a data file.
4. Independent human review of the properties and of the detectors themselves. Outstanding.

## 12. References

The primary sources for tool behaviour were the tools themselves, read on the verification host. Upstream
manual pages and standards were **not fetched** (the egress policy of the verification host blocks them); they
are named here so a reviewer can check them, and each tool-behaviour statement above was also checked
empirically by a phase 0 control.

| Reference | Used for | How it was checked here |
|---|---|---|
| strace 6.8, `strace -h` | trace filter groups (`%net` listed; `%network` accepted as the same group, confirmed on a control `connect`), `-f`, `-qq`, `-o` | run on the host; control in phase 0 |
| util-linux 2.39.3, `unshare --help` | `-n` (network namespace), `-r` (map root user) | run on the host; interface listing inside and outside the namespace recorded in the evidence |
| Linux `network_namespaces(7)`, `user_namespaces(7)`, `proc(5)` (`/proc/net/dev`) | meaning of a new network namespace; per-namespace `/proc/net` | named, not fetched; the empty-namespace property is checked by listing `/proc/net/dev` inside it |
| GNU binutils `nm`, `readelf` | dynamic symbol and `NEEDED` extraction | run on the host; parser non-vacuity asserted in the tests |
| OpenSSL 3.5 `EVP_*`, `OSSL_PROVIDER_*`, `OSSL_LIB_CTX_*` documentation | meaning of the bound families | named, not fetched; see [FFI_REVIEW.md](FFI_REVIEW.md) for the existing review of the binding |
| [SECURITY_CLAIMS.md](SECURITY_CLAIMS.md), [UNSAFE_INVENTORY.md](UNSAFE_INVENTORY.md), [FFI_REVIEW.md](FFI_REVIEW.md) | maturity levels, unsafe inventory, existing FFI review | repository documents |
| `specifications/ARCHITECTURE_REQUIREMENTS.md` `NK-ARCH-010`; `docs/development/OPUS_TO_HAIKU_CONTRACT.md` H-5(a) | the requirements this work gives executable evidence | repository documents |
