#!/usr/bin/env bash
# Mutation controls for the sovereignty detectors (NK-LONG-010/011/022; docs/security/DIGITAL_SOVEREIGNTY.md
# section 8). A detector that has never been seen to fire proves nothing, so this script injects each violation
# the detectors exist for into a COPY of the working tree and checks that the named detector fails. The working
# tree is never modified. Static detectors are the tests in crates/nokitty-cli/tests/sovereignty.rs and
# plain_output.rs; runtime detectors are the phases of scripts/verify-offline.sh.
#
# A mutant that a layer is documented not to catch is reported as a GAP, not as a pass: the gaps are the
# stated limits of each layer.
#
# The runtime script runs with NOKITTY_SKIP_BUILD=1 here: this script looks for failing phases only, and the
# cold offline build (phase 5) would be repeated for every mutant without being able to detect any of them.
#
# Usage: OPENSSL_DIR=<prefix of OpenSSL >= 3.5> scripts/mutation-sovereignty.sh
# Exit status: 0 if every expected detection occurred (gaps are listed, not failures); 1 otherwise.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
: "${OPENSSL_DIR:?set OPENSSL_DIR to an OpenSSL >= 3.5 install prefix}"
export LD_LIBRARY_PATH="$OPENSSL_DIR/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export PATH="$OPENSSL_DIR/bin:$PATH"
export NOKITTY_SKIP_BUILD=1
for t in python3 tar awk strace; do command -v "$t" >/dev/null || { echo "FAIL: required tool not found: $t" >&2; exit 1; }; done

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
copy="$work/tree"; mkdir -p "$copy"
(cd "$ROOT" && tar --exclude=./target --exclude=./.git -cf - .) | tar -xf - -C "$copy"
export CARGO_TARGET_DIR="$work/target"
MAIN=crates/nokitty-cli/src/main.rs
LIB=crates/nokitty-cli/src/lib.rs
OSSL=crates/nokitty-openssl/src/lib.rs
ASSESS_LIB=crates/nokitty-assess/src/lib.rs
ASSESS_PERMS=crates/nokitty-assess/src/perms.rs
ASSESS_REPORT=crates/nokitty-assess/src/report.rs
BIN="$CARGO_TARGET_DIR/debug/nokitty"
mismatches=0

restore() { for f in "$@"; do cp "$ROOT/$f" "$copy/$f"; done; }
patch() { # <file in copy> <old> <new>   (exactly one occurrence required)
  python3 - "$copy/$1" "$2" "$3" <<'EOF' || { echo "FAIL: patch did not apply to $1" >&2; exit 1; }
import sys
p, old, new = sys.argv[1:4]
s = open(p).read()
assert s.count(old) == 1, f"{p}: expected exactly one occurrence of {old!r}, found {s.count(old)}"
open(p, "w").write(s.replace(old, new))
EOF
}
inject_main() { patch "$MAIN" 'fn main() -> ExitCode {' "fn main() -> ExitCode {
$1"; }

# Names of failing tests in a cargo test target, run inside the copy.
failing_tests() {
  local out; out="$(cd "$copy" && cargo test -p nokitty-cli --locked --test "$1" 2>&1)"
  printf '%s\n' "$out" | awk '/^test .* FAILED$/ {print $2}'
  printf '%s\n' "$out" | grep -q 'could not compile' && echo "__compile_error__"
  return 0
}
# The runtime script is run once per mutant; its output is kept so that both the failing phase and the
# reason it gives can be checked (a phase that fails for an unrelated reason is not a detection).
run_runtime() { RT_OUT="$(NOKITTY_BIN="$BIN" bash "$copy/scripts/verify-offline.sh" 2>&1)"; }
failing_phases() { printf '%s\n' "$RT_OUT" | awk '/^  [0-9] .* FAIL +/ {print $1}' | sort -u | tr '\n' ' '; }

expect_static() { # <mutant> <test target> <test-name-substring>  [must fail]
  local m="$1" target="$2" want="$3" got
  got="$(failing_tests "$target" | tr '\n' ' ')"
  case "$got" in
    *"$want"*) printf '  DETECTED  %-22s static  %s: %s\n            all failing tests in %s: [%s]\n' "$m" "$target" "$want" "$target" "${got% }" ;;
    *) printf '  MISSED    %-22s static  %s: expected %s to fail, failing: [%s]\n' "$m" "$target" "$want" "$got"; mismatches=$((mismatches + 1)) ;;
  esac
}
expect_static_gap() { # <mutant> <test target> : the static layer is documented not to catch this
  local m="$1" target="$2" got
  got="$(failing_tests "$target" | tr '\n' ' ')"
  if [ -z "$got" ]; then printf '  GAP       %-22s static  %s passes (documented limit of the static layer)\n' "$m" "$target"
  else printf '  note      %-22s static  %s now fails [%s]: update the documented limits\n' "$m" "$target" "$got"; fi
}
expect_runtime() { # <mutant> <phase number> <phase name> <regex that the failure output must match>
  local m="$1" want="$2" name="$3" reason="$4" got
  run_runtime
  got="$(failing_phases)"
  case " $got " in
    *" $want "*)
      if printf '%s\n' "$RT_OUT" | grep -Eq "$reason"; then
        printf '  DETECTED  %-22s runtime phase %s (%s): %s\n' "$m" "$want" "$name" "$(printf '%s\n' "$RT_OUT" | grep -E "$reason" | head -1 | sed 's/^ *//' | cut -c1-110)"
      else
        printf '  MISSED    %-22s runtime phase %s failed, but not for the expected reason /%s/\n' "$m" "$want" "$reason"; mismatches=$((mismatches + 1))
      fi ;;
    *) printf '  MISSED    %-22s runtime phase %s (%s): failing phases: [%s]\n' "$m" "$want" "$name" "$got"; mismatches=$((mismatches + 1)) ;;
  esac
}

echo "==> Unmutated copy (control): every detector must pass"
base_static="$(failing_tests sovereignty)$(failing_tests plain_output)"
run_runtime; base_runtime="$(failing_phases)"
if [ -z "$base_static" ] && [ -z "$base_runtime" ]; then echo "  control: no static test fails and no runtime phase fails"
else echo "  FAIL: the unmutated copy already fails: static [$base_static] runtime [$base_runtime]"; exit 1; fi

echo; echo "==> M1 net-connect: the binary opens a TCP connection to the loopback discard port"
inject_main '    let _ = std::net::TcpStream::connect("127.0.0.1:9");'
expect_static  M1-net-connect sovereignty product_sources_contain_no_network_process_or_resolver_api
expect_static  M1-net-connect sovereignty the_cli_binary_imports_no_socket_or_resolver_entry_points
expect_runtime M1-net-connect 1 "network system calls" 'network-class system calls in: *[a-z]'

restore "$MAIN"

echo; echo "==> M2 spawn-child: the binary launches another program"
inject_main '    let _ = std::process::Command::new("/usr/bin/true").status();'
expect_static  M2-spawn-child sovereignty product_sources_contain_no_network_process_or_resolver_api
expect_runtime M2-spawn-child 2 "program launch" 'FAIL: step [a-z-]+ made [2-9][0-9]* execve calls'

restore "$MAIN"

echo; echo "==> M3 read-resolver-config: the binary reads /etc/resolv.conf"
inject_main '    let _ = std::fs::read("/etc/resolv.conf");'
expect_static_gap M3-read-resolv-conf sovereignty
expect_runtime    M3-read-resolv-conf 2 "denied path" 'accessed a denied path: /etc/resolv.conf'

restore "$MAIN"

echo; echo "==> M4 hidden-state: the binary writes an identifier file under HOME"
inject_main '    if let Ok(h) = std::env::var("HOME") { let _ = std::fs::write(format!("{h}/.nokitty-id"), "x"); }'
expect_static_gap M4-hidden-state sovereignty
expect_runtime    M4-hidden-state 4 "hidden state" 'files created under the empty HOME'

restore "$MAIN"

echo; echo "==> M5 raw-syscall: the binary opens a socket through syscall(2), bypassing the import-table and token checks"
patch "$MAIN" 'use std::io::{self, Write};' '#![allow(unsafe_code)]
use std::io::{self, Write};
unsafe extern "C" { fn syscall(n: i64, ...) -> i64; }'
inject_main '    unsafe { syscall(41, 2, 1, 0); }'
expect_static     M5-raw-syscall sovereignty unsafe_code_is_confined_to_the_owned_ffi_module
expect_runtime    M5-raw-syscall 1 "network system calls" 'network-class system calls in: *[a-z]'

restore "$MAIN"

echo; echo "==> M6 ansi-output: help text starts with a colour escape"
patch "$LIB" 'let _ = writeln!(out, "{PROJECT_NAME} {VERSION}");' 'let _ = writeln!(out, "\u{1b}[1m{PROJECT_NAME} {VERSION}\u{1b}[0m");'
expect_static M6-ansi-output plain_output help_and_version_are_plain_text_on_stdout_only
restore "$LIB"

echo; echo "==> M7 non-ascii-output: help text contains a non-ASCII character"
patch "$LIB" 'let _ = writeln!(out, "{TAGLINE}");' 'let _ = writeln!(out, "{TAGLINE} \u{2713}");'
expect_static M7-non-ascii-output plain_output help_and_version_are_plain_text_on_stdout_only
restore "$LIB"

echo; echo "==> M8 ffi-network-symbol: the provider crate source references an OpenSSL network BIO"
printf '\nconst _MUTANT: &str = "sys::BIO_new_connect";\n' >>"$copy/$OSSL"
expect_static M8-ffi-network-symbol sovereignty the_provider_ffi_surface_stays_inside_the_reviewed_openssl_families
restore "$OSSL"

echo; echo "==> M9 lock-network-crate: a network crate appears in the resolved dependency set"
# The test binaries read Cargo.lock at run time, so the lock can be edited after they are built.
(cd "$copy" && cargo test -p nokitty-cli --locked --test sovereignty --no-run >/dev/null 2>&1)
test_bin="$(ls -t "$CARGO_TARGET_DIR"/debug/deps/sovereignty-* 2>/dev/null | grep -v '\.d$' | head -1)"
printf '\n[[package]]\nname = "reqwest"\nversion = "0.12.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n' >>"$copy/Cargo.lock"
got="$("$test_bin" 2>&1 | awk '/^test .* FAILED$/ {print $2}' | tr '\n' ' ')"
for want in the_resolved_dependency_universe_is_exactly_the_reviewed_set no_network_telemetry_or_ai_service_crate_is_locked_anywhere_in_the_repository; do
  case "$got" in
    *"$want"*) printf '  DETECTED  %-22s static  sovereignty: %s\n' M9-lock-network-crate "$want" ;;
    *) printf '  MISSED    %-22s static  sovereignty: expected %s to fail, failing: [%s]\n' M9-lock-network-crate "$want" "$got"; mismatches=$((mismatches + 1)) ;;
  esac
done
restore Cargo.lock


echo; echo "==> M10 assess-writes: the read-only assessment crate writes a file"
patch "$ASSESS_LIB" 'pub fn inspect(report: &mut Report, kind: Kind, path: &Path) {' 'pub fn inspect(report: &mut Report, kind: Kind, path: &Path) {
    let _ = std::fs::write("nokitty-assess-mutant.txt", b"x");'
expect_static  M10-assess-writes sovereignty the_assessment_crate_contains_no_write_capable_filesystem_or_process_api
expect_runtime M10-assess-writes 2 "launch and file access" 'attempted to modify the filesystem'

restore "$ASSESS_LIB"

echo; echo "==> M11 assess-opens-keyfile: the key-file check opens the file it must only stat"
patch "$ASSESS_PERMS" '    use std::os::unix::fs::PermissionsExt;
    let mut out = Vec::new();' '    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::File::open(path);
    let mut out = Vec::new();'
# File::open is on the static allow-list because certificate inspection legitimately uses it; only the runtime
# layer can tell which path is opened.
expect_static_gap M11-assess-opens-keyfile sovereignty
expect_runtime    M11-assess-opens-keyfile 2 "launch and file access" 'opened the key file'

restore "$ASSESS_PERMS"

echo; echo "==> M12 assess-net-connect: the assessment crate opens a TCP connection (a crate the first source-scan list skipped)"
patch "$ASSESS_LIB" 'pub fn inspect(report: &mut Report, kind: Kind, path: &Path) {' 'pub fn inspect(report: &mut Report, kind: Kind, path: &Path) {
    let _ = std::net::TcpStream::connect("127.0.0.1:9");'
expect_static  M12-assess-net-connect sovereignty product_sources_contain_no_network_process_or_resolver_api
expect_static  M12-assess-net-connect sovereignty the_cli_binary_imports_no_socket_or_resolver_entry_points
expect_runtime M12-assess-net-connect 1 "network system calls" 'network-class system calls in: *[a-z]'

restore "$ASSESS_LIB"

echo; echo "==> M13 assess-unescaped-path: the text report prints file names without escaping"
patch "$ASSESS_REPORT" '"  asset:       {}", esc(&f.asset));' '"  asset:       {}", f.asset);'
expect_static M13-assess-unescaped-path plain_output a_hostile_file_name_cannot_reach_the_terminal_through_assess

restore "$ASSESS_REPORT"

echo; echo "==> M14 assess-unescaped-label: evidence values (PEM labels read from the input) are printed without escaping"
patch "$ASSESS_REPORT" '"  evidence:    {} = {}", esc(k), esc(v));' '"  evidence:    {} = {}", esc(k), v);'
expect_static M14-assess-unescaped-label plain_output hostile_text_read_from_a_file_cannot_reach_the_terminal_through_assess

restore "$ASSESS_REPORT"

echo; echo "==> M15 assess-json-c1: the JSON report escapes only the C0 controls and the two separators (the original behaviour)"
patch "$ASSESS_REPORT" 'c if (c as u32) < 0x20 || display_unsafe(c) => {' "c if (c as u32) < 0x20 || c == '\u{2028}' || c == '\u{2029}' => {"
expect_static M15-assess-json-c1 plain_output assess_json_escapes_control_and_display_altering_characters

restore "$ASSESS_REPORT"

echo; echo "==> M16 lock-network-crate-in-a-research-lock: a network crate is locked in a standalone workspace that the first version of the scan did not name"
# The first version of the lock test read a hard-coded list of four lock files. A locked `reqwest` in the lock
# of research/recovery-model, added later, passed every test; the scan now walks the whole repository.
(cd "$copy" && cargo test -p nokitty-cli --locked --test sovereignty --no-run >/dev/null 2>&1)
test_bin="$(ls -t "$CARGO_TARGET_DIR"/debug/deps/sovereignty-* 2>/dev/null | grep -v '\.d$' | head -1)"
printf '\n[[package]]\nname = "reqwest"\nversion = "0.12.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n' >>"$copy/research/recovery-model/Cargo.lock"
got="$("$test_bin" 2>&1 | awk '/^test .* FAILED$/ {print $2}' | tr '\n' ' ')"
want=no_network_telemetry_or_ai_service_crate_is_locked_anywhere_in_the_repository
case "$got" in
  *"$want"*) printf '  DETECTED  %-22s static  sovereignty: %s\n' M16-research-lock "$want" ;;
  *) printf '  MISSED    %-22s static  sovereignty: expected %s to fail, failing: [%s]\n' M16-research-lock "$want" "$got"; mismatches=$((mismatches + 1)) ;;
esac
restore research/recovery-model/Cargo.lock

echo
if [ "$mismatches" -eq 0 ]; then echo "mutation-sovereignty.sh: every expected detection occurred"; exit 0; fi
echo "mutation-sovereignty.sh: $mismatches expected detection(s) did not occur"; exit 1
