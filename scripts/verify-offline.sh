#!/usr/bin/env bash
# Runtime verification of NK-ARCH-010 / H-5(a) and NK-LONG-010, NK-LONG-011, NK-LONG-022
# (docs/security/DIGITAL_SOVEREIGNTY.md). Observes the real CLI binary executing a real workflow against
# the pinned native OpenSSL; the static counterpart is crates/nokitty-cli/tests/sovereignty.rs.
#
# Phases (each ends PASS, FAIL or SKIPPED; a skipped phase is never counted as a pass):
#   0  detector controls   Each detector is shown to fire on a known-positive input before it is trusted.
#   1  network syscalls    strace -f -e trace=%network on every workflow step: the trace must be empty. The
#                          io_uring calls are traced too: io_uring can perform socket operations without a
#                          connect(2) in the trace.
#   2  program launch/file strace -f on every step: exactly one execve (the binary itself, no child program);
#                          no access to name-resolution, certificate-store, credential or network-config
#                          paths; every accessed path is in the reviewed set. For the `assess` steps (the
#                          read-only health check, NK-DEF-004/018): no system call that modifies the
#                          filesystem or opens a file for writing, the input files unchanged afterwards, and
#                          the key file examined through metadata only (never opened).
#   3  offline equivalence The workflow in an empty network namespace (only `lo`) yields the same exit
#                          statuses and the same stdout/stderr digests as in the normal environment.
#   4  hidden state        With an empty HOME, empty XDG directories and dead proxy variables, nothing is
#                          created outside the explicit output paths.
#   5  offline build       A cold `cargo build --release --locked --offline` of the CLI succeeds inside the
#                          empty network namespace from the local registry cache (the product can be rebuilt
#                          without any network once its locked sources are on disk; run `cargo fetch
#                          --locked` once while online to populate the cache).
#
# Usage: OPENSSL_DIR=<prefix of OpenSSL in [3.5.0,3.6.0) or [4.0.0,4.2.0)> scripts/verify-offline.sh
#   NOKITTY_BIN=<path>   use this binary instead of building target/release/nokitty
#   NOKITTY_NETNS_MODE=auto|unprivileged|sudo   which namespace mechanism phases 3 and 5 use (default auto:
#                        unshare -rn, then sudo -n unshare -n)
#   NOKITTY_SKIP_BUILD=1 report phase 5 (the cold offline build) as SKIPPED, which makes the script exit 77.
#                        Used by scripts/mutation-sovereignty.sh, which looks only for failing phases.
# Exit status: 0 = every phase PASS; 1 = at least one FAIL; 77 = no FAIL but at least one SKIPPED.
# Requires Linux, strace, and for phase 3 either unprivileged user namespaces (unshare -rn) or sudo -n.
set -euo pipefail

SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"

# ---------------------------------------------------------------------------------------------------
# Reference workflow. Prints one transcript line per step. Used by every phase so that all phases observe
# the same behaviour. Environment: NK_TRACE_MODE (net|file|unset) and NK_TRACE_DIR select tracing.
# ---------------------------------------------------------------------------------------------------
workflow() {
  local bin="$1" wd="$2" logs="$3"
  mkdir -p "$wd" "$logs"
  printf 'abc' >"$wd/abc.txt"
  printf 'pot pie' >"$wd/msg"
  printf 'cat' >"$wd/msg2"

  step() { # <label> <expected-exit> <args...>
    local label="$1" want="$2"; shift 2
    local rc=0 in="${NK_STDIN:-/dev/null}"
    case "${NK_TRACE_MODE:-}" in
      net)  strace -f -qq -s 4096 -o "$NK_TRACE_DIR/$label.net.trace" -e trace=%network,io_uring_setup,io_uring_enter,io_uring_register \
              "$bin" "$@" <"$in" >"$logs/$label.out" 2>"$logs/$label.err" || rc=$? ;;
      file) strace -f -qq -s 4096 -o "$NK_TRACE_DIR/$label.file.trace" -e trace=execve,execveat,%file \
              "$bin" "$@" <"$in" >"$logs/$label.out" 2>"$logs/$label.err" || rc=$? ;;
      *)    "$bin" "$@" <"$in" >"$logs/$label.out" 2>"$logs/$label.err" || rc=$? ;;
    esac
    if [ "$rc" -ne "$want" ]; then
      echo "FAIL: step $label: expected exit $want, got $rc" >&2
      sed 's/^/  stderr: /' "$logs/$label.err" >&2
      exit 1
    fi
    # Digests are taken after the work-directory path is replaced, so that transcripts of runs in different
    # directories are comparable byte for byte.
    printf 'step=%s rc=%s stdout=%s stderr=%s\n' "$label" "$rc" \
      "$(sed "s#$wd#<WD>#g" "$logs/$label.out" | sha256sum | cut -c1-16)" \
      "$(sed "s#$wd#<WD>#g" "$logs/$label.err" | sha256sum | cut -c1-16)"
  }
  artifact() { # <name>: mode and size of a file the program wrote
    printf 'artifact=%s mode=%s size=%s\n' "$1" "$(stat -c %a "$wd/$1")" "$(stat -c %s "$wd/$1")"
  }

  step version               0 --version
  step help                  0 --help
  step usage-error           2 --no-such-flag
  step registry              0 registry
  step policy-default        0 policy show
  step policy-strict         0 policy show --profile strict
  step providers             0 providers
  step hash-kat              0 hash --alg sha-256 "$wd/abc.txt"
  grep -q 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad' "$logs/hash-kat.out" \
    || { echo "FAIL: SHA-256 known answer for 'abc' not produced" >&2; exit 1; }
  NK_STDIN="$wd/abc.txt" step hash-stdin 0 hash --alg sha-256
  grep -q 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad' "$logs/hash-stdin.out" \
    || { echo "FAIL: SHA-256 known answer for 'abc' not produced from standard input" >&2; exit 1; }
  step hash-unknown-alg      6 hash --alg no-such-algorithm "$wd/abc.txt"
  step hash-missing-file     7 hash --alg sha-256 "$wd/does-not-exist"
  step sign-keygen           0 sign keygen --alg ml-dsa-65 --out-key "$wd/k.pem" --out-pub "$wd/p.pem"
  artifact k.pem; artifact p.pem
  step sign-create           0 sign create --key "$wd/k.pem" --context ctx --in "$wd/msg" --out "$wd/sig"
  artifact sig
  step sign-verify           0 sign verify --alg ml-dsa-65 --pub "$wd/p.pem" --context ctx --in "$wd/msg" --sig "$wd/sig"
  step sign-wrong-context    3 sign verify --alg ml-dsa-65 --pub "$wd/p.pem" --context other --in "$wd/msg" --sig "$wd/sig"
  step sign-tampered-message 3 sign verify --alg ml-dsa-65 --pub "$wd/p.pem" --context ctx --in "$wd/msg2" --sig "$wd/sig"
  step kem-keygen            0 kem keygen --alg ml-kem-768 --out-key "$wd/kk.pem" --out-pub "$wd/kp.pem"
  artifact kk.pem; artifact kp.pem
  step kem-encapsulate       0 kem encapsulate --pub "$wd/kp.pem" --out-ct "$wd/ct" --out-secret "$wd/s1"
  step kem-decapsulate       0 kem decapsulate --key "$wd/kk.pem" --in-ct "$wd/ct" --out-secret "$wd/s2"
  artifact ct; artifact s1; artifact s2
  cmp -s "$wd/s1" "$wd/s2" || { echo "FAIL: KEM shared secrets differ" >&2; exit 1; }
  echo "check=kem-shared-secrets-equal"

  # The read-only health check on synthetic public fixtures and on two placeholder key files (a PEM-looking
  # body that is not a key; the check must never open it). --now fixes the clock so reports are reproducible.
  local fixtures now=1796860800
  fixtures="$(cd "$(dirname "$SELF")/.." && pwd)/crates/nokitty-assess/tests/fixtures"
  mkdir -p "$wd/fx" "$wd/kf"
  cp "$fixtures/ec-p256.cert.pem" "$fixtures/rsa1024-sha256.cert.pem" "$fixtures/rsa2048-sha1.cert.pem" \
     "$fixtures/ed25519.pub.pem" "$wd/fx/"
  printf -- '-----BEGIN PRIVATE KEY-----\nplaceholder-not-a-key\n-----END PRIVATE KEY-----\n' >"$wd/kf/key-0600.key"
  cp "$wd/kf/key-0600.key" "$wd/kf/key-0644.key"
  chmod 600 "$wd/kf/key-0600.key"; chmod 644 "$wd/kf/key-0644.key"
  fingerprint() { # name, content digest, mode and mtime of every input file and directory the assess steps may touch
    (cd "$wd" && find fx kf | LC_ALL=C sort | while IFS= read -r f; do
      if [ -f "$f" ]; then printf '%s %s %s %s\n' "$f" "$(sha256sum <"$f" | cut -c1-16)" "$(stat -c %a "$f")" "$(stat -c %Y "$f")"
      else printf '%s dir %s %s\n' "$f" "$(stat -c %a "$f")" "$(stat -c %Y "$f")"; fi
    done)
  }
  local before after
  before="$(fingerprint)"
  step assess-cert-clean     0 assess cert --now "$now" "$wd/fx/ec-p256.cert.pem"
  step assess-cert-weak     20 assess cert --now "$now" "$wd/fx/rsa1024-sha256.cert.pem"
  step assess-cert-json      0 assess cert --format json --paths redact --now "$now" "$wd/fx/rsa2048-sha1.cert.pem"
  step assess-pubkey         0 assess pubkey --now "$now" "$wd/fx/ed25519.pub.pem"
  step assess-missing       21 assess cert --now "$now" "$wd/fx/does-not-exist.pem"
  step assess-keyfile-0600   0 assess keyfile --now "$now" "$wd/kf/key-0600.key"
  step assess-keyfile-0644  20 assess keyfile --now "$now" "$wd/kf/key-0644.key"
  after="$(fingerprint)"
  if [ "$before" != "$after" ]; then
    echo "FAIL: the assess steps changed their input files or directories" >&2
    diff <(echo "$before") <(echo "$after") >&2 || true
    exit 1
  fi
  echo "check=assess-inputs-unchanged entries=$(echo "$before" | wc -l)"
}

if [ "${1:-}" = "--workflow" ]; then
  workflow "$2" "$3" "$4"
  exit 0
fi

# ---------------------------------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------------------------------
cd "$(dirname "$SELF")/.."
: "${OPENSSL_DIR:?set OPENSSL_DIR to an OpenSSL >= 3.5 install prefix}"
export LD_LIBRARY_PATH="$OPENSSL_DIR/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export PATH="$OPENSSL_DIR/bin:$PATH"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
failures=0
skips=0
declare -a PHASES=()

phase_result() { # <phase> <PASS|FAIL|SKIPPED> <detail>
  PHASES+=("$1|$2|$3")
  echo "  -> $2: $3"
  case "$2" in FAIL) failures=$((failures + 1)) ;; SKIPPED) skips=$((skips + 1)) ;; esac
}
say() { echo; echo "==> $*"; }

for tool in strace sha256sum cmp awk grep; do
  command -v "$tool" >/dev/null || { echo "FAIL: required tool not found: $tool" >&2; exit 1; }
done

say "Environment"
if [ -n "${NOKITTY_BIN:-}" ]; then
  BIN="$(cd "$(dirname "$NOKITTY_BIN")" && pwd)/$(basename "$NOKITTY_BIN")"
else
  cargo build -p nokitty-cli --release --locked 2>&1 | tail -2
  BIN="$PWD/target/release/nokitty"
fi
[ -x "$BIN" ] || { echo "FAIL: binary not found: $BIN" >&2; exit 1; }
echo "revision:   $(git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)$(git diff --quiet 2>/dev/null || echo '+worktree-changes')"
echo "binary:     $BIN"
echo "binary sha: $(sha256sum "$BIN" | cut -d' ' -f1)"
echo "openssl:    $("$OPENSSL_DIR/bin/openssl" version)"
echo "libcrypto:  $(ldd "$BIN" | awk '/libcrypto/ {print $3}')"
echo "strace:     $(strace -V | head -1)"
echo "unshare:    $(unshare --version 2>/dev/null || echo unavailable)"
echo "kernel:     $(uname -sr) $(uname -m)"
resolved="$(ldd "$BIN" | awk '/libcrypto/ {print $3}')"
case "$resolved" in
  "$OPENSSL_DIR"/lib*) ;;
  *) echo "FAIL: the binary resolves libcrypto outside OPENSSL_DIR: $resolved" >&2; exit 1 ;;
esac

# ---------------------------------------------------------------------------------------------------
# Path classification. deny: name resolution, certificate stores, network configuration, credentials and
# user state. allowed: the reviewed set of paths the program may touch. Matching is on the path as the
# program passed it to the system call.
# ---------------------------------------------------------------------------------------------------
deny_path() {
  case "$1" in
    /etc/resolv.conf|/etc/hosts|/etc/hostname|/etc/host.conf|/etc/nsswitch.conf|/etc/services|/etc/protocols|/etc/networks|/etc/gai.conf|/etc/netconfig|/etc/hosts.allow|/etc/hosts.deny) return 0 ;;
    /etc/ssl/certs|/etc/ssl/certs/*|/etc/pki|/etc/pki/*|/etc/ca-certificates|/etc/ca-certificates/*|/usr/share/ca-certificates|/usr/share/ca-certificates/*|/var/lib/ca-certificates|/var/lib/ca-certificates/*) return 0 ;;
    */ssl/certs|*/ssl/certs/*|*/ssl/cert.pem|*/ssl/private|*/ssl/private/*) return 0 ;;
    /proc/net|/proc/net/*|/proc/self/net|/proc/self/net/*|/proc/sys/net|/proc/sys/net/*|/sys/class/net|/sys/class/net/*|/sys/devices/virtual/net|/sys/devices/virtual/net/*) return 0 ;;
    */.netrc|*/.ssh|*/.ssh/*|*/.aws|*/.aws/*|*/.config|*/.config/*|*/.cache|*/.cache/*|*/.local/share|*/.local/share/*|*/.local/state|*/.local/state/*|*/.gnupg|*/.gnupg/*|*/.docker|*/.docker/*|*/.kube|*/.kube/*|*/.git-credentials|*/.gitconfig|*/.curlrc|*/.wgetrc|*/.npmrc|*/.pypirc|*/.cargo/credentials|*/.cargo/credentials.toml) return 0 ;;
  esac
  return 1
}
allowed_path() { # needs $BIN, $WD, $OPENSSL_DIR
  case "$1" in
    "$BIN"|"$WD"|"$WD"/*) return 0 ;;
    /etc/ld.so.cache|/etc/ld.so.preload|/etc/ld.so.conf|/etc/ld.so.conf.d|/etc/ld.so.conf.d/*) return 0 ;;
    /lib|/lib/*|/lib64|/lib64/*|/usr/lib|/usr/lib/*|/usr/lib64|/usr/lib64/*|/usr/local/lib|/usr/local/lib/*) return 0 ;;
    "$OPENSSL_DIR"/lib|"$OPENSSL_DIR"/lib/*|"$OPENSSL_DIR"/lib64|"$OPENSSL_DIR"/lib64/*) return 0 ;;
    "$OPENSSL_DIR"/ssl/openssl.cnf|/etc/ssl/openssl.cnf|/usr/lib/ssl/openssl.cnf|/usr/local/ssl/openssl.cnf) return 0 ;;
    /proc/self/maps|/dev/null|/dev/urandom) return 0 ;;
  esac
  return 1
}

# Paths named in a strace file-class trace: every quoted string before the result, empty strings dropped,
# for file-taking system calls; for execve only the program path (the rest is argv).
trace_paths() { # <trace file>
  awk '
    { line = $0; sub(/^[0-9]+ +/, "", line) }
    line ~ /^(execve|execveat)\(/ { if (match(line, /"[^"]*"/)) print substr(line, RSTART + 1, RLENGTH - 2); next }
    {
      call = line; sub(/\) += .*$/, "", call)
      while (match(call, /"[^"]*"/)) {
        s = substr(call, RSTART + 1, RLENGTH - 2)
        if (s != "") print s
        call = substr(call, RSTART + RLENGTH)
      }
    }' "$1" | sort -u
}
exec_count() { grep -cE '^([0-9]+ +)?(execve|execveat)\(' "$1" || true; }
# Attempted modifications in a strace file-class trace: any system call that creates, removes, renames, links,
# re-permissions, truncates or re-times a filesystem object, or opens a file for writing. Attempts count whether
# or not they succeeded.
write_calls() { # <trace file>
  awk '{ line = $0; sub(/^[0-9]+ +/, "", line) }
       line ~ /^(creat|mkdir|mkdirat|rmdir|unlink|unlinkat|rename|renameat|renameat2|link|linkat|symlink|symlinkat|chmod|fchmodat|fchmodat2|chown|lchown|fchownat|truncate|utime|utimes|utimensat|futimesat|mknod|mknodat|setxattr|lsetxattr|removexattr|lremovexattr)\(/ { print line; next }
       line ~ /^(open|openat|openat2)\(/ && line ~ /O_(WRONLY|RDWR|CREAT|TRUNC|APPEND)/ { print line }' "$1"
}
opens_path() { # <trace file> <path>: open-family calls that name the path
  grep -E '^([0-9]+ +)?(open|openat|openat2)\(' "$1" | grep -F "\"$2\"" || true
}
stats_path() { # <trace file> <path>: metadata calls that name the path
  grep -E '^([0-9]+ +)?(stat|lstat|newfstatat|statx|fstatat64|stat64|lstat64)\(' "$1" | grep -F "\"$2\"" || true
}

# ---------------------------------------------------------------------------------------------------
say "Phase 0: detector controls (each detector must fire on a known-positive input)"
# ---------------------------------------------------------------------------------------------------
c_ok=1
# 0a. The network tracer sees a real connect(2) on the loopback discard port (connection refused: no traffic).
strace -f -qq -o "$tmp/c.net" -e trace=%network bash -c 'exec 3<>/dev/tcp/127.0.0.1/9' >/dev/null 2>&1 || true
if grep -q 'socket(' "$tmp/c.net" && grep -q 'connect(' "$tmp/c.net"; then
  echo "  0a network tracer detects socket()+connect(): $(wc -l <"$tmp/c.net") traced calls"
else echo "  0a FAILED: network tracer did not see socket()+connect()"; c_ok=0; fi
# 0b. The exec counter sees a child program.
strace -f -qq -o "$tmp/c.exec" -e trace=execve,execveat /usr/bin/env true >/dev/null 2>&1 || true
if [ "$(exec_count "$tmp/c.exec")" -ge 2 ]; then
  echo "  0b exec counter detects a child program: $(exec_count "$tmp/c.exec") execve calls"
else echo "  0b FAILED: exec counter saw $(exec_count "$tmp/c.exec") execve calls for env+true"; c_ok=0; fi
# 0c. The path deny-list and allow-list classify synthetic trace lines correctly.
BIN_SAVE="$BIN"; WD="/work"
cat >"$tmp/c.paths" <<'EOF'
12 openat(AT_FDCWD, "/etc/resolv.conf", O_RDONLY|O_CLOEXEC) = 3
12 openat(AT_FDCWD, "/etc/hosts", O_RDONLY|O_CLOEXEC) = 3
12 openat(AT_FDCWD, "/etc/ssl/certs/ca-certificates.crt", O_RDONLY) = 3
12 openat(AT_FDCWD, "/proc/net/dev", O_RDONLY) = 3
12 openat(AT_FDCWD, "/root/.netrc", O_RDONLY) = -1 ENOENT (No such file or directory)
12 openat(AT_FDCWD, "/home/u/.aws/credentials", O_RDONLY) = -1 ENOENT (No such file or directory)
12 openat(AT_FDCWD, "/home/u/.config/anything", O_RDONLY) = -1 ENOENT (No such file or directory)
12 rename("/work/a", "/home/u/.ssh/x") = -1 EACCES (Permission denied)
12 openat(AT_FDCWD, "/opt/unreviewed/place", O_RDONLY) = -1 ENOENT (No such file or directory)
12 execve("/usr/bin/curl", ["curl", "https://example.invalid/"], 0x7ffd /* 40 vars */) = 0
EOF
want_deny="/etc/resolv.conf /etc/hosts /etc/ssl/certs/ca-certificates.crt /proc/net/dev /root/.netrc /home/u/.aws/credentials /home/u/.config/anything /home/u/.ssh/x"
got_deny=""; got_unexpected=""
while IFS= read -r p; do
  if deny_path "$p"; then got_deny="$got_deny $p"; elif ! allowed_path "$p"; then got_unexpected="$got_unexpected $p"; fi
done < <(trace_paths "$tmp/c.paths")
for w in $want_deny; do
  case " $got_deny " in *" $w "*) ;; *) echo "  0c FAILED: deny-list missed $w"; c_ok=0 ;; esac
done
case " $got_unexpected " in
  *" /opt/unreviewed/place "*) ;; *) echo "  0c FAILED: allow-list did not flag /opt/unreviewed/place"; c_ok=0 ;;
esac
case " $got_unexpected $got_deny " in
  *" /usr/bin/curl "*) ;; *) echo "  0c FAILED: the execve program path was not extracted or not flagged"; c_ok=0 ;;
esac
for ok in "/etc/ld.so.cache" "/lib/x86_64-linux-gnu/libc.so.6" "$OPENSSL_DIR/lib/libcrypto.so.3" "$OPENSSL_DIR/ssl/openssl.cnf" "/proc/self/maps" "/work/k.pem"; do
  if deny_path "$ok" || ! allowed_path "$ok"; then echo "  0c FAILED: reviewed path misclassified: $ok"; c_ok=0; fi
done
[ "$c_ok" = 1 ] && echo "  0c path classification: deny-list fires on 8 of 8 hostile paths; unreviewed path flagged; 6 reviewed paths accepted"
BIN="$BIN_SAVE"
# 0d. A transcript difference is detected.
if diff <(echo 'step=a rc=0') <(echo 'step=a rc=1') >/dev/null; then echo "  0d FAILED: diff did not detect a difference"; c_ok=0
else echo "  0d transcript comparison detects a changed exit status"; fi
# 0e. The write, open and metadata detectors, on a real strace capture of a real writer and on synthetic lines
# (the strace output format is the detectors' input, so a real capture is the control that matters).
: >"$tmp/c.victim"
strace -f -qq -o "$tmp/c.write" -e trace=%file bash -c 'echo x >"$1"; chmod 600 "$1"; stat "$1" >/dev/null; rm "$1"' _ "$tmp/c.victim" >/dev/null 2>&1 || true
cat >"$tmp/c.write.synthetic" <<'EOF'
12 openat(AT_FDCWD, "/work/out", O_WRONLY|O_CREAT|O_TRUNC, 0666) = 3
12 openat(AT_FDCWD, "/work/in", O_RDWR|O_CLOEXEC) = 3
12 openat(AT_FDCWD, "/work/log", O_WRONLY|O_APPEND) = 3
12 unlink("/work/x") = 0
12 rename("/work/a", "/work/b") = 0
12 chmod("/work/k", 0644) = 0
12 mkdir("/work/d", 0777) = 0
12 utimensat(AT_FDCWD, "/work/k", NULL, 0) = 0
EOF
cat >"$tmp/c.read.synthetic" <<'EOF'
12 openat(AT_FDCWD, "/work/in", O_RDONLY|O_CLOEXEC) = 3
12 statx(AT_FDCWD, "/work/k", AT_STATX_SYNC_AS_STAT|AT_SYMLINK_NOFOLLOW, STATX_ALL, {stx_mask=STATX_ALL}) = 0
12 newfstatat(AT_FDCWD, "/work/d", {st_mode=S_IFDIR|0755}, 0) = 0
EOF
e_ok=1
real_writes="$(write_calls "$tmp/c.write")"
case "$real_writes" in
  *O_WRONLY*chmod*|*chmod*O_WRONLY*) ;;
  *) echo "  0e FAILED: the write detector missed open-for-write or chmod in a real capture"; e_ok=0 ;;
esac
case "$real_writes" in *unlink*) ;; *) echo "  0e FAILED: the write detector missed unlink in a real capture"; e_ok=0 ;; esac
[ "$(write_calls "$tmp/c.write.synthetic" | wc -l)" -eq 8 ] || { echo "  0e FAILED: the write detector found $(write_calls "$tmp/c.write.synthetic" | wc -l) of 8 synthetic modifications"; e_ok=0; }
[ -z "$(write_calls "$tmp/c.read.synthetic")" ] || { echo "  0e FAILED: the write detector flagged read-only calls"; e_ok=0; }
[ -n "$(opens_path "$tmp/c.read.synthetic" /work/in)" ] || { echo "  0e FAILED: the open detector missed an open"; e_ok=0; }
[ -z "$(opens_path "$tmp/c.read.synthetic" /work/k)" ] || { echo "  0e FAILED: the open detector flagged a metadata call as an open"; e_ok=0; }
{ [ -n "$(stats_path "$tmp/c.read.synthetic" /work/k)" ] && [ -n "$(stats_path "$tmp/c.read.synthetic" /work/d)" ]; } || { echo "  0e FAILED: the metadata detector missed a statx or newfstatat"; e_ok=0; }
if [ "$e_ok" = 1 ]; then echo "  0e write detector: $(echo "$real_writes" | wc -l) modification calls in a real capture, 8 of 8 synthetic, 0 of 3 read-only; open and metadata detectors discriminate"
else c_ok=0; fi
if [ "$c_ok" = 1 ]; then phase_result "0 detector controls" PASS "all 5 detectors fire on known-positive input"
else phase_result "0 detector controls" FAIL "a detector failed its positive control; later phases are not trustworthy"; fi

# ---------------------------------------------------------------------------------------------------
say "Reference workflow, normal environment (baseline transcript)"
# ---------------------------------------------------------------------------------------------------
WD="$tmp/base/work"
"$SELF" --workflow "$BIN" "$WD" "$tmp/base/logs" >"$tmp/transcript.base"
cat "$tmp/transcript.base" | sed 's/^/  /'
steps="$(grep -c '^step=' "$tmp/transcript.base")"
echo "  $steps steps, $(grep -c '^artifact=' "$tmp/transcript.base") artifacts"

# ---------------------------------------------------------------------------------------------------
say "Phase 1: network-class system calls (strace -f -e trace=%network, every step)"
# ---------------------------------------------------------------------------------------------------
WD="$tmp/net/work"; mkdir -p "$tmp/net/trace"
NK_TRACE_MODE=net NK_TRACE_DIR="$tmp/net/trace" "$SELF" --workflow "$BIN" "$WD" "$tmp/net/logs" >"$tmp/transcript.net"
trace_alters=0
diff -q "$tmp/transcript.base" "$tmp/transcript.net" >/dev/null || { echo "  FAIL: tracing changed the observable behaviour"; diff "$tmp/transcript.base" "$tmp/transcript.net" | head; trace_alters=1; }
net_calls=0; net_bad=""
for f in "$tmp"/net/trace/*.net.trace; do
  n=$(wc -l <"$f"); net_calls=$((net_calls + n))
  [ "$n" -eq 0 ] || net_bad="$net_bad $(basename "$f" .net.trace)"
done
echo "  traced steps: $(ls "$tmp"/net/trace/*.net.trace | wc -l); network-class system calls observed: $net_calls"
if [ "$net_calls" -eq 0 ] && [ "$trace_alters" -eq 0 ]; then phase_result "1 network syscalls" PASS "0 network-class system calls across $steps steps; behaviour identical to the untraced run"
else phase_result "1 network syscalls" FAIL "network-class system calls in:$net_bad"; head -5 "$tmp"/net/trace/*.net.trace; fi

# ---------------------------------------------------------------------------------------------------
say "Phase 2: program launch and file access (strace -f -e trace=execve,%file, every step)"
# ---------------------------------------------------------------------------------------------------
WD="$tmp/file/work"; mkdir -p "$tmp/file/trace"
NK_TRACE_MODE=file NK_TRACE_DIR="$tmp/file/trace" "$SELF" --workflow "$BIN" "$WD" "$tmp/file/logs" >"$tmp/transcript.file"
p2_bad=0; total_exec=0; total_paths=0; denied_total=0; unexpected_total=0
diff -q "$tmp/transcript.base" "$tmp/transcript.file" >/dev/null || { echo "  FAIL: tracing changed the observable behaviour"; p2_bad=1; }
all_paths="$tmp/all.paths"; : >"$all_paths"
for f in "$tmp"/file/trace/*.file.trace; do
  label="$(basename "$f" .file.trace)"
  ex="$(exec_count "$f")"; total_exec=$((total_exec + ex))
  if [ "$ex" -ne 1 ]; then echo "  FAIL: step $label made $ex execve calls (expected exactly 1: the binary itself)"; p2_bad=1; fi
  first_prog="$(awk '{sub(/^[0-9]+ +/,"")} /^(execve|execveat)\(/ {if (match($0,/"[^"]*"/)) {print substr($0,RSTART+1,RLENGTH-2); exit}}' "$f")"
  [ "$first_prog" = "$BIN" ] || { echo "  FAIL: step $label executed $first_prog, not the binary under test"; p2_bad=1; }
  while IFS= read -r p; do
    total_paths=$((total_paths + 1))
    printf '%s\n' "$p" >>"$all_paths"
    if deny_path "$p"; then echo "  FAIL: step $label accessed a denied path: $p"; denied_total=$((denied_total + 1)); p2_bad=1
    elif ! allowed_path "$p"; then echo "  FAIL: step $label accessed a path outside the reviewed set: $p"; unexpected_total=$((unexpected_total + 1)); p2_bad=1
    fi
  done < <(trace_paths "$f")
done
# The assess steps: read-only, and the key file is examined through metadata only.
assess_steps=0; assess_writes=0
for f in "$tmp"/file/trace/assess-*.file.trace; do
  label="$(basename "$f" .file.trace)"; assess_steps=$((assess_steps + 1))
  w="$(write_calls "$f")"
  if [ -n "$w" ]; then
    echo "  FAIL: step $label attempted to modify the filesystem:"; echo "$w" | head -3 | sed 's/^/    /'
    assess_writes=$((assess_writes + 1)); p2_bad=1
  fi
done
for k in 0600 0644; do
  f="$tmp/file/trace/assess-keyfile-$k.file.trace"; kp="$WD/kf/key-$k.key"
  if [ -n "$(opens_path "$f" "$kp")" ]; then echo "  FAIL: step assess-keyfile-$k opened the key file $kp (it must be examined through metadata only)"; p2_bad=1; fi
  # Non-vacuity: the trace does show the key file being examined by metadata, so the absence of an open is real.
  if [ -z "$(stats_path "$f" "$kp")" ]; then echo "  FAIL: step assess-keyfile-$k shows no metadata call on $kp, so the absence of an open proves nothing"; p2_bad=1; fi
done
# Non-vacuity for the open detector: the certificate step does open its input.
if [ -z "$(opens_path "$tmp/file/trace/assess-cert-clean.file.trace" "$WD/fx/ec-p256.cert.pem")" ]; then
  echo "  FAIL: step assess-cert-clean shows no open of its input, so the open detector is blind"; p2_bad=1
fi
echo "  assess steps: $assess_steps traced; modification attempts: $assess_writes steps; key files opened: 0 of 2 (metadata calls seen on both)"
echo "  steps traced: $(ls "$tmp"/file/trace/*.file.trace | wc -l); execve calls: $total_exec; path accesses classified: $total_paths"
echo "  distinct paths touched across the workflow (all in the reviewed set unless listed as FAIL above):"
sort -u "$all_paths" | sed -e "s#^$tmp/file/work#<work>#" -e "s#^$OPENSSL_DIR#<OPENSSL_DIR>#" -e "s#^$BIN\$#<binary>#" | sort -u | sed 's/^/    /'
if [ "$p2_bad" -eq 0 ]; then phase_result "2 launch and file access" PASS "1 execve per step; 0 denied paths; 0 paths outside the reviewed set"
else phase_result "2 launch and file access" FAIL "$denied_total denied path(s), $unexpected_total unreviewed path(s), or an unexpected execve count"; fi

# ---------------------------------------------------------------------------------------------------
say "Phase 3: offline equivalence (empty network namespace)"
# ---------------------------------------------------------------------------------------------------
netns=()
mode="${NOKITTY_NETNS_MODE:-auto}"   # auto | unprivileged | sudo (the last two force one mechanism, for testing)
if [ "$mode" != sudo ] && unshare -rn true 2>/dev/null; then netns=(unshare -rn); how="unprivileged user namespace (unshare -rn)"
elif [ "$mode" != unprivileged ] && command -v sudo >/dev/null && sudo -n true 2>/dev/null && sudo -n unshare -n true 2>/dev/null; then
  netns=(sudo -n env "LD_LIBRARY_PATH=$LD_LIBRARY_PATH" "PATH=$PATH" "OPENSSL_DIR=$OPENSSL_DIR" unshare -n); how="sudo -n unshare -n"
fi
if [ "${#netns[@]}" -eq 0 ]; then
  phase_result "3 offline equivalence" SKIPPED "no network-namespace mechanism available (unshare -rn and sudo -n unshare -n both failed)"
else
  echo "  isolation mechanism: $how"
  outside="$(awk 'NR>2 {sub(/:.*/, "", $1); print $1}' /proc/net/dev | tr '\n' ' ')"
  inside="$("${netns[@]}" awk 'NR>2 {sub(/:.*/, "", $1); print $1}' /proc/net/dev | tr '\n' ' ')"
  echo "  network interfaces outside the namespace: $outside"
  echo "  network interfaces inside the namespace:  $inside"
  if [ "$(echo $inside)" != "lo" ]; then
    phase_result "3 offline equivalence" FAIL "the namespace is not empty (interfaces: $inside)"
  else
    # Control: a loopback connect inside the namespace fails with 'Network is unreachable'.
    ctl="$("${netns[@]}" bash -c 'exec 3<>/dev/tcp/127.0.0.1/9' 2>&1 | head -1 || true)"
    echo "  control, TCP connect inside the namespace: ${ctl:-no error output}"
    WD="$tmp/ns/work"
    "${netns[@]}" "$SELF" --workflow "$BIN" "$WD" "$tmp/ns/logs" >"$tmp/transcript.ns"
    [ "${netns[0]}" != sudo ] || sudo -n chown -R "$(id -u):$(id -g)" "$tmp/ns" 2>/dev/null || true
    if diff "$tmp/transcript.base" "$tmp/transcript.ns" >"$tmp/ns.diff"; then
      phase_result "3 offline equivalence" PASS "$steps steps identical (exit status, stdout digest, stderr digest, artifact sizes) with only 'lo' present"
    else
      cat "$tmp/ns.diff"; phase_result "3 offline equivalence" FAIL "transcripts differ between the normal and the isolated environment"
    fi
  fi
fi

# ---------------------------------------------------------------------------------------------------
say "Phase 4: hidden state (empty HOME and XDG directories, dead proxies)"
# ---------------------------------------------------------------------------------------------------
home="$tmp/home"; mkdir -p "$home"
WD="$tmp/state/work"
env HOME="$home" XDG_CONFIG_HOME="$home/.config" XDG_CACHE_HOME="$home/.cache" XDG_DATA_HOME="$home/.local/share" \
    XDG_STATE_HOME="$home/.local/state" XDG_RUNTIME_DIR="$home/run" TMPDIR="$home/tmp" \
    http_proxy=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 all_proxy=http://127.0.0.1:9 \
    HTTP_PROXY=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9 ALL_PROXY=http://127.0.0.1:9 NO_PROXY= \
    "$SELF" --workflow "$BIN" "$WD" "$tmp/state/logs" >"$tmp/transcript.state"
created="$(find "$home" -mindepth 1 | sort)"
expected_files="abc.txt ct fx k.pem kf kk.pem kp.pem msg msg2 p.pem s1 s2 sig"
got_files="$(LC_ALL=C ls -A "$WD" | tr '\n' ' ' | sed 's/ $//')"
state_ok=1
[ -z "$created" ] || { echo "  FAIL: files created under the empty HOME:"; echo "$created" | sed 's/^/    /'; state_ok=0; }
[ "$got_files" = "$expected_files" ] || { echo "  FAIL: output directory holds [$got_files], expected [$expected_files]"; state_ok=0; }
diff "$tmp/transcript.base" "$tmp/transcript.state" >/dev/null || { echo "  FAIL: behaviour changed with an empty HOME and dead proxies"; state_ok=0; }
echo "  files under the empty HOME after the workflow: $(echo -n "$created" | grep -c . || true)"
echo "  files in the output directory: $got_files"
if [ "$state_ok" = 1 ]; then phase_result "4 hidden state" PASS "0 files created outside the explicit outputs; behaviour unchanged by HOME, XDG and proxy variables"
else phase_result "4 hidden state" FAIL "hidden state or environment dependence detected"; fi

# ---------------------------------------------------------------------------------------------------
say "Phase 5: offline build (cold build from the local registry cache, empty network namespace)"
# ---------------------------------------------------------------------------------------------------
if [ "${NOKITTY_SKIP_BUILD:-0}" = 1 ]; then
  phase_result "5 offline build" SKIPPED "skipped on request (NOKITTY_SKIP_BUILD=1)"
elif [ "${#netns[@]}" -eq 0 ]; then
  phase_result "5 offline build" SKIPPED "no network-namespace mechanism available (see phase 3)"
elif ! cargo fetch --locked --offline >"$tmp/fetch.log" 2>&1; then
  phase_result "5 offline build" SKIPPED "the local registry cache does not hold every locked crate; run 'cargo fetch --locked' once while online"
else
  tgt="$tmp/offline-target"
  cargo_env=(env "CARGO_TARGET_DIR=$tgt" CARGO_NET_OFFLINE=true "HOME=$HOME" "CARGO_HOME=${CARGO_HOME:-$HOME/.cargo}" "RUSTUP_HOME=${RUSTUP_HOME:-$HOME/.rustup}")
  if "${netns[@]}" "${cargo_env[@]}" cargo build -p nokitty-cli --release --locked --offline >"$tmp/offbuild.log" 2>&1; then
    [ "${netns[0]}" != sudo ] || sudo -n chown -R "$(id -u):$(id -g)" "$tgt" 2>/dev/null || true
    built="$("${netns[@]}" "$tgt/release/nokitty" --version)"
    echo "  cold build finished: $(tail -1 "$tmp/offbuild.log" | sed 's/^ *//')"
    echo "  built binary reports: $built"
    if [ "$built" = "$("$BIN" --version)" ]; then
      phase_result "5 offline build" PASS "cold release build of the CLI succeeded with only 'lo' present; the built binary runs"
    else
      phase_result "5 offline build" FAIL "the offline-built binary reports a different version ($built)"
    fi
  else
    tail -15 "$tmp/offbuild.log" | sed 's/^/    /'
    phase_result "5 offline build" FAIL "the offline build failed inside the empty network namespace"
  fi
fi

# ---------------------------------------------------------------------------------------------------
say "Summary"
# ---------------------------------------------------------------------------------------------------
for r in "${PHASES[@]}"; do IFS='|' read -r name result detail <<<"$r"; printf '  %-28s %-8s %s\n' "$name" "$result" "$detail"; done
echo
if [ "$failures" -gt 0 ]; then echo "verify-offline.sh: FAILED ($failures failed phase(s), $skips skipped)"; exit 1; fi
if [ "$skips" -gt 0 ]; then echo "verify-offline.sh: INCOMPLETE ($skips skipped phase(s); a skipped phase is not a pass)"; exit 77; fi
echo "verify-offline.sh: all ${#PHASES[@]} phases passed"
