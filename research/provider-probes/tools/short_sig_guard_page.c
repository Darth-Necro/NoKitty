/* Agent 03 re-check of finding F1 (2026-12-05). Build against a static liboqs:
 *   gcc -O1 -I<build>/include short_sig_guard_page.c <build>/lib/liboqs.a -o guard
 * Usage: guard <OQS algorithm name> <bytes to cut from a valid signature>
 * Exit 139 (SIGSEGV) means verify read past the end of the passed signature buffer. */
/* Short-signature over-read check: the shortened signature ends exactly at a PROT_NONE guard page. */
#include <oqs/oqs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
int main(int argc, char **argv) {
  const char *alg = argv[1]; size_t cut = (size_t)atol(argv[2]);
  OQS_SIG *s = OQS_SIG_new(alg); if (!s) { puts("alg not enabled"); return 2; }
  uint8_t pk[s->length_public_key], sk[s->length_secret_key], sig[s->length_signature];
  size_t siglen = 0; const uint8_t msg[] = "m";
  if (OQS_SIG_keypair(s, pk, sk) || OQS_SIG_sign(s, sig, &siglen, msg, 1, sk)) return 3;
  if (OQS_SIG_verify(s, msg, 1, sig, siglen, pk) != OQS_SUCCESS) return 4;
  size_t short_len = siglen > cut ? siglen - cut : 0;
  long pg = sysconf(_SC_PAGESIZE); size_t span = ((short_len + pg - 1) / pg + 1) * pg;
  uint8_t *base = mmap(NULL, span, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  uint8_t *guard = base + span - pg; mprotect(guard, pg, PROT_NONE);
  uint8_t *p = guard - short_len; memcpy(p, sig, short_len);
  OQS_STATUS r = OQS_SIG_verify(s, msg, 1, p, short_len, pk);
  printf("%s full=%zu passed_len=%zu verify=%s (no read past the buffer)\n", alg, siglen, short_len, r == OQS_SUCCESS ? "SUCCESS" : "ERROR");
  return 0;
}
