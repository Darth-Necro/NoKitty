# Roadmap

Milestones and their state on `main` as of 2026-12-10. Listing a milestone does not authorize
work on it; the owner authorizes work under [GOVERNANCE.md](GOVERNANCE.md). Per-criterion evidence
is in [ACCEPTANCE.md](ACCEPTANCE.md).

| Milestone | Scope | State |
|---|---|---|
| M0 Foundation | Workspace, toolchain, CI, supply-chain tooling, governance | Done. NK-FND-001 to NK-FND-023 are in `ACCEPTANCE.md`. |
| M1 Cryptographic architecture | Threat model, invariants, provider contract, ADR-0101 to ADR-0111 | ADRs accepted 2026-12-04. The specification documents remain PROPOSED as documents. |
| M2 Provider engineering | OpenSSL operational provider; liboqs research provider | Implemented and experimental. Concurrent use of the FFI layer is tested under ThreadSanitizer on Linux x86-64 with OpenSSL 3.5.10; it is tested, not proven (NK-PROV-014, `SECURITY_LIMITATIONS.md` SL-10). |
| M3 Cryptographic operations | ML-KEM, ML-DSA, digests, HKDF, AES-GCM with KAT, negative and interop tests | Implemented. Full ACVP vector sets and independent review are outstanding (S6 to S8). |
| M4 Policy and agility | Policy engine, grants, named profiles, downgrade resistance | Policy engine implemented. Signed policies are deferred. |
| **v0.1** | Criteria S1 to S17 in [RELEASE_V0_1.md](specifications/RELEASE_V0_1.md) | **Not met.** All criteria are IN_PROGRESS. |
| M5 Discovery and inventory | Dependency discovery, CBOM | Not started. `nokitty assess` ([ADR-0201](docs/decisions/ADR-0201-assessment-crate.md)) inspects only files named on the command line; it does no discovery and produces no CBOM. |
| M6 Migration and recovery | Operational migration and trust recovery | State machines are in `nokitty-core`; no operational tooling |
| M7 Research laboratory | Isolated experimental cryptography | liboqs research provider and provider probes exist |
| M8 Release verification | Independent assessment and release preparation | Not started. Needs owner authorization. |

## Next engineering priorities (not yet authorized as milestones)

1. Close the v0.1 criteria S1 to S17, starting with full ACVP sets (S6 to S8) and the S14 interop
   record on OpenSSL 3.5.10.
2. Grow the fuzzing corpus through the weekly CI campaign until the M-2 bar in
   `SECURITY_CLAIMS.md` §2 can be measured.
3. Promote the macOS CI job to blocking, then add Windows.
4. First use of the release workflow. `.github/workflows/release.yml` (Sigstore keyless signing, owner
   decision of 2026-12-04) is on `main`, but it has never run: no dry run, no tag and no release exists
   (`ACCEPTANCE.md`, "Release pipeline record"). A release needs v0.1 to be authorized.
