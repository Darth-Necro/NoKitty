# Cryptographic Discovery and Inventory

| Field | Value |
|---|---|
| Author | Agent 03 |
| Status | PROPOSED (pending owner acceptance). **Architecture only**: deferred to v0.3+ (`RELEASE_V0_1.md` §2). One future crate, `nokitty-discovery` (`CRATE_ARCHITECTURE.md` §1). |
| Date | 2026-12-04 |

## 1. Purpose

Discovery finds where cryptography is used in a system. Inventory records it in a structured,
reviewable form (a cryptographic bill of materials, CBOM). Together they feed migration planning
(`MIGRATION_ENGINE.md` ImpactAssessed) and quantum-readiness assessment (NIST IR 8547 transition).

## 2. Scope of discovery (future)

| Source | Method | Evidence produced |
|---|---|---|
| Rust dependency graph | `cargo metadata` | Crates known to implement cryptography, and their versions |
| Binaries | Symbol and library inspection (dynamic links to `libcrypto`, `liboqs`) | Linked providers and their versions |
| Key and certificate files | Parse SPKI, PKCS#8 and X.509 headers; read **public** fields only | Algorithm OIDs, key sizes |
| Configuration | Known formats (OpenSSL `openssl.cnf`, TLS configurations) | Enabled algorithms and providers |
| Source code | Pattern search for API names | Candidate call sites (low confidence) |

## 3. Security requirements for discovery

| ID | Requirement | Threat |
|---|---|---|
| DI-1 | Discovery is read-only. It never modifies, moves or rewrites a scanned file. | Accidental damage |
| DI-2 | It never executes scanned code (no `build.rs`, no dynamic loading of discovered libraries). | Code execution via malicious inputs (`THREAT_MODEL.md` §9) |
| DI-3 | It never reads private-key material beyond the header needed to identify the algorithm. It never decrypts encrypted keys. It never stores or prints secret bytes. | Inventory as a secret leak |
| DI-4 | Parsers are the strict `nokitty-core` codecs, with the same resource limits (NK-INV-010, 011). | Parser exploits |
| DI-5 | Every finding records its evidence (path, offset, method) and a confidence level. Pattern-based findings are marked low confidence. | False assurance |
| DI-6 | Discovery results are inputs to humans and to migration *planning*. They never change policy, registry or key state automatically. | Poisoned findings |

## 4. Inventory format

- **Target format:** CycloneDX 1.7 (ECMA-424, second edition) cryptographic-asset components, as
  recorded in `STANDARDS_REGISTER.md` (method S; verify the schema version at implementation time).
- Each asset records:
  - NoKitty canonical identifier, where one exists;
  - OID;
  - registry classification at scan time, and the registry version;
  - location and evidence;
  - quantum-vulnerability flag (`Algorithm::quantum_vulnerable`).
- Unknown algorithms are recorded as unknown with their raw OID. They are never guessed (NK-INV-001).

Agent 01's current SBOM is generated from Cargo metadata and contains no cryptographic inventory
(`docs/security/SECURITY_LIMITATIONS.md` SL-11). CBOM generation is the future work this document
specifies.

## 5. Out of scope

- Network scanning of remote hosts (would make NoKitty a network tool; out of mission scope for now).
- Memory scanning of running processes.
