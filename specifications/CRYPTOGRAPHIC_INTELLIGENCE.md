# Cryptographic Intelligence

| Field | Value |
|---|---|
| Author | Agent 03 |
| Status | PROPOSED (pending owner acceptance). **Architecture only**: deferred (`RELEASE_V0_1.md` §2). No feed, service or network access exists. |
| Date | 2026-12-04 |

## 1. Purpose

Intelligence is structured knowledge about the security status of algorithms, parameter sets,
implementations and providers:

- standards changes (a FIPS revision, a deprecation date);
- advisories (CVEs against a provider);
- cryptanalytic results.

It helps maintainers decide on registry and policy changes. It does not make those decisions.

## 2. Mission constraints

- No mandatory external service (PROMPT CODE 003 §5). Intelligence is a versioned data file that ships
  with releases or is fetched deliberately by the user. NoKitty never "phones home".
- Open data, under a license compatible with Apache-2.0 distribution.

## 3. Record structure

| Field | Meaning |
|---|---|
| `id` | Stable record identifier |
| `subject` | Canonical algorithm identifier, provider id and version range, or format |
| `kind` | `standard-change`, `advisory`, `cryptanalysis`, `implementation-defect`, `end-of-life` |
| `severity` | `informational`, `low`, `moderate`, `high`, `critical` |
| `source` | URL of the primary source; document type (FIPS, SP, RFC, CVE, paper) |
| `verified` | Verification method code as in `STANDARDS_REGISTER.md` §0 (P, S, G, C, K, U) |
| `recommendation` | Proposed registry or policy action, in words |
| `signature` | Detached ML-DSA-87 signature by the intelligence-publishing key (`KEY_LIFECYCLE.md` §2), context `"nokitty.intel.v1"` |

## 4. Trust model

- Records are signed. Unsigned records are ignored.
- A record's `verified` field states how its claim was checked. A record with method U or K cannot by
  itself justify a registry change.
- The publishing key is distinct from the policy-authorization key, so compromising the feed does not
  compromise policy.

## 5. Records never change state automatically

Intelligence records **never** change, directly or automatically:

- the registry (classification);
- any policy (rules, versions, providers);
- any key's lifecycle state;
- any trust anchor.

A record produces at most a **report** to a human: "Record X recommends deprecating Y. These policies and
these inventoried assets are affected." The human then follows the normal change process
(`ALGORITHM_REGISTRY.md` §6, `POLICY_ENGINE.md` §9).

**Why.** An automatic reaction turns the feed into an attack vector. A forged or poisoned "critical"
record could disable working algorithms (denial of service) or, worse, push migration toward an
attacker-chosen mechanism. This mirrors the AI boundary (`AI_RESEARCH_BOUNDARY.md`).

The single allowed automation is a *warning*. For example, the CLI may print that a loaded provider
version has a high-severity advisory. A warning changes no decision.

## 6. Initial content (when implemented)

Seed records from `STANDARDS_REGISTER.md` §7–§8: OpenSSL lifecycle facts, the liboqs advisories, the
NIST IR 8547 transition dates, and Agent 02 finding F1 (fixed upstream in public, liboqs `98e0db3c`).
