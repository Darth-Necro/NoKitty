//! Certificate and public-key inspection.
//!
//! Only structure is read. **No signature is verified and no chain is built**: this module reports what a
//! certificate or key *declares* (algorithm, size, validity), which is enough to find deprecated
//! algorithms and expired certificates, and says nothing about whether the certificate is trustworthy.
//! Subject and issuer names, serial numbers and extension values are not copied into findings.

// Finding construction is a flat table of fields; splitting it would scatter one finding over several functions.
#![allow(clippy::too_many_arguments, clippy::too_many_lines)]

use crate::der::{self, DerError, Reader, Tlv};
use crate::finding::{Classification as C, Confidence as Conf, Draft, Finding, Severity as S, ev};
use crate::oids::{self, HashClass, KeyKind};
use crate::pq::{self, QuantumClass};

const DAY: i64 = 86_400;
/// Certificates expiring within this many days are flagged as a potential operational issue.
pub const EXPIRY_WARNING_DAYS: i64 = 30;
const MAX_EXTENSIONS: usize = 64;

/// Parsed, minimal view of a public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyInfo {
    pub(crate) oid: String,
    pub(crate) kind: Option<KeyKind>,
    /// RSA modulus size in bits.
    pub(crate) rsa_bits: Option<usize>,
    /// Dotted OID of the named curve, for EC keys.
    pub(crate) curve_oid: Option<String>,
}

#[derive(Debug)]
pub(crate) struct CertInfo {
    pub(crate) version: u8,
    pub(crate) sig_oid: String,
    pub(crate) outer_sig_oid: String,
    pub(crate) not_before: i64,
    pub(crate) not_after: i64,
    pub(crate) key: KeyInfo,
    pub(crate) self_issued: bool,
    pub(crate) is_ca: Option<bool>,
}

fn dotted(t: &Tlv<'_>) -> Result<String, DerError> {
    oids::dotted(t).ok_or(DerError::BadValue)
}

/// `AlgorithmIdentifier` → (OID, parameters element if present).
fn algorithm_identifier<'a>(seq: &Tlv<'a>) -> Result<(String, Option<Tlv<'a>>), DerError> {
    let mut r = Reader::new(seq.content);
    let oid = dotted(&r.expect(der::OID)?)?;
    let params = if r.is_empty() { None } else { Some(r.next()?) };
    Ok((oid, params))
}

pub(crate) fn parse_spki(spki: &Tlv<'_>) -> Result<KeyInfo, DerError> {
    if spki.tag != der::SEQUENCE {
        return Err(DerError::UnexpectedTag);
    }
    let mut r = Reader::new(spki.content);
    let alg = r.expect(der::SEQUENCE)?;
    let bits = r.expect(der::BIT_STRING)?;
    if !r.is_empty() {
        return Err(DerError::BadLength);
    }
    let (oid, params) = algorithm_identifier(&alg)?;
    let kind = oids::key_kind(&oid);
    let mut info = KeyInfo {
        oid,
        kind,
        rsa_bits: None,
        curve_oid: None,
    };
    match kind {
        Some(KeyKind::Rsa) => {
            let (unused, body) = bits.content.split_first().ok_or(DerError::BadValue)?;
            if *unused != 0 {
                return Err(DerError::BadValue);
            }
            let seq = Reader::new(body).expect(der::SEQUENCE)?;
            let mut k = Reader::new(seq.content);
            let n = k.expect(der::INTEGER)?;
            k.expect(der::INTEGER)?;
            info.rsa_bits = Some(der::integer_bit_length(n.content)?);
        }
        Some(KeyKind::Ec) => {
            if let Some(p) = params.filter(|p| p.tag == der::OID) {
                info.curve_oid = Some(dotted(&p)?);
            }
        }
        _ => {}
    }
    Ok(info)
}

/// Seconds since the Unix epoch for a proleptic Gregorian civil date (Howard Hinnant's `days_from_civil`).
fn epoch(y: i64, m: i64, d: i64, hh: i64, mm: i64, ss: i64) -> Option<i64> {
    let dim = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        _ => return None,
    };
    if !(1..=dim).contains(&d) || hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * DAY + hh * 3600 + mm * 60 + ss)
}

/// RFC 5280 §4.1.2.5: `UTCTime` `YYMMDDHHMMSSZ` (YY >= 50 is 19YY) and `GeneralizedTime` `YYYYMMDDHHMMSSZ`.
pub(crate) fn parse_time(t: &Tlv<'_>) -> Option<i64> {
    let s = std::str::from_utf8(t.content).ok()?;
    let digits = s.strip_suffix('Z')?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n = |a: usize, b: usize| digits.get(a..b)?.parse::<i64>().ok();
    match (t.tag, digits.len()) {
        (der::UTC_TIME, 12) => {
            let yy = n(0, 2)?;
            let y = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            epoch(y, n(2, 4)?, n(4, 6)?, n(6, 8)?, n(8, 10)?, n(10, 12)?)
        }
        (der::GENERALIZED_TIME, 14) => epoch(
            n(0, 4)?,
            n(4, 6)?,
            n(6, 8)?,
            n(8, 10)?,
            n(10, 12)?,
            n(12, 14)?,
        ),
        _ => None,
    }
}

fn basic_constraints_ca(exts: &Tlv<'_>) -> Option<bool> {
    let mut list = Reader::new(
        Reader::new(exts.content)
            .expect(der::SEQUENCE)
            .ok()?
            .content,
    );
    for _ in 0..MAX_EXTENSIONS {
        if list.is_empty() {
            break;
        }
        let ext = list.expect(der::SEQUENCE).ok()?;
        let mut e = Reader::new(ext.content);
        let oid = dotted(&e.expect(der::OID).ok()?).ok()?;
        if e.peek_tag() == Some(der::BOOLEAN) {
            e.next().ok()?;
        }
        let value = e.expect(der::OCTET_STRING).ok()?;
        if oid == "2.5.29.19" {
            let seq = Reader::new(value.content).expect(der::SEQUENCE).ok()?;
            let mut b = Reader::new(seq.content);
            return Some(match b.peek_tag() {
                Some(der::BOOLEAN) => b.next().ok()?.content == [0xff],
                _ => false,
            });
        }
    }
    None
}

pub(crate) fn parse_certificate(data: &[u8]) -> Result<CertInfo, DerError> {
    let mut top = Reader::new(data);
    let cert = top.expect(der::SEQUENCE)?;
    if !top.is_empty() {
        return Err(DerError::BadLength); // trailing data after the certificate
    }
    let mut r = Reader::new(cert.content);
    let tbs = r.expect(der::SEQUENCE)?;
    let outer_alg = r.expect(der::SEQUENCE)?;
    r.expect(der::BIT_STRING)?;
    if !r.is_empty() {
        return Err(DerError::BadLength);
    }
    let mut t = Reader::new(tbs.content);
    let version = if t.peek_tag() == Some(der::CTX_0) {
        let v = t.next()?;
        let int = Reader::new(v.content).expect(der::INTEGER)?;
        match int.content {
            [n @ 0..=2] => n + 1,
            _ => return Err(DerError::BadValue),
        }
    } else {
        1
    };
    t.expect(der::INTEGER)?; // serial number: not copied anywhere
    let tbs_alg = t.expect(der::SEQUENCE)?;
    let issuer = t.expect(der::SEQUENCE)?;
    let validity = t.expect(der::SEQUENCE)?;
    let subject = t.expect(der::SEQUENCE)?;
    let spki = t.next()?;
    let mut v = Reader::new(validity.content);
    let not_before = parse_time(&v.next()?).ok_or(DerError::BadValue)?;
    let not_after = parse_time(&v.next()?).ok_or(DerError::BadValue)?;
    if !v.is_empty() {
        return Err(DerError::BadLength);
    }
    let mut is_ca = None;
    while !t.is_empty() {
        let e = t.next()?;
        if e.tag == der::CTX_3 {
            is_ca = basic_constraints_ca(&e);
        }
    }
    Ok(CertInfo {
        version,
        sig_oid: algorithm_identifier(&tbs_alg)?.0,
        outer_sig_oid: algorithm_identifier(&outer_alg)?.0,
        not_before,
        not_after,
        key: parse_spki(&spki)?,
        self_issued: issuer.content == subject.content,
        is_ca,
    })
}

fn draft(
    id: &'static str,
    classification: C,
    severity: S,
    confidence: Conf,
    standard: &'static str,
    explanation: &str,
    remediation: &str,
    limitations: &'static str,
) -> Draft {
    Draft {
        id,
        classification,
        severity,
        confidence,
        standard,
        explanation: explanation.to_owned(),
        remediation: remediation.to_owned(),
        limitations,
    }
}

const LIM_DECLARED: &str = "Based on the algorithm and size the object declares. No signature was verified, no chain was built, and how the key is used was not observed.";

/// Findings for a public key, independent of whether it sits in a certificate or a bare SPKI.
pub(crate) fn key_findings(asset: &str, k: &KeyInfo, what: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let base = vec![ev("algorithm_oid", k.oid.clone())];
    match k.kind {
        None => out.push(
            draft(
                "NKA-KEY-004",
                C::UnsupportedConfiguration,
                S::Info,
                Conf::High,
                "NoKitty assessment methodology, docs/development/ASSESSMENT.md section 4",
                &format!("The {what} uses an algorithm identifier this version does not classify, so no size, deprecation or quantum-readiness statement is made about it."),
                "No action is implied. If the algorithm is expected to be supported, report the identifier so the tables can be extended from a cited standard.",
                "An unrecognized identifier is not evidence of weakness or of strength.",
            )
            .finish(asset, base.clone()),
        ),
        Some(kind) => {
            if let (KeyKind::Rsa, Some(bits)) = (kind, k.rsa_bits) {
                let mut e = base.clone();
                e.push(ev("rsa_modulus_bits", bits.to_string()));
                if bits < 2048 {
                    out.push(
                        draft(
                            "NKA-KEY-001",
                            C::ConfirmedWeakness,
                            S::High,
                            Conf::High,
                            "NIST SP 800-131A Rev. 2 (RSA below 112-bit strength, i.e. under 2048 bits, is not acceptable)",
                            &format!("The RSA modulus is {bits} bits. Keys this small are within reach of well-resourced attackers using classical factoring."),
                            "Replace the key with RSA of at least 3072 bits, or with an elliptic-curve key, and reissue certificates that depend on it.",
                            LIM_DECLARED,
                        )
                        .finish(asset, e),
                    );
                }
            }
            if let (KeyKind::Ec, Some(c)) = (kind, &k.curve_oid) {
                match oids::curve(c) {
                    Some((name, sec, _)) if sec < 112 => out.push(
                        draft(
                            "NKA-KEY-002",
                            C::ConfirmedWeakness,
                            S::Medium,
                            Conf::High,
                            "NIST SP 800-186 / SP 800-131A Rev. 2 (below 112-bit security strength)",
                            &format!("The curve {name} provides about {sec} bits of security, below the 112-bit minimum."),
                            "Replace the key with one on P-256 or P-384 (or Ed25519 where supported).",
                            LIM_DECLARED,
                        )
                        .finish(asset, vec![ev("curve", name), ev("approx_security_bits", sec.to_string())]),
                    ),
                    Some((name, 112, _)) => out.push(
                        draft(
                            "NKA-KEY-002",
                            C::PotentialWeakness,
                            S::Low,
                            Conf::Medium,
                            "NIST SP 800-131A Rev. 2",
                            &format!("The curve {name} provides about 112 bits of security, the lowest level still acceptable, with no margin."),
                            "Plan a move to P-256 or P-384 at the next key rotation.",
                            LIM_DECLARED,
                        )
                        .finish(asset, vec![ev("curve", name)]),
                    ),
                    Some(_) => {}
                    None => out.push(
                        draft(
                            "NKA-KEY-004",
                            C::UnsupportedConfiguration,
                            S::Info,
                            Conf::High,
                            "NoKitty assessment methodology, docs/development/ASSESSMENT.md section 4",
                            "The elliptic-curve key uses a curve identifier this version does not classify (or explicit curve parameters).",
                            "No action is implied.",
                            "An unrecognized curve is not evidence of weakness or of strength.",
                        )
                        .finish(asset, vec![ev("curve_oid", c.clone())]),
                    ),
                }
            }
            if kind == KeyKind::Dsa {
                out.push(
                    draft(
                        "NKA-KEY-003",
                        C::ConfirmedWeakness,
                        S::Medium,
                        Conf::High,
                        "NIST FIPS 186-5 (DSA is not approved for digital signature generation)",
                        &format!("The {what} is a DSA key. DSA is retired for new signatures and has poor library and protocol support."),
                        "Replace with ECDSA P-256/P-384, Ed25519 or RSA of at least 3072 bits.",
                        LIM_DECLARED,
                    )
                    .finish(asset, base.clone()),
                );
            }
            let class = pq::classify_kind(kind);
            let mut e = base;
            e.push(ev("quantum_class", class.as_str()));
            match class {
                QuantumClass::QuantumVulnerablePublicKey => out.push(
                    draft(
                        "NKA-PQ-001",
                        C::Informational,
                        S::Info,
                        Conf::High,
                        "NIST IR 8547 (transition to post-quantum cryptography); FIPS 203, 204, 205",
                        &format!("The {what} relies on factoring or discrete logarithms, which Shor's algorithm would solve on a sufficiently large fault-tolerant quantum computer. No such computer is known to exist today, so this is not a present-day compromise. It matters in proportion to how long the protected data or signature must stay trustworthy."),
                        "No change is required to this object today. Record where it is used, check whether your software and certificate authority can support the standardized post-quantum algorithms, and schedule migration according to your data's required lifetime.",
                        "Classification of the algorithm only. It is not a score, does not say the key is misused, and says nothing about symmetric algorithms or hashes.",
                    )
                    .finish(asset, e),
                ),
                QuantumClass::StandardizedPostQuantum => out.push(
                    draft(
                        "NKA-PQ-003",
                        C::Informational,
                        S::Info,
                        Conf::High,
                        "NIST FIPS 203, 204, 205",
                        &format!("The {what} uses an algorithm standardized by NIST for post-quantum use."),
                        "None. Confirm that the software that consumes this object supports it; interoperability is not assessed here.",
                        "Standardization of the algorithm is not an evaluation of the implementation that produced this key, and no signature or key validity was checked.",
                    )
                    .finish(asset, e),
                ),
                QuantumClass::Unknown => {}
            }
        }
    }
    out
}

fn incomplete(asset: &str, reason: &str) -> Finding {
    draft(
        "NKA-INPUT-001",
        C::IncompleteInspection,
        S::Low,
        Conf::High,
        "NoKitty assessment methodology, docs/development/ASSESSMENT.md section 2",
        "The input could not be parsed as the expected object, so it was not assessed. The absence of other findings for it means nothing.",
        "Check that the file is a single DER or PEM certificate or public key and is not truncated or corrupted.",
        "The parser is intentionally strict about structure and bounded in size; unusual but valid encodings may be reported here.",
    )
    .finish(asset, vec![ev("reason", reason)])
}

fn der_reason(e: DerError) -> &'static str {
    match e {
        DerError::Truncated => "truncated",
        DerError::UnexpectedTag => "unexpected-structure",
        DerError::BadLength => "invalid-length",
        DerError::UnsupportedTag => "unsupported-tag",
        DerError::BadValue => "invalid-value",
    }
}

/// Assess one DER certificate. `now` is seconds since the Unix epoch.
pub(crate) fn assess_certificate_der(asset: &str, data: &[u8], now: i64) -> Vec<Finding> {
    let cert = match parse_certificate(data) {
        Ok(c) => c,
        Err(e) => return vec![incomplete(asset, der_reason(e))],
    };
    let mut out = Vec::new();

    // Validity.
    if cert.not_after < cert.not_before {
        out.push(
            draft(
                "NKA-CERT-005",
                C::ConfirmedWeakness,
                S::Low,
                Conf::High,
                "RFC 5280 section 4.1.2.5",
                "The certificate's notAfter precedes its notBefore, so it is never valid.",
                "Reissue the certificate.",
                "Structure only.",
            )
            .finish(
                asset,
                vec![
                    ev("not_before", cert.not_before.to_string()),
                    ev("not_after", cert.not_after.to_string()),
                ],
            ),
        );
    } else if now > cert.not_after {
        out.push(
            draft(
                "NKA-CERT-001",
                C::ConfirmedWeakness,
                S::Medium,
                Conf::High,
                "RFC 5280 section 4.1.2.5",
                "The certificate has expired. Clients that validate it will reject it.",
                "Renew the certificate and deploy the replacement.",
                "Judged against the evaluation time given; a wrong system clock changes this result.",
            )
            .finish(asset, vec![ev("not_after", cert.not_after.to_string()), ev("days_expired", ((now - cert.not_after) / DAY).to_string())]),
        );
    } else if now < cert.not_before {
        out.push(
            draft(
                "NKA-CERT-002",
                C::ConfirmedWeakness,
                S::Low,
                Conf::High,
                "RFC 5280 section 4.1.2.5",
                "The certificate is not yet valid.",
                "Check the system clock on the machine that validates it, or the issuance date.",
                "Judged against the evaluation time given; a wrong system clock changes this result.",
            )
            .finish(asset, vec![ev("not_before", cert.not_before.to_string())]),
        );
    } else if cert.not_after - now <= EXPIRY_WARNING_DAYS * DAY {
        out.push(
            draft(
                "NKA-CERT-003",
                C::PotentialWeakness,
                S::Low,
                Conf::High,
                "RFC 5280 section 4.1.2.5",
                "The certificate expires soon. If it is not renewed it will start failing validation.",
                "Renew the certificate before it expires.",
                "Judged against the evaluation time given; renewal may already be automated.",
            )
            .finish(asset, vec![ev("not_after", cert.not_after.to_string()), ev("days_remaining", ((cert.not_after - now) / DAY).to_string())]),
        );
    }

    // Signature algorithm.
    let sig = oids::sig_alg(&cert.sig_oid);
    if cert.sig_oid != cert.outer_sig_oid {
        out.push(
            draft(
                "NKA-CERT-004",
                C::ConfirmedWeakness,
                S::Medium,
                Conf::High,
                "RFC 5280 section 4.1.1.2",
                "The signature algorithm inside the signed portion differs from the one outside it. Conforming parsers must reject this.",
                "Treat the certificate as malformed and reissue it.",
                "Structure only; the signature was not verified.",
            )
            .finish(asset, vec![ev("inner_oid", cert.sig_oid.clone()), ev("outer_oid", cert.outer_sig_oid.clone())]),
        );
    }
    // A self-issued CA's own signature is not what clients rely on, so a weak hash there is context, not a defect.
    let root = cert.self_issued && cert.is_ca == Some(true);
    match sig {
        None => out.push(
            draft(
                "NKA-SIG-003",
                C::UnsupportedConfiguration,
                S::Info,
                Conf::High,
                "NoKitty assessment methodology, docs/development/ASSESSMENT.md section 4",
                "The signature algorithm identifier is not classified by this version.",
                "No action is implied.",
                "An unrecognized identifier is not evidence of weakness or of strength.",
            )
            .finish(asset, vec![ev("signature_oid", cert.sig_oid.clone())]),
        ),
        Some(s) => {
            let e = vec![
                ev("signature_algorithm", s.name),
                ev("signature_oid", cert.sig_oid.clone()),
                ev("self_issued_ca", root.to_string()),
            ];
            match s.hash {
                HashClass::Md2 | HashClass::Md5 => out.push(
                    draft(
                        "NKA-SIG-001",
                        if root { C::Informational } else { C::ConfirmedWeakness },
                        if root { S::Info } else { S::High },
                        if root { Conf::Medium } else { Conf::High },
                        "RFC 6151 (MD5 collision attacks); RFC 6149 (MD2 historic)",
                        "The certificate is signed with a hash function for which practical collisions exist.",
                        if root { "Self-signed root signatures are not what clients rely on; no action unless you control and can reissue the root." } else { "Reissue the certificate signed with SHA-256 or stronger." },
                        "Reflects the declared algorithm only.",
                    )
                    .finish(asset, e),
                ),
                HashClass::Sha1 => out.push(
                    draft(
                        "NKA-SIG-002",
                        if root { C::Informational } else { C::ConfirmedWeakness },
                        if root { S::Info } else { S::Medium },
                        if root { Conf::Medium } else { Conf::High },
                        "NIST SP 800-131A Rev. 2 (SHA-1 not acceptable for digital signature generation); CA/Browser Forum Baseline Requirements",
                        "The certificate is signed with SHA-1, which is deprecated for signatures after demonstrated practical collisions.",
                        if root { "Self-signed root signatures are not what clients rely on; no action unless you control and can reissue the root." } else { "Reissue the certificate signed with SHA-256 or stronger." },
                        "Reflects the declared algorithm only.",
                    )
                    .finish(asset, e),
                ),
                HashClass::InParameters => out.push(
                    draft(
                        "NKA-SIG-004",
                        C::Unknown,
                        S::Info,
                        Conf::High,
                        "RFC 4055 / RFC 8017 (RSASSA-PSS parameters)",
                        "The certificate uses RSASSA-PSS, whose hash is carried in parameters this version does not parse, so the hash was not assessed.",
                        "No action is implied.",
                        "The hash function and salt length were not inspected.",
                    )
                    .finish(asset, e),
                ),
                HashClass::Current => {}
            }
        }
    }
    let mut kf = key_findings(asset, &cert.key, "certificate's public key");
    if let (Some(f), Some(s)) = (kf.iter_mut().find(|f| f.id == "NKA-PQ-001"), sig) {
        f.evidence.push(ev("signature_algorithm", s.name));
        f.evidence.push(ev(
            "signature_quantum_class",
            pq::classify_kind(s.key).as_str(),
        ));
    }
    out.append(&mut kf);
    let _ = cert.version; // version is validated during parsing; v1/v2 are not themselves findings
    out
}

/// Assess one DER `SubjectPublicKeyInfo`.
pub(crate) fn assess_spki_der(asset: &str, data: &[u8]) -> Vec<Finding> {
    let mut r = Reader::new(data);
    let parsed = r.next().and_then(|t| {
        if r.is_empty() {
            parse_spki(&t)
        } else {
            Err(DerError::BadLength)
        }
    });
    match parsed {
        Ok(k) => key_findings(asset, &k, "public key"),
        Err(e) => vec![incomplete(asset, der_reason(e))],
    }
}

pub(crate) fn incomplete_finding(asset: &str, reason: &str) -> Finding {
    incomplete(asset, reason)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(tag: u8, c: &[u8]) -> Tlv<'_> {
        Tlv {
            tag,
            content: c,
            raw: c,
        }
    }

    #[test]
    fn time_parsing_matches_known_epochs() {
        assert_eq!(parse_time(&t(der::UTC_TIME, b"700101000000Z")), Some(0));
        assert_eq!(
            parse_time(&t(der::UTC_TIME, b"000101000000Z")),
            Some(946_684_800)
        );
        assert_eq!(
            parse_time(&t(der::UTC_TIME, b"500101000000Z")),
            Some(-631_152_000)
        );
        assert_eq!(
            parse_time(&t(der::GENERALIZED_TIME, b"20380119031408Z")),
            Some(2_147_483_648)
        );
        assert_eq!(
            parse_time(&t(der::GENERALIZED_TIME, b"20240229120000Z")),
            Some(1_709_208_000)
        );
    }

    #[test]
    fn time_parsing_rejects_invalid() {
        for bad in [
            &b"230230000000Z"[..],
            b"231301000000Z",
            b"230101240000Z",
            b"230101000060Z",
            b"230101000000",
            b"23010100000Z",
            b"2301010000+0Z",
        ] {
            assert_eq!(parse_time(&t(der::UTC_TIME, bad)), None, "{bad:?}");
        }
        assert_eq!(
            parse_time(&t(der::GENERALIZED_TIME, b"21000229000000Z")),
            None
        );
        assert_eq!(parse_time(&t(der::UTC_TIME, b"20240101000000Z")), None); // wrong length for tag
    }
}
