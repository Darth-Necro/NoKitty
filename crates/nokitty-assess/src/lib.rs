//! # `nokitty-assess`
//!
//! A local, **read-only** cryptographic health check (requirements NK-DEF-004 to NK-DEF-009, NK-DEF-018).
//!
//! * Only targets the caller names are inspected. There is no directory traversal and no network access.
//! * Inputs are size-bounded, symbolic links are refused, and nothing is written, executed or modified.
//! * Private-key blocks are recognized by their PEM label and never decoded; key files are assessed from
//!   permission metadata without being opened.
//! * Certificates and public keys are read *structurally*. No signature is verified and no trust decision is
//!   made; see the limitations in `docs/development/ASSESSMENT.md`.
//! * This crate contains no cryptographic primitive and decides nothing about authorization.
//!
//! The crate has no dependency on any provider crate. It uses `nokitty-core` only for object identifier
//! handling and the algorithm table.

#![forbid(unsafe_code)]

mod armor;
mod cert;
mod der;
mod finding;
mod input;
mod oids;
mod perms;
pub mod pq;
mod report;

pub use cert::EXPIRY_WARNING_DAYS;
pub use finding::{Classification, Confidence, Finding, Severity};
pub use input::MAX_INPUT_BYTES;
pub use report::{Report, SCHEMA_VERSION, Target};

use finding::{Draft, ev};
use std::path::Path;
use zeroize::Zeroize;

/// What a selected target is inspected as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// One DER certificate, or a PEM file holding up to 16 certificates.
    Certificate,
    /// One DER `SubjectPublicKeyInfo`, or PEM `PUBLIC KEY` blocks.
    PublicKey,
    /// A private-key file, assessed from permission metadata only.
    KeyFile,
}

impl Kind {
    const fn label(self) -> &'static str {
        match self {
            Kind::Certificate => "certificate",
            Kind::PublicKey => "public-key",
            Kind::KeyFile => "key-file",
        }
    }
}

/// Inspect one explicitly selected target and add the result to `report`.
///
/// Never panics on malformed input and never returns an error: a target that cannot be inspected becomes an
/// `incomplete-inspection` finding and a `complete: false` target entry.
pub fn inspect(report: &mut Report, kind: Kind, path: &Path) {
    let asset = path.display().to_string();
    let now = report.evaluated_at;
    let (findings, objects, complete) = match kind {
        Kind::KeyFile => {
            let (f, complete) = perms::assess(&asset, path);
            (f, 0, complete)
        }
        Kind::Certificate | Kind::PublicKey => match input::read_bounded(path) {
            Err(reason) => (vec![cert::incomplete_finding(&asset, reason)], 0, false),
            Ok(mut bytes) => {
                let r = inspect_bytes(kind, &asset, &bytes, now);
                bytes.zeroize();
                r
            }
        },
    };
    report.targets.push(Target {
        asset,
        kind: kind.label(),
        objects_inspected: objects,
        complete,
    });
    report.findings.extend(findings);
}

/// Inspect in-memory bytes as `kind` (certificate or public key). Exposed for testing and embedding.
#[must_use]
pub fn inspect_bytes(
    kind: Kind,
    asset: &str,
    bytes: &[u8],
    now: i64,
) -> (Vec<Finding>, usize, bool) {
    let mut findings = Vec::new();
    let mut objects = 0usize;
    let mut complete = true;
    let wanted = if kind == Kind::Certificate {
        "CERTIFICATE"
    } else {
        "PUBLIC KEY"
    };
    let looks_pem = bytes.windows(11).any(|w| w == b"-----BEGIN ");
    let push_incomplete = |findings: &mut Vec<Finding>, why: &str| {
        findings.push(cert::incomplete_finding(asset, why));
    };

    if looks_pem {
        let Ok(text) = std::str::from_utf8(bytes) else {
            push_incomplete(&mut findings, "not-valid-utf8-text");
            return (findings, 0, false);
        };
        let mut scan = armor::scan(text);
        for label in &scan.refused_private {
            findings.push(
                Draft {
                    id: "NKA-INPUT-002",
                    classification: Classification::Informational,
                    severity: Severity::Info,
                    confidence: Confidence::High,
                    standard: "NoKitty privacy requirements, docs/security/ASSESSMENT_PRIVACY.md",
                    explanation: "The file contains private or encrypted key material. It was not decoded or inspected, and none of it appears in this report.".to_owned(),
                    remediation: "Assess certificates and public keys from files that do not also hold private keys. To check the key file's permissions, use the key-file check.".to_owned(),
                    limitations: "Only the PEM label was read.",
                }
                .finish(asset, vec![ev("pem_label", label.clone())]),
            );
        }
        if scan.undecodable > 0 {
            complete = false;
            push_incomplete(&mut findings, "undecodable-pem-block");
        }
        if scan.skipped > 0 {
            complete = false;
            findings.push(cert::incomplete_finding(asset, "more-than-16-pem-blocks"));
        }
        let mut seen = 0usize;
        for block in &scan.blocks {
            if block.label != wanted {
                complete = false;
                findings.push(cert::incomplete_finding(
                    asset,
                    "pem-label-does-not-match-requested-check",
                ));
                continue;
            }
            seen += 1;
            let label = if scan.blocks.len() > 1 {
                format!("{asset}#{seen}")
            } else {
                asset.to_owned()
            };
            objects += 1;
            findings.extend(inspect_der(kind, &label, &block.der, now));
        }
        if objects == 0 && scan.refused_private.is_empty() && complete {
            complete = false;
            push_incomplete(&mut findings, "no-pem-block-found");
        }
        scan.blocks.clear();
    } else {
        objects = 1;
        findings.extend(inspect_der(kind, asset, bytes, now));
    }
    let complete = complete
        && !findings
            .iter()
            .any(|f| f.classification == Classification::IncompleteInspection);
    (findings, objects, complete)
}

fn inspect_der(kind: Kind, asset: &str, der: &[u8], now: i64) -> Vec<Finding> {
    match kind {
        Kind::Certificate => cert::assess_certificate_der(asset, der, now),
        _ => cert::assess_spki_der(asset, der),
    }
}

/// Command-line exit status for a finished report (`docs/development/ASSESSMENT.md` §3.4).
///
/// * `0`: complete inspection, no confirmed or potential weakness at Medium or above.
/// * `20`: at least one confirmed or potential weakness at Medium or above.
/// * `21`: no such finding, but at least one target was not completely inspected.
#[must_use]
pub fn exit_status(report: &Report) -> i32 {
    if report.max_weakness_severity() >= Some(Severity::Medium) {
        20
    } else if report.targets.iter().any(|t| !t.complete) {
        21
    } else {
        0
    }
}

/// Current time as Unix seconds, or 0 if the clock is before the epoch.
#[must_use]
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}
