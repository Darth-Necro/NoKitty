//! Report assembly and rendering (plain text and JSON). Rendering never includes anything that is not a
//! [`Finding`] field or a target label, so excluded data cannot leak through a renderer.

use crate::finding::{Classification, Finding, Severity};
use std::fmt::Write as _;

/// Outcome of inspecting one explicitly selected target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The label used for the target in findings.
    pub asset: String,
    /// What the target was inspected as (`certificate`, `public-key`, `key-file`).
    pub kind: &'static str,
    /// Number of objects inspected inside the target (for example certificates in a bundle).
    pub objects_inspected: usize,
    /// Whether the inspection was complete.
    pub complete: bool,
}

/// A complete assessment report.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Report {
    /// Every target the caller selected, including those that could not be inspected.
    pub targets: Vec<Target>,
    /// All findings, in a deterministic order.
    pub findings: Vec<Finding>,
    /// Seconds since the Unix epoch used as "now" for time-dependent checks.
    pub evaluated_at: i64,
}

/// Version of the JSON report schema. Increment on any incompatible change.
pub const SCHEMA_VERSION: u32 = 1;

impl Report {
    /// Highest severity among findings that make a claim about a weakness (confirmed or potential).
    #[must_use]
    pub fn max_weakness_severity(&self) -> Option<Severity> {
        self.findings
            .iter()
            .filter(|f| {
                matches!(
                    f.classification,
                    Classification::ConfirmedWeakness | Classification::PotentialWeakness
                )
            })
            .map(|f| f.severity)
            .max()
    }

    /// Replace each asset label with `target-N` (1-based, by target order) so that paths, which may contain
    /// user names, are absent from the output.
    pub fn redact_assets(&mut self) {
        let map: Vec<(String, String)> = self
            .targets
            .iter()
            .enumerate()
            .map(|(i, t)| (t.asset.clone(), format!("target-{}", i + 1)))
            .collect();
        for t in &mut self.targets {
            if let Some((_, to)) = map.iter().find(|(from, _)| *from == t.asset) {
                t.asset.clone_from(to);
            }
        }
        for f in &mut self.findings {
            // Labels may carry an object suffix (`path#2`); rewrite the leading target label only.
            for (from, to) in &map {
                if f.asset == *from {
                    f.asset.clone_from(to);
                } else if let Some(rest) = f.asset.strip_prefix(&format!("{from}#")) {
                    f.asset = format!("{to}#{rest}");
                }
            }
        }
    }

    /// Plain-text rendering. Severity is spelled out in words; nothing depends on colour.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut o = String::new();
        let _ = writeln!(o, "NoKitty cryptographic health check (read-only, local)");
        let _ = writeln!(o, "Nothing was modified, transmitted or executed.");
        let _ = writeln!(o, "Evaluated at: {} (Unix seconds)", self.evaluated_at);
        let _ = writeln!(o);
        let _ = writeln!(o, "Targets inspected: {}", self.targets.len());
        for t in &self.targets {
            let _ = writeln!(
                o,
                "  - {} [{}] objects={} inspection={}",
                t.asset,
                t.kind,
                t.objects_inspected,
                if t.complete { "complete" } else { "INCOMPLETE" }
            );
        }
        let _ = writeln!(o);
        if self.findings.is_empty() {
            let _ = writeln!(
                o,
                "No findings. This is not a statement that the targets are secure; see limitations."
            );
        }
        for f in &self.findings {
            let _ = writeln!(
                o,
                "[{}] {} ({}, confidence {})",
                f.severity.as_str().to_uppercase(),
                f.id,
                f.classification.as_str(),
                f.confidence.as_str()
            );
            let _ = writeln!(o, "  asset:       {}", f.asset);
            for (k, v) in &f.evidence {
                let _ = writeln!(o, "  evidence:    {k} = {v}");
            }
            let _ = writeln!(o, "  standard:    {}", f.standard);
            let _ = writeln!(o, "  why:         {}", f.explanation);
            let _ = writeln!(o, "  what to do:  {}", f.remediation);
            let _ = writeln!(o, "  limits:      {}", f.limitations);
            let _ = writeln!(o);
        }
        let _ = writeln!(o, "Summary: {} finding(s).", self.findings.len());
        let _ = writeln!(
            o,
            "This report is automated analysis of the selected inputs only. It is not an audit or certification."
        );
        o
    }

    /// JSON rendering (schema version [`SCHEMA_VERSION`]). Keys are emitted in a fixed order.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut o = String::new();
        let _ = write!(
            o,
            "{{\"schema_version\":{SCHEMA_VERSION},\"tool\":\"nokitty-assess\",\"tool_version\":{},\"evaluated_at\":{},\"read_only\":true,\"targets\":[",
            js(env!("CARGO_PKG_VERSION")),
            self.evaluated_at
        );
        for (i, t) in self.targets.iter().enumerate() {
            if i > 0 {
                o.push(',');
            }
            let _ = write!(
                o,
                "{{\"asset\":{},\"kind\":{},\"objects_inspected\":{},\"complete\":{}}}",
                js(&t.asset),
                js(t.kind),
                t.objects_inspected,
                t.complete
            );
        }
        o.push_str("],\"findings\":[");
        for (i, f) in self.findings.iter().enumerate() {
            if i > 0 {
                o.push(',');
            }
            let _ = write!(
                o,
                "{{\"id\":{},\"asset\":{},\"classification\":{},\"severity\":{},\"confidence\":{},\"evidence\":{{",
                js(f.id),
                js(&f.asset),
                js(f.classification.as_str()),
                js(f.severity.as_str()),
                js(f.confidence.as_str())
            );
            for (j, (k, v)) in f.evidence.iter().enumerate() {
                if j > 0 {
                    o.push(',');
                }
                let _ = write!(o, "{}:{}", js(k), js(v));
            }
            let _ = write!(
                o,
                "}},\"standard\":{},\"explanation\":{},\"remediation\":{},\"limitations\":{}}}",
                js(f.standard),
                js(&f.explanation),
                js(&f.remediation),
                js(f.limitations)
            );
        }
        o.push_str("]}\n");
        o
    }
}

/// JSON string literal with RFC 8259 escaping.
fn js(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{2028}' || c == '\u{2029}' => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_escaping() {
        assert_eq!(
            js("a\"b\\c\n\u{1}\u{2028}é"),
            "\"a\\\"b\\\\c\\n\\u0001\\u2028é\""
        );
    }
}
