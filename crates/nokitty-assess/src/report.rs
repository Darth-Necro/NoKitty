//! Report assembly and rendering (plain text and JSON). Rendering never includes anything that is not a
//! [`Finding`] field or a target label, so excluded data cannot leak through a renderer.

use crate::finding::{Classification, Finding, Severity};
use std::borrow::Cow;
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
                esc(&t.asset),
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
            let _ = writeln!(o, "  asset:       {}", esc(&f.asset));
            for (k, v) in &f.evidence {
                let _ = writeln!(o, "  evidence:    {} = {}", esc(k), esc(v));
            }
            let _ = writeln!(o, "  standard:    {}", f.standard);
            let _ = writeln!(o, "  why:         {}", esc(&f.explanation));
            let _ = writeln!(o, "  what to do:  {}", esc(&f.remediation));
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

/// Characters that must not reach a terminal, a log or a pipe unescaped: the C0 and C1 controls (including ESC,
/// CR, LF, NUL and DEL), the Unicode line and paragraph separators, and the zero-width and bidirectional
/// formatting characters, which can make one string display as another. File names and PEM labels come from the
/// caller's environment and from untrusted files, so they can contain any of these.
fn display_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{2069}'
                | '\u{feff}'
        )
}

/// `s` with every display-unsafe character shown as `\u{..}` and every backslash doubled, so an escape is never
/// ambiguous. Applied to every string of the plain-text report that is not a fixed literal; a newline inside a
/// file name therefore cannot start a line that looks like a finding.
fn esc(s: &str) -> Cow<'_, str> {
    if !s.chars().any(|c| c == '\\' || display_unsafe(c)) {
        return Cow::Borrowed(s);
    }
    let mut o = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if c == '\\' {
            o.push_str("\\\\");
        } else if display_unsafe(c) {
            let _ = write!(o, "\\u{{{:x}}}", c as u32);
        } else {
            o.push(c);
        }
    }
    Cow::Owned(o)
}

/// JSON string literal with RFC 8259 escaping, extended to the characters of [`display_unsafe`] (JSON permits
/// DEL and the C1 controls raw, but a terminal that prints the document would act on them).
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
            c if (c as u32) < 0x20 || display_unsafe(c) => {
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
    fn escaping_covers_controls_separators_format_characters_and_backslash() {
        assert_eq!(esc("plain caf\u{e9}"), "plain caf\u{e9}");
        assert!(matches!(esc("plain"), Cow::Borrowed(_)));
        assert_eq!(esc("a\u{1b}[2Jb"), "a\\u{1b}[2Jb");
        assert_eq!(esc("x\ny\rz\tw\0"), "x\\u{a}y\\u{d}z\\u{9}w\\u{0}");
        assert_eq!(esc("del\u{7f}c1\u{85}\u{9b}"), "del\\u{7f}c1\\u{85}\\u{9b}");
        assert_eq!(esc("rlo\u{202e}x"), "rlo\\u{202e}x");
        assert_eq!(
            esc("zw\u{200b}\u{feff}\u{2028}"),
            "zw\\u{200b}\\u{feff}\\u{2028}"
        );
        // A literal backslash is doubled, so the text `\u{1b}` cannot be mistaken for an escaped ESC.
        assert_eq!(esc("a\\b"), "a\\\\b");
        assert_eq!(esc("\\u{1b}"), "\\\\u{1b}");
    }

    #[test]
    fn the_text_report_escapes_every_string_that_is_not_a_literal() {
        use crate::finding::{Confidence, Finding};
        let hostile =
            "x\n[INFO] NKA-FORGED (informational, confidence high)\u{1b}]0;t\u{7}\u{202e}";
        let report = Report {
            targets: vec![Target {
                asset: hostile.to_owned(),
                kind: "certificate",
                objects_inspected: 0,
                complete: false,
            }],
            findings: vec![Finding {
                id: "NKA-INPUT-001",
                asset: hostile.to_owned(),
                classification: Classification::IncompleteInspection,
                severity: Severity::Low,
                confidence: Confidence::High,
                evidence: vec![("k\u{1b}".to_owned(), hostile.to_owned())],
                standard: "s",
                explanation: hostile.to_owned(),
                remediation: hostile.to_owned(),
                limitations: "l",
            }],
            evaluated_at: 0,
        };
        let text = report.to_text();
        assert!(
            !text.chars().any(|c| c != '\n' && display_unsafe(c)),
            "{text:?}"
        );
        assert!(
            text.lines().all(|l| !l.starts_with("[INFO] NKA-FORGED")),
            "{text}"
        );
        assert!(text.contains("\\u{1b}]0;t\\u{7}\\u{202e}"));
        let json = report.to_json();
        assert!(!json.chars().any(|c| c != '\n' && display_unsafe(c)));
        assert_eq!(json.lines().count(), 1);
    }

    #[test]
    fn json_escaping() {
        assert_eq!(
            js("a\"b\\c\n\u{1}\u{2028}é"),
            "\"a\\\"b\\\\c\\n\\u0001\\u2028é\""
        );
    }
}
