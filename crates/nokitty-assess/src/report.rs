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
    ///
    /// Strings that come from the inspected input (file names, PEM labels) are chosen by whoever supplied the
    /// file. Control characters, bidirectional formatting characters and the invisible format characters in them
    /// are written as `\u{..}` escapes, so that a name or label cannot start a terminal control sequence (erase or
    /// move the cursor, change the title), begin a line of its own and forge a finding, or look like another
    /// name. A backslash is written as two, so the text can be decoded back to the exact name. The JSON
    /// rendering escapes the same characters.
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
                plain(&t.asset),
                plain(t.kind),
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
                plain(f.id),
                f.classification.as_str(),
                f.confidence.as_str()
            );
            let _ = writeln!(o, "  asset:       {}", plain(&f.asset));
            for (k, v) in &f.evidence {
                let _ = writeln!(o, "  evidence:    {} = {}", plain(k), plain(v));
            }
            let _ = writeln!(o, "  standard:    {}", plain(f.standard));
            let _ = writeln!(o, "  why:         {}", plain(&f.explanation));
            let _ = writeln!(o, "  what to do:  {}", plain(&f.remediation));
            let _ = writeln!(o, "  limits:      {}", plain(f.limitations));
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

/// Characters that must not reach a terminal or a log line as themselves: the control characters (newline, which
/// would let a file name forge a line of the report; escape, which starts terminal control sequences; DEL and the
/// C1 range), the line and paragraph separators, the bidirectional formatting characters, which make text
/// display in a different order than it is stored, and six invisible format characters, which have no visible
/// form, so that two names that differ only in them would print alike: the soft hyphen U+00AD, the zero width
/// space, non-joiner and joiner U+200B to U+200D, the word joiner U+2060 and the zero width no-break space
/// U+FEFF. These six are the list that the owner approved (decision D-8 of
/// `docs/development/MATURITY_FRAMEWORK.md`); other format characters of Unicode category Cf are not covered, and
/// a legitimate zero width non-joiner or joiner (Persian, Indic scripts, emoji sequences) is shown as an escape.
fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// `s` with every unsafe character written as its `\u{..}` escape and every backslash written as two. All other
/// characters are unchanged, so a report about names without a backslash or an unsafe character is byte-for-byte
/// what it was.
///
/// The mapping can be undone, so two different names never print alike: in the output a backslash occurs only as
/// `\\` (a backslash of the input) or as the start of `\u{hex}` (an unsafe character), and every other character
/// stands for itself. A name that contains the text `\u{1b}` therefore prints as `\\u{1b}`, and a name that
/// contains the escape character prints as `\u{1b}`.
fn plain(s: &str) -> Cow<'_, str> {
    if !s.chars().any(|c| c == '\\' || is_unsafe_char(c)) {
        return Cow::Borrowed(s);
    }
    let mut o = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if c == '\\' {
            o.push_str("\\\\");
        } else if is_unsafe_char(c) {
            o.extend(c.escape_unicode());
        } else {
            o.push(c);
        }
    }
    Cow::Owned(o)
}

/// JSON string literal with RFC 8259 escaping, plus `\uXXXX` for every unsafe character (DEL, the C1 range, the
/// bidirectional formatting characters and the invisible format characters are valid in JSON but not safe to
/// print).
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
            c if is_unsafe_char(c) => {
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

    #[test]
    fn json_escapes_del_c1_and_bidirectional_controls() {
        assert_eq!(
            js("\u{7f}\u{85}\u{9b}\u{202e}\u{2066}\u{200f}"),
            "\"\\u007f\\u0085\\u009b\\u202e\\u2066\\u200f\""
        );
    }

    #[test]
    fn text_writes_unsafe_characters_as_escapes_and_leaves_the_rest_alone() {
        assert_eq!(plain("a/b c d é 日本"), "a/b c d é 日本");
        assert!(matches!(plain("clean"), Cow::Borrowed(_)));
        assert_eq!(
            plain("x\u{1b}[2K\ny\u{7f}\u{9b}\u{202e}\u{2028}"),
            "x\\u{1b}[2K\\u{a}y\\u{7f}\\u{9b}\\u{202e}\\u{2028}"
        );
    }

    #[test]
    fn text_writes_a_backslash_as_two_so_that_an_escape_cannot_be_forged() {
        assert_eq!(plain("a\\b"), "a\\\\b");
        assert!(matches!(plain("a/b"), Cow::Borrowed(_)));
        // A name that holds the text of an escape does not print like the name that holds the character.
        assert_eq!(plain("x\\u{1b}y"), "x\\\\u{1b}y");
        assert_eq!(plain("x\u{1b}y"), "x\\u{1b}y");
        assert_ne!(plain("x\\u{1b}y"), plain("x\u{1b}y"));
    }

    #[test]
    fn text_and_json_write_the_invisible_format_characters_as_escapes() {
        // The six characters of decision D-8, written out here and not derived from the code under test.
        for (c, text, json) in [
            ('\u{00ad}', "\\u{ad}", "\\u00ad"),
            ('\u{200b}', "\\u{200b}", "\\u200b"),
            ('\u{200c}', "\\u{200c}", "\\u200c"),
            ('\u{200d}', "\\u{200d}", "\\u200d"),
            ('\u{2060}', "\\u{2060}", "\\u2060"),
            ('\u{feff}', "\\u{feff}", "\\ufeff"),
        ] {
            let name = format!("a{c}b");
            assert_eq!(
                plain(&name),
                format!("a{text}b"),
                "text, U+{:04X}",
                c as u32
            );
            assert_eq!(
                js(&name),
                format!("\"a{json}b\""),
                "json, U+{:04X}",
                c as u32
            );
        }
        // Names that differ only in an invisible character print differently.
        assert_ne!(plain("admin"), plain("adm\u{200b}in"));
        // The characters next to the six are not touched: U+00AC and U+00AE, U+2010, U+2061 and U+FEFE.
        assert!(matches!(
            plain("\u{ac}\u{ae}\u{2010}\u{2061}\u{fefe}"),
            Cow::Borrowed(_)
        ));
    }

    /// Inverse of `plain`: `\\` is a backslash, `\u{hex}` is the character with that code point.
    fn unplain(s: &str) -> Option<String> {
        let mut o = String::new();
        let mut it = s.chars();
        while let Some(c) = it.next() {
            if c != '\\' {
                o.push(c);
                continue;
            }
            match it.next()? {
                '\\' => o.push('\\'),
                'u' => {
                    if it.next()? != '{' {
                        return None;
                    }
                    let mut hex = String::new();
                    loop {
                        let h = it.next()?;
                        if h == '}' {
                            break;
                        }
                        hex.push(h);
                    }
                    o.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
                }
                _ => return None,
            }
        }
        Some(o)
    }

    #[test]
    fn text_escaping_can_be_undone_so_two_names_never_print_alike() {
        // Every string of up to four characters over an alphabet that holds the backslash, the characters of an
        // escape (`u`, `{`, `}`, hex digits), plain characters and one character of each unsafe class.
        let alphabet = [
            '\\', 'u', '{', '}', '1', 'b', 'a', '\u{1b}', '\u{85}', '\u{202e}', '\u{200b}',
            '\u{feff}', 'é',
        ];
        let mut strings = vec![String::new()];
        let mut layer = vec![String::new()];
        for _ in 0..4 {
            let mut next = Vec::with_capacity(layer.len() * alphabet.len());
            for s in &layer {
                for &c in &alphabet {
                    let mut t = s.clone();
                    t.push(c);
                    next.push(t);
                }
            }
            strings.extend(next.iter().cloned());
            layer = next;
        }
        assert_eq!(strings.len(), 1 + 13 + 169 + 2197 + 28561);
        let mut seen = std::collections::HashSet::new();
        for s in &strings {
            let printed = plain(s).into_owned();
            assert_eq!(
                unplain(&printed).as_deref(),
                Some(s.as_str()),
                "{s:?} printed as {printed:?}"
            );
            assert!(seen.insert(printed), "two inputs print alike: {s:?}");
        }
    }
}
