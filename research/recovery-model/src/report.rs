use crate::analysis::{
    CutSet, birnbaum, cut_set_probability, minimal_cut_sets, oracle_probability, probability,
    shared_references, single_points_of_failure,
};
use crate::{Error, Model, Node, Ratio};
use std::fmt::Write as _;

const MAX_CUT_SETS_LISTED: usize = 40;
const DECIMAL_DIGITS: usize = 12;

/// Replaces every byte outside `[A-Za-z0-9._-]` and shortens to 64 bytes, so that a file name can be shown
/// on a terminal without being able to inject control sequences.
#[must_use]
pub fn safe_label(raw: &str) -> String {
    raw.chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Outcome of the optional exhaustive recomputation. It is a value, not a word in the report text: a file
/// name or an event name can contain any word the report prints, so text must never be searched for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleCheck {
    /// The cross-check was not requested.
    NotRequested,
    /// The exhaustive enumeration produced exactly the cut-set result.
    Agrees,
    /// The two exact results differ. This indicates a defect in the model and is always reported.
    Disagrees,
}

/// An advisory report together with the structured result of its oracle cross-check.
#[derive(Clone, Debug)]
pub struct Report {
    /// Plain ASCII text for a terminal or a file.
    pub text: String,
    /// Result of the optional cross-check.
    pub oracle: OracleCheck,
}

fn with_decimal(r: Ratio) -> String {
    match r.to_decimal(DECIMAL_DIGITS) {
        Some(d) => format!("{r} = {d} (truncated)"),
        None => format!("{r}"),
    }
}

fn write_summary(out: &mut String, model: &Model, label: &str, top: Node, p_top: Ratio) {
    let _ = writeln!(out, "recovery-model report (advisory; NOT operational)");
    let _ = writeln!(
        out,
        "This tool performs no cryptographic operation and recovers nothing. Probabilities are inputs, not measurements."
    );
    let _ = writeln!(out, "scenario: {}", safe_label(label));
    let _ = writeln!(
        out,
        "basic events: {}   gates: {}   top: {}",
        model.events().len(),
        model.gates().len(),
        model.name(top)
    );
    let _ = writeln!(out, "P(top event) = {}", with_decimal(p_top));
}

fn write_cut_sets(out: &mut String, model: &Model, cuts: &[CutSet]) -> Result<(), Error> {
    let max_order = cuts.iter().map(|c| c.order()).max().unwrap_or(0);
    let histogram: Vec<String> = (1..=max_order)
        .map(|o| format!("{o}:{}", cuts.iter().filter(|c| c.order() == o).count()))
        .collect();
    let _ = writeln!(
        out,
        "minimal cut sets: {} (order:count {})",
        cuts.len(),
        histogram.join(" ")
    );

    let mut ranked = Vec::with_capacity(cuts.len());
    for cut in cuts {
        ranked.push((*cut, cut_set_probability(model, *cut)?));
    }
    ranked.sort_by(|x, y| {
        x.0.order()
            .cmp(&y.0.order())
            .then_with(|| y.1.cmp(&x.1))
            .then_with(|| x.0.mask().cmp(&y.0.mask()))
    });
    for (cut, p) in ranked.iter().take(MAX_CUT_SETS_LISTED) {
        let names: Vec<&str> = cut
            .events()
            .iter()
            .map(|i| model.events()[*i].name.as_str())
            .collect();
        let _ = writeln!(
            out,
            "  order {}  p={}  {{{}}}",
            cut.order(),
            p,
            names.join(", ")
        );
    }
    if ranked.len() > MAX_CUT_SETS_LISTED {
        let _ = writeln!(out, "  (+{} more)", ranked.len() - MAX_CUT_SETS_LISTED);
    }
    Ok(())
}

fn write_dependencies(out: &mut String, model: &Model, cuts: &[CutSet]) {
    let spof = single_points_of_failure(cuts);
    if spof.is_empty() {
        let _ = writeln!(out, "single points of failure: none");
    } else {
        let names: Vec<&str> = spof
            .iter()
            .map(|i| model.events()[*i].name.as_str())
            .collect();
        let _ = writeln!(out, "single points of failure: {}", names.join(", "));
    }

    let shared = shared_references(model);
    if shared.is_empty() {
        let _ = writeln!(
            out,
            "shared dependencies (used by more than one gate): none"
        );
    } else {
        let items: Vec<String> = shared
            .iter()
            .map(|(n, c)| format!("{} ({c} gates)", model.name(*n)))
            .collect();
        let _ = writeln!(
            out,
            "shared dependencies (used by more than one gate): {}",
            items.join(", ")
        );
    }
}

fn write_importance(out: &mut String, model: &Model) -> Result<(), Error> {
    let mut importance = Vec::with_capacity(model.events().len());
    for i in 0..model.events().len() {
        importance.push((i, birnbaum(model, i)?));
    }
    importance.sort_by(|x, y| {
        y.1.cmp(&x.1)
            .then_with(|| model.events()[x.0].name.cmp(&model.events()[y.0].name))
    });
    let _ = writeln!(out, "importance (Birnbaum, exact, most important first):");
    for (i, value) in &importance {
        let _ = writeln!(
            out,
            "  {:<24} {}",
            model.events()[*i].name,
            with_decimal(*value)
        );
    }
    Ok(())
}

fn write_oracle(out: &mut String, model: &Model, p_top: Ratio) -> Result<OracleCheck, Error> {
    let oracle = oracle_probability(model)?;
    let states = model.events().len();
    if oracle == p_top {
        let _ = writeln!(
            out,
            "oracle cross-check (exhaustive, 2^{states} states): agrees"
        );
        Ok(OracleCheck::Agrees)
    } else {
        let _ = writeln!(
            out,
            "oracle cross-check (exhaustive, 2^{states} states): DISAGREES: cut-set method {p_top}, oracle {oracle}"
        );
        Ok(OracleCheck::Disagrees)
    }
}

/// Renders the advisory report. With `check_oracle` the exact result is also recomputed by exhaustive
/// enumeration of every state and the two are compared; the comparison result is returned as a value in
/// [`Report::oracle`] as well as being written into the text.
///
/// # Errors
/// Any refusal of the analyses ([`Error::Overflow`], [`Error::TooLarge`], ...). A disagreement between the
/// two methods is not an error of this function: it is reported as [`OracleCheck::Disagrees`].
pub fn render(model: &Model, label: &str, check_oracle: bool) -> Result<Report, Error> {
    model.validate()?;
    let top = model.top().ok_or(Error::NoTop)?;
    let cuts = minimal_cut_sets(model)?;
    let p_top = probability(model)?;

    let mut text = String::new();
    write_summary(&mut text, model, label, top, p_top);
    write_cut_sets(&mut text, model, &cuts)?;
    write_dependencies(&mut text, model, &cuts);
    write_importance(&mut text, model)?;
    let oracle = if check_oracle {
        write_oracle(&mut text, model, p_top)?
    } else {
        OracleCheck::NotRequested
    };
    Ok(Report { text, oracle })
}
