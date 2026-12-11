use crate::model::GateKind;
use crate::{Error, Model, Prob};

/// Largest scenario text accepted, in bytes.
pub const MAX_SCENARIO_BYTES: usize = 64 * 1024;
const MAX_LINES: usize = 2000;
const MAX_LINE_BYTES: usize = 512;
const MAX_DIGITS: usize = 30;

fn fail<T>(line: usize, reason: &str) -> Result<T, Error> {
    Err(Error::Parse {
        line,
        reason: reason.to_owned(),
    })
}

fn number(token: &str, line: usize, what: &str) -> Result<u128, Error> {
    if token.is_empty() || token.len() > MAX_DIGITS || !token.bytes().all(|b| b.is_ascii_digit()) {
        return fail(
            line,
            &format!("{what} must be 1 to {MAX_DIGITS} decimal digits"),
        );
    }
    token
        .parse::<u128>()
        .or_else(|_| fail(line, &format!("{what} is out of range")))
}

fn fraction(token: &str, line: usize) -> Result<Prob, Error> {
    let Some((n, d)) = token.split_once('/') else {
        return fail(line, "a probability is written num/den, for example 1/100");
    };
    let (num, den) = (
        number(n, line, "numerator")?,
        number(d, line, "denominator")?,
    );
    Prob::new(num, den).or_else(|e| fail(line, &e.to_string()))
}

/// Parses the line-oriented scenario format into a validated [`Model`].
///
/// ```text
/// # comment                      (to the end of the line)
/// event NAME num/den             a basic event and its probability over the mission period
/// gate  NAME and|or INPUT...     inputs are events or gates defined on earlier lines
/// gate  NAME atleast K INPUT...  true when at least K inputs are true
/// beta  GROUP BETA P MEMBER...   standard beta-factor common-cause group (see Model::add_beta_group)
/// top   NAME                     exactly one
/// ```
///
/// # Errors
/// [`Error::Parse`] with a line number for malformed text; any validation error of the model.
pub fn parse(text: &str) -> Result<Model, Error> {
    if text.len() > MAX_SCENARIO_BYTES {
        return fail(
            0,
            &format!("scenario is larger than {MAX_SCENARIO_BYTES} bytes"),
        );
    }
    let mut model = Model::new();
    let mut top_seen = false;
    for (i, raw) in text.lines().enumerate() {
        let line = i + 1;
        if line > MAX_LINES {
            return fail(line, &format!("scenario has more than {MAX_LINES} lines"));
        }
        if raw.len() > MAX_LINE_BYTES {
            return fail(line, &format!("line is longer than {MAX_LINE_BYTES} bytes"));
        }
        let content = raw.split('#').next().unwrap_or("");
        let tokens: Vec<&str> = content.split_whitespace().collect();
        let Some((&keyword, rest)) = tokens.split_first() else {
            continue;
        };
        let wrap = |e: Error| Error::Parse {
            line,
            reason: e.to_string(),
        };
        match keyword {
            "event" => {
                let [name, p] = rest else {
                    return fail(line, "usage: event NAME num/den");
                };
                model.add_event(name, fraction(p, line)?).map_err(wrap)?;
            }
            "gate" => {
                let Some((&name, spec)) = rest.split_first() else {
                    return fail(line, "usage: gate NAME and|or INPUT...");
                };
                let Some((&kind_word, inputs)) = spec.split_first() else {
                    return fail(line, "a gate needs a kind and inputs");
                };
                let (kind, names) = match kind_word {
                    "and" => (GateKind::And, inputs),
                    "or" => (GateKind::Or, inputs),
                    "atleast" => {
                        let Some((&k, names)) = inputs.split_first() else {
                            return fail(line, "usage: gate NAME atleast K INPUT...");
                        };
                        let k = usize::try_from(number(k, line, "K")?)
                            .or_else(|_| fail(line, "K is out of range"))?;
                        (GateKind::AtLeast(k), names)
                    }
                    _ => return fail(line, "gate kind must be and, or or atleast"),
                };
                let nodes = names
                    .iter()
                    .map(|n| {
                        model
                            .lookup(n)
                            .ok_or_else(|| Error::UnknownNode((*n).to_owned()))
                    })
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(wrap)?;
                model.add_gate(name, kind, &nodes).map_err(wrap)?;
            }
            "beta" => {
                let [group, beta, p, members @ ..] = rest else {
                    return fail(line, "usage: beta GROUP num/den num/den MEMBER MEMBER...");
                };
                model
                    .add_beta_group(group, fraction(beta, line)?, fraction(p, line)?, members)
                    .map_err(wrap)?;
            }
            "top" => {
                let [name] = rest else {
                    return fail(line, "usage: top NAME");
                };
                if top_seen {
                    return fail(line, "a scenario has exactly one top line");
                }
                let node = model
                    .lookup(name)
                    .ok_or_else(|| Error::UnknownNode((*name).to_owned()))
                    .map_err(wrap)?;
                model.set_top(node).map_err(wrap)?;
                top_seen = true;
            }
            _ => return fail(line, "unknown keyword (event, gate, beta or top)"),
        }
    }
    model.validate().map_err(|e| Error::Parse {
        line: 0,
        reason: e.to_string(),
    })?;
    Ok(model)
}
