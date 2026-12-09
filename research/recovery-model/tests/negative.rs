//! Negative tests: what the model refuses, and that a refusal never produces a number.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nokitty_recovery_model::{
    Error, GateKind, MAX_EVENTS, MAX_SCENARIO_BYTES, Model, Node, Prob, Ratio, minimal_cut_sets,
    oracle_probability, parse, probability, render, safe_label,
};

fn p(n: u128, d: u128) -> Prob {
    Prob::new(n, d).unwrap()
}

#[test]
fn probabilities_outside_zero_to_one_are_refused() {
    assert_eq!(Prob::new(1, 0), Err(Error::BadProbability));
    assert_eq!(Prob::new(2, 1), Err(Error::BadProbability));
    assert_eq!(Prob::new(101, 100), Err(Error::BadProbability));
    assert!(Prob::new(0, 1).is_ok() && Prob::new(1, 1).is_ok());
}

#[test]
fn names_are_restricted_and_unique() {
    let mut m = Model::new();
    for bad in [
        "",
        "a b",
        "caf\u{e9}",
        "a/b",
        "a\u{1b}[31m",
        &"x".repeat(49),
    ] {
        assert!(
            matches!(m.add_event(bad, p(1, 2)), Err(Error::BadName(_))),
            "{bad:?}"
        );
    }
    m.add_event("ok", p(1, 2)).unwrap();
    assert_eq!(
        m.add_event("ok", p(1, 2)),
        Err(Error::DuplicateName("ok".to_owned()))
    );
    assert_eq!(
        m.add_gate("ok", GateKind::Or, &[Node::Event(0)]),
        Err(Error::DuplicateName("ok".to_owned()))
    );
}

#[test]
fn malformed_gates_are_refused() {
    let mut m = Model::new();
    let a = m.add_event("a", p(1, 2)).unwrap();
    let b = m.add_event("b", p(1, 2)).unwrap();
    assert!(matches!(
        m.add_gate("empty", GateKind::And, &[]),
        Err(Error::BadGate(_))
    ));
    assert!(matches!(
        m.add_gate("dup", GateKind::Or, &[a, a]),
        Err(Error::BadGate(_))
    ));
    assert!(matches!(
        m.add_gate("k0", GateKind::AtLeast(0), &[a, b]),
        Err(Error::BadGate(_))
    ));
    assert!(matches!(
        m.add_gate("k3", GateKind::AtLeast(3), &[a, b]),
        Err(Error::BadGate(_))
    ));
    assert!(matches!(
        m.add_gate("ghost", GateKind::Or, &[a, Node::Event(9)]),
        Err(Error::UnknownNode(_))
    ));
    assert!(m.add_gate("fine", GateKind::AtLeast(2), &[a, b]).is_ok());
}

#[test]
fn a_model_without_a_top_or_with_unused_nodes_is_refused() {
    let mut m = Model::new();
    let a = m.add_event("a", p(1, 2)).unwrap();
    let b = m.add_event("b", p(1, 2)).unwrap();
    assert_eq!(m.validate(), Err(Error::NoTop));
    assert_eq!(probability(&m), Err(Error::NoTop));
    m.set_top(a).unwrap();
    assert_eq!(m.validate(), Err(Error::Unused("b".to_owned())));
    assert_eq!(minimal_cut_sets(&m), Err(Error::Unused("b".to_owned())));
    let either = m.add_gate("g", GateKind::Or, &[a, b]).unwrap();
    let both = m.add_gate("h", GateKind::And, &[a, b]).unwrap();
    m.set_top(either).unwrap();
    assert_eq!(m.validate(), Err(Error::Unused("h".to_owned())));
    m.set_top(both).unwrap();
    assert_eq!(m.validate(), Err(Error::Unused("g".to_owned())));
    assert_eq!(
        m.set_top(Node::Gate(7)),
        Err(Error::UnknownNode("top".to_owned()))
    );
}

#[test]
fn more_than_the_event_limit_is_refused() {
    let mut m = Model::new();
    for i in 0..MAX_EVENTS {
        m.add_event(&format!("e{i}"), p(1, 2)).unwrap();
    }
    assert_eq!(
        m.add_event("one-too-many", p(1, 2)),
        Err(Error::TooManyEvents)
    );
}

#[test]
fn an_exact_answer_that_does_not_fit_is_refused_not_rounded() {
    // Five events with denominator 10^6 need a common denominator of 10^30, above 2^96 (about 7.9e28).
    let mut m = Model::new();
    let nodes: Vec<Node> = (0..5)
        .map(|i| m.add_event(&format!("e{i}"), p(1, 1_000_000)).unwrap())
        .collect();
    let g = m.add_gate("g", GateKind::Or, &nodes).unwrap();
    m.set_top(g).unwrap();
    assert_eq!(probability(&m), Err(Error::Overflow));
    assert_eq!(oracle_probability(&m), Err(Error::Overflow));
    assert_eq!(m.validate(), Err(Error::Overflow));
    assert!(render(&m, "x", false).is_err());

    // Four such events (10^24) are accepted.
    let mut ok = Model::new();
    let nodes: Vec<Node> = (0..4)
        .map(|i| ok.add_event(&format!("e{i}"), p(1, 1_000_000)).unwrap())
        .collect();
    let g = ok.add_gate("g", GateKind::Or, &nodes).unwrap();
    ok.set_top(g).unwrap();
    assert!(probability(&ok).is_ok());
}

#[test]
fn too_many_cut_sets_for_the_exact_method_is_a_refusal_but_the_oracle_still_answers() {
    // 4 of 8 has C(8,4) = 70 minimal cut sets, above the 22 that inclusion-exclusion accepts.
    let mut m = Model::new();
    let nodes: Vec<Node> = (0..8)
        .map(|i| m.add_event(&format!("e{i}"), p(1, 10)).unwrap())
        .collect();
    let g = m.add_gate("g", GateKind::AtLeast(4), &nodes).unwrap();
    m.set_top(g).unwrap();
    assert_eq!(minimal_cut_sets(&m).unwrap().len(), 70);
    assert_eq!(probability(&m), Err(Error::TooLarge));
    // Binomial tail, derived by hand: P(X >= 4), X ~ Bin(8, 1/10) = sum_{k=4}^{8} C(8,k) 9^(8-k) / 10^8
    //   = (70*6561 + 56*729 + 28*81 + 8*9 + 1) / 10^8 = 502435 / 10^8 = 100487 / 20000000.
    let exact = oracle_probability(&m).unwrap();
    assert_eq!(exact, Ratio::new(100_487, 20_000_000).unwrap());
    assert!(exact > Ratio::ZERO && exact < Ratio::ONE);
}

#[test]
fn a_beta_group_needs_two_distinct_members_and_leaves_no_trace_when_refused() {
    let mut m = Model::new();
    assert!(matches!(
        m.add_beta_group("g", p(1, 5), p(1, 10), &["only"]),
        Err(Error::BadGroup(_))
    ));
    assert!(matches!(
        m.add_beta_group("g", p(1, 5), p(1, 10), &["a", "a"]),
        Err(Error::BadGroup(_))
    ));
    // The second member name is invalid: nothing from the first member may remain.
    assert!(matches!(
        m.add_beta_group("g", p(1, 5), p(1, 10), &["a", "b c"]),
        Err(Error::BadName(_))
    ));
    assert!(
        m.events().is_empty() && m.gates().is_empty(),
        "a refused group changed the model"
    );
    m.add_beta_group("g", p(1, 5), p(1, 10), &["a", "b"])
        .unwrap();
    assert_eq!(m.events().len(), 3);
    assert!(matches!(
        m.add_beta_group("g", p(1, 5), p(1, 10), &["c", "d"]),
        Err(Error::DuplicateName(_))
    ));
    assert_eq!(m.events().len(), 3, "a refused group changed the model");
}

fn parse_error(text: &str) -> String {
    match parse(text) {
        Err(e) => e.to_string(),
        Ok(_) => panic!("expected a refusal for {text:?}"),
    }
}

#[test]
fn malformed_scenarios_are_refused_with_a_line_number() {
    let cases: [(&str, &str); 13] = [
        ("frobnicate x", "line 1: unknown keyword"),
        ("event a 0.5", "line 1: a probability is written num/den"),
        ("event a +1/2", "line 1: numerator must be"),
        (
            "event a 1/0",
            "line 1: probability needs a non-zero denominator",
        ),
        (
            "event a 3/2",
            "line 1: probability needs a non-zero denominator and a numerator not above it",
        ),
        ("event a 1/2\nevent a 1/2", "line 2:"),
        ("event a 1/2\ngate g or a ghost", "line 2:"),
        ("event a 1/2\ngate g xor a", "line 2: gate kind"),
        (
            "event a 1/2\nevent b 1/2\ngate g atleast two a b",
            "line 3: K must be",
        ),
        ("event a 1/2\nevent b 1/2\ngate g atleast 3 a b", "line 3:"),
        (
            "event a 1/2\ngate g or a\ntop g\ntop g",
            "line 4: a scenario has exactly one top line",
        ),
        ("event a 1/2", "line 0: the model has no top node"),
        ("event a 1/2\nevent b 1/2\ngate g or a\ntop g", "line 0:"),
    ];
    for (text, expected) in cases {
        let message = parse_error(text);
        assert!(
            message.contains(expected),
            "input {text:?}: expected {expected:?} in {message:?}"
        );
    }
}

#[test]
fn forward_references_and_cycles_cannot_be_written() {
    let message = parse_error("gate g or h\nevent h 1/2\ntop g");
    assert!(message.contains("line 1:"), "{message}");
}

#[test]
fn scenario_size_limits_are_enforced() {
    assert!(
        parse_error(&format!("event a 1/2 # {}", "x".repeat(600)))
            .contains("longer than 512 bytes")
    );
    let many_lines = "# c\n".repeat(2001);
    assert!(parse_error(&many_lines).contains("more than 2000 lines"));
    let big = format!("{}\n", "#".repeat(500)).repeat(MAX_SCENARIO_BYTES / 500 + 5);
    assert!(parse_error(&big).contains("larger than"));
    assert!(
        parse_error(&format!("event a {}/1", "9".repeat(31)))
            .contains("numerator must be 1 to 30 decimal digits")
    );
    assert!(
        parse_error(&format!("event a 1/{}", "9".repeat(31)))
            .contains("denominator must be 1 to 30 decimal digits")
    );
    // A 30-digit denominator is syntactically valid but exceeds 2^96, so the model refuses it instead of rounding.
    let message = parse_error(&format!("event a 1/{}\ntop a", "9".repeat(30)));
    assert!(message.contains("refuses instead of rounding"), "{message}");
}

#[test]
fn hostile_text_in_a_scenario_cannot_reach_the_terminal_through_an_error() {
    // Each input places hostile text where the parser echoes it back: a rejected event name, a rejected gate
    // name (the event is defined first, so the name check is what fails) and an unknown input reference.
    let cases = [
        ("event \u{1b}[31mred 1/2", "\\u{1b}"),
        ("event a\u{7} 1/2", "\\u{7}"),
        ("event a 1/2\ngate \u{202e}evil or a", "\\u{202e}"),
        ("event a 1/2\ngate g or \u{9b}0m", "\\u{9b}"),
    ];
    for (text, escaped) in cases {
        let message = parse_error(text);
        assert!(
            !message.chars().any(char::is_control),
            "control character in {message:?}"
        );
        assert!(
            !message.contains('\u{202e}') && !message.contains('\u{9b}'),
            "raw hostile character in {message:?}"
        );
        assert!(
            message.contains(escaped),
            "the hostile character should appear escaped as {escaped} in {message:?}"
        );
    }
}

#[test]
fn the_label_of_a_report_cannot_inject_terminal_sequences() {
    assert_eq!(safe_label("plain-name_1.txt"), "plain-name_1.txt");
    let hostile = safe_label("\u{1b}]0;owned\u{7}\n\u{202e}x\u{85}");
    assert!(
        hostile
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')),
        "{hostile:?}"
    );
    assert_eq!(safe_label(&"a".repeat(200)).len(), 64);
}
