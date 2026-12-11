//! Known-answer tests. Every expected value below was derived by hand from the textbook formula named in
//! its comment. One derivation (3 of 6) slipped, was exposed by a disagreement with the program, and was then
//! re-derived by hand and confirmed with an independent computation; its comment says so. The hand values are
//! the author's own, so they are not third-party vectors.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nokitty_recovery_model::{
    Error, GateKind, Model, Node, Prob, Ratio, birnbaum, minimal_cut_sets, oracle_probability,
    parse, probability, shared_references, single_points_of_failure,
};

fn p(n: u128, d: u128) -> Prob {
    Prob::new(n, d).unwrap()
}

fn r(n: u128, d: u128) -> Ratio {
    Ratio::new(n, d).unwrap()
}

fn events(m: &mut Model, count: usize, prob: Prob) -> Vec<Node> {
    (0..count)
        .map(|i| m.add_event(&format!("e{i}"), prob).unwrap())
        .collect()
}

/// Both methods must give the same exact value; the expected value is the hand-derived one.
fn check(m: &Model, expected: Ratio) {
    assert_eq!(probability(m).unwrap(), expected, "cut-set method");
    assert_eq!(oracle_probability(m).unwrap(), expected, "oracle");
}

#[test]
fn a_single_event_has_its_own_probability() {
    let mut m = Model::new();
    let e = m.add_event("e", p(3, 7)).unwrap();
    m.set_top(e).unwrap();
    check(&m, r(3, 7));
}

#[test]
fn and_of_independent_events_multiplies() {
    // P = p1 * p2 = 1/2 * 1/3
    let mut m = Model::new();
    let a = m.add_event("a", p(1, 2)).unwrap();
    let b = m.add_event("b", p(1, 3)).unwrap();
    let g = m.add_gate("g", GateKind::And, &[a, b]).unwrap();
    m.set_top(g).unwrap();
    check(&m, r(1, 6));
}

#[test]
fn or_of_independent_events_is_one_minus_the_product_of_complements() {
    // P = 1 - (1 - 1/2)(1 - 1/3) = 1 - 1/2 * 2/3 = 2/3
    let mut m = Model::new();
    let a = m.add_event("a", p(1, 2)).unwrap();
    let b = m.add_event("b", p(1, 3)).unwrap();
    let g = m.add_gate("g", GateKind::Or, &[a, b]).unwrap();
    m.set_top(g).unwrap();
    check(&m, r(2, 3));
}

fn k_of_n(n: usize, k: usize, prob: Prob) -> Model {
    let mut m = Model::new();
    let inputs = events(&mut m, n, prob);
    let g = m.add_gate("top", GateKind::AtLeast(k), &inputs).unwrap();
    m.set_top(g).unwrap();
    m
}

#[test]
fn two_of_three_matches_the_binomial_formula() {
    // P(at least 2 of 3, p = 1/10) = 3 p^2 (1-p) + p^3 = 3 * 1/100 * 9/10 + 1/1000 = 27/1000 + 1/1000 = 7/250
    check(&k_of_n(3, 2, p(1, 10)), r(7, 250));
}

#[test]
fn three_of_five_matches_the_binomial_formula() {
    // P(at least 3 of 5, p = 1/10) = 10 p^3 (1-p)^2 + 5 p^4 (1-p) + p^5
    //   = 10 * 1/1000 * 81/100 + 5 * 1/10000 * 9/10 + 1/100000 = 0.0081 + 0.00045 + 0.00001 = 107/12500
    check(&k_of_n(5, 3, p(1, 10)), r(107, 12_500));
}

#[test]
fn three_of_six_at_the_largest_exact_size_matches_the_binomial_formula() {
    // 20 minimal cut sets (the most inclusion-exclusion accepts is 22).
    // P(at least 3 of 6, p = 1/10, q = 9/10) = 20 p^3 q^3 + 15 p^4 q^2 + 6 p^5 q + p^6
    //   = 0.01458 + 0.001215 + 0.000054 + 0.000001 = 0.01585 = 317/20000.
    // Recorded in the research record: the first hand derivation of this value slipped a factor of ten in the
    // first two terms (0.0016345). The cut-set method and the exhaustive oracle agreed with each other on
    // 317/20000 and the corrected derivation above agrees with both.
    let m = k_of_n(6, 3, p(1, 10));
    assert_eq!(minimal_cut_sets(&m).unwrap().len(), 20);
    check(&m, r(317, 20_000));
}

#[test]
fn k_equal_to_one_is_or_and_k_equal_to_n_is_and() {
    let or = k_of_n(4, 1, p(1, 5));
    // 1 - (4/5)^4 = 1 - 256/625 = 369/625
    check(&or, r(369, 625));
    let and = k_of_n(4, 4, p(1, 5));
    check(&and, r(1, 625));
}

#[test]
fn a_shared_dependency_defeats_redundancy() {
    // Two copies, each lost by its own media failure (1/20) or by the same site disaster (1/200).
    // P = P(site) + P(no site) * P(a) * P(b) = 1/200 + 199/200 * 1/400 = 400/80000 + 199/80000 = 599/80000
    // Independent copies would give 1/400 = 200/80000: the shared site makes loss three times as likely.
    let mut m = Model::new();
    let site = m.add_event("site", p(1, 200)).unwrap();
    let a = m.add_event("a", p(1, 20)).unwrap();
    let b = m.add_event("b", p(1, 20)).unwrap();
    let la = m.add_gate("la", GateKind::Or, &[a, site]).unwrap();
    let lb = m.add_gate("lb", GateKind::Or, &[b, site]).unwrap();
    let both = m.add_gate("both", GateKind::And, &[la, lb]).unwrap();
    m.set_top(both).unwrap();
    check(&m, r(599, 80_000));

    let cuts = minimal_cut_sets(&m).unwrap();
    assert_eq!(cuts.len(), 2);
    assert_eq!(
        single_points_of_failure(&cuts),
        vec![0],
        "the site is the only single point of failure"
    );
    let shared = shared_references(&m);
    assert_eq!(shared.len(), 1);
    assert_eq!(m.name(shared[0].0), "site");
    assert_eq!(shared[0].1, 2);
}

#[test]
fn the_beta_factor_pair_matches_the_hand_derivation() {
    // beta = 1/5, total p = 1/10 per member: ccf 1/50, independent part 4/5 * 1/10 = 2/25.
    // P(both lost) = P(ccf) + P(no ccf) * (2/25)^2 = 1/50 + 49/50 * 4/625 = 625/31250 + 196/31250 = 821/31250.
    let mut m = Model::new();
    let members = m
        .add_beta_group("g", p(1, 5), p(1, 10), &["a", "b"])
        .unwrap();
    let both = m.add_gate("both", GateKind::And, &members).unwrap();
    m.set_top(both).unwrap();
    check(&m, r(821, 31_250));

    // Independent members would give 1/100: the common cause multiplies the risk by 2.6272.
    let mut independent = Model::new();
    let a = independent.add_event("a", p(1, 10)).unwrap();
    let b = independent.add_event("b", p(1, 10)).unwrap();
    let g = independent
        .add_gate("both", GateKind::And, &[a, b])
        .unwrap();
    independent.set_top(g).unwrap();
    check(&independent, r(1, 100));
}

#[test]
fn the_beta_factor_marginal_is_the_documented_first_order_value() {
    // P(member lost) = 1 - (1 - 2/25)(1 - 1/50) = 1 - 23/25 * 49/50 = 1 - 1127/1250 = 123/1250,
    // which is p - beta (1 - beta) p^2 = 1/10 - 1/5 * 4/5 * 1/100 = 1/10 - 4/2500, not exactly 1/10.
    // The tree uses member b only inside a branch that can never occur (AND with an impossible event), so
    // the top event is exactly "member a lost" while every node stays reachable.
    let mut m = Model::new();
    let members = m
        .add_beta_group("g", p(1, 5), p(1, 10), &["a", "b"])
        .unwrap();
    let never = m.add_event("never", Prob::ZERO).unwrap();
    let dead = m
        .add_gate("dead", GateKind::And, &[members[1], never])
        .unwrap();
    let top = m
        .add_gate("top", GateKind::Or, &[members[0], dead])
        .unwrap();
    m.set_top(top).unwrap();
    check(&m, r(123, 1250));
    assert!(
        r(123, 1250) < r(1, 10),
        "the marginal is below the nominal total probability"
    );
}

#[test]
fn either_beta_factor_member_lost_matches_the_hand_derivation() {
    // P(a or b) = P(ccf) + P(no ccf) * (1 - (1 - 2/25)^2) = 1/50 + 49/50 * (1 - 529/625) = 1/50 + 49/50 * 96/625
    //           = 625/31250 + 4704/31250 = 5329/31250
    let mut m = Model::new();
    let members = m
        .add_beta_group("g", p(1, 5), p(1, 10), &["a", "b"])
        .unwrap();
    let any = m.add_gate("any", GateKind::Or, &members).unwrap();
    m.set_top(any).unwrap();
    check(&m, r(5329, 31_250));
}

#[test]
fn birnbaum_importance_of_two_of_three_is_two_p_times_one_minus_p() {
    // I(e) = P(top | e occurs) - P(top | e absent) = (1 - (1-p)^2) - p^2 = 2p - 2p^2 = 2 * 1/10 * 9/10 = 9/50
    let m = k_of_n(3, 2, p(1, 10));
    for e in 0..3 {
        assert_eq!(birnbaum(&m, e).unwrap(), r(9, 50), "event {e}");
    }
}

#[test]
fn a_certain_or_impossible_event_is_handled_exactly() {
    let mut m = Model::new();
    let sure = m.add_event("sure", Prob::ONE).unwrap();
    let never = m.add_event("never", Prob::ZERO).unwrap();
    let g = m.add_gate("g", GateKind::And, &[sure, never]).unwrap();
    m.set_top(g).unwrap();
    check(&m, Ratio::ZERO);
    let mut n = Model::new();
    let sure = n.add_event("sure", Prob::ONE).unwrap();
    let h = n.add_gate("h", GateKind::Or, &[sure]).unwrap();
    n.set_top(h).unwrap();
    check(&n, Ratio::ONE);
}

#[test]
fn the_scenario_files_reproduce_the_hand_derived_values() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/scenarios/");
    let cases: [(&str, Ratio); 5] = [
        // 3 of 5 at 1/10: see three_of_five_matches_the_binomial_formula
        ("three-of-five-custodians.txt", r(107, 12_500)),
        // P = 1 - (1 - 599/80000)(1 - 1/10 * 1/10)(1 - 1/5 * 1/5) = 1 - 79401/80000 * 99/100 * 24/25
        //   = 1 - 47164194/50000000 = 1417903/25000000 (the three branches share no event)
        ("archive-with-shared-site.txt", r(1_417_903, 25_000_000)),
        // see the_beta_factor_pair_matches_the_hand_derivation
        ("beta-factor-pair.txt", r(821, 31_250)),
        // Conditioning on the provider: P = 1/50 * 1 + 49/50 * 107/12500 = 12500/625000 + 5243/625000 = 17743/625000
        ("quorum-with-shared-provider.txt", r(17_743, 625_000)),
        // P(at least 3 of 5 at 1/100) = (10 * 9801 + 5 * 99 + 1) / 10^10 = 98506/10^10 = 49253/5000000000.
        // The registrar key is one more independent event: P = 1 - (99/100)(1 - 49253/5000000000)
        //   = 1 - (99 * 4999950747) / (100 * 5000000000) = 1 - 494995123953/500000000000.
        (
            "shared-registrar-quorum.txt",
            r(5_004_876_047, 500_000_000_000),
        ),
    ];
    for (file, expected) in cases {
        let text = std::fs::read_to_string(format!("{dir}{file}")).unwrap();
        let m = parse(&text).unwrap();
        check(&m, expected);
    }
}

#[test]
fn building_a_model_cannot_create_a_cycle() {
    // A gate can only name nodes that already exist, so a node can never (transitively) feed itself.
    let mut m = Model::new();
    let a = m.add_event("a", p(1, 2)).unwrap();
    assert_eq!(
        m.add_gate("g", GateKind::Or, &[a, Node::Gate(0)]),
        Err(Error::UnknownNode("g".to_owned()))
    );
}
