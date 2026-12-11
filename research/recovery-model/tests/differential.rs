//! Differential tests: the cut-set method (and everything built on it) against the exhaustive oracle, on
//! many pseudo-random coherent fault trees. The generator is a fixed xorshift sequence, so every run
//! checks exactly the same models and a failure is reproducible from its seed alone.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nokitty_recovery_model::{
    Error, GateKind, MAX_CUT_SETS, Model, Node, Prob, birnbaum, minimal_cut_sets,
    oracle_minimal_cut_sets, oracle_probability, probability, top_occurs,
};
use std::collections::HashSet;

const MODELS: u64 = 3000;
/// Models whose cut-set count makes the inclusion-exclusion slow in a debug build are checked on the
/// cut-set identity only.
const IE_LIMIT: usize = 16;

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }
}

/// A random coherent tree with 2 to 9 events, 1 to 7 inner gates and a top gate over every node that no
/// other gate uses (so that every node is reachable, as validation requires).
fn random_model(seed: u64) -> Model {
    const DENOMINATORS: [u128; 7] = [2, 3, 4, 5, 10, 20, 100];
    let mut rng = Rng::new(seed);
    let mut m = Model::new();
    let mut nodes: Vec<Node> = Vec::new();
    for i in 0..2 + rng.below(8) {
        let den = DENOMINATORS[rng.below(DENOMINATORS.len())];
        let num = u128::try_from(rng.below(usize::try_from(den).unwrap() + 1)).unwrap();
        nodes.push(
            m.add_event(&format!("e{i}"), Prob::new(num, den).unwrap())
                .unwrap(),
        );
    }
    let mut used: HashSet<Node> = HashSet::new();
    for g in 0..=rng.below(7) {
        let size = (2 + rng.below(3)).min(nodes.len());
        let mut pool = nodes.clone();
        let mut inputs = Vec::new();
        for _ in 0..size {
            inputs.push(pool.swap_remove(rng.below(pool.len())));
        }
        used.extend(inputs.iter().copied());
        let kind = match rng.below(3) {
            0 => GateKind::And,
            1 => GateKind::Or,
            _ => GateKind::AtLeast(1 + rng.below(size)),
        };
        nodes.push(m.add_gate(&format!("g{g}"), kind, &inputs).unwrap());
    }
    let roots: Vec<Node> = nodes
        .iter()
        .copied()
        .filter(|n| !used.contains(n))
        .collect();
    let kind = match rng.below(3) {
        0 => GateKind::And,
        1 => GateKind::Or,
        _ => GateKind::AtLeast(1 + rng.below(roots.len())),
    };
    let top = m.add_gate("top", kind, &roots).unwrap();
    m.set_top(top).unwrap();
    m
}

#[test]
fn cut_sets_and_probabilities_agree_with_the_exhaustive_oracle() {
    let (mut ie_checked, mut ie_skipped, mut largest_cuts, mut largest_events) =
        (0u64, 0u64, 0usize, 0usize);
    for seed in 0..MODELS {
        let m = random_model(seed);
        m.validate()
            .unwrap_or_else(|e| panic!("seed {seed}: generator produced an invalid model: {e}"));
        largest_events = largest_events.max(m.events().len());

        // 1. minimal cut sets equal the minimal failing states found by exhaustive submask search
        let cuts = minimal_cut_sets(&m).unwrap();
        let oracle_cuts = oracle_minimal_cut_sets(&m).unwrap();
        assert_eq!(
            cuts, oracle_cuts,
            "seed {seed}: cut sets differ from the oracle"
        );
        largest_cuts = largest_cuts.max(cuts.len());

        // 2. every cut set really causes the top event; removing any one event stops it
        for c in &cuts {
            assert!(
                top_occurs(&m, c.mask()),
                "seed {seed}: cut set {c:?} does not cause the top event"
            );
            for bit in c.events() {
                assert!(
                    !top_occurs(&m, c.mask() & !(1 << bit)),
                    "seed {seed}: cut set {c:?} is not minimal"
                );
            }
        }

        // 3. the exact probability equals the oracle's
        let oracle = oracle_probability(&m).unwrap();
        if cuts.len() <= IE_LIMIT {
            assert_eq!(
                probability(&m).unwrap(),
                oracle,
                "seed {seed}: probability differs from the oracle"
            );
            ie_checked += 1;

            // 4. Birnbaum importance equals the oracle's conditional difference and is never negative
            for e in 0..m.events().len() {
                let hi = oracle_probability(&m.with_event_probability(e, Prob::ONE)).unwrap();
                let lo = oracle_probability(&m.with_event_probability(e, Prob::ZERO)).unwrap();
                assert_eq!(
                    birnbaum(&m, e).unwrap(),
                    hi.checked_sub(lo).unwrap(),
                    "seed {seed}: importance of event {e}"
                );
            }
        } else {
            ie_skipped += 1;
            assert!(
                cuts.len() <= 22 || matches!(probability(&m), Err(Error::TooLarge)),
                "seed {seed}: expected a refusal"
            );
        }

        // 5. coherence: if a state causes the top event, so does every superset of it
        for state in 0..(1u32 << m.events().len()) {
            if top_occurs(&m, state) {
                for bit in 0..m.events().len() {
                    assert!(
                        top_occurs(&m, state | (1 << bit)),
                        "seed {seed}: not monotone at state {state:b}"
                    );
                }
            }
        }

        // 6. boundary values: certain events give certainty, impossible events give zero
        let mut all_one = m.clone();
        let mut all_zero = m.clone();
        for e in 0..m.events().len() {
            all_one = all_one.with_event_probability(e, Prob::ONE);
            all_zero = all_zero.with_event_probability(e, Prob::ZERO);
        }
        assert_eq!(
            oracle_probability(&all_one).unwrap().to_string(),
            "1",
            "seed {seed}"
        );
        assert_eq!(
            oracle_probability(&all_zero).unwrap().to_string(),
            "0",
            "seed {seed}"
        );
    }
    println!(
        "differential: models={MODELS} ie_checked={ie_checked} ie_skipped_over_{IE_LIMIT}_cut_sets={ie_skipped} \
         largest_cut_set_count={largest_cuts} largest_event_count={largest_events} max_exact_cut_sets={MAX_CUT_SETS}"
    );
    assert!(
        ie_checked * 10 >= MODELS * 8,
        "fewer than 80% of the models were checked by inclusion-exclusion"
    );
}

#[test]
fn the_generator_exercises_every_gate_kind_and_both_sizes_of_tree() {
    let mut and = 0;
    let mut or = 0;
    let mut at_least = 0;
    let mut multi_gate = 0;
    for seed in 0..MODELS {
        let m = random_model(seed);
        if m.gates().len() > 2 {
            multi_gate += 1;
        }
        for g in m.gates() {
            match g.kind {
                GateKind::And => and += 1,
                GateKind::Or => or += 1,
                GateKind::AtLeast(_) => at_least += 1,
            }
        }
    }
    assert!(
        and > 1000 && or > 1000 && at_least > 1000,
        "gate mix and={and} or={or} atleast={at_least}"
    );
    assert!(
        multi_gate > 1000,
        "trees with more than two gates: {multi_gate}"
    );
}
