use crate::model::GateKind;
use crate::{Error, Model, Node, Prob, Ratio};
use std::collections::{BTreeSet, HashMap};

/// Most minimal cut sets for which the exact inclusion-exclusion is attempted (at most `2^22` terms).
pub const MAX_CUT_SETS: usize = 22;

/// Cap on intermediate rows while expanding the tree into cut sets.
const MAX_ROWS: usize = 2_000_000;

/// Largest event count for which the oracle enumerates minimal failing states by exhaustive submask search.
const MAX_ORACLE_CUT_EVENTS: usize = 14;

/// A minimal cut set: a smallest set of basic events whose joint occurrence causes the top event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CutSet {
    mask: u32,
}

impl CutSet {
    /// Bit `i` is set when basic event `i` belongs to the cut set.
    #[must_use]
    pub fn mask(self) -> u32 {
        self.mask
    }

    /// Number of events in the cut set.
    #[must_use]
    pub fn order(self) -> usize {
        self.mask.count_ones() as usize
    }

    /// Indices of the member events, ascending.
    #[must_use]
    pub fn events(self) -> Vec<usize> {
        (0..32).filter(|i| self.mask >> i & 1 == 1).collect()
    }
}

fn gate_fires(kind: GateKind, inputs: &[Node], state: u32, gate_state: &[bool]) -> bool {
    let count = inputs
        .iter()
        .filter(|node| match **node {
            Node::Event(i) => state >> i & 1 == 1,
            Node::Gate(j) => gate_state[j],
        })
        .count();
    match kind {
        GateKind::And => count == inputs.len(),
        GateKind::Or => count >= 1,
        GateKind::AtLeast(k) => count >= k,
    }
}

fn top_occurs_with(model: &Model, state: u32, scratch: &mut Vec<bool>) -> bool {
    scratch.clear();
    for gate in model.gates() {
        let fired = gate_fires(gate.kind, &gate.inputs, state, scratch);
        scratch.push(fired);
    }
    match model.top() {
        Some(Node::Event(i)) => state >> i & 1 == 1,
        Some(Node::Gate(j)) => scratch[j],
        None => false,
    }
}

/// Whether the top event occurs when exactly the basic events in `state` (bit `i` for event `i`) have occurred.
#[must_use]
pub fn top_occurs(model: &Model, state: u32) -> bool {
    top_occurs_with(model, state, &mut Vec::with_capacity(model.gates().len()))
}

fn numerators(model: &Model) -> (Vec<u128>, Vec<u128>) {
    let a = model.events().iter().map(|e| e.p.ratio().num()).collect();
    let b = model.events().iter().map(|e| e.p.ratio().den()).collect();
    (a, b)
}

/// The oracle: the exact probability of the top event by exhaustive enumeration of all `2^n` states of the
/// basic events. Obviously correct and exponential; it exists so that the cut-set method has something
/// independent to be compared with.
///
/// # Errors
/// Any error of [`Model::validate`], or [`Error::Overflow`].
pub fn oracle_probability(model: &Model) -> Result<Ratio, Error> {
    model.validate()?;
    let n = model.events().len();
    let den = model.denominator()?;
    let (a, b) = numerators(model);
    let mut sum: u128 = 0;
    let mut scratch = Vec::with_capacity(model.gates().len());
    for state in 0..(1u32 << n) {
        if !top_occurs_with(model, state, &mut scratch) {
            continue;
        }
        let mut term: u128 = 1;
        for i in 0..n {
            let factor = if state >> i & 1 == 1 {
                a[i]
            } else {
                b[i] - a[i]
            };
            term = term.checked_mul(factor).ok_or(Error::Overflow)?;
        }
        sum = sum.checked_add(term).ok_or(Error::Overflow)?;
    }
    Ratio::new(sum, den)
}

/// The oracle for cut sets: every failing state that has no failing proper subset, found by exhaustive
/// submask search rather than by any assumption about the gate types.
///
/// # Errors
/// Any error of [`Model::validate`], or [`Error::TooLarge`] above 14 basic events.
pub fn oracle_minimal_cut_sets(model: &Model) -> Result<Vec<CutSet>, Error> {
    model.validate()?;
    let n = model.events().len();
    if n > MAX_ORACLE_CUT_EVENTS {
        return Err(Error::TooLarge);
    }
    let mut scratch = Vec::with_capacity(model.gates().len());
    let fails: Vec<bool> = (0..(1u32 << n))
        .map(|s| top_occurs_with(model, s, &mut scratch))
        .collect();
    let mut out = Vec::new();
    for state in 0..(1u32 << n) {
        if !fails[state as usize] {
            continue;
        }
        let mut sub = state;
        let mut minimal = true;
        while sub != 0 {
            sub = (sub - 1) & state;
            if sub != state && fails[sub as usize] {
                minimal = false;
                break;
            }
        }
        if minimal {
            out.push(CutSet { mask: state });
        }
    }
    out.sort_by_key(|c| (c.order(), c.mask));
    Ok(out)
}

fn add_node(mask: &mut u32, pending: &mut Vec<usize>, node: Node) {
    match node {
        Node::Event(i) => *mask |= 1 << i,
        Node::Gate(j) => {
            if !pending.contains(&j) {
                pending.push(j);
            }
        }
    }
}

/// All `k`-element index subsets of `0..n`, lexicographically.
fn combinations(n: usize, k: usize) -> Vec<Vec<usize>> {
    let mut out = Vec::new();
    let mut idx: Vec<usize> = (0..k).collect();
    loop {
        out.push(idx.clone());
        let mut i = k;
        loop {
            if i == 0 {
                return out;
            }
            i -= 1;
            if idx[i] != i + n - k {
                break;
            }
            if i == 0 {
                return out;
            }
        }
        idx[i] += 1;
        for j in i + 1..k {
            idx[j] = idx[j - 1] + 1;
        }
    }
}

/// Minimal cut sets by top-down expansion (the MOCUS idea of Fussell and Vesely): AND gates widen a row,
/// OR gates split it, `AtLeast(k)` gates split it once per `k`-subset; absorption then removes every
/// row that contains another.
///
/// # Errors
/// Any error of [`Model::validate`], or [`Error::TooLarge`] when the expansion exceeds its row cap.
pub fn minimal_cut_sets(model: &Model) -> Result<Vec<CutSet>, Error> {
    model.validate()?;
    let top = model.top().ok_or(Error::NoTop)?;
    let mut work: Vec<(u32, Vec<usize>)> = Vec::new();
    match top {
        Node::Event(i) => work.push((1 << i, Vec::new())),
        Node::Gate(j) => work.push((0, vec![j])),
    }
    let mut done: BTreeSet<u32> = BTreeSet::new();
    let mut rows = 0usize;
    while let Some((mask, mut pending)) = work.pop() {
        rows += 1;
        if rows > MAX_ROWS {
            return Err(Error::TooLarge);
        }
        let Some(g) = pending.pop() else {
            done.insert(mask);
            continue;
        };
        let gate = &model.gates()[g];
        match gate.kind {
            GateKind::And => {
                let mut m = mask;
                for node in &gate.inputs {
                    add_node(&mut m, &mut pending, *node);
                }
                work.push((m, pending));
            }
            GateKind::Or => {
                for node in &gate.inputs {
                    let (mut m, mut p) = (mask, pending.clone());
                    add_node(&mut m, &mut p, *node);
                    work.push((m, p));
                }
            }
            GateKind::AtLeast(k) => {
                for combo in combinations(gate.inputs.len(), k) {
                    let (mut m, mut p) = (mask, pending.clone());
                    for idx in combo {
                        add_node(&mut m, &mut p, gate.inputs[idx]);
                    }
                    work.push((m, p));
                }
            }
        }
    }
    let mut candidates: Vec<u32> = done.into_iter().collect();
    candidates.sort_by_key(|m| (m.count_ones(), *m));
    let mut minimal: Vec<u32> = Vec::new();
    for c in candidates {
        if !minimal.iter().any(|k| k & c == *k) {
            minimal.push(c);
        }
    }
    Ok(minimal.into_iter().map(|mask| CutSet { mask }).collect())
}

/// Exact probability that every event of a cut set occurs.
///
/// # Errors
/// [`Error::Overflow`] when the exact product does not fit.
pub fn cut_set_probability(model: &Model, cut: CutSet) -> Result<Ratio, Error> {
    let mut p = Ratio::ONE;
    for i in cut.events() {
        p = p.checked_mul(model.events()[i].p.ratio())?;
    }
    Ok(p)
}

#[allow(clippy::too_many_arguments)]
fn include_exclude(
    cuts: &[u32],
    start: usize,
    union: u32,
    picked: usize,
    a: &[u128],
    b: &[u128],
    pos: &mut u128,
    neg: &mut u128,
) -> Result<(), Error> {
    for i in start..cuts.len() {
        let u = union | cuts[i];
        let mut term: u128 = 1;
        for e in 0..a.len() {
            let factor = if u >> e & 1 == 1 { a[e] } else { b[e] };
            term = term.checked_mul(factor).ok_or(Error::Overflow)?;
        }
        if (picked + 1) % 2 == 1 {
            *pos = pos.checked_add(term).ok_or(Error::Overflow)?;
        } else {
            *neg = neg.checked_add(term).ok_or(Error::Overflow)?;
        }
        include_exclude(cuts, i + 1, u, picked + 1, a, b, pos, neg)?;
    }
    Ok(())
}

/// The exact probability of the top event: inclusion-exclusion over the minimal cut sets.
///
/// For a coherent tree the top event is the union of its minimal cut sets, so
/// `P(top) = sum over non-empty subsets S of (-1)^(|S|+1) * P(all events in the union of S occur)`.
///
/// # Errors
/// Any error of [`minimal_cut_sets`]; [`Error::TooLarge`] above [`MAX_CUT_SETS`] cut sets; [`Error::Overflow`].
pub fn probability(model: &Model) -> Result<Ratio, Error> {
    let cuts: Vec<u32> = minimal_cut_sets(model)?
        .into_iter()
        .map(CutSet::mask)
        .collect();
    if cuts.len() > MAX_CUT_SETS {
        return Err(Error::TooLarge);
    }
    let den = model.denominator()?;
    let (a, b) = numerators(model);
    let (mut pos, mut neg) = (0u128, 0u128);
    include_exclude(&cuts, 0, 0, 0, &a, &b, &mut pos, &mut neg)?;
    let num = pos.checked_sub(neg).ok_or(Error::Negative)?;
    if num > den {
        return Err(Error::Overflow);
    }
    Ratio::new(num, den)
}

/// Birnbaum importance of a basic event: `P(top | event occurs) - P(top | event does not occur)`, exact.
/// For a coherent tree it is never negative.
///
/// # Errors
/// Any error of [`probability`].
pub fn birnbaum(model: &Model, event: usize) -> Result<Ratio, Error> {
    let occurs = probability(&model.with_event_probability(event, Prob::ONE))?;
    let absent = probability(&model.with_event_probability(event, Prob::ZERO))?;
    occurs.checked_sub(absent)
}

/// Basic events that alone cause the top event (cut sets of order one): the single points of failure.
#[must_use]
pub fn single_points_of_failure(cuts: &[CutSet]) -> Vec<usize> {
    cuts.iter()
        .filter(|c| c.order() == 1)
        .flat_map(|c| c.events())
        .collect()
}

/// Nodes (events and gates) that more than one gate uses as an input, with the number of uses: the
/// shared dependencies a recovery analysis most often misses. Most-shared first, then by name.
#[must_use]
pub fn shared_references(model: &Model) -> Vec<(Node, usize)> {
    let mut counts: HashMap<Node, usize> = HashMap::new();
    for gate in model.gates() {
        for node in &gate.inputs {
            *counts.entry(*node).or_default() += 1;
        }
    }
    let mut shared: Vec<(Node, usize)> = counts.into_iter().filter(|(_, c)| *c >= 2).collect();
    shared.sort_by(|x, y| {
        y.1.cmp(&x.1)
            .then_with(|| model.name(x.0).cmp(model.name(y.0)))
    });
    shared
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combinations_enumerate_every_subset_once() {
        assert_eq!(combinations(4, 2).len(), 6);
        assert_eq!(combinations(5, 3).len(), 10);
        assert_eq!(combinations(3, 3), vec![vec![0, 1, 2]]);
        assert_eq!(combinations(3, 1), vec![vec![0], vec![1], vec![2]]);
        assert_eq!(combinations(4, 2)[0], vec![0, 1]);
        assert_eq!(combinations(4, 2)[5], vec![2, 3]);
        let all = combinations(6, 3);
        let unique: BTreeSet<_> = all.iter().cloned().collect();
        assert_eq!(all.len(), 20);
        assert_eq!(unique.len(), 20);
    }
}
