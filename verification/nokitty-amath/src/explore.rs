//! Explicit-state exploration of finite transition systems.
//!
//! [`check`] enumerates every state reachable from the initial states by breadth-first search. It
//! checks a state invariant on every reachable state, a step invariant on every transition, and a
//! terminal condition on every state without successors. When the whole graph has been built, it also
//! checks the branching-time property `AG EF terminal`: from every reachable state, some terminal state
//! is still reachable. That property excludes livelock traps; it is not a termination guarantee
//! (an unfair scheduler can still loop forever, for example through repeated spurious CAS failures).
//!
//! Soundness of a `Verified` result is relative to the model: it covers exactly the transitions that
//! `successors` produces. Exceeding `max_states` is a failure ([`Outcome::BoundExceeded`]), never a pass.
//! A violation comes with a shortest counterexample (breadth-first search finds a shortest path).

use std::collections::HashMap;
use std::fmt::Debug;
use std::hash::Hash;

/// A finite transition system.
pub trait TransitionSystem {
    /// State; compared and hashed to detect revisits.
    type State: Clone + Eq + Hash + Debug;
    /// Transition label, kept for counterexample traces.
    type Label: Clone + Debug;

    /// Initial states.
    fn initial_states(&self) -> Vec<Self::State>;

    /// All successors of `state`. An empty result makes `state` terminal.
    fn successors(&self, state: &Self::State) -> Vec<(Self::Label, Self::State)>;
}

/// Size of an explored state graph.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stats {
    /// Distinct reachable states.
    pub states: usize,
    /// Transitions examined (edges of the reachable graph, with multiplicity).
    pub transitions: usize,
    /// Reachable states without successors.
    pub terminal_states: usize,
    /// Largest breadth-first depth reached.
    pub max_depth: usize,
}

/// A violation with a shortest path to it.
#[derive(Clone, Debug)]
pub struct Counterexample<S, L> {
    /// Initial state, then each transition label with the state it leads to.
    pub trace: Vec<(Option<L>, S)>,
    /// What was violated.
    pub violation: String,
}

/// Result of [`check`].
#[derive(Clone, Debug)]
pub enum Outcome<S, L> {
    /// Every check passed on the complete reachable graph.
    Verified(Stats),
    /// A check failed.
    Violated(Box<Counterexample<S, L>>),
    /// More than `max_states` states are reachable: nothing is established.
    BoundExceeded {
        /// The bound that was hit.
        max_states: usize,
    },
}

impl<S, L> Outcome<S, L> {
    /// The statistics of a verified run, if it was verified.
    #[must_use]
    pub fn verified(&self) -> Option<Stats> {
        match self {
            Outcome::Verified(s) => Some(*s),
            _ => None,
        }
    }
}

struct Graph<S, L> {
    states: Vec<S>,
    parent: Vec<Option<(usize, L)>>,
}

impl<S: Clone, L: Clone> Graph<S, L> {
    fn trace(&self, mut at: usize) -> Vec<(Option<L>, S)> {
        let mut out = Vec::new();
        while let Some((prev, label)) = &self.parent[at] {
            out.push((Some(label.clone()), self.states[at].clone()));
            at = *prev;
        }
        out.push((None, self.states[at].clone()));
        out.reverse();
        out
    }
}

/// `AG EF terminal`: the first state from which no state without successors is reachable, if any.
/// Backward closure from the terminal states over the reversed edges.
fn first_trap(successors_of: &[Vec<usize>]) -> Option<usize> {
    let n = successors_of.len();
    let mut predecessors: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (from, succ) in successors_of.iter().enumerate() {
        for &to in succ {
            predecessors[to].push(from);
        }
    }
    let mut can_finish = vec![false; n];
    let mut stack: Vec<usize> = (0..n).filter(|&i| successors_of[i].is_empty()).collect();
    for &i in &stack {
        can_finish[i] = true;
    }
    while let Some(i) = stack.pop() {
        for &p in &predecessors[i] {
            if !can_finish[p] {
                can_finish[p] = true;
                stack.push(p);
            }
        }
    }
    can_finish.iter().position(|&ok| !ok)
}

/// Explore `system` and check the given properties (see the module documentation).
pub fn check<T, I, P, F>(
    system: &T,
    max_states: usize,
    invariant: I,
    step: P,
    terminal: F,
) -> Outcome<T::State, T::Label>
where
    T: TransitionSystem,
    I: Fn(&T::State) -> Result<(), String>,
    P: Fn(&T::State, &T::Label, &T::State) -> Result<(), String>,
    F: Fn(&T::State) -> Result<(), String>,
{
    let mut index: HashMap<T::State, usize> = HashMap::new();
    let mut graph = Graph {
        states: Vec::new(),
        parent: Vec::new(),
    };
    let mut depth: Vec<usize> = Vec::new();
    let mut successors_of: Vec<Vec<usize>> = Vec::new();
    let violated = |graph: &Graph<T::State, T::Label>, at: usize, violation: String| {
        Outcome::Violated(Box::new(Counterexample {
            trace: graph.trace(at),
            violation,
        }))
    };

    for s in system.initial_states() {
        if index.contains_key(&s) {
            continue;
        }
        let id = graph.states.len();
        index.insert(s.clone(), id);
        graph.states.push(s);
        graph.parent.push(None);
        depth.push(0);
        successors_of.push(Vec::new());
        if let Err(v) = invariant(&graph.states[id]) {
            return violated(&graph, id, format!("invariant: {v}"));
        }
    }

    let mut stats = Stats {
        states: 0,
        transitions: 0,
        terminal_states: 0,
        max_depth: 0,
    };
    let mut next = 0;
    while next < graph.states.len() {
        let at = next;
        next += 1;
        let current = graph.states[at].clone();
        let succ = system.successors(&current);
        if succ.is_empty() {
            stats.terminal_states += 1;
            if let Err(v) = terminal(&current) {
                return violated(&graph, at, format!("terminal: {v}"));
            }
        }
        for (label, s) in succ {
            stats.transitions += 1;
            if let Err(v) = step(&current, &label, &s) {
                // Record the offending successor so that the trace ends at it.
                let id = graph.states.len();
                graph.states.push(s);
                graph.parent.push(Some((at, label)));
                return violated(&graph, id, format!("step: {v}"));
            }
            let id = if let Some(&id) = index.get(&s) {
                id
            } else {
                let id = graph.states.len();
                if id >= max_states {
                    return Outcome::BoundExceeded { max_states };
                }
                index.insert(s.clone(), id);
                graph.states.push(s);
                graph.parent.push(Some((at, label)));
                depth.push(depth[at] + 1);
                successors_of.push(Vec::new());
                if let Err(v) = invariant(&graph.states[id]) {
                    return violated(&graph, id, format!("invariant: {v}"));
                }
                id
            };
            successors_of[at].push(id);
        }
    }
    stats.states = graph.states.len();
    stats.max_depth = depth.iter().copied().max().unwrap_or(0);

    if let Some(trap) = first_trap(&successors_of) {
        return violated(
            &graph,
            trap,
            "AG EF terminal: no terminal state is reachable from this state".to_owned(),
        );
    }
    Outcome::Verified(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A counter from 0 to `top`, with an optional illegal jump and an optional trap cycle.
    struct Counter {
        top: u32,
        jump: bool,
        trap: bool,
    }

    impl TransitionSystem for Counter {
        type State = u32;
        type Label = &'static str;

        fn initial_states(&self) -> Vec<u32> {
            vec![0]
        }

        fn successors(&self, s: &u32) -> Vec<(&'static str, u32)> {
            let mut out = Vec::new();
            if *s < self.top {
                out.push(("inc", s + 1));
            }
            if self.jump && *s == 1 {
                out.push(("jump", self.top + 5));
            }
            if self.trap && *s == 2 {
                out.push(("trap", 100));
            }
            if *s == 100 {
                out.push(("loop", 101));
            }
            if *s == 101 {
                out.push(("loop", 100));
            }
            out
        }
    }

    #[allow(
        clippy::unnecessary_wraps,
        reason = "matches the callback signature of check()"
    )]
    fn ok<S>(_: &S) -> Result<(), String> {
        Ok(())
    }

    #[test]
    fn verifies_a_correct_system_and_counts_it() {
        let sys = Counter {
            top: 5,
            jump: false,
            trap: false,
        };
        let out = check(
            &sys,
            100,
            |s| if *s <= 5 { Ok(()) } else { Err("over".into()) },
            |_, _, _| Ok(()),
            ok,
        );
        let stats = out.verified().unwrap();
        assert_eq!(
            (
                stats.states,
                stats.transitions,
                stats.terminal_states,
                stats.max_depth
            ),
            (6, 5, 1, 5)
        );
    }

    #[test]
    fn reports_a_shortest_counterexample() {
        let sys = Counter {
            top: 5,
            jump: true,
            trap: false,
        };
        let out = check(
            &sys,
            100,
            |s| if *s <= 5 { Ok(()) } else { Err("over".into()) },
            |_, _, _| Ok(()),
            ok,
        );
        let Outcome::Violated(cx) = out else {
            panic!("expected a violation");
        };
        let states: Vec<u32> = cx.trace.iter().map(|(_, s)| *s).collect();
        assert_eq!(states, vec![0, 1, 10]);
        assert!(cx.violation.starts_with("invariant"));
    }

    #[test]
    fn detects_traps_and_enforces_the_bound() {
        let sys = Counter {
            top: 5,
            jump: false,
            trap: true,
        };
        let out = check(&sys, 100, ok, |_, _, _| Ok(()), ok);
        let Outcome::Violated(cx) = out else {
            panic!("expected a trap");
        };
        assert!(cx.violation.starts_with("AG EF terminal"));
        let sys = Counter {
            top: 50,
            jump: false,
            trap: false,
        };
        assert!(matches!(
            check(&sys, 10, ok, |_, _, _| Ok(()), ok),
            Outcome::BoundExceeded { max_states: 10 }
        ));
    }
}
