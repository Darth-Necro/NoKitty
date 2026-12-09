//! NK-AMATH-003: the two lock-free compare-and-swap loops of the product, explored over every
//! interleaving of a bounded number of threads.
//!
//! * `InvocationBudget::reserve` (`nokitty-core/src/aead_limits.rs`): the per-key AES-GCM budget.
//! * `StateCell::transition` (`nokitty/src/keys.rs`): the atomic lifecycle state of a key object.
//!
//! Memory model (one atomic location; `ADVANCED_MATH_ASSURANCE.md` §5.3). The location's history is its
//! modification order (MO). Every thread keeps a coherence floor: the newest MO entry it has read or
//! written. A load, or a failed CAS, may return any entry at or after the floor, stale ones included;
//! a successful CAS is a read-modify-write and must read the newest entry; `compare_exchange_weak` may
//! fail spuriously. These are the C++20 coherence and RMW-atomicity rules ([intro.races],
//! [atomics.order]) that Rust's atomics adopt, and they hold for every memory ordering, `Relaxed`
//! included. Over-approximating the possible reads keeps the analysis sound for real hardware: every
//! behaviour a real execution can show is among the explored ones.
//!
//! Bounds: up to 3 threads, up to 2 calls per thread, budget limits 0 to 4, every lifecycle target.
//! Each verified configuration explores its complete reachable state space. Seeded defects (a plain
//! store in place of the CAS) are found, which shows that the checks are not vacuous.
//!
//! Correspondence to the code is pinned by `source_matches_the_model`: if a loop is edited, that test
//! fails until the model is reviewed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a failed assertion is the test result"
)]

use nokitty_amath::explore::{Outcome, Stats, TransitionSystem, check};
use nokitty_core::key_lifecycle::{Actor, KeyState, transition};

const MAX_STATES: usize = 2_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Variant {
    /// The production algorithm.
    Production,
    /// Seeded defect: load, test, then a plain store instead of the CAS.
    LoadThenStore,
}

// ------------------------------------------------------------------------------- InvocationBudget

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum BudgetPc {
    Load,
    Check,
    Cas,
    Done,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct BudgetThread {
    pc: BudgetPc,
    cur: u64,
    floor: usize,
    calls_done: u8,
    granted: Vec<u64>,
    refused: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct BudgetState {
    history: Vec<u64>,
    threads: Vec<BudgetThread>,
}

struct Budget {
    threads: usize,
    calls: u8,
    limit: u64,
    variant: Variant,
}

impl Budget {
    fn after_call(&self, t: &mut BudgetThread) {
        t.calls_done += 1;
        t.pc = if t.calls_done == self.calls {
            BudgetPc::Done
        } else {
            BudgetPc::Load
        };
    }
}

impl TransitionSystem for Budget {
    type State = BudgetState;
    type Label = (usize, &'static str);

    fn initial_states(&self) -> Vec<BudgetState> {
        let t = BudgetThread {
            pc: if self.calls == 0 {
                BudgetPc::Done
            } else {
                BudgetPc::Load
            },
            cur: 0,
            floor: 0,
            calls_done: 0,
            granted: Vec::new(),
            refused: 0,
        };
        vec![BudgetState {
            history: vec![0],
            threads: vec![t; self.threads],
        }]
    }

    fn successors(&self, s: &BudgetState) -> Vec<(Self::Label, BudgetState)> {
        let mut out = Vec::new();
        for i in 0..s.threads.len() {
            let t = &s.threads[i];
            match t.pc {
                BudgetPc::Done => {}
                // let mut cur = self.used.load(Ordering::Relaxed);  /  Err(actual) => cur = actual
                BudgetPc::Load => {
                    for idx in t.floor..s.history.len() {
                        let mut n = s.clone();
                        let nt = &mut n.threads[i];
                        (nt.cur, nt.floor, nt.pc) = (s.history[idx], idx, BudgetPc::Check);
                        out.push(((i, "load"), n));
                    }
                }
                // if cur >= self.limit { return Err(LimitError::KeyExhausted); }
                BudgetPc::Check => {
                    let mut n = s.clone();
                    if t.cur >= self.limit {
                        n.threads[i].refused += 1;
                        self.after_call(&mut n.threads[i]);
                        out.push(((i, "exhausted"), n));
                    } else {
                        n.threads[i].pc = BudgetPc::Cas;
                        out.push(((i, "below-limit"), n));
                    }
                }
                BudgetPc::Cas => match self.variant {
                    // compare_exchange_weak(cur, cur + 1, AcqRel, Relaxed)
                    Variant::Production => {
                        if s.history.last() == Some(&t.cur) {
                            let mut n = s.clone();
                            n.history.push(t.cur + 1);
                            let nt = &mut n.threads[i];
                            nt.floor = n.history.len() - 1;
                            nt.granted.push(t.cur + 1);
                            self.after_call(nt);
                            out.push(((i, "cas-ok"), n));
                        }
                        // Failure (genuine or spurious) returns some coherent value.
                        for idx in t.floor..s.history.len() {
                            let mut n = s.clone();
                            let nt = &mut n.threads[i];
                            (nt.cur, nt.floor, nt.pc) = (s.history[idx], idx, BudgetPc::Check);
                            out.push(((i, "cas-fail"), n));
                        }
                    }
                    Variant::LoadThenStore => {
                        let mut n = s.clone();
                        n.history.push(t.cur + 1);
                        let nt = &mut n.threads[i];
                        nt.floor = n.history.len() - 1;
                        nt.granted.push(t.cur + 1);
                        self.after_call(nt);
                        out.push(((i, "store"), n));
                    }
                },
            }
        }
        out
    }
}

fn check_budget(b: &Budget) -> Outcome<BudgetState, (usize, &'static str)> {
    let limit = b.limit;
    let attempts = u64::try_from(b.threads).unwrap() * u64::from(b.calls);
    check(
        b,
        MAX_STATES,
        |s: &BudgetState| {
            // No lost update: each successful reservation added exactly one to the newest value.
            if s.history.iter().enumerate().any(|(k, &v)| v != k as u64) {
                return Err(format!(
                    "lost or duplicated update: history {:?}",
                    s.history
                ));
            }
            let last = *s.history.last().unwrap();
            if last > limit {
                return Err(format!("limit exceeded: {last} > {limit}"));
            }
            // Every grant is a distinct value in 1..=last, and every increment was granted to someone.
            let mut all: Vec<u64> = s
                .threads
                .iter()
                .flat_map(|t| t.granted.iter().copied())
                .collect();
            all.sort_unstable();
            if all != (1..=last).collect::<Vec<_>>() {
                return Err(format!("grants {all:?} do not match counter {last}"));
            }
            Ok(())
        },
        |before: &BudgetState, _, after: &BudgetState| {
            // The counter is never decremented and history is never rewritten.
            if !after.history.starts_with(&before.history) {
                return Err("history rewritten".into());
            }
            Ok(())
        },
        |s: &BudgetState| {
            if s.threads.iter().any(|t| t.pc != BudgetPc::Done) {
                return Err("deadlock: a thread is blocked".into());
            }
            let granted: u64 = s.threads.iter().map(|t| t.granted.len() as u64).sum();
            if granted != limit.min(attempts) {
                return Err(format!(
                    "{granted} granted, expected min({limit}, {attempts})"
                ));
            }
            if s.threads.iter().any(|t| t.refused > 0) && *s.history.last().unwrap() != limit {
                return Err("a reservation was refused before the budget was exhausted".into());
            }
            Ok(())
        },
    )
}

#[test]
fn invocation_budget_is_exact_under_every_interleaving() {
    let mut total = Stats {
        states: 0,
        transitions: 0,
        terminal_states: 0,
        max_depth: 0,
    };
    let mut configurations = 0;
    for threads in 1..=3 {
        for calls in 1..=2 {
            for limit in 0..=4 {
                let b = Budget {
                    threads,
                    calls,
                    limit,
                    variant: Variant::Production,
                };
                let outcome = check_budget(&b);
                let Some(stats) = outcome.verified() else {
                    panic!("threads {threads}, calls {calls}, limit {limit}: {outcome:?}");
                };
                add(&mut total, stats);
                configurations += 1;
            }
        }
    }
    assert_eq!(configurations, 30);
    // Breadth-first exploration is deterministic, so the explored size is exact evidence; a change here
    // means the model changed (ADVANCED_MATH_ASSURANCE.md §5.3 reports these numbers).
    assert_eq!(
        total,
        Stats {
            states: 9_596,
            transitions: 33_572,
            terminal_states: 151,
            max_depth: 16
        }
    );
}

#[test]
fn a_non_atomic_budget_is_caught() {
    let b = Budget {
        threads: 2,
        calls: 1,
        limit: 1,
        variant: Variant::LoadThenStore,
    };
    let Outcome::Violated(cx) = check_budget(&b) else {
        panic!("the seeded defect was not detected");
    };
    // Shortest counterexample: both threads read 0 before either stores.
    assert!(
        cx.violation.contains("lost or duplicated update"),
        "{}",
        cx.violation
    );
    assert_eq!(cx.trace.last().unwrap().1.history, vec![0, 1, 1]);
    assert!(cx.trace.len() <= 7, "{:?}", cx.trace);
}

// ---------------------------------------------------------------------------- StateCell::transition

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum CellPc {
    Load,
    Compute,
    Cas(KeyState),
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum CallResult {
    /// Returned `Ok`, having written MO entry `wrote`.
    Wrote(usize),
    /// Returned `Err`, having last read MO entry `read`.
    Refused(usize),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CellThread {
    pc: CellPc,
    cur: KeyState,
    floor: usize,
    call: usize,
    results: Vec<CallResult>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CellState {
    history: Vec<KeyState>,
    threads: Vec<CellThread>,
}

struct Cell {
    programs: Vec<Vec<KeyState>>,
    variant: Variant,
}

impl Cell {
    fn finish(&self, i: usize, t: &mut CellThread, r: CallResult) {
        t.results.push(r);
        t.call += 1;
        t.pc = if t.call == self.programs[i].len() {
            CellPc::Done
        } else {
            CellPc::Load
        };
    }
}

impl TransitionSystem for Cell {
    type State = CellState;
    type Label = (usize, &'static str);

    fn initial_states(&self) -> Vec<CellState> {
        let threads = self
            .programs
            .iter()
            .map(|p| CellThread {
                pc: if p.is_empty() {
                    CellPc::Done
                } else {
                    CellPc::Load
                },
                cur: KeyState::Active,
                floor: 0,
                call: 0,
                results: Vec::new(),
            })
            .collect();
        // StateCell::activated(): every key object starts in Active.
        vec![CellState {
            history: vec![KeyState::Active],
            threads,
        }]
    }

    fn successors(&self, s: &CellState) -> Vec<(Self::Label, CellState)> {
        let mut out = Vec::new();
        for i in 0..s.threads.len() {
            let t = &s.threads[i];
            match t.pc {
                CellPc::Done => {}
                // let mut cur = self.0.load(Ordering::Acquire);  /  Err(seen) => cur = seen
                CellPc::Load => {
                    for idx in t.floor..s.history.len() {
                        let mut n = s.clone();
                        let nt = &mut n.threads[i];
                        (nt.cur, nt.floor, nt.pc) = (s.history[idx], idx, CellPc::Compute);
                        out.push(((i, "load"), n));
                    }
                }
                // let next = transition(from, to, Actor::Owner).map_err(lifecycle_error)?;
                CellPc::Compute => {
                    let mut n = s.clone();
                    if let Ok(next) = transition(t.cur, self.programs[i][t.call], Actor::Owner) {
                        n.threads[i].pc = CellPc::Cas(next);
                        out.push(((i, "transition-ok"), n));
                    } else {
                        let read = t.floor;
                        self.finish(i, &mut n.threads[i], CallResult::Refused(read));
                        out.push(((i, "transition-refused"), n));
                    }
                }
                CellPc::Cas(next) => match self.variant {
                    // compare_exchange_weak(cur, encode_state(next), AcqRel, Acquire)
                    Variant::Production => {
                        if s.history.last() == Some(&t.cur) {
                            let mut n = s.clone();
                            n.history.push(next);
                            let wrote = n.history.len() - 1;
                            n.threads[i].floor = wrote;
                            self.finish(i, &mut n.threads[i], CallResult::Wrote(wrote));
                            out.push(((i, "cas-ok"), n));
                        }
                        for idx in t.floor..s.history.len() {
                            let mut n = s.clone();
                            let nt = &mut n.threads[i];
                            (nt.cur, nt.floor, nt.pc) = (s.history[idx], idx, CellPc::Compute);
                            out.push(((i, "cas-fail"), n));
                        }
                    }
                    Variant::LoadThenStore => {
                        let mut n = s.clone();
                        n.history.push(next);
                        let wrote = n.history.len() - 1;
                        n.threads[i].floor = wrote;
                        self.finish(i, &mut n.threads[i], CallResult::Wrote(wrote));
                        out.push(((i, "store"), n));
                    }
                },
            }
        }
        out
    }
}

/// S1: every step of the location's history is a transition the owner may take (so no key is ever
/// resurrected). S2/S3: every result is justified by the sequential specification applied to an entry
/// of the history. Terminal: a sequential execution of all calls, consistent with program order, gives
/// the same results (sequential consistency for this object; linearizability for the successful calls,
/// whose CAS is an RMW on the newest value).
fn check_cell(c: &Cell) -> Outcome<CellState, (usize, &'static str)> {
    let programs = c.programs.clone();
    let p2 = c.programs.clone();
    check(
        c,
        MAX_STATES,
        move |s: &CellState| {
            for w in s.history.windows(2) {
                if transition(w[0], w[1], Actor::Owner) != Ok(w[1]) {
                    return Err(format!(
                        "S1: illegal step {:?} -> {:?} in {:?}",
                        w[0], w[1], s.history
                    ));
                }
            }
            for (i, t) in s.threads.iter().enumerate() {
                let mut last_index = 0;
                for (k, r) in t.results.iter().enumerate() {
                    let target = programs[i][k];
                    let index = match *r {
                        CallResult::Wrote(j) => {
                            if transition(s.history[j - 1], target, Actor::Owner)
                                != Ok(s.history[j])
                            {
                                return Err(format!(
                                    "S2: thread {i} call {k} wrote an unjustified state"
                                ));
                            }
                            j
                        }
                        CallResult::Refused(j) => {
                            if transition(s.history[j], target, Actor::Owner).is_ok() {
                                return Err(format!(
                                    "S3: thread {i} call {k} refused a legal transition"
                                ));
                            }
                            j
                        }
                    };
                    if index < last_index {
                        return Err(format!(
                            "coherence: thread {i} went back in modification order"
                        ));
                    }
                    last_index = index;
                }
            }
            Ok(())
        },
        |before: &CellState, _, after: &CellState| {
            if after.history.starts_with(&before.history) {
                Ok(())
            } else {
                Err("history rewritten".into())
            }
        },
        move |s: &CellState| {
            if s.threads.iter().any(|t| t.pc != CellPc::Done) {
                return Err("deadlock: a thread is blocked".into());
            }
            // Witness order: a successful call at its write, a refused call right after the write it read.
            let mut calls: Vec<((usize, u8), usize, usize, CallResult)> = Vec::new();
            for (i, t) in s.threads.iter().enumerate() {
                for (k, &r) in t.results.iter().enumerate() {
                    let key = match r {
                        CallResult::Wrote(j) => (j, 0),
                        CallResult::Refused(j) => (j, 1),
                    };
                    calls.push((key, i, k, r));
                }
            }
            calls.sort_by_key(|&(key, i, k, _)| (key, i, k));
            let mut state = KeyState::Active;
            let mut next_call = vec![0usize; s.threads.len()];
            for (_, i, k, r) in calls {
                if next_call[i] != k {
                    return Err(format!("witness order breaks program order of thread {i}"));
                }
                next_call[i] += 1;
                match (transition(state, p2[i][k], Actor::Owner), r) {
                    (Ok(next), CallResult::Wrote(j)) if next == s.history[j] => state = next,
                    (Err(_), CallResult::Refused(_)) => {}
                    (seq, conc) => {
                        return Err(format!(
                            "no sequential explanation: thread {i} call {k}: {seq:?} vs {conc:?}"
                        ));
                    }
                }
            }
            if Some(&state) != s.history.last() {
                return Err("sequential replay ends in a different state".into());
            }
            Ok(())
        },
    )
}

fn add(total: &mut Stats, s: Stats) {
    total.states += s.states;
    total.transitions += s.transitions;
    total.terminal_states += s.terminal_states;
    total.max_depth = total.max_depth.max(s.max_depth);
}

#[test]
fn lifecycle_cell_is_safe_and_sequentially_explainable_under_every_interleaving() {
    use KeyState::{Compromised, Destroyed, Retired, Retiring, Revoked};
    let mut total = Stats {
        states: 0,
        transitions: 0,
        terminal_states: 0,
        max_depth: 0,
    };
    let mut configurations = 0;
    let mut programs: Vec<Vec<Vec<KeyState>>> = Vec::new();
    // Every pair and triple of single calls, and every pair of two-call programs.
    for a in KeyState::ALL {
        for b in KeyState::ALL {
            programs.push(vec![vec![a], vec![b]]);
            for c in KeyState::ALL {
                programs.push(vec![vec![a], vec![b], vec![c]]);
            }
            for c in KeyState::ALL {
                for d in KeyState::ALL {
                    programs.push(vec![vec![a, b], vec![c, d]]);
                }
            }
        }
    }
    // Three racing owners with two calls each.
    programs.push(vec![
        vec![Retiring, Retired],
        vec![Revoked, Destroyed],
        vec![Compromised, Destroyed],
    ]);
    for p in programs {
        let cell = Cell {
            programs: p.clone(),
            variant: Variant::Production,
        };
        let outcome = check_cell(&cell);
        let Some(stats) = outcome.verified() else {
            panic!("{p:?}: {outcome:?}");
        };
        add(&mut total, stats);
        configurations += 1;
    }
    assert_eq!(configurations, 49 + 343 + 2401 + 1);
    assert_eq!(
        total,
        Stats {
            states: 175_252,
            transitions: 356_997,
            terminal_states: 11_294,
            max_depth: 17
        }
    );
}

#[test]
fn a_non_atomic_lifecycle_update_resurrects_a_retired_key() {
    let cell = Cell {
        programs: vec![vec![KeyState::Retired], vec![KeyState::Retiring]],
        variant: Variant::LoadThenStore,
    };
    let Outcome::Violated(cx) = check_cell(&cell) else {
        panic!("the seeded defect was not detected");
    };
    assert!(
        cx.violation
            .contains("S1: illegal step Retired -> Retiring"),
        "{}",
        cx.violation
    );
    assert_eq!(
        cx.trace.last().unwrap().1.history,
        vec![KeyState::Active, KeyState::Retired, KeyState::Retiring]
    );
    // Retiring permits Seal again: this is exactly the resurrection the CAS prevents.
    assert!(KeyState::Retiring.permits(nokitty_core::ids::Operation::Seal));
}

// ------------------------------------------------------------------------------ source correspondence

fn squash(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

#[test]
fn source_matches_the_model() {
    let budget = squash(include_str!(
        "../../../crates/nokitty-core/src/aead_limits.rs"
    ));
    assert!(budget.contains(&squash(
        "let mut cur = self.used.load(Ordering::Relaxed);
         loop {
             if cur >= self.limit { return Err(LimitError::KeyExhausted); }
             match self.used.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
                 Ok(_) => return Ok(cur + 1),
                 Err(actual) => cur = actual,
             }
         }"
    )));
    // The CAS is the only write to the counter (the model assumes no other writer).
    assert_eq!(
        budget.matches("self.used.").count(),
        3,
        "load, compare_exchange_weak, load in used()"
    );
    assert!(!budget.contains("self.used.store(") && !budget.contains("self.used.fetch_"));

    let keys = squash(include_str!("../../../crates/nokitty/src/keys.rs"));
    assert!(keys.contains(&squash(
        "let mut cur = self.0.load(Ordering::Acquire);
         loop {
             let from = decode_state(cur);
             let next = transition(from, to, Actor::Owner).map_err(lifecycle_error)?;
             match self.0.compare_exchange_weak(cur, encode_state(next), Ordering::AcqRel, Ordering::Acquire,) {
                 Ok(_) => return Ok(next),
                 Err(seen) => cur = seen,
             }
         }"
    )));
    // The encoding is the position in KeyState::ALL order, so CAS on the byte is CAS on the state.
    assert!(keys.contains(&squash(
        "const STATES: [KeyState; 7] = [KeyState::Generated, KeyState::Active, KeyState::Retiring,
         KeyState::Retired, KeyState::Revoked, KeyState::Compromised, KeyState::Destroyed,];"
    )));
    assert_eq!(
        KeyState::ALL,
        [
            KeyState::Generated,
            KeyState::Active,
            KeyState::Retiring,
            KeyState::Retired,
            KeyState::Revoked,
            KeyState::Compromised,
            KeyState::Destroyed,
        ]
    );
    // Writers of the cell: the constructor (AtomicU8::new) and the CAS; nothing else.
    assert_eq!(keys.matches("self.0.compare_exchange").count(), 1);
    assert!(
        !keys.contains("self.0.store(")
            && !keys.contains("self.0.swap(")
            && !keys.contains("self.0.fetch_")
    );
    assert!(keys.contains(&squash(
        "let s = transition(KeyState::Generated, KeyState::Active, Actor::Owner).unwrap_or(KeyState::Generated);"
    )));
}
