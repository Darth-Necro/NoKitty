use crate::{Error, Ratio};
use std::collections::HashSet;

/// Largest number of basic events. Cut sets and states are `u32` bit masks and the exhaustive oracle visits
/// `2^n` states.
pub const MAX_EVENTS: usize = 22;

/// Largest product of the basic-event denominators, `D`. Every term of the exact sums is an integer of at
/// most `D` (a product of numerators and complementary numerators over the common denominator `D`), and at
/// most `2^22` terms are added, so a sum is at most `2^22 * D <= 2^118`, which fits in 128 bits. Larger
/// models are refused, never rounded.
pub const MAX_DENOMINATOR_PRODUCT: u128 = 1 << 96;

const MAX_NAME: usize = 48;

/// A probability: a [`Ratio`] between zero and one inclusive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prob(Ratio);

impl Prob {
    /// Builds `num / den`.
    ///
    /// # Errors
    /// [`Error::BadProbability`] when `den` is zero or `num` exceeds `den`.
    pub fn new(num: u128, den: u128) -> Result<Prob, Error> {
        if den == 0 || num > den {
            return Err(Error::BadProbability);
        }
        Ok(Prob(Ratio::new(num, den)?))
    }

    /// The probability as an exact ratio.
    #[must_use]
    pub fn ratio(self) -> Ratio {
        self.0
    }

    /// `1 - p`.
    ///
    /// # Errors
    /// Never fails for a valid probability; the signature keeps the arithmetic checked.
    pub fn complement(self) -> Result<Prob, Error> {
        Ok(Prob(self.0.complement()?))
    }

    /// Exactly zero.
    pub const ZERO: Prob = Prob(Ratio::ZERO);
    /// Exactly one.
    pub const ONE: Prob = Prob(Ratio::ONE);
}

/// A reference to a basic event or a gate by position.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Node {
    /// Basic event number `n`.
    Event(usize),
    /// Gate number `n`.
    Gate(usize),
}

/// A basic event: a component or condition whose failure probability over the mission period is an input.
#[derive(Clone, Debug)]
pub struct Event {
    /// Unique name.
    pub name: String,
    /// Probability that the event occurs (the component is failed) over the mission period.
    pub p: Prob,
}

/// How a gate combines its inputs. In a fault tree a gate is true when the failure it describes occurs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateKind {
    /// True when every input is true.
    And,
    /// True when at least one input is true.
    Or,
    /// True when at least `k` inputs are true. A `t`-of-`n` recovery quorum is unavailable when
    /// `AtLeast(n - t + 1)` of its custodian failures hold.
    AtLeast(usize),
}

/// A gate with its inputs.
#[derive(Clone, Debug)]
pub struct Gate {
    /// Unique name.
    pub name: String,
    /// Combination rule.
    pub kind: GateKind,
    /// Inputs, all created before the gate.
    pub inputs: Vec<Node>,
}

/// A coherent fault tree: only AND, OR and k-of-n gates, so a failure can never help recovery.
///
/// Nodes can reference only nodes created earlier, so the structure is acyclic by construction.
#[derive(Clone, Debug, Default)]
pub struct Model {
    events: Vec<Event>,
    gates: Vec<Gate>,
    top: Option<Node>,
}

pub(crate) fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl Model {
    /// An empty model.
    #[must_use]
    pub fn new() -> Model {
        Model::default()
    }

    fn name_taken(&self, name: &str) -> bool {
        self.events.iter().any(|e| e.name == name) || self.gates.iter().any(|g| g.name == name)
    }

    /// Adds a basic event.
    ///
    /// # Errors
    /// [`Error::BadName`], [`Error::DuplicateName`] or [`Error::TooManyEvents`].
    pub fn add_event(&mut self, name: &str, p: Prob) -> Result<Node, Error> {
        if !valid_name(name) {
            return Err(Error::BadName(name.chars().take(MAX_NAME).collect()));
        }
        if self.name_taken(name) {
            return Err(Error::DuplicateName(name.to_owned()));
        }
        if self.events.len() == MAX_EVENTS {
            return Err(Error::TooManyEvents);
        }
        self.events.push(Event {
            name: name.to_owned(),
            p,
        });
        Ok(Node::Event(self.events.len() - 1))
    }

    /// Adds a gate over nodes that already exist.
    ///
    /// # Errors
    /// [`Error::BadName`], [`Error::DuplicateName`], [`Error::UnknownNode`] or [`Error::BadGate`].
    pub fn add_gate(&mut self, name: &str, kind: GateKind, inputs: &[Node]) -> Result<Node, Error> {
        if !valid_name(name) {
            return Err(Error::BadName(name.chars().take(MAX_NAME).collect()));
        }
        if self.name_taken(name) {
            return Err(Error::DuplicateName(name.to_owned()));
        }
        let mut seen = HashSet::new();
        for node in inputs {
            let exists = match *node {
                Node::Event(i) => i < self.events.len(),
                Node::Gate(i) => i < self.gates.len(),
            };
            if !exists {
                return Err(Error::UnknownNode(name.to_owned()));
            }
            if !seen.insert(*node) {
                return Err(Error::BadGate(name.to_owned()));
            }
        }
        let threshold_ok = match kind {
            GateKind::AtLeast(k) => (1..=inputs.len()).contains(&k),
            GateKind::And | GateKind::Or => true,
        };
        if inputs.is_empty() || !threshold_ok {
            return Err(Error::BadGate(name.to_owned()));
        }
        self.gates.push(Gate {
            name: name.to_owned(),
            kind,
            inputs: inputs.to_vec(),
        });
        Ok(Node::Gate(self.gates.len() - 1))
    }

    /// Adds a standard beta-factor common-cause group and returns one gate node per member.
    ///
    /// Each member has the same total failure probability `p`. The group adds one shared event `<name>.ccf`
    /// with probability `beta * p` and one independent event `<member>.ind` per member with probability
    /// `(1 - beta) * p`. Each returned gate `<member>` is `OR(<member>.ind, <name>.ccf)`. The marginal
    /// probability of a member is therefore `p - beta * (1 - beta) * p^2`, not exactly `p`: this is the
    /// usual first-order decomposition and the model does not rescale it.
    ///
    /// # Errors
    /// [`Error::BadGroup`] for fewer than two distinct members, plus any error of the underlying adds.
    pub fn add_beta_group(
        &mut self,
        name: &str,
        beta: Prob,
        p: Prob,
        members: &[&str],
    ) -> Result<Vec<Node>, Error> {
        let distinct: HashSet<&&str> = members.iter().collect();
        if members.len() < 2 || distinct.len() != members.len() {
            return Err(Error::BadGroup(name.to_owned()));
        }
        let common = Prob(beta.ratio().checked_mul(p.ratio())?);
        let independent = Prob(beta.complement()?.ratio().checked_mul(p.ratio())?);
        // Work on a copy so that a refusal half-way leaves the model untouched.
        let mut work = self.clone();
        let ccf = work.add_event(&format!("{name}.ccf"), common)?;
        let mut gates = Vec::with_capacity(members.len());
        for member in members {
            let ind = work.add_event(&format!("{member}.ind"), independent)?;
            gates.push(work.add_gate(member, GateKind::Or, &[ind, ccf])?);
        }
        *self = work;
        Ok(gates)
    }

    /// Declares the top event (for recovery readiness: "authorized recovery is unavailable").
    ///
    /// # Errors
    /// [`Error::UnknownNode`] when the node does not exist.
    pub fn set_top(&mut self, top: Node) -> Result<(), Error> {
        let exists = match top {
            Node::Event(i) => i < self.events.len(),
            Node::Gate(i) => i < self.gates.len(),
        };
        if !exists {
            return Err(Error::UnknownNode("top".to_owned()));
        }
        self.top = Some(top);
        Ok(())
    }

    /// Finds a node by name.
    #[must_use]
    pub fn lookup(&self, name: &str) -> Option<Node> {
        if let Some(i) = self.events.iter().position(|e| e.name == name) {
            return Some(Node::Event(i));
        }
        self.gates
            .iter()
            .position(|g| g.name == name)
            .map(Node::Gate)
    }

    /// Basic events in creation order.
    #[must_use]
    pub fn events(&self) -> &[Event] {
        &self.events
    }

    /// Gates in creation order (every gate comes after its inputs).
    #[must_use]
    pub fn gates(&self) -> &[Gate] {
        &self.gates
    }

    /// The top node, if set.
    #[must_use]
    pub fn top(&self) -> Option<Node> {
        self.top
    }

    /// The name of a node.
    #[must_use]
    pub fn name(&self, node: Node) -> &str {
        match node {
            Node::Event(i) => &self.events[i].name,
            Node::Gate(i) => &self.gates[i].name,
        }
    }

    /// A copy with the probability of one event replaced (used for conditioning).
    #[must_use]
    pub fn with_event_probability(&self, event: usize, p: Prob) -> Model {
        let mut copy = self.clone();
        copy.events[event].p = p;
        copy
    }

    /// Checks everything the analyses rely on.
    ///
    /// # Errors
    /// [`Error::NoTop`], [`Error::Unused`] or [`Error::Overflow`].
    pub fn validate(&self) -> Result<(), Error> {
        let top = self.top.ok_or(Error::NoTop)?;
        let mut event_used = vec![false; self.events.len()];
        let mut gate_used = vec![false; self.gates.len()];
        let mut stack = vec![top];
        while let Some(node) = stack.pop() {
            match node {
                Node::Event(i) => event_used[i] = true,
                Node::Gate(i) => {
                    if !gate_used[i] {
                        gate_used[i] = true;
                        stack.extend(self.gates[i].inputs.iter().copied());
                    }
                }
            }
        }
        if let Some(i) = event_used.iter().position(|u| !u) {
            return Err(Error::Unused(self.events[i].name.clone()));
        }
        if let Some(i) = gate_used.iter().position(|u| !u) {
            return Err(Error::Unused(self.gates[i].name.clone()));
        }
        self.denominator().map(|_| ())
    }

    /// Product of the event denominators, the common denominator of every exact result.
    ///
    /// # Errors
    /// [`Error::Overflow`] above [`MAX_DENOMINATOR_PRODUCT`].
    pub fn denominator(&self) -> Result<u128, Error> {
        let mut product: u128 = 1;
        for event in &self.events {
            product = product
                .checked_mul(event.p.ratio().den())
                .ok_or(Error::Overflow)?;
            if product > MAX_DENOMINATOR_PRODUCT {
                return Err(Error::Overflow);
            }
        }
        Ok(product)
    }
}
