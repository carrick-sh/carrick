//! The bounded breadth-first explorer, generalised from the memory core's
//! three explorers (`carrick-core` `mm/own`): every sequence of enabled
//! operations up to a depth, states deduplicated by equality (a hash
//! collision never merges two), the protocol's own invariants and the
//! ledger's I1 to I5 checked in the initial state and after every step.
//! Breadth first, so the first counterexample found is a shortest one.
//!
//! A protocol models its production calls: its state holds the production
//! state by value and its steps call the production functions, never a
//! paraphrase of them.

use core::fmt;
use std::boxed::Box;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::format;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::string::{String, ToString};
use std::vec::Vec;

use crate::ledger::{Facts, Park, WaitLedger};
use crate::{Answer, Class, InvariantId, Mutant, ObjectId, OpKind, Step, mutant};

/// A protocol the explorer can run. Generic over its state and operations;
/// nothing is `dyn`.
pub trait Protocol {
    /// The production state, by value.
    type State: Clone + Eq + core::hash::Hash + fmt::Debug;
    /// One production call by one actor.
    type Op: Copy + Eq + core::hash::Hash + fmt::Debug;
    /// A protocol invariant's failure.
    type Violation: fmt::Debug;

    /// The protocol's name, in counterexamples and replay lines.
    const NAME: &'static str;

    fn init(&self) -> Self::State;
    /// The operations enabled in `state`, in a fixed order (replay names
    /// them by index). The explorer drops those of parked actors, and never
    /// calls `enabled` once a step has ended the world (`Broken`, or a
    /// caught panic).
    fn enabled(&self, state: &Self::State, out: &mut Vec<Self::Op>);
    fn actor(&self, op: Self::Op) -> usize;
    fn kind(&self, op: Self::Op) -> OpKind;
    /// Whether the caller of `op` asked not to wait (`O_NONBLOCK`, a trylock).
    /// Only such an op may answer [`Answer::Declined`] to contention.
    /// No default: a wrong guess either way hides a bug.
    fn nonblocking(&self, op: Self::Op) -> bool;
    /// Run `op`. A production revision bump or wake calls
    /// [`WaitLedger::advance_to`] or [`WaitLedger::wake`]. `Err` is
    /// a protocol invariant broken inside the step. A panic is caught and
    /// judged as `Broken` (I5).
    fn step(
        &self,
        state: &mut Self::State,
        op: Self::Op,
        ledger: &mut WaitLedger,
    ) -> Result<Class, Self::Violation>;
    /// The protocol's own invariants, in the initial state and after every
    /// step, the I2 drain's peer finishes and retries included.
    fn check(&self, state: &Self::State) -> Result<(), Self::Violation>;
    /// The name of a protocol invariant's failure (`"V5"`, `"G5"`).
    fn invariant(&self, violation: &Self::Violation) -> &'static str;
    /// Whether `op` reads `object` (I5 is per object). No default: a wrong
    /// guess either way hides a bug.
    fn reads(&self, state: &Self::State, op: Self::Op, object: ObjectId) -> bool;
    /// Record the coverage shapes `state` reaches.
    fn reached(&self, _state: &Self::State, _ledger: &WaitLedger, _coverage: &mut Coverage) {}
}

/// How far to explore.
#[derive(Clone, Copy, Debug)]
pub struct Bound {
    /// The longest operation sequence.
    pub depth: usize,
    /// How many peer finishes one I2 drain may run, over every order. A
    /// drain that needs more fails: it proved nothing.
    pub drain: usize,
}

impl Bound {
    pub const fn depth(depth: usize) -> Self {
        Self { depth, drain: 32 }
    }
}

/// Coverage shapes a run reached ("busy once, then success"), so a green
/// run can't mean the exploration stopped short of the bug.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Coverage(BTreeSet<&'static str>);

impl Coverage {
    pub fn note(&mut self, shape: &'static str) {
        self.0.insert(shape);
    }
    pub fn has(&self, shape: &'static str) -> bool {
        self.0.contains(shape)
    }
    pub fn shapes(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.0.iter().copied()
    }
}

/// A green run's receipt.
#[derive(Clone, Debug)]
pub struct Report {
    /// Distinct states (protocol state and ledger) reached.
    pub states: usize,
    /// Steps taken, duplicates included.
    pub transitions: usize,
    pub coverage: Coverage,
    /// States the depth bound cut off with operations still runnable. A
    /// run with any is not closed: what lies past the bound (a waiter
    /// stranded there, a livelock) was not judged.
    pub truncated: usize,
    /// Distinct reached states in which no operation is runnable (the
    /// world ended, or every actor is parked or done).
    pub quiescent: usize,
}

impl Report {
    /// Whether the exploration closed (no state was cut off by the depth
    /// bound), so its liveness checks (I4's stranded waiters) were judged
    /// over every reachable state. A truncated run certifies safety up to
    /// its depth only, and says nothing about liveness.
    pub fn liveness_judged(&self) -> bool {
        self.truncated == 0
    }
}

/// A shortest trace to a broken invariant.
#[derive(Clone)]
pub struct Counterexample<Op> {
    pub protocol: &'static str,
    pub invariant: InvariantId,
    pub violation: String,
    /// Each step with the class it returned; a step that panicked or broke
    /// a protocol invariant inside itself reads `Broken`.
    pub trace: Vec<Step<Op>>,
    /// The op indices, into each state's enabled list, that replay it.
    pub path: Vec<usize>,
    /// Distinct states stored when it was found.
    pub states: usize,
    /// The seeded mutant that was active, if any.
    pub mutant: Option<&'static str>,
    /// The I2 drain bound it ran with.
    pub drain: usize,
}

impl<Op> Counterexample<Op> {
    /// `CARRICK_MODEL_REPLAY=<protocol>:mutant=<name|none>:drain=<n>:i,j,k`,
    /// which [`replay_line`] (or [`replay_env`]) reruns as it is.
    pub fn replay_line(&self) -> String {
        let path: Vec<String> = self.path.iter().map(|i| format!("{i}")).collect();
        format!(
            "{REPLAY_VAR}={}:mutant={}:drain={}:{}",
            self.protocol,
            self.mutant.unwrap_or("none"),
            self.drain,
            path.join(",")
        )
    }
}

impl<Op: fmt::Debug> fmt::Debug for Counterexample<Op> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "{} broke {:?}{}: {} ({} states)",
            self.protocol,
            self.invariant,
            self.mutant
                .map(|m| format!(" under mutant {m}"))
                .unwrap_or_default(),
            self.violation,
            self.states
        )?;
        for (i, step) in self.trace.iter().enumerate() {
            writeln!(
                f,
                "  {i:>2}. actor {} {:?} -> {:?}",
                step.actor, step.op, step.class
            )?;
        }
        write!(f, "  {}", self.replay_line())
    }
}

/// The environment variable [`replay_env`] reads.
pub const REPLAY_VAR: &str = "CARRICK_MODEL_REPLAY";

/// A checker failure: the invariant, why, and the class the step returned
/// (`None` when the step itself failed or panicked).
type Fail = (InvariantId, String, Option<Class>);

/// The operation each parked actor parked with, sorted by actor. It lives
/// in the explorer's node beside the ledger (which stays non-generic, for
/// adapters with no `Op`), so R1 can re-run the parked op.
type ParkedOps<Op> = Vec<(usize, Op)>;

/// How an explored node was first reached: the node before it, the step,
/// and that step's index into the earlier node's runnable list.
type Edge<Op> = Option<(usize, Step<Op>, usize)>;

/// One explored node: the protocol state, the ledger, the parked ops.
type Node<P> = (
    <P as Protocol>::State,
    WaitLedger,
    ParkedOps<<P as Protocol>::Op>,
);

/// `parked` after `actor`'s `op` returned `class`: the actor's old entry
/// goes (it ran), a "not now" records the op it parked with, and an actor
/// the ledger no longer holds parked (an ended world) is dropped.
fn repark<Op: Copy>(
    parked: &ParkedOps<Op>,
    actor: usize,
    op: Op,
    class: Class,
    ledger: &WaitLedger,
) -> ParkedOps<Op> {
    let mut next: ParkedOps<Op> = parked
        .iter()
        .copied()
        .filter(|&(parked_actor, _)| parked_actor != actor && ledger.parked(parked_actor).is_some())
        .collect();
    if matches!(class, Class::NotNow(_)) && ledger.parked(actor).is_some() {
        next.push((actor, op));
        next.sort_by_key(|&(parked_actor, _)| parked_actor);
    }
    next
}

/// I1 by the wait's condition, in every state (R1): each parked, unwoken
/// actor's op, re-run on a clone with no accounting, must still answer
/// "not now" (on any wait: a fresh probe may meet another busy resource
/// first). Otherwise the condition it waits for changed and nothing woke
/// it. Not judged here:
/// - a moved epoch: a publication was reported and its wake is owed, which
///   `check_wakes` judges (at once in `explore`, at the end for an adapter);
/// - a kick in flight: a runnable peer `Finish` touching the wait that,
///   run on a clone, wakes this actor (a declared `Finish` that would not
///   wake it excuses nothing). Whether the kick then runs is a question
///   about infinite runs, not one state: [`starved`] judges it (R4);
/// - an op that reads a corrupted object (I5 owns that step), or a re-run
///   that is `Broken`, panics or breaks a protocol invariant (judged when
///   the op really runs).
///
/// A disabled op is re-run too: disabling a parked op doesn't discharge
/// the wake it is owed.
fn probe_parked<P: Protocol>(
    protocol: &P,
    state: &P::State,
    ledger: &WaitLedger,
    parked: &ParkedOps<P::Op>,
) -> Result<(), (InvariantId, String)> {
    if ledger.ended() || parked.is_empty() {
        return Ok(());
    }
    let live = runnable(protocol, state, ledger);
    for &(actor, op) in parked {
        let Some(park) = ledger.parked(actor) else {
            continue;
        };
        if park.woken.is_some()
            || ledger.epoch(park.wait) != park.epoch
            || ledger
                .corruptions()
                .any(|object| protocol.reads(state, op, object))
        {
            continue;
        }
        let mut probe_state = state.clone();
        let mut probe_ledger = ledger.clone();
        let rerun = catch_unwind(AssertUnwindSafe(|| {
            protocol.step(&mut probe_state, op, &mut probe_ledger)
        }));
        let class = match rerun {
            Ok(Ok(Class::NotNow(_))) | Ok(Ok(Class::Broken)) | Ok(Err(_)) | Err(_) => continue,
            Ok(Ok(class)) => class,
        };
        if !live
            .iter()
            .any(|&peer| kick_wakes(protocol, state, ledger, peer, actor, park.wait))
        {
            return Err((
                InvariantId::I1,
                format!(
                    "actor {actor} is parked on {:?} at epoch {}, unwoken, but its {op:?} \
                     would now answer {class:?}: its condition changed and nothing will wake it",
                    park.wait, park.epoch
                ),
            ));
        }
    }
    Ok(())
}

/// Whether `peer` is a kick in flight for `actor` parked on `wait`: a
/// runnable peer `Finish` declaring an effect on `wait` that, run on a
/// clone, wakes `actor`.
fn kick_wakes<P: Protocol>(
    protocol: &P,
    state: &P::State,
    ledger: &WaitLedger,
    peer: P::Op,
    actor: usize,
    wait: crate::WaitId,
) -> bool {
    let kind = protocol.kind(peer);
    if protocol.actor(peer) == actor
        || !matches!(kind, OpKind::Finish(effects) if effects.touches(wait))
    {
        return false;
    }
    let mut kick_state = state.clone();
    let mut kick_ledger = ledger.clone();
    kick_ledger.begin_step(protocol.actor(peer), kind);
    let ran = catch_unwind(AssertUnwindSafe(|| {
        protocol.step(&mut kick_state, peer, &mut kick_ledger)
    }));
    matches!(ran, Ok(Ok(_)))
        && kick_ledger
            .parked(actor)
            .is_some_and(|park| park.woken.is_some())
}

/// One step from `(state, ledger)`, with every check. `judge` runs the I2
/// drain for settled answers and blocking declines. The drain's own peer
/// steps don't recurse.
fn advance<P: Protocol>(
    protocol: &P,
    (state, ledger, parked): (&P::State, &WaitLedger, &ParkedOps<P::Op>),
    op: P::Op,
    bound: Bound,
    judge: bool,
) -> Result<(Node<P>, Class), Fail> {
    let mut next = state.clone();
    let mut next_ledger = ledger.clone();
    let actor = protocol.actor(op);
    let kind = protocol.kind(op);
    let reads_corruption = ledger
        .corruptions()
        .any(|object| protocol.reads(state, op, object));
    next_ledger.begin_step(actor, kind);
    let stepped = catch_unwind(AssertUnwindSafe(|| {
        protocol.step(&mut next, op, &mut next_ledger)
    }));
    let (class, panic) = match stepped {
        Ok(Ok(class)) => (class, None),
        Ok(Err(v)) => {
            return Err((
                InvariantId::Protocol(protocol.invariant(&v)),
                format!("{v:?}"),
                None,
            ));
        }
        Err(payload) => {
            let why = payload
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| String::from("a non-string panic"));
            (Class::Broken, Some(why))
        }
    };
    let with_class = |(invariant, why): (InvariantId, String)| (invariant, why, Some(class));
    if panic.is_none() {
        protocol.check(&next).map_err(|v| {
            (
                InvariantId::Protocol(protocol.invariant(&v)),
                format!("{v:?}"),
                Some(class),
            )
        })?;
    }
    let facts = Facts {
        actor,
        kind,
        class,
        state_unchanged: next == *state,
        reads_corruption,
        panic,
    };
    next_ledger.account(facts, ledger).map_err(with_class)?;
    next_ledger.check_wakes().map_err(with_class)?;
    let next_parked = repark(parked, actor, op, class, &next_ledger);
    probe_parked(protocol, &next, &next_ledger, &next_parked).map_err(with_class)?;
    if !next_ledger.ended() && runnable(protocol, &next, &next_ledger).is_empty() {
        next_ledger.check_quiescent().map_err(with_class)?;
    }
    // `Declined` is Linux's answer to contention the caller asked not to
    // wait on: a blocking op has no such answer, whatever a drain shows.
    if class == Class::Answer(Answer::Declined) && !protocol.nonblocking(op) {
        return Err((
            InvariantId::I2,
            format!(
                "actor {actor}'s blocking {op:?} answered Declined: only a non-blocking caller \
                 may be refused for contention"
            ),
            Some(class),
        ));
    }
    if judge && class == Class::Answer(Answer::Settled) {
        no_false_refusal(protocol, (state, ledger, parked), op, bound).map_err(with_class)?;
    }
    Ok(((next, next_ledger, next_parked), class))
}

/// The operations enabled in `state` for actors the ledger lets run.
fn runnable<P: Protocol>(protocol: &P, state: &P::State, ledger: &WaitLedger) -> Vec<P::Op> {
    if ledger.ended() {
        return Vec::new();
    }
    let mut ops = Vec::new();
    protocol.enabled(state, &mut ops);
    ops.retain(|&op| ledger.is_runnable(protocol.actor(op)));
    ops
}

/// I2: from the state before `op` answered, explore every order of the
/// peers' in-flight finishes (breadth first, every step checked), and retry
/// the exact same `op` wherever it is enabled at the end of a drain order
/// (an endpoint check). An immediate `Done` on that retry means the answer
/// refused contention (multi-step retry success is out of scope). A drain that runs out of budget before it has seen every order
/// fails: it proved nothing.
fn no_false_refusal<P: Protocol>(
    protocol: &P,
    (state, ledger, parked): (&P::State, &WaitLedger, &ParkedOps<P::Op>),
    op: P::Op,
    bound: Bound,
) -> Result<(), (InvariantId, String)> {
    let actor = protocol.actor(op);
    let mut seen = HashSet::new();
    let mut queue = VecDeque::new();
    seen.insert((state.clone(), ledger.clone(), parked.clone()));
    queue.push_back((state.clone(), ledger.clone(), parked.clone(), Vec::new()));
    let mut budget = bound.drain;
    while let Some((drained, drained_ledger, drained_parked, finishes)) = queue.pop_front() {
        if !finishes.is_empty()
            && drained_ledger.is_runnable(actor)
            && runnable(protocol, &drained, &drained_ledger).contains(&op)
        {
            // The retry is a step like any other: every check runs on it,
            // and a failure is a counterexample, not a pass.
            let retried = advance(
                protocol,
                (&drained, &drained_ledger, &drained_parked),
                op,
                bound,
                false,
            )
            .map_err(|(invariant, why, _)| {
                (
                    invariant,
                    format!(
                        "in the I2 drain, retrying {op:?} after the finishes {finishes:?}: {why}"
                    ),
                )
            })?;
            if retried.1 == Class::Done {
                return Err((
                    InvariantId::I2,
                    format!(
                        "actor {actor}'s {op:?} answered, but after the peers' \
                         finishes {finishes:?} it is Done"
                    ),
                ));
            }
        }
        for peer in runnable(protocol, &drained, &drained_ledger) {
            if protocol.actor(peer) == actor || !matches!(protocol.kind(peer), OpKind::Finish(_)) {
                continue;
            }
            if budget == 0 {
                return Err((
                    InvariantId::I2,
                    format!(
                        "actor {actor}'s answer to {op:?} is unproven: the drain ran out \
                         of its budget of {} peer finishes with orders left",
                        bound.drain
                    ),
                ));
            }
            budget -= 1;
            let mut path = finishes.clone();
            path.push(peer);
            let (next, _) = advance(
                protocol,
                (&drained, &drained_ledger, &drained_parked),
                peer,
                bound,
                false,
            )
            .map_err(|(invariant, why, _)| {
                (
                    invariant,
                    format!("in the I2 drain of {op:?}, after the finishes {path:?}: {why}"),
                )
            })?;
            if seen.insert(next.clone()) {
                queue.push_back((next.0, next.1, next.2, path));
            }
        }
    }
    Ok(())
}

/// The protocol's own invariant over its initial state, as a zero-step
/// counterexample when it fails.
fn initial_check<P: Protocol>(
    protocol: &P,
    init: &P::State,
    bound: Bound,
) -> Result<(), Box<Counterexample<P::Op>>> {
    protocol.check(init).map_err(|v| {
        Box::new(Counterexample {
            protocol: P::NAME,
            invariant: InvariantId::Protocol(protocol.invariant(&v)),
            violation: format!("the initial state: {v:?}"),
            trace: Vec::new(),
            path: Vec::new(),
            states: 1,
            mutant: mutant::active(),
            drain: bound.drain,
        })
    })
}

/// Explore every operation sequence of `protocol` up to `bound`.
pub fn explore<P: Protocol>(
    protocol: &P,
    bound: Bound,
) -> Result<Report, Box<Counterexample<P::Op>>> {
    let root: Node<P> = (protocol.init(), WaitLedger::default(), Vec::new());
    // The initial state is checked too: a protocol that starts broken has a
    // zero-step counterexample, the shortest there is.
    initial_check(protocol, &root.0, bound)?;
    let mut coverage = Coverage::default();
    protocol.reached(&root.0, &root.1, &mut coverage);
    // Every distinct node, in breadth-first order, with the step that first
    // reached it and its successors: the graph R3 judges once it is closed.
    let mut index: HashMap<Node<P>, usize> = HashMap::new();
    let mut nodes: Vec<Node<P>> = Vec::new();
    let mut parent: Vec<Edge<P::Op>> = Vec::new();
    let mut successors: Vec<Vec<(usize, P::Op)>> = Vec::new();
    let mut depth_of: Vec<usize> = Vec::new();
    index.insert(root.clone(), 0);
    nodes.push(root);
    parent.push(None);
    successors.push(Vec::new());
    depth_of.push(0);
    let mut queue = VecDeque::new();
    queue.push_back(0usize);
    let mut transitions = 0;
    let mut truncated = 0;
    let mut quiescent = 0;
    let trace_to = |parent: &[Edge<P::Op>], mut at: usize| {
        let mut trace = Vec::new();
        let mut path = Vec::new();
        while let Some((from, step, op_index)) = parent[at] {
            trace.push(step);
            path.push(op_index);
            at = from;
        }
        trace.reverse();
        path.reverse();
        (trace, path)
    };
    while let Some(at) = queue.pop_front() {
        let (state, ledger, parked) = nodes[at].clone();
        let ops = runnable(protocol, &state, &ledger);
        if ops.is_empty() {
            quiescent += 1;
            continue;
        }
        if depth_of[at] == bound.depth {
            truncated += 1;
            continue;
        }
        for (op_index, op) in ops.into_iter().enumerate() {
            transitions += 1;
            match advance(protocol, (&state, &ledger, &parked), op, bound, true) {
                Ok((next, class)) => {
                    protocol.reached(&next.0, &next.1, &mut coverage);
                    let step = Step {
                        actor: protocol.actor(op),
                        op,
                        class,
                    };
                    let to = match index.get(&next) {
                        Some(&to) => to,
                        None => {
                            let to = nodes.len();
                            index.insert(next.clone(), to);
                            nodes.push(next);
                            parent.push(Some((at, step, op_index)));
                            successors.push(Vec::new());
                            depth_of.push(depth_of[at] + 1);
                            queue.push_back(to);
                            to
                        }
                    };
                    successors[at].push((to, op));
                }
                Err((invariant, violation, class)) => {
                    let (mut trace, mut path) = trace_to(&parent, at);
                    trace.push(Step {
                        actor: protocol.actor(op),
                        op,
                        class: class.unwrap_or(Class::Broken),
                    });
                    path.push(op_index);
                    return Err(Box::new(Counterexample {
                        protocol: P::NAME,
                        invariant,
                        violation,
                        trace,
                        path,
                        states: nodes.len(),
                        mutant: mutant::active(),
                        drain: bound.drain,
                    }));
                }
            }
        }
    }
    // R3, I4 by reachability: in a closed exploration, an actor parked and
    // unwoken in a node from which no reachable node wakes or unparks it is
    // stranded, whatever else keeps running (quiescence is the case with no
    // successors). A truncated run leaves it undecided, and says so.
    if truncated == 0
        && let Some((at, actor, park)) = stranded(&nodes, &successors)
    {
        let (trace, path) = trace_to(&parent, at);
        return Err(Box::new(Counterexample {
            protocol: P::NAME,
            invariant: InvariantId::I4,
            violation: format!(
                "actor {actor} is parked on {:?} at epoch {} ({}), and no reachable state \
                 runs it again: stranded (a lost wakeup, a deadlock, or a woken continuation \
                 that is never enabled)",
                park.wait,
                park.epoch,
                if park.woken.is_some() {
                    "woken"
                } else {
                    "unwoken"
                }
            ),
            trace,
            path,
            states: nodes.len(),
            mutant: mutant::active(),
            drain: bound.drain,
        }));
    }
    // R4, I4 under weak fairness: a reachable cycle that starves a parked
    // actor. Judged in any run: a cycle among explored states is a real
    // infinite run, whatever the depth bound cut off elsewhere.
    if let Some(starving) = starved(protocol, &nodes, &successors) {
        let (trace, path) = trace_to(&parent, starving.entry);
        return Err(Box::new(Counterexample {
            protocol: P::NAME,
            invariant: InvariantId::I4,
            violation: format!(
                "actor {} is parked on {:?} at epoch {}, unwoken, on the weakly fair cycle \
                 {:?} from this state: its op would answer on the cycle, and no kick (no op \
                 at all) stays enabled across the cycle without running on it, so a fair \
                 scheduler may run it forever: starved (a lost wakeup under weak fairness)",
                starving.actor, starving.park.wait, starving.park.epoch, starving.lap
            ),
            trace,
            path,
            states: nodes.len(),
            mutant: mutant::active(),
            drain: bound.drain,
        }));
    }
    Ok(Report {
        states: nodes.len(),
        transitions,
        coverage,
        truncated,
        quiescent,
    })
}

/// R3 over a closed graph: the first node, in breadth-first order (so the
/// trace to it is a shortest one), holding a parked actor (woken or not)
/// that no reachable node unparks, and that actor.
///
/// R3 is judged on the corruption-free subgraph. A node holding any
/// corruption (an ended world included) is neither a seed, a candidate nor
/// traversed: an ended world owes no one a wake, but it frees no one
/// either, so a corruption reachable from a stranded waiter excuses
/// nothing (Fable audit P0-A, mutant `m42`).
fn stranded<S, Op>(
    nodes: &[(S, WaitLedger, ParkedOps<Op>)],
    successors: &[Vec<(usize, Op)>],
) -> Option<(usize, usize, Park)> {
    let clean = |at: usize| clean(&nodes[at].1);
    let actors: BTreeSet<usize> = nodes
        .iter()
        .flat_map(|(_, _, parked)| parked.iter().map(|&(actor, _)| actor))
        .collect();
    let mut predecessors = std::vec![Vec::new(); nodes.len()];
    for (from, tos) in successors.iter().enumerate() {
        for &(to, _) in tos {
            if clean(from) && clean(to) {
                predecessors[to].push(from);
            }
        }
    }
    let mut first: Option<(usize, usize, Park)> = None;
    for actor in actors {
        // Backward reachability, within the clean subgraph, from every
        // clean node where `actor` is free. Parked, woken or not: a woken
        // actor that can never run its op again never receives its answer
        // either.
        let mut frees = std::vec![false; nodes.len()];
        let mut queue: VecDeque<usize> = (0..nodes.len())
            .filter(|&at| clean(at) && nodes[at].1.parked(actor).is_none())
            .collect();
        for &at in &queue {
            frees[at] = true;
        }
        while let Some(at) = queue.pop_front() {
            for &from in &predecessors[at] {
                if !frees[from] {
                    frees[from] = true;
                    queue.push_back(from);
                }
            }
        }
        if let Some(at) = (0..nodes.len()).find(|&at| clean(at) && !frees[at])
            && let Some(park) = nodes[at].1.parked(actor)
            && first.is_none_or(|(best, _, _)| at < best)
        {
            first = Some((at, actor, park));
        }
    }
    first
}

/// R3 and R4 judge liveness on the corruption-free subgraph: a node holding
/// a corruption (an ended world included) owes no one a wake and frees no
/// one (Fable audit P0-A, mutants `m42` and `m42b`).
fn clean(ledger: &WaitLedger) -> bool {
    !ledger.ended() && ledger.corruptions().next().is_none()
}

/// A weakly fair cycle that starves a parked actor ([`starved`]).
struct Starving<Op> {
    /// The cycle's first node in breadth-first order (its trace is a
    /// shortest prefix to the cycle).
    entry: usize,
    actor: usize,
    park: Park,
    /// One lap from `entry` through a node where the actor's op would
    /// answer, back to `entry`.
    lap: Vec<Op>,
}

/// R4, I4 under weak fairness (Fable re-check of `8091b1968`; director
/// ruling, option 1). A counterexample is a cycle in the clean subgraph on
/// which `actor` stays parked and unwoken, its op would answer (R1's
/// re-run is not "not now") in some node of the cycle, and the cycle is
/// weakly fair: every op enabled in every node of it also runs on it.
///
/// Such a cycle is one infinite run a weakly fair scheduler may take
/// forever. A kick that would wake the actor and stays enabled across the
/// cycle has to run on it, and running it wakes the actor, which leaves
/// the cycle, so a kick continuously enabled rules the cycle out. A kick
/// disabled anywhere on it (withdrawn in one step or in two, or handed
/// between two kicks so neither is continuous) forces nothing. A cycle on
/// which the actor's condition never holds starves no one: that waiter is
/// waiting for work no one produced, which R3 judges.
///
/// Judged per strongly connected component of the actor's parked, unwoken,
/// clean nodes: a component holds such a cycle exactly when the whole
/// component is one (a lap through every node and every internal edge),
/// because a sub-cycle has fewer nodes, so more ops enabled throughout and
/// fewer nodes where the condition holds.
fn starved<P: Protocol>(
    protocol: &P,
    nodes: &[Node<P>],
    successors: &[Vec<(usize, P::Op)>],
) -> Option<Starving<P::Op>> {
    let actors: BTreeSet<usize> = nodes
        .iter()
        .flat_map(|(_, _, parked)| parked.iter().map(|&(actor, _)| actor))
        .collect();
    let mut first: Option<Starving<P::Op>> = None;
    for actor in actors {
        let inside: Vec<bool> = nodes
            .iter()
            .map(|(_, ledger, _)| {
                clean(ledger)
                    && ledger
                        .parked(actor)
                        .is_some_and(|park| park.woken.is_none())
            })
            .collect();
        for component in components(successors, &inside) {
            let Some(&entry) = component.iter().min() else {
                continue;
            };
            let mut member = std::vec![false; nodes.len()];
            for &at in &component {
                member[at] = true;
            }
            let internal = |at: usize| successors[at].iter().filter(|&&(to, _)| member[to]);
            if component.len() == 1 && internal(entry).next().is_none() {
                continue;
            }
            // Weak fairness on the clean subgraph, as R3 judges: an op
            // enabled in every node must run on the cycle. A node's enabled
            // ops are its out-edges to clean nodes (every runnable op of an
            // explored node has an edge). An op leading only to a corrupted
            // or ended world (an always-enabled `Corrupt`) is no fairness
            // constraint: counting it would rule every cycle unfair (Fable
            // re-check of `f00705589`, mutant `m43d`). Dropping a constraint
            // can only find more cycles, never hide one.
            let clean_ops = |at: usize| {
                successors[at]
                    .iter()
                    .filter(|&&(to, _)| clean(&nodes[to].1))
            };
            let mut throughout: HashSet<P::Op> = clean_ops(entry).map(|&(_, op)| op).collect();
            for &at in &component {
                throughout.retain(|&op| clean_ops(at).any(|&(_, o)| o == op));
            }
            let fair = throughout.iter().all(|&op| {
                component
                    .iter()
                    .any(|&at| internal(at).any(|&(_, o)| o == op))
            });
            if !fair {
                continue;
            }
            let Some(&ready) = component
                .iter()
                .filter(|&&at| would_answer(protocol, &nodes[at], actor))
                .min()
            else {
                continue;
            };
            if first.as_ref().is_some_and(|best| best.entry <= entry) {
                continue;
            }
            let Some(park) = nodes[entry].1.parked(actor) else {
                continue;
            };
            let lap = if ready == entry {
                walk(successors, &member, entry, entry)
            } else {
                let mut lap = walk(successors, &member, entry, ready);
                lap.extend(walk(successors, &member, ready, entry));
                lap
            };
            first = Some(Starving {
                entry,
                actor,
                park,
                lap,
            });
        }
    }
    first
}

/// Whether `actor`'s parked op, re-run on a clone of `node` with no
/// accounting, would answer: anything but "not now", `Broken`, a broken
/// protocol invariant or a panic (R1's re-run).
fn would_answer<P: Protocol>(protocol: &P, node: &Node<P>, actor: usize) -> bool {
    let (state, ledger, parked) = node;
    let Some(&(_, op)) = parked
        .iter()
        .find(|&&(parked_actor, _)| parked_actor == actor)
    else {
        return false;
    };
    let mut probe_state = state.clone();
    let mut probe_ledger = ledger.clone();
    let rerun = catch_unwind(AssertUnwindSafe(|| {
        protocol.step(&mut probe_state, op, &mut probe_ledger)
    }));
    matches!(rerun, Ok(Ok(class)) if !matches!(class, Class::NotNow(_) | Class::Broken))
}

/// The strongly connected components of the subgraph of `inside` nodes
/// (Tarjan's algorithm, iterative: a graph's depth is not the stack's).
fn components<Op>(successors: &[Vec<(usize, Op)>], inside: &[bool]) -> Vec<Vec<usize>> {
    const UNSEEN: usize = usize::MAX;
    let mut index = std::vec![UNSEEN; inside.len()];
    let mut low = std::vec![0; inside.len()];
    let mut on_stack = std::vec![false; inside.len()];
    let mut stack = Vec::new();
    let mut found = Vec::new();
    let mut next = 0;
    for root in 0..inside.len() {
        if !inside[root] || index[root] != UNSEEN {
            continue;
        }
        index[root] = next;
        low[root] = next;
        next += 1;
        stack.push(root);
        on_stack[root] = true;
        let mut calls: Vec<(usize, usize)> = std::vec![(root, 0)];
        while let Some(&(at, edge)) = calls.last() {
            if let Some(&(to, _)) = successors[at].get(edge) {
                if let Some(top) = calls.last_mut() {
                    top.1 += 1;
                }
                if !inside[to] {
                    continue;
                }
                if index[to] == UNSEEN {
                    index[to] = next;
                    low[to] = next;
                    next += 1;
                    stack.push(to);
                    on_stack[to] = true;
                    calls.push((to, 0));
                } else if on_stack[to] {
                    low[at] = low[at].min(index[to]);
                }
                continue;
            }
            calls.pop();
            if let Some(&(caller, _)) = calls.last() {
                low[caller] = low[caller].min(low[at]);
            }
            if low[at] == index[at] {
                let mut component = Vec::new();
                while let Some(member) = stack.pop() {
                    on_stack[member] = false;
                    component.push(member);
                    if member == at {
                        break;
                    }
                }
                found.push(component);
            }
        }
    }
    found
}

/// The ops of a shortest walk of at least one step from `from` to `to`
/// through `member` nodes (breadth first). Both lie in one strongly
/// connected component, so it exists.
fn walk<Op: Copy>(
    successors: &[Vec<(usize, Op)>],
    member: &[bool],
    from: usize,
    to: usize,
) -> Vec<Op> {
    let mut reached: Vec<Option<(usize, Op)>> = std::vec![None; member.len()];
    let mut queue = VecDeque::new();
    queue.push_back(from);
    while let Some(at) = queue.pop_front() {
        for &(next, op) in &successors[at] {
            if !member[next] || reached[next].is_some() {
                continue;
            }
            reached[next] = Some((at, op));
            if next == to {
                let mut ops = Vec::new();
                let mut cursor = to;
                while let Some((before, op)) = reached[cursor] {
                    ops.push(op);
                    if before == from {
                        break;
                    }
                    cursor = before;
                }
                ops.reverse();
                return ops;
            }
            queue.push_back(next);
        }
    }
    Vec::new()
}

/// A replayed trace, or the counterexample it reproduces.
pub type Verdicts<Op> = Result<Vec<Step<Op>>, Box<Counterexample<Op>>>;

/// A replayed trace with the state and ledger it ends in.
pub type Ending<P> = (
    Vec<Step<<P as Protocol>::Op>>,
    <P as Protocol>::State,
    WaitLedger,
);

/// Rerun one path of op indices (a [`Counterexample::path`]) with every
/// check, under whatever mutant is active, and return its trace, or the
/// counterexample it reproduces.
pub fn replay<P: Protocol>(protocol: &P, path: &[usize], bound: Bound) -> Verdicts<P::Op> {
    replay_to(protocol, path, bound).map(|(trace, _, _)| trace)
}

/// [`replay`], keeping the state and ledger the path ends in.
pub fn replay_to<P: Protocol>(
    protocol: &P,
    path: &[usize],
    bound: Bound,
) -> Result<Ending<P>, Box<Counterexample<P::Op>>> {
    let mut state = protocol.init();
    initial_check(protocol, &state, bound)?;
    let mut ledger = WaitLedger::default();
    let mut parked: ParkedOps<P::Op> = Vec::new();
    let mut trace = Vec::new();
    let failed = |invariant, violation, trace, depth: usize| {
        Box::new(Counterexample {
            protocol: P::NAME,
            invariant,
            violation,
            trace,
            path: path[..=depth].to_vec(),
            states: 0,
            mutant: mutant::active(),
            drain: bound.drain,
        })
    };
    for (depth, &index) in path.iter().enumerate() {
        let Some(op) = runnable(protocol, &state, &ledger).get(index).copied() else {
            return Err(failed(
                InvariantId::Protocol("replay"),
                format!("step {depth}: no enabled op {index}"),
                trace,
                depth,
            ));
        };
        match advance(protocol, (&state, &ledger, &parked), op, bound, true) {
            Ok(((next, next_ledger, next_parked), class)) => {
                trace.push(Step {
                    actor: protocol.actor(op),
                    op,
                    class,
                });
                state = next;
                ledger = next_ledger;
                parked = next_parked;
            }
            Err((invariant, violation, class)) => {
                trace.push(Step {
                    actor: protocol.actor(op),
                    op,
                    class: class.unwrap_or(Class::Broken),
                });
                return Err(failed(invariant, violation, trace, depth));
            }
        }
    }
    Ok((trace, state, ledger))
}

/// A parsed replay line.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplayLine {
    pub protocol: String,
    pub mutant: Option<String>,
    pub drain: usize,
    pub path: Vec<usize>,
}

impl ReplayLine {
    /// Parse `[CARRICK_MODEL_REPLAY=]<protocol>:mutant=<name|none>:drain=<n>:i,j,k`.
    pub fn parse(line: &str) -> Option<Self> {
        let line = line
            .strip_prefix(REPLAY_VAR)
            .and_then(|rest| rest.strip_prefix('='))
            .unwrap_or(line);
        let mut fields = line.splitn(4, ':');
        let protocol = fields.next()?.to_string();
        let mutant = fields.next()?.strip_prefix("mutant=")?;
        let drain = fields.next()?.strip_prefix("drain=")?.parse().ok()?;
        let path = fields.next()?;
        let path = if path.is_empty() {
            Vec::new()
        } else {
            path.split(',')
                .map(|i| i.parse().ok())
                .collect::<Option<Vec<usize>>>()?
        };
        Some(Self {
            protocol,
            mutant: (mutant != "none").then(|| mutant.to_string()),
            drain,
            path,
        })
    }
}

/// Rerun a replay line as it is: its protocol, its mutant (one of `M`) and
/// its drain bound. A line for another protocol, a mutant `M` doesn't name,
/// or a malformed line is an `Err` that says so.
pub fn replay_line<P: Protocol, M: Mutant>(protocol: &P, line: &str) -> Verdicts<P::Op> {
    let refuse = |why: String| {
        Box::new(Counterexample {
            protocol: P::NAME,
            invariant: InvariantId::Protocol("replay"),
            violation: why,
            trace: Vec::new(),
            path: Vec::new(),
            states: 0,
            mutant: None,
            drain: 0,
        })
    };
    let Some(parsed) = ReplayLine::parse(line) else {
        return Err(refuse(format!("not a replay line: {line}")));
    };
    if parsed.protocol != P::NAME {
        return Err(refuse(format!(
            "the line replays {}, not {}",
            parsed.protocol,
            P::NAME
        )));
    }
    let bound = Bound {
        depth: parsed.path.len(),
        drain: parsed.drain,
    };
    match parsed.mutant {
        // A clean line replays clean, even inside a mutant's scope.
        None => mutant::none(|| replay(protocol, &parsed.path, bound)),
        Some(name) => {
            let Some(&which) = M::ALL.iter().find(|m| m.name() == name) else {
                return Err(refuse(format!("no mutant {name} in {}", P::NAME)));
            };
            mutant::with(which, || replay(protocol, &parsed.path, bound))
        }
    }
}

/// [`replay_line`] on `CARRICK_MODEL_REPLAY`, if it is set for `protocol`.
pub fn replay_env<P: Protocol, M: Mutant>(protocol: &P) -> Option<Verdicts<P::Op>> {
    let line = std::env::var(REPLAY_VAR).ok()?;
    let parsed = ReplayLine::parse(&line)?;
    (parsed.protocol == P::NAME).then(|| replay_line::<P, M>(protocol, &line))
}

/// Run each seeded mutant and require that its named invariant kills it.
/// A survivor, or a kill by any other invariant, is an `Err` naming it.
/// Returns the counterexamples, in order, for their known-answer checks.
pub fn mutants_killed<M: Copy + fmt::Debug, Op: fmt::Debug>(
    cases: &[(M, &'static str, InvariantId)],
    mut run: impl FnMut(M) -> Result<Report, Box<Counterexample<Op>>>,
) -> Result<Vec<Counterexample<Op>>, String> {
    let mut found = Vec::new();
    for &(mutant, name, expected) in cases {
        match run(mutant) {
            Ok(report) => {
                return Err(format!(
                    "mutant {mutant:?} survived {} states: {expected:?} should have killed it",
                    report.states
                ));
            }
            Err(counterexample) => {
                if counterexample.mutant != Some(name) {
                    return Err(format!(
                        "mutant {mutant:?}'s run recorded mutant {:?}: run it under mutant::with",
                        counterexample.mutant
                    ));
                }
                if counterexample.invariant != expected {
                    return Err(format!(
                        "mutant {mutant:?} was killed by {:?}, not {expected:?}:\n{counterexample:?}",
                        counterexample.invariant
                    ));
                }
                found.push(*counterexample);
            }
        }
    }
    Ok(found)
}
