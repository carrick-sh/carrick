//! Known answers for the checker itself (#3181's pre-reviews). Each seeded
//! broken protocol here is one an earlier checker passed.
//!
//! - The first review's set, written against the first API, fails on
//!   `df3815c4d` (run in commit `45e8b4689`).
//! - Of the second review's additions, the continuation's paid rerun, the
//!   vanished publisher and the spurious wake fail on the first fix round,
//!   `eb4cacbdf` (run with its API). The other three (the later drain
//!   order, the drain edge, the primed unpaid rerun) pass there: they pin
//!   the mechanism against a weaker checker than `eb4cacbdf` (a list-order
//!   drain, unchecked drain edges, a refusal of every first-step rerun),
//!   which the first checker was.

use std::vec::Vec;

use crate::explore::{Bound, Protocol, explore, replay};
use crate::ledger::{Facts, Violation as LedgerViolation, WaitLedger};
use crate::{Answer, Class, Effect, Effects, EffectsFull, InvariantId, ObjectId, OpKind, WaitId};

const W1: WaitId = WaitId::software(1);
const W2: WaitId = WaitId::software(2);

pub(super) fn killed_by<P: Protocol>(protocol: &P, bound: Bound, expected: InvariantId) -> usize {
    match explore(protocol, bound) {
        Ok(report) => panic!(
            "{} passed {} states; {expected:?} should have failed it",
            P::NAME,
            report.states
        ),
        Err(counterexample) => {
            std::println!("{counterexample:?}");
            assert_eq!(counterexample.invariant, expected, "{counterexample:?}");
            counterexample.trace.len()
        }
    }
}

#[derive(Debug)]
pub(super) enum Never {}

#[derive(Debug)]
pub(super) struct CounterOverflow;

pub(super) fn bump(revision: &mut u64) -> Result<u64, CounterOverflow> {
    let next = revision.checked_add(1).ok_or(CounterOverflow)?;
    *revision = next;
    Ok(next)
}

/// I1: a waiter observes the empty slot, a put lands (and wakes nobody,
/// since nobody is parked yet), then the waiter parks on its stale
/// observation. The first checker stamped the park with the epoch after the
/// put, so it saw nothing wrong.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct Slot {
    observed: Option<u64>,
    revision: u64,
    full: bool,
    taken: bool,
    put: bool,
    bumped: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum SlotOp {
    Observe,
    Settle,
    Put,
    /// A publication of W1 that doesn't fill the slot.
    Bump,
}

pub(super) struct StaleObservation {
    pub(super) fixed: bool,
    /// The waiter enters the model mid-operation, holding an observation
    /// of epoch 0 (a continuation).
    pub(super) start_observed: bool,
}

impl Protocol for StaleObservation {
    type State = Slot;
    type Op = SlotOp;
    type Violation = CounterOverflow;
    const NAME: &'static str = "kat-stale-observation";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> Slot {
        Slot {
            observed: self.start_observed.then_some(0),
            revision: 0,
            full: false,
            taken: false,
            put: false,
            bumped: false,
        }
    }
    fn enabled(&self, s: &Slot, out: &mut Vec<SlotOp>) {
        if !s.taken && s.observed.is_none() {
            out.push(SlotOp::Observe);
        }
        if !s.taken && s.observed.is_some() {
            out.push(SlotOp::Settle);
        }
        if !s.put {
            out.push(SlotOp::Put);
        }
        if self.fixed && !s.bumped {
            out.push(SlotOp::Bump);
        }
    }
    fn actor(&self, op: SlotOp) -> usize {
        usize::from(matches!(op, SlotOp::Put | SlotOp::Bump))
    }
    fn kind(&self, op: SlotOp) -> OpKind {
        match op {
            SlotOp::Observe | SlotOp::Settle => OpKind::Begin,
            SlotOp::Put | SlotOp::Bump => OpKind::Commit(Effects::publish(W1)),
        }
    }
    fn step(
        &self,
        s: &mut Slot,
        op: SlotOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, CounterOverflow> {
        Ok(match op {
            SlotOp::Observe => {
                if s.full {
                    s.full = false;
                    s.taken = true;
                } else {
                    s.observed = Some(ledger.epoch(W1));
                }
                Class::Done
            }
            // The bug: it parks on what it observed, without a probe. The
            // fixed waiter reruns when the epoch moved under it.
            SlotOp::Settle if s.full && self.fixed => {
                s.full = false;
                s.taken = true;
                s.observed = None;
                Class::Done
            }
            SlotOp::Settle if self.fixed && s.observed != Some(ledger.epoch(W1)) => {
                let observed = s.observed.take().unwrap_or(0);
                Class::Rerun(W1.at(observed))
            }
            SlotOp::Settle => Class::NotNow(W1.at(s.observed.unwrap_or(0))),
            SlotOp::Put => {
                s.put = true;
                s.full = true;
                ledger.publish(W1, bump(&mut s.revision)?);
                Class::Done
            }
            SlotOp::Bump => {
                s.bumped = true;
                ledger.publish(W1, bump(&mut s.revision)?);
                Class::Done
            }
        })
    }
    fn check(&self, _: &Slot) -> Result<(), CounterOverflow> {
        Ok(())
    }
    fn invariant(&self, _: &CounterOverflow) -> &'static str {
        "revision-overflow"
    }
    fn reads(&self, _: &Slot, _: SlotOp, _: ObjectId) -> bool {
        false
    }
}

#[test]
fn a_park_on_a_stale_observation_is_a_lost_wakeup() {
    // Observe (empty, epoch 0), Put (epoch 1), Settle parks.
    let broken = StaleObservation {
        fixed: false,
        start_observed: false,
    };
    let depth = killed_by(&broken, Bound::depth(4), InvariantId::I1);
    assert_eq!(depth, 3);
    // The fixed waiter, which reruns on the moved epoch, passes.
    let fixed = StaleObservation {
        fixed: true,
        start_observed: false,
    };
    explore(&fixed, Bound::depth(6)).expect("the fixed waiter");
    // And its rerun branch runs: Observe, Bump (epoch 1, slot empty),
    // Settle reruns on its observation of epoch 0.
    let trace = replay(&fixed, &[0, 2, 0], Bound::depth(6)).expect("a legal path");
    assert_eq!(trace[2].class, Class::Rerun(W1.at(0)));
}

/// I4's payment, from the inside: a continuation enters the model holding
/// an observation, a peer publishes before its first modelled step, and its
/// rerun is paid. `eb4cacbdf` owed payments only to actors that had already
/// stepped, and refused this correct rerun.
#[test]
fn a_continuations_rerun_on_a_moved_observation_is_paid() {
    let continuation = StaleObservation {
        fixed: true,
        start_observed: true,
    };
    explore(&continuation, Bound::depth(6)).expect("the continuation is correct");
    // Bump (index 2: epoch 1), then Settle reruns on its starting
    // observation.
    let trace = replay(&continuation, &[2, 0], Bound::depth(6)).expect("a legal path");
    assert_eq!(trace[1].class, Class::Rerun(W1.at(0)));
}

/// I2: two peer finishes are in flight. A release, and a divert that
/// claims the next release for its own actor. The take answers "nothing"
/// with both in flight. The first-listed order (divert, then release) never
/// frees anything, in any prefix; only "release first" shows the answer
/// refused contention. The first checker drained in list order and retried
/// once at the end; `eb4cacbdf`'s order witness would also have passed a
/// list-order drain that retried after every prefix. This one wouldn't.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct Race {
    free: u8,
    revision: u64,
    release_in_flight: bool,
    divert_in_flight: bool,
    diverted: bool,
    answered: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum RaceOp {
    Take,
    FinishDivert,
    FinishRelease,
}

pub(super) struct Race2 {
    /// The take is non-blocking: its answer is Linux's EAGAIN, legal with
    /// a release in flight.
    pub(super) nonblocking: bool,
}

impl Protocol for Race2 {
    type State = Race;
    type Op = RaceOp;
    type Violation = CounterOverflow;
    const NAME: &'static str = "kat-drain-order";

    fn nonblocking(&self, op: Self::Op) -> bool {
        matches!(op, RaceOp::Take) && self.nonblocking
    }

    fn init(&self) -> Race {
        Race {
            free: 0,
            revision: 0,
            release_in_flight: true,
            divert_in_flight: true,
            diverted: false,
            answered: false,
        }
    }
    fn enabled(&self, s: &Race, out: &mut Vec<RaceOp>) {
        if !s.answered {
            out.push(RaceOp::Take);
        }
        if s.divert_in_flight {
            out.push(RaceOp::FinishDivert);
        }
        if s.release_in_flight {
            out.push(RaceOp::FinishRelease);
        }
    }
    fn actor(&self, op: RaceOp) -> usize {
        match op {
            RaceOp::Take => 0,
            RaceOp::FinishRelease => 1,
            RaceOp::FinishDivert => 2,
        }
    }
    fn kind(&self, op: RaceOp) -> OpKind {
        match op {
            RaceOp::Take => OpKind::Begin,
            RaceOp::FinishRelease => OpKind::Finish(Effects::publish(W1)),
            RaceOp::FinishDivert => OpKind::Finish(Effects::NONE),
        }
    }
    fn step(
        &self,
        s: &mut Race,
        op: RaceOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, CounterOverflow> {
        Ok(match op {
            RaceOp::Take => {
                s.answered = true;
                if s.free > 0 {
                    s.free -= 1;
                    Class::Done
                } else if self.nonblocking {
                    Class::Answer(Answer::Declined)
                } else {
                    Class::Answer(Answer::Settled)
                }
            }
            RaceOp::FinishRelease => {
                s.release_in_flight = false;
                if !s.diverted {
                    s.free += 1;
                }
                ledger.publish(W1, bump(&mut s.revision)?);
                Class::Done
            }
            RaceOp::FinishDivert => {
                s.divert_in_flight = false;
                s.diverted = true;
                Class::Done
            }
        })
    }
    fn check(&self, _: &Race) -> Result<(), CounterOverflow> {
        Ok(())
    }
    fn invariant(&self, _: &CounterOverflow) -> &'static str {
        "revision-overflow"
    }
    fn reads(&self, _: &Race, _: RaceOp, _: ObjectId) -> bool {
        false
    }
}

#[test]
fn a_refusal_that_only_a_later_drain_order_exposes_is_found() {
    let depth = killed_by(
        &Race2 { nonblocking: false },
        Bound::depth(1),
        InvariantId::I2,
    );
    assert_eq!(depth, 1);
}

#[test]
fn a_nonblocking_answer_to_contention_is_not_a_false_refusal() {
    let report = explore(&Race2 { nonblocking: true }, Bound::depth(3));
    assert!(
        report.is_ok(),
        "EAGAIN on a non-blocking take is Linux: {report:?}",
        report = report.err()
    );
}

/// I2's drain edges are checked: a peer finish that breaks the protocol's
/// own invariant, met only inside the drain (the outer depth is one), is a
/// counterexample. The first checker ignored a failing peer step, and
/// `eb4cacbdf` had no witness for it.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Edge {
    in_flight: bool,
    broke: bool,
    answered: bool,
    closed: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum EdgeOp {
    Take,
    Finish,
    /// Actor 2 parks on W1 (the `Close` form only).
    Wait,
}

#[derive(Debug)]
struct EdgeBroke;

/// What goes wrong inside the drain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EdgeMode {
    /// The peer finish breaks the protocol's own invariant.
    Check,
    /// The retry answers Broken on a legal state (I5): `eb4cacbdf`'s retry
    /// bypassed every check and would have passed it.
    Retry,
    /// The peer finish is a two-phase close that forgets its wake (I3),
    /// met as a drain edge.
    Close,
}

struct DrainEdge {
    mode: EdgeMode,
}

impl Protocol for DrainEdge {
    type State = Edge;
    type Op = EdgeOp;
    type Violation = EdgeBroke;
    const NAME: &'static str = "kat-drain-edge";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> Edge {
        Edge {
            in_flight: true,
            broke: false,
            answered: false,
            closed: false,
        }
    }
    fn enabled(&self, s: &Edge, out: &mut Vec<EdgeOp>) {
        if !s.answered {
            out.push(EdgeOp::Take);
        }
        if s.in_flight {
            out.push(EdgeOp::Finish);
        }
        if self.mode == EdgeMode::Close && !s.closed {
            out.push(EdgeOp::Wait);
        }
    }
    fn actor(&self, op: EdgeOp) -> usize {
        match op {
            EdgeOp::Take => 0,
            EdgeOp::Finish => 1,
            EdgeOp::Wait => 2,
        }
    }
    fn kind(&self, op: EdgeOp) -> OpKind {
        match (op, self.mode) {
            (EdgeOp::Finish, EdgeMode::Close) => OpKind::Finish(Effects::close(W1)),
            (EdgeOp::Finish, _) => OpKind::Finish(Effects::NONE),
            (EdgeOp::Take | EdgeOp::Wait, _) => OpKind::Begin,
        }
    }
    fn step(&self, s: &mut Edge, op: EdgeOp, ledger: &mut WaitLedger) -> Result<Class, EdgeBroke> {
        Ok(match op {
            EdgeOp::Take if self.mode == EdgeMode::Retry && !s.in_flight => Class::Broken,
            EdgeOp::Take => {
                s.answered = true;
                Class::Answer(Answer::Settled)
            }
            EdgeOp::Finish => {
                s.in_flight = false;
                match self.mode {
                    EdgeMode::Check => s.broke = true,
                    // The bug: the close forgets `ledger.wake(W1)`.
                    EdgeMode::Close => s.closed = true,
                    EdgeMode::Retry => {}
                }
                Class::Done
            }
            EdgeOp::Wait => Class::NotNow(W1.at(ledger.epoch(W1))),
        })
    }
    fn check(&self, s: &Edge) -> Result<(), EdgeBroke> {
        if s.broke { Err(EdgeBroke) } else { Ok(()) }
    }
    fn invariant(&self, _: &EdgeBroke) -> &'static str {
        "edge"
    }
    fn reads(&self, _: &Edge, _: EdgeOp, _: ObjectId) -> bool {
        false
    }
}

#[test]
fn a_failure_inside_the_drain_is_found_through_the_drain() {
    // Each is reported through the drain first: the outer exploration
    // meets the same failure no earlier.
    for (mode, depth, expected) in [
        (EdgeMode::Check, 1, InvariantId::Protocol("edge")),
        (EdgeMode::Retry, 1, InvariantId::I5),
        (EdgeMode::Close, 2, InvariantId::I3),
    ] {
        let counterexample =
            explore(&DrainEdge { mode }, Bound::depth(depth)).expect_err("the drain fails");
        assert_eq!(
            counterexample.invariant, expected,
            "{mode:?}: {counterexample:?}"
        );
        assert!(
            counterexample.violation.contains("in the I2 drain"),
            "{mode:?}: {counterexample:?}"
        );
        assert_eq!(counterexample.trace.len(), depth, "{mode:?}");
    }
}

/// I4: a peer commits a publication on an unrelated wait, and the actor
/// reruns as though its own observation had moved. The first checker
/// counted any publication as payment.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Unpaid {
    primed: bool,
    published: bool,
    w2_rev: u64,
    reran: bool,
    done: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum UnpaidOp {
    /// The actor's first step, so its rerun is not its first (a checker
    /// that refused every first-step rerun would pass this one).
    Prime,
    PublishOther,
    Try,
}

struct UnpaidRerun;

impl Protocol for UnpaidRerun {
    type State = Unpaid;
    type Op = UnpaidOp;
    type Violation = CounterOverflow;
    const NAME: &'static str = "kat-unpaid-rerun";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> Unpaid {
        Unpaid {
            primed: false,
            published: false,
            w2_rev: 0,
            reran: false,
            done: false,
        }
    }
    fn enabled(&self, s: &Unpaid, out: &mut Vec<UnpaidOp>) {
        if !s.primed {
            out.push(UnpaidOp::Prime);
        }
        if s.primed && !s.published {
            out.push(UnpaidOp::PublishOther);
        }
        if s.published && !s.done {
            out.push(UnpaidOp::Try);
        }
    }
    fn actor(&self, op: UnpaidOp) -> usize {
        usize::from(op != UnpaidOp::PublishOther)
    }
    fn kind(&self, op: UnpaidOp) -> OpKind {
        match op {
            UnpaidOp::PublishOther => OpKind::Commit(Effects::publish(W2)),
            UnpaidOp::Prime | UnpaidOp::Try => OpKind::Begin,
        }
    }
    fn step(
        &self,
        s: &mut Unpaid,
        op: UnpaidOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, CounterOverflow> {
        Ok(match op {
            UnpaidOp::Prime => {
                s.primed = true;
                Class::Done
            }
            UnpaidOp::PublishOther => {
                s.published = true;
                ledger.publish(W2, bump(&mut s.w2_rev)?);
                Class::Done
            }
            // The bug: it claims its observation of W1 moved; nothing did.
            UnpaidOp::Try if !s.reran => {
                s.reran = true;
                Class::Rerun(W1.at(0))
            }
            UnpaidOp::Try => {
                s.done = true;
                Class::Done
            }
        })
    }
    fn check(&self, _: &Unpaid) -> Result<(), CounterOverflow> {
        Ok(())
    }
    fn invariant(&self, _: &CounterOverflow) -> &'static str {
        "revision-overflow"
    }
    fn reads(&self, _: &Unpaid, _: UnpaidOp, _: ObjectId) -> bool {
        false
    }
}

#[test]
fn a_rerun_paid_by_an_unrelated_publication_is_unpaid() {
    let depth = killed_by(&UnpaidRerun, Bound::depth(4), InvariantId::I4);
    assert_eq!(depth, 3);
}

/// I4: two actors each park on a wait only the other publishes. The first
/// checker asked only whether a publisher existed, not whether it could
/// run, so the deadlock passed.
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
pub(super) struct Pair;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum PairOp {
    WaitForOne,
    WaitForZero,
}

pub(super) struct Deadlock;

impl Protocol for Deadlock {
    type State = Pair;
    type Op = PairOp;
    type Violation = Never;
    const NAME: &'static str = "kat-stranded-publisher";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> Pair {
        Pair
    }
    fn enabled(&self, _: &Pair, out: &mut Vec<PairOp>) {
        out.push(PairOp::WaitForOne);
        out.push(PairOp::WaitForZero);
    }
    fn actor(&self, op: PairOp) -> usize {
        usize::from(op == PairOp::WaitForZero)
    }
    fn kind(&self, _: PairOp) -> OpKind {
        OpKind::Begin
    }
    fn step(&self, _: &mut Pair, op: PairOp, _: &mut WaitLedger) -> Result<Class, Never> {
        Ok(match op {
            // Actor 0 waits on W1, which actor 1 publishes; actor 1 waits on
            // W2, which actor 0 publishes.
            PairOp::WaitForOne => Class::NotNow(W1.at(0)),
            PairOp::WaitForZero => Class::NotNow(W2.at(0)),
        })
    }
    fn check(&self, _: &Pair) -> Result<(), Never> {
        Ok(())
    }
    fn invariant(&self, v: &Never) -> &'static str {
        match *v {}
    }
    fn reads(&self, _: &Pair, _: PairOp, _: ObjectId) -> bool {
        false
    }
}

#[test]
fn a_wait_whose_only_publisher_is_parked_is_stranded() {
    let depth = killed_by(&Deadlock, Bound::depth(3), InvariantId::I4);
    assert_eq!(depth, 2);
}

/// I4: a waiter's only publisher leaves without publishing. The waiter
/// parked while the publisher could run, so `eb4cacbdf`, which checked
/// liveness only at the park, passed it.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct Leaving {
    gone: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum LeavingOp {
    Wait,
    Leave,
}

pub(super) struct VanishedPublisher;

impl Protocol for VanishedPublisher {
    type State = Leaving;
    type Op = LeavingOp;
    type Violation = Never;
    const NAME: &'static str = "kat-vanished-publisher";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> Leaving {
        Leaving { gone: false }
    }
    fn enabled(&self, s: &Leaving, out: &mut Vec<LeavingOp>) {
        if !s.gone {
            out.push(LeavingOp::Wait);
            out.push(LeavingOp::Leave);
        }
    }
    fn actor(&self, op: LeavingOp) -> usize {
        usize::from(op == LeavingOp::Leave)
    }
    fn kind(&self, _: LeavingOp) -> OpKind {
        OpKind::Begin
    }
    fn step(&self, s: &mut Leaving, op: LeavingOp, _: &mut WaitLedger) -> Result<Class, Never> {
        Ok(match op {
            LeavingOp::Wait => Class::NotNow(W1.at(0)),
            // The bug: it leaves with a waiter enrolled, and never publishes.
            LeavingOp::Leave => {
                s.gone = true;
                Class::Done
            }
        })
    }
    fn check(&self, _: &Leaving) -> Result<(), Never> {
        Ok(())
    }
    fn invariant(&self, v: &Never) -> &'static str {
        match *v {}
    }
    fn reads(&self, _: &Leaving, _: LeavingOp, _: ObjectId) -> bool {
        false
    }
}

#[test]
fn a_waiter_whose_publisher_leaves_is_stranded() {
    let depth = killed_by(&VanishedPublisher, Bound::depth(3), InvariantId::I4);
    assert_eq!(depth, 2);
}

/// I4: a spurious wake. A nudger wakes the parked waiter without
/// publishing its wait (or, in the second form, from inside its own "not
/// now"), so the waiter re-probes an unmoved epoch: polling. The first
/// checker caught only a re-probe of the same `(wait, epoch)` twice in a
/// row, and `eb4cacbdf` only a "not now" that woke someone. Since the
/// round-5 pre-review, rule 4 judges the wake call itself, so the nudge is
/// caught as an undeclared effect at the first step, before anyone parks
/// (it was a separate spurious-wake check at depth 2).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Nudged {
    nudges: u8,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum NudgeOp {
    Wait,
    Nudge,
}

struct SpuriousWake {
    /// The nudge is itself a "not now" (on W2, which actor 2 publishes).
    from_not_now: bool,
}

impl Protocol for SpuriousWake {
    type State = Nudged;
    type Op = NudgeOp;
    type Violation = Never;
    const NAME: &'static str = "kat-spurious-wake";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> Nudged {
        Nudged { nudges: 0 }
    }
    fn enabled(&self, s: &Nudged, out: &mut Vec<NudgeOp>) {
        out.push(NudgeOp::Wait);
        if s.nudges < 2 {
            out.push(NudgeOp::Nudge);
        }
    }
    fn actor(&self, op: NudgeOp) -> usize {
        usize::from(op == NudgeOp::Nudge)
    }
    fn kind(&self, _: NudgeOp) -> OpKind {
        OpKind::Begin
    }
    fn step(&self, s: &mut Nudged, op: NudgeOp, ledger: &mut WaitLedger) -> Result<Class, Never> {
        Ok(match op {
            NudgeOp::Wait => Class::NotNow(W1.at(0)),
            NudgeOp::Nudge => {
                ledger.wake(W1);
                if self.from_not_now {
                    Class::NotNow(W2.at(0))
                } else {
                    s.nudges += 1;
                    Class::Done
                }
            }
        })
    }
    fn check(&self, _: &Nudged) -> Result<(), Never> {
        Ok(())
    }
    fn invariant(&self, v: &Never) -> &'static str {
        match *v {}
    }
    fn reads(&self, _: &Nudged, _: NudgeOp, _: ObjectId) -> bool {
        false
    }
}

#[test]
fn a_wake_without_a_publication_is_polling() {
    for from_not_now in [false, true] {
        let protocol = SpuriousWake { from_not_now };
        let counterexample = explore(&protocol, Bound::depth(5)).expect_err("a spurious wake");
        assert_eq!(counterexample.invariant, InvariantId::I4);
        assert!(
            counterexample
                .violation
                .contains("touched undeclared wait WaitId { key: 1"),
            "{counterexample:?}"
        );
        // The nudge's wake of W1 is undeclared, parked waiter or not.
        assert_eq!(counterexample.trace.len(), 1, "from_not_now {from_not_now}");
    }
}

/// I5: the shell corrupts object A; a step that reads only object B
/// answers Broken. The first checker allowed Broken anywhere once anything
/// was corrupted.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct Objects {
    a_corrupt: bool,
    b_reads: u8,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum ObjectsOp {
    CorruptA,
    ReadB,
    Panic,
}

const A: ObjectId = ObjectId(1);
const B: ObjectId = ObjectId(2);

pub(super) struct WrongObject {
    pub(super) panics: bool,
}

impl Protocol for WrongObject {
    type State = Objects;
    type Op = ObjectsOp;
    type Violation = Never;
    const NAME: &'static str = "kat-wrong-object";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> Objects {
        Objects {
            a_corrupt: false,
            b_reads: 0,
        }
    }
    fn enabled(&self, s: &Objects, out: &mut Vec<ObjectsOp>) {
        if !s.a_corrupt {
            out.push(ObjectsOp::CorruptA);
        }
        if s.a_corrupt && s.b_reads == 0 {
            out.push(ObjectsOp::ReadB);
        }
        if self.panics && s.b_reads == 0 {
            out.push(ObjectsOp::Panic);
        }
    }
    fn actor(&self, op: ObjectsOp) -> usize {
        usize::from(op != ObjectsOp::CorruptA)
    }
    fn kind(&self, op: ObjectsOp) -> OpKind {
        match op {
            ObjectsOp::CorruptA => OpKind::Corrupt(A),
            ObjectsOp::ReadB | ObjectsOp::Panic => OpKind::Begin,
        }
    }
    fn step(&self, s: &mut Objects, op: ObjectsOp, _: &mut WaitLedger) -> Result<Class, Never> {
        Ok(match op {
            ObjectsOp::CorruptA => {
                s.a_corrupt = true;
                Class::Done
            }
            // The bug: B is fine, but the step reports A's corruption.
            ObjectsOp::ReadB => {
                s.b_reads += 1;
                Class::Broken
            }
            ObjectsOp::Panic => panic!("a legal step panicked"),
        })
    }
    fn check(&self, _: &Objects) -> Result<(), Never> {
        Ok(())
    }
    fn invariant(&self, v: &Never) -> &'static str {
        match *v {}
    }
    fn reads(&self, _: &Objects, op: ObjectsOp, object: ObjectId) -> bool {
        // ReadB reads only B; nothing reads A.
        op == ObjectsOp::ReadB && object == B
    }
}

#[test]
fn broken_on_an_object_the_step_never_read_is_fatal_contention() {
    let depth = killed_by(
        &WrongObject { panics: false },
        Bound::depth(3),
        InvariantId::I5,
    );
    assert_eq!(depth, 2);
}

#[test]
fn a_panicking_step_is_a_named_counterexample() {
    let explored = std::panic::catch_unwind(|| {
        explore(&WrongObject { panics: true }, Bound::depth(3)).map(|report| report.states)
    });
    let Ok(Err(counterexample)) = explored else {
        panic!("a panic must come back as a counterexample, not escape or pass");
    };
    assert_eq!(counterexample.invariant, InvariantId::I5);
    assert_eq!(counterexample.trace.len(), 1);
}

/// The initial state is checked: a protocol that starts broken fails at
/// depth zero.
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
struct Born;

#[derive(Debug)]
struct BornBroken;

struct StartsBroken;

impl Protocol for StartsBroken {
    type State = Born;
    type Op = SlotOp;
    type Violation = BornBroken;
    const NAME: &'static str = "kat-starts-broken";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> Born {
        Born
    }
    fn enabled(&self, _: &Born, _: &mut Vec<SlotOp>) {}
    fn actor(&self, _: SlotOp) -> usize {
        0
    }
    fn kind(&self, _: SlotOp) -> OpKind {
        OpKind::Begin
    }
    fn step(&self, _: &mut Born, _: SlotOp, _: &mut WaitLedger) -> Result<Class, BornBroken> {
        Ok(Class::Done)
    }
    fn check(&self, _: &Born) -> Result<(), BornBroken> {
        Err(BornBroken)
    }
    fn invariant(&self, _: &BornBroken) -> &'static str {
        "born"
    }
    fn reads(&self, _: &Born, _: SlotOp, _: ObjectId) -> bool {
        false
    }
}

#[test]
fn a_protocol_that_starts_broken_fails_at_depth_zero() {
    let depth = killed_by(
        &StartsBroken,
        Bound::depth(3),
        InvariantId::Protocol("born"),
    );
    assert_eq!(depth, 0);
}

/// The P1 half: a close that is itself "not now" (its lock is held)
/// closes nothing, so the consumer parked before it is still legally
/// parked. The first ledger marked the wait closed on any close attempt
/// and failed this correct protocol on I3.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Gate {
    locked: bool,
    closed: bool,
    answered: bool,
    w1_rev: u64,
    w2_rev: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum GateOp {
    Take,
    Close,
    Unlock,
}

struct BusyClose;

impl Protocol for BusyClose {
    type State = Gate;
    type Op = GateOp;
    type Violation = CounterOverflow;
    const NAME: &'static str = "kat-busy-close";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> Gate {
        Gate {
            locked: true,
            closed: false,
            answered: false,
            w1_rev: 0,
            w2_rev: 0,
        }
    }
    fn enabled(&self, s: &Gate, out: &mut Vec<GateOp>) {
        if !s.answered {
            out.push(GateOp::Take);
        }
        if !s.closed {
            out.push(GateOp::Close);
        }
        if s.locked {
            out.push(GateOp::Unlock);
        }
    }
    fn actor(&self, op: GateOp) -> usize {
        match op {
            GateOp::Take => 0,
            GateOp::Close => 1,
            GateOp::Unlock => 2,
        }
    }
    fn kind(&self, op: GateOp) -> OpKind {
        match op {
            GateOp::Take => OpKind::Begin,
            GateOp::Close => OpKind::Commit(Effects::close(W1)),
            GateOp::Unlock => OpKind::Finish(Effects::publish(W2)),
        }
    }
    fn step(
        &self,
        s: &mut Gate,
        op: GateOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, CounterOverflow> {
        Ok(match op {
            GateOp::Take if s.closed => {
                s.answered = true;
                Class::Answer(Answer::Settled)
            }
            GateOp::Take => Class::NotNow(W1.at(ledger.epoch(W1))),
            GateOp::Close if s.locked => Class::NotNow(W2.at(ledger.epoch(W2))),
            GateOp::Close => {
                s.closed = true;
                ledger.publish(W1, bump(&mut s.w1_rev)?);
                Class::Done
            }
            GateOp::Unlock => {
                s.locked = false;
                ledger.publish(W2, bump(&mut s.w2_rev)?);
                Class::Done
            }
        })
    }
    fn check(&self, _: &Gate) -> Result<(), CounterOverflow> {
        Ok(())
    }
    fn invariant(&self, _: &CounterOverflow) -> &'static str {
        "revision-overflow"
    }
    fn reads(&self, _: &Gate, _: GateOp, _: ObjectId) -> bool {
        false
    }
}

#[test]
fn a_close_that_is_not_now_closes_nothing() {
    let report = explore(&BusyClose, Bound::depth(6)).expect("a busy close is legal");
    assert!(report.states > 1);
}

/// I4: one stale observation pays one rerun. The broken retry never
/// refreshes its observation, so it reruns forever on the same one;
/// `7c4387f47` accepted every such rerun.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Retrying {
    observed: Option<u64>,
    published: bool,
    revision: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum RetryOp {
    Observe,
    Publish,
    Retry,
}

struct RerunLoop;

impl Protocol for RerunLoop {
    type State = Retrying;
    type Op = RetryOp;
    type Violation = CounterOverflow;
    const NAME: &'static str = "kat-rerun-loop";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> Retrying {
        Retrying {
            observed: None,
            published: false,
            revision: 0,
        }
    }
    fn enabled(&self, s: &Retrying, out: &mut Vec<RetryOp>) {
        if s.observed.is_none() {
            out.push(RetryOp::Observe);
        } else {
            out.push(RetryOp::Retry);
        }
        if !s.published {
            out.push(RetryOp::Publish);
        }
    }
    fn actor(&self, op: RetryOp) -> usize {
        usize::from(op == RetryOp::Publish)
    }
    fn kind(&self, op: RetryOp) -> OpKind {
        match op {
            RetryOp::Publish => OpKind::Commit(Effects::publish(W1)),
            RetryOp::Observe | RetryOp::Retry => OpKind::Begin,
        }
    }
    fn step(
        &self,
        s: &mut Retrying,
        op: RetryOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, CounterOverflow> {
        Ok(match op {
            RetryOp::Observe => {
                s.observed = Some(ledger.epoch(W1));
                Class::Done
            }
            RetryOp::Publish => {
                s.published = true;
                ledger.publish(W1, bump(&mut s.revision)?);
                Class::Done
            }
            // The bug: it reruns, keeping the stale observation.
            RetryOp::Retry if s.observed != Some(ledger.epoch(W1)) => {
                Class::Rerun(W1.at(s.observed.unwrap_or(0)))
            }
            RetryOp::Retry => Class::Done,
        })
    }
    fn check(&self, _: &Retrying) -> Result<(), CounterOverflow> {
        Ok(())
    }
    fn invariant(&self, _: &CounterOverflow) -> &'static str {
        "revision-overflow"
    }
    fn reads(&self, _: &Retrying, _: RetryOp, _: ObjectId) -> bool {
        false
    }
}

#[test]
fn one_stale_observation_pays_one_rerun() {
    // Observe, Publish, Retry (paid), Retry (the same observation again).
    let depth = killed_by(&RerunLoop, Bound::depth(5), InvariantId::I4);
    assert_eq!(depth, 4);
}

/// The inverse: one atomic step that publishes two waits (a shutdown that
/// wakes two queues) is legal. `7c4387f47` allowed a step to wake only the
/// one wait its kind names.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Shutdown {
    shut: bool,
    w1_rev: u64,
    w2_rev: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum ShutdownOp {
    WaitOne,
    WaitTwo,
    Shut,
}

struct MultiQueue;

impl Protocol for MultiQueue {
    type State = Shutdown;
    type Op = ShutdownOp;
    type Violation = CounterOverflow;
    const NAME: &'static str = "kat-multi-queue";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> Shutdown {
        Shutdown {
            shut: false,
            w1_rev: 0,
            w2_rev: 0,
        }
    }
    fn enabled(&self, s: &Shutdown, out: &mut Vec<ShutdownOp>) {
        out.push(ShutdownOp::WaitOne);
        out.push(ShutdownOp::WaitTwo);
        if !s.shut {
            out.push(ShutdownOp::Shut);
        }
    }
    fn actor(&self, op: ShutdownOp) -> usize {
        match op {
            ShutdownOp::WaitOne => 0,
            ShutdownOp::Shut => 1,
            ShutdownOp::WaitTwo => 2,
        }
    }
    fn kind(&self, op: ShutdownOp) -> OpKind {
        match op {
            ShutdownOp::Shut => {
                OpKind::Commit(Effects::from([Effect::Publish(W1), Effect::Publish(W2)]))
            }
            ShutdownOp::WaitOne | ShutdownOp::WaitTwo => OpKind::Begin,
        }
    }
    fn step(
        &self,
        s: &mut Shutdown,
        op: ShutdownOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, CounterOverflow> {
        Ok(match op {
            ShutdownOp::WaitOne | ShutdownOp::WaitTwo if s.shut => Class::Done,
            ShutdownOp::WaitOne => Class::NotNow(W1.at(ledger.epoch(W1))),
            ShutdownOp::WaitTwo => Class::NotNow(W2.at(ledger.epoch(W2))),
            ShutdownOp::Shut => {
                s.shut = true;
                ledger.publish(W1, bump(&mut s.w1_rev)?);
                ledger.publish(W2, bump(&mut s.w2_rev)?);
                Class::Done
            }
        })
    }
    fn check(&self, _: &Shutdown) -> Result<(), CounterOverflow> {
        Ok(())
    }
    fn invariant(&self, _: &CounterOverflow) -> &'static str {
        "revision-overflow"
    }
    fn reads(&self, _: &Shutdown, _: ShutdownOp, _: ObjectId) -> bool {
        false
    }
}

#[test]
fn one_step_may_publish_two_waits() {
    explore(&MultiQueue, Bound::depth(6)).expect("an atomic two-queue publication is legal");
    // Both wait, then the shutdown wakes both.
    let (_, _, ledger) =
        crate::explore::replay_to(&MultiQueue, &[0, 0, 0], Bound::depth(6)).expect("a legal path");
    assert!(ledger.parked(0).is_some_and(|park| park.woken.is_some()));
    assert!(ledger.parked(2).is_some_and(|park| park.woken.is_some()));
}

/// I4: the waiter's publisher is not parked, but it has nothing it can
/// run: its release is enabled only after the waiter arms it, and the
/// waiter parked first. `7c4387f47` counted any unparked publisher as live.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Arming {
    armed: bool,
    released: bool,
    done: bool,
    revision: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum ArmingOp {
    Wait,
    Arm,
    Release,
}

struct DisabledPublisher {
    /// `Arm` belongs to a third runnable actor instead of the waiter, so
    /// `Wait → Arm → Release` is a legal two-phase chain (#3061 round 3).
    third_arms: bool,
}

impl Protocol for DisabledPublisher {
    type State = Arming;
    type Op = ArmingOp;
    type Violation = CounterOverflow;
    const NAME: &'static str = "kat-disabled-publisher";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> Arming {
        Arming {
            armed: false,
            released: false,
            done: false,
            revision: 0,
        }
    }
    fn enabled(&self, s: &Arming, out: &mut Vec<ArmingOp>) {
        if !s.done {
            out.push(ArmingOp::Wait);
        }
        if !s.armed {
            out.push(ArmingOp::Arm);
        }
        if s.armed && !s.released {
            out.push(ArmingOp::Release);
        }
    }
    fn actor(&self, op: ArmingOp) -> usize {
        match op {
            ArmingOp::Wait => 0,
            ArmingOp::Release => 1,
            ArmingOp::Arm => {
                if self.third_arms {
                    2
                } else {
                    0
                }
            }
        }
    }
    fn kind(&self, op: ArmingOp) -> OpKind {
        match op {
            ArmingOp::Release => OpKind::Commit(Effects::publish(W1)),
            ArmingOp::Wait | ArmingOp::Arm => OpKind::Begin,
        }
    }
    fn step(
        &self,
        s: &mut Arming,
        op: ArmingOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, CounterOverflow> {
        Ok(match op {
            ArmingOp::Wait if s.released => {
                s.done = true;
                Class::Done
            }
            // When `third_arms` is false, actor 0 waits before it arms its
            // own release, leaving nothing runnable.
            ArmingOp::Wait => Class::NotNow(W1.at(ledger.epoch(W1))),
            ArmingOp::Arm => {
                s.armed = true;
                Class::Done
            }
            ArmingOp::Release => {
                s.released = true;
                ledger.publish(W1, bump(&mut s.revision)?);
                Class::Done
            }
        })
    }
    fn check(&self, _: &Arming) -> Result<(), CounterOverflow> {
        Ok(())
    }
    fn invariant(&self, _: &CounterOverflow) -> &'static str {
        "revision-overflow"
    }
    fn reads(&self, _: &Arming, _: ArmingOp, _: ObjectId) -> bool {
        false
    }
}

#[test]
fn a_publisher_with_nothing_enabled_is_not_live() {
    let depth = killed_by(
        &DisabledPublisher { third_arms: false },
        Bound::depth(4),
        InvariantId::I4,
    );
    assert_eq!(depth, 1);
}

#[test]
fn a_two_phase_release_armed_by_a_third_actor_is_not_stranded() {
    let chain = DisabledPublisher { third_arms: true };
    explore(&chain, Bound::depth(6)).expect("Wait -> Arm -> Release on three actors is legal");
    // Wait (actor 0 parks), Arm (actor 2), Release (actor 1 wakes actor 0),
    // Wait (actor 0 completes).
    let trace = replay(&chain, &[0, 0, 0, 0], Bound::depth(6)).expect("the chain replays");
    let classes: Vec<Class> = trace.iter().map(|step| step.class).collect();
    assert_eq!(
        classes,
        [
            Class::NotNow(W1.at(0)),
            Class::Done,
            Class::Done,
            Class::Done,
        ]
    );
}

/// Round 3 P0 4b: once a step ends the world (`Class::Broken`, or a caught
/// panic on a corrupted object), the explorer never calls `enabled` on that
/// terminal state.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Terminal {
    corrupted: bool,
    terminal: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum TerminalOp {
    Corrupt,
    Touch,
}

struct TerminalEnabled {
    panics_in_step: bool,
}

impl Protocol for TerminalEnabled {
    type State = Terminal;
    type Op = TerminalOp;
    type Violation = Never;
    const NAME: &'static str = "kat-terminal-enabled";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> Terminal {
        Terminal {
            corrupted: false,
            terminal: false,
        }
    }
    fn enabled(&self, s: &Terminal, out: &mut Vec<TerminalOp>) {
        assert!(
            !s.terminal,
            "enabled must not be called on a terminal state"
        );
        if !s.corrupted {
            out.push(TerminalOp::Corrupt);
        } else {
            out.push(TerminalOp::Touch);
        }
    }
    fn actor(&self, op: TerminalOp) -> usize {
        usize::from(op == TerminalOp::Touch)
    }
    fn kind(&self, op: TerminalOp) -> OpKind {
        match op {
            TerminalOp::Corrupt => OpKind::Corrupt(A),
            TerminalOp::Touch => OpKind::Begin,
        }
    }
    fn step(&self, s: &mut Terminal, op: TerminalOp, _: &mut WaitLedger) -> Result<Class, Never> {
        Ok(match op {
            TerminalOp::Corrupt => {
                s.corrupted = true;
                Class::Done
            }
            TerminalOp::Touch => {
                s.terminal = true;
                if self.panics_in_step {
                    panic!("corrupted state tripped an assertion");
                }
                Class::Broken
            }
        })
    }
    fn check(&self, _: &Terminal) -> Result<(), Never> {
        Ok(())
    }
    fn invariant(&self, v: &Never) -> &'static str {
        match *v {}
    }
    fn reads(&self, _: &Terminal, op: TerminalOp, object: ObjectId) -> bool {
        op == TerminalOp::Touch && object == A
    }
}

#[test]
fn enabled_is_never_called_on_a_terminal_state() {
    for panics_in_step in [false, true] {
        let report = explore(&TerminalEnabled { panics_in_step }, Bound::depth(4))
            .expect("ended worlds pass without asking enabled");
        assert_eq!(report.states, 3, "panics_in_step {panics_in_step}");
    }
}

/// Round 3 P0 1: an actor claims its rerun was paid by a future epoch the
/// wait has never reached.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct FutureObs {
    claimed: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum FutureObsOp {
    PollFuture,
}

struct FutureRerun;

impl Protocol for FutureRerun {
    type State = FutureObs;
    type Op = FutureObsOp;
    type Violation = CounterOverflow;
    const NAME: &'static str = "kat-future-rerun";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> FutureObs {
        FutureObs { claimed: 1 }
    }
    fn enabled(&self, _: &FutureObs, out: &mut Vec<FutureObsOp>) {
        out.push(FutureObsOp::PollFuture);
    }
    fn actor(&self, _: FutureObsOp) -> usize {
        0
    }
    fn kind(&self, _: FutureObsOp) -> OpKind {
        OpKind::Begin
    }
    fn step(
        &self,
        s: &mut FutureObs,
        _: FutureObsOp,
        _: &mut WaitLedger,
    ) -> Result<Class, CounterOverflow> {
        let epoch = s.claimed;
        bump(&mut s.claimed)?;
        Ok(Class::Rerun(W1.at(epoch)))
    }
    fn check(&self, _: &FutureObs) -> Result<(), CounterOverflow> {
        Ok(())
    }
    fn invariant(&self, _: &CounterOverflow) -> &'static str {
        "revision-overflow"
    }
    fn reads(&self, _: &FutureObs, _: FutureObsOp, _: ObjectId) -> bool {
        false
    }
}

#[test]
fn a_rerun_on_a_future_epoch_is_unpaid() {
    let depth = killed_by(&FutureRerun, Bound::depth(3), InvariantId::I4);
    assert_eq!(depth, 1);
}

/// Round 3 P0 2: after one real publication to epoch 1, a retry publishes
/// (or wakes) inside its own `Rerun` step and reruns on alternating older
/// epochs (`0`, then `1`, ...), funding its own polling loop.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Alternating {
    seeded: bool,
    revision: u64,
    next_observed: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum AlternatingOp {
    Seed,
    SelfFund,
}

struct SelfFundingRerun {
    wake_only: bool,
}

impl Protocol for SelfFundingRerun {
    type State = Alternating;
    type Op = AlternatingOp;
    type Violation = CounterOverflow;
    const NAME: &'static str = "kat-self-funding-rerun";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> Alternating {
        Alternating {
            seeded: false,
            revision: 0,
            next_observed: 0,
        }
    }
    fn enabled(&self, s: &Alternating, out: &mut Vec<AlternatingOp>) {
        if !s.seeded {
            out.push(AlternatingOp::Seed);
        } else {
            out.push(AlternatingOp::SelfFund);
        }
    }
    fn actor(&self, op: AlternatingOp) -> usize {
        usize::from(op == AlternatingOp::Seed)
    }
    fn kind(&self, op: AlternatingOp) -> OpKind {
        match op {
            AlternatingOp::Seed => OpKind::Commit(Effects::publish(W1)),
            AlternatingOp::SelfFund => OpKind::Begin,
        }
    }
    fn step(
        &self,
        s: &mut Alternating,
        op: AlternatingOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, CounterOverflow> {
        Ok(match op {
            AlternatingOp::Seed => {
                s.seeded = true;
                ledger.publish(W1, bump(&mut s.revision)?);
                Class::Done
            }
            AlternatingOp::SelfFund => {
                let observed = s.next_observed;
                bump(&mut s.next_observed)?;
                if self.wake_only {
                    ledger.wake(W1);
                } else {
                    ledger.publish(W1, bump(&mut s.revision)?);
                }
                Class::Rerun(W1.at(observed))
            }
        })
    }
    fn check(&self, _: &Alternating) -> Result<(), CounterOverflow> {
        Ok(())
    }
    fn invariant(&self, _: &CounterOverflow) -> &'static str {
        "revision-overflow"
    }
    fn reads(&self, _: &Alternating, _: AlternatingOp, _: ObjectId) -> bool {
        false
    }
}

#[test]
fn a_rerun_step_that_publishes_cannot_fund_itself() {
    for wake_only in [false, true] {
        let counterexample = explore(&SelfFundingRerun { wake_only }, Bound::depth(5))
            .expect_err("a self-funding rerun must fail");
        assert_eq!(counterexample.invariant, InvariantId::I4);
        assert!(
            counterexample.violation.contains("self-funding"),
            "wake_only {wake_only}: {counterexample:?}"
        );
        assert_eq!(counterexample.trace.len(), 2, "wake_only {wake_only}");
    }
}

/// Round 3 P0 5: the production revision crosses the boundary into
/// `advance_to`, so a reused, decreasing, or wrapped production revision is
/// refused with `Violation::RevisionReused`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct RevStep {
    index: usize,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum RevOp {
    Publish,
}

struct ReusedRevision {
    revisions: [u64; 2],
}

impl Protocol for ReusedRevision {
    type State = RevStep;
    type Op = RevOp;
    type Violation = Never;
    const NAME: &'static str = "kat-reused-revision";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> RevStep {
        RevStep { index: 0 }
    }
    fn enabled(&self, s: &RevStep, out: &mut Vec<RevOp>) {
        if s.index < self.revisions.len() {
            out.push(RevOp::Publish);
        }
    }
    fn actor(&self, _: RevOp) -> usize {
        0
    }
    fn kind(&self, _: RevOp) -> OpKind {
        OpKind::Commit(Effects::publish(W1))
    }
    fn step(&self, s: &mut RevStep, _: RevOp, ledger: &mut WaitLedger) -> Result<Class, Never> {
        let rev = self.revisions[s.index];
        s.index += 1;
        ledger.publish(W1, rev);
        Ok(Class::Done)
    }
    fn check(&self, _: &RevStep) -> Result<(), Never> {
        Ok(())
    }
    fn invariant(&self, v: &Never) -> &'static str {
        match *v {}
    }
    fn reads(&self, _: &RevStep, _: RevOp, _: ObjectId) -> bool {
        false
    }
}

#[test]
fn a_reused_or_decreasing_production_revision_is_refused() {
    for (revisions, expected_depth) in [
        ([0, 1], 1),                               // reusing the initial epoch 0
        ([1, 1], 2),                               // reusing the same revision
        ([2, 1], 2),                               // decreasing revision
        ([u64::MAX, u64::MAX.wrapping_add(1)], 2), // wrapping u64::MAX -> 0
    ] {
        let counterexample = explore(&ReusedRevision { revisions }, Bound::depth(4))
            .expect_err("a non-monotonic revision must fail");
        assert_eq!(
            counterexample.invariant,
            InvariantId::I1,
            "revisions {revisions:?}: {counterexample:?}"
        );
        assert!(
            counterexample.violation.contains("RevisionReused"),
            "revisions {revisions:?}: {counterexample:?}"
        );
        assert_eq!(
            counterexample.trace.len(),
            expected_depth,
            "revisions {revisions:?}"
        );
    }

    // And directly on WaitLedger: the sticky typed Violation cannot be
    // overwritten by a subsequent valid advance_to, and check_wakes reports it.
    let mut ledger = WaitLedger::default();
    ledger.advance_to(W1, 2);
    ledger.advance_to(W1, 2);
    ledger.advance_to(W1, 3);
    assert_eq!(ledger.epoch(W1), 2);
    assert_eq!(
        ledger.violation(),
        Some(LedgerViolation::RevisionReused {
            wait: W1,
            last: 2,
            revision: 2,
        })
    );
    let (inv, why) = ledger
        .check_wakes()
        .expect_err("check_wakes surfaces RevisionReused");
    assert_eq!(inv, InvariantId::I1);
    assert!(why.contains("RevisionReused"), "{why}");

    // Sticky across `account` too: the step that made it fails, and a
    // standalone `check_wakes` on the same ledger afterwards still does.
    let mut ledger = WaitLedger::default();
    let kind = OpKind::Commit(Effects::publish(W1));
    let before = ledger.clone();
    ledger.begin_step(0, kind);
    ledger.advance_to(W1, 0);
    let (inv, _) = ledger
        .account(
            Facts {
                actor: 0,
                kind,
                class: Class::Done,
                state_unchanged: false,
                reads_corruption: false,
                panic: None,
            },
            &before,
        )
        .expect_err("the step that reused the revision fails");
    assert_eq!(inv, InvariantId::I1);
    let (inv, why) = ledger
        .check_wakes()
        .expect_err("the violation outlives account");
    assert_eq!(inv, InvariantId::I1);
    assert!(why.contains("RevisionReused"), "{why}");
}

/// Round 3 P0 3: `Shut` publishes `W1` and mishandles secondary wait `W2`:
/// - `UndeclaredAdvance`: declares only `Publish(W1)`, advances `W2` in the
///   ledger without declaring or waking it -> caught at `Shut` as an
///   undeclared effect (I4);
/// - `DeclaredButOmitted`: declares `[Publish(W1), Publish(W2)]`, omits
///   `W2`'s ledger advance -> caught at `Shut` by I1;
/// - `QuiescentLostWakeup`: declares only `Publish(W1)` and advances `W2`
///   only in protocol state (no ledger call for `W2`), while actor 2 holds
///   an earlier observation of `W2` and parks without re-probing -> caught
///   at quiescence as a lost wakeup or deadlock (I4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SilentMode {
    UndeclaredAdvance,
    DeclaredButOmitted,
    QuiescentLostWakeup,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct SilentShutState {
    shut: bool,
    one_done: bool,
    two_observed: Option<u64>,
    two_done: bool,
    w1_rev: u64,
    w2_rev: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum SilentShutOp {
    WaitOne,
    ObserveTwo,
    SettleTwo,
    Shut,
}

struct SilentSecondaryShut {
    mode: SilentMode,
}

impl Protocol for SilentSecondaryShut {
    type State = SilentShutState;
    type Op = SilentShutOp;
    type Violation = CounterOverflow;
    const NAME: &'static str = "kat-silent-secondary-shut";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> SilentShutState {
        SilentShutState {
            shut: false,
            one_done: false,
            two_observed: None,
            two_done: false,
            w1_rev: 0,
            w2_rev: 0,
        }
    }
    fn enabled(&self, s: &SilentShutState, out: &mut Vec<SilentShutOp>) {
        if !s.shut {
            out.push(SilentShutOp::Shut);
        }
        if !s.one_done {
            out.push(SilentShutOp::WaitOne);
        }
        if !s.two_done && s.two_observed.is_none() {
            out.push(SilentShutOp::ObserveTwo);
        }
        if !s.two_done && s.two_observed.is_some() {
            out.push(SilentShutOp::SettleTwo);
        }
    }
    fn actor(&self, op: SilentShutOp) -> usize {
        match op {
            SilentShutOp::WaitOne => 0,
            SilentShutOp::Shut => 1,
            SilentShutOp::ObserveTwo | SilentShutOp::SettleTwo => 2,
        }
    }
    fn kind(&self, op: SilentShutOp) -> OpKind {
        match (op, self.mode) {
            (SilentShutOp::Shut, SilentMode::DeclaredButOmitted) => {
                OpKind::Commit(Effects::from([Effect::Publish(W1), Effect::Publish(W2)]))
            }
            (SilentShutOp::Shut, _) => OpKind::Commit(Effects::publish(W1)),
            _ => OpKind::Begin,
        }
    }
    fn step(
        &self,
        s: &mut SilentShutState,
        op: SilentShutOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, CounterOverflow> {
        Ok(match op {
            SilentShutOp::WaitOne if s.shut => {
                s.one_done = true;
                Class::Done
            }
            SilentShutOp::WaitOne => Class::NotNow(W1.at(ledger.epoch(W1))),
            SilentShutOp::ObserveTwo => {
                if s.shut {
                    s.two_done = true;
                } else {
                    s.two_observed = Some(ledger.epoch(W2));
                }
                Class::Done
            }
            // Broken waiter: parks on its pre-Shut observation without
            // rechecking `s.shut`.
            SilentShutOp::SettleTwo => Class::NotNow(W2.at(s.two_observed.unwrap_or(0))),
            SilentShutOp::Shut => {
                s.shut = true;
                ledger.publish(W1, bump(&mut s.w1_rev)?);
                match self.mode {
                    SilentMode::UndeclaredAdvance => {
                        ledger.advance_to(W2, bump(&mut s.w2_rev)?);
                    }
                    // The production revision of W2 moves, and the step
                    // never reports it to the ledger.
                    SilentMode::QuiescentLostWakeup => {
                        bump(&mut s.w2_rev)?;
                    }
                    SilentMode::DeclaredButOmitted => {}
                }
                Class::Done
            }
        })
    }
    fn check(&self, _: &SilentShutState) -> Result<(), CounterOverflow> {
        Ok(())
    }
    fn invariant(&self, _: &CounterOverflow) -> &'static str {
        "revision-overflow"
    }
    fn reads(&self, _: &SilentShutState, _: SilentShutOp, _: ObjectId) -> bool {
        false
    }
}

#[test]
fn shut_publishing_w1_and_silently_advancing_w2_fails() {
    let undeclared = explore(
        &SilentSecondaryShut {
            mode: SilentMode::UndeclaredAdvance,
        },
        Bound::depth(5),
    )
    .expect_err("undeclared W2 advance must fail at Shut");
    assert_eq!(undeclared.invariant, InvariantId::I4);
    assert!(
        undeclared.violation.contains("undeclared effect"),
        "{undeclared:?}"
    );
    assert_eq!(undeclared.trace.len(), 1);

    let omitted = explore(
        &SilentSecondaryShut {
            mode: SilentMode::DeclaredButOmitted,
        },
        Bound::depth(5),
    )
    .expect_err("omitted declared W2 publication must fail at Shut");
    assert_eq!(omitted.invariant, InvariantId::I1);
    assert_eq!(omitted.trace.len(), 1);

    let quiescent = explore(
        &SilentSecondaryShut {
            mode: SilentMode::QuiescentLostWakeup,
        },
        Bound::depth(5),
    )
    .expect_err("silent secondary state advance must fail at quiescence");
    assert_eq!(quiescent.invariant, InvariantId::I4);
    assert!(
        quiescent.violation.contains("lost wakeup or deadlock"),
        "{quiescent:?}"
    );
    // The waiter observed W2 before the shut, the shut moved W2's
    // production revision unreported, the waiter parked on its old
    // observation, and the last runnable actor finished.
    let ops: Vec<SilentShutOp> = quiescent.trace.iter().map(|step| step.op).collect();
    assert_eq!(ops.len(), 4, "{quiescent:?}");
    let at = |op| ops.iter().position(|&o| o == op).expect("op in trace");
    assert!(
        at(SilentShutOp::ObserveTwo) < at(SilentShutOp::Shut)
            && at(SilentShutOp::Shut) < at(SilentShutOp::SettleTwo),
        "{quiescent:?}"
    );
}

/// Item 4: an atomic step declares `[Close(W1), Close(W2)]`, so I3 applies
/// to the second wait as well as the first — both when an actor parks on
/// `W2` after the close, and when `W2`'s wake is omitted during the close.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct DualCloseState {
    closed: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum DualCloseOp {
    CloseBoth,
    ParkSecond,
}

struct DualClose {
    omit_second_wake: bool,
}

impl Protocol for DualClose {
    type State = DualCloseState;
    type Op = DualCloseOp;
    type Violation = Never;
    const NAME: &'static str = "kat-dual-close";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> DualCloseState {
        DualCloseState { closed: false }
    }
    fn enabled(&self, s: &DualCloseState, out: &mut Vec<DualCloseOp>) {
        if !s.closed {
            out.push(DualCloseOp::CloseBoth);
        }
        if !self.omit_second_wake || !s.closed {
            out.push(DualCloseOp::ParkSecond);
        }
    }
    fn actor(&self, op: DualCloseOp) -> usize {
        usize::from(op == DualCloseOp::ParkSecond)
    }
    fn kind(&self, op: DualCloseOp) -> OpKind {
        match op {
            DualCloseOp::CloseBoth => {
                OpKind::Commit(Effects::from([Effect::Close(W1), Effect::Close(W2)]))
            }
            DualCloseOp::ParkSecond => OpKind::Begin,
        }
    }
    fn step(
        &self,
        s: &mut DualCloseState,
        op: DualCloseOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, Never> {
        Ok(match op {
            DualCloseOp::CloseBoth => {
                s.closed = true;
                ledger.wake(W1);
                if !self.omit_second_wake {
                    ledger.wake(W2);
                }
                Class::Done
            }
            DualCloseOp::ParkSecond => Class::NotNow(W2.at(ledger.epoch(W2))),
        })
    }
    fn check(&self, _: &DualCloseState) -> Result<(), Never> {
        Ok(())
    }
    fn invariant(&self, v: &Never) -> &'static str {
        match *v {}
    }
    fn reads(&self, _: &DualCloseState, _: DualCloseOp, _: ObjectId) -> bool {
        false
    }
}

#[test]
fn an_atomic_close_of_two_waits_forbids_parking_on_the_second() {
    // CloseBoth runs first, then ParkSecond tries to park on closed W2 -> I3.
    let post_close = explore(
        &DualClose {
            omit_second_wake: false,
        },
        Bound::depth(4),
    )
    .expect_err("parking on the second closed wait must fail I3");
    assert_eq!(post_close.invariant, InvariantId::I3);
    assert!(
        post_close.violation.contains("after its close"),
        "{post_close:?}"
    );
    assert_eq!(post_close.trace.len(), 2);

    // ParkSecond parks on W2 first, then CloseBoth forgets to wake W2 -> I3.
    let un_woken = explore(
        &DualClose {
            omit_second_wake: true,
        },
        Bound::depth(4),
    )
    .expect_err("closing W2 while leaving its waiter parked must fail I3");
    assert_eq!(un_woken.invariant, InvariantId::I3);
    assert!(
        un_woken.violation.contains("left actor 1 parked"),
        "{un_woken:?}"
    );
    assert_eq!(un_woken.trace.len(), 2);
}

/// Consumer constraint (S1 loom adapter): `Finish` advances `W1`, a bare
/// `ledger.wake(W1)` runs between steps (split from the publication by a
/// scheduling point), `check_wakes` certifies I1 without an op list, and a
/// subsequent accounted step is not blamed for the between-step wake.
#[test]
fn a_bare_wake_between_steps_is_legal_and_satisfies_check_wakes() {
    let mut ledger = WaitLedger::default();

    // Actor 0 parks on W1 at epoch 0.
    let before = ledger.clone();
    ledger.begin_step(0, OpKind::Begin);
    ledger
        .account(
            Facts {
                actor: 0,
                kind: OpKind::Begin,
                class: Class::NotNow(W1.at(0)),
                state_unchanged: true,
                reads_corruption: false,
                panic: None,
            },
            &before,
        )
        .expect("initial park is legal");
    ledger.check_wakes().expect("parked at current epoch");

    // Actor 1 publishes W1 (epoch -> 1) without sending the vector yet.
    let before = ledger.clone();
    let publish_kind = OpKind::Finish(Effects::publish(W1));
    ledger.begin_step(1, publish_kind);
    ledger.advance_to(W1, 1);
    ledger
        .account(
            Facts {
                actor: 1,
                kind: publish_kind,
                class: Class::Done,
                state_unchanged: false,
                reads_corruption: false,
                panic: None,
            },
            &before,
        )
        .expect("declared Publish advanced W1");
    let (inv, _) = ledger
        .check_wakes()
        .expect_err("before the vector is sent, actor 0 is unwoken past epoch 0");
    assert_eq!(inv, InvariantId::I1);

    // Between steps: the vector arrives as a bare wake.
    ledger.wake(W1);
    assert!(ledger.is_runnable(0));
    ledger
        .check_wakes()
        .expect("the bare wake satisfies I1 without enabled");

    // Next accounted step: Rule 4 judges only what happens inside this step.
    let before = ledger.clone();
    ledger.begin_step(0, OpKind::Begin);
    ledger
        .account(
            Facts {
                actor: 0,
                kind: OpKind::Begin,
                class: Class::Done,
                state_unchanged: false,
                reads_corruption: false,
                panic: None,
            },
            &before,
        )
        .expect("the earlier bare wake is not an undeclared effect of this step");
    ledger.check_wakes().expect("actor 0 unparked cleanly");
}

#[test]
fn effects_holds_four_entries_and_refuses_a_fifth() {
    let w3 = WaitId::software(3);
    let w4 = WaitId::software(4);
    let w5 = WaitId::software(5);
    let full = Effects::from([
        Effect::Publish(W1),
        Effect::Publish(W2),
        Effect::Close(w3),
        Effect::Close(w4),
    ]);
    assert_eq!(full.len(), 4);
    assert!(full.touches(w4) && full.closes(w4) && !full.closes(W1));
    assert_eq!(full.try_push(Effect::Publish(w5)), Err(EffectsFull));
}

/// Pre-review of `f753953f0`, P0 1: a step that ends the world is not a
/// licence to publish. `Touch` reads the corrupted object (so `Broken`, or
/// a panic, is the right answer under I5), but it publishes W2 first.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct FatalPublishState {
    corrupted: bool,
    revision: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum FatalPublishOp {
    Corrupt,
    Touch,
}

struct FatalPublish {
    panics: bool,
    /// The fixed protocol: the fatal step touches no wait.
    fixed: bool,
}

impl Protocol for FatalPublish {
    type State = FatalPublishState;
    type Op = FatalPublishOp;
    type Violation = CounterOverflow;
    const NAME: &'static str = "kat-fatal-publish";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> FatalPublishState {
        FatalPublishState {
            corrupted: false,
            revision: 0,
        }
    }
    fn enabled(&self, s: &FatalPublishState, out: &mut Vec<FatalPublishOp>) {
        out.push(if s.corrupted {
            FatalPublishOp::Touch
        } else {
            FatalPublishOp::Corrupt
        });
    }
    fn actor(&self, op: FatalPublishOp) -> usize {
        usize::from(op == FatalPublishOp::Touch)
    }
    fn kind(&self, op: FatalPublishOp) -> OpKind {
        match op {
            FatalPublishOp::Corrupt => OpKind::Corrupt(A),
            FatalPublishOp::Touch => OpKind::Begin,
        }
    }
    fn step(
        &self,
        s: &mut FatalPublishState,
        op: FatalPublishOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, CounterOverflow> {
        Ok(match op {
            FatalPublishOp::Corrupt => {
                s.corrupted = true;
                Class::Done
            }
            FatalPublishOp::Touch => {
                if !self.fixed {
                    ledger.publish(W2, bump(&mut s.revision)?);
                }
                if self.panics {
                    panic!("corrupted object");
                }
                Class::Broken
            }
        })
    }
    fn check(&self, _: &FatalPublishState) -> Result<(), CounterOverflow> {
        Ok(())
    }
    fn invariant(&self, _: &CounterOverflow) -> &'static str {
        "revision-overflow"
    }
    fn reads(&self, _: &FatalPublishState, op: FatalPublishOp, object: ObjectId) -> bool {
        op == FatalPublishOp::Touch && object == A
    }
}

#[test]
fn a_fatal_step_that_publishes_is_an_undeclared_effect() {
    for panics in [false, true] {
        let counterexample = explore(
            &FatalPublish {
                panics,
                fixed: false,
            },
            Bound::depth(3),
        )
        .expect_err("a Broken step that publishes must fail");
        assert_eq!(counterexample.invariant, InvariantId::I4, "panics {panics}");
        assert!(
            counterexample
                .violation
                .contains("undeclared effect on a fatal step"),
            "panics {panics}: {counterexample:?}"
        );
        assert_eq!(counterexample.trace.len(), 2, "panics {panics}");
        explore(
            &FatalPublish {
                panics,
                fixed: true,
            },
            Bound::depth(3),
        )
        .expect("a fatal step that touches nothing is legal");
    }
}

/// Pre-review of `f753953f0`, P0 2: rule 4 judges a wake call by its wait,
/// not by whether anyone happened to be parked there. A committed
/// `Publish(W1)` also wakes W2's empty queue (and, in the other modes, an
/// `Answer` or a "not now" does).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EmptyWakeMode {
    Done,
    Answer,
    NotNow,
    /// The fixed protocol: only the declared wait is woken.
    Fixed,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct EmptyWakeState {
    done: bool,
    revision: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum EmptyWakeOp {
    Go,
}

struct EmptyQueueWake {
    mode: EmptyWakeMode,
}

impl Protocol for EmptyQueueWake {
    type State = EmptyWakeState;
    type Op = EmptyWakeOp;
    type Violation = CounterOverflow;
    const NAME: &'static str = "kat-empty-queue-wake";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> EmptyWakeState {
        EmptyWakeState {
            done: false,
            revision: 0,
        }
    }
    fn enabled(&self, s: &EmptyWakeState, out: &mut Vec<EmptyWakeOp>) {
        if !s.done {
            out.push(EmptyWakeOp::Go);
        }
    }
    fn actor(&self, _: EmptyWakeOp) -> usize {
        0
    }
    fn kind(&self, _: EmptyWakeOp) -> OpKind {
        OpKind::Commit(Effects::publish(W1))
    }
    fn step(
        &self,
        s: &mut EmptyWakeState,
        _: EmptyWakeOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, CounterOverflow> {
        Ok(match self.mode {
            EmptyWakeMode::Done | EmptyWakeMode::Fixed => {
                s.done = true;
                ledger.publish(W1, bump(&mut s.revision)?);
                if self.mode == EmptyWakeMode::Done {
                    ledger.wake(W2);
                }
                Class::Done
            }
            EmptyWakeMode::Answer => {
                s.done = true;
                ledger.wake(W2);
                Class::Answer(Answer::Declined)
            }
            EmptyWakeMode::NotNow => {
                ledger.wake(W2);
                Class::NotNow(W1.at(ledger.epoch(W1)))
            }
        })
    }
    fn check(&self, _: &EmptyWakeState) -> Result<(), CounterOverflow> {
        Ok(())
    }
    fn invariant(&self, _: &CounterOverflow) -> &'static str {
        "revision-overflow"
    }
    fn reads(&self, _: &EmptyWakeState, _: EmptyWakeOp, _: ObjectId) -> bool {
        false
    }
}

#[test]
fn a_wake_of_an_undeclared_empty_queue_is_an_undeclared_effect() {
    for mode in [
        EmptyWakeMode::Done,
        EmptyWakeMode::Answer,
        EmptyWakeMode::NotNow,
    ] {
        let counterexample = explore(&EmptyQueueWake { mode }, Bound::depth(3))
            .expect_err("an undeclared empty-queue wake must fail");
        assert_eq!(counterexample.invariant, InvariantId::I4, "{mode:?}");
        assert!(
            counterexample.violation.contains("touched undeclared wait")
                && counterexample.violation.contains("WaitId { key: 2"),
            "{mode:?}: {counterexample:?}"
        );
        assert_eq!(counterexample.trace.len(), 1, "{mode:?}");
    }
    explore(
        &EmptyQueueWake {
            mode: EmptyWakeMode::Fixed,
        },
        Bound::depth(3),
    )
    .expect("a declared publication alone is legal");
}

/// A split send, in the order S1's halt witnesses run it: actor 1 publishes
/// `W1` (epoch 0 -> 1) with its vector send split off, actor 0 then parks on
/// its older observation (epoch 0), and the send arrives as a bare wake. The
/// waiter is owed that wake, so the park is legal; `check_wakes` judges I1
/// once the wake is (or is not) delivered. `9332af953` refused the park
/// itself ("already at 1, and nothing will wake it"), which rejected the
/// correct protocol (#3181 Fable audit P0-2).
fn park_on_an_older_observation_after_a_split_publication(deliver: bool) -> WaitLedger {
    let mut ledger = WaitLedger::default();
    // Actor 1 publishes W1 without sending the vector yet.
    let before = ledger.clone();
    let publish_kind = OpKind::Finish(Effects::publish(W1));
    ledger.begin_step(1, publish_kind);
    ledger.advance_to(W1, 1);
    ledger
        .account(
            Facts {
                actor: 1,
                kind: publish_kind,
                class: Class::Done,
                state_unchanged: false,
                reads_corruption: false,
                panic: None,
            },
            &before,
        )
        .expect("declared Publish advanced W1");
    // Actor 0 observed epoch 0 before the publication, and parks on it.
    let before = ledger.clone();
    ledger.begin_step(0, OpKind::Begin);
    ledger
        .account(
            Facts {
                actor: 0,
                kind: OpKind::Begin,
                class: Class::NotNow(W1.at(0)),
                state_unchanged: true,
                reads_corruption: false,
                panic: None,
            },
            &before,
        )
        .expect("a park on an older observation is legal: the send is owed");
    assert_eq!(ledger.parked(0).map(|park| park.epoch), Some(0));
    if deliver {
        // Between steps: the split send arrives.
        ledger.wake(W1);
    }
    ledger
}

#[test]
fn a_park_on_an_older_observation_is_woken_by_the_split_send() {
    let ledger = park_on_an_older_observation_after_a_split_publication(true);
    assert!(ledger.is_runnable(0));
    ledger
        .check_wakes()
        .expect("the split send woke the waiter parked on its older observation");
}

#[test]
fn a_park_on_an_older_observation_with_no_send_is_a_lost_wakeup() {
    let ledger = park_on_an_older_observation_after_a_split_publication(false);
    let (inv, why) = ledger
        .check_wakes()
        .expect_err("no send: the waiter on the older observation is lost");
    assert_eq!(inv, InvariantId::I1, "{why}");
    assert!(!ledger.is_runnable(0));
}
