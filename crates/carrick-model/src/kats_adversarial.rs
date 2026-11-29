//! Red-first known answers for H0 (#3061, #3181).

use std::vec::Vec;

use crate::explore::{Bound, Coverage, Protocol, explore, replay, replay_to};
use crate::kats::{
    CounterOverflow, Deadlock, Never, PairOp, Race2, RaceOp, SlotOp, StaleObservation,
    VanishedPublisher, WrongObject, bump, killed_by,
};
use crate::ledger::{Facts, WaitLedger};
use crate::toy::{AdversarialMutant, Mutant, Op as ToyOp, Toy};
use crate::{Answer, Class, Effects, InvariantId, ObjectId, OpKind, WaitId, mutant};

use InvariantId::{I1, I2, I3, I4, I5};

const W: WaitId = WaitId::software(1);
const W2: WaitId = WaitId::software(2);
const V: WaitId = WaitId::hardware(1);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum SpectatorOp<O> {
    Model(O),
    Stat,
}

struct WithSpectator<P>(P);

impl<P: Protocol> Protocol for WithSpectator<P> {
    type State = P::State;
    type Op = SpectatorOp<P::Op>;
    type Violation = P::Violation;
    const NAME: &'static str = P::NAME;

    fn nonblocking(&self, op: Self::Op) -> bool {
        matches!(op, SpectatorOp::Model(op) if self.0.nonblocking(op))
    }

    fn init(&self) -> Self::State {
        self.0.init()
    }
    fn enabled(&self, s: &Self::State, out: &mut Vec<Self::Op>) {
        let mut ops = Vec::new();
        self.0.enabled(s, &mut ops);
        out.extend(ops.into_iter().map(SpectatorOp::Model));
        out.push(SpectatorOp::Stat);
    }
    fn actor(&self, op: Self::Op) -> usize {
        match op {
            SpectatorOp::Model(op) => self.0.actor(op),
            SpectatorOp::Stat => 9,
        }
    }
    fn kind(&self, op: Self::Op) -> OpKind {
        match op {
            SpectatorOp::Model(op) => self.0.kind(op),
            SpectatorOp::Stat => OpKind::Begin,
        }
    }
    fn step(
        &self,
        s: &mut Self::State,
        op: Self::Op,
        ledger: &mut WaitLedger,
    ) -> Result<Class, Self::Violation> {
        match op {
            SpectatorOp::Model(op) => self.0.step(s, op, ledger),
            SpectatorOp::Stat => Ok(Class::Done),
        }
    }
    fn check(&self, s: &Self::State) -> Result<(), Self::Violation> {
        self.0.check(s)
    }
    fn invariant(&self, violation: &Self::Violation) -> &'static str {
        self.0.invariant(violation)
    }
    fn reads(&self, s: &Self::State, op: Self::Op, object: ObjectId) -> bool {
        matches!(op, SpectatorOp::Model(op) if self.0.reads(s, op, object))
    }
}

fn rejects_schedule<P: Protocol>(p: &P, path: &[usize], ops: &[P::Op], expected: InvariantId) {
    let failure = replay(p, path, Bound::depth(path.len())).expect_err("schedule must be refused");
    assert_eq!(failure.invariant, expected, "{failure:?}");
    assert_eq!(failure.trace.len(), ops.len(), "{failure:?}");
    assert!(
        failure
            .trace
            .iter()
            .map(|step| step.op)
            .eq(ops.iter().copied())
    );
}

/// KAT 1. Expect I1 at step 3.
#[test]
fn a_park_on_a_stale_observation_is_a_lost_wakeup_while_a_spectator_runs() {
    let p = WithSpectator(StaleObservation {
        fixed: false,
        start_observed: false,
    });
    assert_eq!(killed_by(&p, Bound::depth(5), I1), 3);
    rejects_schedule(
        &p,
        &[0, 1, 0],
        &[SlotOp::Observe, SlotOp::Put, SlotOp::Settle].map(SpectatorOp::Model),
        I1,
    );
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum GateOp {
    Wait(usize),
    Open,
}

#[derive(Clone, Copy)]
enum Gate {
    NoWake,
    WrongWait,
    OneOfTwo,
    ReparkAfterClose,
    CloseOneOfTwo,
}

#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
struct GateState {
    revision: u64,
    taken: bool,
}

impl Protocol for Gate {
    type State = GateState;
    type Op = GateOp;
    type Violation = CounterOverflow;
    const NAME: &'static str = "adversarial-gate";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> GateState {
        GateState::default()
    }
    fn enabled(&self, s: &GateState, out: &mut Vec<GateOp>) {
        if !s.taken {
            out.push(GateOp::Wait(0));
        }
        if matches!(self, Self::OneOfTwo | Self::CloseOneOfTwo) {
            out.push(GateOp::Wait(2));
        }
        if s.revision == 0 {
            out.push(GateOp::Open);
        }
    }
    fn actor(&self, op: GateOp) -> usize {
        match op {
            GateOp::Wait(actor) => actor,
            GateOp::Open => 1,
        }
    }
    fn kind(&self, op: GateOp) -> OpKind {
        match op {
            GateOp::Wait(_) => OpKind::Begin,
            GateOp::Open => OpKind::Commit(match self {
                Self::ReparkAfterClose | Self::CloseOneOfTwo => Effects::close(W),
                Self::WrongWait => Effects::publish(W2),
                Self::NoWake | Self::OneOfTwo => Effects::publish(W),
            }),
        }
    }
    fn step(
        &self,
        s: &mut GateState,
        op: GateOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, CounterOverflow> {
        Ok(match op {
            GateOp::Wait(_) if s.revision != 0 && matches!(self, Self::CloseOneOfTwo) => {
                Class::Answer(Answer::Settled)
            }
            GateOp::Wait(_) if s.revision != 0 && !matches!(self, Self::ReparkAfterClose) => {
                Class::Done
            }
            GateOp::Wait(actor) => {
                let wait = if actor == 0 { W } else { W2 };
                Class::NotNow(wait.at(ledger.epoch(wait)))
            }
            GateOp::Open => {
                let next = bump(&mut s.revision)?;
                match self {
                    Self::NoWake => ledger.advance_to(W, next),
                    Self::WrongWait => ledger.publish(W2, next),
                    Self::OneOfTwo => ledger.publish(W, next),
                    Self::ReparkAfterClose | Self::CloseOneOfTwo => ledger.wake(W),
                }
                Class::Done
            }
        })
    }
    fn check(&self, _: &GateState) -> Result<(), CounterOverflow> {
        Ok(())
    }
    fn invariant(&self, _: &CounterOverflow) -> &'static str {
        "revision-overflow"
    }
    fn reads(&self, _: &GateState, _: GateOp, _: ObjectId) -> bool {
        false
    }
}

/// KAT 2. Expect I1 at step 2.
#[test]
fn an_advance_without_a_wake_is_a_lost_wakeup_while_a_spectator_runs() {
    assert_eq!(
        killed_by(&WithSpectator(Gate::NoWake), Bound::depth(4), I1),
        2
    );
}

#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
struct SplitState {
    queued: u8,
    probed_empty: bool,
    taken: bool,
    rev: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum SplitOp {
    Probe,
    Enrol,
    Put,
}

struct SplitProbe {
    puts: u64,
}

impl Protocol for SplitProbe {
    type State = SplitState;
    type Op = SplitOp;
    type Violation = CounterOverflow;
    const NAME: &'static str = "adversarial-split-probe";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> SplitState {
        SplitState::default()
    }
    fn enabled(&self, s: &SplitState, out: &mut Vec<SplitOp>) {
        if !s.taken {
            out.push(if s.probed_empty {
                SplitOp::Enrol
            } else {
                SplitOp::Probe
            });
        }
        if s.rev < self.puts {
            out.push(SplitOp::Put);
        }
    }
    fn actor(&self, op: SplitOp) -> usize {
        usize::from(op == SplitOp::Put)
    }
    fn kind(&self, op: SplitOp) -> OpKind {
        match op {
            SplitOp::Put => OpKind::Commit(Effects::publish(W)),
            SplitOp::Probe | SplitOp::Enrol => OpKind::Begin,
        }
    }
    fn step(
        &self,
        s: &mut SplitState,
        op: SplitOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, CounterOverflow> {
        Ok(match op {
            SplitOp::Probe => {
                if s.queued == 0 {
                    s.probed_empty = true;
                } else {
                    s.queued -= 1;
                    s.taken = true;
                }
                Class::Done
            }
            SplitOp::Enrol if ledger.parked(0).is_some_and(|park| park.woken.is_some()) => {
                s.probed_empty = false;
                Class::Done
            }
            SplitOp::Enrol => Class::NotNow(W.at(ledger.epoch(W))),
            SplitOp::Put => {
                s.queued += 1;
                ledger.publish(W, bump(&mut s.rev)?);
                Class::Done
            }
        })
    }
    fn check(&self, _: &SplitState) -> Result<(), CounterOverflow> {
        Ok(())
    }
    fn invariant(&self, _: &CounterOverflow) -> &'static str {
        "revision-overflow"
    }
    fn reads(&self, _: &SplitState, _: SplitOp, _: ObjectId) -> bool {
        false
    }
}

/// KAT 3. Expect stranded I4 (or I1 with a restart oracle) at step 3.
#[test]
fn an_enrol_with_no_reprobe_is_a_lost_wakeup_while_a_spectator_runs() {
    let p = WithSpectator(SplitProbe { puts: 1 });
    let error = explore(&p, Bound::depth(12)).expect_err("the enrol strands actor 0");
    assert!(matches!(error.invariant, I4 | I1), "{error:?}");
    assert_eq!(error.trace.len(), 3);
}

/// KAT 4. Expect I1 at step 3, even with a second put available.
#[test]
#[ignore = "needs V1 (ledger.observe), #3242"]
fn a_late_wake_does_not_excuse_an_enrol_with_no_reprobe() {
    rejects_schedule(
        &WithSpectator(SplitProbe { puts: 2 }),
        &[0, 1, 0],
        &[SplitOp::Probe, SplitOp::Put, SplitOp::Enrol].map(SpectatorOp::Model),
        I1,
    );
}

/// KAT 5. Expect I1 at FinishPut, step 3.
#[test]
fn an_unreported_production_change_is_a_lost_wakeup_while_a_consumer_runs() {
    mutant::with(AdversarialMutant::UnreportedPut, || {
        assert_eq!(killed_by(&Toy, Bound::depth(9), I1), 3);
        rejects_schedule(
            &Toy,
            &[2, 0, 0],
            &[ToyOp::Take(1), ToyOp::BeginPut, ToyOp::FinishPut],
            I1,
        );
    });
}

/// KAT 6. Expect I1 at step 2.
#[test]
fn a_waker_that_wakes_the_wrong_wait_is_a_lost_wakeup() {
    assert_eq!(
        killed_by(&WithSpectator(Gate::WrongWait), Bound::depth(4), I1),
        2
    );
}

/// KAT 7. Expect I1 at step 3 on the two-waiter schedule.
#[test]
fn a_wake_one_where_wake_all_was_needed_is_a_lost_wakeup() {
    rejects_schedule(
        &WithSpectator(Gate::OneOfTwo),
        &[0, 0, 0],
        &[GateOp::Wait(0), GateOp::Wait(2), GateOp::Open].map(SpectatorOp::Model),
        I1,
    );
}

/// KAT 8. Expect stranded I4 on the two-park witness. R3 finds it at the
/// first park: once actor 0 parks, every reachable state leaves it parked
/// (its only publisher can only park too), so step 1 is already stranded.
/// The spec reasoned step 2 (the second park); the earlier node is the
/// shorter, and still exact, counterexample.
#[test]
fn a_waiter_with_no_live_publisher_is_stranded_while_a_spectator_runs() {
    assert_eq!(killed_by(&WithSpectator(Deadlock), Bound::depth(8), I4), 1);
}

struct FuturePark;

impl Protocol for FuturePark {
    type State = ();
    type Op = ();
    type Violation = Never;
    const NAME: &'static str = "adversarial-future-park";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) {}
    fn enabled(&self, _: &(), out: &mut Vec<()>) {
        out.push(());
    }
    fn actor(&self, _: ()) -> usize {
        0
    }
    fn kind(&self, _: ()) -> OpKind {
        OpKind::Begin
    }
    fn step(&self, _: &mut (), _: (), _: &mut WaitLedger) -> Result<Class, Never> {
        Ok(Class::NotNow(W.at(7)))
    }
    fn check(&self, _: &()) -> Result<(), Never> {
        Ok(())
    }
    fn invariant(&self, v: &Never) -> &'static str {
        match *v {}
    }
    fn reads(&self, _: &(), _: (), _: ObjectId) -> bool {
        false
    }
}

/// KAT 9. Expect I1 at step 1. The ledger refuses the park itself: an
/// epoch the wait hasn't reached can't have been observed, and judging it
/// only at `check_wakes` let a later bare wake erase the evidence (the
/// round-51 pre-review's finding 7).
#[test]
fn a_park_on_a_future_epoch_is_refused() {
    assert_eq!(killed_by(&FuturePark, Bound::depth(1), I1), 1);
    let mut ledger = WaitLedger::default();
    let before = ledger.clone();
    ledger.begin_step(0, OpKind::Begin);
    let (invariant, why) = ledger
        .account(
            Facts {
                actor: 0,
                kind: OpKind::Begin,
                class: Class::NotNow(W.at(7)),
                state_unchanged: true,
                reads_corruption: false,
                panic: None,
            },
            &before,
        )
        .expect_err("a park on a future epoch is refused when it is accounted");
    assert_eq!(invariant, I1, "{why}");
}

fn account(
    ledger: &mut WaitLedger,
    actor: usize,
    kind: OpKind,
    class: Class,
    effect: impl FnOnce(&mut WaitLedger),
) {
    try_account(ledger, actor, kind, class, effect)
        .expect("account accepts the step before check_wakes");
}

fn try_account(
    ledger: &mut WaitLedger,
    actor: usize,
    kind: OpKind,
    class: Class,
    effect: impl FnOnce(&mut WaitLedger),
) -> Result<(), crate::ledger::Broken> {
    let before = ledger.clone();
    ledger.begin_step(actor, kind);
    effect(ledger);
    ledger.account(
        Facts {
            actor,
            kind,
            class,
            state_unchanged: matches!(class, Class::NotNow(_)),
            reads_corruption: false,
            panic: None,
        },
        &before,
    )
}

fn split_send(wait: WaitId, send_before_park: bool) -> WaitLedger {
    let mut ledger = WaitLedger::default();
    account(
        &mut ledger,
        1,
        OpKind::Finish(Effects::publish(wait)),
        Class::Done,
        |ledger| ledger.advance_to(wait, 1),
    );
    if send_before_park {
        ledger.wake(wait);
    }
    account(
        &mut ledger,
        0,
        OpKind::Begin,
        Class::NotNow(wait.at(0)),
        |_| {},
    );
    assert_eq!(ledger.parked(0).map(|park| park.epoch), Some(0));
    ledger
}

fn assert_lost_wake(ledger: &WaitLedger) {
    let (invariant, why) = ledger.check_wakes().expect_err("the send is still owed");
    assert_eq!(invariant, I1, "{why}");
}

/// KAT 10. Expect a legal park, I1 while the send is owed, and acceptance after the send.
#[test]
fn a_park_at_the_older_observation_inside_a_split_send_is_woken_by_the_send() {
    let mut ledger = split_send(V, false);
    assert_lost_wake(&ledger);
    ledger.wake(V);
    ledger.check_wakes().expect("the split send arrived");
    assert!(ledger.is_runnable(0));
}

/// KAT 11. Expect I1 from check_wakes after two accounted steps.
#[test]
fn a_split_send_whose_send_never_comes_is_a_lost_wake_at_the_end() {
    let ledger = split_send(V, false);
    assert_lost_wake(&ledger);
    assert!(!ledger.is_runnable(0));
}

/// KAT 12. Expect acceptance when the adapter consumes a pending vector and accounts Done.
#[test]
fn a_vector_sent_before_the_halt_ends_it_at_once() {
    let mut ledger = split_send(V, true);
    account(&mut ledger, 0, OpKind::Begin, Class::Done, |_| {});
    ledger
        .check_wakes()
        .expect("the pending vector ended the halt");
    assert!(ledger.is_runnable(0));
}

/// KAT 12 twin. Expect I1 from check_wakes after the park misses the earlier software wake.
#[test]
fn a_wake_sent_before_the_park_does_not_wake_a_later_park() {
    let ledger = split_send(W, true);
    assert_lost_wake(&ledger);
    assert!(!ledger.is_runnable(0));
}

#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
struct QueueState {
    rev: u64,
    full: bool,
    closed: bool,
    answered: [bool; 3],
    first_put_woke: [bool; 3],
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum QueueOp {
    Take(usize),
    Put,
    Close,
}

struct Queue {
    puts: u64,
}

impl Protocol for Queue {
    type State = QueueState;
    type Op = QueueOp;
    type Violation = CounterOverflow;
    const NAME: &'static str = "adversarial-wake-all";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> QueueState {
        QueueState::default()
    }
    fn enabled(&self, s: &QueueState, out: &mut Vec<QueueOp>) {
        for actor in 0..3 {
            if !s.answered[actor] {
                out.push(QueueOp::Take(actor));
            }
        }
        if !s.closed {
            if !s.full && s.rev < self.puts {
                out.push(QueueOp::Put);
            }
            out.push(QueueOp::Close);
        }
    }
    fn actor(&self, op: QueueOp) -> usize {
        match op {
            QueueOp::Take(actor) => actor,
            QueueOp::Put | QueueOp::Close => 3,
        }
    }
    fn kind(&self, op: QueueOp) -> OpKind {
        match op {
            QueueOp::Take(_) => OpKind::Begin,
            QueueOp::Put => OpKind::Commit(Effects::publish(W)),
            QueueOp::Close => OpKind::Commit(Effects::close(W)),
        }
    }
    fn step(
        &self,
        s: &mut QueueState,
        op: QueueOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, CounterOverflow> {
        Ok(match op {
            QueueOp::Take(_) if s.full => {
                s.full = false;
                Class::Done
            }
            QueueOp::Take(actor) if s.closed => {
                s.answered[actor] = true;
                Class::Answer(Answer::Settled)
            }
            QueueOp::Take(_) => Class::NotNow(W.at(ledger.epoch(W))),
            QueueOp::Put => {
                s.full = true;
                if s.rev == 0 {
                    s.first_put_woke = core::array::from_fn(|actor| {
                        ledger
                            .parked(actor)
                            .is_some_and(|park| park.woken.is_none())
                    });
                }
                ledger.publish(W, bump(&mut s.rev)?);
                Class::Done
            }
            QueueOp::Close => {
                s.closed = true;
                ledger.wake(W);
                Class::Done
            }
        })
    }
    fn check(&self, _: &QueueState) -> Result<(), CounterOverflow> {
        Ok(())
    }
    fn invariant(&self, _: &CounterOverflow) -> &'static str {
        "revision-overflow"
    }
    fn reads(&self, _: &QueueState, _: QueueOp, _: ObjectId) -> bool {
        false
    }
    fn reached(&self, s: &QueueState, ledger: &WaitLedger, coverage: &mut Coverage) {
        if [1, 2].into_iter().all(|actor| {
            s.first_put_woke[actor]
                && ledger
                    .parked(actor)
                    .is_some_and(|park| park.epoch == 1 && park.woken.is_none())
        }) {
            coverage.note("woken, then parked again at the new epoch");
        }
    }
}

/// KAT 13. Expect acceptance and coverage of two waiters reparking at epoch 1.
#[test]
fn a_wake_all_with_three_waiters_and_one_item_reparks_two() {
    use QueueOp::{Close, Put, Take};
    let p = Queue { puts: 2 };
    let bound = Bound::depth(14);
    let report = explore(&p, bound).expect("one item can wake all three consumers");
    assert!(
        report
            .coverage
            .has("woken, then parked again at the new epoch")
    );
    let trace =
        replay(&p, &[0, 0, 0, 0, 0, 1, 1, 1, 3], bound).expect("both losing consumers can repark");
    assert!(trace.iter().map(|step| step.op).eq([
        Take(0),
        Take(1),
        Take(2),
        Put,
        Take(0),
        Take(1),
        Take(2),
        Put,
        Close
    ]));
    for step in &trace[..3] {
        assert_eq!(step.class, Class::NotNow(W.at(0)));
    }
    assert_eq!(trace[4].class, Class::Done);
    for step in &trace[5..7] {
        assert_eq!(step.class, Class::NotNow(W.at(1)));
    }
}

/// KAT 14. Expect all three parked consumers to answer Settled after Close.
#[test]
fn a_close_wakes_every_waiter_and_each_answers_end_of_file() {
    let p = Queue { puts: 0 };
    let bound = Bound::depth(8);
    explore(&p, bound).expect("the close wakes all consumers");
    let trace = replay(&p, &[0; 7], bound).expect("all three consumers can answer end of file");
    for step in &trace[..3] {
        assert_eq!(step.class, Class::NotNow(W.at(0)));
    }
    assert_eq!(trace[3].op, QueueOp::Close);
    for (actor, step) in trace[4..].iter().enumerate() {
        assert_eq!(step.op, QueueOp::Take(actor));
        assert_eq!(step.class, Class::Answer(Answer::Settled));
    }
}

#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
struct KickState {
    queued: bool,
    requeued: bool,
    kick_owed: bool,
    taken: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum KickOp {
    Scan,
    Requeue,
    Kick,
}

struct Requeue {
    owes_kick: bool,
}

impl Protocol for Requeue {
    type State = KickState;
    type Op = KickOp;
    type Violation = Never;
    const NAME: &'static str = "adversarial-requeue";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> KickState {
        KickState::default()
    }
    fn enabled(&self, s: &KickState, out: &mut Vec<KickOp>) {
        if !s.taken {
            out.push(KickOp::Scan);
        }
        if !s.requeued {
            out.push(KickOp::Requeue);
        }
        if s.kick_owed {
            out.push(KickOp::Kick);
        }
    }
    fn actor(&self, op: KickOp) -> usize {
        usize::from(op != KickOp::Scan)
    }
    fn kind(&self, op: KickOp) -> OpKind {
        match op {
            KickOp::Scan | KickOp::Requeue => OpKind::Begin,
            KickOp::Kick => OpKind::Finish(Effects::publish(W)),
        }
    }
    fn step(&self, s: &mut KickState, op: KickOp, ledger: &mut WaitLedger) -> Result<Class, Never> {
        Ok(match op {
            KickOp::Scan if s.queued => {
                s.queued = false;
                s.taken = true;
                Class::Done
            }
            KickOp::Scan => Class::NotNow(W.at(ledger.epoch(W))),
            KickOp::Requeue => {
                s.queued = true;
                s.requeued = true;
                s.kick_owed = self.owes_kick;
                Class::Done
            }
            KickOp::Kick => {
                s.kick_owed = false;
                ledger.publish(W, 1);
                Class::Done
            }
        })
    }
    fn check(&self, _: &KickState) -> Result<(), Never> {
        Ok(())
    }
    fn invariant(&self, v: &Never) -> &'static str {
        match *v {}
    }
    fn reads(&self, _: &KickState, _: KickOp, _: ObjectId) -> bool {
        false
    }
}

/// KAT 15. Expect acceptance when a declared Finish delivers the kick.
#[test]
fn a_waiter_whose_kick_is_an_in_flight_finish_is_not_lost() {
    let p = Requeue { owes_kick: true };
    let bound = Bound::depth(6);
    explore(&p, bound).expect("the in-flight finish owes the kick");
    let trace = replay(&p, &[0; 4], bound).expect("the kick wakes the parked scan");
    assert!(trace.iter().map(|step| step.op).eq([
        KickOp::Scan,
        KickOp::Requeue,
        KickOp::Kick,
        KickOp::Scan
    ]));
    assert_eq!(trace[0].class, Class::NotNow(W.at(0)));
    assert_eq!(trace[3].class, Class::Done);
}

/// KAT 15 twin. Expect I1 at Requeue, step 2, when no kick is owed.
#[test]
fn a_put_back_with_no_kick_is_a_lost_wakeup_while_a_spectator_runs() {
    assert_eq!(
        killed_by(
            &WithSpectator(Requeue { owes_kick: false }),
            Bound::depth(6),
            I1
        ),
        2
    );
}

fn corruption_after_park() {
    let bound = Bound::depth(9);
    let report = explore(&Toy, bound).expect("a corruption is terminal when read");
    assert!(report.coverage.has("corruption read as broken"));
    let trace = replay(&Toy, &[2, 3, 2], bound).expect("the second consumer reads the corruption");
    assert!(
        trace
            .iter()
            .map(|step| step.op)
            .eq([ToyOp::Take(1), ToyOp::Corrupt, ToyOp::Take(2)])
    );
    assert_eq!(trace[0].class, Class::NotNow(W.at(0)));
    assert_eq!(trace[2].class, Class::Broken);
}

/// KAT 16. Expect acceptance and coverage of corruption read as Broken.
#[test]
fn a_waiter_parked_before_a_corruption_owes_no_one_a_wake() {
    corruption_after_park();
}

/// KAT 16 variant. Expect the panicking read to be caught and classified as Broken.
#[test]
fn a_waiter_parked_before_a_corruption_does_not_leak_a_probe_panic() {
    mutant::with(AdversarialMutant::PanicOnCorruption, corruption_after_park);
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum ResourceOp {
    Take(usize),
    Give(usize),
}

#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
struct ResourcesState {
    given: [bool; 2],
    taken: [bool; 2],
    rev: u64,
}

struct Resources;

impl Protocol for Resources {
    type State = ResourcesState;
    type Op = ResourceOp;
    type Violation = CounterOverflow;
    const NAME: &'static str = "adversarial-shared-wait";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> ResourcesState {
        ResourcesState::default()
    }
    fn enabled(&self, s: &ResourcesState, out: &mut Vec<ResourceOp>) {
        for i in 0..2 {
            if !s.taken[i] {
                out.push(ResourceOp::Take(i));
            }
        }
        for i in 0..2 {
            if !s.given[i] {
                out.push(ResourceOp::Give(i));
            }
        }
    }
    fn actor(&self, op: ResourceOp) -> usize {
        match op {
            ResourceOp::Take(i) => i * 2,
            ResourceOp::Give(_) => 1,
        }
    }
    fn kind(&self, op: ResourceOp) -> OpKind {
        match op {
            ResourceOp::Take(_) => OpKind::Begin,
            ResourceOp::Give(_) => OpKind::Commit(Effects::publish(W)),
        }
    }
    fn step(
        &self,
        s: &mut ResourcesState,
        op: ResourceOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, CounterOverflow> {
        Ok(match op {
            ResourceOp::Take(i) if s.given[i] => {
                s.taken[i] = true;
                Class::Done
            }
            ResourceOp::Take(_) => Class::NotNow(W.at(ledger.epoch(W))),
            ResourceOp::Give(i) => {
                s.given[i] = true;
                ledger.publish(W, bump(&mut s.rev)?);
                Class::Done
            }
        })
    }
    fn check(&self, _: &ResourcesState) -> Result<(), CounterOverflow> {
        Ok(())
    }
    fn invariant(&self, _: &CounterOverflow) -> &'static str {
        "revision-overflow"
    }
    fn reads(&self, _: &ResourcesState, _: ResourceOp, _: ObjectId) -> bool {
        false
    }
}

/// KAT 17. Expect acceptance when only one woken consumer can use the publication.
#[test]
fn a_publication_that_helps_another_waiter_is_not_a_heartbeat() {
    use ResourceOp::{Give, Take};
    let bound = Bound::depth(9);
    explore(&Resources, bound).expect("each publication gives a usable resource");
    let trace = replay(&Resources, &[0; 7], bound).expect("each consumer takes its own resource");
    assert!(trace.iter().map(|step| step.op).eq([
        Take(0),
        Take(1),
        Give(0),
        Take(0),
        Take(1),
        Give(1),
        Take(1)
    ]));
    assert_eq!(trace[4].class, Class::NotNow(W.at(1)));
    assert_eq!(trace[6].class, Class::Done);
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum LookupOp {
    Lookup,
    Create,
}

struct Lookup;

impl Protocol for Lookup {
    type State = (bool, bool);
    type Op = LookupOp;
    type Violation = Never;
    const NAME: &'static str = "adversarial-lookup";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> Self::State {
        (false, false)
    }
    fn enabled(&self, &(exists, looked): &Self::State, out: &mut Vec<LookupOp>) {
        if !looked {
            out.push(LookupOp::Lookup);
        }
        if !exists {
            out.push(LookupOp::Create);
        }
    }
    fn actor(&self, op: LookupOp) -> usize {
        usize::from(op == LookupOp::Create)
    }
    fn kind(&self, op: LookupOp) -> OpKind {
        match op {
            LookupOp::Lookup => OpKind::Begin,
            LookupOp::Create => OpKind::Commit(Effects::NONE),
        }
    }
    fn step(
        &self,
        (exists, looked): &mut Self::State,
        op: LookupOp,
        _: &mut WaitLedger,
    ) -> Result<Class, Never> {
        Ok(match op {
            LookupOp::Create => {
                *exists = true;
                Class::Done
            }
            LookupOp::Lookup => {
                *looked = true;
                if *exists {
                    Class::Done
                } else {
                    Class::Answer(Answer::Settled)
                }
            }
        })
    }
    fn check(&self, _: &Self::State) -> Result<(), Never> {
        Ok(())
    }
    fn invariant(&self, v: &Never) -> &'static str {
        match *v {}
    }
    fn reads(&self, _: &Self::State, _: LookupOp, _: ObjectId) -> bool {
        false
    }
}

/// KAT 18. Expect acceptance because a future Commit cannot falsify Settled.
#[test]
fn a_settled_answer_that_only_a_new_commit_would_change_is_not_a_false_refusal() {
    let bound = Bound::depth(3);
    explore(&Lookup, bound).expect("lookup before a new commit may answer Settled");
    let trace = replay(&Lookup, &[0, 0], bound).expect("lookup then create");
    assert_eq!(trace[0].class, Class::Answer(Answer::Settled));
    assert_eq!(trace[1].op, LookupOp::Create);
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum HeartbeatOp {
    Take,
    Tick,
}

struct Heartbeat {
    stores_revision: bool,
}

impl Protocol for Heartbeat {
    type State = u64;
    type Op = HeartbeatOp;
    type Violation = CounterOverflow;
    const NAME: &'static str = "adversarial-heartbeat";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> u64 {
        0
    }
    fn enabled(&self, _: &u64, out: &mut Vec<HeartbeatOp>) {
        out.extend([HeartbeatOp::Take, HeartbeatOp::Tick]);
    }
    fn actor(&self, op: HeartbeatOp) -> usize {
        usize::from(op == HeartbeatOp::Tick)
    }
    fn kind(&self, op: HeartbeatOp) -> OpKind {
        match op {
            HeartbeatOp::Take => OpKind::Begin,
            HeartbeatOp::Tick => OpKind::Commit(Effects::publish(W)),
        }
    }
    fn step(
        &self,
        rev: &mut u64,
        op: HeartbeatOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, CounterOverflow> {
        Ok(match op {
            HeartbeatOp::Take => Class::NotNow(W.at(ledger.epoch(W))),
            HeartbeatOp::Tick => {
                let next = if self.stores_revision {
                    bump(rev)?
                } else {
                    ledger.epoch(W).checked_add(1).ok_or(CounterOverflow)?
                };
                ledger.publish(W, next);
                Class::Done
            }
        })
    }
    fn check(&self, _: &u64) -> Result<(), CounterOverflow> {
        Ok(())
    }
    fn invariant(&self, _: &CounterOverflow) -> &'static str {
        "revision-overflow"
    }
    fn reads(&self, _: &u64, _: HeartbeatOp, _: ObjectId) -> bool {
        false
    }
}

/// KAT 19. Expect I4 at the first Tick, step 1.
#[test]
fn a_publication_that_changes_nothing_is_a_heartbeat() {
    assert_eq!(
        killed_by(
            &Heartbeat {
                stores_revision: false
            },
            Bound::depth(6),
            I4
        ),
        1
    );
}

/// KAT 20 (decision KAT), at its minimum bar. The full verdict (I4 at the
/// first Tick) needs a declared projection of what a waiter can see: the
/// revision write is a state change, so the heartbeat rule (a committed
/// publication that changes nothing) can't fire, and a rule over "nothing
/// a waiter sees" would refuse the correct `StaleObservation` `Bump`. What
/// H0 guarantees instead: the run never closes (each Tick is a new
/// revision), so its report never says liveness was judged. Full rule:
/// #3243.
#[test]
fn a_heartbeat_that_moves_only_its_own_revision_is_still_a_heartbeat() {
    let report = explore(
        &Heartbeat {
            stores_revision: true,
        },
        Bound::depth(6),
    )
    .expect("H0 accepts it on I1 to I5 (the stated limit)");
    assert!(report.truncated >= 1, "{report:?}");
    assert!(!report.liveness_judged(), "{report:?}");
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum RetryOp {
    Observe,
    Publish,
    Retry,
}

#[derive(Clone, Copy)]
enum Payment {
    Jump,
    InventedObservation,
    OwnPublication,
}

#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
struct PaymentState {
    observation: Option<u64>,
    revision: u64,
    retries: u8,
}

impl Protocol for Payment {
    type State = PaymentState;
    type Op = RetryOp;
    type Violation = CounterOverflow;
    const NAME: &'static str = "adversarial-rerun-payment";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> PaymentState {
        PaymentState::default()
    }
    fn enabled(&self, s: &PaymentState, out: &mut Vec<RetryOp>) {
        match s.observation {
            None => out.push(RetryOp::Observe),
            Some(observed)
                if (matches!(self, Self::OwnPublication) && observed == s.revision)
                    || s.revision == 0 =>
            {
                out.push(RetryOp::Publish);
            }
            Some(_)
                if s.retries
                    <= if matches!(self, Self::InventedObservation) {
                        2
                    } else {
                        1
                    } =>
            {
                out.push(RetryOp::Retry);
            }
            Some(_) => {}
        }
    }
    fn actor(&self, op: RetryOp) -> usize {
        usize::from(op == RetryOp::Publish && !matches!(self, Self::OwnPublication))
    }
    fn kind(&self, op: RetryOp) -> OpKind {
        match op {
            RetryOp::Observe | RetryOp::Retry => OpKind::Begin,
            RetryOp::Publish => OpKind::Commit(Effects::publish(W)),
        }
    }
    fn step(
        &self,
        s: &mut PaymentState,
        op: RetryOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, CounterOverflow> {
        Ok(match op {
            RetryOp::Observe => {
                s.observation = Some(ledger.epoch(W));
                Class::Done
            }
            RetryOp::Publish => {
                if matches!(self, Self::OwnPublication) {
                    bump(&mut s.revision)?;
                } else {
                    s.revision = 3;
                }
                ledger.publish(W, s.revision);
                Class::Done
            }
            RetryOp::Retry if matches!(self, Self::OwnPublication) => {
                let observed = s.observation.replace(s.revision).expect("Observe ran");
                Class::Rerun(W.at(observed))
            }
            RetryOp::Retry => {
                let retries = s.retries;
                s.retries += 1;
                match retries {
                    0 => Class::Rerun(W.at(s.observation.expect("Observe ran"))),
                    1 if matches!(self, Self::InventedObservation) => Class::Rerun(W.at(1)),
                    _ => Class::Done,
                }
            }
        })
    }
    fn check(&self, _: &PaymentState) -> Result<(), CounterOverflow> {
        Ok(())
    }
    fn invariant(&self, _: &CounterOverflow) -> &'static str {
        "revision-overflow"
    }
    fn reads(&self, _: &PaymentState, _: RetryOp, _: ObjectId) -> bool {
        false
    }
}

/// KAT 21. Expect I4 at the second Retry, step 4, for citing an unobserved revision.
#[test]
fn a_revision_jump_funds_one_rerun_not_one_per_skipped_revision() {
    assert_eq!(
        killed_by(&Payment::InventedObservation, Bound::depth(6), I4),
        4
    );
}

/// KAT 21 twin. Expect acceptance for one rerun paid by the peer's revision jump.
#[test]
fn a_revision_jump_pays_for_the_first_rerun() {
    let p = Payment::Jump;
    let bound = Bound::depth(6);
    explore(&p, bound).expect("the revision jump pays for one observed revision");
    let trace = replay(&p, &[0; 4], bound).expect("observe, jump, rerun, finish");
    assert_eq!(trace[2].class, Class::Rerun(W.at(0)));
    assert_eq!(trace[3].class, Class::Done);
}

/// KAT 22. Expect I4 at the first Retry, step 3, for self-funding.
#[test]
fn a_rerun_paid_by_the_actors_own_publication_is_self_funded() {
    assert_eq!(killed_by(&Payment::OwnPublication, Bound::depth(6), I4), 3);
}

/// KAT 23. Expect I3 at step 3 on the park, close, repark schedule.
#[test]
fn a_waiter_woken_by_the_close_that_parks_again_is_refused() {
    let failure = replay(&Gate::ReparkAfterClose, &[0; 3], Bound::depth(3))
        .expect_err("the woken waiter cannot park on the closed wait");
    assert_eq!(failure.invariant, I3);
    assert_eq!(failure.trace.len(), 3);
    assert_eq!(failure.trace[1].op, GateOp::Open);
    assert_eq!(failure.trace[2].class, Class::NotNow(W.at(0)));
    assert!(failure.violation.contains("after its close"));
}

/// KAT 24. Expect I1 at Close, step 3 on the two-waiter schedule.
#[test]
fn a_close_that_leaves_a_waiter_on_a_second_queue_is_found_while_others_run() {
    rejects_schedule(
        &WithSpectator(Gate::CloseOneOfTwo),
        &[0; 3],
        &[GateOp::Wait(0), GateOp::Wait(2), GateOp::Open].map(SpectatorOp::Model),
        I1,
    );
}

/// KAT 25. Expect I2 at step 2 when a blocking Take answers Declined.
#[test]
fn a_blocking_refusal_labelled_declined_is_still_a_refusal() {
    mutant::with(AdversarialMutant::DeclinedWhileBlocking, || {
        assert_eq!(killed_by(&Toy, Bound::depth(9), I2), 2);
    });
}

/// KAT 25 twin. Expect acceptance when a nonblocking Take answers Declined.
#[test]
fn a_nonblocking_answer_to_contention_is_not_a_false_refusal() {
    let p = Race2 { nonblocking: true };
    let bound = Bound::depth(5);
    explore(&p, bound).expect("a nonblocking take may decline during contention");
    let trace = replay(&p, &[0], bound).expect("the take can decline with finishes in flight");
    assert_eq!(trace[0].op, RaceOp::Take);
    assert_eq!(trace[0].class, Class::Answer(Answer::Declined));
}

const A: ObjectId = ObjectId(0);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum ReadOp {
    Corrupt,
    Read,
}

struct BadRead(Class);

impl Protocol for BadRead {
    type State = bool;
    type Op = ReadOp;
    type Violation = Never;
    const NAME: &'static str = "adversarial-corrupt-read";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> bool {
        false
    }
    fn enabled(&self, corrupt: &bool, out: &mut Vec<ReadOp>) {
        out.push(if *corrupt {
            ReadOp::Read
        } else {
            ReadOp::Corrupt
        });
    }
    fn actor(&self, op: ReadOp) -> usize {
        usize::from(op == ReadOp::Read)
    }
    fn kind(&self, op: ReadOp) -> OpKind {
        match op {
            ReadOp::Corrupt => OpKind::Corrupt(A),
            ReadOp::Read => OpKind::Begin,
        }
    }
    fn step(&self, corrupt: &mut bool, op: ReadOp, _: &mut WaitLedger) -> Result<Class, Never> {
        Ok(match op {
            ReadOp::Corrupt => {
                *corrupt = true;
                Class::Done
            }
            ReadOp::Read => self.0,
        })
    }
    fn check(&self, _: &bool) -> Result<(), Never> {
        Ok(())
    }
    fn invariant(&self, v: &Never) -> &'static str {
        match *v {}
    }
    fn reads(&self, _: &bool, op: ReadOp, object: ObjectId) -> bool {
        op == ReadOp::Read && object == A
    }
}

/// KAT 26. Expect I5 at step 2 for every non-Broken class.
#[test]
fn a_corrupted_object_answered_as_anything_but_broken_is_refused() {
    for class in [
        Class::NotNow(W.at(0)),
        Class::Done,
        Class::Answer(Answer::Settled),
        Class::Rerun(W.at(0)),
    ] {
        assert_eq!(
            killed_by(&BadRead(class), Bound::depth(3), I5),
            2,
            "{class:?}"
        );
    }
}

/// KAT 27. Expect I5 at step 2 for BusyIsBroken and WrongObject.
#[test]
fn contention_answered_as_broken_stays_fatal_contention() {
    mutant::with(Mutant::BusyIsBroken, || {
        assert_eq!(killed_by(&Toy, Bound::depth(9), I5), 2)
    });
    assert_eq!(
        killed_by(&WrongObject { panics: false }, Bound::depth(3), I5),
        2
    );
}

/// KAT 28. Expect acceptance without a liveness verdict at depth 1 and I4 at step 2 with depth 4.
#[test]
fn a_truncated_exploration_does_not_report_a_liveness_verdict() {
    let p = VanishedPublisher;
    let report = explore(&p, Bound::depth(1)).expect("one step cannot witness the stranded waiter");
    assert!(report.truncated >= 1);
    assert!(!report.liveness_judged());
    assert_eq!(killed_by(&p, Bound::depth(4), I4), 2);
    // The spec reasoned 0; the Leave-first branch is quiescent at depth 1
    // (nothing parked, nothing runnable), which is the one quiescent state.
    assert_eq!(report.quiescent, 1);
}

/// KAT 28 twin. Expect acceptance with a liveness verdict after exploring to closure.
#[test]
fn a_closed_exploration_reports_a_liveness_verdict() {
    let p = Requeue { owes_kick: true };
    let report = explore(&p, Bound::depth(6)).expect("the kick protocol is finite");
    assert_eq!(report.truncated, 0);
    assert!(report.liveness_judged());
}

#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
struct OptimisticState {
    revision: [u64; 2],
    observed: [u64; 2],
    phase: [u8; 2],
}

struct Optimistic;

impl Protocol for Optimistic {
    type State = OptimisticState;
    type Op = usize;
    type Violation = CounterOverflow;
    const NAME: &'static str = "adversarial-optimistic-retry";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> OptimisticState {
        OptimisticState::default()
    }
    fn enabled(&self, s: &OptimisticState, out: &mut Vec<usize>) {
        out.extend((0..2).filter(|&actor| s.phase[actor] < 2));
    }
    fn actor(&self, actor: usize) -> usize {
        actor
    }
    fn kind(&self, actor: usize) -> OpKind {
        OpKind::Commit(Effects::publish([W, W2][actor]))
    }
    fn step(
        &self,
        s: &mut OptimisticState,
        actor: usize,
        ledger: &mut WaitLedger,
    ) -> Result<Class, CounterOverflow> {
        let peer = 1 - actor;
        let observed = s.observed[actor];
        if observed != s.revision[peer] {
            s.observed[actor] = s.revision[peer];
            s.phase[actor] = 0;
            return Ok(Class::Rerun([W, W2][peer].at(observed)));
        }
        ledger.publish([W, W2][actor], bump(&mut s.revision[actor])?);
        s.phase[actor] += 1;
        Ok(Class::Done)
    }
    fn check(&self, _: &OptimisticState) -> Result<(), CounterOverflow> {
        Ok(())
    }
    fn invariant(&self, _: &CounterOverflow) -> &'static str {
        "revision-overflow"
    }
    fn reads(&self, _: &OptimisticState, _: usize, _: ObjectId) -> bool {
        false
    }
    fn reached(&self, s: &OptimisticState, _: &WaitLedger, coverage: &mut Coverage) {
        if s.phase == [2, 2] {
            coverage.note("both finished");
        }
    }
}

/// KAT 29. Expect acceptance, coverage of both finishing, and no liveness verdict at finite depth.
#[test]
fn two_actors_that_publish_and_rerun_forever_are_never_certified_live() {
    for depth in [1, 5, 8, 12] {
        let report = explore(&Optimistic, Bound::depth(depth))
            .expect("the retries are paid by peer publications");
        assert!(report.truncated > 0, "depth {depth}");
        assert!(!report.liveness_judged(), "depth {depth}");
        if depth >= 5 {
            assert!(report.coverage.has("both finished"));
        }
    }
    let bound = Bound::depth(8);
    let looping = replay(&Optimistic, &[0, 1, 1, 0, 0, 1, 1, 0], bound)
        .expect("alternating publishers can keep invalidating the other actor");
    for (index, step) in looping.iter().enumerate() {
        assert_eq!(matches!(step.class, Class::Rerun(_)), index % 2 == 1);
    }
    let (_, end, _) =
        replay_to(&Optimistic, &[0; 5], bound).expect("consecutive steps let each actor finish");
    assert_eq!(end.phase, [2, 2]);
}

/// A parked op whose re-run would be `Broken`, or panic, though it reads
/// no corrupted object: R1 leaves it to the step that really runs it (I5
/// judges that step), and a waiter nothing wakes is still stranded (I4).
/// Kills `m17-rerun-counts-broken` (R1 would call the re-run I1) and
/// `m18-rerun-not-unwind-caught` (the re-run's panic would escape the
/// explorer).
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
struct Poison {
    poisoned: bool,
    done: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum PoisonOp {
    Wait,
    Poison,
}

struct Poisoned {
    panics: bool,
}

impl Protocol for Poisoned {
    type State = Poison;
    type Op = PoisonOp;
    type Violation = Never;
    const NAME: &'static str = "adversarial-poisoned-rerun";

    fn init(&self) -> Poison {
        Poison::default()
    }
    fn enabled(&self, s: &Poison, out: &mut Vec<PoisonOp>) {
        if !s.done {
            out.push(PoisonOp::Wait);
        }
        if !s.poisoned {
            out.push(PoisonOp::Poison);
        }
    }
    fn actor(&self, op: PoisonOp) -> usize {
        match op {
            PoisonOp::Wait => 0,
            PoisonOp::Poison => 1,
        }
    }
    fn kind(&self, op: PoisonOp) -> OpKind {
        match op {
            PoisonOp::Wait => OpKind::Begin,
            PoisonOp::Poison => OpKind::Commit(Effects::NONE),
        }
    }
    fn nonblocking(&self, _: PoisonOp) -> bool {
        false
    }
    fn step(&self, s: &mut Poison, op: PoisonOp, ledger: &mut WaitLedger) -> Result<Class, Never> {
        Ok(match op {
            PoisonOp::Wait if s.poisoned => {
                assert!(!self.panics, "a poisoned wait");
                Class::Broken
            }
            PoisonOp::Wait => Class::NotNow(W.at(ledger.epoch(W))),
            PoisonOp::Poison => {
                s.poisoned = true;
                Class::Done
            }
        })
    }
    fn check(&self, _: &Poison) -> Result<(), Never> {
        Ok(())
    }
    fn invariant(&self, v: &Never) -> &'static str {
        match *v {}
    }
    fn reads(&self, _: &Poison, _: PoisonOp, _: ObjectId) -> bool {
        false
    }
}

#[test]
fn a_parked_op_whose_rerun_is_broken_is_left_to_its_step() {
    // `Wait` parks, `Poison` makes its re-run `Broken`: R1 skips it, and
    // the waiter is stranded at quiescence.
    assert_eq!(
        killed_by(&Poisoned { panics: false }, Bound::depth(4), I4),
        2
    );
}

#[test]
fn a_parked_op_whose_rerun_panics_is_caught() {
    assert_eq!(
        killed_by(&Poisoned { panics: true }, Bound::depth(4), I4),
        2
    );
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum WakeOp {
    Take,
    Open,
    Kick,
    Late,
    Close,
    Insert,
    Ready,
}

enum WakeConstruction {
    EmptyFinish,
    DisabledByClose,
    DisabledByInsert,
}

#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
struct WakeState {
    open: bool,
    late: bool,
    closed: bool,
    item: bool,
    phase_ready: bool,
    taken: bool,
    rev: u64,
}

impl Protocol for WakeConstruction {
    type State = WakeState;
    type Op = WakeOp;
    type Violation = CounterOverflow;
    const NAME: &'static str = "pre-review-wake";

    fn nonblocking(&self, _: WakeOp) -> bool {
        false
    }

    fn init(&self) -> WakeState {
        WakeState::default()
    }

    fn enabled(&self, s: &WakeState, out: &mut Vec<WakeOp>) {
        if !s.taken && !s.closed && !s.phase_ready {
            out.push(WakeOp::Take);
        }
        match self {
            Self::EmptyFinish if !s.open => out.push(WakeOp::Open),
            Self::EmptyFinish => {
                out.push(WakeOp::Kick);
                if !s.late {
                    out.push(WakeOp::Late);
                }
            }
            Self::DisabledByClose if !s.closed => out.push(WakeOp::Close),
            Self::DisabledByInsert if !s.item => out.push(WakeOp::Insert),
            Self::DisabledByInsert if s.phase_ready => out.push(WakeOp::Ready),
            _ => {}
        }
    }

    fn actor(&self, op: WakeOp) -> usize {
        match op {
            WakeOp::Take => 0,
            WakeOp::Late => 2,
            _ => 1,
        }
    }

    fn kind(&self, op: WakeOp) -> OpKind {
        match op {
            WakeOp::Take => OpKind::Begin,
            WakeOp::Open | WakeOp::Insert => OpKind::Commit(Effects::NONE),
            WakeOp::Kick => OpKind::Finish(Effects::publish(W)),
            WakeOp::Late | WakeOp::Ready => OpKind::Commit(Effects::publish(W)),
            WakeOp::Close => OpKind::Commit(Effects::close(W)),
        }
    }

    fn step(
        &self,
        s: &mut WakeState,
        op: WakeOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, CounterOverflow> {
        match op {
            WakeOp::Take if s.open || s.item => s.taken = true,
            WakeOp::Take => return Ok(Class::NotNow(W.at(ledger.epoch(W)))),
            WakeOp::Open => s.open = true,
            WakeOp::Kick => return Ok(Class::Answer(Answer::Settled)),
            WakeOp::Late => {
                s.late = true;
                ledger.advance_to(W, bump(&mut s.rev)?);
                ledger.wake(W);
            }
            WakeOp::Close => {
                s.closed = true;
                ledger.wake(W);
            }
            WakeOp::Insert => {
                s.item = true;
                s.phase_ready = true;
            }
            WakeOp::Ready => {
                s.phase_ready = false;
                ledger.publish(W, bump(&mut s.rev)?);
            }
        }
        Ok(Class::Done)
    }

    fn check(&self, _: &WakeState) -> Result<(), CounterOverflow> {
        Ok(())
    }

    fn invariant(&self, _: &CounterOverflow) -> &'static str {
        "revision-overflow"
    }

    fn reads(&self, _: &WakeState, _: WakeOp, _: ObjectId) -> bool {
        false
    }
}

/// Finding 1. Expect I1 at Open, step 2 after Take parks.
#[test]
fn a_finish_that_never_wakes_does_not_excuse_a_lost_wake() {
    rejects_schedule(
        &WakeConstruction::EmptyFinish,
        &[0, 0],
        &[WakeOp::Take, WakeOp::Open],
        I1,
    );
}

/// Finding 2, second construction. Expect I4 for the stranded waiter.
#[test]
fn a_woken_waiter_whose_op_is_never_enabled_again_is_stranded() {
    let p = WithSpectator(WakeConstruction::DisabledByClose);
    let failure = explore(&p, Bound::depth(6)).expect_err("Close strands the woken waiter");
    assert_eq!(failure.invariant, I4, "{failure:?}");
}

/// Finding 2, first construction. Expect I1 at Insert, step 2 after Take parks.
#[test]
fn a_silent_change_with_the_parked_op_disabled_is_a_lost_wakeup() {
    rejects_schedule(
        &WakeConstruction::DisabledByInsert,
        &[0, 0],
        &[WakeOp::Take, WakeOp::Insert],
        I1,
    );
}

const WA: WaitId = W;
const WB: WaitId = W2;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum AcquireBothOp {
    Acquire,
    LockB,
    UnlockB,
    ReleaseA,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct AcquireBothState {
    a_busy: bool,
    b_busy: bool,
    has_a: bool,
    done: bool,
    locked_b_once: bool,
}

struct AcquireBoth;

impl Protocol for AcquireBoth {
    type State = AcquireBothState;
    type Op = AcquireBothOp;
    type Violation = Never;
    const NAME: &'static str = "pre-review-acquire-both";

    fn nonblocking(&self, _: AcquireBothOp) -> bool {
        false
    }

    fn init(&self) -> AcquireBothState {
        AcquireBothState {
            a_busy: true,
            b_busy: false,
            has_a: false,
            done: false,
            locked_b_once: false,
        }
    }

    fn enabled(&self, s: &AcquireBothState, out: &mut Vec<AcquireBothOp>) {
        if !s.done {
            out.push(AcquireBothOp::Acquire);
        }
        if !s.locked_b_once {
            out.push(AcquireBothOp::LockB);
        }
        if s.b_busy {
            out.push(AcquireBothOp::UnlockB);
        }
        if s.a_busy {
            out.push(AcquireBothOp::ReleaseA);
        }
    }

    fn actor(&self, op: AcquireBothOp) -> usize {
        match op {
            AcquireBothOp::Acquire => 0,
            AcquireBothOp::LockB | AcquireBothOp::UnlockB => 1,
            AcquireBothOp::ReleaseA => 2,
        }
    }

    fn kind(&self, op: AcquireBothOp) -> OpKind {
        match op {
            AcquireBothOp::Acquire => OpKind::Begin,
            AcquireBothOp::LockB => OpKind::Commit(Effects::NONE),
            AcquireBothOp::UnlockB => OpKind::Commit(Effects::publish(WB)),
            AcquireBothOp::ReleaseA => OpKind::Commit(Effects::publish(WA)),
        }
    }

    fn step(
        &self,
        s: &mut AcquireBothState,
        op: AcquireBothOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, Never> {
        match op {
            AcquireBothOp::Acquire if s.b_busy => {
                return Ok(Class::NotNow(WB.at(ledger.epoch(WB))));
            }
            AcquireBothOp::Acquire if s.a_busy => {
                return Ok(Class::NotNow(WA.at(ledger.epoch(WA))));
            }
            AcquireBothOp::Acquire => {
                s.has_a = true;
                s.done = true;
            }
            AcquireBothOp::LockB => {
                s.b_busy = true;
                s.locked_b_once = true;
            }
            AcquireBothOp::UnlockB => {
                s.b_busy = false;
                ledger.publish(WB, 1);
            }
            AcquireBothOp::ReleaseA => {
                s.a_busy = false;
                ledger.publish(WA, 1);
            }
        }
        Ok(Class::Done)
    }

    fn check(&self, _: &AcquireBothState) -> Result<(), Never> {
        Ok(())
    }

    fn invariant(&self, v: &Never) -> &'static str {
        match *v {}
    }

    fn reads(&self, _: &AcquireBothState, _: AcquireBothOp, _: ObjectId) -> bool {
        false
    }
}

/// Finding 4. Expect acceptance with liveness judged on the closed graph.
#[test]
fn a_fresh_probe_of_another_wait_is_not_a_lost_wakeup() {
    let report = explore(&AcquireBoth, Bound::depth(9)).expect("the waiter on A still owes only A");
    assert!(report.liveness_judged(), "{report:?}");
}

/// Finding 7. Expect I1 at enrolment or after the bare wake of the future park.
#[test]
fn a_bare_wake_cannot_hide_a_park_on_a_future_epoch() {
    let mut ledger = WaitLedger::default();
    let park = try_account(
        &mut ledger,
        0,
        OpKind::Begin,
        Class::NotNow(V.at(7)),
        |_| {},
    );
    ledger.wake(V);
    let wakes = ledger.check_wakes();
    assert!(
        matches!(park, Err((I1, _))) || matches!(wakes, Err((I1, _))),
        "future park must be refused: account={park:?}, check_wakes={wakes:?}"
    );
}

/// Finding 7. Expect I4 or a recorded ledger violation for a bare software wake.
#[test]
fn a_bare_wake_with_no_publication_is_polling() {
    let mut ledger = WaitLedger::default();
    account(
        &mut ledger,
        0,
        OpKind::Begin,
        Class::NotNow(W.at(0)),
        |_| {},
    );
    ledger.wake(W);
    let wakes = ledger.check_wakes();
    let violation = ledger.violation();
    assert!(
        matches!(wakes, Err((I4, _))) || violation.is_some(),
        "bare wake must be refused: check_wakes={wakes:?}, violation={violation:?}"
    );
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum BlockingLockOp {
    Acquire,
    Unlock,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct BlockingLockState {
    held: bool,
    answered: bool,
}

struct BlockingLock;

impl Protocol for BlockingLock {
    type State = BlockingLockState;
    type Op = BlockingLockOp;
    type Violation = Never;
    const NAME: &'static str = "pre-review-blocking-decline";

    fn nonblocking(&self, _: BlockingLockOp) -> bool {
        false
    }

    fn init(&self) -> BlockingLockState {
        BlockingLockState {
            held: true,
            answered: false,
        }
    }

    fn enabled(&self, s: &BlockingLockState, out: &mut Vec<BlockingLockOp>) {
        if !s.answered {
            out.push(BlockingLockOp::Acquire);
        }
        if s.held {
            out.push(BlockingLockOp::Unlock);
        }
    }

    fn actor(&self, op: BlockingLockOp) -> usize {
        usize::from(op == BlockingLockOp::Unlock)
    }

    fn kind(&self, op: BlockingLockOp) -> OpKind {
        match op {
            BlockingLockOp::Acquire => OpKind::Begin,
            BlockingLockOp::Unlock => OpKind::Commit(Effects::publish(W)),
        }
    }

    fn step(
        &self,
        s: &mut BlockingLockState,
        op: BlockingLockOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, Never> {
        match op {
            BlockingLockOp::Acquire => {
                s.answered = true;
                if s.held {
                    return Ok(Class::Answer(Answer::Declined));
                }
            }
            BlockingLockOp::Unlock => {
                s.held = false;
                ledger.publish(W, 1);
            }
        }
        Ok(Class::Done)
    }

    fn check(&self, _: &BlockingLockState) -> Result<(), Never> {
        Ok(())
    }

    fn invariant(&self, v: &Never) -> &'static str {
        match *v {}
    }

    fn reads(&self, _: &BlockingLockState, _: BlockingLockOp, _: ObjectId) -> bool {
        false
    }
}

/// Finding 8. Expect I2 at the blocking Acquire, step 1.
#[test]
fn a_blocking_declined_with_no_finish_is_still_a_refusal() {
    assert_eq!(killed_by(&BlockingLock, Bound::depth(4), I2), 1);
}

/// Finding 6. Expect I4 when the adapter advances on the retrying actor's behalf.
#[test]
#[ignore = "needs attributed between-step advances (V1), #3242"]
fn a_between_step_advance_cannot_fund_an_actors_own_rerun() {
    let mut ledger = WaitLedger::default();
    let observed = ledger.epoch(W);
    // The adapter advances on behalf of actor 0, outside an accounted step.
    ledger.advance_to(W, 1);
    let (invariant, why) = try_account(
        &mut ledger,
        0,
        OpKind::Begin,
        Class::Rerun(W.at(observed)),
        |_| {},
    )
    .expect_err("actor 0 cannot fund its own rerun through the adapter");
    assert_eq!(invariant, I4, "{why}");
}

#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
struct StealState {
    queued: bool,
    requeued: bool,
    stolen: bool,
    kick_owed: bool,
    taken: bool,
    revision: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum StealOp {
    Scan,
    Requeue,
    Kick,
    Steal,
    Restore,
}

/// The requeue of KAT 15 with a third actor that takes the item back and
/// returns it, forever. `cancels_kick`: the steal also withdraws the kick
/// the requeue owed (and the return re-arms it), so under weak fairness on
/// the kick (a `Finish` runs if it stays enabled) the steal-and-return
/// cycle starves the scan: the kick is never continuously enabled.
struct StolenKick {
    cancels_kick: bool,
}

impl Protocol for StolenKick {
    type State = StealState;
    type Op = StealOp;
    type Violation = Never;
    const NAME: &'static str = "adversarial-stolen-kick";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> StealState {
        StealState::default()
    }
    fn enabled(&self, s: &StealState, out: &mut Vec<StealOp>) {
        if !s.taken {
            out.push(StealOp::Scan);
        }
        if !s.requeued {
            out.push(StealOp::Requeue);
        }
        if s.kick_owed {
            out.push(StealOp::Kick);
        }
        if s.queued && !s.taken {
            out.push(StealOp::Steal);
        }
        if s.stolen {
            out.push(StealOp::Restore);
        }
    }
    fn actor(&self, op: StealOp) -> usize {
        match op {
            StealOp::Scan => 0,
            StealOp::Requeue | StealOp::Kick => 1,
            StealOp::Steal | StealOp::Restore => 2,
        }
    }
    fn kind(&self, op: StealOp) -> OpKind {
        match op {
            StealOp::Kick => OpKind::Finish(Effects::publish(W)),
            _ => OpKind::Begin,
        }
    }
    fn step(
        &self,
        s: &mut StealState,
        op: StealOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, Never> {
        Ok(match op {
            StealOp::Scan if s.queued => {
                s.queued = false;
                s.taken = true;
                Class::Done
            }
            StealOp::Scan => Class::NotNow(W.at(ledger.epoch(W))),
            StealOp::Requeue => {
                s.queued = true;
                s.requeued = true;
                s.kick_owed = true;
                Class::Done
            }
            StealOp::Kick => {
                s.kick_owed = false;
                s.revision += 1;
                ledger.publish(W, s.revision);
                Class::Done
            }
            StealOp::Steal => {
                s.queued = false;
                s.stolen = true;
                if self.cancels_kick {
                    s.kick_owed = false;
                }
                Class::Done
            }
            StealOp::Restore => {
                s.queued = true;
                s.stolen = false;
                s.kick_owed = true;
                Class::Done
            }
        })
    }
    fn check(&self, _: &StealState) -> Result<(), Never> {
        Ok(())
    }
    fn invariant(&self, v: &Never) -> &'static str {
        match *v {}
    }
    fn reads(&self, _: &StealState, _: StealOp, _: ObjectId) -> bool {
        false
    }
}

/// Ruling 2, judged by R4 (fair cycles, the re-check's option 1). Expect
/// I4 after Scan, Requeue: the `Steal`, `Restore` cycle is weakly fair (no
/// op is enabled across it without running on it), the scan's item is back
/// on it, and the kick is withdrawn on it, so the scan starves. A cycle
/// verdict is the whole graph's: the prefix replays clean.
#[test]
fn a_kick_withdrawn_before_it_runs_is_a_lost_wakeup() {
    let p = StolenKick { cancels_kick: true };
    let bound = Bound::depth(8);
    let counterexample = explore(&p, bound).expect_err("the scan starves");
    assert_eq!(counterexample.invariant, I4, "{counterexample:?}");
    assert!(
        counterexample
            .trace
            .iter()
            .map(|step| step.op)
            .eq([StealOp::Scan, StealOp::Requeue]),
        "{counterexample:?}"
    );
    assert!(
        counterexample.violation.contains("[Steal, Restore]"),
        "{counterexample:?}"
    );
    replay(&p, &counterexample.path, bound).expect("the prefix is a legal run");
}

/// The twin: a steal that leaves the kick enabled owes the scan nothing
/// new. Expect acceptance, the kick delivered across the steal.
#[test]
fn a_kick_that_stays_enabled_across_a_steal_is_still_in_flight() {
    let p = StolenKick {
        cancels_kick: false,
    };
    let bound = Bound::depth(8);
    explore(&p, bound).expect("the kick stays enabled until it runs");
    let trace = replay(&p, &[0, 0, 1, 0], bound).expect("the kick wakes the scan after the steal");
    assert!(trace.iter().map(|step| step.op).eq([
        StealOp::Scan,
        StealOp::Requeue,
        StealOp::Steal,
        StealOp::Kick
    ]));
}

const STATS: ObjectId = ObjectId(7);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum ShellOp {
    Model(PairOp),
    Stat,
    Corrupt,
}

/// KAT 8's deadlock beside a spectator that reads a statistics object, and
/// a shell that may corrupt it: the spectator's read of the corrupted
/// object is `Broken` and ends that world. The two waiters are stranded in
/// every corruption-free state, whatever a corruption elsewhere does.
struct CorruptibleDeadlock;

impl Protocol for CorruptibleDeadlock {
    type State = bool;
    type Op = ShellOp;
    type Violation = Never;
    const NAME: &'static str = "adversarial-corruptible-deadlock";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }

    fn init(&self) -> bool {
        false
    }
    fn enabled(&self, corrupt: &bool, out: &mut Vec<ShellOp>) {
        out.push(ShellOp::Model(PairOp::WaitForOne));
        out.push(ShellOp::Model(PairOp::WaitForZero));
        out.push(ShellOp::Stat);
        if !*corrupt {
            out.push(ShellOp::Corrupt);
        }
    }
    fn actor(&self, op: ShellOp) -> usize {
        match op {
            ShellOp::Model(op) => Deadlock.actor(op),
            ShellOp::Stat => 9,
            ShellOp::Corrupt => 8,
        }
    }
    fn kind(&self, op: ShellOp) -> OpKind {
        match op {
            ShellOp::Corrupt => OpKind::Corrupt(STATS),
            _ => OpKind::Begin,
        }
    }
    fn step(
        &self,
        corrupt: &mut bool,
        op: ShellOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, Never> {
        Ok(match op {
            ShellOp::Model(op) => Deadlock.step(&mut crate::kats::Pair, op, ledger)?,
            ShellOp::Stat if *corrupt => Class::Broken,
            ShellOp::Stat => Class::Done,
            ShellOp::Corrupt => {
                *corrupt = true;
                Class::Done
            }
        })
    }
    fn check(&self, _: &bool) -> Result<(), Never> {
        Ok(())
    }
    fn invariant(&self, v: &Never) -> &'static str {
        match *v {}
    }
    fn reads(&self, _: &bool, op: ShellOp, object: ObjectId) -> bool {
        op == ShellOp::Stat && object == STATS
    }
}

/// Fable audit P0-A. Expect stranded I4 at the first park: an ended world
/// reachable through a corruption frees no waiter in the states before it.
#[test]
fn a_stranded_waiter_is_not_excused_by_a_reachable_corruption() {
    assert_eq!(killed_by(&CorruptibleDeadlock, Bound::depth(8), I4), 1);
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum TickOp {
    Model(KickOp),
    Tick,
}

/// KAT 15's twin with no kick (a lost wakeup on its own), beside a ticker
/// whose `Finish` publishes `W` and really wakes the scan, forever.
struct Ticking;

impl Protocol for Ticking {
    type State = (KickState, u64);
    type Op = TickOp;
    type Violation = Never;
    const NAME: &'static str = "adversarial-ticking";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }
    fn init(&self) -> Self::State {
        (KickState::default(), 0)
    }
    fn enabled(&self, s: &Self::State, out: &mut Vec<TickOp>) {
        let mut ops = Vec::new();
        Requeue { owes_kick: false }.enabled(&s.0, &mut ops);
        out.extend(ops.into_iter().map(TickOp::Model));
        out.push(TickOp::Tick);
    }
    fn actor(&self, op: TickOp) -> usize {
        match op {
            TickOp::Model(op) => Requeue { owes_kick: false }.actor(op),
            TickOp::Tick => 7,
        }
    }
    fn kind(&self, op: TickOp) -> OpKind {
        match op {
            TickOp::Model(op) => Requeue { owes_kick: false }.kind(op),
            TickOp::Tick => OpKind::Finish(Effects::publish(W)),
        }
    }
    fn step(
        &self,
        s: &mut Self::State,
        op: TickOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, Never> {
        match op {
            TickOp::Model(op) => Requeue { owes_kick: false }.step(&mut s.0, op, ledger),
            TickOp::Tick => {
                s.1 += 1;
                ledger.publish(W, s.1);
                Ok(Class::Done)
            }
        }
    }
    fn check(&self, _: &Self::State) -> Result<(), Never> {
        Ok(())
    }
    fn invariant(&self, v: &Never) -> &'static str {
        match *v {}
    }
    fn reads(&self, _: &Self::State, _: TickOp, _: ObjectId) -> bool {
        false
    }
}

/// Fable audit P1 1, a stated limit (#3243). Expect acceptance with
/// liveness unjudged: a perpetual, really-waking `Finish` excuses the
/// unkicked requeue in every state, so it masks R1, but it publishes
/// forever and the run never closes.
#[test]
fn a_perpetual_waking_finish_masks_r1_but_is_never_certified_live() {
    let report = explore(&Ticking, Bound::depth(6)).expect("the ticker excuses the lost kick");
    assert!(!report.liveness_judged(), "{report:?}");
    // Without the ticker the same protocol is I1 (KAT 15's twin).
    assert_eq!(
        killed_by(&Requeue { owes_kick: false }, Bound::depth(6), I1),
        2
    );
}

/// The four fairness shapes of the Fable re-check of `8091b1968`, on one
/// scan parked for a requeued item and its kicks (`Finish` on `W`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fairness {
    /// P0-1: the steal split into `Take` (the item) and `Cancel` (the
    /// kick), then `Restore`, forever: the kick is disabled once per lap.
    TwoStepSteal,
    /// P0-2: two kicks, a toggler dropping and re-adding one at a time
    /// (`{A,B}`, `{B}`, `{A,B}`, `{A}`), forever: one is always enabled,
    /// neither continuously.
    AlternatingKicks,
    /// P1-1: a one-shot steal consumes the item and clears the moot kick,
    /// and a later put brings its own.
    MootKickSteal,
    /// P1-2: the kick handed off once to an equivalent one.
    KickHandoff,
    /// A spinner flips a bit forever while the scan waits on an empty
    /// queue; the producer is enabled only on one side of the bit. The
    /// scan's condition never holds on that cycle (mutant `m43c`).
    IdleUntilProduced,
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
struct FairState {
    queued: bool,
    requeued: bool,
    taken: bool,
    stolen: bool,
    kick_a: bool,
    kick_b: bool,
    phase: u8,
    once: bool,
    put: bool,
    revision: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum FairOp {
    Scan,
    Requeue,
    KickA,
    KickB,
    Take,
    Cancel,
    Restore,
    Toggle,
    Put,
    Handoff,
}

impl Protocol for Fairness {
    type State = FairState;
    type Op = FairOp;
    type Violation = Never;
    const NAME: &'static str = "adversarial-fairness";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }
    fn init(&self) -> FairState {
        FairState::default()
    }
    fn enabled(&self, s: &FairState, out: &mut Vec<FairOp>) {
        if !s.taken {
            out.push(FairOp::Scan);
        }
        if !s.requeued && (*self != Self::IdleUntilProduced || s.phase == 0) {
            out.push(FairOp::Requeue);
        }
        if s.kick_a {
            out.push(FairOp::KickA);
        }
        if s.kick_b {
            out.push(FairOp::KickB);
        }
        match self {
            Self::TwoStepSteal => {
                if s.queued && !s.taken && !s.stolen {
                    out.push(FairOp::Take);
                }
                if s.stolen && s.kick_a {
                    out.push(FairOp::Cancel);
                }
                if s.stolen {
                    out.push(FairOp::Restore);
                }
            }
            Self::AlternatingKicks => {
                if s.kick_a || s.kick_b {
                    out.push(FairOp::Toggle);
                }
            }
            Self::MootKickSteal => {
                if s.queued && !s.taken && !s.once {
                    out.push(FairOp::Take);
                }
                if s.once && !s.put {
                    out.push(FairOp::Put);
                }
            }
            Self::KickHandoff => {
                if s.kick_a && !s.once {
                    out.push(FairOp::Handoff);
                }
            }
            Self::IdleUntilProduced => {
                if !s.requeued {
                    out.push(FairOp::Toggle);
                }
            }
        }
    }
    fn actor(&self, op: FairOp) -> usize {
        match op {
            FairOp::Scan => 0,
            FairOp::Requeue | FairOp::KickA => 1,
            FairOp::KickB => 2,
            FairOp::Take | FairOp::Cancel | FairOp::Restore | FairOp::Toggle | FairOp::Handoff => 3,
            FairOp::Put => 4,
        }
    }
    fn kind(&self, op: FairOp) -> OpKind {
        match op {
            FairOp::KickA | FairOp::KickB => OpKind::Finish(Effects::publish(W)),
            _ => OpKind::Begin,
        }
    }
    fn step(&self, s: &mut FairState, op: FairOp, ledger: &mut WaitLedger) -> Result<Class, Never> {
        Ok(match op {
            FairOp::Scan if s.queued => {
                s.queued = false;
                s.taken = true;
                Class::Done
            }
            FairOp::Scan => Class::NotNow(W.at(ledger.epoch(W))),
            FairOp::Requeue => {
                s.queued = true;
                s.requeued = true;
                s.kick_a = true;
                s.kick_b = *self == Self::AlternatingKicks;
                Class::Done
            }
            FairOp::KickA | FairOp::KickB => {
                s.kick_a = false;
                s.kick_b = false;
                s.revision += 1;
                ledger.publish(W, s.revision);
                Class::Done
            }
            FairOp::Take => {
                s.queued = false;
                if *self == Self::MootKickSteal {
                    s.kick_a = false;
                    s.once = true;
                } else {
                    s.stolen = true;
                }
                Class::Done
            }
            FairOp::Cancel => {
                s.kick_a = false;
                Class::Done
            }
            FairOp::Restore => {
                s.queued = true;
                s.stolen = false;
                s.kick_a = true;
                Class::Done
            }
            FairOp::Toggle if *self == Self::IdleUntilProduced => {
                s.phase ^= 1;
                Class::Done
            }
            FairOp::Toggle => {
                s.phase = (s.phase + 1) % 4;
                s.kick_a = s.phase != 1;
                s.kick_b = s.phase != 3;
                Class::Done
            }
            FairOp::Put => {
                s.queued = true;
                s.put = true;
                s.kick_a = true;
                Class::Done
            }
            FairOp::Handoff => {
                s.kick_a = false;
                s.kick_b = true;
                s.once = true;
                Class::Done
            }
        })
    }
    fn check(&self, _: &FairState) -> Result<(), Never> {
        Ok(())
    }
    fn invariant(&self, v: &Never) -> &'static str {
        match *v {}
    }
    fn reads(&self, _: &FairState, _: FairOp, _: ObjectId) -> bool {
        false
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum CorruptibleOp {
    Model(FairOp),
    Corrupt,
}

/// [`Fairness::TwoStepSteal`] beside a shell that may corrupt an object no
/// one reads: its `Corrupt` is enabled in every clean state.
struct CorruptibleSteal;

impl Protocol for CorruptibleSteal {
    type State = (FairState, bool);
    type Op = CorruptibleOp;
    type Violation = Never;
    const NAME: &'static str = "adversarial-corruptible-steal";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }
    fn init(&self) -> Self::State {
        (FairState::default(), false)
    }
    fn enabled(&self, s: &Self::State, out: &mut Vec<CorruptibleOp>) {
        let mut ops = Vec::new();
        Fairness::TwoStepSteal.enabled(&s.0, &mut ops);
        out.extend(ops.into_iter().map(CorruptibleOp::Model));
        if !s.1 {
            out.push(CorruptibleOp::Corrupt);
        }
    }
    fn actor(&self, op: CorruptibleOp) -> usize {
        match op {
            CorruptibleOp::Model(op) => Fairness::TwoStepSteal.actor(op),
            CorruptibleOp::Corrupt => 8,
        }
    }
    fn kind(&self, op: CorruptibleOp) -> OpKind {
        match op {
            CorruptibleOp::Model(op) => Fairness::TwoStepSteal.kind(op),
            CorruptibleOp::Corrupt => OpKind::Corrupt(STATS),
        }
    }
    fn step(
        &self,
        s: &mut Self::State,
        op: CorruptibleOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, Never> {
        match op {
            CorruptibleOp::Model(op) => Fairness::TwoStepSteal.step(&mut s.0, op, ledger),
            CorruptibleOp::Corrupt => {
                s.1 = true;
                Ok(Class::Done)
            }
        }
    }
    fn check(&self, _: &Self::State) -> Result<(), Never> {
        Ok(())
    }
    fn invariant(&self, v: &Never) -> &'static str {
        match *v {}
    }
    fn reads(&self, _: &Self::State, _: CorruptibleOp, _: ObjectId) -> bool {
        false
    }
}

/// Fable re-check of `f00705589`, the R4 twin of P0-A (mutant `m43d`).
/// Expect I4 after Scan, Requeue: an always-enabled `Corrupt` leads only to
/// corrupted worlds, so it is no fairness constraint on the clean
/// `Take`, `Cancel`, `Restore` cycle, and the scan still starves there.
#[test]
fn an_always_enabled_corruption_does_not_make_a_starving_cycle_unfair() {
    assert_eq!(killed_by(&CorruptibleSteal, Bound::depth(12), I4), 2);
}

/// Fable re-check P0-1. Expect I4 by a fair cycle: `Take`, `Cancel`,
/// `Restore` forever with the scan parked; its item is back once per lap,
/// and the kick is disabled once per lap, so weak fairness forces nothing.
#[test]
fn a_two_step_steal_that_cancels_the_kick_starves_the_scan() {
    assert_eq!(killed_by(&Fairness::TwoStepSteal, Bound::depth(12), I4), 2);
}

/// Fable re-check P0-2. Expect I4 by a fair cycle: one of two kicks is
/// always enabled, neither continuously, and the scan's item stays queued.
#[test]
fn two_alternating_kicks_neither_continuously_enabled_starve_the_scan() {
    assert_eq!(
        killed_by(&Fairness::AlternatingKicks, Bound::depth(12), I4),
        2
    );
}

/// Fable re-check P1-1. Expect acceptance, closed: a one-shot steal takes
/// the item and clears its moot kick, and the later put brings its own
/// (the work-stealer clearing an idle CPU's pending IPI).
#[test]
fn a_one_shot_steal_that_clears_a_moot_kick_is_live() {
    let report = explore(&Fairness::MootKickSteal, Bound::depth(12)).expect("live");
    assert!(report.liveness_judged(), "{report:?}");
}

/// Fable re-check P1-2. Expect acceptance, closed: the kick handed off
/// once to an equivalent kick still wakes the scan.
#[test]
fn a_kick_handed_off_to_an_equivalent_kick_is_live() {
    let report = explore(&Fairness::KickHandoff, Bound::depth(12)).expect("live");
    assert!(report.liveness_judged(), "{report:?}");
}

/// The fair-cycle rule's condition half (mutant `m43c`). Expect
/// acceptance, closed: the spinner's cycle is weakly fair (the producer is
/// not enabled throughout it), but the scan's queue is empty on all of it,
/// so it waits for work no one has produced yet, which is no lost wake.
#[test]
fn a_fair_cycle_on_which_the_condition_never_holds_starves_no_one() {
    let report = explore(&Fairness::IdleUntilProduced, Bound::depth(12)).expect("live");
    assert!(report.liveness_judged(), "{report:?}");
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
struct RecoverState {
    corrupt: bool,
    ready: bool,
    done: bool,
    revision: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum RecoverOp {
    Wait,
    Corrupt,
    Recover,
}

/// A waiter only a recovery frees, and the recovery is enabled only once
/// an unread object is corrupted (a world that is corrupted, not ended).
struct CorruptRecovery;

impl Protocol for CorruptRecovery {
    type State = RecoverState;
    type Op = RecoverOp;
    type Violation = Never;
    const NAME: &'static str = "adversarial-corrupt-recovery";

    fn nonblocking(&self, _: Self::Op) -> bool {
        false
    }
    fn init(&self) -> RecoverState {
        RecoverState::default()
    }
    fn enabled(&self, s: &RecoverState, out: &mut Vec<RecoverOp>) {
        if !s.done {
            out.push(RecoverOp::Wait);
        }
        if !s.corrupt {
            out.push(RecoverOp::Corrupt);
        }
        if s.corrupt && !s.ready {
            out.push(RecoverOp::Recover);
        }
    }
    fn actor(&self, op: RecoverOp) -> usize {
        match op {
            RecoverOp::Wait => 0,
            RecoverOp::Corrupt => 8,
            RecoverOp::Recover => 7,
        }
    }
    fn kind(&self, op: RecoverOp) -> OpKind {
        match op {
            RecoverOp::Wait => OpKind::Begin,
            RecoverOp::Corrupt => OpKind::Corrupt(STATS),
            RecoverOp::Recover => OpKind::Finish(Effects::publish(W)),
        }
    }
    fn step(
        &self,
        s: &mut RecoverState,
        op: RecoverOp,
        ledger: &mut WaitLedger,
    ) -> Result<Class, Never> {
        Ok(match op {
            RecoverOp::Wait if s.ready => {
                s.done = true;
                Class::Done
            }
            RecoverOp::Wait => Class::NotNow(W.at(ledger.epoch(W))),
            RecoverOp::Corrupt => {
                s.corrupt = true;
                Class::Done
            }
            RecoverOp::Recover => {
                s.ready = true;
                s.revision += 1;
                ledger.publish(W, s.revision);
                Class::Done
            }
        })
    }
    fn check(&self, _: &RecoverState) -> Result<(), Never> {
        Ok(())
    }
    fn invariant(&self, v: &Never) -> &'static str {
        match *v {}
    }
    fn reads(&self, _: &RecoverState, _: RecoverOp, _: ObjectId) -> bool {
        false
    }
}

/// Fable re-check P2 (the corruption half of R3's clean subgraph, mutant
/// `m42b`). Expect stranded I4 at the first park: a recovery reachable only
/// through a corruption excuses no waiter in the clean states before it,
/// even though that world never ends.
#[test]
fn a_recovery_reachable_only_through_a_corruption_frees_no_waiter() {
    assert_eq!(killed_by(&CorruptRecovery, Bound::depth(8), I4), 1);
}
