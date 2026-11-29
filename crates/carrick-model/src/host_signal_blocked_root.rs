//! A host signal reaching a root parked in a forwarded wait (#3258, #3297
//! audit P0-1).
//!
//! The protocol, with the production call each op stands for:
//!
//! - **`Arrive`** (the pump's handler, `carrick_hal::signal_pump`): a host
//!   SIGTERM is recorded as process-pending (`PROC_PENDING`). One signal.
//! - **`Wake`** (the pool's bound pump wake,
//!   `ExecutorPool::host_signal_wake`): makes the pending signal observable
//!   to every worker. It finishes the arrival, so it is the wake of the
//!   signal wait a blocked continuation enrols on.
//! - **`Enter`** (the root's loaded lane, `run_loaded_lane`): a boundary
//!   with the root loaded. A pending signal is published to the ring's
//!   ingress there and the handler runs; otherwise the root's next call is a
//!   forwarded `read(0)` on a pipe nobody writes, and the lane blocks
//!   (`block_forward`): the worker is unbound and holds no loaded lane.
//! - **`Wait`** (the blocked continuation's readiness probe,
//!   `ready_event`): enrol on the signal wait at the epoch observed, then
//!   probe once. A pending signal readies the continuation; otherwise "not
//!   now". The pipe never becomes readable, so only the signal can ready it.
//! - **`Publish`** (the readied continuation back in `run_loaded_lane`):
//!   the lane publishes the pending signal to the ring's ingress, the ring
//!   interrupts the `read` and the handler runs.
//!
//! Known bad constructions, each a seeded mutant that must die:
//!
//! - `KickOnlyLoaded` (the #3297 head `3ff6a8d3a`): the wake only kicks a
//!   worker in a loaded or physical run. A blocked continuation's wait is
//!   never woken: I1, its condition changed with no wake.
//! - `ProbeIgnoresSignal`: the continuation is woken but its probe reads
//!   only the pipe, so it parks again forever: I4, stranded.
//! - `ResumeWithoutPublish`: the readied continuation completes the
//!   `read` with `EINTR` in host code without reaching the loaded lane's
//!   publication, so the guest sees an interrupted call and no handler: the
//!   protocol's `handler-runs` invariant.
//! - `PublishTwice`: the boundary publishes without taking the pending
//!   record, so the handler runs twice for one signal: `delivered-once`.

use std::vec::Vec;

use crate::explore::{Bound, Coverage, Protocol, explore, mutants_killed};
use crate::ledger::WaitLedger;
use crate::mutant;
use crate::{Class, Effects, InvariantId, ObjectId, OpKind, WaitId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mutant {
    KickOnlyLoaded,
    ProbeIgnoresSignal,
    ResumeWithoutPublish,
    PublishTwice,
}
crate::mutants!(Mutant {
    KickOnlyLoaded,
    ProbeIgnoresSignal,
    ResumeWithoutPublish,
    PublishTwice,
});
use crate::Mutant as _;

/// The host-signal wait a blocked continuation enrols on.
const SIGNAL: WaitId = WaitId::software(1);
const PUMP: usize = 0;
const ROOT: usize = 1;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Lane {
    /// Loaded, before its forwarded `read`.
    Loaded,
    /// Parked in the forwarded `read`: unbound, no loaded lane.
    Blocked,
    /// The continuation is ready and back in the loaded lane.
    Readied,
    /// The handler ran (the guest writes `T` and exits 0).
    Handled,
    /// The `read` returned without the handler (the guest exits 98).
    Interrupted,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct World {
    arrived: bool,
    /// `PROC_PENDING`: recorded and not yet taken by a publication.
    pending: bool,
    woken: bool,
    lane: Lane,
    deliveries: u8,
    /// The signal wait's revision: the pump wake advances it.
    revision: u64,
    /// Whether the root ever entered the forwarded `read` (coverage only).
    blocked_once: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Op {
    Arrive,
    Wake,
    Enter,
    Wait,
    Publish,
}

#[derive(Debug)]
pub(super) enum Violation {
    /// The guest's call ended with no handler although the signal arrived.
    HandlerSkipped,
    /// One host signal ran the handler more than once, or with none sent.
    DeliveredTwice,
    RevisionOverflow,
}

pub(super) struct BlockedRoot;

impl BlockedRoot {
    fn deliver(s: &mut World) {
        if !mutant::is(Mutant::PublishTwice) {
            s.pending = false;
        }
        s.deliveries += 1;
        s.lane = Lane::Handled;
    }
}

impl Protocol for BlockedRoot {
    type State = World;
    type Op = Op;
    type Violation = Violation;
    const NAME: &'static str = "host-signal-blocked-root";

    fn nonblocking(&self, _: Op) -> bool {
        false
    }

    fn init(&self) -> World {
        World {
            arrived: false,
            pending: false,
            woken: false,
            lane: Lane::Loaded,
            deliveries: 0,
            revision: 0,
            blocked_once: false,
        }
    }

    fn enabled(&self, s: &World, out: &mut Vec<Op>) {
        if !s.arrived {
            out.push(Op::Arrive);
        }
        if s.arrived && !s.woken {
            out.push(Op::Wake);
        }
        match s.lane {
            Lane::Loaded => out.push(Op::Enter),
            Lane::Blocked => out.push(Op::Wait),
            Lane::Readied => out.push(Op::Publish),
            // A duplicated record stays pending: the next boundary of a
            // handled root publishes it again.
            Lane::Handled if s.pending && s.deliveries < 2 => out.push(Op::Publish),
            Lane::Handled | Lane::Interrupted => {}
        }
    }

    fn actor(&self, op: Op) -> usize {
        match op {
            Op::Arrive | Op::Wake => PUMP,
            Op::Enter | Op::Wait | Op::Publish => ROOT,
        }
    }

    fn kind(&self, op: Op) -> OpKind {
        match op {
            Op::Arrive | Op::Enter | Op::Wait | Op::Publish => OpKind::Begin,
            Op::Wake if mutant::is(Mutant::KickOnlyLoaded) => OpKind::Finish(Effects::NONE),
            Op::Wake => OpKind::Finish(Effects::publish(SIGNAL)),
        }
    }

    fn step(&self, s: &mut World, op: Op, ledger: &mut WaitLedger) -> Result<Class, Violation> {
        Ok(match op {
            Op::Arrive => {
                s.arrived = true;
                s.pending = true;
                Class::Done
            }
            Op::Wake => {
                s.woken = true;
                if !mutant::is(Mutant::KickOnlyLoaded) {
                    let next = s
                        .revision
                        .checked_add(1)
                        .ok_or(Violation::RevisionOverflow)?;
                    s.revision = next;
                    ledger.advance_to(SIGNAL, next);
                    ledger.wake(SIGNAL);
                }
                Class::Done
            }
            Op::Enter => {
                if s.pending {
                    Self::deliver(s);
                } else {
                    s.lane = Lane::Blocked;
                    s.blocked_once = true;
                }
                Class::Done
            }
            Op::Wait => {
                // Enrolled at the epoch this step reads, then one probe.
                let observed = ledger.epoch(SIGNAL);
                if s.pending && !mutant::is(Mutant::ProbeIgnoresSignal) {
                    s.lane = if mutant::is(Mutant::ResumeWithoutPublish) {
                        Lane::Interrupted
                    } else {
                        Lane::Readied
                    };
                    Class::Done
                } else {
                    Class::NotNow(SIGNAL.at(observed))
                }
            }
            Op::Publish => {
                Self::deliver(s);
                Class::Done
            }
        })
    }

    fn check(&self, s: &World) -> Result<(), Violation> {
        if s.deliveries > u8::from(s.arrived) {
            return Err(Violation::DeliveredTwice);
        }
        if s.arrived && s.lane == Lane::Interrupted && s.deliveries == 0 {
            return Err(Violation::HandlerSkipped);
        }
        Ok(())
    }

    fn invariant(&self, violation: &Violation) -> &'static str {
        match violation {
            Violation::HandlerSkipped => "handler-runs",
            Violation::DeliveredTwice => "delivered-once",
            Violation::RevisionOverflow => "revision-overflow",
        }
    }

    fn reads(&self, _: &World, _: Op, _: ObjectId) -> bool {
        false
    }

    fn reached(&self, s: &World, ledger: &WaitLedger, coverage: &mut Coverage) {
        if s.lane == Lane::Handled && s.blocked_once {
            coverage.note("parked in the forwarded read, then handled");
        }
        if s.lane == Lane::Handled && !s.blocked_once {
            coverage.note("handled at a loaded boundary");
        }
        if ledger.parked(ROOT).is_some_and(|park| park.woken.is_some()) {
            coverage.note("parked, then woken by the pump");
        }
    }
}

/// Past the longest trace (arrive, enter, wait, wake, wait, publish).
const DEPTH: usize = 16;

/// The correct protocol's distinct states, closed. A pin: a change that
/// moves it must say why. First run: 15 states, 18 transitions, 2
/// quiescent (handled, with the wake before or after the publication).
const STATES: usize = 15;

#[test]
fn the_blocked_root_protocol_is_live_and_covers_both_deliveries() {
    let report = explore(&BlockedRoot, Bound::depth(DEPTH)).expect("the correct protocol holds");
    std::println!(
        "host-signal-blocked-root: {} states, {} transitions, {} quiescent; coverage {:?}",
        report.states,
        report.transitions,
        report.quiescent,
        report.coverage.shapes().collect::<Vec<_>>()
    );
    assert!(report.liveness_judged(), "{report:?}");
    for shape in [
        "parked in the forwarded read, then handled",
        "handled at a loaded boundary",
        "parked, then woken by the pump",
    ] {
        assert!(report.coverage.has(shape), "missing coverage: {shape}");
    }
    assert_eq!(report.states, STATES, "the known answer moved");
}

#[test]
fn each_blocked_root_mutant_dies_on_its_invariant() {
    let cases = [
        (
            Mutant::KickOnlyLoaded,
            Mutant::KickOnlyLoaded.name(),
            InvariantId::I1,
        ),
        (
            Mutant::ProbeIgnoresSignal,
            Mutant::ProbeIgnoresSignal.name(),
            InvariantId::I4,
        ),
        (
            Mutant::ResumeWithoutPublish,
            Mutant::ResumeWithoutPublish.name(),
            InvariantId::Protocol("handler-runs"),
        ),
        (
            Mutant::PublishTwice,
            Mutant::PublishTwice.name(),
            InvariantId::Protocol("delivered-once"),
        ),
    ];
    assert_eq!(cases.len(), Mutant::ALL.len());
    let found = mutants_killed(&cases, |which| {
        mutant::with(which, || explore(&BlockedRoot, Bound::depth(DEPTH)))
    })
    .unwrap_or_else(|why| panic!("{why}"));
    for counterexample in &found {
        std::println!("{counterexample:?}");
    }
}
