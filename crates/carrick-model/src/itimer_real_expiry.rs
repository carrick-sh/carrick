//! A process `ITIMER_REAL` expiring while a member waits in `pause` (#2876).
//!
//! The timer expiry is a new wait cause. The protocol, with the production
//! call each op stands for (`carrick-el1-linux` `native_process_runtime.rs`):
//!
//! - **`Arm`** (another member's `setitimer`/`alarm`,
//!   `NativeProcessEntry::swap_real_timer`): stores the due point in the
//!   process's resources, then publishes the process signal channel, so a
//!   member already parked re-decides.
//! - **`Expire`** (the slot timer IRQ, `ZoneTables::expire_timer`): the due
//!   point passes. A park whose timer lease covers it is woken: the lease is
//!   the wait cause.
//! - **`Decide`** (the waiter's decision, `park_signal_wait`): raise a due
//!   timer's SIGALRM first (`fire_due_real_timer`, which disarms a one-shot
//!   under the graph lock); a pending SIGALRM ends `pause` with `EINTR`
//!   after its handler. Otherwise park: on the timer lease while a timer is
//!   armed (the lease covers its due point), else on the channel.
//!
//! Known bad constructions, each a seeded mutant that must die:
//!
//! - `ArmWithoutPublish`: arming does not publish the channel, so a member
//!   that parked before the arm never re-parks on a lease: I1, lost wakeup.
//! - `LeaseIgnoresTimer`: the park's lease covers only the wait's own
//!   deadline (none for `pause`), so the expiry wakes nobody: I1.
//! - `FireWithoutDisarm`: raising SIGALRM leaves the one-shot armed, so one
//!   expiry raises it twice: `delivered-once`.

use std::vec::Vec;

use crate::explore::{Bound, Coverage, Protocol, explore, mutants_killed};
use crate::ledger::WaitLedger;
use crate::mutant;
use crate::{Class, Effects, InvariantId, ObjectId, OpKind, WaitId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mutant {
    ArmWithoutPublish,
    LeaseIgnoresTimer,
    FireWithoutDisarm,
}
crate::mutants!(Mutant {
    ArmWithoutPublish,
    LeaseIgnoresTimer,
    FireWithoutDisarm,
});
use crate::Mutant as _;

/// The process signal channel a signal wait parks on.
const CHANNEL: WaitId = WaitId::software(1);
/// The parked record's timer lease: its expiry is the new wait cause.
const LEASE: WaitId = WaitId::software(2);
const ARMER: usize = 0;
const CLOCK: usize = 1;
const WAITER: usize = 2;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Waiter {
    Running,
    /// `pause` returned `EINTR` after the handler ran.
    Interrupted,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct World {
    /// `Arm` ran (one arm per run).
    arm_done: bool,
    /// The process's `RealTimer` is stored.
    armed: bool,
    /// The due point has passed.
    due: bool,
    /// SIGALRM sits in the process inbox.
    pending: bool,
    raised: u8,
    waiter: Waiter,
    channel_revision: u64,
    lease_revision: u64,
    parked_before_arm: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Op {
    Arm,
    Expire,
    Decide,
}

#[derive(Debug)]
pub(super) enum Violation {
    /// One expiry of a one-shot timer raised SIGALRM more than once.
    DeliveredTwice,
    RevisionOverflow,
}

pub(super) struct RealExpiry;

fn bump(revision: &mut u64, wait: WaitId, ledger: &mut WaitLedger) -> Result<(), Violation> {
    *revision = revision.checked_add(1).ok_or(Violation::RevisionOverflow)?;
    ledger.advance_to(wait, *revision);
    ledger.wake(wait);
    Ok(())
}

impl Protocol for RealExpiry {
    type State = World;
    type Op = Op;
    type Violation = Violation;
    const NAME: &'static str = "itimer-real-expiry";

    fn nonblocking(&self, _: Op) -> bool {
        false
    }

    fn init(&self) -> World {
        World {
            arm_done: false,
            armed: false,
            due: false,
            pending: false,
            raised: 0,
            waiter: Waiter::Running,
            channel_revision: 0,
            lease_revision: 0,
            parked_before_arm: false,
        }
    }

    fn enabled(&self, s: &World, out: &mut Vec<Op>) {
        if !s.arm_done {
            out.push(Op::Arm);
        }
        if s.armed && !s.due {
            out.push(Op::Expire);
        }
        // A woken park re-runs its decision; a timer left armed by a
        // mutant keeps it deciding until the second raise is seen.
        if s.waiter == Waiter::Running || (s.waiter == Waiter::Interrupted && s.armed && s.due) {
            out.push(Op::Decide);
        }
    }

    fn actor(&self, op: Op) -> usize {
        match op {
            Op::Arm => ARMER,
            Op::Expire => CLOCK,
            Op::Decide => WAITER,
        }
    }

    fn kind(&self, op: Op) -> OpKind {
        match op {
            Op::Decide => OpKind::Begin,
            Op::Arm if mutant::is(Mutant::ArmWithoutPublish) => OpKind::Finish(Effects::NONE),
            Op::Arm => OpKind::Finish(Effects::publish(CHANNEL)),
            Op::Expire => OpKind::Finish(Effects::publish(LEASE)),
        }
    }

    fn step(&self, s: &mut World, op: Op, ledger: &mut WaitLedger) -> Result<Class, Violation> {
        Ok(match op {
            Op::Arm => {
                s.arm_done = true;
                s.armed = true;
                if ledger.parked(WAITER).is_some() {
                    s.parked_before_arm = true;
                }
                if !mutant::is(Mutant::ArmWithoutPublish) {
                    bump(&mut s.channel_revision, CHANNEL, ledger)?;
                }
                Class::Done
            }
            Op::Expire => {
                s.due = true;
                bump(&mut s.lease_revision, LEASE, ledger)?;
                Class::Done
            }
            Op::Decide => {
                if s.armed && s.due {
                    s.pending = true;
                    s.raised += 1;
                    if !mutant::is(Mutant::FireWithoutDisarm) {
                        s.armed = false;
                    }
                }
                if s.pending {
                    s.pending = false;
                    s.waiter = Waiter::Interrupted;
                    return Ok(Class::Done);
                }
                // "Not now" changes nothing: the ledger records the park.
                if s.armed && !mutant::is(Mutant::LeaseIgnoresTimer) {
                    Class::NotNow(LEASE.at(ledger.epoch(LEASE)))
                } else {
                    Class::NotNow(CHANNEL.at(ledger.epoch(CHANNEL)))
                }
            }
        })
    }

    fn check(&self, s: &World) -> Result<(), Violation> {
        if s.raised > 1 {
            return Err(Violation::DeliveredTwice);
        }
        Ok(())
    }

    fn invariant(&self, violation: &Violation) -> &'static str {
        match violation {
            Violation::DeliveredTwice => "delivered-once",
            Violation::RevisionOverflow => "revision-overflow",
        }
    }

    fn reads(&self, _: &World, _: Op, _: ObjectId) -> bool {
        false
    }

    fn reached(&self, s: &World, ledger: &WaitLedger, coverage: &mut Coverage) {
        if s.waiter == Waiter::Interrupted && s.parked_before_arm {
            coverage.note("parked before the arm, re-parked on the lease, interrupted");
        }
        if s.waiter == Waiter::Interrupted && !s.parked_before_arm {
            coverage.note("armed before the pause, interrupted");
        }
        if ledger
            .parked(WAITER)
            .is_some_and(|park| park.woken.is_some())
        {
            coverage.note("parked, then woken");
        }
    }
}

const DEPTH: usize = 16;

/// The correct protocol's distinct states, closed. A pin: a change that
/// moves it must say why. First run: 12 states, 13 transitions, 2
/// quiescent (interrupted, armed before or after the waiter parked).
const STATES: usize = 12;

#[test]
fn the_real_expiry_protocol_is_live_and_covers_both_orders() {
    let report = explore(&RealExpiry, Bound::depth(DEPTH)).expect("the correct protocol holds");
    std::println!(
        "itimer-real-expiry: {} states, {} transitions, {} quiescent; coverage {:?}",
        report.states,
        report.transitions,
        report.quiescent,
        report.coverage.shapes().collect::<Vec<_>>()
    );
    assert!(report.liveness_judged(), "{report:?}");
    for shape in [
        "parked before the arm, re-parked on the lease, interrupted",
        "armed before the pause, interrupted",
        "parked, then woken",
    ] {
        assert!(report.coverage.has(shape), "missing coverage: {shape}");
    }
    assert_eq!(report.states, STATES, "the known answer moved");
}

#[test]
fn each_real_expiry_mutant_dies_on_its_invariant() {
    let cases = [
        (
            Mutant::ArmWithoutPublish,
            Mutant::ArmWithoutPublish.name(),
            InvariantId::I1,
        ),
        (
            Mutant::LeaseIgnoresTimer,
            Mutant::LeaseIgnoresTimer.name(),
            InvariantId::I1,
        ),
        (
            Mutant::FireWithoutDisarm,
            Mutant::FireWithoutDisarm.name(),
            InvariantId::Protocol("delivered-once"),
        ),
    ];
    assert_eq!(cases.len(), Mutant::ALL.len());
    let found = mutants_killed(&cases, |which| {
        mutant::with(which, || explore(&RealExpiry, Bound::depth(DEPTH)))
    })
    .unwrap_or_else(|why| panic!("{why}"));
    for counterexample in &found {
        std::println!("{counterexample:?}");
    }
}
