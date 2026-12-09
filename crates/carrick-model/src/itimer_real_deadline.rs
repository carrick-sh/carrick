//! A process `ITIMER_REAL` coming due while its member waits outside any
//! signal wait (#3821): blocked in `read` on an empty pipe, with no timer
//! lease of its own. The due point must still interrupt the wait.
//!
//! The protocol, with the production call each op stands for:
//!
//! - **`Arm`** (`setitimer`/`alarm`, `NativeProcessEntry::swap_real_timer`):
//!   stores the process's timer and publishes its due tick in the zone's
//!   process alarm word (`ZoneTables::publish_process_alarm`), which every
//!   vCPU's hardware timer arm reads (`ZoneTables::hardware_deadline`).
//! - **`Expire`** (a vCPU's timer interrupt, `ZoneTables::expire_timer`,
//!   either of two vCPUs): the due point passes; the first expiry to see the
//!   published due tick claims it, exactly once, and leaves it pending.
//! - **`Drain`** (that vCPU's signal-ingress drain,
//!   `NativeProcessRegistry::serve_process_alarms`): takes the pending claim,
//!   commits the due timer's expiry under the graph lock, enqueues SIGALRM
//!   and interrupts the chosen member's wait (`interrupt_member_wait`).
//! - **`Decide`** (the reader's wait decision): a pending SIGALRM ends the
//!   read with `EINTR`; otherwise it parks on the pipe.
//!
//! Seeded mutants, each must die:
//!
//! - `ArmWithoutZonePublish`: the due tick never reaches the hardware
//!   deadline, so no expiry claims it: I4, the reader sleeps forever.
//! - `ExpireWithoutClaim`: the expiry passes the due point without leaving
//!   it pending, so no drain raises it: I4.
//! - `DrainWithoutInterrupt`: SIGALRM is enqueued but the reader's wait is
//!   never woken while its decision would now answer: I1, a lost wakeup.

use std::vec::Vec;

use crate::explore::{Bound, Coverage, Protocol, explore, mutants_killed};
use crate::ledger::WaitLedger;
use crate::mutant;
use crate::{Class, Effects, InvariantId, ObjectId, OpKind, WaitId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mutant {
    ArmWithoutZonePublish,
    ExpireWithoutClaim,
    DrainWithoutInterrupt,
}
crate::mutants!(Mutant {
    ArmWithoutZonePublish,
    ExpireWithoutClaim,
    DrainWithoutInterrupt,
});
use crate::Mutant as _;

/// The pipe the reader is blocked on; only a write or an interrupt wakes it.
const PIPE: WaitId = WaitId::software(1);
const ARMER: usize = 0;
const CPU_A: usize = 1;
const CPU_B: usize = 2;
const READER: usize = 3;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Reader {
    Running,
    /// `read` returned `EINTR` after the handler ran.
    Interrupted,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct World {
    arm_done: bool,
    /// The process's `RealTimer` is stored (a one-shot).
    armed: bool,
    /// The zone's process alarm word holds its due tick.
    published: bool,
    /// A claimed expiry waits for a drain.
    claimed: bool,
    /// Each vCPU's timer passed the due point.
    expired: [bool; 2],
    /// SIGALRM sits in the process inbox.
    pending: bool,
    raised: u8,
    reader: Reader,
    pipe_revision: u64,
    parked_before_arm: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Op {
    Arm,
    Expire(usize),
    Drain,
    Decide,
}

#[derive(Debug)]
pub(super) enum Violation {
    DeliveredTwice,
    RevisionOverflow,
}

pub(super) struct RealDeadline;

impl Protocol for RealDeadline {
    type State = World;
    type Op = Op;
    type Violation = Violation;
    const NAME: &'static str = "itimer-real-deadline";

    fn nonblocking(&self, _: Op) -> bool {
        false
    }

    fn init(&self) -> World {
        World {
            arm_done: false,
            armed: false,
            published: false,
            claimed: false,
            expired: [false; 2],
            pending: false,
            raised: 0,
            reader: Reader::Running,
            pipe_revision: 0,
            parked_before_arm: false,
        }
    }

    fn enabled(&self, s: &World, out: &mut Vec<Op>) {
        if !s.arm_done {
            out.push(Op::Arm);
        }
        // Each vCPU's timer passes the due point once, in any order.
        for cpu in 0..2 {
            if s.arm_done && !s.expired[cpu] {
                out.push(Op::Expire(cpu));
            }
        }
        if s.claimed {
            out.push(Op::Drain);
        }
        if s.reader == Reader::Running {
            out.push(Op::Decide);
        }
    }

    fn actor(&self, op: Op) -> usize {
        match op {
            Op::Arm => ARMER,
            Op::Expire(0) => CPU_A,
            Op::Expire(_) | Op::Drain => CPU_B,
            Op::Decide => READER,
        }
    }

    fn kind(&self, op: Op) -> OpKind {
        match op {
            Op::Decide => OpKind::Begin,
            Op::Drain if !mutant::is(Mutant::DrainWithoutInterrupt) => {
                OpKind::Finish(Effects::publish(PIPE))
            }
            Op::Arm | Op::Expire(_) | Op::Drain => OpKind::Finish(Effects::NONE),
        }
    }

    fn step(&self, s: &mut World, op: Op, ledger: &mut WaitLedger) -> Result<Class, Violation> {
        Ok(match op {
            Op::Arm => {
                s.arm_done = true;
                s.armed = true;
                if ledger.parked(READER).is_some() {
                    s.parked_before_arm = true;
                }
                s.published = !mutant::is(Mutant::ArmWithoutZonePublish);
                Class::Done
            }
            Op::Expire(cpu) => {
                s.expired[cpu] = true;
                // The claim clears the published word: one claim per due tick.
                if s.published && !mutant::is(Mutant::ExpireWithoutClaim) {
                    s.published = false;
                    s.claimed = true;
                }
                Class::Done
            }
            Op::Drain => {
                s.claimed = false;
                // Expiry and disarm commit under the graph lock.
                if s.armed {
                    s.armed = false;
                    s.pending = true;
                    s.raised += 1;
                    if !mutant::is(Mutant::DrainWithoutInterrupt) {
                        s.pipe_revision = s
                            .pipe_revision
                            .checked_add(1)
                            .ok_or(Violation::RevisionOverflow)?;
                        ledger.advance_to(PIPE, s.pipe_revision);
                        ledger.wake(PIPE);
                    }
                }
                Class::Done
            }
            Op::Decide => {
                if s.pending {
                    s.pending = false;
                    s.reader = Reader::Interrupted;
                    return Ok(Class::Done);
                }
                Class::NotNow(PIPE.at(ledger.epoch(PIPE)))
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

    fn reached(&self, s: &World, _: &WaitLedger, coverage: &mut Coverage) {
        if s.reader == Reader::Interrupted && s.parked_before_arm {
            coverage.note("blocked in read before the arm, interrupted at the due point");
        }
        if s.reader == Reader::Interrupted && s.expired == [true, true] {
            coverage.note("both vCPUs expired the due point, one raise");
        }
    }
}

const DEPTH: usize = 16;

/// The correct protocol's distinct states, closed. A pin: a change that
/// moves it must say why. First run: 29 states, 47 transitions, 2 quiescent.
const STATES: usize = 29;

#[test]
fn the_real_deadline_protocol_is_live_and_raises_once() {
    let report = explore(&RealDeadline, Bound::depth(DEPTH)).expect("the correct protocol holds");
    std::println!(
        "itimer-real-deadline: {} states, {} transitions, {} quiescent; coverage {:?}",
        report.states,
        report.transitions,
        report.quiescent,
        report.coverage.shapes().collect::<Vec<_>>()
    );
    assert!(report.liveness_judged(), "{report:?}");
    for shape in [
        "blocked in read before the arm, interrupted at the due point",
        "both vCPUs expired the due point, one raise",
    ] {
        assert!(report.coverage.has(shape), "missing coverage: {shape}");
    }
    assert_eq!(report.states, STATES, "the known answer moved");
}

#[test]
fn each_real_deadline_mutant_dies_on_its_invariant() {
    let cases = [
        (
            Mutant::ArmWithoutZonePublish,
            Mutant::ArmWithoutZonePublish.name(),
            InvariantId::I4,
        ),
        (
            Mutant::ExpireWithoutClaim,
            Mutant::ExpireWithoutClaim.name(),
            InvariantId::I4,
        ),
        (
            Mutant::DrainWithoutInterrupt,
            Mutant::DrainWithoutInterrupt.name(),
            InvariantId::I1,
        ),
    ];
    assert_eq!(cases.len(), Mutant::ALL.len());
    let found = mutants_killed(&cases, |which| {
        mutant::with(which, || explore(&RealDeadline, Bound::depth(DEPTH)))
    })
    .unwrap_or_else(|why| panic!("{why}"));
    for counterexample in &found {
        std::println!("{counterexample:?}");
    }
}
