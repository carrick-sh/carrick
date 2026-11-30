//! A native fault's supply selection, from its publication on the faulting
//! CPU's lane to the host's intake (#3393, #3398 review P0-3).
//!
//! The selection is a linear value: minted on the lane of the CPU the thread
//! faults on, moved into the request's own reply slot before the thread
//! leaves that CPU, and taken once by the host from the reply. Every path
//! that leaves the CPU without a published request withdraws it, and the
//! rerun selects again on whichever CPU the thread then runs on.
//!
//! The protocol, with the production call each op stands for:
//!
//! - **`Fault`** (the shared fault policy, `carrick_el1::fault`
//!   `dispatch_classified_fault`'s `NeedsSupply` arm): select a COW supply
//!   window and publish it on this CPU's lane (`publish_cow_fault_selection`)
//!   with a fresh transfer sequence.
//! - **`Bind`** (`prepare_service_inner`: `LaneFaultSelection::bind_into`):
//!   with the member's admission free, move the selection from the lane into
//!   the request's reply slot. With it held (the member-phase
//!   `has_member_wait` or `FallibleBox::try_reserve`: `Busy`), the
//!   preparation fails before the bind; the selection is withdrawn
//!   (`cancel_unpublished_fault`) and the thread waits on the release.
//! - **`Publish`** (the publication-phase `has_member_wait`, then the
//!   service cell's publication and park): with admission free, publish the
//!   request and park off the CPU. With it held, the reply box is dropped
//!   with the selection in it, and the thread waits on the release.
//! - **`Wait`** (the contended preparation's wait on the holder's release):
//!   enrol, probe once; when free, the fault reruns from `Fault`.
//! - **`Migrate`**: a thread off its CPU (waiting or parked) resumes on the
//!   other CPU.
//! - **`Release`** (the member admission's holder releasing it), and
//!   **`Acquire`** (the holder taking it once more), so a preparation can
//!   meet it before the bind, after it, or not at all.
//! - **`Successor`**: another thread faults on CPU A once the first thread
//!   is off it, and publishes its own selection on A's lane.
//! - **`Claim`** (the host's intake on some CPU:
//!   `ServiceTicket::take_fault_selection` from the reply slot): takes the
//!   exact selection; anything else is `Stale`, a broken invariant.
//!
//! Known bad constructions, each a seeded mutant that must die:
//!
//! - `SkipBind` (main before #3398, #3393): the request parks with its
//!   selection still on the lane: an orphan on a CPU the thread left.
//! - `KeepOnBusy` (#3398 head `de3861d24`, `begin_service_inner`'s adapter
//!   arm): a `Busy` before the bind keeps the selection on the lane across
//!   the yield: the same orphan.
//! - `RetryOldSequence` (the same head's retry after a `Busy` past the
//!   bind): the rerun reuses the dropped selection's sequence instead of
//!   selecting again: the bind finds nothing, `Stale`, which the runtime
//!   sends to `invalid_completion`: contention turned fatal.
//! - `TakeFromLane` (the host before #3398, #3326): the intake reads the
//!   claiming CPU's lane, not the reply.

use std::vec::Vec;

use crate::explore::{Bound, Coverage, Protocol, explore, mutants_killed};
use crate::ledger::WaitLedger;
use crate::mutant;
use crate::{Class, Effects, InvariantId, ObjectId, OpKind, WaitId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mutant {
    SkipBind,
    KeepOnBusy,
    RetryOldSequence,
    TakeFromLane,
}
crate::mutants!(Mutant {
    SkipBind,
    KeepOnBusy,
    RetryOldSequence,
    TakeFromLane,
});
use crate::Mutant as _;

/// The member admission's release a contended preparation waits on.
const MEMBER: WaitId = WaitId::software(1);
const THREAD: usize = 0;
const SUCCESSOR: usize = 1;
const HOLDER: usize = 2;
const HOST: usize = 3;

/// CPU A (index 0), where the thread first faults, and CPU B (index 1).
const CPU_A: usize = 0;
/// The CPU the host claims on: not the selecting one.
const CLAIM_CPU: usize = 1;

/// Who published a lane or reply selection, and its transfer sequence.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Selection {
    owner: usize,
    sequence: u8,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Phase {
    /// On its CPU, about to fault (again).
    Running,
    /// Selected on its CPU's lane, preparing its request.
    Selected(u8),
    /// Its selection is in the reply slot; the request is not yet published.
    Bound(u8),
    /// Off its CPU, waiting on the member release. `Some` only under
    /// `RetryOldSequence`: the sequence the rerun wrongly reuses.
    Contended(Option<u8>),
    /// Off its CPU, its request published.
    Parked(u8),
    /// The host supplied its fault.
    Supplied,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct World {
    cpu: usize,
    phase: Phase,
    lanes: [Option<Selection>; 2],
    reply: Option<Selection>,
    next_sequence: u8,
    member_held: bool,
    reacquired: bool,
    revision: u64,
    migrated: bool,
    successor_ran: bool,
    supplies: u8,
    /// Coverage only.
    contended_before_bind: bool,
    contended_after_bind: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Op {
    Fault,
    Bind,
    Publish,
    Wait,
    Migrate,
    Release,
    Acquire,
    Successor,
    Claim,
}

#[derive(Debug)]
pub(super) enum Violation {
    /// A lane holds the thread's selection while the thread is not on that
    /// CPU preparing it.
    Orphan,
    /// A fault met a lane another selection still occupies: the guest would
    /// see `SIGSEGV` for contention.
    Occupied,
    /// One fault was supplied twice.
    SuppliedTwice,
    SequenceOverflow,
    RevisionOverflow,
}

pub(super) struct SelectionCustody;

impl SelectionCustody {
    /// The off-CPU wait after a contended preparation.
    fn contend(s: &mut World, retained: Option<u8>) {
        s.phase = Phase::Contended(retained);
    }
}

impl Protocol for SelectionCustody {
    type State = World;
    type Op = Op;
    type Violation = Violation;
    const NAME: &'static str = "fault-selection-custody";

    fn nonblocking(&self, _: Op) -> bool {
        false
    }

    fn init(&self) -> World {
        World {
            cpu: CPU_A,
            phase: Phase::Running,
            lanes: [None, None],
            reply: None,
            next_sequence: 1,
            member_held: true,
            reacquired: false,
            revision: 0,
            migrated: false,
            successor_ran: false,
            supplies: 0,
            contended_before_bind: false,
            contended_after_bind: false,
        }
    }

    fn enabled(&self, s: &World, out: &mut Vec<Op>) {
        match s.phase {
            Phase::Running => out.push(Op::Fault),
            Phase::Selected(_) => out.push(Op::Bind),
            Phase::Bound(_) => out.push(Op::Publish),
            Phase::Contended(_) => out.push(Op::Wait),
            Phase::Parked(_) => out.push(Op::Claim),
            Phase::Supplied => {}
        }
        let off_cpu = matches!(s.phase, Phase::Contended(_) | Phase::Parked(_));
        if off_cpu && !s.migrated {
            out.push(Op::Migrate);
        }
        if s.member_held {
            out.push(Op::Release);
        } else if !s.reacquired {
            out.push(Op::Acquire);
        }
        // The successor runs on A once the thread is not on A.
        let thread_on_a = s.cpu == CPU_A && !off_cpu && s.phase != Phase::Supplied;
        if !s.successor_ran && !thread_on_a {
            out.push(Op::Successor);
        }
    }

    fn actor(&self, op: Op) -> usize {
        match op {
            Op::Fault | Op::Bind | Op::Publish | Op::Wait | Op::Migrate => THREAD,
            Op::Successor => SUCCESSOR,
            Op::Release | Op::Acquire => HOLDER,
            Op::Claim => HOST,
        }
    }

    fn kind(&self, op: Op) -> OpKind {
        match op {
            Op::Release => OpKind::Finish(Effects::publish(MEMBER)),
            _ => OpKind::Begin,
        }
    }

    fn step(&self, s: &mut World, op: Op, ledger: &mut WaitLedger) -> Result<Class, Violation> {
        Ok(match op {
            Op::Fault => {
                if s.lanes[s.cpu].is_some() {
                    return Err(Violation::Occupied);
                }
                let sequence = s.next_sequence;
                s.next_sequence = sequence.checked_add(1).ok_or(Violation::SequenceOverflow)?;
                s.lanes[s.cpu] = Some(Selection {
                    owner: THREAD,
                    sequence,
                });
                s.phase = Phase::Selected(sequence);
                Class::Done
            }
            Op::Bind => {
                let Phase::Selected(sequence) = s.phase else {
                    return Ok(Class::Broken);
                };
                let exact = Some(Selection {
                    owner: THREAD,
                    sequence,
                });
                if s.lanes[s.cpu] != exact {
                    // `lane_selection` finds nothing: `Stale`.
                    return Ok(Class::Broken);
                }
                if s.member_held {
                    s.contended_before_bind = true;
                    if !mutant::is(Mutant::KeepOnBusy) {
                        s.lanes[s.cpu] = None;
                    }
                    Self::contend(s, None);
                    return Ok(Class::Done);
                }
                if !mutant::is(Mutant::SkipBind) {
                    s.lanes[s.cpu] = None;
                    s.reply = exact;
                }
                s.phase = Phase::Bound(sequence);
                Class::Done
            }
            Op::Publish => {
                let Phase::Bound(sequence) = s.phase else {
                    return Ok(Class::Broken);
                };
                if s.member_held {
                    // The reply box drops with the selection in it.
                    s.contended_after_bind = true;
                    s.reply = None;
                    let retained = mutant::is(Mutant::RetryOldSequence).then_some(sequence);
                    Self::contend(s, retained);
                    return Ok(Class::Done);
                }
                s.phase = Phase::Parked(sequence);
                Class::Done
            }
            Op::Wait => {
                let observed = ledger.epoch(MEMBER);
                if s.member_held {
                    Class::NotNow(MEMBER.at(observed))
                } else {
                    let Phase::Contended(retained) = s.phase else {
                        return Ok(Class::Broken);
                    };
                    s.phase = match (retained, mutant::is(Mutant::KeepOnBusy)) {
                        // The rerun reuses the dropped sequence.
                        (Some(sequence), _) => Phase::Selected(sequence),
                        // The kept lane selection is retried on whatever
                        // CPU the thread now runs on.
                        (None, true) => match s.lanes[CPU_A] {
                            Some(kept) if kept.owner == THREAD => Phase::Selected(kept.sequence),
                            _ => Phase::Running,
                        },
                        // Correct: the fault reruns and selects again.
                        (None, false) => Phase::Running,
                    };
                    Class::Done
                }
            }
            Op::Migrate => {
                s.cpu = 1 - s.cpu;
                s.migrated = true;
                Class::Done
            }
            Op::Release => {
                s.member_held = false;
                let next = s
                    .revision
                    .checked_add(1)
                    .ok_or(Violation::RevisionOverflow)?;
                s.revision = next;
                ledger.advance_to(MEMBER, next);
                ledger.wake(MEMBER);
                Class::Done
            }
            Op::Acquire => {
                s.member_held = true;
                s.reacquired = true;
                Class::Done
            }
            Op::Successor => {
                s.successor_ran = true;
                if s.lanes[CPU_A].is_some() {
                    return Err(Violation::Occupied);
                }
                // Its own selection is published and bound off the lane
                // within its own fault: the lane is empty again after it.
                Class::Done
            }
            Op::Claim => {
                let Phase::Parked(sequence) = s.phase else {
                    return Ok(Class::Broken);
                };
                let exact = Some(Selection {
                    owner: THREAD,
                    sequence,
                });
                let slot = if mutant::is(Mutant::TakeFromLane) {
                    &mut s.lanes[CLAIM_CPU]
                } else {
                    &mut s.reply
                };
                if *slot != exact {
                    // `take_fault_selection`: `Stale`.
                    return Ok(Class::Broken);
                }
                *slot = None;
                s.supplies += 1;
                s.phase = Phase::Supplied;
                Class::Done
            }
        })
    }

    fn check(&self, s: &World) -> Result<(), Violation> {
        for (cpu, lane) in s.lanes.iter().enumerate() {
            let held = lane.is_some_and(|selection| selection.owner == THREAD);
            let preparing = s.cpu == cpu && matches!(s.phase, Phase::Selected(_));
            if held && !preparing {
                return Err(Violation::Orphan);
            }
        }
        if s.supplies > 1 {
            return Err(Violation::SuppliedTwice);
        }
        Ok(())
    }

    fn invariant(&self, violation: &Violation) -> &'static str {
        match violation {
            Violation::Orphan => "no-orphan",
            Violation::Occupied => "lane-free",
            Violation::SuppliedTwice => "supplied-once",
            Violation::SequenceOverflow => "sequence-overflow",
            Violation::RevisionOverflow => "revision-overflow",
        }
    }

    fn reads(&self, _: &World, _: Op, _: ObjectId) -> bool {
        false
    }

    fn reached(&self, s: &World, _: &WaitLedger, coverage: &mut Coverage) {
        if s.phase != Phase::Supplied {
            return;
        }
        if s.contended_before_bind {
            coverage.note("contended before the bind, reselected, supplied");
        }
        if s.contended_after_bind {
            coverage.note("contended after the bind, reselected, supplied");
        }
        if s.migrated {
            coverage.note("resumed on the other CPU, supplied");
        }
        if s.successor_ran {
            coverage.note("a successor faulted on the vacated lane");
        }
        if !s.contended_before_bind && !s.contended_after_bind {
            coverage.note("uncontended, supplied");
        }
    }
}

/// Past the longest trace: fault, bind (contended), migrate, successor,
/// release, wait, fault, bind, publish, claim, plus the after-bind rerun.
const DEPTH: usize = 24;

/// The correct protocol's distinct states, closed. A pin: a change that
/// moves it must say why. First run: 243 states, 453 transitions, 10
/// quiescent, every one supplied.
const STATES: usize = 243;

#[test]
fn the_selection_custody_protocol_is_live_and_covers_each_rerun() {
    let report =
        explore(&SelectionCustody, Bound::depth(DEPTH)).expect("the correct protocol holds");
    std::println!(
        "fault-selection-custody: {} states, {} transitions, {} quiescent; coverage {:?}",
        report.states,
        report.transitions,
        report.quiescent,
        report.coverage.shapes().collect::<Vec<_>>()
    );
    assert!(report.liveness_judged(), "{report:?}");
    for shape in [
        "contended before the bind, reselected, supplied",
        "contended after the bind, reselected, supplied",
        "resumed on the other CPU, supplied",
        "a successor faulted on the vacated lane",
        "uncontended, supplied",
    ] {
        assert!(report.coverage.has(shape), "missing coverage: {shape}");
    }
    assert_eq!(report.states, STATES, "the known answer moved");
}

#[test]
fn each_selection_custody_mutant_dies_on_its_invariant() {
    let cases = [
        (
            Mutant::SkipBind,
            Mutant::SkipBind.name(),
            InvariantId::Protocol("no-orphan"),
        ),
        (
            Mutant::KeepOnBusy,
            Mutant::KeepOnBusy.name(),
            InvariantId::Protocol("no-orphan"),
        ),
        (
            Mutant::RetryOldSequence,
            Mutant::RetryOldSequence.name(),
            InvariantId::I5,
        ),
        (
            Mutant::TakeFromLane,
            Mutant::TakeFromLane.name(),
            InvariantId::I5,
        ),
    ];
    assert_eq!(cases.len(), Mutant::ALL.len());
    let found = mutants_killed(&cases, |which| {
        mutant::with(which, || explore(&SelectionCustody, Bound::depth(DEPTH)))
    })
    .unwrap_or_else(|why| panic!("{why}"));
    for counterexample in &found {
        std::println!("{counterexample:?}");
    }
}
