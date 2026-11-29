//! The ring-owned run root's start and exit (#3368, the owner's decision of
//! 2026-11-29: the ARM root becomes ring-owned, as x86's root and every fork
//! child already are). The shared runtime owns the root from boot to its
//! `RootExit` crossing. No host thread retires a member, nothing forwards the
//! root's exec to the host, and the run ends only after its last member has
//! left.
//!
//! The protocol, with the production call each op stands for:
//!
//! - **`Boot`** (carrier, before the first vCPU entry; today x86
//!   `native_process.rs` `admit_root`): admits the root once, in the shared
//!   registry (`NativeProcessRuntime::admit_fresh_root`, then
//!   `admit_thread_stock`, then `register_root`), with a live count of
//!   exactly one leader.
//! - **`Clone(t)`** (`lifecycle::prepare_thread_birth` over the stock): a
//!   member stocks one sibling. It is born entryless: in stock, never
//!   entered. Without stock it waits on the stock's release ("not now").
//! - **`Enter(t)`** (the scheduler's first switch-in of the born member).
//! - **`Block(t)`, then `Wait(t)`** (a worker's futex wait that only the
//!   group's close ends): "not now" on the member's wait; the closing group
//!   wakes it, and its rerun retires it.
//! - **`RawExit(t)`** (a non-last thread's raw `exit`, `retire_thread_verdict`):
//!   the member leaves; the group lives on.
//! - **`ExitGroup(t)`** (`exit_with_status` → `begin_closing`): the caller
//!   becomes the closing owner, wakes every parked member and kicks every
//!   running one.
//! - **`Checkpoint(t)`** (a running member's next boundary under a closing
//!   group, `retire_closing_member`): it retires itself in ring.
//! - **`Close(t)`** (the closing owner's `park_pending_exit`): while any other
//!   member is live it waits on the members' release; it retires an
//!   entryless member itself (`retire_entryless_member`, the
//!   `EntrylessRetirement::Ring` arm); when it is alone it retires, publishes
//!   the root's wait status (`root_exit = Some`, never `retire_mm`: the root
//!   has no fork stock) and owes the crossing.
//! - **`Cross(t)`** (`take_root_exit`, then `cross(CarrierCrossing::RootExit)`):
//!   the run's one `RootExit`, with the group's status.
//! - **`Exec`** (the root's `execve` through the native exec service, as x86
//!   serves it): the successor's address space replaces the root's in the
//!   registry in one adoption.
//! - **`RunEnd`** (the host's run loop): waits for the crossing.
//!
//! Known bad constructions, each a seeded mutant that must die:
//!
//! - `RootExitEndsRun` (ARM's `root_exit_ends_run() == true`, D6): the
//!   closing owner crosses without waiting for its siblings, so the run ends
//!   with a member live: `run-ends-last`.
//! - `EntrylessToHost` (ARM's default `EntrylessRetirement::HostThread`,
//!   D7): an entryless member's retirement is routed to a host thread that a
//!   ring-owned root does not have, so the closing owner waits forever: I4.
//! - `ExtraLeaderCount` (x86's bootstrap "temporary extra leader count",
//!   D15, if admission does not normalise it): the live count never reaches
//!   zero: I4.
//! - `AdmitWithoutStock` (ARM's lazy admission, D9, which admits no thread
//!   stock): a clone waits on stock nobody releases: I4.
//! - `HostForwardExec` (`RootExecServer::HostForward`, D5): the host rebuilds
//!   the root's address space while the ring's registry keeps the old one:
//!   `one-custody`.
//! - `CloseMissesParkedMember`: the closing group kicks running members but
//!   does not wake a parked one: I1 (its rerun would now answer).
//! - `RootRetiresForkStock`: the root's exit also runs the child's
//!   `retire_mm`, so its address space is retired twice (once there, once
//!   by the carrier's `RootExit` teardown): `root-mm-once`.
//! - `CrossTwice`: the boundary reads the root's status without taking it,
//!   so a second boundary crosses again: `cross-once`.
//! - `CrossWithMemberStatus`: the crossing carries the last member's own
//!   status instead of the group's: `status-exact`.

use std::vec::Vec;

use crate::explore::{Bound, Coverage, Protocol, explore, mutants_killed};
use crate::ledger::WaitLedger;
use crate::mutant;
use crate::{Class, Effects, InvariantId, ObjectId, OpKind, WaitId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mutant {
    RootExitEndsRun,
    EntrylessToHost,
    ExtraLeaderCount,
    AdmitWithoutStock,
    HostForwardExec,
    CloseMissesParkedMember,
    RootRetiresForkStock,
    CrossTwice,
    CrossWithMemberStatus,
}
crate::mutants!(Mutant {
    RootExitEndsRun,
    EntrylessToHost,
    ExtraLeaderCount,
    AdmitWithoutStock,
    HostForwardExec,
    CloseMissesParkedMember,
    RootRetiresForkStock,
    CrossTwice,
    CrossWithMemberStatus,
});
use crate::Mutant as _;

/// The members' release: a member leaving publishes it.
const MEMBERS: WaitId = WaitId::software(1);
/// The run's end: the `RootExit` crossing publishes it.
const RUN_END: WaitId = WaitId::software(2);
/// The thread stock's release (nobody publishes it in a correct run: the
/// root is admitted with its stock).
const STOCK: WaitId = WaitId::software(3);
/// Member `t`'s own futex wait: the closing group publishes it.
const fn futex(t: usize) -> WaitId {
    WaitId::software(4 + t as u64)
}

const THREADS: usize = 2;
const LEADER: usize = 0;
const CARRIER: usize = THREADS;
const HOST: usize = THREADS + 1;

/// The group status `exit_group` carries, and a member's own raw status.
const GROUP_STATUS: u8 = 7;
const MEMBER_STATUS: u8 = 0;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Member {
    Unborn,
    /// In stock, never entered (an entryless member).
    Born,
    Running,
    /// Parked in its futex wait.
    Parked,
    /// The closing owner, waiting for its siblings.
    Closing,
    /// Alone and retired; its crossing is owed.
    Owing,
    Retired,
    /// Handed to a host thread (the `EntrylessToHost` mutant only).
    HostOwed,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct World {
    admitted: u8,
    stock: bool,
    live: u8,
    members: [Member; THREADS],
    closing: bool,
    /// The root's published wait status (`root_exit`).
    root_exit: Option<u8>,
    crossings: u8,
    crossed_status: Option<u8>,
    /// The ring registry's address-space generation for the root, and the
    /// live one the CPU runs.
    registry_mm: u8,
    live_mm: u8,
    mm_retired: u8,
    execs: u8,
    run_ended: bool,
    revision: [u64; 3],
    futex_revision: [u64; THREADS],
    /// Coverage only.
    exiter: Option<usize>,
    raw_exited: bool,
    entryless_at_close: bool,
    parked_at_close: bool,
    running_at_close: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Op {
    Boot,
    Clone(usize),
    Enter(usize),
    Block(usize),
    Wait(usize),
    RawExit(usize),
    ExitGroup(usize),
    Checkpoint(usize),
    Close(usize),
    Cross(usize),
    Exec,
    RunEnd,
}

#[derive(Debug)]
pub(super) enum Violation {
    RunEndedWithLiveMember,
    TwoCustodies,
    MmRetiredTwice,
    CrossedTwice,
    WrongStatus,
    TwoAdmissions,
    RevisionOverflow,
}

/// Which mix of starts an instance explores.
#[derive(Clone, Copy, Debug)]
pub(super) struct RingRoot {
    /// Whether the leader may exec (only while it is alone).
    exec: bool,
}

fn bump(slot: &mut u64, wait: WaitId, ledger: &mut WaitLedger) -> Result<(), Violation> {
    let next = slot.checked_add(1).ok_or(Violation::RevisionOverflow)?;
    *slot = next;
    ledger.advance_to(wait, next);
    ledger.wake(wait);
    Ok(())
}

impl RingRoot {
    fn others_live(s: &World, me: usize) -> bool {
        (0..THREADS).any(|t| {
            t != me
                && matches!(
                    s.members[t],
                    Member::Born | Member::Running | Member::Parked | Member::HostOwed
                )
        })
    }

    fn leave(s: &mut World, t: usize, ledger: &mut WaitLedger) -> Result<(), Violation> {
        s.members[t] = Member::Retired;
        s.live = s.live.saturating_sub(1);
        bump(&mut s.revision[0], MEMBERS, ledger)
    }

    /// The last member out publishes the root's status and owes the crossing.
    fn last_out(s: &mut World, t: usize, own: u8) {
        s.live = s.live.saturating_sub(1);
        if mutant::is(Mutant::RootRetiresForkStock) {
            s.mm_retired += 1;
        }
        s.root_exit = Some(if s.closing && !mutant::is(Mutant::CrossWithMemberStatus) {
            GROUP_STATUS
        } else {
            own
        });
        s.members[t] = Member::Owing;
    }
}

impl Protocol for RingRoot {
    type State = World;
    type Op = Op;
    type Violation = Violation;
    const NAME: &'static str = "ring-root-lifecycle";

    fn nonblocking(&self, _: Op) -> bool {
        false
    }

    fn init(&self) -> World {
        World {
            admitted: 0,
            stock: false,
            live: 0,
            members: [Member::Unborn; THREADS],
            closing: false,
            root_exit: None,
            crossings: 0,
            crossed_status: None,
            registry_mm: 1,
            live_mm: 1,
            mm_retired: 0,
            execs: 0,
            run_ended: false,
            revision: [0; 3],
            futex_revision: [0; THREADS],
            exiter: None,
            raw_exited: false,
            entryless_at_close: false,
            parked_at_close: false,
            running_at_close: false,
        }
    }

    fn enabled(&self, s: &World, out: &mut Vec<Op>) {
        if s.admitted == 0 {
            out.push(Op::Boot);
            return;
        }
        if !s.run_ended {
            out.push(Op::RunEnd);
        }
        for t in 0..THREADS {
            match s.members[t] {
                Member::Running if !s.closing => {
                    if t == LEADER && s.members[1] == Member::Unborn {
                        out.push(Op::Clone(t));
                    }
                    // Only a worker blocks, on a wait its running leader's
                    // `exit_group` ends: a guest that blocks every thread
                    // forever is the guest's hang, not this protocol's.
                    if t != LEADER && s.members[LEADER] == Member::Running {
                        out.push(Op::Block(t));
                        out.push(Op::RawExit(t));
                    }
                    out.push(Op::ExitGroup(t));
                    if self.exec && t == LEADER && s.execs == 0 && !Self::others_live(s, t) {
                        out.push(Op::Exec);
                    }
                }
                Member::Running => out.push(Op::Checkpoint(t)),
                Member::Born if !s.closing => out.push(Op::Enter(t)),
                Member::Parked => out.push(Op::Wait(t)),
                Member::Closing => out.push(Op::Close(t)),
                Member::Owing => out.push(Op::Cross(t)),
                Member::Retired
                    if mutant::is(Mutant::CrossTwice)
                        && s.root_exit.is_some()
                        && s.crossings < 2 =>
                {
                    out.push(Op::Cross(t));
                }
                _ => {}
            }
        }
    }

    fn actor(&self, op: Op) -> usize {
        match op {
            Op::Boot => CARRIER,
            Op::RunEnd => HOST,
            Op::Exec => LEADER,
            Op::Clone(t)
            | Op::Enter(t)
            | Op::Block(t)
            | Op::Wait(t)
            | Op::RawExit(t)
            | Op::ExitGroup(t)
            | Op::Checkpoint(t)
            | Op::Close(t)
            | Op::Cross(t) => t,
        }
    }

    fn kind(&self, op: Op) -> OpKind {
        match op {
            Op::Boot | Op::Clone(_) | Op::Enter(_) | Op::Block(_) | Op::Exec | Op::RunEnd => {
                OpKind::Begin
            }
            Op::Wait(_) | Op::RawExit(_) | Op::Checkpoint(_) => {
                OpKind::Commit(Effects::publish(MEMBERS))
            }
            Op::ExitGroup(t) if mutant::is(Mutant::CloseMissesParkedMember) => {
                let _ = t;
                OpKind::Commit(Effects::NONE)
            }
            Op::ExitGroup(t) => OpKind::Commit(Effects::publish(futex(1 - t))),
            Op::Close(_) => OpKind::Commit(Effects::publish(MEMBERS)),
            Op::Cross(_) => OpKind::Commit(Effects::publish(RUN_END)),
        }
    }

    fn step(&self, s: &mut World, op: Op, ledger: &mut WaitLedger) -> Result<Class, Violation> {
        Ok(match op {
            Op::Boot => {
                s.admitted += 1;
                s.stock = !mutant::is(Mutant::AdmitWithoutStock);
                s.live = if mutant::is(Mutant::ExtraLeaderCount) {
                    2
                } else {
                    1
                };
                s.members[LEADER] = Member::Running;
                Class::Done
            }
            Op::Clone(_) => {
                if !s.stock {
                    return Ok(Class::NotNow(STOCK.at(ledger.epoch(STOCK))));
                }
                s.members[1] = Member::Born;
                s.live += 1;
                Class::Done
            }
            Op::Enter(t) => {
                s.members[t] = Member::Running;
                Class::Done
            }
            Op::Block(t) => {
                s.members[t] = Member::Parked;
                Class::Done
            }
            Op::Wait(t) => {
                let observed = ledger.epoch(futex(t));
                if s.closing {
                    Self::leave(s, t, ledger)?;
                    Class::Done
                } else {
                    Class::NotNow(futex(t).at(observed))
                }
            }
            Op::RawExit(t) => {
                s.raw_exited = true;
                Self::leave(s, t, ledger)?;
                Class::Done
            }
            Op::ExitGroup(t) => {
                s.closing = true;
                s.exiter = Some(t);
                s.members[t] = Member::Closing;
                let other = 1 - t;
                match s.members[other] {
                    Member::Born => s.entryless_at_close = true,
                    Member::Parked => s.parked_at_close = true,
                    Member::Running => s.running_at_close = true,
                    _ => {}
                }
                if !mutant::is(Mutant::CloseMissesParkedMember) {
                    bump(&mut s.futex_revision[other], futex(other), ledger)?;
                }
                Class::Done
            }
            Op::Checkpoint(t) => {
                Self::leave(s, t, ledger)?;
                Class::Done
            }
            Op::Close(t) => {
                let observed = ledger.epoch(MEMBERS);
                // An entryless sibling has no boundary of its own: the
                // closing owner retires it (the `Ring` arm), or the mutant
                // hands it to a host thread nobody runs.
                let entryless = (0..THREADS).find(|&o| o != t && s.members[o] == Member::Born);
                if let Some(other) = entryless {
                    if mutant::is(Mutant::EntrylessToHost) {
                        // The hand-off to the host is published; no host
                        // thread exists to act on it.
                        s.members[other] = Member::HostOwed;
                        bump(&mut s.revision[0], MEMBERS, ledger)?;
                    } else {
                        Self::leave(s, other, ledger)?;
                    }
                    return Ok(Class::Done);
                }
                let alone = s.live == 1 && !Self::others_live(s, t);
                if alone || mutant::is(Mutant::RootExitEndsRun) {
                    Self::last_out(s, t, MEMBER_STATUS);
                    if mutant::is(Mutant::RootExitEndsRun) {
                        s.live = 0;
                    }
                    bump(&mut s.revision[0], MEMBERS, ledger)?;
                    Class::Done
                } else {
                    Class::NotNow(MEMBERS.at(observed))
                }
            }
            Op::Cross(t) => {
                let status = if mutant::is(Mutant::CrossTwice) {
                    s.root_exit
                } else {
                    s.root_exit.take()
                };
                if s.crossings > 0 && !mutant::is(Mutant::CrossTwice) {
                    return Err(Violation::CrossedTwice);
                }
                s.crossings += 1;
                s.crossed_status = status;
                // The carrier's `RootExit` teardown retires the root's
                // address space.
                s.mm_retired += 1;
                s.members[t] = Member::Retired;
                bump(&mut s.revision[1], RUN_END, ledger)?;
                Class::Done
            }
            Op::Exec => {
                s.execs += 1;
                s.live_mm += 1;
                if !mutant::is(Mutant::HostForwardExec) {
                    s.registry_mm = s.live_mm;
                }
                Class::Done
            }
            Op::RunEnd => {
                let observed = ledger.epoch(RUN_END);
                if s.crossings > 0 {
                    s.run_ended = true;
                    Class::Done
                } else {
                    Class::NotNow(RUN_END.at(observed))
                }
            }
        })
    }

    fn check(&self, s: &World) -> Result<(), Violation> {
        if s.admitted > 1 {
            return Err(Violation::TwoAdmissions);
        }
        if s.registry_mm != s.live_mm {
            return Err(Violation::TwoCustodies);
        }
        // The crossing is judged before the address space: a second
        // crossing also retires it again, and that is the crossing's fault.
        if s.crossings > 1 {
            return Err(Violation::CrossedTwice);
        }
        if s.mm_retired > 1 {
            return Err(Violation::MmRetiredTwice);
        }
        if s.crossings > 0
            && s.members
                .iter()
                .any(|m| matches!(m, Member::Born | Member::Running | Member::Parked))
        {
            return Err(Violation::RunEndedWithLiveMember);
        }
        if let Some(status) = s.crossed_status
            && s.exiter.is_some()
            && status != GROUP_STATUS
        {
            return Err(Violation::WrongStatus);
        }
        if s.crossings > 0 && s.crossed_status.is_none() {
            return Err(Violation::WrongStatus);
        }
        Ok(())
    }

    fn invariant(&self, violation: &Violation) -> &'static str {
        match violation {
            Violation::RunEndedWithLiveMember => "run-ends-last",
            Violation::TwoCustodies => "one-custody",
            Violation::MmRetiredTwice => "root-mm-once",
            Violation::CrossedTwice => "cross-once",
            Violation::WrongStatus => "status-exact",
            Violation::TwoAdmissions => "one-admission",
            Violation::RevisionOverflow => "revision-overflow",
        }
    }

    fn reads(&self, _: &World, _: Op, _: ObjectId) -> bool {
        false
    }

    fn reached(&self, s: &World, _ledger: &WaitLedger, coverage: &mut Coverage) {
        if !s.run_ended {
            return;
        }
        if s.exiter == Some(LEADER) {
            coverage.note("the leader's exit_group ends the run");
        }
        if s.exiter == Some(1) {
            coverage.note("a worker's exit_group ends the run");
        }
        if s.running_at_close {
            coverage.note("exit_group with a running worker");
        }
        if s.parked_at_close {
            coverage.note("exit_group with a parked worker");
        }
        if s.entryless_at_close {
            coverage.note("exit_group with an entryless worker");
        }
        if s.raw_exited {
            coverage.note("a non-last thread's raw exit, then exit_group");
        }
        if s.execs > 0 {
            coverage.note("the root execs in ring, then exits");
        }
    }
}

const INSTANCES: [RingRoot; 2] = [RingRoot { exec: false }, RingRoot { exec: true }];

/// Past the longest trace (boot, clone, enter, wait, exec-free close, cross,
/// run end, with every interleaving of the two members' retirements).
const DEPTH: usize = 24;

/// The correct protocol's distinct states per instance, closed. A pin: a
/// change that moves it must say why. First run: 79 (no exec) and 157 (the
/// leader may exec while alone).
const STATES: [usize; 2] = [79, 157];

#[test]
fn the_ring_root_lifecycle_is_live_and_ends_the_run_last() {
    let mut states = Vec::new();
    let mut seen = Coverage::default();
    for instance in INSTANCES {
        let report = explore(&instance, Bound::depth(DEPTH)).expect("the correct protocol holds");
        std::println!(
            "ring-root-lifecycle {instance:?}: {} states, {} transitions, {} quiescent; coverage {:?}",
            report.states,
            report.transitions,
            report.quiescent,
            report.coverage.shapes().collect::<Vec<_>>()
        );
        assert!(report.liveness_judged(), "{report:?}");
        for shape in report.coverage.shapes() {
            seen.note(shape);
        }
        states.push(report.states);
    }
    for shape in [
        "the leader's exit_group ends the run",
        "a worker's exit_group ends the run",
        "exit_group with a running worker",
        "exit_group with a parked worker",
        "exit_group with an entryless worker",
        "a non-last thread's raw exit, then exit_group",
        "the root execs in ring, then exits",
    ] {
        assert!(seen.has(shape), "missing coverage: {shape}");
    }
    assert_eq!(states, STATES, "the known answer moved");
}

#[test]
fn each_ring_root_mutant_dies_on_its_invariant() {
    let cases = [
        (
            Mutant::RootExitEndsRun,
            Mutant::RootExitEndsRun.name(),
            InvariantId::Protocol("run-ends-last"),
        ),
        (
            Mutant::EntrylessToHost,
            Mutant::EntrylessToHost.name(),
            InvariantId::I4,
        ),
        (
            Mutant::ExtraLeaderCount,
            Mutant::ExtraLeaderCount.name(),
            InvariantId::I4,
        ),
        (
            Mutant::AdmitWithoutStock,
            Mutant::AdmitWithoutStock.name(),
            InvariantId::I4,
        ),
        (
            Mutant::HostForwardExec,
            Mutant::HostForwardExec.name(),
            InvariantId::Protocol("one-custody"),
        ),
        (
            Mutant::CloseMissesParkedMember,
            Mutant::CloseMissesParkedMember.name(),
            InvariantId::I1,
        ),
        (
            Mutant::RootRetiresForkStock,
            Mutant::RootRetiresForkStock.name(),
            InvariantId::Protocol("root-mm-once"),
        ),
        (
            Mutant::CrossTwice,
            Mutant::CrossTwice.name(),
            InvariantId::Protocol("cross-once"),
        ),
        (
            Mutant::CrossWithMemberStatus,
            Mutant::CrossWithMemberStatus.name(),
            InvariantId::Protocol("status-exact"),
        ),
    ];
    assert_eq!(cases.len(), Mutant::ALL.len());
    let found = mutants_killed(&cases, |which| {
        mutant::with(which, || {
            explore(&RingRoot { exec: true }, Bound::depth(DEPTH))
        })
    })
    .unwrap_or_else(|why| panic!("{why}"));
    for counterexample in &found {
        std::println!("{counterexample:?}");
    }
}
