//! Sibling vCPUs on the soft AArch64 carrier (#3368 phase E, E1; #1236 M2
//! S0; #3352).
//!
//! Two soft vCPU seats share one physical inventory and its invalidation
//! domain (`carrick_softmmu::retirement`). A code-page writer revokes their
//! caches, and the run's neutral owner decides and reaps the terminal. This
//! is the protocol phase E builds; each op names the production call it
//! stands for (in the facade, `crates/carrick-softcpu-aarch64-host/src/
//! facade.rs`, or the softmmu domain, once E1 to E3 seat it there):
//!
//! - **`Acquire(s)`**: the seat's host thread takes an executor (today the
//!   stage-2 borrow `ExclusiveStage2::borrow_when_released`; with the
//!   carrier's executor pool, a pool slot) and enters its member, serving
//!   any debt it owes before its first translation (`SoftVcpuSeat`'s
//!   parked-to-running entry). "Not now" on the executor's release.
//! - **`Enter(s)` / `Leave(s)`**: block entry (the safe point: a running
//!   member serves its debt there, `block_entry_unguarded`) and the end of
//!   the block it then runs. A block on a data page fills the write plane;
//!   a block on a code page runs that page's translated code generation.
//! - **`Yield(s)`**: the executor's hand-off at block entry: a running seat
//!   that has run a block since it took the executor hands it to the seat
//!   waiting for one, first in line (the borrow's release to its queued
//!   borrower, so a guest that spins instead of waiting cannot hold the only
//!   executor forever).
//! - **`Idle(s)`**: a guest WFI with no IRQ pending (`SoftAarch64Vcpu::run`'s
//!   `Hint::Wfi` arm): the member parks, the executor is released (`drop
//!   (stage2)`), and the thread goes to the seat's park.
//! - **`Wait(s)`**: `SoftRunSeat::park`: enrol on the seat's kick under the
//!   park lock, then probe `RunControl::requested` once; a kick or the
//!   terminal readies the seat, otherwise "not now" on its kick.
//! - **`Clone`** (the root): `build_sibling_builder`: a sibling seat is
//!   reserved with its entry registers. **`Materialize`** (the new host
//!   thread): `materialize_sibling`: seat the sibling in the domain, unless
//!   the terminal was decided, when the reservation is abandoned.
//! - **`WakePeer`** (the sibling): a futex wake of the root, the kick SGI to
//!   the root's seat (`SoftKickHandle::kick`).
//! - **`ThreadExit`** (the sibling): a non-last thread's raw `exit`: it
//!   leaves its seat, releasing its executor.
//! - **`ExitGroup`** (the root): `exit_group` with the sibling possibly
//!   running: the terminal is decided, the sibling's seat is kicked, and the
//!   root leaves its seat.
//! - **`Exit(s)`**: a seat at block entry that sees the terminal leaves.
//! - **`Kill`** (the neutral owner, optional): a fatal signal decides the
//!   terminal from outside and kicks every seat. **`Reap`**: the owner waits
//!   for every seated seat to leave, then frees the address space.
//! - **`Publish`** / **`Complete1`**: a data page becomes a code page
//!   (`ExtentTable::mark_code_page`): every seated member owes a
//!   write-plane revocation (#684), and the writer waits for each running
//!   member's acknowledgement (`PendingInvalidation::try_complete`); a
//!   parked member is never waited on and serves on entry.
//! - **`Rewrite`** / **`Complete2`**: the code page is rewritten: every
//!   seated member owes an unmap of its translated code, and the old code is
//!   reclaimed only once no running member can still be inside a block
//!   translated from it (#2397).
//!
//! Known bad constructions, each a seeded mutant that must die:
//!
//! 1. `ProbeBeforeEnrol` (a lost kick): the park reads `requested()` at the
//!    WFI, before enrolling, so a kick landing between the probe and the
//!    park is lost: I1.
//! 2. `AckBeforeBlockEnd` (#2397): the rewrite counts a member inside a
//!    block as acknowledged, so the old code is reclaimed while a peer still
//!    runs it: `no-reclaim-under-execution`.
//! 3. `StaleWritePlane` (#684): a member serves the revocation without
//!    flushing its write plane, so it runs a block of the code page with a
//!    write translation to it: `no-write-to-code`.
//! 4. `SeatIgnoresTerminal` (a late sibling): `materialize_sibling` seats
//!    the sibling after the terminal decision, so it runs after the owner
//!    reaped the address space: `seat-outlives-terminal`.
//! 5. `IdleHoldsExecutor` (#3352 in model form): a guest wait keeps the only
//!    executor, so the sibling that would wake it never runs: I4.
//! 6. `NoYield`: a running seat keeps the only executor until it waits or
//!    exits, so a root spinning on a flag the sibling sets never lets the
//!    sibling run: I4.

use std::vec::Vec;

use crate::explore::{Bound, Coverage, Protocol, explore, mutants_killed};
use crate::ledger::WaitLedger;
use crate::mutant;
use crate::{Class, Effect, Effects, InvariantId, ObjectId, OpKind, WaitId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mutant {
    ProbeBeforeEnrol,
    AckBeforeBlockEnd,
    StaleWritePlane,
    SeatIgnoresTerminal,
    IdleHoldsExecutor,
    NoYield,
}
crate::mutants!(Mutant {
    ProbeBeforeEnrol,
    AckBeforeBlockEnd,
    StaleWritePlane,
    SeatIgnoresTerminal,
    IdleHoldsExecutor,
    NoYield,
});
use crate::Mutant as _;

/// The root's seat and the sibling's.
const ROOT: usize = 0;
const SIBLING: usize = 1;
const SEATS: usize = 2;
/// The code-page writer and the run's neutral owner.
const WRITER: usize = 2;
const OWNER: usize = 3;

const KICK: [WaitId; SEATS] = [WaitId::software(1), WaitId::software(2)];
/// An executor's release.
const EXEC: WaitId = WaitId::software(3);
/// A member's acknowledgement of a revocation (or its leaving the running set).
const ACK: WaitId = WaitId::software(4);
/// A seat leaving the domain.
const LEFT: WaitId = WaitId::software(5);

/// Index of each wait's revision in [`World::rev`].
const fn slot(wait: WaitId) -> usize {
    (wait.key - 1) as usize
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Block {
    /// A block on the data page: it fills the write plane.
    Writes,
    /// A block translated from the code page's generation.
    Code(u8),
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Lane {
    /// Not seated (the sibling before `Clone`).
    Unseated,
    /// Reserved by `Clone`, not yet seated by `Materialize`.
    Reserved,
    /// Seated and parked, wanting an executor.
    Ready,
    /// Running, at block entry.
    Boundary,
    /// Running, inside a block.
    InBlock(Block),
    /// Parked in its WFI: the member parked, waiting for a kick.
    Parking,
    /// Left the domain (or abandoned before seating).
    Left,
}

impl Lane {
    const fn running(self) -> bool {
        matches!(self, Lane::Boundary | Lane::InBlock(_))
    }
    const fn seated(self) -> bool {
        matches!(
            self,
            Lane::Ready | Lane::Boundary | Lane::InBlock(_) | Lane::Parking
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Seat {
    lane: Lane,
    /// The program counter of the seat's guest thread.
    pc: u8,
    /// `RunControl::requested`: a kick not yet consumed.
    kick: bool,
    /// A revocation this member owes.
    debt: bool,
    /// Its translation cache holds a write plane to the page.
    write_plane: bool,
    holds_executor: bool,
    /// It ran a block since it took the executor (so it may yield it).
    ran: bool,
    /// `ProbeBeforeEnrol` only: the WFI's early probe (kick seen, epoch).
    early_probe: Option<(bool, u64)>,
}

impl Seat {
    const fn new(lane: Lane) -> Self {
        Self {
            lane,
            pc: 0,
            kick: false,
            debt: false,
            write_plane: false,
            holds_executor: false,
            ran: false,
            early_probe: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, PartialOrd, Ord)]
pub(super) enum Writer {
    Idle,
    /// The page is code; the write-plane revocation is pending.
    Publishing,
    Published,
    /// The page is rewritten; the old code's unmap is pending.
    Rewriting,
    /// The old code generation is reclaimed.
    Reclaimed,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Terminal {
    Live,
    Decided,
    Reaped,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct World {
    seats: [Seat; SEATS],
    /// The page's translated code generation (0: still a data page).
    code: u8,
    writer: Writer,
    terminal: Terminal,
    free_executors: u8,
    rev: [u64; 5],
    /// Coverage only: the terminal was decided with the sibling running.
    terminal_with_running_sibling: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Op {
    Acquire(usize),
    Serve(usize),
    Enter(usize),
    Leave(usize),
    Yield(usize),
    Idle(usize),
    Wait(usize),
    Exit(usize),
    Clone,
    Materialize,
    WakePeer,
    ThreadExit,
    ExitGroup,
    Kill,
    Reap,
    Publish,
    Complete1,
    Rewrite,
    Complete2,
}

#[derive(Debug)]
pub(super) enum Violation {
    WriteToCode,
    ReclaimUnderExecution,
    SeatOutlivesTerminal,
    RevisionOverflow,
}

/// One instance: the executors the seats share, whether the owner may kill
/// the group from outside, and whether the root spins on the sibling's flag
/// instead of waiting in a WFI.
pub(super) struct SoftSmp {
    executors: u8,
    kill: bool,
    spin: bool,
}

impl SoftSmp {
    fn publish(s: &mut World, wait: WaitId, ledger: &mut WaitLedger) -> Result<(), Violation> {
        let rev = &mut s.rev[slot(wait)];
        *rev = rev.checked_add(1).ok_or(Violation::RevisionOverflow)?;
        ledger.advance_to(wait, *rev);
        ledger.wake(wait);
        Ok(())
    }

    /// Serve the member's debt: flush what the revocation names and
    /// acknowledge it.
    fn serve(seat: &mut Seat) {
        if seat.debt && !mutant::is(Mutant::StaleWritePlane) {
            seat.write_plane = false;
        }
        seat.debt = false;
    }

    /// Leave the running set: the executor back to the pool, and an ACK for
    /// a writer waiting on this member (a parked member is never waited on).
    fn stop_running(
        s: &mut World,
        who: usize,
        ledger: &mut WaitLedger,
        release: bool,
    ) -> Result<(), Violation> {
        if release {
            s.seats[who].holds_executor = false;
            s.free_executors += 1;
            Self::publish(s, EXEC, ledger)?;
        }
        Self::publish(s, ACK, ledger)
    }

    fn leave_domain(s: &mut World, who: usize, ledger: &mut WaitLedger) -> Result<(), Violation> {
        Self::stop_running(s, who, ledger, true)?;
        s.seats[who].lane = Lane::Left;
        s.seats[who].debt = false;
        Self::publish(s, LEFT, ledger)
    }

    fn decide_terminal(
        s: &mut World,
        kick: &[usize],
        ledger: &mut WaitLedger,
    ) -> Result<(), Violation> {
        s.terminal = Terminal::Decided;
        if s.seats[SIBLING].lane.running() {
            s.terminal_with_running_sibling = true;
        }
        for &who in kick {
            s.seats[who].kick = true;
            Self::publish(s, KICK[who], ledger)?;
        }
        Ok(())
    }

    /// Issue a revocation to every seated member. A running member also
    /// gets its exit flag (it reaches block entry within one block).
    fn revoke(s: &mut World) {
        for seat in &mut s.seats {
            if seat.lane.seated() {
                seat.debt = true;
                if mutant::is(Mutant::AckBeforeBlockEnd)
                    && s.writer == Writer::Published
                    && matches!(seat.lane, Lane::InBlock(_))
                {
                    seat.debt = false;
                }
            }
        }
    }

    /// The writer's completion: every running member acknowledged.
    fn complete(s: &World) -> bool {
        s.seats
            .iter()
            .all(|seat| !seat.debt || !seat.lane.running())
    }
}

impl Protocol for SoftSmp {
    type State = World;
    type Op = Op;
    type Violation = Violation;
    const NAME: &'static str = "soft-smp-seats";

    fn nonblocking(&self, _: Op) -> bool {
        false
    }

    fn init(&self) -> World {
        World {
            seats: [Seat::new(Lane::Ready), Seat::new(Lane::Unseated)],
            code: 0,
            writer: Writer::Idle,
            terminal: Terminal::Live,
            free_executors: self.executors,
            rev: [0; 5],
            terminal_with_running_sibling: false,
        }
    }

    fn enabled(&self, s: &World, out: &mut Vec<Op>) {
        for who in 0..SEATS {
            let seat = &s.seats[who];
            match seat.lane {
                Lane::Unseated | Lane::Left => {}
                Lane::Reserved => out.push(Op::Materialize),
                Lane::Ready => out.push(Op::Acquire(who)),
                Lane::InBlock(_) => out.push(Op::Leave(who)),
                Lane::Parking => out.push(Op::Wait(who)),
                // Block entry serves what the member owes first, then sees
                // the terminal, then runs the guest thread's next step.
                Lane::Boundary if seat.debt => out.push(Op::Serve(who)),
                Lane::Boundary if s.terminal != Terminal::Live => out.push(Op::Exit(who)),
                Lane::Boundary => {
                    let other = &s.seats[1 - who];
                    if seat.ran
                        && s.free_executors == 0
                        && other.lane == Lane::Ready
                        && !mutant::is(Mutant::NoYield)
                    {
                        out.push(Op::Yield(who));
                    }
                    out.push(match (who, seat.pc) {
                        (ROOT, 0) => Op::Clone,
                        (ROOT, 1 | 3) | (SIBLING, 0) => Op::Enter(who),
                        (ROOT, 2) if self.spin => Op::Enter(who),
                        (ROOT, 2) => Op::Idle(who),
                        (ROOT, _) => Op::ExitGroup,
                        (_, 1) => Op::WakePeer,
                        _ => Op::ThreadExit,
                    });
                }
            }
        }
        match s.writer {
            Writer::Idle => out.push(Op::Publish),
            Writer::Publishing => out.push(Op::Complete1),
            Writer::Published => out.push(Op::Rewrite),
            Writer::Rewriting => out.push(Op::Complete2),
            Writer::Reclaimed => {}
        }
        match s.terminal {
            Terminal::Live if self.kill => out.push(Op::Kill),
            Terminal::Decided => out.push(Op::Reap),
            Terminal::Live | Terminal::Reaped => {}
        }
    }

    fn actor(&self, op: Op) -> usize {
        match op {
            Op::Acquire(who)
            | Op::Serve(who)
            | Op::Enter(who)
            | Op::Leave(who)
            | Op::Yield(who)
            | Op::Idle(who)
            | Op::Wait(who)
            | Op::Exit(who) => who,
            Op::Clone | Op::ExitGroup => ROOT,
            Op::Materialize | Op::WakePeer | Op::ThreadExit => SIBLING,
            Op::Publish | Op::Complete1 | Op::Rewrite | Op::Complete2 => WRITER,
            Op::Kill | Op::Reap => OWNER,
        }
    }

    fn kind(&self, op: Op) -> OpKind {
        let leave = Effects::from([
            Effect::Publish(EXEC),
            Effect::Publish(ACK),
            Effect::Publish(LEFT),
        ]);
        match op {
            Op::Acquire(_)
            | Op::Enter(_)
            | Op::Leave(_)
            | Op::Wait(_)
            | Op::Clone
            | Op::Materialize
            | Op::Reap
            | Op::Publish
            | Op::Complete1
            | Op::Rewrite
            | Op::Complete2 => OpKind::Begin,
            Op::Serve(_) => OpKind::Finish(Effects::publish(ACK)),
            Op::Yield(_) => {
                OpKind::Finish(Effects::from([Effect::Publish(EXEC), Effect::Publish(ACK)]))
            }
            Op::Idle(_) if mutant::is(Mutant::IdleHoldsExecutor) => {
                OpKind::Finish(Effects::publish(ACK))
            }
            Op::Idle(_) => {
                OpKind::Finish(Effects::from([Effect::Publish(EXEC), Effect::Publish(ACK)]))
            }
            Op::Exit(_) | Op::ThreadExit => OpKind::Finish(leave),
            Op::WakePeer => OpKind::Finish(Effects::publish(KICK[ROOT])),
            Op::ExitGroup => OpKind::Finish(Effects::from([
                Effect::Publish(KICK[SIBLING]),
                Effect::Publish(EXEC),
                Effect::Publish(ACK),
                Effect::Publish(LEFT),
            ])),
            Op::Kill => OpKind::Finish(Effects::from([
                Effect::Publish(KICK[ROOT]),
                Effect::Publish(KICK[SIBLING]),
            ])),
        }
    }

    fn step(&self, s: &mut World, op: Op, ledger: &mut WaitLedger) -> Result<Class, Violation> {
        Ok(match op {
            Op::Acquire(who) => {
                if s.free_executors == 0 {
                    return Ok(Class::NotNow(EXEC.at(ledger.epoch(EXEC))));
                }
                s.free_executors -= 1;
                let seat = &mut s.seats[who];
                seat.holds_executor = true;
                seat.ran = false;
                // A parked member serves what it owes before translating.
                Self::serve(seat);
                seat.lane = Lane::Boundary;
                Class::Done
            }
            Op::Serve(who) => {
                Self::serve(&mut s.seats[who]);
                Self::publish(s, ACK, ledger)?;
                Class::Done
            }
            Op::Enter(who) => {
                let code = s.code;
                let seat = &mut s.seats[who];
                seat.lane = Lane::InBlock(if code == 0 {
                    seat.write_plane = true;
                    Block::Writes
                } else {
                    Block::Code(code)
                });
                Class::Done
            }
            Op::Leave(who) => {
                let spin = self.spin;
                let seat = &mut s.seats[who];
                seat.lane = Lane::Boundary;
                seat.ran = true;
                if who == ROOT && seat.pc == 2 && spin {
                    // The spin reads the flag the sibling's wake sets.
                    if seat.kick {
                        seat.kick = false;
                        seat.pc += 1;
                    }
                } else {
                    seat.pc += 1;
                }
                Class::Done
            }
            Op::Yield(who) => {
                // FIFO: the executor goes to the seat waiting for it, which
                // enters (serving its debt) as `Acquire` would.
                Self::stop_running(s, who, ledger, true)?;
                s.seats[who].lane = Lane::Ready;
                s.free_executors -= 1;
                let next = &mut s.seats[1 - who];
                next.holds_executor = true;
                next.ran = false;
                Self::serve(next);
                next.lane = Lane::Boundary;
                Class::Done
            }
            Op::Idle(who) => {
                let held = mutant::is(Mutant::IdleHoldsExecutor);
                Self::stop_running(s, who, ledger, !held)?;
                let observed = ledger.epoch(KICK[who]);
                let seat = &mut s.seats[who];
                seat.lane = Lane::Parking;
                if mutant::is(Mutant::ProbeBeforeEnrol) {
                    seat.early_probe = Some((seat.kick, observed));
                }
                Class::Done
            }
            Op::Wait(who) => {
                // Enrolled under the park lock at the epoch read here, then
                // one probe of the request.
                let observed = ledger.epoch(KICK[who]);
                let terminal = s.terminal != Terminal::Live;
                let seat = &mut s.seats[who];
                let (requested, cited) = match seat.early_probe {
                    Some((kicked, at)) => (kicked, at),
                    None => (seat.kick || terminal, observed),
                };
                if !requested {
                    return Ok(Class::NotNow(KICK[who].at(cited)));
                }
                seat.kick = false;
                seat.early_probe = None;
                seat.pc += 1;
                seat.lane = if seat.holds_executor {
                    Lane::Boundary
                } else {
                    Lane::Ready
                };
                Class::Done
            }
            Op::Exit(who) => {
                Self::leave_domain(s, who, ledger)?;
                Class::Done
            }
            Op::ThreadExit => {
                Self::leave_domain(s, SIBLING, ledger)?;
                Class::Done
            }
            Op::Clone => {
                let root = &mut s.seats[ROOT];
                root.pc += 1;
                s.seats[SIBLING].lane = Lane::Reserved;
                Class::Done
            }
            Op::Materialize => {
                s.seats[SIBLING].lane =
                    if s.terminal == Terminal::Live || mutant::is(Mutant::SeatIgnoresTerminal) {
                        Lane::Ready
                    } else {
                        Lane::Left
                    };
                Class::Done
            }
            Op::WakePeer => {
                s.seats[SIBLING].pc += 1;
                s.seats[ROOT].kick = true;
                Self::publish(s, KICK[ROOT], ledger)?;
                Class::Done
            }
            Op::ExitGroup => {
                Self::decide_terminal(s, &[SIBLING], ledger)?;
                Self::leave_domain(s, ROOT, ledger)?;
                Class::Done
            }
            Op::Kill => {
                Self::decide_terminal(s, &[ROOT, SIBLING], ledger)?;
                Class::Done
            }
            Op::Reap => {
                if s.seats.iter().any(|seat| seat.lane.seated()) {
                    return Ok(Class::NotNow(LEFT.at(ledger.epoch(LEFT))));
                }
                s.terminal = Terminal::Reaped;
                Class::Done
            }
            Op::Publish => {
                s.code = 1;
                s.writer = Writer::Publishing;
                Self::revoke(s);
                Class::Done
            }
            Op::Rewrite => {
                Self::revoke(s);
                s.code = 2;
                s.writer = Writer::Rewriting;
                Class::Done
            }
            Op::Complete1 | Op::Complete2 => {
                if !Self::complete(s) {
                    return Ok(Class::NotNow(ACK.at(ledger.epoch(ACK))));
                }
                s.writer = if op == Op::Complete1 {
                    Writer::Published
                } else {
                    Writer::Reclaimed
                };
                Class::Done
            }
        })
    }

    fn check(&self, s: &World) -> Result<(), Violation> {
        for seat in &s.seats {
            if s.writer >= Writer::Published
                && seat.write_plane
                && matches!(seat.lane, Lane::InBlock(_))
            {
                return Err(Violation::WriteToCode);
            }
            if s.writer == Writer::Reclaimed && seat.lane == Lane::InBlock(Block::Code(1)) {
                return Err(Violation::ReclaimUnderExecution);
            }
            if s.terminal == Terminal::Reaped && seat.lane.seated() {
                return Err(Violation::SeatOutlivesTerminal);
            }
        }
        Ok(())
    }

    fn invariant(&self, violation: &Violation) -> &'static str {
        match violation {
            Violation::WriteToCode => "no-write-to-code",
            Violation::ReclaimUnderExecution => "no-reclaim-under-execution",
            Violation::SeatOutlivesTerminal => "seat-outlives-terminal",
            Violation::RevisionOverflow => "revision-overflow",
        }
    }

    fn reads(&self, _: &World, _: Op, _: ObjectId) -> bool {
        false
    }

    fn reached(&self, s: &World, ledger: &WaitLedger, coverage: &mut Coverage) {
        let root = &s.seats[ROOT];
        let sibling = &s.seats[SIBLING];
        if s.writer == Writer::Rewriting
            && sibling.debt
            && sibling.lane == Lane::InBlock(Block::Code(1))
            && ledger.parked(WRITER).is_some()
        {
            coverage.note("the rewrite waits for a peer inside a block of the old code");
        }
        if s.writer == Writer::Publishing
            && s.seats
                .iter()
                .any(|seat| seat.debt && seat.write_plane && seat.lane.running())
            && ledger.parked(WRITER).is_some()
        {
            coverage.note("the code publication waits for a running peer's write plane");
        }
        if root.pc >= 3 && ledger.parked(ROOT).is_none() && root.lane != Lane::Parking {
            coverage.note("the root ran again after its WFI");
        }
        if ledger.parked(ROOT).is_some_and(|park| park.woken.is_some())
            && root.lane == Lane::Parking
        {
            coverage.note("the root parked in its WFI, then the sibling's kick woke it");
        }
        if sibling.lane == Lane::Left && root.lane.seated() && s.terminal == Terminal::Live {
            coverage.note("a non-last thread's raw exit");
        }
        if s.terminal_with_running_sibling && s.terminal == Terminal::Reaped {
            coverage.note("exit_group with a running sibling, reaped");
        }
        if s.terminal == Terminal::Reaped && sibling.lane == Lane::Left && sibling.pc == 0 {
            coverage.note("a sibling abandoned or stopped by the terminal before it ran");
        }
        if root.pc == 2 && root.lane == Lane::Ready && sibling.holds_executor && sibling.pc >= 1 {
            coverage.note("the spinning root yielded the only executor to the sibling");
        }
        if ledger.parked(SIBLING).is_some() && sibling.lane == Lane::Ready {
            coverage.note("the sibling waited for an executor");
        }
    }
}

/// Past the longest trace of any instance (about 40 steps with reruns).
const DEPTH: usize = 96;

/// The six instances: one or two executors, with or without an outside
/// kill, and a root that spins instead of waiting.
const INSTANCES: [SoftSmp; 6] = [
    SoftSmp {
        executors: 1,
        kill: false,
        spin: false,
    },
    SoftSmp {
        executors: 1,
        kill: true,
        spin: false,
    },
    SoftSmp {
        executors: 2,
        kill: false,
        spin: false,
    },
    SoftSmp {
        executors: 2,
        kill: true,
        spin: false,
    },
    SoftSmp {
        executors: 1,
        kill: false,
        spin: true,
    },
    SoftSmp {
        executors: 2,
        kill: false,
        spin: true,
    },
];

#[test]
fn the_soft_smp_protocol_is_live_on_every_instance_and_covers_its_shapes() {
    let mut coverage = Coverage::default();
    let mut states = Vec::new();
    for instance in &INSTANCES {
        let report = explore(instance, Bound::depth(DEPTH)).expect("the correct protocol holds");
        std::println!(
            "soft-smp-seats executors={} kill={} spin={}: {} states, {} transitions, {} quiescent",
            instance.executors,
            instance.kill,
            instance.spin,
            report.states,
            report.transitions,
            report.quiescent
        );
        assert!(report.liveness_judged(), "{report:?}");
        for shape in report.coverage.shapes() {
            coverage.note(shape);
        }
        states.push(report.states);
    }
    std::println!("coverage {:?}", coverage.shapes().collect::<Vec<_>>());
    for shape in [
        "the rewrite waits for a peer inside a block of the old code",
        "the code publication waits for a running peer's write plane",
        "the root ran again after its WFI",
        "the root parked in its WFI, then the sibling's kick woke it",
        "a non-last thread's raw exit",
        "exit_group with a running sibling, reaped",
        "a sibling abandoned or stopped by the terminal before it ran",
        "the sibling waited for an executor",
        "the spinning root yielded the only executor to the sibling",
    ] {
        assert!(coverage.has(shape), "missing coverage: {shape}");
    }
    assert_eq!(states, STATES, "the known answer moved");
}

/// The correct protocol's distinct states per instance (in [`INSTANCES`]
/// order), closed. A pin: a change that moves it must say why.
const STATES: [usize; 6] = [6_393, 40_981, 5_698, 47_741, 4_109, 3_426];

#[test]
fn each_soft_smp_mutant_dies_on_its_invariant() {
    let parallel = &INSTANCES[3];
    let uniprocessor = &INSTANCES[0];
    let spinning = &INSTANCES[4];
    let cases = [
        (
            Mutant::ProbeBeforeEnrol,
            Mutant::ProbeBeforeEnrol.name(),
            InvariantId::I1,
        ),
        (
            Mutant::AckBeforeBlockEnd,
            Mutant::AckBeforeBlockEnd.name(),
            InvariantId::Protocol("no-reclaim-under-execution"),
        ),
        (
            Mutant::StaleWritePlane,
            Mutant::StaleWritePlane.name(),
            InvariantId::Protocol("no-write-to-code"),
        ),
        (
            Mutant::SeatIgnoresTerminal,
            Mutant::SeatIgnoresTerminal.name(),
            InvariantId::Protocol("seat-outlives-terminal"),
        ),
        (
            Mutant::IdleHoldsExecutor,
            Mutant::IdleHoldsExecutor.name(),
            InvariantId::I4,
        ),
        (Mutant::NoYield, Mutant::NoYield.name(), InvariantId::I4),
    ];
    assert_eq!(cases.len(), Mutant::ALL.len());
    let found = mutants_killed(&cases, |which| {
        let instance = match which {
            Mutant::IdleHoldsExecutor => uniprocessor,
            Mutant::NoYield => spinning,
            _ => parallel,
        };
        mutant::with(which, || explore(instance, Bound::depth(DEPTH)))
    })
    .unwrap_or_else(|why| panic!("{why}"));
    for counterexample in &found {
        std::println!("{counterexample:?}");
    }
}
