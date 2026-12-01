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
//!   park lock, then probe `RunControl::requested` once. Only a kick readies
//!   the seat (the park reads nothing else), so a terminal decision reaches
//!   a parked seat only through its kick; otherwise "not now" on its kick.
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
//!    sibling run. That starves the sibling (I4), and the hand-off rule
//!    below names it first, at the block it should not have entered:
//!    `handoff-at-block-entry`.
//! 7. `OptionalYield`: the hand-off sits beside the seat's next step instead
//!    of being the only step at that block entry, so a spinning root may
//!    keep entering blocks while the sibling waits: `handoff-at-block-entry`.
//! 8. `WaitResumesRunning`: a woken WFI resumes running without taking an
//!    executor back: `executor-conservation`.
//! 9. `ExitGroupNoKick`: `exit_group` decides the terminal without kicking
//!    the sibling's seat, so a sibling parked in its WFI never sees it and
//!    the reap never ends: I4.
//! 10. `ReapIgnoresParked`: the reap waits only for running seats, so a
//!     seated sibling that is parked or waiting for an executor outlives the
//!     address space: `seat-outlives-terminal`.
//! 11. `CompleteSkipsPeer` (#684): the code publication completes without
//!     the running peer's acknowledgement: `no-write-to-code`.
//! 12. `NoServeOnEntry`: a parked member re-enters and runs a block before
//!     serving the revocation it owes: `no-write-to-code`.
//!
//! **Composition with [`crate::soft_pool`] (#3420).** `soft_smp` is the S1
//! borrow-arbiter and cache-invalidation model: it owns `handoff-at-block-entry`
//! (with `Q`, `CAP`, and exclusive-monitor deferral), `executor-fifo` (including
//! host borrowers), `exclusive-progress`, `exclusive-atomicity`,
//! `no-spurious-kick`, `no-write-to-code`, and `no-reclaim-under-execution`.
//! The seat-per-thread lifecycle ops (`Clone`/`Materialize`,
//! `seat-outlives-terminal`) remain here for S1's per-vCPU seat carrier; S3's
//! fixed-pool seat lifecycle, EL1 placement/stealing, two-step host adoption,
//! and carrier pool stop are owned by [`crate::soft_pool`], which also checks
//! `handoff-at-block-entry` and `executor-fifo` on its own borrow transitions.
//!
//! **Which instance S1 builds.** S1 (per-vCPU seats) builds the one-executor
//! instances: the seats are serialised on the stage-2 borrow, which is the
//! executor here, and the hand-off at block entry is the borrow's release to
//! the waiting run. The two-executor instances are S2's concurrent target,
//! after peer shootdown, and wait on whether `HostBlockRunner` is safe on two
//! host threads at once.
//!
//! **The hand-off rounds (#3392, before S3).** Four more one-executor
//! instances run guest exclusive programs over one shared counter, with an
//! optional host-side borrower (`map_retained`, `try_retire`), and queue the
//! executor in one FIFO (`ExclusiveStage2`'s tickets, hosts included):
//!
//! - **`Enrol(s)`** / **`HostBorrow`**: take a ticket (`order`'s tail) and
//!   ask the holder for the hand-off (`RunControl::request_handoff`, the
//!   seat's `request` bit). The host's fast path probes only while `order`
//!   is empty. **`Acquire(s)`** / **`HostAcquire`**: take the executor on
//!   its turn only; a run that takes it while `order` is non-empty asks
//!   itself (#3391's level-triggered hand-off). **`HostRelease`**.
//! - **`LoadEx(s)`** / **`StoreEx(s)`**: LDXR opens the seat's local monitor
//!   with the value it read (`handler.rs`'s `ExclusiveMonitor`: no value
//!   check); STXR stores `v + 1` only while the monitor is open. Each ends
//!   its block (every memory instruction does), as do **`Block(s)`** and
//!   **`Spin(s)`** (a spin on the flag the sibling's `WakePeer` sets).
//! - **The hand-off rule.** At block entry the hand-off is due when the
//!   seat's `request` is set, it has run `Q` blocks since it took the
//!   executor (`ran`, saturating at `Q`), and its monitor is closed or it
//!   has withheld the hand-off `CAP` times. Otherwise, with the monitor
//!   open, **`Defer(s)`** withholds it once per boundary, counting
//!   `deferred` (reset on acquisition) and leaving `request` set.
//!   `Enter`'s ground truth reads `order`, never `request`.
//! - **A hand-off is not a kick:** `Yield` releases the executor and clears
//!   the monitor; it never makes a kick pending (`Stop::Handoff`, distinct
//!   from `Stop::Kicked`). A ghost `sent` flag per seat is set by every
//!   kicker and required and cleared when the kick is consumed.
//!
//! Their mutants, each a bounded safety invariant from `step` (a hand-off
//! loop publishes, so it is never a cycle for I4 to judge):
//!
//! 13. `HandoffIsKick`: a hand-off makes a kick pending on its seat (today's
//!     `Aarch64Exit::Kicked` and `OwedKick::absorb`): `no-spurious-kick`.
//! 14. `HandoffInsideExclusive`: the hand-off ignores the open monitor, so a
//!     seat's STXR fails after an unforced hand-off: `exclusive-progress`.
//! 15. `NoTenureCap`: the monitor alone withholds the hand-off, so a guest
//!     that keeps LDXR's window open keeps the only executor:
//!     `handoff-at-block-entry`.
//! 16. `DeferConsumesRequest`: withholding takes the request bit (a
//!     take-then-decline of `RunControl::HANDOFF`), so the hand-off owed
//!     once the window closes is lost (#3391's P0 again):
//!     `handoff-at-block-entry`.
//! 17. `HandoffKeepsMonitor`: a hand-off, the forced one at `CAP` included,
//!     keeps the monitor, so a stale STXR succeeds over the peer's store:
//!     `exclusive-atomicity`.
//! 18. `IdleKeepsMonitor`: a WFI park keeps the monitor (LDXR, WFI, STXR):
//!     `exclusive-atomicity`.
//! 19. `HostBarges`: a host waiter takes a free executor out of turn:
//!     `executor-fifo`.
//! 20. `HostFastPathBarges`: a host borrow's fast path takes a free
//!     executor ahead of a queued run: `executor-fifo`.
//!
//! **Stated limits** (each is a production witness in S1's spec, or a later
//! model round):
//! - a host-side stage-2 borrower (`map_retained`, `try_retire`) kicking the
//!   borrow's holder, and the holder's uniqueness, are not modelled;
//! - the exclusive monitor across a hand-off (LDXR, hand-off, a peer's
//!   store, STXR must fail) is not modelled;
//! - a clone with no free seat (#3352's counted `EAGAIN`) and seat reuse
//!   after `ThreadExit` are not modelled;
//! - multi-step production sequences (publish `running`, then serve) are
//!   single ops here;
//! - the finer-grained admission and revocation ops of #3385 are not
//!   modelled;
//! - the hand-off instances have one executor: with two, a local-only
//!   monitor fails `exclusive-atomicity` by design (a peer's store must
//!   clear a reservation), which is the two-executor peer shootdown's
//!   problem, and the stage-2 borrow is the executor only on one;
//! - a guest exclusive window longer than `CAP` withheld boundaries still
//!   livelocks under contention, and a guest that opens a window at the
//!   start of every turn gets `CAP` blocks to a peer's one (unfair, not
//!   starving);
//! - `Q` and `CAP` are model parameters (`Q = 1`, `CAP = 2`); production
//!   picks its own under the LL/SC contract's cost budget.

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
    OptionalYield,
    WaitResumesRunning,
    ExitGroupNoKick,
    ReapIgnoresParked,
    CompleteSkipsPeer,
    NoServeOnEntry,
    HandoffIsKick,
    HandoffInsideExclusive,
    NoTenureCap,
    DeferConsumesRequest,
    HandoffKeepsMonitor,
    IdleKeepsMonitor,
    HostBarges,
    HostFastPathBarges,
}
crate::mutants!(Mutant {
    ProbeBeforeEnrol,
    AckBeforeBlockEnd,
    StaleWritePlane,
    SeatIgnoresTerminal,
    IdleHoldsExecutor,
    NoYield,
    OptionalYield,
    WaitResumesRunning,
    ExitGroupNoKick,
    ReapIgnoresParked,
    CompleteSkipsPeer,
    NoServeOnEntry,
    HandoffIsKick,
    HandoffInsideExclusive,
    NoTenureCap,
    DeferConsumesRequest,
    HandoffKeepsMonitor,
    IdleKeepsMonitor,
    HostBarges,
    HostFastPathBarges,
});
use crate::Mutant as _;

/// The root's seat and the sibling's.
const ROOT: usize = 0;
const SIBLING: usize = 1;
const SEATS: usize = 2;
/// The code-page writer and the run's neutral owner.
const WRITER: usize = 2;
const OWNER: usize = 3;
/// The host-side stage-2 borrower (the hand-off instances only).
const HOST: usize = 4;
/// `order`'s entry for the host.
const HOST_TICKET: u8 = 2;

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

/// A seat's guest program. `Classic` is the S0 program (clone, wake,
/// exit); the rest are the hand-off instances' exclusive programs.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Program {
    Classic,
    /// LDXR, STXR (retried from LDXR on failure), a block, exit.
    Inc,
    /// `Inc`, then a `WakePeer` before the exit (the sibling only).
    IncWake,
    /// LDXR, WFI, STXR (never retried: the WFI's give-up fails it by
    /// design), exit (the root only).
    Wfi,
    /// LDXR, spin until the sibling's flag, STXR, one retry of LDXR and
    /// STXR, exit: a window that stays open until a peer runs.
    Hold,
}

/// Why a seat's monitor was cleared since its LDXR.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Lost {
    Kept,
    /// A hand-off before `CAP` withheld boundaries.
    Unforced,
    /// The hand-off forced at `CAP`.
    Forced,
    /// A WFI park.
    Idle,
}

/// The host borrower's progress through its borrows.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum HostPhase {
    Idle,
    Enrolled,
    Holding,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Seat {
    lane: Lane,
    /// The program counter of the seat's guest thread.
    pc: u8,
    /// `RunControl::requested`: a kick not yet consumed.
    kick: bool,
    /// Ghost: a kicker sent the pending kick (`no-spurious-kick`).
    sent: bool,
    /// A revocation this member owes.
    debt: bool,
    /// Its translation cache holds a write plane to the page.
    write_plane: bool,
    holds_executor: bool,
    /// Blocks run since it took the executor, saturating at `Q` (it may
    /// yield once it reaches `Q`).
    ran: u8,
    /// `RunControl::HANDOFF`: a waiter asked this seat for the hand-off.
    request: bool,
    /// The local monitor: the value its LDXR read, while open.
    monitor: Option<u8>,
    /// Why the monitor was cleared since its LDXR.
    lost: Lost,
    /// Boundaries at which the hand-off was wanted and withheld since it
    /// took the executor.
    deferred: u8,
    /// It withheld the hand-off at this boundary already.
    deferred_here: bool,
    /// `ProbeBeforeEnrol` only: the WFI's early probe (kick seen, epoch).
    early_probe: Option<(bool, u64)>,
}

impl Seat {
    const fn new(lane: Lane) -> Self {
        Self {
            lane,
            pc: 0,
            kick: false,
            sent: false,
            debt: false,
            write_plane: false,
            holds_executor: false,
            ran: 0,
            request: false,
            monitor: None,
            lost: Lost::Kept,
            deferred: 0,
            deferred_here: false,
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
    /// The counter the exclusive programs increment.
    counter: u8,
    /// The executor's FIFO: seats (0, 1) and the host ([`HOST_TICKET`]) in
    /// ticket order.
    order: [Option<u8>; 3],
    host: HostPhase,
    /// The host's borrows still to make.
    host_left: u8,
    /// Coverage only: the terminal was decided with the sibling running.
    terminal_with_running_sibling: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Op {
    Enrol(usize),
    Acquire(usize),
    LoadEx(usize),
    StoreEx(usize),
    Block(usize),
    Spin(usize),
    Defer(usize),
    Done(usize),
    HostBorrow,
    HostAcquire,
    HostRelease,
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
    HandoffSkipped,
    ExecutorLeak,
    RevisionOverflow,
    SpuriousKick,
    ExclusiveProgress,
    ExclusiveAtomicity,
    ExecutorFifo,
}

/// One instance: the executors the seats share, whether the owner may kill
/// the group from outside, whether the root spins on the sibling's flag
/// instead of waiting in a WFI, and whether the sibling waits in a WFI (for
/// the terminal) after waking the root instead of running on to its exit.
pub(super) struct SoftSmp {
    executors: u8,
    kill: bool,
    spin: bool,
    sibling_waits: bool,
    /// The seats' programs: `Classic` on both, or two exclusive programs
    /// (the hand-off instances: both seats seated, no writer, no kill).
    programs: [Program; SEATS],
    /// The host borrower's borrows (0: no host).
    host_borrows: u8,
    /// The hand-off rule's quantum: blocks a seat runs before it may yield.
    quantum: u8,
    /// The hand-off rule's cap on withheld boundaries.
    cap: u8,
}

/// The S0 instances' shape: classic programs, no host, `Q = 1`.
const fn classic(executors: u8, kill: bool, spin: bool, sibling_waits: bool) -> SoftSmp {
    SoftSmp {
        executors,
        kill,
        spin,
        sibling_waits,
        programs: [Program::Classic; SEATS],
        host_borrows: 0,
        quantum: 1,
        cap: 2,
    }
}

/// A hand-off instance: one executor, two exclusive programs.
const fn handoff(root: Program, sibling: Program, host_borrows: u8) -> SoftSmp {
    SoftSmp {
        executors: 1,
        kill: false,
        spin: false,
        sibling_waits: false,
        programs: [root, sibling],
        host_borrows,
        quantum: 1,
        cap: 2,
    }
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
        for &who in kick {
            s.seats[who].kick = true;
            s.seats[who].sent = true;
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
    fn complete(s: &World, skip_peer: bool) -> bool {
        s.seats
            .iter()
            .enumerate()
            .all(|(who, seat)| (skip_peer && who == SIBLING) || !seat.debt || !seat.lane.running())
    }

    /// Whether this is a hand-off instance (queued executor, exclusive
    /// programs) rather than an S0 instance.
    fn queued(&self) -> bool {
        self.programs[ROOT] != Program::Classic
    }

    /// A running seat owes the only executor to a seat waiting for it once
    /// it has run a block: the hand-off is due at this block entry. On the
    /// hand-off instances this is the ground truth `Enter` checks: a ticket
    /// in `order` (never the `request` bit), `Q` blocks run, and the
    /// monitor closed or `CAP` boundaries withheld.
    fn handoff_due(&self, s: &World, who: usize) -> bool {
        let seat = &s.seats[who];
        if !self.queued() {
            return seat.ran >= self.quantum
                && s.free_executors == 0
                && s.seats[1 - who].lane == Lane::Ready;
        }
        s.order[0].is_some()
            && seat.ran >= self.quantum
            && (seat.monitor.is_none() || seat.deferred >= self.cap)
    }

    /// The production rule, from the seat's `request` bit.
    fn handoff_asked(&self, s: &World, who: usize) -> bool {
        let seat = &s.seats[who];
        let window = if mutant::is(Mutant::HandoffInsideExclusive) {
            true
        } else if mutant::is(Mutant::NoTenureCap) {
            seat.monitor.is_none()
        } else {
            seat.monitor.is_none() || seat.deferred >= self.cap
        };
        seat.request && seat.ran >= self.quantum && window
    }

    /// The hand-off is asked, but the monitor is open: withhold it, once
    /// per boundary, up to `CAP` times.
    fn defer_due(&self, s: &World, who: usize) -> bool {
        let seat = &s.seats[who];
        seat.request
            && seat.ran >= self.quantum
            && seat.monitor.is_some()
            && !seat.deferred_here
            && (seat.deferred < self.cap || mutant::is(Mutant::NoTenureCap))
    }

    /// Ask the seat holding the executor, if one does, for the hand-off.
    fn ask_holder(s: &mut World) {
        for seat in &mut s.seats {
            if seat.holds_executor {
                seat.request = true;
            }
        }
    }

    fn enrol(s: &mut World, ticket: u8) {
        if let Some(slot) = s.order.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some(ticket);
        }
        Self::ask_holder(s);
    }

    fn dequeue(s: &mut World, ticket: u8) {
        if let Some(at) = s.order.iter().position(|slot| *slot == Some(ticket)) {
            for i in at..s.order.len() - 1 {
                s.order[i] = s.order[i + 1];
            }
            s.order[s.order.len() - 1] = None;
        }
    }

    fn enrolled(s: &World, ticket: u8) -> bool {
        s.order.contains(&Some(ticket))
    }

    /// A block's entry check and its end: `ran` saturates at `Q`.
    fn run_block(&self, s: &mut World, who: usize) -> Result<(), Violation> {
        if self.handoff_due(s, who) {
            return Err(Violation::HandoffSkipped);
        }
        let quantum = self.quantum;
        let seat = &mut s.seats[who];
        seat.ran = (seat.ran + 1).min(quantum);
        seat.deferred_here = false;
        Ok(())
    }

    /// Consume a pending kick: only a kicker's (`no-spurious-kick`).
    fn consume_kick(seat: &mut Seat) -> Result<(), Violation> {
        if !seat.sent {
            return Err(Violation::SpuriousKick);
        }
        seat.kick = false;
        seat.sent = false;
        Ok(())
    }

    /// Clear the monitor a give-up clears (D1.7.2), recording why.
    fn clear_monitor(seat: &mut Seat, why: Lost) {
        if seat.monitor.take().is_some() {
            seat.lost = why;
        }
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
        let sibling = if self.queued() {
            Lane::Ready
        } else {
            Lane::Unseated
        };
        World {
            seats: [Seat::new(Lane::Ready), Seat::new(sibling)],
            code: 0,
            writer: if self.queued() {
                Writer::Reclaimed
            } else {
                Writer::Idle
            },
            terminal: Terminal::Live,
            free_executors: self.executors,
            rev: [0; 5],
            counter: 0,
            order: [None; 3],
            host: HostPhase::Idle,
            host_left: self.host_borrows,
            terminal_with_running_sibling: false,
        }
    }

    fn enabled(&self, s: &World, out: &mut Vec<Op>) {
        for who in 0..SEATS {
            let seat = &s.seats[who];
            match seat.lane {
                Lane::Unseated | Lane::Left => {}
                Lane::Reserved => out.push(Op::Materialize),
                Lane::Ready if self.queued() && !Self::enrolled(s, who as u8) => {
                    out.push(Op::Enrol(who));
                }
                Lane::Ready => out.push(Op::Acquire(who)),
                Lane::InBlock(_) => out.push(Op::Leave(who)),
                Lane::Parking => out.push(Op::Wait(who)),
                // Block entry serves what the member owes first, then sees
                // the terminal, then runs the guest thread's next step.
                Lane::Boundary if seat.debt && !mutant::is(Mutant::NoServeOnEntry) => {
                    out.push(Op::Serve(who));
                }
                Lane::Boundary if s.terminal != Terminal::Live => out.push(Op::Exit(who)),
                // The hand-off instances: the hand-off, else one deferral,
                // else the program's next step, each the only step here.
                Lane::Boundary if self.queued() => {
                    out.push(if self.handoff_asked(s, who) {
                        Op::Yield(who)
                    } else if self.defer_due(s, who) {
                        Op::Defer(who)
                    } else {
                        match (self.programs[who], seat.pc) {
                            (_, 0) | (Program::Hold, 3) => Op::LoadEx(who),
                            (Program::Inc | Program::IncWake, 1)
                            | (Program::Wfi, 2)
                            | (Program::Hold, 2 | 4) => Op::StoreEx(who),
                            (Program::Inc | Program::IncWake, 2) => Op::Block(who),
                            (Program::IncWake, 3) => Op::WakePeer,
                            (Program::Wfi, 1) => Op::Idle(who),
                            (Program::Hold, 1) => Op::Spin(who),
                            _ => Op::Done(who),
                        }
                    });
                }
                Lane::Boundary => {
                    if seat.debt {
                        // `NoServeOnEntry` only: the serve is one choice.
                        out.push(Op::Serve(who));
                    }
                    if self.handoff_due(s, who) && !mutant::is(Mutant::NoYield) {
                        out.push(Op::Yield(who));
                        if !mutant::is(Mutant::OptionalYield) {
                            // The hand-off is the only step at this entry.
                            continue;
                        }
                    }
                    out.push(match (who, seat.pc) {
                        (ROOT, 0) => Op::Clone,
                        (ROOT, 1 | 3) | (SIBLING, 0) => Op::Enter(who),
                        (ROOT, 2) if self.spin => Op::Enter(who),
                        (ROOT, 2) => Op::Idle(who),
                        (ROOT, _) => Op::ExitGroup,
                        (_, 1) => Op::WakePeer,
                        (_, 2) if self.sibling_waits => Op::Idle(who),
                        (_, 2) => Op::Enter(who),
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
        match s.host {
            HostPhase::Idle if s.host_left > 0 => out.push(Op::HostBorrow),
            HostPhase::Idle => {}
            HostPhase::Enrolled => out.push(Op::HostAcquire),
            HostPhase::Holding => out.push(Op::HostRelease),
        }
    }

    fn actor(&self, op: Op) -> usize {
        match op {
            Op::Enrol(who)
            | Op::Acquire(who)
            | Op::LoadEx(who)
            | Op::StoreEx(who)
            | Op::Block(who)
            | Op::Spin(who)
            | Op::Defer(who)
            | Op::Done(who)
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
            Op::HostBorrow | Op::HostAcquire | Op::HostRelease => HOST,
        }
    }

    fn kind(&self, op: Op) -> OpKind {
        let leave = Effects::from([
            Effect::Publish(EXEC),
            Effect::Publish(ACK),
            Effect::Publish(LEFT),
        ]);
        match op {
            Op::Enrol(_)
            | Op::Acquire(_)
            | Op::LoadEx(_)
            | Op::StoreEx(_)
            | Op::Block(_)
            | Op::Spin(_)
            | Op::Defer(_)
            | Op::HostBorrow
            | Op::HostAcquire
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
            Op::Exit(_) | Op::ThreadExit | Op::Done(_) => OpKind::Finish(leave),
            Op::HostRelease => OpKind::Finish(Effects::publish(EXEC)),
            Op::WakePeer => OpKind::Finish(Effects::publish(KICK[ROOT])),
            Op::ExitGroup if mutant::is(Mutant::ExitGroupNoKick) => OpKind::Finish(leave),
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
            Op::Enrol(who) => {
                Self::enrol(s, who as u8);
                Class::Done
            }
            Op::Acquire(who) => {
                if s.free_executors == 0 || (self.queued() && s.order[0] != Some(who as u8)) {
                    return Ok(Class::NotNow(EXEC.at(ledger.epoch(EXEC))));
                }
                s.free_executors -= 1;
                Self::dequeue(s, who as u8);
                // A run that takes the executor with a ticket behind it asks
                // itself for the hand-off (#3391, level-triggered).
                let waiting = s.order[0].is_some();
                let seat = &mut s.seats[who];
                seat.holds_executor = true;
                seat.ran = 0;
                seat.request = waiting;
                seat.deferred = 0;
                seat.deferred_here = false;
                // A parked member serves what it owes before translating.
                if !mutant::is(Mutant::NoServeOnEntry) {
                    Self::serve(seat);
                }
                seat.lane = Lane::Boundary;
                Class::Done
            }
            Op::Serve(who) => {
                Self::serve(&mut s.seats[who]);
                Self::publish(s, ACK, ledger)?;
                Class::Done
            }
            Op::Enter(who) => {
                if self.handoff_due(s, who) {
                    return Err(Violation::HandoffSkipped);
                }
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
                let quantum = self.quantum;
                let seat = &mut s.seats[who];
                seat.lane = Lane::Boundary;
                seat.ran = (seat.ran + 1).min(quantum);
                if who == ROOT && seat.pc == 2 && spin {
                    // The spin reads the flag the sibling's wake sets.
                    if seat.kick {
                        Self::consume_kick(seat)?;
                        seat.pc += 1;
                    }
                } else {
                    seat.pc += 1;
                }
                Class::Done
            }
            Op::Yield(who) if self.queued() => {
                // The executor goes back to the FIFO, whose head takes it on
                // its `Acquire`; the hand-off clears the monitor (D1.7.2).
                let forced = s.seats[who].deferred >= self.cap;
                Self::stop_running(s, who, ledger, true)?;
                let seat = &mut s.seats[who];
                seat.lane = Lane::Ready;
                seat.request = false;
                if !mutant::is(Mutant::HandoffKeepsMonitor) {
                    Self::clear_monitor(seat, if forced { Lost::Forced } else { Lost::Unforced });
                }
                if mutant::is(Mutant::HandoffIsKick) {
                    seat.kick = true;
                }
                Class::Done
            }
            Op::Yield(who) => {
                // FIFO: the executor goes to the seat waiting for it, which
                // enters (serving its debt) as `Acquire` would.
                Self::stop_running(s, who, ledger, true)?;
                if mutant::is(Mutant::HandoffIsKick) {
                    s.seats[who].kick = true;
                }
                s.seats[who].lane = Lane::Ready;
                s.free_executors -= 1;
                let next = &mut s.seats[1 - who];
                next.holds_executor = true;
                next.ran = 0;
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
                if !mutant::is(Mutant::IdleKeepsMonitor) {
                    Self::clear_monitor(seat, Lost::Idle);
                }
                if mutant::is(Mutant::ProbeBeforeEnrol) {
                    seat.early_probe = Some((seat.kick, observed));
                }
                Class::Done
            }
            Op::Wait(who) => {
                // Enrolled under the park lock at the epoch read here, then
                // one probe of the request.
                let observed = ledger.epoch(KICK[who]);
                let seat = &mut s.seats[who];
                let (requested, cited) = match seat.early_probe {
                    Some((kicked, at)) => (kicked, at),
                    None => (seat.kick, observed),
                };
                if !requested {
                    return Ok(Class::NotNow(KICK[who].at(cited)));
                }
                if seat.kick {
                    Self::consume_kick(seat)?;
                }
                seat.kick = false;
                seat.early_probe = None;
                seat.pc += 1;
                seat.lane = if seat.holds_executor || mutant::is(Mutant::WaitResumesRunning) {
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
            Op::Done(who) => {
                Self::leave_domain(s, who, ledger)?;
                Class::Done
            }
            Op::LoadEx(who) => {
                self.run_block(s, who)?;
                let counter = s.counter;
                let seat = &mut s.seats[who];
                seat.monitor = Some(counter);
                seat.lost = Lost::Kept;
                seat.pc += 1;
                Class::Done
            }
            Op::StoreEx(who) => {
                self.run_block(s, who)?;
                let program = self.programs[who];
                let counter = s.counter;
                let seat = &mut s.seats[who];
                let stored = match seat.monitor.take() {
                    Some(read) => {
                        if read != counter {
                            return Err(Violation::ExclusiveAtomicity);
                        }
                        true
                    }
                    None => {
                        if seat.lost == Lost::Unforced {
                            return Err(Violation::ExclusiveProgress);
                        }
                        false
                    }
                };
                seat.pc = match (program, seat.pc, stored) {
                    (Program::Inc | Program::IncWake, _, false) => 0,
                    (Program::Hold, 2, true) => 5,
                    (_, pc, _) => pc + 1,
                };
                if stored {
                    s.counter = counter.wrapping_add(1);
                }
                Class::Done
            }
            Op::Block(who) => {
                self.run_block(s, who)?;
                s.seats[who].pc += 1;
                Class::Done
            }
            Op::Spin(who) => {
                self.run_block(s, who)?;
                let seat = &mut s.seats[who];
                if seat.kick {
                    Self::consume_kick(seat)?;
                    seat.pc += 1;
                }
                Class::Done
            }
            Op::Defer(who) => {
                let seat = &mut s.seats[who];
                seat.deferred = seat.deferred.saturating_add(1);
                seat.deferred_here = true;
                if mutant::is(Mutant::DeferConsumesRequest) {
                    seat.request = false;
                }
                Class::Done
            }
            Op::HostBorrow => {
                let barge = mutant::is(Mutant::HostFastPathBarges);
                if s.free_executors > 0 && (s.order[0].is_none() || barge) {
                    if s.order[0].is_some() {
                        return Err(Violation::ExecutorFifo);
                    }
                    s.free_executors -= 1;
                    s.host = HostPhase::Holding;
                } else {
                    Self::enrol(s, HOST_TICKET);
                    s.host = HostPhase::Enrolled;
                }
                Class::Done
            }
            Op::HostAcquire => {
                let head = s.order[0] == Some(HOST_TICKET);
                if s.free_executors == 0 || (!head && !mutant::is(Mutant::HostBarges)) {
                    return Ok(Class::NotNow(EXEC.at(ledger.epoch(EXEC))));
                }
                if !head {
                    return Err(Violation::ExecutorFifo);
                }
                s.free_executors -= 1;
                Self::dequeue(s, HOST_TICKET);
                s.host = HostPhase::Holding;
                Class::Done
            }
            Op::HostRelease => {
                s.free_executors += 1;
                s.host = HostPhase::Idle;
                s.host_left -= 1;
                Self::publish(s, EXEC, ledger)?;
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
                        // Abandoned: never seated (`pc` marks it for coverage).
                        s.seats[SIBLING].pc = u8::MAX;
                        Lane::Left
                    };
                Class::Done
            }
            Op::WakePeer => {
                s.seats[SIBLING].pc += 1;
                s.seats[ROOT].kick = true;
                s.seats[ROOT].sent = true;
                Self::publish(s, KICK[ROOT], ledger)?;
                Class::Done
            }
            Op::ExitGroup => {
                if s.seats[SIBLING].lane.running() {
                    s.terminal_with_running_sibling = true;
                }
                let kick: &[usize] = if mutant::is(Mutant::ExitGroupNoKick) {
                    &[]
                } else {
                    &[SIBLING]
                };
                Self::decide_terminal(s, kick, ledger)?;
                Self::leave_domain(s, ROOT, ledger)?;
                Class::Done
            }
            Op::Kill => {
                Self::decide_terminal(s, &[ROOT, SIBLING], ledger)?;
                Class::Done
            }
            Op::Reap => {
                let live = |seat: &Seat| {
                    if mutant::is(Mutant::ReapIgnoresParked) {
                        seat.lane.running()
                    } else {
                        seat.lane.seated()
                    }
                };
                if s.seats.iter().any(live) {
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
                let skip_peer = op == Op::Complete1 && mutant::is(Mutant::CompleteSkipsPeer);
                if !Self::complete(s, skip_peer) {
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
        let holders = s.seats.iter().filter(|seat| seat.holds_executor).count()
            + usize::from(s.host == HostPhase::Holding);
        if usize::from(s.free_executors) + holders != usize::from(self.executors)
            || s.seats
                .iter()
                .any(|seat| seat.lane.running() && !seat.holds_executor)
        {
            return Err(Violation::ExecutorLeak);
        }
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
            Violation::HandoffSkipped => "handoff-at-block-entry",
            Violation::ExecutorLeak => "executor-conservation",
            Violation::RevisionOverflow => "revision-overflow",
            Violation::SpuriousKick => "no-spurious-kick",
            Violation::ExclusiveProgress => "exclusive-progress",
            Violation::ExclusiveAtomicity => "exclusive-atomicity",
            Violation::ExecutorFifo => "executor-fifo",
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
        if root.pc == 3 && matches!(root.lane, Lane::InBlock(_)) && !self.spin {
            coverage.note("the root ran again after its WFI");
        }
        if ledger.parked(ROOT).is_some_and(|park| park.woken.is_some())
            && root.lane == Lane::Parking
            && s.terminal == Terminal::Live
        {
            coverage.note("the root parked in its WFI, then the sibling's kick woke it");
        }
        if sibling.lane == Lane::Left && root.lane.seated() && s.terminal == Terminal::Live {
            coverage.note("a non-last thread's raw exit");
        }
        if s.terminal_with_running_sibling && s.terminal == Terminal::Reaped {
            coverage.note("exit_group with a running sibling, reaped");
        }
        if s.terminal == Terminal::Reaped && sibling.lane == Lane::Left && sibling.pc == u8::MAX {
            coverage.note("a reservation abandoned at the terminal");
        }
        if s.terminal == Terminal::Reaped && sibling.lane == Lane::Left && sibling.pc == 0 {
            coverage.note("a seated sibling stopped by the terminal before its first block");
        }
        if ledger
            .parked(SIBLING)
            .is_some_and(|park| park.woken.is_some())
            && sibling.lane == Lane::Parking
            && s.terminal == Terminal::Decided
            && !self.kill
        {
            coverage.note("the exit_group kick woke the sibling parked in its WFI");
        }
        if self.spin
            && root.pc == 2
            && root.lane == Lane::Ready
            && sibling.holds_executor
            && sibling.pc >= 1
        {
            coverage.note("the spinning root yielded the only executor to the sibling");
        }
        if ledger.parked(SIBLING).is_some() && sibling.lane == Lane::Ready {
            coverage.note("the sibling waited for an executor");
        }
        if !self.queued() {
            return;
        }
        let waiting = s.order[0].is_some();
        for seat in &s.seats {
            if seat.lane == Lane::Boundary && seat.monitor.is_some() && seat.deferred > 0 && waiting
            {
                coverage.note("a hand-off withheld inside an exclusive window");
            }
            if seat.lost == Lost::Forced {
                coverage.note("a hand-off forced at CAP");
            }
            if seat.holds_executor && seat.monitor.is_some() && s.host == HostPhase::Enrolled {
                coverage.note("a host borrower waits on a run's open window");
            }
        }
        if s.host == HostPhase::Holding && s.order.iter().any(|t| matches!(t, Some(0 | 1))) {
            coverage.note("the host was served ahead of a queued run");
        }
        if s.counter == 2 && s.seats.iter().all(|seat| seat.lane == Lane::Left) {
            coverage.note("both exclusive increments landed");
        }
    }
}

/// Past the longest trace of any instance (about 40 steps with reruns).
const DEPTH: usize = 96;

/// The eight instances: one or two executors, with or without an outside
/// kill, a root that spins instead of waiting, and a sibling that waits in
/// its WFI for the terminal.
const INSTANCES: [SoftSmp; 8] = [
    classic(1, false, false, false),
    classic(1, true, false, false),
    classic(2, false, false, false),
    classic(2, true, false, false),
    classic(1, false, true, false),
    classic(2, false, true, false),
    classic(1, false, false, true),
    classic(2, false, false, true),
];

#[test]
fn the_soft_smp_protocol_is_live_on_every_instance_and_covers_its_shapes() {
    let mut coverage = Coverage::default();
    let mut states = Vec::new();
    for instance in &INSTANCES {
        let report = explore(instance, Bound::depth(DEPTH)).expect("the correct protocol holds");
        std::println!(
            "soft-smp-seats executors={} kill={} spin={} sibling_waits={}: {} states, \
             {} transitions, {} quiescent",
            instance.executors,
            instance.kill,
            instance.spin,
            instance.sibling_waits,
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
        "a reservation abandoned at the terminal",
        "a seated sibling stopped by the terminal before its first block",
        "the exit_group kick woke the sibling parked in its WFI",
        "the sibling waited for an executor",
        "the spinning root yielded the only executor to the sibling",
    ] {
        assert!(coverage.has(shape), "missing coverage: {shape}");
    }
    assert_eq!(states, STATES, "the known answer moved");
}

/// The correct protocol's distinct states per instance (in [`INSTANCES`]
/// order), closed. A pin: a change that moves it must say why. (#3392's
/// ghost `sent` flag mirrors `kick` there, and its other fields stay at
/// their initial values, so these did not move.)
const STATES: [usize; 8] = [6_556, 39_566, 8_907, 58_966, 2_460, 5_277, 5_864, 9_328];

/// The hand-off instances (#3392): one executor, exclusive programs over
/// one counter, with and without the host borrower.
const HANDOFF_INSTANCES: [SoftSmp; 4] = [
    handoff(Program::Inc, Program::Inc, 0),
    handoff(Program::Inc, Program::Inc, 2),
    handoff(Program::Wfi, Program::IncWake, 0),
    handoff(Program::Hold, Program::IncWake, 2),
];

/// [`HANDOFF_INSTANCES`]' distinct states, closed. A pin.
const HANDOFF_STATES: [usize; 4] = [547, 29_887, 343, 53_453];

#[test]
fn the_soft_smp_handoff_rule_holds_on_every_exclusive_instance() {
    let mut coverage = Coverage::default();
    let mut states = Vec::new();
    for instance in &HANDOFF_INSTANCES {
        let report = explore(instance, Bound::depth(DEPTH)).expect("the correct protocol holds");
        std::println!(
            "soft-smp-seats programs={:?} host_borrows={}: {} states, {} transitions, \
             {} quiescent",
            instance.programs,
            instance.host_borrows,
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
        "a hand-off withheld inside an exclusive window",
        "a hand-off forced at CAP",
        "a host borrower waits on a run's open window",
        "the host was served ahead of a queued run",
        "both exclusive increments landed",
    ] {
        assert!(coverage.has(shape), "missing coverage: {shape}");
    }
    assert_eq!(states, HANDOFF_STATES, "the known answer moved");
}

#[test]
fn each_soft_smp_mutant_dies_on_its_invariant() {
    let parallel = &INSTANCES[3];
    let uniprocessor = &INSTANCES[0];
    let spinning = &INSTANCES[4];
    let waiting_sibling = &INSTANCES[7];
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
        (
            Mutant::NoYield,
            Mutant::NoYield.name(),
            InvariantId::Protocol("handoff-at-block-entry"),
        ),
        (
            Mutant::OptionalYield,
            Mutant::OptionalYield.name(),
            InvariantId::Protocol("handoff-at-block-entry"),
        ),
        (
            Mutant::WaitResumesRunning,
            Mutant::WaitResumesRunning.name(),
            InvariantId::Protocol("executor-conservation"),
        ),
        (
            Mutant::ExitGroupNoKick,
            Mutant::ExitGroupNoKick.name(),
            InvariantId::I4,
        ),
        (
            Mutant::ReapIgnoresParked,
            Mutant::ReapIgnoresParked.name(),
            InvariantId::Protocol("seat-outlives-terminal"),
        ),
        (
            Mutant::CompleteSkipsPeer,
            Mutant::CompleteSkipsPeer.name(),
            InvariantId::Protocol("no-write-to-code"),
        ),
        (
            Mutant::NoServeOnEntry,
            Mutant::NoServeOnEntry.name(),
            InvariantId::Protocol("no-write-to-code"),
        ),
        (
            Mutant::HandoffIsKick,
            Mutant::HandoffIsKick.name(),
            InvariantId::Protocol("no-spurious-kick"),
        ),
        (
            Mutant::HandoffInsideExclusive,
            Mutant::HandoffInsideExclusive.name(),
            InvariantId::Protocol("exclusive-progress"),
        ),
        (
            Mutant::NoTenureCap,
            Mutant::NoTenureCap.name(),
            InvariantId::Protocol("handoff-at-block-entry"),
        ),
        (
            Mutant::DeferConsumesRequest,
            Mutant::DeferConsumesRequest.name(),
            InvariantId::Protocol("handoff-at-block-entry"),
        ),
        (
            Mutant::HandoffKeepsMonitor,
            Mutant::HandoffKeepsMonitor.name(),
            InvariantId::Protocol("exclusive-atomicity"),
        ),
        (
            Mutant::IdleKeepsMonitor,
            Mutant::IdleKeepsMonitor.name(),
            InvariantId::Protocol("exclusive-atomicity"),
        ),
        (
            Mutant::HostBarges,
            Mutant::HostBarges.name(),
            InvariantId::Protocol("executor-fifo"),
        ),
        (
            Mutant::HostFastPathBarges,
            Mutant::HostFastPathBarges.name(),
            InvariantId::Protocol("executor-fifo"),
        ),
    ];
    assert_eq!(cases.len(), Mutant::ALL.len());
    let found = mutants_killed(&cases, |which| {
        let instance = match which {
            Mutant::IdleHoldsExecutor => uniprocessor,
            Mutant::NoYield | Mutant::OptionalYield | Mutant::HandoffIsKick => spinning,
            Mutant::ExitGroupNoKick => waiting_sibling,
            Mutant::HandoffInsideExclusive | Mutant::DeferConsumesRequest => &HANDOFF_INSTANCES[0],
            Mutant::HostBarges | Mutant::HostFastPathBarges => &HANDOFF_INSTANCES[1],
            Mutant::IdleKeepsMonitor => &HANDOFF_INSTANCES[2],
            Mutant::NoTenureCap | Mutant::HandoffKeepsMonitor => &HANDOFF_INSTANCES[3],
            _ => parallel,
        };
        mutant::with(which, || explore(instance, Bound::depth(DEPTH)))
    })
    .unwrap_or_else(|why| panic!("{why}"));
    for counterexample in &found {
        std::println!("{counterexample:?}");
    }
}
