//! Soft AArch64 threads on a fixed pool of seats (#3368 S3-M; the design
//! check is #3368 c7271404858).
//!
//! Under HVPatch a seat is a guest CPU, not a thread. The carrier starts one
//! pool worker per guest CPU (`carrick-runtime`'s `ExecutorPool`), each
//! owning one seat, and the seats are fixed for the carrier's life. A thread
//! is a ring task that EL1 schedules on the seats. Three objects, kept apart:
//!
//! - **the stage-2 borrow (one):** a seat runs guest code only while it
//!   holds it (`carrick_softmmu::arbiter::SeatArbiter`), in one FIFO; a
//!   waiter asks the holder to hand it on at a block boundary. Until S2's
//!   peer shootdown the N seats are serialised on it;
//! - **seats (N, fixed):** each is in EL1's scheduler, running a task,
//!   waiting for the borrow, exited to the host to adopt a birth, idle in
//!   its WFI, or gone (only at pool stop);
//! - **tasks (M, M > N in some instances):** the root and its threads.
//!
//! Ops, each naming the production call it stands for:
//!
//! - **`Acquire(s)`**: `SeatArbiter::borrow_for_run`; "not now" on the
//!   borrow's release. **`Yield(s)`**: the hand-off at a block boundary
//!   (`Stop::Handoff`), only after the seat ran a step since it took it.
//! - **`PickRun(s)` / `PickAdopt(s)`**: EL1's scheduler takes a run-queue
//!   head, its own slot's first, then another's (stealing). An adopted task
//!   runs; an unadopted birth (`ServiceHead::FirstEntry`) exits to the host,
//!   giving the borrow up while its peer runs (a host birth, design leg (a)).
//! - **`Adopt(s)` / `AdoptBusy(s)` / `TakeResched(s)`**: `adopt_born_record` →
//!   `Kernel::adopt_born_thread_at_first_entry`, then `try_take`. A
//!   cancelled birth (`is_cancelled`) is released, never run. A busy
//!   adoption releases its custody (`release_first_entry_activation`),
//!   re-places the birth (`place_first_entry`: home slot if homed, else an
//!   idle in-guest peer, else a running in-guest peer via `least_loaded`, else
//!   `s`) and sets `resched_owed` (`owe_resched`) on that destination only when
//!   it is `Running` (`Holding`/`NeedBorrow`) or `IdleWfi` (`Parked`);
//!   `TakeResched(dest)` (`take_resched`) then consumes `dest`'s own flag and
//!   arms `dest`'s own reschedule SGI (#3420).
//!
//! **Composition with [`crate::soft_smp`] (#3420).** `soft_smp` owns S1's
//! stage-2 borrow/exclusive/cache-invalidation rules (`exclusive-progress`,
//! `exclusive-atomicity`, `no-spurious-kick`, `no-write-to-code`,
//! `no-reclaim-under-execution`). `soft_pool` owns S3's fixed-pool seat
//! lifecycle, EL1 placement/steal guards (`steal_from` never steals homed or
//! cancelled records, and leaves executor-bound work with an in-guest victim),
//! two-step host adoption, `exit_group` cancellation/reap, and carrier pool
//! stop, and also checks `handoff-at-block-entry` and `executor-fifo` on its
//! own borrow transitions.
//! - **`IdleEnter(s)` / `Probe(s)` / `Wait(s)`**: EL1's idle loop: publish
//!   the seat idle (`enter_guest_idle`) and give the borrow up, then probe
//!   the queues once, then park in the WFI until a reschedule SGI or kick.
//! - **`Enqueue`**: every op that makes a task runnable (a clone, a
//!   `CLONE_CHILD_CLEARTID` futex wake of a joiner, a preemption) queues it on
//!   its last slot (or home slot when homed) and then sends the reschedule SGI
//!   to every idle seat (`OwedPasses`, `resched_slot`; #3409's `SgiSent`
//!   delivers it before the sender's next block); `AdoptBusy` uses the
//!   two-step `owe_resched` → `TakeResched` path instead.
//! - **`Tick(s)`**: the virtual timer preempts the running task while other
//!   work is queued: the queue's only rotation.
//! - **Programs**: `Clone` is two steps, the record (`CloneEnqueue`) and
//!   its reschedule (`CloneResched`). `Join(t)` is `pthread_join`'s futex
//!   wait; `Exit` is a non-last thread's raw `exit`, which retires the task
//!   (never the seat) and wakes a joiner across seats.
//! - **`ExitGroup`** (the process terminal): cancel every other task of the
//!   group (queued, parked, held or in adoption custody) and kick only the
//!   seats holding one. **`StopTask(s)`**: a kicked seat drops its
//!   cancelled task at its next boundary and goes back to EL1's scheduler.
//!   **`Reap`** (the owner): once no seat holds a task of the space
//!   (`retire_exited_zone_space`).
//! - **`Close`** / **`CloseWait`** (carrier close, the pool stop): kick
//!   every seat, idle ones included; each seat at EL1's scheduler leaves
//!   (**`Leave(s)`**); wait until every seat has.
//!
//! Known bad constructions, each a seeded mutant that must die:
//!
//! 1. `ReschedBeforeEnqueue`: the clone's SGI goes out before its record is
//!    queued: `idle-seat-beside-work`.
//! 2. `IdleProbeBeforePublish`: the idle seat probes the queues before it
//!    publishes itself idle, so a clone between the two sends it no SGI:
//!    `idle-seat-beside-work`.
//! 3. `ReschedOnlyHome`: the reschedule goes to the cloner's own slot, not
//!    to the idle seats: `idle-seat-beside-work`.
//! 4. `JoinWakeNoResched`: the `CLEARTID` wake queues the joiner without an
//!    SGI to the idle seat: `idle-seat-beside-work`.
//! 5. `IdleHoldsBorrow` (#3352 in model form): the WFI keeps the borrow, so
//!    no other seat can run: I4.
//! 6. `AdoptionReleasesWithoutRequeue` (#1100): a busy adoption releases its
//!    custody without queueing the birth again, so nothing ever runs it: I4.
//! 7. `AdoptAfterTerminal`: adoption ignores the birth's cancellation and
//!    runs it after the reap: `space-outlives-terminal`.
//! 8. `ExitGroupNoKick`: `exit_group` doesn't kick the seat running the
//!    group's worker, so the reap waits for ever: I4.
//! 9. `ExitGroupSkipsQueued`: `exit_group` leaves a queued task on a run
//!    queue: `space-outlives-terminal`.
//! 10. `ReapWhileInstalled`: the reap ignores a seat still running a task of
//!     the space: `space-outlives-terminal`.
//! 11. `ThreadExitUnseats` (the seat-per-thread model): a thread's `exit`
//!     takes its seat with it: `seats-leave-at-pool-stop`.
//! 12. `PoolStopSkipsIdleSeat`: the pool stop kicks only busy seats, so a
//!     seat idle in its WFI never leaves: I4.
//! 13. `CloseIgnoresParked`: the pool stop counts a parked seat as gone:
//!     `seat-outlives-carrier`.
//!
//! **Stated limits.** Homed (`rec.home()`) and executor-bound (`needs_executor`)
//! placement guards are modelled, but not arbitrary CPU affinity bitmasks;
//! an unhomed task's last slot is the slot it was queued from. Preemption is
//! modelled only while other work is queued and the terminal is live. One
//! busy adoption per instance. The hand-off rule is the one-quantum form of
//! `soft_smp`'s (no exclusive monitor here: `soft_smp` owns `Q`, `CAP` and
//! the monitor). Fork is out (#3408, E5).

use std::vec::Vec;

use crate::explore::{Bound, Coverage, Protocol, explore, mutants_killed};
use crate::ledger::WaitLedger;
use crate::mutant;
use crate::{Class, Effect, Effects, InvariantId, ObjectId, OpKind, WaitId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mutant {
    ReschedBeforeEnqueue,
    IdleProbeBeforePublish,
    ReschedOnlyHome,
    JoinWakeNoResched,
    IdleHoldsBorrow,
    AdoptionReleasesWithoutRequeue,
    AdoptAfterTerminal,
    ExitGroupNoKick,
    ExitGroupSkipsQueued,
    ReapWhileInstalled,
    ThreadExitUnseats,
    PoolStopSkipsIdleSeat,
    CloseIgnoresParked,
    ScanOwnQueueOnly,
    AdoptBusyDropsResched,
    NoYield,
    BorrowSkipsFifo,
    TakeReschedNoKick,
    StealPicksCancelled,
    LeaveGuestSkipsScanEnrol,
}
crate::mutants!(Mutant {
    ReschedBeforeEnqueue,
    IdleProbeBeforePublish,
    ReschedOnlyHome,
    JoinWakeNoResched,
    IdleHoldsBorrow,
    AdoptionReleasesWithoutRequeue,
    AdoptAfterTerminal,
    ExitGroupNoKick,
    ExitGroupSkipsQueued,
    ReapWhileInstalled,
    ThreadExitUnseats,
    PoolStopSkipsIdleSeat,
    CloseIgnoresParked,
    ScanOwnQueueOnly,
    AdoptBusyDropsResched,
    NoYield,
    BorrowSkipsFifo,
    TakeReschedNoKick,
    StealPicksCancelled,
    LeaveGuestSkipsScanEnrol,
});

use crate::Mutant as _;

const SEATS: usize = 2;
const TASKS: usize = 3;
/// The run's neutral owner (reap) and the carrier (pool stop).
const OWNER: usize = SEATS;

/// A seat's WFI wake: a reschedule SGI or a kick.
const KICK: [WaitId; SEATS] = [WaitId::software(1), WaitId::software(2)];
/// The stage-2 borrow's release.
const BORROW: WaitId = WaitId::software(3);
/// A seat dropped a task of the space.
const SPACE: WaitId = WaitId::software(4);
/// A seat left the pool.
const LEFT: WaitId = WaitId::software(5);

const fn slot(wait: WaitId) -> usize {
    (wait.key - 1) as usize
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum TaskState {
    Unborn,
    /// An unadopted host birth on a run queue (a `FirstEntry` head).
    Born,
    /// Adopted and runnable, on a run queue.
    Queued,
    /// Held by a seat: running, waiting for the borrow, or in adoption.
    Held,
    /// In a futex wait (a join, or a wait nothing ends).
    Blocked,
    Exited,
    Cancelled,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Task {
    state: TaskState,
    pc: u8,
    /// `exit_group` cancelled it while a seat held it.
    cancelled: bool,
    /// The task it joins, while `Blocked` in `Join`.
    joining: Option<u8>,
    /// The slot it last ran on: where a requeue places it.
    last_slot: u8,
    /// Production `rec.home()`: pinned to one slot; `steal_from` never takes it.
    homed: Option<u8>,
    /// Production `needs_executor`: stays with an in-guest victim until it stops.
    executor_bound: bool,
}

impl Task {
    const fn new(state: TaskState) -> Self {
        Self {
            state,
            pc: 0,
            cancelled: false,
            joining: None,
            last_slot: 0,
            homed: None,
            executor_bound: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Lane {
    /// Wants the borrow (a ticket in `order`).
    NeedBorrow,
    /// Holds the borrow: in EL1's scheduler (`task == None`) or running.
    Holding,
    /// Holding its own queue lock while leaving guest custody (`leave_guest`).
    LeavingGuest,
    /// Exited to the host to adopt the birth it took.
    Adopting,
    /// `IdleProbeBeforePublish` only: probed, not yet published.
    Unpublished,
    /// Published idle, the borrow given up, its one probe still to run.
    Idle,
    /// In its WFI.
    Parked,
    /// Left the pool.
    Left,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Seat {
    lane: Lane,
    task: Option<u8>,
    /// A reschedule SGI or kick not yet taken.
    kick: bool,
    /// Published idle (`enter_guest_idle`).
    idle: bool,
    /// A waiter asked for the borrow.
    request: bool,
    /// It ran a step since it took the borrow.
    ran: bool,
    /// Host set `owe_resched` after `AdoptBusy` or `owe_scan_passes`; `TakeResched` consumes it.
    resched_owed: bool,
    /// Idle scanner enrolled on a peer's queue (`slot_lock_or_enrol_scan`);
    /// `leave_guest` (`PickAdopt`) delivers `owe_scan_passes` to wake it.
    scan_enrolled: bool,
}

impl Seat {
    const fn new(lane: Lane, task: Option<u8>) -> Self {
        Self {
            lane,
            task,
            kick: false,
            idle: false,
            request: false,
            ran: false,
            resched_owed: false,
            scan_enrolled: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Terminal {
    Live,
    Decided,
    Reaped,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Carrier {
    Open,
    Closing,
    Closed,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct World {
    seats: [Seat; SEATS],
    tasks: [Task; TASKS],
    /// One run queue per slot, in order.
    queues: [[Option<u8>; TASKS]; SEATS],
    holder: Option<u8>,
    order: [Option<u8>; SEATS],
    /// The worker's flag the root spins on.
    flag: bool,
    /// Ghost: a queued record whose reschedule is still owed by its queuer.
    owed: bool,
    busy_left: u8,
    terminal: Terminal,
    carrier: Carrier,
    rev: [u64; 5],
}

/// A task's program step.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Step {
    CloneEnqueue(u8),
    CloneEnqueueHomed(u8),
    CloneEnqueueExecBound(u8),
    CloneResched,
    Join(u8),
    Work,
    SetFlag,
    SpinFlag,
    Spin,
    Block,
    Exit,
    ExitGroup,
}

/// An op and the waits it publishes in the state it is enabled in (bit `i`
/// for wait key `i + 1`), so its declared effects are exactly its
/// publications.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Op {
    act: Act,
    pubs: u8,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Act {
    Acquire(usize),
    Yield(usize),
    ConsumeKick(usize),
    StopTask(usize),
    PickRun(usize),
    PickAdopt(usize),
    FinishLeaveGuest(usize),
    Adopt(usize),
    AdoptBusy(usize),
    TakeResched(usize),
    IdleEnter(usize),
    Publish(usize),
    Probe(usize),
    Wait(usize),
    Tick(usize),
    Leave(usize),
    Run(usize, Step),
    Reap,
    Close,
    CloseWait,
}

#[derive(Debug)]
pub(super) enum Violation {
    IdleSeatBesideWork,
    SpaceOutlivesTerminal,
    SeatsLeaveAtPoolStop,
    SeatOutlivesCarrier,
    BorrowConservation,
    HandoffAtBlockEntry,
    ExecutorFifo,
    RevisionOverflow,
}

/// One instance: its seats, its programs (the root's first), and its tasks.
pub(super) struct SoftPool {
    name: &'static str,
    seats: usize,
    /// The virtual timer preempts a running task while work is queued.
    preempt: bool,
    programs: [&'static [Step]; TASKS],
}

const JOIN: SoftPool = SoftPool {
    name: "join",
    seats: 2,
    preempt: false,
    programs: [
        &[
            Step::CloneEnqueue(1),
            Step::CloneResched,
            Step::Join(1),
            Step::ExitGroup,
        ],
        &[Step::Work, Step::Exit],
        &[],
    ],
};

/// `exit_group` with the worker spinning (running, waiting for the borrow,
/// or still an unadopted birth).
const SPIN: SoftPool = SoftPool {
    name: "spin",
    seats: 2,
    preempt: false,
    programs: [
        &[
            Step::CloneEnqueue(1),
            Step::CloneResched,
            Step::SpinFlag,
            Step::ExitGroup,
        ],
        &[Step::SetFlag, Step::Spin],
        &[],
    ],
};

/// `exit_group` with the worker parked in a futex wait.
const PARKED: SoftPool = SoftPool {
    name: "parked",
    seats: 2,
    preempt: false,
    programs: [
        &[
            Step::CloneEnqueue(1),
            Step::CloneResched,
            Step::SpinFlag,
            Step::ExitGroup,
        ],
        &[Step::SetFlag, Step::Block],
        &[],
    ],
};

/// `exit_group` straight after the clone: the worker an unadopted birth,
/// in adoption custody, waiting for the borrow, or running.
const GROUP: SoftPool = SoftPool {
    name: "group",
    seats: 2,
    preempt: false,
    programs: [
        &[Step::CloneEnqueue(1), Step::CloneResched, Step::ExitGroup],
        &[Step::Spin],
        &[],
    ],
};

/// More tasks than seats on one seat: the timer is the only rotation.
const ONE_SEAT: SoftPool = SoftPool {
    name: "one-seat",
    seats: 1,
    preempt: true,
    programs: SPIN.programs,
};

/// Three tasks on two seats, both threads joined.
const THREE: SoftPool = SoftPool {
    name: "three",
    seats: 2,
    preempt: false,
    programs: [
        &[
            Step::CloneEnqueue(1),
            Step::CloneResched,
            Step::CloneEnqueue(2),
            Step::CloneResched,
            Step::Join(1),
            Step::Join(2),
            Step::ExitGroup,
        ],
        &[Step::Work, Step::Exit],
        &[Step::Work, Step::Exit],
    ],
};

/// A homed record (`rec.home() == Some(0)`) queued on slot 0 while seat 1
/// idles: seat 1 never steals it; seat 0 runs it once root parks in `Join`.
const HOMED: SoftPool = SoftPool {
    name: "homed",
    seats: 2,
    preempt: false,
    programs: [
        &[
            Step::CloneEnqueueHomed(1),
            Step::CloneResched,
            Step::Join(1),
            Step::ExitGroup,
        ],
        &[Step::Work, Step::Exit],
        &[],
    ],
};

/// An executor-bound record (`needs_executor`) queued on slot 0 behind a homed
/// `Born` task 2: while seat 0 is in-guest, seat 1 probes and leaves task 1 on
/// slot 0; once seat 0 drops root in `Join(1)` and enters `Lane::Adopting` for
/// homed task 2 (host-stopped), seat 1 steals executor-bound task 1.
const EXEC_BOUND: SoftPool = SoftPool {
    name: "exec-bound",
    seats: 2,
    preempt: false,
    programs: [
        &[
            Step::CloneEnqueueHomed(2),
            Step::CloneResched,
            Step::CloneEnqueueExecBound(1),
            Step::Join(1),
            Step::Join(2),
            Step::ExitGroup,
        ],
        &[Step::Work, Step::Exit],
        &[Step::Work, Step::Exit],
    ],
};

impl SoftPool {
    fn publish(s: &mut World, wait: WaitId, ledger: &mut WaitLedger) -> Result<(), Violation> {
        let rev = &mut s.rev[slot(wait)];
        *rev = rev.checked_add(1).ok_or(Violation::RevisionOverflow)?;
        ledger.advance_to(wait, *rev);
        ledger.wake(wait);
        Ok(())
    }

    fn kick(s: &mut World, who: usize, ledger: &mut WaitLedger) -> Result<(), Violation> {
        s.seats[who].kick = true;
        Self::publish(s, KICK[who], ledger)
    }

    fn any_queued(s: &World) -> bool {
        s.queues.iter().any(|queue| queue[0].is_some())
    }

    /// Production `steal_from` placement guards (`carrick-sched-core/src/lib.rs`):
    /// - never picks a cancelled task;
    /// - never steals a homed (`rec.home()`) task from another slot;
    /// - leaves executor-bound non-`FirstEntry` work with an in-guest victim
    ///   (`!matches!(lane, Lane::Adopting | Lane::Left)`, matching `SlotState::in_guest`),
    ///   stealing it once the victim stops in host custody.
    fn pickable_from(s: &World, thief: usize, victim: usize, task_id: u8) -> bool {
        let task = &s.tasks[task_id as usize];
        if (task.cancelled || task.state == TaskState::Cancelled)
            && !mutant::is(Mutant::StealPicksCancelled)
        {
            return false;
        }
        if thief == victim {
            return task.homed.is_none_or(|h| h as usize == thief);
        }
        if mutant::is(Mutant::ScanOwnQueueOnly) {
            return false;
        }
        if task.homed.is_some() {
            return false;
        }
        if s.seats[victim].lane == Lane::LeavingGuest {
            // Peer holds its queue lock during `leave_guest`: `slot_lock_or_enrol_scan`
            // returns Busy and enrolls a rescan on lock release.
            return false;
        }
        let victim_in_guest = !matches!(s.seats[victim].lane, Lane::Adopting | Lane::Left);
        if victim_in_guest && task.executor_bound && task.state != TaskState::Born {
            return false;
        }
        true
    }

    /// First `(slot, queue_index, task_id)` that seat `who` may pick (own queue
    /// first, then stealing across peers).
    fn find_pickable(&self, s: &World, who: usize) -> Option<(usize, usize, u8)> {
        for off in 0..self.seats {
            let slot = (who + off) % self.seats;
            for (idx, entry) in s.queues[slot].iter().enumerate() {
                let Some(task) = *entry else {
                    break;
                };
                if Self::pickable_from(s, who, slot, task) {
                    return Some((slot, idx, task));
                }
            }
        }
        None
    }

    fn work_visible_for(&self, s: &World, who: usize) -> bool {
        self.find_pickable(s, who).is_some()
    }

    /// Pickable work whose presence guarantees a peer wake if `who` is parked.
    /// An `executor_bound` non-`Born` task on a peer only became stealable when
    /// that peer left guest: a peer that parked uncontended (`!scan_enrolled`)
    /// is not owed a wake (the victim itself returns to run it), whereas a peer
    /// that contended on the peer's held queue lock (`scan_enrolled`) IS owed
    /// `owe_scan_passes` on lock release.
    fn guaranteed_work_for(&self, s: &World, who: usize) -> bool {
        if s.seats[who].scan_enrolled && self.work_visible_for(s, who) {
            return true;
        }
        for off in 0..self.seats {
            let slot = (who + off) % self.seats;
            for entry in &s.queues[slot] {
                let Some(task) = *entry else {
                    break;
                };
                if !Self::pickable_from(s, who, slot, task) {
                    continue;
                }
                let rec = &s.tasks[task as usize];
                if slot != who && rec.executor_bound && rec.state != TaskState::Born {
                    continue;
                }
                return true;
            }
        }
        false
    }

    fn push(s: &mut World, slot: usize, task: u8) {
        if let Some(entry) = s.queues[slot].iter_mut().find(|entry| entry.is_none()) {
            *entry = Some(task);
        }
    }

    fn remove_at(s: &mut World, slot: usize, idx: usize) -> u8 {
        let task = s.queues[slot][idx].expect("queued task at idx");
        for i in idx..TASKS - 1 {
            s.queues[slot][i] = s.queues[slot][i + 1];
        }
        s.queues[slot][TASKS - 1] = None;
        task
    }

    /// The reschedule SGI to every idle seat but `from` (`OwedPasses`).
    fn resched(
        &self,
        s: &mut World,
        from: usize,
        ledger: &mut WaitLedger,
    ) -> Result<(), Violation> {
        if mutant::is(Mutant::ReschedOnlyHome) {
            return Self::kick(s, from, ledger);
        }
        for who in 0..self.seats {
            if who != from && s.seats[who].idle {
                Self::kick(s, who, ledger)?;
            }
        }
        Ok(())
    }

    /// Queue `task` on its `last_slot` (home slot when homed) and send the
    /// reschedule SGI when `resched` is true.
    fn enqueue(
        &self,
        s: &mut World,
        from: usize,
        task: u8,
        state: TaskState,
        resched: bool,
        ledger: &mut WaitLedger,
    ) -> Result<(), Violation> {
        s.tasks[task as usize].state = state;
        let last_slot = s.tasks[task as usize].last_slot as usize;
        Self::push(s, last_slot, task);
        if resched {
            self.resched(s, from, ledger)?;
        }
        Ok(())
    }

    fn want_borrow(s: &mut World, who: usize) {
        s.seats[who].lane = Lane::NeedBorrow;
        if let Some(entry) = s.order.iter_mut().find(|entry| entry.is_none()) {
            *entry = Some(who as u8);
        }
        if let Some(holder) = s.holder {
            s.seats[holder as usize].request = true;
        }
    }

    fn release(s: &mut World, who: usize, ledger: &mut WaitLedger) -> Result<(), Violation> {
        if s.holder == Some(who as u8) {
            s.holder = None;
        }
        s.seats[who].request = false;
        Self::publish(s, BORROW, ledger)
    }

    /// A seat drops the task it ran: back to EL1's scheduler.
    fn drop_task(s: &mut World, who: usize, ledger: &mut WaitLedger) -> Result<(), Violation> {
        s.seats[who].task = None;
        Self::publish(s, SPACE, ledger)
    }

    /// The seat holds a task of the space: it is installed, or about to be.
    fn installs(seat: &Seat) -> bool {
        seat.task.is_some() && matches!(seat.lane, Lane::Holding | Lane::NeedBorrow)
    }

    fn step_of(&self, s: &World, task: u8) -> Option<Step> {
        let program = self.programs[task as usize];
        program.get(s.tasks[task as usize].pc as usize).copied()
    }

    fn run_step(
        &self,
        s: &mut World,
        who: usize,
        step: Step,
        ledger: &mut WaitLedger,
    ) -> Result<(), Violation> {
        let task = s.seats[who].task.expect("a running seat holds a task");
        let t = task as usize;
        s.seats[who].ran = true;
        s.tasks[t].last_slot = who as u8;
        match step {
            Step::CloneEnqueue(child)
            | Step::CloneEnqueueHomed(child)
            | Step::CloneEnqueueExecBound(child) => {
                s.tasks[t].pc += 1;
                s.tasks[child as usize].last_slot = who as u8;
                if matches!(step, Step::CloneEnqueueHomed(_)) {
                    s.tasks[child as usize].homed = Some(who as u8);
                }
                if matches!(step, Step::CloneEnqueueExecBound(_)) {
                    s.tasks[child as usize].executor_bound = true;
                }
                if mutant::is(Mutant::ReschedBeforeEnqueue) {
                    // The SGI first; the record follows in the next step.
                    self.resched(s, who, ledger)?;
                } else {
                    let initial_state = if matches!(step, Step::CloneEnqueueExecBound(_)) {
                        TaskState::Queued
                    } else {
                        TaskState::Born
                    };
                    self.enqueue(s, who, child, initial_state, false, ledger)?;
                    if !matches!(step, Step::CloneEnqueueExecBound(_)) {
                        s.owed = true;
                    }
                }
            }
            Step::CloneResched => {
                s.tasks[t].pc += 1;
                if mutant::is(Mutant::ReschedBeforeEnqueue) {
                    let (child, initial_state) = match self.programs[t][s.tasks[t].pc as usize - 2]
                    {
                        Step::CloneEnqueue(child) | Step::CloneEnqueueHomed(child) => {
                            (child, TaskState::Born)
                        }
                        Step::CloneEnqueueExecBound(child) => (child, TaskState::Queued),
                        _ => unreachable!("a resched follows its clone"),
                    };
                    self.enqueue(s, who, child, initial_state, false, ledger)?;
                } else {
                    self.resched(s, who, ledger)?;
                    s.owed = false;
                }
            }
            Step::Join(target) => {
                if s.tasks[target as usize].state == TaskState::Exited {
                    s.tasks[t].pc += 1;
                } else {
                    s.tasks[t].state = TaskState::Blocked;
                    s.tasks[t].joining = Some(target);
                    Self::drop_task(s, who, ledger)?;
                }
            }
            Step::Work => s.tasks[t].pc += 1,
            Step::SetFlag => {
                s.flag = true;
                s.tasks[t].pc += 1;
            }
            Step::SpinFlag => {
                if s.flag {
                    s.tasks[t].pc += 1;
                }
            }
            Step::Spin => {}
            Step::Block => {
                s.tasks[t].state = if s.tasks[t].cancelled {
                    TaskState::Cancelled
                } else {
                    TaskState::Blocked
                };
                Self::drop_task(s, who, ledger)?;
            }
            Step::Exit => {
                s.tasks[t].state = TaskState::Exited;
                Self::drop_task(s, who, ledger)?;
                // The CLONE_CHILD_CLEARTID futex wake of a joiner.
                if let Some(joiner) = (0..TASKS).find(|&j| {
                    s.tasks[j].state == TaskState::Blocked && s.tasks[j].joining == Some(task)
                }) {
                    s.tasks[joiner].joining = None;
                    s.tasks[joiner].pc += 1;
                    let resched = !mutant::is(Mutant::JoinWakeNoResched);
                    self.enqueue(s, who, joiner as u8, TaskState::Queued, resched, ledger)?;
                }
                if mutant::is(Mutant::ThreadExitUnseats) {
                    Self::release(s, who, ledger)?;
                    s.seats[who].lane = Lane::Left;
                    Self::publish(s, LEFT, ledger)?;
                }
            }
            Step::ExitGroup => {
                s.terminal = Terminal::Decided;
                s.tasks[t].state = TaskState::Exited;
                s.tasks[t].pc += 1;
                for other in 0..TASKS {
                    if other == t {
                        continue;
                    }
                    match s.tasks[other].state {
                        TaskState::Born | TaskState::Queued => {
                            // Mark cancelled in place while `Terminal::Decided` so
                            // `steal_from`/`pickable_from` encounters and skips the
                            // cancelled queued record before `Reap` drains queues.
                            s.tasks[other].cancelled = true;
                        }
                        TaskState::Blocked => s.tasks[other].state = TaskState::Cancelled,
                        TaskState::Held => s.tasks[other].cancelled = true,
                        _ => {}
                    }
                }
                Self::drop_task(s, who, ledger)?;
                for seat in 0..self.seats {
                    if seat != who
                        && s.seats[seat].task.is_some()
                        && !mutant::is(Mutant::ExitGroupNoKick)
                    {
                        Self::kick(s, seat, ledger)?;
                    }
                }
            }
        }
        Ok(())
    }
}

impl SoftPool {
    fn enabled_acts(&self, s: &World, out: &mut Vec<Act>) {
        for who in 0..self.seats {
            let seat = &s.seats[who];
            match seat.lane {
                Lane::Left => {}
                Lane::NeedBorrow => out.push(Act::Acquire(who)),
                Lane::LeavingGuest => out.push(Act::FinishLeaveGuest(who)),
                Lane::Adopting => {
                    out.push(Act::Adopt(who));
                    if s.busy_left > 0
                        && s.seats[who]
                            .task
                            .is_some_and(|t| !s.tasks[t as usize].executor_bound)
                    {
                        out.push(Act::AdoptBusy(who));
                    }
                }
                Lane::Unpublished => out.push(Act::Publish(who)),
                Lane::Idle => {
                    if seat.resched_owed {
                        out.push(Act::TakeResched(who));
                    } else {
                        out.push(Act::Probe(who));
                    }
                }
                Lane::Parked => {
                    if seat.resched_owed {
                        out.push(Act::TakeResched(who));
                    } else {
                        out.push(Act::Wait(who));
                    }
                }
                Lane::Holding => {
                    let cancelled = seat
                        .task
                        .is_some_and(|task| s.tasks[task as usize].cancelled);
                    if seat.resched_owed {
                        out.push(Act::TakeResched(who));
                        continue;
                    }
                    if seat.kick {
                        out.push(if cancelled {
                            Act::StopTask(who)
                        } else {
                            Act::ConsumeKick(who)
                        });
                        continue;
                    }
                    if seat.request && seat.ran && !mutant::is(Mutant::NoYield) {
                        out.push(Act::Yield(who));
                        continue;
                    }
                    match seat.task {
                        None if s.carrier != Carrier::Open => out.push(Act::Leave(who)),
                        None => {
                            let head = self.find_pickable(s, who);
                            out.push(match head {
                                Some((slot, _, task))
                                    if s.tasks[task as usize].state == TaskState::Born
                                        || (slot == who
                                            && s.tasks[task as usize].executor_bound) =>
                                {
                                    Act::PickAdopt(who)
                                }
                                Some(_) => Act::PickRun(who),
                                None => Act::IdleEnter(who),
                            });
                        }
                        Some(task) => {
                            if let Some(step) = self.step_of(s, task) {
                                out.push(Act::Run(who, step));
                            }
                            if self.preempt && s.terminal == Terminal::Live && Self::any_queued(s) {
                                out.push(Act::Tick(who));
                            }
                        }
                    }
                }
            }
        }
        match (s.terminal, s.carrier) {
            (Terminal::Decided, _) => out.push(Act::Reap),
            (Terminal::Reaped, Carrier::Open) => out.push(Act::Close),
            (_, Carrier::Closing) => out.push(Act::CloseWait),
            _ => {}
        }
    }

    fn actor_of(&self, op: Act) -> usize {
        match op {
            Act::Acquire(who)
            | Act::Yield(who)
            | Act::ConsumeKick(who)
            | Act::StopTask(who)
            | Act::PickRun(who)
            | Act::PickAdopt(who)
            | Act::FinishLeaveGuest(who)
            | Act::Adopt(who)
            | Act::AdoptBusy(who)
            | Act::TakeResched(who)
            | Act::IdleEnter(who)
            | Act::Publish(who)
            | Act::Probe(who)
            | Act::Wait(who)
            | Act::Tick(who)
            | Act::Leave(who)
            | Act::Run(who, _) => who,
            Act::Reap | Act::Close | Act::CloseWait => OWNER,
        }
    }

    fn apply(&self, s: &mut World, op: Act, ledger: &mut WaitLedger) -> Result<Class, Violation> {
        Ok(match op {
            Act::Acquire(who) => {
                if s.holder.is_some() {
                    return Ok(Class::NotNow(BORROW.at(ledger.epoch(BORROW))));
                }
                let turn = s.order[0] == Some(who as u8);
                if !turn && !mutant::is(Mutant::BorrowSkipsFifo) {
                    return Ok(Class::NotNow(BORROW.at(ledger.epoch(BORROW))));
                }
                if !turn {
                    return Err(Violation::ExecutorFifo);
                }
                for i in 0..SEATS - 1 {
                    s.order[i] = s.order[i + 1];
                }
                s.order[SEATS - 1] = None;
                s.holder = Some(who as u8);
                let waiting = s.order[0].is_some();
                let seat = &mut s.seats[who];
                seat.lane = Lane::Holding;
                seat.ran = false;
                seat.request = waiting;
                Class::Done
            }
            Act::Yield(who) => {
                Self::release(s, who, ledger)?;
                Self::want_borrow(s, who);
                Class::Done
            }
            Act::ConsumeKick(who) => {
                s.seats[who].kick = false;
                Class::Done
            }
            Act::StopTask(who) => {
                let task = s.seats[who].task.expect("a kicked seat holds its task");
                s.seats[who].kick = false;
                s.tasks[task as usize].state = TaskState::Cancelled;
                Self::drop_task(s, who, ledger)?;
                Class::Done
            }
            Act::PickRun(who) => {
                if s.seats[who].ran && s.order[0].is_some() {
                    return Err(Violation::HandoffAtBlockEntry);
                }
                let (slot, idx, _) = self.find_pickable(s, who).expect("a pickable task");
                let task = Self::remove_at(s, slot, idx);
                if s.tasks[task as usize].cancelled
                    || s.tasks[task as usize].state == TaskState::Cancelled
                {
                    return Err(Violation::SpaceOutlivesTerminal);
                }
                if slot != who && s.tasks[task as usize].executor_bound {
                    // Production `steal_from` queues a rescued `needs_executor`
                    // record onto the thief's queue and returns `None`; the
                    // thief then exits to host service (`PickAdopt`) on its
                    // next pick rather than installing it directly.
                    s.tasks[task as usize].last_slot = who as u8;
                    Self::push(s, who, task);
                    s.seats[who].ran = true;
                    return Ok(Class::Done);
                }
                s.tasks[task as usize].state = TaskState::Held;
                s.seats[who].task = Some(task);
                s.seats[who].ran = true;
                Class::Done
            }
            Act::PickAdopt(who) => {
                if s.seats[who].ran && s.order[0].is_some() {
                    return Err(Violation::HandoffAtBlockEntry);
                }
                let (slot, idx, _) = self.find_pickable(s, who).expect("a pickable birth");
                let task = Self::remove_at(s, slot, idx);
                if s.tasks[task as usize].cancelled
                    || s.tasks[task as usize].state == TaskState::Cancelled
                {
                    return Err(Violation::SpaceOutlivesTerminal);
                }
                s.tasks[task as usize].state = TaskState::Held;
                s.seats[who].task = Some(task);
                // The FirstEntry exit to the host gives the borrow up.
                Self::release(s, who, ledger)?;
                if s.queues[who][0].is_some() {
                    // Hold `who`'s queue lock across `leave_guest` so a
                    // concurrent idle `Probe` can contend and enrol a scan
                    // (`slot_lock_or_enrol_scan`).
                    s.seats[who].lane = Lane::LeavingGuest;
                } else {
                    s.seats[who].lane = Lane::Adopting;
                }
                Self::publish(s, SPACE, ledger)?;
                Class::Done
            }
            Act::FinishLeaveGuest(who) => {
                s.seats[who].lane = Lane::Adopting;
                if !mutant::is(Mutant::LeaveGuestSkipsScanEnrol) {
                    for (other, &kick_wait) in KICK.iter().enumerate().take(self.seats) {
                        if other != who && s.seats[other].scan_enrolled {
                            s.seats[other].scan_enrolled = false;
                            s.seats[other].resched_owed = true;
                            if s.seats[other].lane == Lane::Parked {
                                Self::publish(s, kick_wait, ledger)?;
                            }
                        }
                    }
                }
                Class::Done
            }
            Act::Adopt(who) => {
                let task = s.seats[who].task.expect("adoption custody");
                if s.tasks[task as usize].cancelled && !mutant::is(Mutant::AdoptAfterTerminal) {
                    s.tasks[task as usize].state = TaskState::Cancelled;
                    s.seats[who].task = None;
                } else {
                    s.tasks[task as usize].executor_bound = false;
                }
                Self::want_borrow(s, who);
                Class::Done
            }
            Act::AdoptBusy(who) => {
                let task = s.seats[who].task.take().expect("adoption custody");
                s.busy_left -= 1;
                if s.tasks[task as usize].cancelled {
                    s.tasks[task as usize].state = TaskState::Cancelled;
                } else if !mutant::is(Mutant::AdoptionReleasesWithoutRequeue) {
                    // Two-step production path (#3420): unsuccessful adoption
                    // releases custody (`release_first_entry_activation`),
                    // `place_first_entry` selects one destination slot (home
                    // if homed, else an idle in-guest peer `find_idle_except`,
                    // else an in-guest peer `least_loaded(rec, true)`, else
                    // `who`), queues the birth there, and owes `owe_resched`
                    // only when `dest` is `Running` (`Holding`/`NeedBorrow`) or
                    // `IdleWfi` (`Parked`), matching `carrick-sched-core`.
                    let prev_last = s.tasks[task as usize].last_slot as usize;
                    let in_guest = |slot: usize| {
                        !matches!(
                            s.seats[slot].lane,
                            Lane::LeavingGuest | Lane::Adopting | Lane::Left
                        )
                    };
                    let queue_len = |slot: usize| s.queues[slot].iter().flatten().count();
                    let dest = if let Some(home) = s.tasks[task as usize].homed {
                        home as usize
                    } else if prev_last < self.seats && in_guest(prev_last) {
                        prev_last
                    } else if let Some(idle) =
                        (0..self.seats).find(|&slot| in_guest(slot) && s.seats[slot].idle)
                    {
                        idle
                    } else if let Some(running) = (0..self.seats)
                        .filter(|&slot| in_guest(slot))
                        .min_by_key(|&slot| queue_len(slot))
                    {
                        running
                    } else if let Some(driven) = (0..self.seats)
                        .filter(|&slot| s.seats[slot].lane != Lane::Left)
                        .min_by_key(|&slot| queue_len(slot))
                    {
                        driven
                    } else {
                        prev_last
                    };
                    s.tasks[task as usize].last_slot = dest as u8;
                    self.enqueue(s, who, task, TaskState::Born, false, ledger)?;
                    let resched = matches!(
                        s.seats[dest].lane,
                        Lane::Holding | Lane::NeedBorrow | Lane::Parked
                    );
                    if resched {
                        if !mutant::is(Mutant::AdoptBusyDropsResched) {
                            s.seats[dest].resched_owed = true;
                        }
                        if s.seats[dest].lane == Lane::Parked {
                            // `deliver_placement` kicks the sleeping WFI vCPU so
                            // it wakes to consume `take_resched(dest)`.
                            Self::publish(s, KICK[dest], ledger)?;
                        }
                    }
                }
                Self::want_borrow(s, who);
                Class::Done
            }
            Act::TakeResched(who) => {
                s.seats[who].resched_owed = false;
                if !mutant::is(Mutant::TakeReschedNoKick) {
                    Self::kick(s, who, ledger)?;
                }
                Class::Done
            }
            Act::IdleEnter(who) => {
                if mutant::is(Mutant::IdleProbeBeforePublish) {
                    // The probe runs first, then the publication.
                    if self.work_visible_for(s, who) || s.carrier != Carrier::Open {
                        return Ok(Class::Done);
                    }
                    Self::release(s, who, ledger)?;
                    s.seats[who].lane = Lane::Unpublished;
                    return Ok(Class::Done);
                }
                s.seats[who].idle = true;
                if !mutant::is(Mutant::IdleHoldsBorrow) {
                    Self::release(s, who, ledger)?;
                }
                s.seats[who].lane = Lane::Idle;
                Class::Done
            }
            Act::Publish(who) => {
                s.seats[who].idle = true;
                s.seats[who].lane = Lane::Parked;
                Class::Done
            }
            Act::Probe(who) => {
                if self.work_visible_for(s, who) || s.carrier != Carrier::Open || s.seats[who].kick
                {
                    s.seats[who].idle = false;
                    s.seats[who].kick = false;
                    s.seats[who].scan_enrolled = false;
                    if s.holder != Some(who as u8) {
                        Self::want_borrow(s, who);
                    } else {
                        s.seats[who].lane = Lane::Holding;
                    }
                } else {
                    let peer_lock_held = (0..self.seats)
                        .any(|other| other != who && s.seats[other].lane == Lane::LeavingGuest);
                    s.seats[who].scan_enrolled = peer_lock_held;
                    s.seats[who].lane = Lane::Parked;
                }
                Class::Done
            }
            Act::Wait(who) => {
                if !s.seats[who].kick {
                    return Ok(Class::NotNow(KICK[who].at(ledger.epoch(KICK[who]))));
                }
                s.seats[who].kick = false;
                s.seats[who].idle = false;
                s.seats[who].scan_enrolled = false;
                if s.holder == Some(who as u8) {
                    s.seats[who].lane = Lane::Holding;
                } else {
                    Self::want_borrow(s, who);
                }
                Class::Done
            }
            Act::Tick(who) => {
                let task = s.seats[who].task.take().expect("a running task");
                s.tasks[task as usize].last_slot = who as u8;
                self.enqueue(s, who, task, TaskState::Queued, true, ledger)?;
                Class::Done
            }
            Act::Leave(who) => {
                Self::release(s, who, ledger)?;
                s.seats[who].lane = Lane::Left;
                Self::publish(s, LEFT, ledger)?;
                Class::Done
            }
            Act::Run(who, step) => {
                if s.seats[who].ran && s.order[0].is_some() {
                    return Err(Violation::HandoffAtBlockEntry);
                }
                self.run_step(s, who, step, ledger)?;
                Class::Done
            }
            Act::Reap => {
                let installed = |seat: &Seat| {
                    Self::installs(seat)
                        && !(mutant::is(Mutant::ReapWhileInstalled) && seat.lane == Lane::Holding)
                };
                if s.seats[..self.seats].iter().any(installed) {
                    return Ok(Class::NotNow(SPACE.at(ledger.epoch(SPACE))));
                }
                if !mutant::is(Mutant::ExitGroupSkipsQueued) {
                    for other in 0..TASKS {
                        if s.tasks[other].cancelled
                            && matches!(s.tasks[other].state, TaskState::Born | TaskState::Queued)
                        {
                            s.tasks[other].state = TaskState::Cancelled;
                            for queue in &mut s.queues {
                                if let Some(at) = queue.iter().position(|e| *e == Some(other as u8))
                                {
                                    for i in at..TASKS - 1 {
                                        queue[i] = queue[i + 1];
                                    }
                                    queue[TASKS - 1] = None;
                                }
                            }
                        }
                    }
                }
                s.terminal = Terminal::Reaped;
                Class::Done
            }
            Act::Close => {
                s.carrier = Carrier::Closing;
                for who in 0..self.seats {
                    if mutant::is(Mutant::PoolStopSkipsIdleSeat)
                        && matches!(s.seats[who].lane, Lane::Parked | Lane::Idle)
                    {
                        continue;
                    }
                    Self::kick(s, who, ledger)?;
                }
                Class::Done
            }
            Act::CloseWait => {
                let gone = |seat: &Seat| {
                    seat.lane == Lane::Left
                        || (mutant::is(Mutant::CloseIgnoresParked) && seat.lane == Lane::Parked)
                };
                if !s.seats[..self.seats].iter().all(gone) {
                    return Ok(Class::NotNow(LEFT.at(ledger.epoch(LEFT))));
                }
                s.carrier = Carrier::Closed;
                Class::Done
            }
        })
    }
}

impl Protocol for SoftPool {
    type State = World;
    type Op = Op;
    type Violation = Violation;
    const NAME: &'static str = "soft-pool-seats";

    fn nonblocking(&self, _: Op) -> bool {
        false
    }

    fn init(&self) -> World {
        let mut seats = [Seat::new(Lane::Left, None); SEATS];
        seats[0] = Seat::new(Lane::Holding, Some(0));
        // The pool started every seat; the root's runs, the others idle in
        // their WFI.
        for seat in seats.iter_mut().take(self.seats).skip(1) {
            *seat = Seat::new(Lane::Parked, None);
            seat.idle = true;
        }
        let mut tasks = [Task::new(TaskState::Unborn); TASKS];
        tasks[0].state = TaskState::Held;
        let order = [None; SEATS];
        World {
            seats,
            tasks,
            queues: [[None; TASKS]; SEATS],
            holder: Some(0),
            order,
            flag: false,
            owed: false,
            busy_left: 1,
            terminal: Terminal::Live,
            carrier: Carrier::Open,
            rev: [0; 5],
        }
    }

    fn enabled(&self, s: &World, out: &mut Vec<Op>) {
        let mut acts = Vec::new();
        self.enabled_acts(s, &mut acts);
        for act in acts {
            let mut probe = s.clone();
            let _ = self.apply(&mut probe, act, &mut WaitLedger::default());
            let pubs = (0..5)
                .filter(|&i| probe.rev[i] != s.rev[i])
                .fold(0u8, |bits, i| bits | (1 << i));
            out.push(Op { act, pubs });
        }
    }

    fn actor(&self, op: Op) -> usize {
        self.actor_of(op.act)
    }

    fn kind(&self, op: Op) -> OpKind {
        if op.pubs == 0 {
            return OpKind::Begin;
        }
        let mut effects = Effects::NONE;
        for i in 0..5u64 {
            if op.pubs & (1 << i) != 0 {
                effects = effects
                    .try_push(Effect::Publish(WaitId::software(i + 1)))
                    .expect("at most four publications per op");
            }
        }
        OpKind::Finish(effects)
    }

    fn step(&self, s: &mut World, op: Op, ledger: &mut WaitLedger) -> Result<Class, Violation> {
        self.apply(s, op.act, ledger)
    }

    fn check(&self, s: &World) -> Result<(), Violation> {
        let seats = &s.seats[..self.seats];
        let holding = seats
            .iter()
            .filter(|seat| seat.lane == Lane::Holding)
            .count();
        let holder_ok = match s.holder {
            // A holder in its idle loop is only `IdleHoldsBorrow`'s, which
            // dies on I4: the check stays mutant-blind.
            Some(h) => matches!(
                s.seats[h as usize].lane,
                Lane::Holding | Lane::Idle | Lane::Parked
            ),
            None => holding == 0,
        };
        if holding > 1 || !holder_ok {
            return Err(Violation::BorrowConservation);
        }
        let resched_in_flight = s.owed || seats.iter().any(|seat| seat.resched_owed);
        if s.carrier == Carrier::Open
            && s.terminal == Terminal::Live
            && !resched_in_flight
            && (0..self.seats).any(|who| {
                seats[who].lane == Lane::Parked
                    && !seats[who].kick
                    && self.guaranteed_work_for(s, who)
            })
        {
            return Err(Violation::IdleSeatBesideWork);
        }
        if s.terminal == Terminal::Reaped
            && (seats.iter().any(Self::installs) || Self::any_queued(s))
        {
            return Err(Violation::SpaceOutlivesTerminal);
        }
        if s.carrier == Carrier::Open && seats.iter().any(|seat| seat.lane == Lane::Left) {
            return Err(Violation::SeatsLeaveAtPoolStop);
        }
        if s.carrier == Carrier::Closed && seats.iter().any(|seat| seat.lane != Lane::Left) {
            return Err(Violation::SeatOutlivesCarrier);
        }
        Ok(())
    }

    fn invariant(&self, violation: &Violation) -> &'static str {
        match violation {
            Violation::IdleSeatBesideWork => "idle-seat-beside-work",
            Violation::SpaceOutlivesTerminal => "space-outlives-terminal",
            Violation::SeatsLeaveAtPoolStop => "seats-leave-at-pool-stop",
            Violation::SeatOutlivesCarrier => "seat-outlives-carrier",
            Violation::BorrowConservation => "borrow-conservation",
            Violation::HandoffAtBlockEntry => "handoff-at-block-entry",
            Violation::ExecutorFifo => "executor-fifo",
            Violation::RevisionOverflow => "revision-overflow",
        }
    }

    fn reads(&self, _: &World, _: Op, _: ObjectId) -> bool {
        false
    }

    fn reached(&self, s: &World, ledger: &WaitLedger, coverage: &mut Coverage) {
        let seats = &s.seats[..self.seats];
        if s.tasks[1].state == TaskState::Exited && s.terminal == Terminal::Live {
            coverage.note("a non-last thread's raw exit while the root lives");
        }
        if s.tasks[0].pc >= 3
            && s.tasks[0].state == TaskState::Held
            && self.programs[0].contains(&Step::Join(1))
        {
            coverage.note("the joiner woke from the CLEARTID wake");
        }
        if seats.iter().any(|seat| seat.lane == Lane::Adopting)
            && seats
                .iter()
                .any(|seat| seat.lane == Lane::Holding && seat.task.is_some())
        {
            coverage.note("a seat adopts in the host while its peer runs");
        }
        if s.terminal == Terminal::Decided {
            if seats
                .iter()
                .any(|seat| seat.lane == Lane::Holding && seat.task == Some(1))
            {
                coverage.note("exit_group with the worker running");
            }
            if seats
                .iter()
                .any(|seat| seat.lane == Lane::NeedBorrow && seat.task == Some(1))
            {
                coverage.note("exit_group with the worker waiting for the borrow");
            }
            if s.tasks[1].state == TaskState::Cancelled
                && seats.iter().all(|seat| seat.task != Some(1))
                && self.programs[1].contains(&Step::Block)
            {
                coverage.note("exit_group cancelled the worker's futex wait");
            }
            if seats
                .iter()
                .any(|seat| seat.lane == Lane::Adopting && seat.task == Some(1))
            {
                coverage.note("exit_group with the worker in adoption custody");
            }
        }
        if s.tasks[1].state == TaskState::Cancelled && s.tasks[1].pc == 0 {
            coverage.note("exit_group cancelled an unadopted birth");
        }
        if s.carrier == Carrier::Closing && ledger.parked(OWNER).is_some() {
            coverage.note("the pool stop waits for a seat");
        }
        if s.carrier == Carrier::Closed {
            coverage.note("the pool stopped");
        }
        if self.seats == 1 && s.tasks[1].state == TaskState::Held && s.flag {
            coverage.note("one seat ran both tasks by preemption");
        }
        if s.tasks
            .iter()
            .filter(|task| task.state == TaskState::Exited)
            .count()
            == 2
            && s.terminal == Terminal::Live
        {
            coverage.note("two threads exited on two seats");
        }
        if seats.iter().any(|seat| seat.resched_owed) {
            coverage.note("a busy adoption owed a reschedule for EL1 to take");
        }
        if seats
            .iter()
            .any(|seat| seat.lane == Lane::Parked && seat.resched_owed)
        {
            coverage.note("a sleeping peer woke to consume its owed reschedule");
        }
        if s.terminal == Terminal::Decided
            && seats
                .iter()
                .any(|seat| seat.lane == Lane::Holding && seat.task.is_none())
            && s.queues
                .iter()
                .flatten()
                .flatten()
                .any(|&t| s.tasks[t as usize].cancelled)
        {
            coverage.note("steal_from skipped a cancelled queued record");
        }
        if self.name == "homed"
            && s.tasks[0].pc >= 2
            && seats[1].lane == Lane::Parked
            && !seats[1].kick
            && s.queues[0]
                .iter()
                .flatten()
                .any(|&t| s.tasks[t as usize].homed == Some(0))
        {
            coverage.note("a homed record stayed on its home slot while a peer idled");
        }
        if self.name == "exec-bound"
            && s.tasks[0].pc >= 3
            && seats[1].lane == Lane::Parked
            && !seats[1].kick
            && !matches!(seats[0].lane, Lane::Adopting | Lane::Left)
            && s.queues[0].iter().flatten().any(|&t| {
                s.tasks[t as usize].executor_bound && s.tasks[t as usize].state == TaskState::Queued
            })
        {
            coverage.note("an executor-bound record stayed with an in-guest victim");
        }
        if self.name == "exec-bound"
            && seats[0].lane == Lane::Adopting
            && seats[1].lane == Lane::Parked
            && seats[1].resched_owed
            && !seats[1].kick
        {
            coverage.note("a scan-enrolled peer woke on leave_guest");
        }
        if self.name == "exec-bound"
            && seats[0].lane == Lane::Adopting
            && seats[1].lane == Lane::Adopting
            && seats[1].task == Some(1)
            && s.tasks[1].executor_bound
        {
            coverage.note("an executor-bound record was stolen once its victim stopped");
        }
        if s.busy_left == 0 && s.tasks.iter().any(|task| task.state == TaskState::Born) {
            coverage.note("a busy adoption requeued its birth");
        }
    }
}

/// Past the longest trace of any instance.
const DEPTH: usize = 160;

const INSTANCES: [SoftPool; 8] = [
    JOIN, SPIN, PARKED, GROUP, ONE_SEAT, THREE, HOMED, EXEC_BOUND,
];

#[test]
fn the_soft_pool_protocol_is_live_on_every_instance_and_covers_its_shapes() {
    let mut coverage = Coverage::default();
    let mut states = Vec::new();
    for instance in &INSTANCES {
        let report = explore(instance, Bound::depth(DEPTH)).expect("the correct protocol holds");
        std::println!(
            "soft-pool-seats {}: {} states, {} transitions, {} quiescent",
            instance.name,
            report.states,
            report.transitions,
            report.quiescent
        );
        assert!(report.liveness_judged(), "{} {report:?}", instance.name);
        for shape in report.coverage.shapes() {
            coverage.note(shape);
        }
        states.push(report.states);
    }
    std::println!("coverage {:?}", coverage.shapes().collect::<Vec<_>>());
    for shape in [
        "a non-last thread's raw exit while the root lives",
        "the joiner woke from the CLEARTID wake",
        "a seat adopts in the host while its peer runs",
        "exit_group with the worker running",
        "exit_group with the worker waiting for the borrow",
        "exit_group cancelled the worker's futex wait",
        "exit_group with the worker in adoption custody",
        "exit_group cancelled an unadopted birth",
        "the pool stop waits for a seat",
        "the pool stopped",
        "one seat ran both tasks by preemption",
        "two threads exited on two seats",
        "a busy adoption requeued its birth",
        "a busy adoption owed a reschedule for EL1 to take",
        "a sleeping peer woke to consume its owed reschedule",
        "steal_from skipped a cancelled queued record",
        "a homed record stayed on its home slot while a peer idled",
        "an executor-bound record stayed with an in-guest victim",
        "a scan-enrolled peer woke on leave_guest",
        "an executor-bound record was stolen once its victim stopped",
    ] {
        assert!(coverage.has(shape), "missing coverage: {shape}");
    }
    assert_eq!(states, STATES, "the known answer moved");
}

/// The correct protocol's distinct states per instance (in [`INSTANCES`]
/// order), closed. A pin: a change that moves it must say why.
const STATES: [usize; 8] = [24_720, 648, 676, 2_021, 129, 442_297, 5_913, 156_049];

#[test]
fn each_soft_pool_mutant_dies_on_its_invariant() {
    let cases = [
        (
            Mutant::ReschedBeforeEnqueue,
            Mutant::ReschedBeforeEnqueue.name(),
            InvariantId::Protocol("idle-seat-beside-work"),
        ),
        (
            Mutant::IdleProbeBeforePublish,
            Mutant::IdleProbeBeforePublish.name(),
            InvariantId::Protocol("idle-seat-beside-work"),
        ),
        (
            Mutant::ReschedOnlyHome,
            Mutant::ReschedOnlyHome.name(),
            InvariantId::Protocol("idle-seat-beside-work"),
        ),
        (
            Mutant::JoinWakeNoResched,
            Mutant::JoinWakeNoResched.name(),
            InvariantId::Protocol("idle-seat-beside-work"),
        ),
        (
            Mutant::IdleHoldsBorrow,
            Mutant::IdleHoldsBorrow.name(),
            InvariantId::I4,
        ),
        (
            Mutant::AdoptionReleasesWithoutRequeue,
            Mutant::AdoptionReleasesWithoutRequeue.name(),
            InvariantId::I4,
        ),
        (
            Mutant::AdoptAfterTerminal,
            Mutant::AdoptAfterTerminal.name(),
            InvariantId::Protocol("space-outlives-terminal"),
        ),
        (
            Mutant::ExitGroupNoKick,
            Mutant::ExitGroupNoKick.name(),
            InvariantId::I4,
        ),
        (
            Mutant::ExitGroupSkipsQueued,
            Mutant::ExitGroupSkipsQueued.name(),
            InvariantId::Protocol("space-outlives-terminal"),
        ),
        (
            Mutant::ReapWhileInstalled,
            Mutant::ReapWhileInstalled.name(),
            InvariantId::Protocol("space-outlives-terminal"),
        ),
        (
            Mutant::ThreadExitUnseats,
            Mutant::ThreadExitUnseats.name(),
            InvariantId::Protocol("seats-leave-at-pool-stop"),
        ),
        (
            Mutant::PoolStopSkipsIdleSeat,
            Mutant::PoolStopSkipsIdleSeat.name(),
            InvariantId::I4,
        ),
        (
            Mutant::CloseIgnoresParked,
            Mutant::CloseIgnoresParked.name(),
            InvariantId::Protocol("seat-outlives-carrier"),
        ),
        (
            Mutant::ScanOwnQueueOnly,
            Mutant::ScanOwnQueueOnly.name(),
            InvariantId::I4,
        ),
        (
            Mutant::AdoptBusyDropsResched,
            Mutant::AdoptBusyDropsResched.name(),
            InvariantId::Protocol("idle-seat-beside-work"),
        ),
        (
            Mutant::NoYield,
            Mutant::NoYield.name(),
            InvariantId::Protocol("handoff-at-block-entry"),
        ),
        (
            Mutant::BorrowSkipsFifo,
            Mutant::BorrowSkipsFifo.name(),
            InvariantId::Protocol("executor-fifo"),
        ),
        (
            Mutant::TakeReschedNoKick,
            Mutant::TakeReschedNoKick.name(),
            InvariantId::Protocol("idle-seat-beside-work"),
        ),
        (
            Mutant::StealPicksCancelled,
            Mutant::StealPicksCancelled.name(),
            InvariantId::Protocol("space-outlives-terminal"),
        ),
        (
            Mutant::LeaveGuestSkipsScanEnrol,
            Mutant::LeaveGuestSkipsScanEnrol.name(),
            InvariantId::Protocol("idle-seat-beside-work"),
        ),
    ];
    assert_eq!(cases.len(), Mutant::ALL.len());
    let found = mutants_killed(&cases, |which| {
        let instance = match which {
            Mutant::ReschedBeforeEnqueue
            | Mutant::IdleProbeBeforePublish
            | Mutant::ReschedOnlyHome
            | Mutant::ThreadExitUnseats => &THREE,
            Mutant::ExitGroupNoKick
            | Mutant::ReapWhileInstalled
            | Mutant::ScanOwnQueueOnly
            | Mutant::NoYield
            | Mutant::BorrowSkipsFifo => &SPIN,
            Mutant::AdoptAfterTerminal
            | Mutant::ExitGroupSkipsQueued
            | Mutant::StealPicksCancelled => &GROUP,
            Mutant::LeaveGuestSkipsScanEnrol => &EXEC_BOUND,
            _ => &JOIN,
        };
        mutant::with(which, || explore(instance, Bound::depth(DEPTH)))
    })
    .unwrap_or_else(|why| panic!("{why}"));
    for counterexample in &found {
        std::println!("{counterexample:?}");
    }
}
