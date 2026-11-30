//! A native fault's supply selection, from its publication on the faulting
//! CPU's lane to the host's intake (#3393, #3398 review P0-3; design check
//! R1 on #3398).
//!
//! The selection is a linear value. A kernel copy inside a retained IPC
//! operation mints it on the lane of the CPU it runs on. The preparation
//! moves it into the request's own reply slot before the thread leaves that
//! CPU, and the host takes it once from the reply. Every exit that does not
//! park a published request withdraws it: a lane withdraw before the bind,
//! the reply box's drop after it. A contended preparation is re-dispatched,
//! and the copy selects again on whichever CPU the thread then runs on.
//! The old sequence is retired and never bound again. A contended
//! preparation drops its selection and never keeps it off-lane (agreed with
//! C2 for #3404: the contended yield withdraws, the rerun reselects).
//!
//! Two sibling threads of one MM (the #3393 shape) start on CPUs A and B.
//! Each may resume once on the other CPU, and a CPU runs one thread at a
//! time: a yielded operation resumes only when its CPU is free. The ops, each with the production
//! call it stands for:
//!
//! - **`Select(t)`** (`prepare_owned_copyout` → `prepare_owner_output` →
//!   `SupplySelected` → `copyout_fault`, then `suspend_adapter_operation`,
//!   `native_process_runtime.rs`): the copy's selection is published on
//!   this CPU's lane with a fresh transfer sequence (`adapter_ready`).
//! - **`Bind(t)`** (`drain_owned_preparation` → `prepare_service_inner`'s
//!   `LaneFaultSelection::bind_into`). With member admission free, it moves
//!   the selection into the reply slot. With it held (the member-phase
//!   `has_member_wait`, or `try_reserve`: `Busy` or `Exhausted`), the
//!   selection is withdrawn and the operation yields.
//! - **`Publish(t)`** (the publication-phase `has_member_wait`, the service
//!   cell's publication, the park). With admission free, the request is
//!   published and the thread parks off its CPU. With it held, the reply box
//!   drops with the selection in it, and the operation yields.
//! - **`Redispatch(t)`** (`take_handoff_receipt` re-dispatching the
//!   retained IPC operation after the yield): the copy runs again from
//!   `Select`. The operation waits on the member admission's release
//!   (enrol, probe once), the protocol this PR moves production to.
//!   Production today yields and requeues at the head of the run queue with
//!   no enrolment, and `try_reserve`'s `Exhausted` has no release event:
//!   modelled as a bare retry, the explorer finds the unbounded reselect
//!   loop (sequence-bound) while the holder keeps admission.
//! - **`Abandon(t)`** from `Selected` or `Bound`: `exit_group` or exec
//!   (`retire_adapter_failure`, `settle_closing_adapter_operation`), a close
//!   during preparation (`PreparedService::Retired`), or the abort after
//!   publication (`abort_unpublished_service`). It withdraws the lane or
//!   drops the reply.
//! - **`Cancel(t)`** (`finish_service` for a signal or exit while parked),
//!   racing the host's claim: an unclaimed request is withdrawn and its
//!   reply dropped.
//! - **`Migrate(t)`**: a thread off its CPU resumes on the other CPU, at most
//!   once.
//! - **`Release` / `Acquire`**: the member admission's holder releases it,
//!   and takes it once more, so a preparation meets it before the bind,
//!   after it, or not at all.
//! - **`Claim(t, cpu)`** (`ServiceTicket::take_fault_selection` from the
//!   reply, on host CPU `cpu`): it takes the exact selection once
//!   (`selection_taken`). Anything else is `Stale`, a broken invariant.
//! - **`Fork`** (the parent publication's selection gate,
//!   `SpaceEntry::bound_selections` read beside the lanes): a fork of the MM
//!   starts only when no selection of the MM is live, on a lane or in a
//!   reply. The gate reads the lanes and the MM's bound-selection count,
//!   which `Bind` raises and every reply exit (`Claim`, the reply's drop on
//!   `Publish`'s yield, `Abandon`, `Cancel`) lowers exactly once. A gate that
//!   finds one is not now: the fork enrols on the MM's selection release at
//!   the epoch it read, probes once, and reruns. The release is published
//!   when the count falls to zero and when a lane selection is withdrawn.
//!
//! Known bad constructions, each a seeded mutant that must die:
//!
//! - `SkipBind` (main before #3398, #3393): the request parks with its
//!   selection still on the lane, so the claim finds an empty reply.
//! - `SkipBindTakeFromLane` (main's intake before #3398, #3326): no bind,
//!   and the host takes from its own CPU's lane. A claim on the selecting
//!   CPU is supplied; a claim on the other CPU is `Stale`. Both `SkipBind`
//!   mutants die on `intake-exact`. Abandon and cancel also withdraw the
//!   lane (`cancel_unpublished_fault`), as production does, so a skipped
//!   bind leaves no orphan on those exits.
//! - `KeepOnBusy` (#3398 `de3861d24`, `begin_service_inner`'s adapter arm):
//!   a `Busy` before the bind keeps the selection on the lane across the
//!   yield, so the next fault on that CPU meets an occupied lane.
//! - `RetryOldSequence` (`AdapterPreparation.sequence` kept across the
//!   yield): the rerun binds the dropped sequence again.
//! - `RerunWithNoSelection` (`adapter_ready` kept with the sequence cleared):
//!   the rerun publishes a fault request that carries no selection, which
//!   the host could only refuse: a guest `SIGSEGV` for contention.
//! - `AbandonWithoutWithdraw` (`adapter_ready` cleared on exit with no
//!   withdraw): the exited thread's selection stays on the lane.
//! - `DropTakenGuard`: the ticket's `selection_taken` guard is gone, so a
//!   second claimant takes the same selection again.
//! - `ForkSeesLanesOnly` (#3398 before the gate, `fork.rs:653`): the gate
//!   reads lanes, not the bound-selection count, so a fork starts over a
//!   bound selection.
//! - `TakeWithoutRelease` (a reply exit that lowers the count without
//!   publishing the release): a fork enrolled over the selection is never
//!   woken.
//! - `ReleaseTwice` (a reply exit that lowers the count again, the host take
//!   and the ring's drop both counting one selection): the count underflows
//!   while a sibling's selection is still bound, and the gate opens over it.
//! - `YieldWithoutEnrol` (production's `yield_service_checkpoint` today):
//!   the yielded operation reruns while admission is still held, with no
//!   enrolment, so each rerun mints a new sequence: the unbounded reselect
//!   loop dies on `sequence-bound`. Production must enrol.
//!
//! The liveness verdict is bounded honestly. Every op consumes a one-shot
//! budget or advances a phase, so the graph has no cycles. "Every thread
//! ends supplied, cancelled or exited" holds for a holder that re-acquires
//! at most once. It is not a weak-fairness verdict over unbounded
//! contention. `Publish` is one step here; production publishes, decides
//! custody, then parks, and the host can claim in between (#3398 P2).

use std::vec::Vec;

use crate::explore::{Bound, Coverage, Protocol, explore, mutants_killed};
use crate::ledger::WaitLedger;
use crate::mutant;
use crate::{Class, Effects, InvariantId, ObjectId, OpKind, WaitId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mutant {
    SkipBind,
    SkipBindTakeFromLane,
    KeepOnBusy,
    RetryOldSequence,
    RerunWithNoSelection,
    AbandonWithoutWithdraw,
    DropTakenGuard,
    ForkSeesLanesOnly,
    YieldWithoutEnrol,
    TakeWithoutRelease,
    ReleaseTwice,
}
crate::mutants!(Mutant {
    SkipBind,
    SkipBindTakeFromLane,
    KeepOnBusy,
    RetryOldSequence,
    RerunWithNoSelection,
    AbandonWithoutWithdraw,
    DropTakenGuard,
    ForkSeesLanesOnly,
    YieldWithoutEnrol,
    TakeWithoutRelease,
    ReleaseTwice,
});
use crate::Mutant as _;

/// The member admission's release a yielded operation waits on.
const MEMBER: WaitId = WaitId::software(1);
/// The MM's selection release a gated fork waits on.
const SELECTION: WaitId = WaitId::software(2);
const THREADS: usize = 2;
const HOLDER: usize = THREADS;
const HOST: usize = THREADS + 1;
const FORKER: usize = THREADS + 2;
/// Sequences 1..=MAX_SEQUENCE fit the retired set's bits. The correct
/// protocol mints at most six: each thread selects once, plus once per
/// admission window it yields in (two windows).
const MAX_SEQUENCE: u8 = 8;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Selection {
    thread: u8,
    sequence: u8,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Phase {
    /// On its CPU, its IPC copy about to select (again).
    Running,
    /// Selected on its CPU's lane (`adapter_ready`), preparing its request.
    /// `None` only under `RerunWithNoSelection`.
    Selected(Option<u8>),
    /// Its selection is in its reply slot, the request not yet published.
    Bound(Option<u8>),
    /// Off its CPU after a contended preparation: the operation yielded.
    /// `Some` only under `RetryOldSequence`.
    Yielded(Option<u8>),
    /// Off its CPU, its request published.
    Parked(Option<u8>),
    Supplied,
    Cancelled,
    Exited,
}

impl Phase {
    const fn off_cpu(self) -> bool {
        matches!(self, Self::Yielded(_) | Self::Parked(_))
    }
    /// Running on its CPU: a CPU runs one thread at a time.
    const fn on_cpu(self) -> bool {
        matches!(self, Self::Running | Self::Selected(_) | Self::Bound(_))
    }
    const fn terminal(self) -> bool {
        matches!(self, Self::Supplied | Self::Cancelled | Self::Exited)
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct World {
    cpu: [u8; THREADS],
    phase: [Phase; THREADS],
    migrated: [bool; THREADS],
    lanes: [Option<Selection>; 2],
    replies: [Option<Selection>; THREADS],
    /// The host claimed this thread's request (`selection_taken`).
    claimed: [bool; THREADS],
    supplies: [u8; THREADS],
    next_sequence: u8,
    /// Bit `n`: sequence `n` was withdrawn or dropped and may never bind.
    retired: u16,
    /// The member release wait's production revision.
    revision: u64,
    member_held: bool,
    reacquired: bool,
    /// The MM's bound-selection count (`SpaceEntry::bound_selections`).
    bound: u8,
    /// The selection release's production revision.
    selection_revision: u64,
    forked: bool,
    // Coverage only.
    yielded_before_bind: bool,
    yielded_after_bind: bool,
    claimed_cross_cpu: bool,
    cancelled_racing_claim: bool,
    abandoned: bool,
    /// A selection was bound while the MM had not forked yet.
    fork_refused: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Op {
    Select(u8),
    /// `held`: the member admission is held when the bind runs.
    Bind(u8, bool),
    Publish(u8, bool),
    Redispatch(u8),
    Abandon(u8),
    Cancel(u8),
    Migrate(u8),
    Release,
    Acquire,
    Claim(u8, u8),
    Fork,
}

#[derive(Debug)]
pub(super) enum Violation {
    /// A selection outlived its thread's request: a terminal thread's
    /// selection is still on a lane or in its reply.
    Orphan,
    /// A copy met a lane another selection still occupies: the guest would
    /// see `SIGSEGV` for contention (#3393).
    Occupied,
    /// One request was supplied twice.
    SuppliedTwice,
    /// A withdrawn or dropped sequence was bound or published again.
    RetiredSequence,
    /// A fault request carrying no selection reached the host.
    UnselectedRequest,
    /// A fork started while a selection of the MM was live.
    ForkOverSelection,
    /// The host's intake found no exact selection: `Stale`.
    StaleIntake,
    /// The bound-selection count fell below the selections it counts.
    CountUnderflow,
    SequenceOverflow,
}

pub(super) struct SelectionCustody;

impl SelectionCustody {
    fn retire(s: &mut World, sequence: u8) {
        s.retired |= 1 << sequence;
    }
    fn is_retired(s: &World, sequence: u8) -> bool {
        s.retired & (1 << sequence) != 0
    }
    /// Publish the MM's selection release: the gate's answer may have
    /// changed.
    fn release_selection(s: &mut World, ledger: &mut WaitLedger) {
        s.selection_revision += 1;
        ledger.advance_to(SELECTION, s.selection_revision);
        ledger.wake(SELECTION);
    }
    /// Withdraw `t`'s exact selection from its CPU's lane.
    fn withdraw_lane(s: &mut World, t: usize, sequence: u8) {
        let lane = usize::from(s.cpu[t]);
        if s.lanes[lane]
            == Some(Selection {
                thread: t as u8,
                sequence,
            })
        {
            s.lanes[lane] = None;
        }
        Self::retire(s, sequence);
    }
    /// A selection left a reply: lower the count once, and release a gated
    /// fork when it reaches zero.
    fn unbind(s: &mut World) {
        let by = if mutant::is(Mutant::ReleaseTwice) {
            2
        } else {
            1
        };
        s.bound = s.bound.saturating_sub(by);
    }
    /// Drop `t`'s reply box with whatever selection it holds.
    fn drop_reply(s: &mut World, t: usize) {
        if let Some(selection) = s.replies[t].take() {
            Self::retire(s, selection.sequence);
            Self::unbind(s);
        }
    }
    /// The ops that publish the MM's selection release (production raises
    /// it on every lane withdraw and every reply exit): a contended bind's
    /// withdraw, a contended publication's reply drop, an abandon, a cancel,
    /// and the host take.
    fn releases(op: Op) -> bool {
        match op {
            Op::Bind(_, true) => !mutant::is(Mutant::KeepOnBusy),
            Op::Publish(_, true) | Op::Abandon(_) | Op::Cancel(_) => true,
            Op::Claim(..) => !mutant::is(Mutant::TakeWithoutRelease),
            _ => false,
        }
    }
    /// The gate's predicate: a selection on a lane, or a nonzero count.
    fn gate_busy(s: &World) -> bool {
        s.lanes.iter().any(Option::is_some)
            || (!mutant::is(Mutant::ForkSeesLanesOnly) && s.bound != 0)
    }
    fn live_selection(s: &World) -> bool {
        s.lanes.iter().any(Option::is_some) || s.replies.iter().any(Option::is_some)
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
            cpu: [0, 1],
            phase: [Phase::Running; THREADS],
            migrated: [false; THREADS],
            lanes: [None, None],
            replies: [None; THREADS],
            claimed: [false; THREADS],
            supplies: [0; THREADS],
            next_sequence: 1,
            retired: 0,
            revision: 0,
            member_held: true,
            reacquired: false,
            bound: 0,
            selection_revision: 0,
            forked: false,
            yielded_before_bind: false,
            yielded_after_bind: false,
            claimed_cross_cpu: false,
            cancelled_racing_claim: false,
            abandoned: false,
            fork_refused: false,
        }
    }

    fn enabled(&self, s: &World, out: &mut Vec<Op>) {
        for t in 0..THREADS {
            let id = t as u8;
            match s.phase[t] {
                Phase::Running => out.push(Op::Select(id)),
                Phase::Selected(_) => {
                    out.push(Op::Bind(id, s.member_held));
                    out.push(Op::Abandon(id));
                }
                Phase::Bound(_) => {
                    out.push(Op::Publish(id, s.member_held));
                    out.push(Op::Abandon(id));
                }
                // The yielded operation resumes once its CPU is free.
                Phase::Yielded(_)
                    if !(0..THREADS).any(|other| {
                        other != t && s.cpu[other] == s.cpu[t] && s.phase[other].on_cpu()
                    }) =>
                {
                    out.push(Op::Redispatch(id));
                }
                Phase::Yielded(_) => {}
                Phase::Parked(_) => {
                    if !s.claimed[t] || mutant::is(Mutant::DropTakenGuard) && s.supplies[t] < 2 {
                        out.push(Op::Claim(id, 0));
                        out.push(Op::Claim(id, 1));
                    }
                    if !s.claimed[t] {
                        out.push(Op::Cancel(id));
                    }
                }
                Phase::Supplied | Phase::Cancelled | Phase::Exited => {}
            }
            if s.phase[t].off_cpu() && !s.migrated[t] {
                out.push(Op::Migrate(id));
            }
        }
        if s.member_held {
            out.push(Op::Release);
        } else if !s.reacquired {
            out.push(Op::Acquire);
        }
        if !s.forked {
            out.push(Op::Fork);
        }
    }

    fn actor(&self, op: Op) -> usize {
        match op {
            Op::Select(t)
            | Op::Bind(t, _)
            | Op::Publish(t, _)
            | Op::Redispatch(t)
            | Op::Abandon(t)
            | Op::Cancel(t)
            | Op::Migrate(t) => usize::from(t),
            Op::Release | Op::Acquire => HOLDER,
            Op::Claim(..) => HOST,
            Op::Fork => FORKER,
        }
    }

    fn kind(&self, op: Op) -> OpKind {
        match op {
            Op::Release => OpKind::Finish(Effects::publish(MEMBER)),
            _ if Self::releases(op) => OpKind::Finish(Effects::publish(SELECTION)),
            _ => OpKind::Begin,
        }
    }

    fn step(&self, s: &mut World, op: Op, ledger: &mut WaitLedger) -> Result<Class, Violation> {
        let class = step_inner(s, op, ledger)?;
        if matches!(class, Class::Done) && Self::releases(op) {
            Self::release_selection(s, ledger);
        }
        Ok(class)
    }

    fn check(&self, s: &World) -> Result<(), Violation> {
        let in_replies = s.replies.iter().filter(|reply| reply.is_some()).count();
        if usize::from(s.bound) < in_replies {
            return Err(Violation::CountUnderflow);
        }
        for t in 0..THREADS {
            if !s.phase[t].terminal() {
                continue;
            }
            let on_lane = s
                .lanes
                .iter()
                .flatten()
                .any(|selection| usize::from(selection.thread) == t);
            let in_reply = s.replies[t].is_some() && s.phase[t] != Phase::Supplied;
            if on_lane || in_reply {
                return Err(Violation::Orphan);
            }
        }
        Ok(())
    }

    fn invariant(&self, violation: &Violation) -> &'static str {
        match violation {
            Violation::Orphan => "no-orphan",
            Violation::Occupied => "lane-free",
            Violation::SuppliedTwice => "supplied-once",
            Violation::RetiredSequence => "retired-never-bound",
            Violation::UnselectedRequest => "no-unselected-request",
            Violation::ForkOverSelection => "fork-excludes-selection",
            Violation::StaleIntake => "intake-exact",
            Violation::CountUnderflow => "count-covers-replies",
            Violation::SequenceOverflow => "sequence-bound",
        }
    }

    fn reads(&self, _: &World, _: Op, _: ObjectId) -> bool {
        false
    }

    fn reached(&self, s: &World, _: &WaitLedger, coverage: &mut Coverage) {
        let supplied = |t: usize| s.phase[t] == Phase::Supplied;
        if s.yielded_before_bind && (0..THREADS).any(supplied) {
            coverage.note("yielded before the bind, reselected, supplied");
        }
        if s.yielded_after_bind && (0..THREADS).any(supplied) {
            coverage.note("yielded after the bind, reselected, supplied");
        }
        if s.migrated.iter().any(|&m| m) && (0..THREADS).any(supplied) {
            coverage.note("resumed on the other CPU, supplied");
        }
        if (0..THREADS).all(supplied) {
            coverage.note("both siblings supplied");
        }
        if s.claimed_cross_cpu {
            coverage.note("claimed on a CPU other than the selecting one");
        }
        if s.cancelled_racing_claim {
            coverage.note("cancelled before the claim");
        }
        if s.abandoned {
            coverage.note("abandoned before the park");
        }
        if s.fork_refused && s.forked {
            coverage.note("a selection bound before the fork, the fork then started");
        }
    }
}

/// One step of the protocol; [`SelectionCustody::step`] publishes the
/// selection release after the ops that raise it.
fn step_inner(s: &mut World, op: Op, ledger: &mut WaitLedger) -> Result<Class, Violation> {
    Ok(match op {
        Op::Select(t) => {
            let t = usize::from(t);
            let lane = usize::from(s.cpu[t]);
            if s.lanes[lane].is_some() {
                return Err(Violation::Occupied);
            }
            let sequence = s.next_sequence;
            if sequence > MAX_SEQUENCE {
                return Err(Violation::SequenceOverflow);
            }
            s.next_sequence = sequence + 1;
            s.lanes[lane] = Some(Selection {
                thread: t as u8,
                sequence,
            });
            s.phase[t] = Phase::Selected(Some(sequence));
            Class::Done
        }
        Op::Bind(t, held) => {
            if held != s.member_held {
                return Ok(Class::Broken);
            }
            let t = usize::from(t);
            let Phase::Selected(selected) = s.phase[t] else {
                return Ok(Class::Broken);
            };
            let Some(sequence) = selected else {
                // No selection to bind: the request goes out bare.
                s.phase[t] = Phase::Bound(None);
                return Ok(Class::Done);
            };
            if SelectionCustody::is_retired(s, sequence) {
                return Err(Violation::RetiredSequence);
            }
            let lane = usize::from(s.cpu[t]);
            let exact = Some(Selection {
                thread: t as u8,
                sequence,
            });
            if s.lanes[lane] != exact {
                // `lane_selection` finds nothing: `Stale`.
                return Ok(Class::Broken);
            }
            if s.member_held {
                s.yielded_before_bind = true;
                if !mutant::is(Mutant::KeepOnBusy) {
                    SelectionCustody::withdraw_lane(s, t, sequence);
                }
                s.phase[t] = Phase::Yielded(None);
                return Ok(Class::Done);
            }
            if !mutant::is(Mutant::SkipBind) && !mutant::is(Mutant::SkipBindTakeFromLane) {
                s.lanes[lane] = None;
                s.replies[t] = exact;
                s.bound += 1;
                s.fork_refused |= !s.forked;
            }
            s.phase[t] = Phase::Bound(Some(sequence));
            Class::Done
        }
        Op::Publish(t, held) => {
            if held != s.member_held {
                return Ok(Class::Broken);
            }
            let t = usize::from(t);
            let Phase::Bound(bound) = s.phase[t] else {
                return Ok(Class::Broken);
            };
            if bound.is_some_and(|sequence| SelectionCustody::is_retired(s, sequence)) {
                return Err(Violation::RetiredSequence);
            }
            if s.member_held {
                // The reply box drops with the selection in it.
                s.yielded_after_bind = true;
                SelectionCustody::drop_reply(s, t);
                if let Some(sequence) = bound {
                    SelectionCustody::retire(s, sequence);
                }
                let kept = if mutant::is(Mutant::RetryOldSequence) {
                    bound
                } else {
                    None
                };
                s.phase[t] = Phase::Yielded(kept);
                return Ok(Class::Done);
            }
            s.phase[t] = Phase::Parked(bound);
            Class::Done
        }
        Op::Redispatch(t) => {
            let t = usize::from(t);
            let Phase::Yielded(kept) = s.phase[t] else {
                return Ok(Class::Broken);
            };
            // Enrolled on the member release at the epoch read, one probe.
            let observed = ledger.epoch(MEMBER);
            if s.member_held && !mutant::is(Mutant::YieldWithoutEnrol) {
                return Ok(Class::NotNow(MEMBER.at(observed)));
            }
            let kept_on_lane = s.lanes[usize::from(s.cpu[t])]
                .filter(|selection| usize::from(selection.thread) == t);
            s.phase[t] = match (kept, kept_on_lane) {
                // The dropped sequence is prepared again.
                (Some(sequence), _) => Phase::Selected(Some(sequence)),
                // A selection kept on this lane is retried.
                (None, Some(selection)) => Phase::Selected(Some(selection.sequence)),
                // `adapter_ready` kept, its sequence cleared.
                (None, None) if mutant::is(Mutant::RerunWithNoSelection) => Phase::Selected(None),
                // Correct: the retained IPC operation runs again and its
                // copy selects again.
                (None, None) => Phase::Running,
            };
            Class::Done
        }
        Op::Abandon(t) => {
            let t = usize::from(t);
            s.abandoned = true;
            match s.phase[t] {
                Phase::Selected(Some(sequence)) => {
                    if mutant::is(Mutant::AbandonWithoutWithdraw) {
                        SelectionCustody::retire(s, sequence);
                    } else {
                        SelectionCustody::withdraw_lane(s, t, sequence);
                    }
                }
                Phase::Bound(bound) => {
                    SelectionCustody::drop_reply(s, t);
                    if let Some(sequence) = bound {
                        SelectionCustody::withdraw_lane(s, t, sequence);
                    }
                }
                Phase::Selected(None) => {}
                _ => return Ok(Class::Broken),
            }
            s.phase[t] = Phase::Exited;
            Class::Done
        }
        Op::Cancel(t) => {
            let t = usize::from(t);
            if s.claimed[t] || !matches!(s.phase[t], Phase::Parked(_)) {
                return Ok(Class::Broken);
            }
            s.cancelled_racing_claim = true;
            SelectionCustody::drop_reply(s, t);
            if let Phase::Parked(Some(sequence)) = s.phase[t] {
                SelectionCustody::withdraw_lane(s, t, sequence);
            }
            s.phase[t] = Phase::Cancelled;
            Class::Done
        }
        Op::Migrate(t) => {
            let t = usize::from(t);
            s.cpu[t] = 1 - s.cpu[t];
            s.migrated[t] = true;
            Class::Done
        }
        Op::Release => {
            s.member_held = false;
            s.revision += 1;
            ledger.advance_to(MEMBER, s.revision);
            ledger.wake(MEMBER);
            Class::Done
        }
        Op::Acquire => {
            s.member_held = true;
            s.reacquired = true;
            Class::Done
        }
        Op::Claim(t, host_cpu) => {
            let t = usize::from(t);
            let Phase::Parked(published) = s.phase[t] else {
                return Ok(Class::Broken);
            };
            let Some(sequence) = published else {
                return Err(Violation::UnselectedRequest);
            };
            let exact = Some(Selection {
                thread: t as u8,
                sequence,
            });
            if usize::from(host_cpu) != usize::from(s.cpu[t]) {
                s.claimed_cross_cpu = true;
            }
            let from_lane = mutant::is(Mutant::SkipBindTakeFromLane);
            let slot = if from_lane {
                &mut s.lanes[usize::from(host_cpu)]
            } else {
                &mut s.replies[t]
            };
            if *slot != exact {
                // `take_fault_selection`: `Stale`.
                return Err(Violation::StaleIntake);
            }
            if !mutant::is(Mutant::DropTakenGuard) {
                *slot = None;
                // The host take lowers the count and releases.
                if !from_lane {
                    SelectionCustody::unbind(s);
                }
            }
            s.claimed[t] = true;
            s.supplies[t] += 1;
            if s.supplies[t] > 1 {
                return Err(Violation::SuppliedTwice);
            }
            if !mutant::is(Mutant::DropTakenGuard) {
                s.phase[t] = Phase::Supplied;
            }
            Class::Done
        }
        Op::Fork => {
            // Enrolled on the selection release at the epoch read, one
            // probe of the gate under the MM editor.
            let observed = ledger.epoch(SELECTION);
            if SelectionCustody::gate_busy(s) {
                return Ok(Class::NotNow(SELECTION.at(observed)));
            }
            if SelectionCustody::live_selection(s) {
                return Err(Violation::ForkOverSelection);
            }
            s.forked = true;
            Class::Done
        }
    })
}

const DEPTH: usize = 48;

/// The correct protocol's distinct states, closed. A pin: a change that
/// moves it must say why.
/// First run: 54,246 states, 166,607 transitions, 3,477 quiescent.
/// With the fork's selection gate and its release (#3422): 199,102 states,
/// 545,640 transitions, 11,204 quiescent.
const STATES: usize = 199_102;

#[test]
fn the_selection_custody_protocol_is_live_and_covers_each_exit() {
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
        "yielded before the bind, reselected, supplied",
        "yielded after the bind, reselected, supplied",
        "resumed on the other CPU, supplied",
        "both siblings supplied",
        "claimed on a CPU other than the selecting one",
        "cancelled before the claim",
        "abandoned before the park",
        "a selection bound before the fork, the fork then started",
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
            InvariantId::Protocol("intake-exact"),
        ),
        (
            Mutant::SkipBindTakeFromLane,
            Mutant::SkipBindTakeFromLane.name(),
            InvariantId::Protocol("intake-exact"),
        ),
        (
            Mutant::KeepOnBusy,
            Mutant::KeepOnBusy.name(),
            InvariantId::Protocol("lane-free"),
        ),
        (
            Mutant::RetryOldSequence,
            Mutant::RetryOldSequence.name(),
            InvariantId::Protocol("retired-never-bound"),
        ),
        (
            Mutant::RerunWithNoSelection,
            Mutant::RerunWithNoSelection.name(),
            InvariantId::Protocol("no-unselected-request"),
        ),
        (
            Mutant::AbandonWithoutWithdraw,
            Mutant::AbandonWithoutWithdraw.name(),
            InvariantId::Protocol("no-orphan"),
        ),
        (
            Mutant::DropTakenGuard,
            Mutant::DropTakenGuard.name(),
            InvariantId::Protocol("supplied-once"),
        ),
        (
            Mutant::ForkSeesLanesOnly,
            Mutant::ForkSeesLanesOnly.name(),
            InvariantId::Protocol("fork-excludes-selection"),
        ),
        (
            Mutant::YieldWithoutEnrol,
            Mutant::YieldWithoutEnrol.name(),
            InvariantId::Protocol("sequence-bound"),
        ),
        (
            Mutant::TakeWithoutRelease,
            Mutant::TakeWithoutRelease.name(),
            InvariantId::I1,
        ),
        (
            Mutant::ReleaseTwice,
            Mutant::ReleaseTwice.name(),
            InvariantId::Protocol("count-covers-replies"),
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
