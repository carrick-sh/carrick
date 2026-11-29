//! A model of a native service park as a **link-only park** (#3247, #3256
//! round 25, the owner's redesign; point 8 of the shape check): the service
//! links the record on its wait queue and sets the record's `SERVICE_PARK`
//! routing flag, and never reads or writes the record's operation slot or
//! the owner's wake state (`handback`, `result`, `deadline`, completion
//! bits). The record keeps its owner's operation, an IPC adapter's or a woken
//! mm edit's replay receipt, or nothing, for the whole service.
//!
//! Before this shape, the service had to adopt the owner's operation or
//! borrow its receipt to park (`park_until_rechecked` refuses an occupied
//! slot; that refusal is the #3247 fatal), and every wake wrote the owner's
//! `handback`, so the service snapshotted and restored it. Rounds 19 to 24
//! found P0s in each of those moves. Each is a seeded mutant here that
//! restores the shared slot in one place, and each must be killed.
//!
//! The protocol: the member publishes its service row, its park links the
//! record and sets `SERVICE_PARK` (`Take`), it waits ("not now" on its
//! service wait), the carrier's completion, a sibling's cancellation or a
//! signal wakes it (unlinking; the flag stays), and its resume clears the
//! flag and removes its row, which mints the row's obligation (`Owed`). The
//! finish discharges the obligation once on every branch, before any
//! handoff. Only then may the closing owner (a prepared exec's close, a
//! cancelled exec, an exiting group, a closed gate) settle the owner's slot
//! with `settle_closing_slot`: cancel an adapter (Busy once on its backing
//! lock, then success) or drop a receipt. A plain finish leaves the owner's
//! slot as it was, and the owner reruns with its own operation and its own
//! interruption.
//!
//! **Who owns the link is decidable from the record** (shape check point
//! 4): `RETAINED_WAIT` set is a retained deferral (a switch-in whose address
//! space refused the install links the record again), else `SERVICE_PARK`
//! set is the service, else the owner's operation. A woken service that is
//! then retained-deferred has both flags set; the retained wake ends
//! `RETAINED_WAIT` first, and `SERVICE_PARK` stays until the service
//! resumes.
//!
//! **At most one park is linked, and the owner's slot is never written while
//! `SERVICE_PARK` is set** (point 5): an owner terminal under a live
//! service (an `exit_group`, a sibling's exec) wakes the service first; the
//! slot is settled after the service has ended.
//!
//! Follow-on services (a host-file continuation, a staged prefix, an entropy
//! restart) begin a second row on the same record; with the owner's slot
//! untouched, they no longer race any give-back. The fault repark, the
//! signal's non-terminal cancel, the closed gate, one resume-to-take cycle,
//! and an error while the row is published or linked are modelled as in
//! round 24 (the design check's M1 to M5).

use std::vec::Vec;

use crate::explore::{Bound, Protocol, explore, mutants_killed, replay_to};
use crate::ledger::WaitLedger;
use crate::{Class, Effects, InvariantId, ObjectId, OpKind, WaitId};

use crate::Mutant as _;
use crate::mutant;

/// Each restores one P0 from #3256 rounds 19 to 24 (or a reader the
/// round-25 inventories named) in the link-only shape.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mutant {
    /// Round 19 `MintBeside` and the adopt: the service parks under the
    /// owner's operation, moving it out of the owner's slot.
    ParkTakesOwnerSlot,
    /// #3247 itself, and round 20 `ReplayIsForeign`: the park refuses a
    /// record whose owner's slot is occupied.
    ParkRefusesOccupiedOwner,
    /// Round 20 `WakerReadsSlot`: the cancellation waker authenticates the
    /// service by the owner's slot.
    WakerReadsOwnerSlot,
    /// Round 20 `ResumeConsumesAdopted` and `BorrowNeverGivenBack`: the
    /// resume consumes the owner's operation.
    ResumeConsumesOwner,
    /// Round 20 `EmptyReturnIsForeign`: the discharge authenticates the
    /// owner's slot, which a refused adapter's owner already settled.
    DischargeAuthenticatesOwner,
    /// Round 20: an exec discharges after its close handoff.
    ExecDischargesAfterHandoff,
    /// Round 20: an exec never settles the owner's slot (the successor
    /// inherits it).
    ExecSkipsSettle,
    /// Round 21 P0-1: a delivered `ExecPrepared` survives `exit_group`.
    PreparedSurvivesExit,
    /// Round 21: a cancelled exec hands off, then discharges.
    CancelledExecDischargesAfterHandoff,
    /// Round 21: a cancelled exec never discharges.
    CancelledExecNeverDischarges,
    /// Round 21 P0-2: a losing exec meets the winner's row at the checkpoint.
    LoserStaleAtCheckpoint,
    /// Round 21 P0-3: the adapter cancel spins on its backing lock.
    OwnerCancelSpins,
    /// Round 23: the follow-on begins before the first row is discharged,
    /// whose late discharge meets a retired record.
    FollowOnBeforeDischarge,
    /// Round 24 `KeepWithoutRow`: a repark's proof with no row inserted.
    ReparkWithoutRow,
    /// Round 24: an error return drops the obligation.
    ErrorDropsObligation,
    /// Round 24: an unpublished abort removes its row without one.
    AbortBypassesObligation,
    /// Round 24: the closed gate keeps the owner's replay receipt.
    ClosedGateKeepsReceipt,
    /// Round 24 `ReparkRedecides`: a repark keeps the previous park's link.
    ReparkKeepsLink,
    /// Round 24 M5: an error leaves its row.
    ErrorLeavesRow,
    /// Rounds 23 and 24 (the handback snapshot): a service wake writes the
    /// owner's wake state.
    WakeWritesOwnerHandback,
    /// Shape check point 4: the retained deferral's wake ends `SERVICE_PARK`
    /// instead of `RETAINED_WAIT`.
    RetainedWakeEndsService,
    /// C4's group 3 and `requires_native_entry`: the cancellation reader
    /// sees only the owner's slot, so a service-parked record with no owned
    /// operation is retired without its native checkpoint.
    CancelReaderMissesService,
    /// Shape check point 5: the terminal owner settles the owner's slot
    /// while the service still owns the record.
    SettleUnderLiveService,
}
crate::mutants!(Mutant {
    ParkTakesOwnerSlot,
    ParkRefusesOccupiedOwner,
    WakerReadsOwnerSlot,
    ResumeConsumesOwner,
    DischargeAuthenticatesOwner,
    ExecDischargesAfterHandoff,
    ExecSkipsSettle,
    PreparedSurvivesExit,
    CancelledExecDischargesAfterHandoff,
    CancelledExecNeverDischarges,
    LoserStaleAtCheckpoint,
    OwnerCancelSpins,
    FollowOnBeforeDischarge,
    ReparkWithoutRow,
    ErrorDropsObligation,
    AbortBypassesObligation,
    ClosedGateKeepsReceipt,
    ReparkKeepsLink,
    ErrorLeavesRow,
    WakeWritesOwnerHandback,
    RetainedWakeEndsService,
    CancelReaderMissesService,
    SettleUnderLiveService,
});

const SERVICE: WaitId = WaitId::software(1);
/// The exec's close wait: the draining sibling's exit publishes it.
const DRAIN: WaitId = WaitId::software(2);
/// The endpoint backing's lock release: its holder's short section ends.
const BACKING: WaitId = WaitId::software(3);
/// The address space's release, which a retained deferral waits on.
const SPACE: WaitId = WaitId::software(4);
const MEMBER: usize = 0;
const SIBLING: usize = 1;
const CARRIER: usize = 2;
const HOLDER: usize = 3;
/// A signal's sender: it interrupts the member's service wait.
const SIGNALLER: usize = 4;
/// The address space's editor, whose release requeues a retained deferral.
const EDITOR: usize = 5;

/// What the owner's slot held when the service began.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Start {
    /// An IPC adapter's operation; `refused` makes the carrier refuse, and
    /// the owner settle its own operation inside the completion.
    /// `contended`: another party's short section holds the endpoint's
    /// backing lock when the service begins.
    Adapter { refused: bool, contended: bool },
    /// A woken mm edit's replay receipt.
    Replay,
    /// Nothing.
    Empty,
}

/// Which service the member runs.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Service {
    /// It finishes and the interrupted owner reruns.
    Plain,
    /// An `execve` the carrier prepares. `draining`: a sibling must leave
    /// first, so the lane hands the record to the close owner.
    Exec { draining: bool },
    /// An `execve` that loses to a sibling's concurrent exec.
    LosingExec,
    /// A service whose finish begins one follow-on service.
    FollowOn,
}

impl Service {
    const fn is_exec(self) -> bool {
        matches!(self, Self::Exec { .. } | Self::LosingExec)
    }
}

/// The owner's operation in the owner's slot.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Owner {
    Adapter,
    Receipt,
}

impl Start {
    const fn owner(self) -> Option<Owner> {
        match self {
            Self::Adapter { .. } => Some(Owner::Adapter),
            Self::Replay => Some(Owner::Receipt),
            Self::Empty => None,
        }
    }
}

/// Why the old image never returns to EL0, or the gate closed.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Closing {
    CancelledExec,
    Exiting,
    Prepared,
    /// A service met the closed gate: no row, no obligation.
    ClosedGate,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Phase {
    Running,
    Published,
    /// The park linked the record and set `SERVICE_PARK`.
    Taken,
    /// Resumed: the row is removed, its obligation owed.
    Completing,
    /// `settle_closing_slot` cancels the owner's adapter under its backing
    /// lock.
    Releasing(Closing),
    Finished,
    Rerun,
    ExecClosed,
    Successor,
    Terminal,
    Released,
    Failed,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct Record {
    phase: Phase,
    /// The owner's slot.
    owner: Option<Owner>,
    /// The owner's wake state was overwritten (only a mutant does it).
    owner_wake_clobbered: bool,
    /// The owner's slot was settled by its own owner: its rerun, the
    /// closing owner, the terminal release, or a refused adapter's owner.
    owner_done: bool,
    owner_settled: bool,
    /// `SERVICE_PARK`.
    service_park: bool,
    /// The service's link (the flag stays after a wake unlinks it).
    service_linked: bool,
    /// `RETAINED_WAIT`, with its link.
    retained: bool,
    /// A second link on the record: only a mutant builds it.
    second_link: bool,
    cancelled: bool,
    completed: bool,
    prepared: bool,
    foreign_exec: bool,
    owed: bool,
    held: bool,
    drained: bool,
    backing_held: bool,
    round: u8,
    /// A finished row's discharge still pending after its follow-on began:
    /// only a mutant leaves one.
    tail: bool,
    rows: u8,
    discharges: u8,
    interrupted: bool,
    rewaits: u8,
    reparks: u8,
    defers: u8,
    revision: u64,
    drain_revision: u64,
    backing_revision: u64,
    space_revision: u64,
}

#[derive(Debug)]
pub(super) enum Violation {
    /// A service read or wrote the owner's slot or wake state.
    OwnerTouched,
    /// Two links on one record.
    SecondLink,
    /// The service resumed without its `SERVICE_PARK` (the link's owner
    /// was decided wrong).
    LinkOwnerLost,
    /// The owner's slot was settled while the service owned the record.
    SettleUnderService,
    /// The owner's rerun did not find its exact operation.
    Stranded,
    /// The successor image started with the old image's operation, or a
    /// service park, on its record.
    SuccessorInherits,
    /// The terminal release found an operation or a service park.
    TerminalStranded,
    Undischarged,
    DoubleDischarge,
    RevisionOverflow,
}

pub(super) struct ServicePark(pub(super) Start, pub(super) Service);

impl ServicePark {
    fn publish(s: &mut Record, ledger: &mut WaitLedger) -> Result<(), Violation> {
        s.revision = s
            .revision
            .checked_add(1)
            .ok_or(Violation::RevisionOverflow)?;
        ledger.advance_to(SERVICE, s.revision);
        ledger.wake(SERVICE);
        Ok(())
    }

    /// A wake of a linked service: it unlinks; `mark_woken` takes the
    /// early return and writes none of the owner's wake state.
    fn wake_service(s: &mut Record) {
        if s.service_linked {
            s.service_linked = false;
            if mutant::is(Mutant::WakeWritesOwnerHandback) {
                s.owner_wake_clobbered = true;
            }
        }
    }

    /// The park's rollback: unlink and clear the flag.
    fn unpark(s: &mut Record) {
        s.service_linked = false;
        s.service_park = false;
    }

    fn consume(s: &mut Record) -> Result<(), Violation> {
        if !s.owed {
            return Err(Violation::DoubleDischarge);
        }
        s.owed = false;
        Self::count_discharge(s)
    }

    fn count_discharge(s: &mut Record) -> Result<(), Violation> {
        s.discharges = s
            .discharges
            .checked_add(1)
            .ok_or(Violation::RevisionOverflow)?;
        Ok(())
    }

    /// The obligation's discharge: the row's removal on the lane's own
    /// record. It reads nothing of the owner's slot.
    fn discharge(&self, s: &mut Record) -> Result<Class, Violation> {
        if !s.held {
            // The lane check reads a handed-off record: `Stale`.
            return Ok(Class::Broken);
        }
        if mutant::is(Mutant::DischargeAuthenticatesOwner)
            && self.0.owner().is_some()
            && s.owner.is_none()
        {
            return Ok(Class::Broken);
        }
        Self::consume(s)?;
        Ok(Class::Done)
    }

    /// `settle_closing_slot` on the owner's slot, after the service ended:
    /// a receipt is dropped, an adapter is cancelled under its backing lock.
    fn settle_slot(&self, s: &mut Record, why: Closing) -> Result<Class, Violation> {
        if s.service_park || s.service_linked {
            return Err(Violation::SettleUnderService);
        }
        s.owner_done = true;
        match s.owner {
            Some(Owner::Adapter) => {
                s.phase = Phase::Releasing(why);
                return Ok(Class::Done);
            }
            Some(Owner::Receipt)
                if !(why == Closing::ClosedGate && mutant::is(Mutant::ClosedGateKeepsReceipt)) =>
            {
                s.owner = None;
            }
            Some(Owner::Receipt) | None => {}
        }
        self.after_settle(s, why)
    }

    /// The closing branch: discharge the row, then settle the slot.
    fn close(&self, s: &mut Record, why: Closing) -> Result<Class, Violation> {
        let class = self.discharge(s)?;
        if class != Class::Done {
            return Ok(class);
        }
        self.settle_slot(s, why)
    }

    fn after_settle(&self, s: &mut Record, why: Closing) -> Result<Class, Violation> {
        match why {
            Closing::CancelledExec | Closing::ClosedGate => {
                s.held = false;
                s.phase = Phase::Terminal;
            }
            Closing::Exiting => s.phase = Phase::Terminal,
            Closing::Prepared => {
                if matches!(self.1, Service::Exec { draining: true }) {
                    s.held = false;
                }
                s.phase = Phase::ExecClosed;
                if mutant::is(Mutant::ExecDischargesAfterHandoff) {
                    // A second removal of the row: on a handed-off record
                    // the lane check reads `Stale`.
                    if !s.held {
                        return Ok(Class::Broken);
                    }
                    s.owed = true;
                    return self.discharge(s);
                }
            }
        }
        Ok(Class::Done)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Op {
    Publish,
    /// The service park links the record and sets `SERVICE_PARK`.
    Take,
    Park,
    Resume,
    Finish,
    /// Cancel the owner's adapter under the backing lock.
    Release,
    Rerun,
    Drain,
    Adopt,
    TerminalRelease,
    Cancel,
    Complete,
    Unlock,
    /// The finished row's late discharge (only a mutant has one).
    Tail,
    /// A broken invariant.
    Fail,
    /// The notice's publication fails: `abort_unpublished_service`.
    Abort,
    /// A fault reply that must wait again (`prepare_fault_repark`).
    Repark,
    /// The park goes back and the row stays.
    Rewait,
    Interrupt,
    /// A woken service's switch-in finds its address space refusing the
    /// install: `park_retained_rechecked` links it again.
    Defer,
    /// The address space's release wakes the retained deferral.
    Requeue,
}

impl Protocol for ServicePark {
    type State = Record;
    type Op = Op;
    type Violation = Violation;
    const NAME: &'static str = "service-park";

    fn nonblocking(&self, _: Op) -> bool {
        false
    }

    fn init(&self) -> Record {
        Record {
            phase: Phase::Running,
            owner: self.0.owner(),
            owner_wake_clobbered: false,
            owner_done: false,
            owner_settled: false,
            service_park: false,
            service_linked: false,
            retained: false,
            second_link: false,
            cancelled: false,
            completed: false,
            prepared: false,
            foreign_exec: false,
            owed: false,
            held: true,
            drained: false,
            backing_held: matches!(
                self.0,
                Start::Adapter {
                    contended: true,
                    ..
                }
            ),
            round: 1,
            tail: false,
            rows: 0,
            discharges: 0,
            interrupted: false,
            rewaits: 0,
            reparks: 0,
            defers: 0,
            revision: 0,
            drain_revision: 0,
            backing_revision: 0,
            space_revision: 0,
        }
    }

    fn enabled(&self, s: &Record, out: &mut Vec<Op>) {
        match s.phase {
            Phase::Running => out.push(Op::Publish),
            Phase::Published => {
                out.push(Op::Take);
                out.push(Op::Abort);
                out.push(Op::Fail);
            }
            Phase::Taken if s.completed => {
                out.push(Op::Resume);
                if s.defers == 0 && !s.retained && s.service_park && !s.service_linked {
                    out.push(Op::Defer);
                }
            }
            Phase::Taken => {
                out.push(Op::Park);
                if s.rewaits == 0 {
                    out.push(Op::Rewait);
                }
                out.push(Op::Fail);
            }
            Phase::Completing => {
                out.push(Op::Finish);
                out.push(Op::Fail);
                if s.reparks == 0 && !self.1.is_exec() {
                    out.push(Op::Repark);
                }
            }
            Phase::Releasing(_) => out.push(Op::Release),
            Phase::Finished => out.push(Op::Rerun),
            Phase::ExecClosed => out.push(Op::Adopt),
            Phase::Terminal => out.push(Op::TerminalRelease),
            Phase::Rerun | Phase::Successor | Phase::Released | Phase::Failed => {}
        }
        if s.tail && !matches!(s.phase, Phase::Running) {
            out.push(Op::Tail);
        }
        if !s.cancelled
            && matches!(
                s.phase,
                Phase::Running | Phase::Published | Phase::Taken | Phase::Completing
            )
        {
            out.push(Op::Cancel);
        }
        if matches!(self.1, Service::Exec { draining: true })
            && !s.drained
            && matches!(s.phase, Phase::ExecClosed)
        {
            out.push(Op::Drain);
        }
        if !s.completed && !matches!(s.phase, Phase::Running) {
            out.push(Op::Complete);
        }
        if s.backing_held {
            out.push(Op::Unlock);
        }
        if s.retained {
            out.push(Op::Requeue);
        }
        if !self.1.is_exec()
            && !s.interrupted
            && !s.completed
            && matches!(s.phase, Phase::Published | Phase::Taken)
        {
            out.push(Op::Interrupt);
        }
    }

    fn actor(&self, op: Op) -> usize {
        match op {
            Op::Cancel | Op::Drain => SIBLING,
            Op::Complete => CARRIER,
            Op::Unlock => HOLDER,
            Op::Interrupt => SIGNALLER,
            Op::Requeue => EDITOR,
            _ => MEMBER,
        }
    }

    fn kind(&self, op: Op) -> OpKind {
        match op {
            Op::Complete => OpKind::Finish(Effects::publish(SERVICE)),
            Op::Unlock => OpKind::Finish(Effects::publish(BACKING)),
            Op::Requeue => OpKind::Finish(Effects::publish(SPACE)),
            Op::Interrupt | Op::Cancel => OpKind::Commit(Effects::publish(SERVICE)),
            Op::Drain => OpKind::Commit(Effects::publish(DRAIN)),
            _ => OpKind::Begin,
        }
    }

    fn step(&self, s: &mut Record, op: Op, ledger: &mut WaitLedger) -> Result<Class, Violation> {
        Ok(match op {
            Op::Publish if s.cancelled => {
                // The closed gate: no row; the closing entry settles the
                // owner's slot (`settle_closing_slot`) and retires.
                self.settle_slot(s, Closing::ClosedGate)?
            }
            Op::Publish => {
                s.rows = s.rows.checked_add(1).ok_or(Violation::RevisionOverflow)?;
                s.phase = Phase::Published;
                Class::Done
            }
            Op::Take => {
                if s.owner.is_some() && mutant::is(Mutant::ParkRefusesOccupiedOwner) {
                    return Ok(Class::Broken);
                }
                if s.owner.is_some() && mutant::is(Mutant::ParkTakesOwnerSlot) {
                    s.owner = None;
                }
                if s.service_park || s.service_linked || s.retained {
                    s.second_link = true;
                }
                // The park's probe consumes a completion already
                // acknowledged: no link then, the flag still set.
                s.service_park = true;
                s.service_linked = !s.completed;
                s.phase = Phase::Taken;
                Class::Done
            }
            Op::Park => Class::NotNow(SERVICE.at(ledger.epoch(SERVICE))),
            Op::Resume => {
                if s.retained {
                    return Ok(Class::NotNow(SPACE.at(ledger.epoch(SPACE))));
                }
                if s.foreign_exec && mutant::is(Mutant::LoserStaleAtCheckpoint) {
                    return Ok(Class::Broken);
                }
                if !s.service_park {
                    return Err(Violation::LinkOwnerLost);
                }
                // `consume_service_park`, then the row's removal mints its
                // obligation.
                s.service_park = false;
                if mutant::is(Mutant::ResumeConsumesOwner) {
                    s.owner = None;
                }
                s.owed = true;
                s.phase = Phase::Completing;
                Class::Done
            }
            Op::Defer => {
                s.retained = true;
                s.defers += 1;
                Class::Done
            }
            Op::Requeue => {
                if mutant::is(Mutant::RetainedWakeEndsService) {
                    s.service_park = false;
                }
                s.retained = false;
                s.space_revision = s
                    .space_revision
                    .checked_add(1)
                    .ok_or(Violation::RevisionOverflow)?;
                ledger.advance_to(SPACE, s.space_revision);
                ledger.wake(SPACE);
                Class::Done
            }
            Op::Finish => {
                // A refused adapter result: the owner settles its own
                // operation inside the service's completion.
                if matches!(self.0, Start::Adapter { refused: true, .. })
                    && s.owner == Some(Owner::Adapter)
                {
                    s.owner = None;
                    s.owner_settled = true;
                    s.owner_done = true;
                }
                if self.1.is_exec() && !s.prepared {
                    if mutant::is(Mutant::CancelledExecNeverDischarges) {
                        s.held = false;
                        s.phase = Phase::Terminal;
                        return Ok(Class::Done);
                    }
                    if mutant::is(Mutant::CancelledExecDischargesAfterHandoff) {
                        s.held = false;
                        let class = self.discharge(s)?;
                        if class == Class::Done {
                            s.phase = Phase::Terminal;
                        }
                        return Ok(class);
                    }
                    return self.close(s, Closing::CancelledExec);
                }
                if s.cancelled {
                    if mutant::is(Mutant::PreparedSurvivesExit) {
                        let class = self.discharge(s)?;
                        if class == Class::Done {
                            s.phase = Phase::Terminal;
                        }
                        return Ok(class);
                    }
                    return self.close(s, Closing::Exiting);
                }
                if self.1.is_exec() {
                    if mutant::is(Mutant::ExecSkipsSettle) {
                        let class = self.discharge(s)?;
                        if matches!(self.1, Service::Exec { draining: true }) {
                            s.held = false;
                        }
                        s.phase = Phase::ExecClosed;
                        return Ok(class);
                    }
                    return self.close(s, Closing::Prepared);
                }
                if matches!(self.1, Service::FollowOn) && s.round == 1 {
                    if mutant::is(Mutant::FollowOnBeforeDischarge) {
                        s.owed = false;
                        s.tail = true;
                    } else {
                        let class = self.discharge(s)?;
                        if class != Class::Done {
                            return Ok(class);
                        }
                    }
                    s.round = 2;
                    s.completed = false;
                    s.phase = Phase::Running;
                    return Ok(Class::Done);
                }
                let class = self.discharge(s)?;
                if class == Class::Done {
                    s.phase = Phase::Finished;
                }
                class
            }
            Op::Tail => {
                if !s.held {
                    return Ok(Class::Broken);
                }
                s.tail = false;
                Self::count_discharge(s)?;
                Class::Done
            }
            Op::Fail => {
                // A broken invariant: the error carries the obligation out
                // through the one row removal (`with_removed_row`).
                match s.phase {
                    Phase::Completing => {
                        if !mutant::is(Mutant::ErrorDropsObligation) {
                            Self::consume(s)?;
                        }
                    }
                    Phase::Published | Phase::Taken => {
                        if !mutant::is(Mutant::ErrorLeavesRow) {
                            if s.phase == Phase::Taken {
                                Self::unpark(s);
                            }
                            s.owed = true;
                            Self::consume(s)?;
                        }
                    }
                    _ => unreachable!(),
                }
                s.phase = Phase::Failed;
                Class::Done
            }
            Op::Repark => {
                // Keep and reinsert as one graph operation: the old row's
                // obligation is discharged into the new row.
                Self::consume(s)?;
                if !mutant::is(Mutant::ReparkWithoutRow) {
                    s.rows = s.rows.checked_add(1).ok_or(Violation::RevisionOverflow)?;
                }
                if mutant::is(Mutant::ReparkKeepsLink) {
                    s.service_park = true;
                }
                s.reparks += 1;
                s.completed = false;
                s.phase = Phase::Published;
                Class::Done
            }
            Op::Rewait => {
                Self::unpark(s);
                s.rewaits += 1;
                s.phase = Phase::Published;
                Class::Done
            }
            Op::Interrupt => {
                s.interrupted = true;
                Self::wake_service(s);
                Self::publish(s, ledger)?;
                Class::Done
            }
            Op::Abort => {
                if !mutant::is(Mutant::AbortBypassesObligation) {
                    s.owed = true;
                    let class = self.discharge(s)?;
                    if class != Class::Done {
                        return Ok(class);
                    }
                }
                s.phase = Phase::Failed;
                Class::Done
            }
            Op::Release => {
                let Phase::Releasing(why) = s.phase else {
                    unreachable!()
                };
                if s.backing_held {
                    let observed = BACKING.at(ledger.epoch(BACKING));
                    return Ok(if mutant::is(Mutant::OwnerCancelSpins) {
                        Class::Rerun(observed)
                    } else {
                        Class::NotNow(observed)
                    });
                }
                s.owner = None;
                self.after_settle(s, why)?
            }
            Op::Drain => {
                s.drained = true;
                s.drain_revision = s
                    .drain_revision
                    .checked_add(1)
                    .ok_or(Violation::RevisionOverflow)?;
                ledger.advance_to(DRAIN, s.drain_revision);
                ledger.wake(DRAIN);
                Class::Done
            }
            Op::Adopt => {
                if matches!(self.1, Service::Exec { draining: true }) && !s.drained {
                    return Ok(Class::NotNow(DRAIN.at(ledger.epoch(DRAIN))));
                }
                s.held = true;
                if s.owner.is_some() || s.service_park || s.service_linked {
                    return Err(Violation::SuccessorInherits);
                }
                s.phase = Phase::Successor;
                Class::Done
            }
            // The terminal checkpoint cancels an installed adapter, then the
            // record retires: anything else installed strands.
            Op::TerminalRelease => {
                s.owner_done = true;
                if s.owner == Some(Owner::Adapter) {
                    s.owner = None;
                }
                if s.owner.is_some() || s.service_park || s.service_linked {
                    return Err(Violation::TerminalStranded);
                }
                s.held = false;
                s.phase = Phase::Released;
                Class::Done
            }
            Op::Rerun => {
                let expected = if s.owner_settled {
                    None
                } else {
                    self.0.owner()
                };
                if s.owner != expected || s.service_park || s.service_linked {
                    return Err(Violation::Stranded);
                }
                s.owner_done = true;
                s.owner = None;
                s.phase = Phase::Rerun;
                Class::Done
            }
            Op::Cancel => {
                if mutant::is(Mutant::WakerReadsOwnerSlot) && s.phase == Phase::Taken {
                    // The owner's slot never names the service.
                    return Ok(Class::Broken);
                }
                if mutant::is(Mutant::CancelReaderMissesService)
                    && s.phase == Phase::Taken
                    && s.owner != Some(Owner::Adapter)
                {
                    // Read as host-resumable and retired without the
                    // service's native checkpoint.
                    s.cancelled = true;
                    s.held = false;
                    s.phase = Phase::Terminal;
                    return Ok(Class::Done);
                }
                if mutant::is(Mutant::SettleUnderLiveService) && s.service_park {
                    return self.settle_slot(s, Closing::Exiting).map(|_| Class::Done);
                }
                s.cancelled = true;
                if matches!(self.1, Service::LosingExec) {
                    s.foreign_exec = true;
                }
                Self::wake_service(s);
                Self::publish(s, ledger)?;
                Class::Done
            }
            Op::Complete => {
                s.completed = true;
                s.prepared = self.1.is_exec() && !s.cancelled;
                Self::wake_service(s);
                Self::publish(s, ledger)?;
                Class::Done
            }
            Op::Unlock => {
                s.backing_held = false;
                s.backing_revision = s
                    .backing_revision
                    .checked_add(1)
                    .ok_or(Violation::RevisionOverflow)?;
                ledger.advance_to(BACKING, s.backing_revision);
                ledger.wake(BACKING);
                Class::Done
            }
        })
    }

    fn check(&self, s: &Record) -> Result<(), Violation> {
        if s.second_link {
            return Err(Violation::SecondLink);
        }
        // Until its own owner settles it, the owner's slot and wake state
        // are exactly as the service found them.
        if !s.owner_done && (s.owner != self.0.owner() || s.owner_wake_clobbered) {
            return Err(Violation::OwnerTouched);
        }
        if matches!(
            s.phase,
            Phase::Finished
                | Phase::Rerun
                | Phase::ExecClosed
                | Phase::Successor
                | Phase::Terminal
                | Phase::Released
                | Phase::Failed
        ) && (s.owed || (!s.tail && s.discharges != s.rows))
        {
            return Err(Violation::Undischarged);
        }
        if s.discharges > s.rows {
            return Err(Violation::DoubleDischarge);
        }
        Ok(())
    }

    fn invariant(&self, violation: &Violation) -> &'static str {
        match violation {
            Violation::OwnerTouched => "owner-untouched",
            Violation::SecondLink => "one-link",
            Violation::LinkOwnerLost => "link-owner",
            Violation::SettleUnderService => "service-ends-first",
            Violation::Stranded => "owner-rerun",
            Violation::SuccessorInherits => "successor-clean",
            Violation::TerminalStranded => "terminal-release",
            Violation::Undischarged | Violation::DoubleDischarge => "one-discharge",
            Violation::RevisionOverflow => "revision-overflow",
        }
    }

    fn reads(&self, _: &Record, _: Op, _: ObjectId) -> bool {
        false
    }
}

const ADAPTER: Start = Start::Adapter {
    refused: false,
    contended: false,
};
const REFUSED: Start = Start::Adapter {
    refused: true,
    contended: false,
};
const CONTENDED: Start = Start::Adapter {
    refused: false,
    contended: true,
};

const STARTS: [Start; 5] = [ADAPTER, REFUSED, CONTENDED, Start::Replay, Start::Empty];

/// An exec's carrier result is never an adapter refusal.
const EXEC_STARTS: [Start; 4] = [ADAPTER, CONTENDED, Start::Replay, Start::Empty];

fn instances() -> Vec<ServicePark> {
    let mut all: Vec<ServicePark> = STARTS
        .into_iter()
        .map(|start| ServicePark(start, Service::Plain))
        .collect();
    for service in [
        Service::Exec { draining: false },
        Service::Exec { draining: true },
        Service::LosingExec,
    ] {
        for start in EXEC_STARTS {
            all.push(ServicePark(start, service));
        }
    }
    all.extend(
        STARTS
            .into_iter()
            .map(|start| ServicePark(start, Service::FollowOn)),
    );
    all
}

/// Past the longest trace: nine member steps twice for a follow-on, a
/// cancellation, two completions, a drain, an unlock, a repark, a
/// deferral and its requeue.
const DEPTH: usize = 56;

#[test]
fn the_service_park_protocol_is_live_and_never_touches_the_owners_slot() {
    let mut states = Vec::new();
    for protocol in instances() {
        let (start, service) = (protocol.0, protocol.1);
        let report = explore(&protocol, Bound::depth(DEPTH))
            .unwrap_or_else(|counterexample| panic!("{start:?} {service:?}: {counterexample:?}"));
        assert!(
            report.liveness_judged(),
            "{start:?} {service:?}: {report:?}"
        );
        std::println!(
            "service-park {start:?} {service:?}: {} states, {} transitions",
            report.states,
            report.transitions
        );
        states.push(report.states);
    }
    std::println!("service-park states: {states:?}");
    assert_eq!(states, SERVICE_PARK_STATES, "the known answer moved");
}

/// Each instance's distinct states, explored to closure, in [`instances`]
/// order. A pin.
const SERVICE_PARK_STATES: [usize; 22] = [
    1132, 1068, 2264, 1066, 1066, 134, 268, 120, 120, 146, 280, 132, 132, 134, 268, 120, 120, 2856,
    2668, 5712, 2666, 2666,
];

fn path_of(protocol: &ServicePark, ops: &[Op]) -> Vec<usize> {
    let mut path = Vec::new();
    for &op in ops {
        let (_, state, ledger) = replay_to(protocol, &path, Bound::depth(DEPTH))
            .unwrap_or_else(|counterexample| panic!("{ops:?}: {counterexample:?}"));
        let mut enabled = Vec::new();
        protocol.enabled(&state, &mut enabled);
        enabled.retain(|&next| ledger.is_runnable(protocol.actor(next)));
        let index = enabled
            .iter()
            .position(|&next| next == op)
            .unwrap_or_else(|| panic!("{op:?} is not enabled after {path:?}: {enabled:?}"));
        path.push(index);
    }
    path
}

fn replay_ok(protocol: &ServicePark, ops: &[Op]) -> (Vec<crate::Step<Op>>, Record) {
    let path = path_of(protocol, ops);
    let (trace, state, _) = replay_to(protocol, &path, Bound::depth(DEPTH))
        .unwrap_or_else(|counterexample| panic!("{ops:?}: {counterexample:?}"));
    (trace, state)
}

/// The accepting terminal transitions (round 21's three P0 paths and the
/// Busy-once adapter cancel), in the link-only shape: the service ends, its
/// row is discharged once, and only then is the owner's slot settled.
#[test]
fn each_closing_owner_settles_the_slot_after_the_service_ends() {
    use Op::*;
    let cases: [(Start, Service, &[Op], Phase); 6] = [
        (
            Start::Replay,
            Service::Exec { draining: false },
            &[
                Publish,
                Take,
                Park,
                Complete,
                Cancel,
                Resume,
                Finish,
                TerminalRelease,
            ],
            Phase::Released,
        ),
        (
            Start::Replay,
            Service::Exec { draining: false },
            &[
                Publish,
                Take,
                Park,
                Cancel,
                Complete,
                Resume,
                Finish,
                TerminalRelease,
            ],
            Phase::Released,
        ),
        (
            Start::Empty,
            Service::LosingExec,
            &[
                Publish,
                Take,
                Park,
                Cancel,
                Complete,
                Resume,
                Finish,
                TerminalRelease,
            ],
            Phase::Released,
        ),
        (
            CONTENDED,
            Service::Exec { draining: false },
            &[
                Publish, Take, Park, Complete, Resume, Finish, Release, Unlock, Release, Adopt,
            ],
            Phase::Successor,
        ),
        // An owner terminal under a live service (point 5): `exit_group`
        // wakes the parked service; the adapter is cancelled after it ends.
        (
            ADAPTER,
            Service::Plain,
            &[
                Publish,
                Take,
                Park,
                Cancel,
                Complete,
                Resume,
                Finish,
                Release,
                TerminalRelease,
            ],
            Phase::Released,
        ),
        // The closed gate under a held backing lock: Busy once, then
        // success, and no row.
        (
            CONTENDED,
            Service::Plain,
            &[Cancel, Publish, Release, Unlock, Release, TerminalRelease],
            Phase::Released,
        ),
    ];
    for (start, service, ops, last) in cases {
        let protocol = ServicePark(start, service);
        let (trace, state) = replay_ok(&protocol, ops);
        assert_eq!(state.phase, last, "{start:?} {service:?}: {trace:?}");
        assert!(
            !state.owed
                && state.owner.is_none()
                && !state.service_park
                && state.rows == state.discharges,
            "{start:?} {service:?}: {state:?}"
        );
        if start == CONTENDED {
            let releases: Vec<Class> = trace
                .iter()
                .filter(|step| step.op == Release)
                .map(|step| step.class)
                .collect();
            assert!(
                matches!(releases[..], [Class::NotNow(_), Class::Done]),
                "{releases:?}"
            );
        }
    }
}

/// The accepting loops: a plain finish, a fault repark, a signal's
/// non-terminal cancel, a rewait, a follow-on, and a woken service's
/// retained deferral each leave the owner's operation and its wake state
/// exactly as the owner left them, and the owner reruns with them.
#[test]
fn every_non_terminal_ending_leaves_the_owner_its_operation_and_its_wake() {
    use Op::*;
    let plain: [&[Op]; 5] = [
        &[Publish, Take, Park, Complete, Resume, Finish, Rerun],
        &[
            Publish, Take, Park, Complete, Resume, Repark, Take, Park, Complete, Resume, Finish,
            Rerun,
        ],
        &[
            Publish, Take, Interrupt, Park, Complete, Resume, Finish, Rerun,
        ],
        &[
            Publish, Take, Rewait, Take, Park, Complete, Resume, Finish, Rerun,
        ],
        // Shape check point 4: wake, retained deferral, its wake.
        &[
            Publish, Take, Park, Complete, Defer, Resume, Requeue, Resume, Finish, Rerun,
        ],
    ];
    let follow_on: &[Op] = &[
        Publish, Take, Park, Complete, Resume, Finish, Publish, Take, Park, Complete, Resume,
        Finish, Rerun,
    ];
    for start in [ADAPTER, Start::Replay, Start::Empty] {
        let mut cases: Vec<(Service, &[Op])> =
            plain.iter().map(|ops| (Service::Plain, *ops)).collect();
        cases.push((Service::FollowOn, follow_on));
        for (service, ops) in cases {
            let protocol = ServicePark(start, service);
            let (trace, state) = replay_ok(&protocol, ops);
            assert_eq!(state.phase, Phase::Rerun, "{start:?}: {trace:?}");
            assert_eq!(state.rows, state.discharges, "{start:?}: {trace:?}");
            assert!(
                !state.owed && !state.owner_wake_clobbered && !state.service_park,
                "{start:?}: {trace:?}"
            );
            if ops.contains(&Defer) {
                let resumes: Vec<Class> = trace
                    .iter()
                    .filter(|step| step.op == Resume)
                    .map(|step| step.class)
                    .collect();
                assert!(
                    matches!(resumes[..], [Class::NotNow(_), Class::Done]),
                    "{resumes:?}"
                );
            }
        }
    }
}

/// Every mutant, from the start and service where it is reachable, killed
/// by its named invariant.
#[test]
fn each_review_p0_is_killed_in_the_link_only_shape() {
    let plain = Service::Plain;
    let draining = Service::Exec { draining: true };
    let ready = Service::Exec { draining: false };
    let one = |name| InvariantId::Protocol(name);
    let cases = [
        (
            Mutant::ParkTakesOwnerSlot,
            ADAPTER,
            plain,
            one("owner-untouched"),
        ),
        (
            Mutant::ParkTakesOwnerSlot,
            Start::Replay,
            plain,
            one("owner-untouched"),
        ),
        (
            Mutant::ParkRefusesOccupiedOwner,
            ADAPTER,
            plain,
            InvariantId::I5,
        ),
        (
            Mutant::ParkRefusesOccupiedOwner,
            Start::Replay,
            plain,
            InvariantId::I5,
        ),
        (
            Mutant::WakerReadsOwnerSlot,
            Start::Empty,
            plain,
            InvariantId::I5,
        ),
        (
            Mutant::ResumeConsumesOwner,
            ADAPTER,
            plain,
            one("owner-untouched"),
        ),
        (
            Mutant::ResumeConsumesOwner,
            Start::Replay,
            plain,
            one("owner-untouched"),
        ),
        (
            Mutant::DischargeAuthenticatesOwner,
            REFUSED,
            plain,
            InvariantId::I5,
        ),
        (
            Mutant::ExecDischargesAfterHandoff,
            Start::Replay,
            draining,
            InvariantId::I5,
        ),
        (
            Mutant::ExecDischargesAfterHandoff,
            Start::Replay,
            ready,
            one("one-discharge"),
        ),
        (
            Mutant::ExecSkipsSettle,
            Start::Replay,
            ready,
            one("successor-clean"),
        ),
        (
            Mutant::ExecSkipsSettle,
            ADAPTER,
            draining,
            one("successor-clean"),
        ),
        (
            Mutant::PreparedSurvivesExit,
            Start::Replay,
            ready,
            one("terminal-release"),
        ),
        (
            Mutant::PreparedSurvivesExit,
            Start::Replay,
            plain,
            one("terminal-release"),
        ),
        (
            Mutant::CancelledExecDischargesAfterHandoff,
            Start::Replay,
            ready,
            InvariantId::I5,
        ),
        (
            Mutant::CancelledExecDischargesAfterHandoff,
            ADAPTER,
            Service::LosingExec,
            InvariantId::I5,
        ),
        (
            Mutant::CancelledExecNeverDischarges,
            Start::Replay,
            ready,
            one("one-discharge"),
        ),
        (
            Mutant::LoserStaleAtCheckpoint,
            Start::Empty,
            Service::LosingExec,
            InvariantId::I5,
        ),
        (Mutant::OwnerCancelSpins, CONTENDED, ready, InvariantId::I4),
        (Mutant::OwnerCancelSpins, CONTENDED, plain, InvariantId::I4),
        (
            Mutant::FollowOnBeforeDischarge,
            ADAPTER,
            Service::FollowOn,
            InvariantId::I5,
        ),
        (
            Mutant::ReparkWithoutRow,
            ADAPTER,
            plain,
            one("one-discharge"),
        ),
        (
            Mutant::ErrorDropsObligation,
            Start::Empty,
            plain,
            one("one-discharge"),
        ),
        (
            Mutant::AbortBypassesObligation,
            ADAPTER,
            plain,
            one("one-discharge"),
        ),
        (
            Mutant::ClosedGateKeepsReceipt,
            Start::Replay,
            plain,
            one("terminal-release"),
        ),
        (
            Mutant::ClosedGateKeepsReceipt,
            Start::Replay,
            Service::FollowOn,
            one("terminal-release"),
        ),
        (Mutant::ReparkKeepsLink, ADAPTER, plain, one("one-link")),
        (Mutant::ErrorLeavesRow, ADAPTER, plain, one("one-discharge")),
        (
            Mutant::WakeWritesOwnerHandback,
            ADAPTER,
            plain,
            one("owner-untouched"),
        ),
        (
            Mutant::WakeWritesOwnerHandback,
            Start::Replay,
            plain,
            one("owner-untouched"),
        ),
        (
            Mutant::RetainedWakeEndsService,
            Start::Empty,
            plain,
            one("link-owner"),
        ),
        (
            Mutant::CancelReaderMissesService,
            Start::Empty,
            plain,
            one("one-discharge"),
        ),
        (
            Mutant::CancelReaderMissesService,
            Start::Replay,
            plain,
            one("one-discharge"),
        ),
        (
            Mutant::SettleUnderLiveService,
            ADAPTER,
            plain,
            one("service-ends-first"),
        ),
        (
            Mutant::SettleUnderLiveService,
            Start::Replay,
            ready,
            one("service-ends-first"),
        ),
    ];
    for which in Mutant::ALL {
        assert!(
            cases.iter().any(|case| case.0 == *which),
            "{which:?} has no case"
        );
    }
    for (which, start, service, invariant) in cases {
        let found = mutants_killed(&[(which, which.name(), invariant)], |m| {
            mutant::with(m, || {
                explore(&ServicePark(start, service), Bound::depth(DEPTH))
            })
        })
        .unwrap_or_else(|why| panic!("{which:?} {start:?} {service:?}: {why}"));
        std::println!("{which:?} {start:?} {service:?}: {:?}", found[0].invariant);
    }
}

/// Round 23's order under `exit_group`: the late discharge meets the
/// record the follow-on's closed gate retired (`Stale`, I5).
#[test]
fn a_follow_on_before_the_discharge_meets_a_retired_record_under_exit_group() {
    use Op::*;
    let protocol = ServicePark(ADAPTER, Service::FollowOn);
    let ops = [
        Publish, Take, Park, Complete, Resume, Finish, Cancel, Publish, Release, Tail,
    ];
    mutant::with(Mutant::FollowOnBeforeDischarge, || {
        let mut path = path_of(&protocol, &ops[..ops.len() - 1]);
        let (_, state, ledger) = replay_to(&protocol, &path, Bound::depth(DEPTH))
            .unwrap_or_else(|counterexample| panic!("{counterexample:?}"));
        assert_eq!(state.phase, Phase::Terminal);
        let mut enabled = Vec::new();
        protocol.enabled(&state, &mut enabled);
        enabled.retain(|&next| ledger.is_runnable(protocol.actor(next)));
        path.push(enabled.iter().position(|&op| op == Tail).unwrap());
        let Err(counterexample) = replay_to(&protocol, &path, Bound::depth(DEPTH)) else {
            panic!("the late discharge on a retired record must break");
        };
        assert_eq!(
            counterexample.invariant,
            InvariantId::I5,
            "{counterexample:?}"
        );
    });
}
