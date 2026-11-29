//! A model of a scheduler record's one operation slot under a native
//! service park (#3247, #3256): `ServiceParkCustody`'s decide, take, park,
//! resume and discharge, with a sibling's cancellation and the carrier's
//! completion racing them.
//!
//! The member's record may enter the service holding another owner's
//! operation (an IPC adapter's, which a refused completion may settle
//! itself), a scheduler replay receipt (a woken mm edit's), or nothing. The
//! member publishes its service (decide), takes the park's token, parks
//! ("not now" on its service wait), resumes once the carrier completes, and
//! finishes its completion. A sibling's cancellation (an `exit_group`, or for
//! a losing exec the winning sibling's exec) may land anywhere before the
//! finish, including between the take and the park, where the slot no longer
//! names the park's operation, and after the carrier delivered an
//! `ExecPrepared`.
//!
//! **One custody obligation, discharged exactly once (#3256 round 22).** The
//! resume mints the obligation (`owed`), and the finish discharges it on
//! every branch, before any handoff, in one of two ways:
//! - **return** it to its owner, whose syscall reruns (a finished plain
//!   service): an adopted operation stays installed, a borrowed replay
//!   receipt is back on the slot, a minted token is gone;
//! - **settle** it for good, because the old image never returns to EL0:
//!   a prepared exec (the successor runs or the process closes), a cancelled
//!   exec (it retires or exits by its fatal signal), and any service whose
//!   group is exiting (the terminal checkpoint retires it). A borrowed
//!   receipt is dropped, an adopted operation is cancelled (its endpoint pin
//!   released), a minted custody has nothing left.
//!
//! A park again keeps the obligation in its row; nothing else consumes it.
//! The adopted cancel needs the endpoint's backing lock. Another party's
//! short section may hold it: "Busy once, then success" is the accepting
//! protocol (enrol on the holder's release, probe once), a spin is rejected.
//!
//! Each seeded mutant restores one review P0 found on #3256 (Codex and the
//! Fable audits) and must be killed: a second token beside an installed
//! operation; a cancellation waker that authenticates the slot (`Stale`
//! between take and park); a resume that consumes an adopted operation (the
//! stranding `Returned`); a finish that refuses an owner-settled empty slot;
//! a replay receipt the service will not take; a borrowed receipt never
//! given back; an exec that returns custody after its close handoff (round
//! 20's `Stale`, or a second discharge); an exec that never settles (the
//! old image's operation reaches the successor); and round 21's three
//! terminal P0s (Codex on `99ab6bdd7`): an already-delivered `ExecPrepared`
//! that survives `exit_group` and gives the receipt back to a terminal
//! release; a cancelled exec that hands off and then returns custody (or
//! never discharges it); a losing exec that meets the winner's exec row at
//! `resume_checkpoint` (`Stale`); and an adopted cancel that spins on the
//! backing lock.
//!
//! **Follow-on services and the obligation's identity (#3256 round 24,
//! Codex on `68f632d94`).** A finished service's own finish can begin a
//! second service on the same record: a host-file continuation
//! (`publish_pending_host_file`), a staged call's gathered prefix
//! (`begin_host_file_service`), or an entropy restart
//! (`begin_entropy_service`). All three begin through the one
//! `prepare_service_inner`, which decides the new row's custody from the
//! slot, so the model has one follow-on transition for the three. A
//! sibling's `exit_group` may land before the follow-on publishes, when the
//! closing gate retires the member instead. The record's handback (the
//! interruption the owner's wait ended with) is modelled: the service's
//! take clears it, and only the give-back restores it. Every row a publish
//! inserts is discharged exactly once (`rows == discharges`), on every
//! branch, an error return and an unpublished abort included.
//!
//! The accepting protocol gives custody back before any follow-on can
//! begin, so the follow-on decides from the slot as its owner left it. The
//! rejecting known answers restore Codex's P0s: a follow-on that begins
//! before the give-back (the owner's handback is lost, or the late give-back
//! meets a retired record); a proof minted with no row (a discharge that
//! keeps custody in a row nobody inserted); an error return that drops the
//! obligation; and an unpublished abort that removes its row without one.
//!
//! The independent design check's transitions are modelled too: a fault
//! repark that keeps custody in the row it reinserts (a repark that decides
//! again loses the owner's handback), a signal's non-terminal cancel, the
//! first service at the closed gate, and, as bounded loops, one
//! resume-to-take cycle on a row and an error while the row is published or
//! its token taken (an error that leaves the row is killed).

use std::vec::Vec;

use crate::explore::{Bound, Protocol, explore, mutants_killed, replay_to};
use crate::ledger::WaitLedger;
use crate::{Class, Effects, InvariantId, ObjectId, OpKind, WaitId};

use crate::Mutant as _;
use crate::mutant;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mutant {
    MintBeside,
    WakerReadsSlot,
    ResumeConsumesAdopted,
    EmptyReturnIsForeign,
    ReplayIsForeign,
    BorrowNeverGivenBack,
    ExecReturnsAfterHandoff,
    ExecSkipsSettle,
    PreparedSurvivesExit,
    CancelledExecReturnsAfterHandoff,
    CancelledExecNeverDischarges,
    LoserStaleAtCheckpoint,
    AdoptedCancelSpins,
    FollowOnBeforeGiveBack,
    KeepWithoutRow,
    ErrorDropsObligation,
    AbortBypassesObligation,
    ClosedGateKeepsReceipt,
    ReparkRedecides,
    ErrorLeavesRow,
}
crate::mutants!(Mutant {
    MintBeside,
    WakerReadsSlot,
    ResumeConsumesAdopted,
    EmptyReturnIsForeign,
    ReplayIsForeign,
    BorrowNeverGivenBack,
    ExecReturnsAfterHandoff,
    ExecSkipsSettle,
    PreparedSurvivesExit,
    CancelledExecReturnsAfterHandoff,
    CancelledExecNeverDischarges,
    LoserStaleAtCheckpoint,
    AdoptedCancelSpins,
    FollowOnBeforeGiveBack,
    KeepWithoutRow,
    ErrorDropsObligation,
    AbortBypassesObligation,
    ClosedGateKeepsReceipt,
    ReparkRedecides,
    ErrorLeavesRow,
});

const SERVICE: WaitId = WaitId::software(1);
/// The exec's close wait: the draining sibling's exit publishes it.
const DRAIN: WaitId = WaitId::software(2);
/// The endpoint backing's lock release: its holder's short section ends.
const BACKING: WaitId = WaitId::software(3);
const MEMBER: usize = 0;
const SIBLING: usize = 1;
const CARRIER: usize = 2;
const HOLDER: usize = 3;
/// A signal's sender: it interrupts the member's service wait.
const SIGNALLER: usize = 4;

/// What the record held when the service began.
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
    /// An `execve` that loses to a sibling's concurrent exec: the sibling's
    /// cancellation is that exec, and publishes the process's exec row,
    /// which is not this member's.
    LosingExec,
    /// A service whose finish begins one follow-on service on the same
    /// record (a host-file continuation, a staged prefix, an entropy
    /// restart), which then finishes plainly.
    FollowOn,
}

/// The record's handback: the interruption the owner's wait ended with, or
/// the service park's own (the take clears the owner's).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Handback {
    Owner,
    Cleared,
}

impl Service {
    const fn is_exec(self) -> bool {
        matches!(self, Self::Exec { .. } | Self::LosingExec)
    }
}

/// One token in the slot or in hand.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Token {
    /// The owner's operation (the adapter op or the replay receipt).
    Owner,
    /// The service's own minted token.
    Own,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Custody {
    Adopted,
    Minted,
    Borrowed,
}

/// Why the old image never returns to EL0: the finish's settling branches.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Terminal {
    /// The carrier's answer was a cancellation: the exec retires (a lost
    /// race) or exits by its fatal signal, handing the record off.
    CancelledExec,
    /// The group is exiting: the terminal continuation is published and the
    /// terminal checkpoint retires the member.
    Exiting,
    /// `ExecPrepared` with no exit: the close handoff, then the successor.
    Prepared,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Phase {
    Running,
    Published(Custody),
    /// Between the take and the park, and parked: the park's token is in
    /// hand (the park installs it).
    Taken(Custody, Token),
    /// Resumed: the obligation is owed and the service's completion runs.
    Completing(Custody),
    /// A settling branch cancels the adopted operation: it needs the
    /// endpoint's backing lock.
    Releasing(Custody, Terminal),
    /// The service finished; the owner's rerun is next.
    Finished,
    Rerun,
    /// The exec settled and closed; the successor is adopted once no
    /// sibling is left.
    ExecClosed,
    /// The successor image runs.
    Successor,
    /// The terminal owner holds the member; its release is next.
    Terminal,
    /// The terminal release retired the record.
    Released,
    /// The finish or an unpublished abort returned a broken invariant
    /// (`Stale`, a quarantine): the run fails, and its teardown is not this
    /// protocol's. The obligation must still have been accounted.
    Failed,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct Record {
    phase: Phase,
    /// The record's one operation slot.
    slot: Option<Token>,
    /// A second token beside `slot`: only a mutant builds it.
    beside: bool,
    /// A borrowed receipt the custody holds.
    borrowed: bool,
    owner_settled: bool,
    cancelled: bool,
    completed: bool,
    /// The carrier's answer was `ExecPrepared` (an exec it completed before
    /// any cancellation).
    prepared: bool,
    /// A sibling's exec published the process's exec row.
    foreign_exec: bool,
    /// The resume's custody obligation, not yet discharged.
    owed: bool,
    /// The lane holds the record (a handoff gives it up).
    held: bool,
    /// The draining sibling left.
    drained: bool,
    /// Another party's short section holds the endpoint's backing lock.
    backing_held: bool,
    /// Which service runs: 1, or 2 for a follow-on.
    round: u8,
    /// The record's handback.
    handback: Handback,
    /// The handback the current row's custody snapshotted at its publish.
    snapshot: Handback,
    /// A finished service's obligation still owed after its follow-on
    /// began: only a mutant leaves one.
    tail: Option<(Custody, Handback)>,
    /// Rows the publishes inserted, and discharges of their obligations.
    rows: u8,
    discharges: u8,
    /// A signal interrupted the service wait (no exit): the result is
    /// `Cancelled` and the owner's syscall answers EINTR or reruns.
    interrupted: bool,
    /// The bounded loops: one resume-to-take cycle on one row, and one
    /// fault repark.
    rewaits: u8,
    reparks: u8,
    revision: u64,
    drain_revision: u64,
    backing_revision: u64,
}

#[derive(Debug)]
pub(super) enum Violation {
    /// Two tokens for one slot.
    SecondToken,
    /// The owner's rerun did not find its exact operation.
    Stranded,
    /// The successor image started with the old image's operation on its
    /// record.
    SuccessorInherits,
    /// The terminal release found an operation still installed.
    TerminalStranded,
    /// A branch left the finish with the obligation owed.
    Undischarged,
    /// The obligation was discharged twice.
    DoubleDischarge,
    /// The owner's rerun found its operation but not the interruption its
    /// wait ended with.
    HandbackLost,
    RevisionOverflow,
}

pub(super) struct SlotCustody(pub(super) Start, pub(super) Service);

impl SlotCustody {
    fn publish(s: &mut Record, ledger: &mut WaitLedger) -> Result<(), Violation> {
        s.revision = s
            .revision
            .checked_add(1)
            .ok_or(Violation::RevisionOverflow)?;
        ledger.advance_to(SERVICE, s.revision);
        ledger.wake(SERVICE);
        Ok(())
    }

    /// Settle custody at resume (or give a take back when its park does not
    /// happen): an adopted operation stays, a minted token is consumed, and
    /// a borrowed receipt comes back. The resume mints the obligation.
    fn resume(s: &mut Record, custody: Custody) {
        match custody {
            Custody::Adopted if mutant::is(Mutant::ResumeConsumesAdopted) => s.slot = None,
            Custody::Adopted => s.slot = Some(Token::Owner),
            Custody::Minted => s.slot = None,
            Custody::Borrowed => {
                s.borrowed = false;
                s.slot = if mutant::is(Mutant::BorrowNeverGivenBack) {
                    None
                } else {
                    Some(Token::Owner)
                };
            }
        }
        s.owed = true;
    }

    /// The take goes back to its custody: an adopted operation and a
    /// borrowed receipt return to the slot, a minted token is dropped.
    fn untake(s: &mut Record, custody: Custody) {
        match custody {
            Custody::Adopted => s.slot = Some(Token::Owner),
            Custody::Minted => {}
            Custody::Borrowed => {
                s.borrowed = false;
                s.slot = Some(Token::Owner);
            }
        }
    }

    /// Consume the obligation: once.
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

    /// Discharge by return to owner: it needs the lane's exact record, and an
    /// empty slot is the owner's own settlement. The owner's handback comes
    /// back with its operation.
    fn give_back(s: &mut Record, custody: Custody) -> Result<Class, Violation> {
        if custody != Custody::Minted && !s.held {
            return Ok(Class::Broken);
        }
        if custody != Custody::Minted
            && s.slot.is_none()
            && mutant::is(Mutant::EmptyReturnIsForeign)
        {
            return Ok(Class::Broken);
        }
        Self::consume(s)?;
        if custody != Custody::Minted && !mutant::is(Mutant::KeepWithoutRow) {
            s.handback = s.snapshot;
        }
        Ok(Class::Done)
    }

    /// The finished service's tail when its follow-on began first (only a
    /// mutant, round 23's order): production's `return_custody_to_owner`
    /// keeps the custody "in the row" when any member wait exists, which is
    /// the follow-on's own, and otherwise gives back after the follow-on's
    /// publish, retirement or finish.
    fn late_tail(s: &mut Record) -> Result<Class, Violation> {
        let Some((custody, snapshot)) = s.tail else {
            unreachable!()
        };
        let row = s.round == 2
            && matches!(
                s.phase,
                Phase::Published(_) | Phase::Taken(..) | Phase::Completing(_)
            );
        if !row && custody != Custody::Minted && !s.held {
            // The lane check reads the retired record: `Stale`.
            return Ok(Class::Broken);
        }
        s.tail = None;
        if !row && custody != Custody::Minted {
            s.handback = snapshot;
        }
        Self::count_discharge(s)?;
        Ok(Class::Done)
    }

    /// Discharge by settling for good: a borrowed receipt is dropped, a
    /// minted custody has nothing left, and an installed adopted operation
    /// is cancelled under the backing lock (`Releasing`).
    fn settle(&self, s: &mut Record, custody: Custody, why: Terminal) -> Result<Class, Violation> {
        match custody {
            Custody::Adopted if s.slot == Some(Token::Owner) => {
                s.phase = Phase::Releasing(custody, why);
                return Ok(Class::Done);
            }
            Custody::Borrowed => s.slot = None,
            Custody::Adopted | Custody::Minted => {}
        }
        Self::consume(s)?;
        self.after_settle(s, custody, why)
    }

    /// The settling branch's handoff, once the obligation is discharged.
    fn after_settle(
        &self,
        s: &mut Record,
        custody: Custody,
        why: Terminal,
    ) -> Result<Class, Violation> {
        match why {
            Terminal::CancelledExec => {
                s.held = false;
                s.phase = Phase::Terminal;
            }
            Terminal::Exiting => s.phase = Phase::Terminal,
            Terminal::Prepared => {
                // With a sibling to drain, the close handoff gives the
                // record to the close owner.
                if matches!(self.1, Service::Exec { draining: true }) {
                    s.held = false;
                }
                s.phase = Phase::ExecClosed;
                if mutant::is(Mutant::ExecReturnsAfterHandoff) {
                    // The round-20 tail, after the settle.
                    return Self::give_back(s, custody);
                }
            }
        }
        Ok(Class::Done)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Op {
    Publish,
    Take,
    Park,
    Resume,
    Finish,
    /// Cancel the adopted operation under the backing lock.
    Release,
    Rerun,
    /// The draining sibling leaves (its exit publishes the close wait).
    Drain,
    /// The close owner adopts the successor.
    Adopt,
    /// The terminal owner releases the record.
    TerminalRelease,
    Cancel,
    Complete,
    /// The backing lock's holder ends its short section.
    Unlock,
    /// The finished service's late tail (only a mutant has one).
    Tail,
    /// The finish returns a broken invariant (a reply that does not decode,
    /// a lane check that reads `Stale`).
    Fail,
    /// The notice's publication fails (`Duplicate`, `Corrupt`, or the
    /// `Held` row gone): `abort_unpublished_service` removes the row.
    Abort,
    /// A fault reply that must wait again: `prepare_fault_repark` keeps
    /// the obligation in the row it reinserts for the next owner wait.
    Repark,
    /// The take goes back and the row stays: a `Wait` result, a held
    /// notice, or a host-contended or deferred park.
    Rewait,
    /// A signal interrupts the service wait.
    Interrupt,
}

impl Protocol for SlotCustody {
    type State = Record;
    type Op = Op;
    type Violation = Violation;
    const NAME: &'static str = "slot-custody";

    fn nonblocking(&self, _: Op) -> bool {
        false
    }

    fn init(&self) -> Record {
        Record {
            phase: Phase::Running,
            slot: match self.0 {
                Start::Empty => None,
                Start::Adapter { .. } | Start::Replay => Some(Token::Owner),
            },
            beside: false,
            borrowed: false,
            owner_settled: false,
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
            handback: Handback::Owner,
            snapshot: Handback::Owner,
            tail: None,
            rows: 0,
            discharges: 0,
            interrupted: false,
            rewaits: 0,
            reparks: 0,
            revision: 0,
            drain_revision: 0,
            backing_revision: 0,
        }
    }

    fn enabled(&self, s: &Record, out: &mut Vec<Op>) {
        match s.phase {
            Phase::Running => out.push(Op::Publish),
            Phase::Published(_) => {
                out.push(Op::Take);
                out.push(Op::Abort);
                out.push(Op::Fail);
            }
            Phase::Taken(..) if s.completed => out.push(Op::Resume),
            Phase::Taken(..) => {
                out.push(Op::Park);
                if s.rewaits == 0 {
                    out.push(Op::Rewait);
                }
                out.push(Op::Fail);
            }
            Phase::Completing(_) => {
                out.push(Op::Finish);
                out.push(Op::Fail);
                if s.reparks == 0 && !self.1.is_exec() {
                    out.push(Op::Repark);
                }
            }
            Phase::Releasing(..) => out.push(Op::Release),
            Phase::Finished => out.push(Op::Rerun),
            Phase::ExecClosed => out.push(Op::Adopt),
            Phase::Terminal => out.push(Op::TerminalRelease),
            Phase::Rerun | Phase::Successor | Phase::Released | Phase::Failed => {}
        }
        // The late tail runs once the follow-on's begin returns: after its
        // publish, its park, its inline finish or its closed-gate retirement.
        if s.tail.is_some() && !matches!(s.phase, Phase::Running) {
            out.push(Op::Tail);
        }
        // Once the finish chose its branch, a racing `exit_group` belongs to
        // the close or terminal owner, not to this slot protocol.
        if !s.cancelled
            && matches!(
                s.phase,
                Phase::Running | Phase::Published(_) | Phase::Taken(..) | Phase::Completing(_)
            )
        {
            out.push(Op::Cancel);
        }
        // The exec's close asks the sibling to leave; it leaves once.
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
        // An exec is not signal-interruptible.
        if !self.1.is_exec()
            && !s.interrupted
            && !s.completed
            && matches!(s.phase, Phase::Published(_) | Phase::Taken(..))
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
            _ => MEMBER,
        }
    }

    fn kind(&self, op: Op) -> OpKind {
        match op {
            Op::Complete => OpKind::Finish(Effects::publish(SERVICE)),
            Op::Unlock => OpKind::Finish(Effects::publish(BACKING)),
            Op::Interrupt => OpKind::Commit(Effects::publish(SERVICE)),
            Op::Cancel => OpKind::Commit(Effects::publish(SERVICE)),
            Op::Drain => OpKind::Commit(Effects::publish(DRAIN)),
            _ => OpKind::Begin,
        }
    }

    fn step(&self, s: &mut Record, op: Op, ledger: &mut WaitLedger) -> Result<Class, Violation> {
        Ok(match op {
            Op::Publish if s.cancelled => {
                // A service (the first, or a follow-on) meets the closed gate: no row; the closing
                // entry settles the slot for good (the old image never
                // returns): it cancels an installed adapter and drops a
                // replay receipt (`settle_closing_slot`), then retires.
                // Round 23's closing entry cancelled only the adapter.
                if s.slot == Some(Token::Owner)
                    && (matches!(self.0, Start::Adapter { .. })
                        || !mutant::is(Mutant::ClosedGateKeepsReceipt))
                {
                    s.slot = None;
                }
                s.held = false;
                s.phase = Phase::Terminal;
                Class::Done
            }
            Op::Publish => {
                s.snapshot = s.handback;
                s.rows = s.rows.checked_add(1).ok_or(Violation::RevisionOverflow)?;
                let custody = match (s.slot, self.0) {
                    (None, _) => Custody::Minted,
                    (Some(_), _) if mutant::is(Mutant::MintBeside) => Custody::Minted,
                    (Some(_), Start::Replay) if mutant::is(Mutant::ReplayIsForeign) => {
                        return Ok(Class::Broken);
                    }
                    (Some(_), Start::Replay) => Custody::Borrowed,
                    (Some(_), _) => Custody::Adopted,
                };
                s.phase = Phase::Published(custody);
                Class::Done
            }
            Op::Take => {
                let Phase::Published(custody) = s.phase else {
                    unreachable!()
                };
                let token = match custody {
                    Custody::Adopted => s.slot.take().ok_or(Violation::Stranded)?,
                    Custody::Minted => {
                        if s.slot.is_some() {
                            s.beside = true;
                        }
                        Token::Own
                    }
                    Custody::Borrowed => {
                        s.slot.take().ok_or(Violation::Stranded)?;
                        s.borrowed = true;
                        Token::Own
                    }
                };
                // The service's park publishes its own wait state.
                s.handback = Handback::Cleared;
                s.phase = Phase::Taken(custody, token);
                Class::Done
            }
            // The park's probe under the service queue: a completion
            // already acknowledged is consumed (the park does not happen,
            // and the take goes back to its custody); otherwise enrol.
            // A cancellation is sticky in the cell: it is no completion, so
            // the member parks until the carrier acknowledges it.
            Op::Park => {
                let Phase::Taken(..) = s.phase else {
                    unreachable!()
                };
                Class::NotNow(SERVICE.at(ledger.epoch(SERVICE)))
            }
            // `resume_checkpoint`: the exec-close continuation is only the
            // exec row's caller's; any other member resumes its service.
            Op::Resume => {
                let Phase::Taken(custody, _) = s.phase else {
                    unreachable!()
                };
                if s.foreign_exec && mutant::is(Mutant::LoserStaleAtCheckpoint) {
                    return Ok(Class::Broken);
                }
                Self::resume(s, custody);
                s.phase = Phase::Completing(custody);
                Class::Done
            }
            // `finish_service`: every branch discharges the obligation once,
            // before its handoff.
            Op::Finish => {
                let Phase::Completing(custody) = s.phase else {
                    unreachable!()
                };
                // A refused adapter result: the owner settles (retires) its
                // own operation inside the service's completion.
                if matches!(self.0, Start::Adapter { refused: true, .. })
                    && custody == Custody::Adopted
                    && s.slot == Some(Token::Owner)
                {
                    s.slot = None;
                    s.owner_settled = true;
                }
                if self.1.is_exec() && !s.prepared {
                    // The carrier answered the exec's cancellation.
                    if mutant::is(Mutant::CancelledExecNeverDischarges) {
                        s.held = false;
                        s.phase = Phase::Terminal;
                        return Ok(Class::Done);
                    }
                    if mutant::is(Mutant::CancelledExecReturnsAfterHandoff) {
                        // Round 21: retire or exit first, then the tail.
                        s.held = false;
                        let class = Self::give_back(s, custody)?;
                        if class == Class::Done {
                            s.phase = Phase::Terminal;
                        }
                        return Ok(class);
                    }
                    return self.settle(s, custody, Terminal::CancelledExec);
                }
                if s.cancelled {
                    // The group is exiting (`has_exit`): an exec's delivered
                    // `ExecPrepared` included.
                    if mutant::is(Mutant::PreparedSurvivesExit) {
                        // Round 21: the tail gives the receipt back.
                        let class = Self::give_back(s, custody)?;
                        if class == Class::Done {
                            s.phase = Phase::Terminal;
                        }
                        return Ok(class);
                    }
                    return self.settle(s, custody, Terminal::Exiting);
                }
                if self.1.is_exec() {
                    // `ExecPrepared`, uncontested (a losing exec whose
                    // sibling never ran is a sole member's).
                    if mutant::is(Mutant::ExecSkipsSettle) {
                        Self::consume(s)?;
                        if matches!(self.1, Service::Exec { draining: true }) {
                            s.held = false;
                        }
                        s.phase = Phase::ExecClosed;
                        return Ok(Class::Done);
                    }
                    return self.settle(s, custody, Terminal::Prepared);
                }
                if matches!(self.1, Service::FollowOn) && s.round == 1 {
                    // The finish begins its follow-on service.
                    if mutant::is(Mutant::FollowOnBeforeGiveBack) {
                        // Round 23's order: the follow-on begins first, and
                        // the finished service's tail gives back later.
                        s.owed = false;
                        s.tail = Some((custody, s.snapshot));
                    } else {
                        let class = Self::give_back(s, custody)?;
                        if class != Class::Done {
                            return Ok(class);
                        }
                    }
                    s.round = 2;
                    s.completed = false;
                    s.phase = Phase::Running;
                    return Ok(Class::Done);
                }
                let class = Self::give_back(s, custody)?;
                if class == Class::Done {
                    s.phase = Phase::Finished;
                }
                class
            }
            Op::Tail => Self::late_tail(s)?,
            Op::Fail => {
                // A broken invariant: the error carries the obligation out
                // (`Owed::abandon`), through the one row removal
                // (`with_removed_row`) when the row is still published or
                // its token taken (a park refusal, a `Stale` resume, a
                // repark's `park_owner_wait`).
                match s.phase {
                    Phase::Completing(_) => {
                        if !mutant::is(Mutant::ErrorDropsObligation) {
                            Self::consume(s)?;
                        }
                    }
                    Phase::Published(custody) | Phase::Taken(custody, _) => {
                        if !mutant::is(Mutant::ErrorLeavesRow) {
                            if matches!(s.phase, Phase::Taken(..)) {
                                Self::untake(s, custody);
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
                let Phase::Completing(custody) = s.phase else {
                    unreachable!()
                };
                // Keep and reinsert in one graph operation
                // (`reinsert_service_wait`): the old row's obligation is
                // discharged into the new row, which keeps the custody and
                // its snapshot; it does not decide again.
                Self::consume(s)?;
                s.rows = s.rows.checked_add(1).ok_or(Violation::RevisionOverflow)?;
                if mutant::is(Mutant::ReparkRedecides) {
                    s.snapshot = s.handback;
                }
                s.reparks += 1;
                s.completed = false;
                s.phase = Phase::Published(custody);
                Class::Done
            }
            Op::Rewait => {
                let Phase::Taken(custody, _) = s.phase else {
                    unreachable!()
                };
                Self::untake(s, custody);
                s.rewaits += 1;
                s.phase = Phase::Published(custody);
                Class::Done
            }
            Op::Interrupt => {
                s.interrupted = true;
                Self::publish(s, ledger)?;
                Class::Done
            }
            Op::Abort => {
                let Phase::Published(custody) = s.phase else {
                    unreachable!()
                };
                // Removing the row mints its obligation; nothing was taken,
                // so giving it back leaves the slot as the owner left it.
                if !mutant::is(Mutant::AbortBypassesObligation) {
                    s.owed = true;
                    let class = Self::give_back(s, custody)?;
                    if class != Class::Done {
                        return Ok(class);
                    }
                }
                s.phase = Phase::Failed;
                Class::Done
            }
            Op::Release => {
                let Phase::Releasing(custody, why) = s.phase else {
                    unreachable!()
                };
                if s.backing_held {
                    let observed = BACKING.at(ledger.epoch(BACKING));
                    return Ok(if mutant::is(Mutant::AdoptedCancelSpins) {
                        Class::Rerun(observed)
                    } else {
                        Class::NotNow(observed)
                    });
                }
                // The adopted operation is cancelled and its pin released.
                s.slot = None;
                Self::consume(s)?;
                self.after_settle(s, custody, why)?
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
                if s.slot.is_some() || s.beside || s.borrowed {
                    return Err(Violation::SuccessorInherits);
                }
                s.phase = Phase::Successor;
                Class::Done
            }
            // The terminal checkpoint cancels an installed IPC adapter (as
            // `resume_pending_lifecycle` does), then the record retires:
            // anything else installed strands.
            Op::TerminalRelease => {
                if matches!(self.0, Start::Adapter { .. }) && s.slot == Some(Token::Owner) {
                    s.slot = None;
                }
                if s.slot.is_some() || s.beside || s.borrowed {
                    return Err(Violation::TerminalStranded);
                }
                s.held = false;
                s.phase = Phase::Released;
                Class::Done
            }
            Op::Rerun => {
                let expected = match self.0 {
                    _ if s.owner_settled => None,
                    Start::Empty => None,
                    Start::Adapter { .. } | Start::Replay => Some(Token::Owner),
                };
                if s.slot != expected || s.beside || s.borrowed {
                    return Err(Violation::Stranded);
                }
                // The owner reruns with the interruption its wait ended with
                // (EINTR, a partial transfer, an expiry).
                if expected.is_some() && s.handback != Handback::Owner {
                    return Err(Violation::HandbackLost);
                }
                s.slot = None;
                s.phase = Phase::Rerun;
                Class::Done
            }
            Op::Cancel => {
                // The waker authenticates the custody's identity, never the
                // slot: between take and park the slot is empty.
                if mutant::is(Mutant::WakerReadsSlot)
                    && matches!(s.phase, Phase::Taken(..))
                    && s.slot.is_none()
                {
                    return Ok(Class::Broken);
                }
                s.cancelled = true;
                if matches!(self.1, Service::LosingExec) {
                    s.foreign_exec = true;
                }
                Self::publish(s, ledger)?;
                Class::Done
            }
            Op::Complete => {
                s.completed = true;
                s.prepared = self.1.is_exec() && !s.cancelled;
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
        if s.beside {
            return Err(Violation::SecondToken);
        }
        // Past the finish, nothing is owed: every branch discharged once,
        // and every row a publish inserted was discharged.
        if matches!(
            s.phase,
            Phase::Finished
                | Phase::Rerun
                | Phase::ExecClosed
                | Phase::Successor
                | Phase::Terminal
                | Phase::Released
                | Phase::Failed
        ) && (s.owed || (s.tail.is_none() && s.discharges != s.rows))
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
            Violation::SecondToken => "one-slot",
            Violation::Stranded => "owner-rerun",
            Violation::SuccessorInherits => "successor-clean",
            Violation::TerminalStranded => "terminal-release",
            Violation::Undischarged | Violation::DoubleDischarge => "one-discharge",
            Violation::HandbackLost => "owner-handback",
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
const CONTENDED: Start = Start::Adapter {
    refused: false,
    contended: true,
};

const STARTS: [Start; 5] = [
    ADAPTER,
    Start::Adapter {
        refused: true,
        contended: false,
    },
    CONTENDED,
    Start::Replay,
    Start::Empty,
];

/// An exec's starts: an adopted operation (its backing free or held), a
/// borrowed replay receipt (a caught signal's handler calling `execve` over
/// an interrupted munmap, #3043), or nothing. An exec's carrier result is
/// never an adapter refusal, so the refused start does not apply.
const EXEC_STARTS: [Start; 4] = [ADAPTER, CONTENDED, Start::Replay, Start::Empty];

/// Every protocol instance: each start under a plain service, and each exec
/// start with a sibling to drain, without, and losing to a sibling's exec.
fn instances() -> Vec<SlotCustody> {
    let mut all: Vec<SlotCustody> = STARTS
        .into_iter()
        .map(|start| SlotCustody(start, Service::Plain))
        .collect();
    for service in [
        Service::Exec { draining: false },
        Service::Exec { draining: true },
        Service::LosingExec,
    ] {
        for start in EXEC_STARTS {
            all.push(SlotCustody(start, service));
        }
    }
    all.extend(
        STARTS
            .into_iter()
            .map(|start| SlotCustody(start, Service::FollowOn)),
    );
    all
}

/// A depth past the longest trace (nine member steps, twice for a
/// follow-on, a cancellation, two completions, a drain, an unlock, and
/// reparks after each publication).
const DEPTH: usize = 48;

#[test]
fn the_slot_custody_protocol_is_live_and_keeps_one_slot_from_every_start() {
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
            "slot-custody {start:?} {service:?}: {} states, {} transitions",
            report.states,
            report.transitions
        );
        states.push(report.states);
    }
    assert_eq!(states, SLOT_CUSTODY_STATES, "the known answer moved");
}

/// Each instance's distinct states, explored to closure, in
/// [`instances`] order. A pin.
const SLOT_CUSTODY_STATES: [usize; 22] = [
    594, 562, 1188, 562, 500, 84, 168, 78, 73, 90, 174, 84, 79, 84, 168, 78, 73, 1463, 1369, 2926,
    1389, 1168,
];

/// The ops' path through the protocol, as `replay` indexes it.
fn path_of(protocol: &SlotCustody, ops: &[Op]) -> Vec<usize> {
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

/// The accepting known answers: each terminal transition Codex found on
/// `99ab6bdd7`, run by the correct protocol, ends with the slot clean and
/// the obligation discharged once. The adopted cancel meets the held
/// backing lock once, parks on its release, and then succeeds.
#[test]
fn each_terminal_transition_settles_once_and_the_adopted_cancel_is_busy_once() {
    use Op::*;
    let cases: [(Start, Service, &[Op], Phase); 4] = [
        // P0-1: the carrier delivers ExecPrepared, then `exit_group`, then
        // the member resumes.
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
        // P0-1: the cancellation lands before preparation.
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
        // P0-2: the losing exec resumes through the checkpoint.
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
        // P0-3: Busy once, then success.
        (
            CONTENDED,
            Service::Exec { draining: false },
            &[
                Publish, Take, Park, Complete, Resume, Finish, Release, Unlock, Release, Adopt,
            ],
            Phase::Successor,
        ),
    ];
    for (start, service, ops, last) in cases {
        let protocol = SlotCustody(start, service);
        let path = path_of(&protocol, ops);
        let (trace, state, _) = replay_to(&protocol, &path, Bound::depth(DEPTH))
            .unwrap_or_else(|counterexample| panic!("{start:?} {service:?}: {counterexample:?}"));
        assert_eq!(state.phase, last, "{start:?} {service:?}: {trace:?}");
        assert!(!state.owed && state.slot.is_none() && !state.borrowed);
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

#[test]
fn each_review_p0_is_killed_from_its_start() {
    let plain = Service::Plain;
    let draining = Service::Exec { draining: true };
    let ready = Service::Exec { draining: false };
    let cases = [
        (
            Mutant::MintBeside,
            ADAPTER,
            plain,
            InvariantId::Protocol("one-slot"),
        ),
        (Mutant::WakerReadsSlot, Start::Empty, plain, InvariantId::I5),
        (
            Mutant::ResumeConsumesAdopted,
            ADAPTER,
            plain,
            InvariantId::Protocol("owner-rerun"),
        ),
        (
            Mutant::EmptyReturnIsForeign,
            Start::Adapter {
                refused: true,
                contended: false,
            },
            plain,
            InvariantId::I5,
        ),
        (
            Mutant::ReplayIsForeign,
            Start::Replay,
            plain,
            InvariantId::I5,
        ),
        (
            Mutant::BorrowNeverGivenBack,
            Start::Replay,
            plain,
            InvariantId::Protocol("owner-rerun"),
        ),
        // Codex P0-1 on e995a2a8e: the borrowing exec's tail after the
        // close handoff (`Stale`).
        (
            Mutant::ExecReturnsAfterHandoff,
            Start::Replay,
            draining,
            InvariantId::I5,
        ),
        // The same exec with no sibling: the old image's receipt reaches
        // the successor.
        (
            Mutant::ExecSkipsSettle,
            Start::Replay,
            ready,
            InvariantId::Protocol("successor-clean"),
        ),
        // Codex P0-1 on 99ab6bdd7: a delivered ExecPrepared survives
        // `exit_group`, and the tail gives the receipt back to a terminal
        // release.
        (
            Mutant::PreparedSurvivesExit,
            Start::Replay,
            ready,
            InvariantId::Protocol("terminal-release"),
        ),
        // The cancellation before preparation: a handoff, then the tail.
        (
            Mutant::CancelledExecReturnsAfterHandoff,
            Start::Replay,
            ready,
            InvariantId::I5,
        ),
        (
            Mutant::CancelledExecNeverDischarges,
            Start::Replay,
            ready,
            InvariantId::Protocol("one-discharge"),
        ),
        // Codex P0-2: the losing exec meets the winner's row at the
        // checkpoint.
        (
            Mutant::LoserStaleAtCheckpoint,
            Start::Empty,
            Service::LosingExec,
            InvariantId::I5,
        ),
        // Codex P0-3: the adopted cancel spins on the held backing lock.
        (
            Mutant::AdoptedCancelSpins,
            CONTENDED,
            ready,
            InvariantId::I4,
        ),
    ];
    // The five follow-on and obligation mutants are killed in
    // `each_follow_on_and_obligation_p0_is_killed`.
    assert_eq!(cases.len() + FOLLOW_ON_MUTANTS.len(), Mutant::ALL.len());
    for (which, start, service, invariant) in cases {
        let found = mutants_killed(&[(which, which.name(), invariant)], |m| {
            mutant::with(m, || {
                explore(&SlotCustody(start, service), Bound::depth(DEPTH))
            })
        })
        .unwrap_or_else(|why| panic!("{start:?} {service:?}: {why}"));
        std::println!("{:?}", found[0]);
    }
}

/// The exec mutants from the other starts: an adopted exec that returns
/// custody after its handoff, or never cancels the operation; a ready exec
/// whose round-20 tail discharges a second time; and the plain service's
/// own exit, which round 21's tail also handed back.
#[test]
fn the_exec_and_exit_mutants_are_killed_from_every_start_they_reach() {
    for (which, start, service, invariant) in [
        (
            Mutant::ExecReturnsAfterHandoff,
            ADAPTER,
            Service::Exec { draining: true },
            InvariantId::I5,
        ),
        (
            Mutant::ExecReturnsAfterHandoff,
            Start::Replay,
            Service::Exec { draining: false },
            InvariantId::Protocol("one-discharge"),
        ),
        (
            Mutant::ExecSkipsSettle,
            ADAPTER,
            Service::Exec { draining: false },
            InvariantId::Protocol("successor-clean"),
        ),
        (
            Mutant::ExecSkipsSettle,
            ADAPTER,
            Service::Exec { draining: true },
            InvariantId::Protocol("successor-clean"),
        ),
        (
            Mutant::PreparedSurvivesExit,
            Start::Replay,
            Service::Plain,
            InvariantId::Protocol("terminal-release"),
        ),
        (
            Mutant::CancelledExecReturnsAfterHandoff,
            ADAPTER,
            Service::LosingExec,
            InvariantId::I5,
        ),
        (
            Mutant::AdoptedCancelSpins,
            CONTENDED,
            Service::Plain,
            InvariantId::I4,
        ),
    ] {
        mutants_killed(&[(which, which.name(), invariant)], |m| {
            mutant::with(m, || {
                explore(&SlotCustody(start, service), Bound::depth(DEPTH))
            })
        })
        .unwrap_or_else(|why| panic!("{start:?} {service:?}: {why}"));
    }
}

/// The accepting follow-on protocol (#3256 round 24): custody goes back
/// before the follow-on begins, so the follow-on decides from the slot as
/// its owner left it and the owner reruns with its own interruption, and a
/// racing `exit_group` that closes the gate before the follow-on publishes
/// meets a record that owes nothing.
#[test]
fn a_follow_on_begins_only_after_the_give_back_and_survives_exit_group() {
    use Op::*;
    let served: &[Op] = &[
        Publish, Take, Park, Complete, Resume, Finish, Publish, Take, Park, Complete, Resume,
        Finish, Rerun,
    ];
    let exiting: &[Op] = &[
        Publish,
        Take,
        Park,
        Complete,
        Resume,
        Finish,
        Cancel,
        Publish,
        TerminalRelease,
    ];
    for start in [ADAPTER, Start::Replay, Start::Empty] {
        for (ops, last) in [(served, Phase::Rerun), (exiting, Phase::Released)] {
            if start == Start::Replay && last == Phase::Released {
                continue;
            }
            let protocol = SlotCustody(start, Service::FollowOn);
            let path = path_of(&protocol, ops);
            let (trace, state, _) = replay_to(&protocol, &path, Bound::depth(DEPTH))
                .unwrap_or_else(|counterexample| panic!("{start:?}: {counterexample:?}"));
            assert_eq!(state.phase, last, "{start:?}: {trace:?}");
            assert_eq!(
                (state.owed, state.tail, state.rows, state.discharges),
                (
                    false,
                    None,
                    if last == Phase::Rerun { 2 } else { 1 },
                    if last == Phase::Rerun { 2 } else { 1 }
                ),
                "{start:?}: {trace:?}"
            );
        }
    }
}

/// Codex's P0s on `68f632d94`, each restored as a mutant and killed: the
/// follow-on before the give-back (the owner's handback is lost under a
/// served follow-on, and the late give-back meets a retired record under
/// `exit_group`); a proof minted with no row; an error that drops the
/// obligation; an unpublished abort that bypasses it.
const FOLLOW_ON_MUTANTS: [Mutant; 7] = [
    Mutant::ReparkRedecides,
    Mutant::ErrorLeavesRow,
    Mutant::FollowOnBeforeGiveBack,
    Mutant::KeepWithoutRow,
    Mutant::ErrorDropsObligation,
    Mutant::AbortBypassesObligation,
    Mutant::ClosedGateKeepsReceipt,
];

#[test]
fn each_follow_on_and_obligation_p0_is_killed() {
    for (which, start, service, invariant) in [
        (
            Mutant::FollowOnBeforeGiveBack,
            ADAPTER,
            Service::FollowOn,
            InvariantId::I5,
        ),
        (
            Mutant::FollowOnBeforeGiveBack,
            Start::Replay,
            Service::FollowOn,
            InvariantId::I5,
        ),
        (
            Mutant::KeepWithoutRow,
            ADAPTER,
            Service::Plain,
            InvariantId::Protocol("owner-handback"),
        ),
        (
            Mutant::KeepWithoutRow,
            Start::Replay,
            Service::Plain,
            InvariantId::Protocol("owner-handback"),
        ),
        (
            Mutant::ErrorDropsObligation,
            Start::Empty,
            Service::Plain,
            InvariantId::Protocol("one-discharge"),
        ),
        (
            Mutant::AbortBypassesObligation,
            ADAPTER,
            Service::Plain,
            InvariantId::Protocol("one-discharge"),
        ),
        (
            Mutant::ClosedGateKeepsReceipt,
            Start::Replay,
            Service::FollowOn,
            InvariantId::Protocol("terminal-release"),
        ),
        // The first service at the closed gate strands the same receipt.
        (
            Mutant::ClosedGateKeepsReceipt,
            Start::Replay,
            Service::Plain,
            InvariantId::Protocol("terminal-release"),
        ),
        (
            Mutant::ReparkRedecides,
            ADAPTER,
            Service::Plain,
            InvariantId::Protocol("owner-handback"),
        ),
        (
            Mutant::ErrorLeavesRow,
            ADAPTER,
            Service::Plain,
            InvariantId::Protocol("one-discharge"),
        ),
    ] {
        assert!(FOLLOW_ON_MUTANTS.contains(&which));
        let found = mutants_killed(&[(which, which.name(), invariant)], |m| {
            mutant::with(m, || {
                explore(&SlotCustody(start, service), Bound::depth(DEPTH))
            })
        })
        .unwrap_or_else(|why| panic!("{which:?} {start:?} {service:?}: {why}"));
        std::println!("{:?}", found[0]);
    }
}

/// The follow-on under `exit_group` in round 23's order: the late tail
/// meets the record the follow-on's closed gate retired (`Stale`, I5).
#[test]
fn a_follow_on_before_the_give_back_meets_a_retired_record_under_exit_group() {
    use Op::*;
    let protocol = SlotCustody(ADAPTER, Service::FollowOn);
    let ops = [
        Publish, Take, Park, Complete, Resume, Finish, Cancel, Publish, Tail,
    ];
    mutant::with(Mutant::FollowOnBeforeGiveBack, || {
        let mut path = path_of(&protocol, &ops[..ops.len() - 1]);
        let (_, state, ledger) = replay_to(&protocol, &path, Bound::depth(DEPTH))
            .unwrap_or_else(|counterexample| panic!("{counterexample:?}"));
        assert_eq!(state.phase, Phase::Terminal);
        let mut enabled = Vec::new();
        protocol.enabled(&state, &mut enabled);
        enabled.retain(|&next| ledger.is_runnable(protocol.actor(next)));
        path.push(enabled.iter().position(|&op| op == Tail).unwrap());
        let Err(counterexample) = replay_to(&protocol, &path, Bound::depth(DEPTH)) else {
            panic!("the late tail on a retired record must break");
        };
        assert_eq!(
            counterexample.invariant,
            InvariantId::I5,
            "{counterexample:?}"
        );
    });
}

/// A served follow-on in round 23's order: the follow-on's row snapshots
/// the service park's handback, not the owner's, and the owner reruns
/// without the interruption its wait ended with.
#[test]
fn a_follow_on_before_the_give_back_loses_the_owners_handback() {
    use Op::*;
    let protocol = SlotCustody(ADAPTER, Service::FollowOn);
    let served = [
        Publish, Take, Park, Complete, Resume, Finish, Publish, Take, Tail, Park, Complete, Resume,
        Finish,
    ];
    mutant::with(Mutant::FollowOnBeforeGiveBack, || {
        let mut path = path_of(&protocol, &served);
        let (_, state, ledger) = replay_to(&protocol, &path, Bound::depth(DEPTH))
            .unwrap_or_else(|counterexample| panic!("{counterexample:?}"));
        assert_eq!(state.phase, Phase::Finished);
        let mut enabled = Vec::new();
        protocol.enabled(&state, &mut enabled);
        enabled.retain(|&next| ledger.is_runnable(protocol.actor(next)));
        path.push(enabled.iter().position(|&op| op == Rerun).unwrap());
        let Err(counterexample) = replay_to(&protocol, &path, Bound::depth(DEPTH)) else {
            panic!("the owner's rerun must miss its handback");
        };
        assert_eq!(
            counterexample.invariant,
            InvariantId::Protocol("owner-handback"),
            "{counterexample:?}"
        );
    });
}

/// The accepting repark, interrupt and rewait loops (#3256 round 24,
/// design check M1, M2, M4): a fault repark keeps the row's custody and its
/// snapshot, so an adopted operation's owner still reruns with its
/// `Signal`; a signal's non-terminal cancel gives custody back; and a take
/// given back to its row is taken again.
#[test]
fn a_repark_an_interrupt_and_a_rewait_each_give_the_owner_its_handback() {
    use Op::*;
    let cases: [&[Op]; 3] = [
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
    ];
    for start in [ADAPTER, Start::Replay] {
        for ops in cases {
            let protocol = SlotCustody(start, Service::Plain);
            let path = path_of(&protocol, ops);
            let (trace, state, _) = replay_to(&protocol, &path, Bound::depth(DEPTH))
                .unwrap_or_else(|counterexample| panic!("{start:?}: {counterexample:?}"));
            assert_eq!(state.phase, Phase::Rerun, "{start:?}: {trace:?}");
            assert_eq!(state.rows, state.discharges, "{start:?}: {trace:?}");
            assert!(!state.owed, "{start:?}: {trace:?}");
        }
    }
}
