//! A model of a scheduler record's one operation slot under a native
//! service park (#3247, #3256): `ServiceParkCustody`'s decide, take, park,
//! resume and return-to-owner, with a sibling's cancellation and the
//! carrier's completion racing them.
//!
//! The member's record may enter the service holding another owner's
//! operation (an IPC adapter's, which a refused completion may settle
//! itself), a scheduler replay receipt (a woken mm edit's), or nothing. The
//! member publishes its service (decide), takes the park's token, parks
//! ("not now" on its service wait), resumes once the carrier completes,
//! finishes its completion, and then the interrupted owner reruns. A
//! sibling's cancellation (an `exit_group`) may land anywhere, including
//! between the take and the park, where the slot no longer names the
//! park's operation.
//!
//! Each seeded mutant restores one review P0 found on #3256 (Codex and the
//! Fable audits) and must be killed: a second token beside an installed
//! operation, a cancellation waker that authenticates the slot (`Stale`
//! between take and park), a resume that consumes an adopted operation
//! (the stranding `Returned`), a finish that refuses an owner-settled empty
//! slot (retire, then return), a replay receipt the service will not take
//! (the mm-edit-wait variant), and a borrowed receipt never given back.
//!
//! An `execve` is a service too (#3256 round 21, Codex P0-1 on
//! `e995a2a8e`). Past `ExecPrepared` the old image never returns to EL0:
//! the successor runs, or the process closes. So the exec settles whatever
//! the old image's owner left on the slot (a borrowed replay receipt is
//! dropped, an adopted operation is cancelled) while it still holds the
//! record, before the close handoff, and nothing returns custody after it.
//! With a sibling to drain, the handoff gives the record to the close owner
//! and the lane no longer holds it; with none, the successor is adopted at
//! once. Two more mutants restore the round-20 code: an exec that returns
//! custody after its handoff (the `Stale`), and an exec that never settles
//! (the old image's operation reaches the successor).

use std::vec::Vec;

use crate::explore::{Bound, Protocol, explore, mutants_killed};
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
});

const SERVICE: WaitId = WaitId::software(1);
/// The exec's close wait: the draining sibling's exit publishes it.
const DRAIN: WaitId = WaitId::software(2);
const MEMBER: usize = 0;
const SIBLING: usize = 1;
const CARRIER: usize = 2;

/// What the record held when the service began.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Start {
    /// An IPC adapter's operation; `refused` makes the carrier refuse, and
    /// the owner settle its own operation inside the completion.
    Adapter { refused: bool },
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

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Phase {
    Running,
    Published(Custody),
    /// Between the take and the park, and parked: the park's token is in
    /// hand (the park installs it).
    Taken(Custody, Token),
    /// Resumed: the service's completion runs.
    Completing(Custody),
    /// The service finished; the owner's rerun is next.
    Finished,
    Rerun,
    /// The exec is prepared and past its close handoff; `resume_service`'s
    /// tail runs next.
    ExecClosing(Custody),
    /// The tail ran; the successor is adopted once no sibling is left.
    ExecClosed,
    /// The successor image runs.
    Successor,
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
    /// The lane holds the record (the exec's close handoff gives it up).
    held: bool,
    /// The draining sibling left.
    drained: bool,
    revision: u64,
    drain_revision: u64,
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

    /// Give a take back when its park does not happen, or settle custody
    /// at resume: an adopted operation stays, a minted token is consumed,
    /// and a borrowed receipt comes back.
    fn settle(s: &mut Record, custody: Custody) {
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
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Op {
    Publish,
    Take,
    Park,
    Resume,
    Finish,
    Rerun,
    Cancel,
    Complete,
    /// `resume_service`'s tail after an exec's finish.
    Tail,
    /// The draining sibling leaves (its exit publishes the close wait).
    Drain,
    /// The close owner adopts the successor.
    Adopt,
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
            held: true,
            drained: false,
            revision: 0,
            drain_revision: 0,
        }
    }

    fn enabled(&self, s: &Record, out: &mut Vec<Op>) {
        match s.phase {
            Phase::Running => out.push(Op::Publish),
            Phase::Published(_) => out.push(Op::Take),
            Phase::Taken(..) if s.completed => out.push(Op::Resume),
            Phase::Taken(..) => out.push(Op::Park),
            Phase::Completing(_) => out.push(Op::Finish),
            Phase::Finished => out.push(Op::Rerun),
            Phase::Rerun | Phase::Successor => {}
            Phase::ExecClosing(_) => out.push(Op::Tail),
            Phase::ExecClosed => out.push(Op::Adopt),
        }
        // Past `ExecPrepared` a racing `exit_group` belongs to the close
        // owner, not to this slot protocol.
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
            && matches!(s.phase, Phase::ExecClosing(_) | Phase::ExecClosed)
        {
            out.push(Op::Drain);
        }
        if !s.completed && !matches!(s.phase, Phase::Running) {
            out.push(Op::Complete);
        }
    }

    fn actor(&self, op: Op) -> usize {
        match op {
            Op::Cancel | Op::Drain => SIBLING,
            Op::Complete => CARRIER,
            _ => MEMBER,
        }
    }

    fn kind(&self, op: Op) -> OpKind {
        match op {
            Op::Complete => OpKind::Finish(Effects::publish(SERVICE)),
            Op::Cancel => OpKind::Commit(Effects::publish(SERVICE)),
            Op::Drain => OpKind::Commit(Effects::publish(DRAIN)),
            _ => OpKind::Begin,
        }
    }

    fn step(&self, s: &mut Record, op: Op, ledger: &mut WaitLedger) -> Result<Class, Violation> {
        Ok(match op {
            Op::Publish => {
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
            Op::Resume => {
                let Phase::Taken(custody, _) = s.phase else {
                    unreachable!()
                };
                Self::settle(s, custody);
                s.phase = Phase::Completing(custody);
                Class::Done
            }
            Op::Finish => {
                let Phase::Completing(custody) = s.phase else {
                    unreachable!()
                };
                // A refused adapter result: the owner settles (retires) its
                // own operation inside the service's completion.
                if matches!(self.0, Start::Adapter { refused: true })
                    && custody == Custody::Adopted
                    && s.slot == Some(Token::Owner)
                {
                    s.slot = None;
                    s.owner_settled = true;
                }
                // return_to_owner: an empty slot is the owner's own
                // settlement; another operation there is broken custody.
                if custody != Custody::Minted
                    && s.slot.is_none()
                    && mutant::is(Mutant::EmptyReturnIsForeign)
                {
                    return Ok(Class::Broken);
                }
                // A cancelled exec takes the closing path: the terminal
                // checkpoint, never a successor.
                if let Service::Exec { draining } = self.1
                    && !s.cancelled
                {
                    // Settle for exec while the lane still holds the record:
                    // the old image's operation dies with it.
                    if !mutant::is(Mutant::ExecSkipsSettle) {
                        s.slot = None;
                    }
                    if draining {
                        s.held = false;
                    }
                    s.phase = Phase::ExecClosing(custody);
                    return Ok(Class::Done);
                }
                s.phase = Phase::Finished;
                Class::Done
            }
            Op::Tail => {
                let Phase::ExecClosing(custody) = s.phase else {
                    unreachable!()
                };
                // The round-20 tail: return custody to its owner. It needs
                // the lane's exact record.
                if mutant::is(Mutant::ExecReturnsAfterHandoff)
                    && custody != Custody::Minted
                    && !s.held
                {
                    return Ok(Class::Broken);
                }
                s.phase = Phase::ExecClosed;
                Class::Done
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
            Op::Rerun => {
                let expected = match self.0 {
                    _ if s.owner_settled => None,
                    Start::Empty => None,
                    Start::Adapter { .. } | Start::Replay => Some(Token::Owner),
                };
                if s.slot != expected || s.beside || s.borrowed {
                    return Err(Violation::Stranded);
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
                Self::publish(s, ledger)?;
                Class::Done
            }
            Op::Complete => {
                s.completed = true;
                Self::publish(s, ledger)?;
                Class::Done
            }
        })
    }

    fn check(&self, s: &Record) -> Result<(), Violation> {
        if s.beside {
            return Err(Violation::SecondToken);
        }
        Ok(())
    }

    fn invariant(&self, violation: &Violation) -> &'static str {
        match violation {
            Violation::SecondToken => "one-slot",
            Violation::Stranded => "owner-rerun",
            Violation::SuccessorInherits => "successor-clean",
            Violation::RevisionOverflow => "revision-overflow",
        }
    }

    fn reads(&self, _: &Record, _: Op, _: ObjectId) -> bool {
        false
    }
}

const STARTS: [Start; 4] = [
    Start::Adapter { refused: false },
    Start::Adapter { refused: true },
    Start::Replay,
    Start::Empty,
];

/// An exec's starts: an adopted operation, a borrowed replay receipt (a
/// caught signal's handler calling `execve` over an interrupted munmap,
/// #3043), or nothing. An exec's carrier result is never an adapter
/// refusal, so the refused start does not apply.
const EXEC_STARTS: [Start; 3] = [
    Start::Adapter { refused: false },
    Start::Replay,
    Start::Empty,
];

/// Every protocol instance: each start under a plain service, and each exec
/// start with a sibling to drain and without.
fn instances() -> Vec<SlotCustody> {
    let mut all: Vec<SlotCustody> = STARTS
        .into_iter()
        .map(|start| SlotCustody(start, Service::Plain))
        .collect();
    for draining in [false, true] {
        for start in EXEC_STARTS {
            all.push(SlotCustody(start, Service::Exec { draining }));
        }
    }
    all
}

/// A depth past the longest trace (eight member steps, a cancellation, a
/// completion, a drain, and reparks after each publication).
const DEPTH: usize = 28;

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
const SLOT_CUSTODY_STATES: [usize; 10] = [28, 28, 28, 28, 29, 29, 29, 33, 33, 33];

#[test]
fn each_review_p0_is_killed_from_its_start() {
    let plain = Service::Plain;
    let draining = Service::Exec { draining: true };
    let ready = Service::Exec { draining: false };
    let cases = [
        (
            Mutant::MintBeside,
            Start::Adapter { refused: false },
            plain,
            InvariantId::Protocol("one-slot"),
        ),
        (Mutant::WakerReadsSlot, Start::Empty, plain, InvariantId::I5),
        (
            Mutant::ResumeConsumesAdopted,
            Start::Adapter { refused: false },
            plain,
            InvariantId::Protocol("owner-rerun"),
        ),
        (
            Mutant::EmptyReturnIsForeign,
            Start::Adapter { refused: true },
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
    ];
    assert_eq!(cases.len(), Mutant::ALL.len());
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

/// The adopted exec has the same two holes: an IPC operation's exec that
/// returns custody after its handoff, or never cancels the operation.
#[test]
fn the_exec_mutants_are_killed_from_an_adopted_start_too() {
    for (which, service, invariant) in [
        (
            Mutant::ExecReturnsAfterHandoff,
            Service::Exec { draining: true },
            InvariantId::I5,
        ),
        (
            Mutant::ExecSkipsSettle,
            Service::Exec { draining: false },
            InvariantId::Protocol("successor-clean"),
        ),
        (
            Mutant::ExecSkipsSettle,
            Service::Exec { draining: true },
            InvariantId::Protocol("successor-clean"),
        ),
    ] {
        let start = Start::Adapter { refused: false };
        mutants_killed(&[(which, which.name(), invariant)], |m| {
            mutant::with(m, || {
                explore(&SlotCustody(start, service), Bound::depth(DEPTH))
            })
        })
        .unwrap_or_else(|why| panic!("{start:?} {service:?}: {why}"));
    }
}
