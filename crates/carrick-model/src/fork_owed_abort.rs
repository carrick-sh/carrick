//! The fork's owed abort (#3250): a model of the production protocol before
//! its code.
//!
//! A fork prepares and publishes its child's memory (borrowing a table loan
//! from the carrier's fork stock), releases the parent's editor, and then
//! settles: a metadata record commits the child, or the fork backs out and
//! aborts it. The abort needs the parent's editor, and a sibling thread may
//! hold it in that window; the metadata closure's lifecycle claim may be
//! held too. Today either contention is fatal (`quarantine_prepared`). The
//! protocol the fix writes:
//!
//! - **An abort that meets the held editor is "not now".** The fork keeps
//!   the prepared child as an *owed abort* on the parent's own fork custody
//!   (the runtime's typed prepared-MM slot), answers "not now" on the
//!   editor's release, and parks.
//! - **The rerun goes through `fork_owned`, which runs the owed abort
//!   first,** exactly once, before any fresh fork. If the editor is held
//!   again, the owed abort stays owed and the fork parks again.
//! - **A busy lifecycle claim is "not now" on the claim:** the fork backs
//!   out (aborting now, or owing the abort if the editor is held) and parks
//!   on the claim's release, never fatal.
//! - **The loan is returned by its execution,** not by its CPU: the rerun
//!   may run on another CPU and still return it, and another task on the
//!   borrowing CPU can't.
//! - **Only a broken invariant is fatal:** a corrupted loan record.
//!
//! Actors: the forking thread (0), a sibling editing the parent's memory
//! (1), the lifecycle-claim holder (2), the metadata allocator freeing a
//! record (3), another task on CPU 0 (4) and the adversarial shell (5).
//!
//! Known answers. Accepted: the correct protocol, explored to closure, with
//! "Busy once, then success" and the owed abort returning its loan on
//! another CPU among its reached shapes, and a pinned path through both.
//! Rejected, each by its named invariant at a pinned shortest depth: a
//! fatal contention (today's code), the busy claim's fatal, an errno for
//! contention, a lost owed abort, a double abort, a rerun that skips the
//! owed abort, a claim backout parked on the wrong wait, a loan returnable
//! only on its borrowing CPU (today's stock), and a loan any execution
//! may return.

use std::vec::Vec;

use crate::explore::{Bound, Coverage, Protocol, explore, mutants_killed, replay_line, replay_to};
use crate::ledger::WaitLedger;
use crate::{Answer, Class, Effects, InvariantId, ObjectId, OpKind, WaitId};

use crate::Mutant as _;
use crate::mutant;

/// The seeded bad constructions. Each restores one way to get the protocol
/// wrong; `PendingByCpu` and `FatalOnContention` are today's code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mutant {
    /// `quarantine_prepared` on an abort that meets the held editor.
    FatalOnContention,
    /// The metadata closure's `busy(..)` claim quarantines.
    ClaimBusyFatal,
    /// Contention answered with an errno (`EAGAIN`) to a blocking fork.
    BusyAsErrno,
    /// The fork parks without keeping the prepared child: the abort is lost.
    LostOwedAbort,
    /// `fork_owned` runs the owed abort but leaves it owed.
    DoubleAbort,
    /// The rerun forks afresh before running the owed abort.
    RerunSkipsOwed,
    /// The claim backout parks on the editor instead of the claim.
    ClaimParksOnEditor,
    /// The stock's pending loan is keyed by CPU: only the borrowing CPU may
    /// return it, and any task there may.
    PendingByCpu,
    /// The return names the execution and also requires the borrowing CPU
    /// (`GrantExecution::matches` with `cpu ==`).
    ReturnOnBorrowingCpuOnly,
    /// Any execution may return any pending loan.
    AnyExecutionReturns,
}
crate::mutants!(Mutant {
    FatalOnContention,
    ClaimBusyFatal,
    BusyAsErrno,
    LostOwedAbort,
    DoubleAbort,
    RerunSkipsOwed,
    ClaimParksOnEditor,
    PendingByCpu,
    ReturnOnBorrowingCpuOnly,
    AnyExecutionReturns,
});

/// The parent's editor's release.
const EDITOR: WaitId = WaitId::software(1);
/// The child-lifecycle claim's release.
const CLAIM: WaitId = WaitId::software(2);
/// The fork stock's pending loan record.
const LOAN: ObjectId = ObjectId(0);

const FORK: usize = 0;
const SIBLING: usize = 1;
const CLAIMER: usize = 2;
const ALLOCATOR: usize = 3;
const OTHER: usize = 4;
const SHELL: usize = 5;

/// The forking task and the other task, as the stock's execution key.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Task {
    Fork,
    Other,
}

/// A pending table loan: who borrowed it, on which CPU.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Loan {
    task: Task,
    cpu: u8,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Phase {
    /// Not yet in the fork.
    Start,
    /// Inside the fork call on `cpu`: the child is published, the editor
    /// released, the loan pending.
    InCall { cpu: u8 },
    /// The fork answered contention and reruns through `fork_owned`.
    Retained,
    /// The fork returned the child's pid.
    Forked,
    /// The fork answered `ENOMEM` (no metadata record).
    NoMemory,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct World {
    phase: Phase,
    /// The owed abort on the parent's fork custody: the unpublished child,
    /// its loan and its custody token (the loan itself is in `loan`).
    owed: bool,
    /// The fork backed out on a busy claim and must wait for its release.
    claim_backout: bool,
    /// The stock's pending loan.
    loan: Option<Loan>,
    /// The loan was returned by an execution that didn't borrow it.
    misreturned: bool,
    sibling_holds_editor: bool,
    edits_left: u8,
    editor_revision: u64,
    claim_held: bool,
    claims_left: u8,
    claim_revision: u64,
    records: u8,
    frees_left: u8,
    other_tries_left: u8,
    loan_corrupt: bool,
    /// Children prepared, aborted and committed.
    prepared: u8,
    aborted: u8,
    committed: u8,
    /// The owed abort returned its loan on a CPU other than the borrowing
    /// one (coverage).
    returned_elsewhere: bool,
    /// The fork met the held editor at least once (coverage).
    met_editor: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Op {
    /// Enter (or rerun) `fork_owned` on a CPU.
    Fork(u8),
    /// Settle the published child: commit on a record, or back out.
    Settle,
    BeginEdit,
    FinishEdit,
    BeginClaim,
    FinishClaim,
    FreeRecord,
    /// Another task on CPU 0 tries to return the pending loan.
    OtherReturn,
    Corrupt,
}

#[derive(Debug)]
pub(super) enum Violation {
    /// Every prepared child is aborted, committed or still owned exactly
    /// once: by the call (in `InCall`) or by the owed abort.
    Conservation,
    /// A fresh fork prepared while an owed abort was still owed, or a fork
    /// answered with one still owed.
    OwedFirst,
    /// A loan pending exactly while a prepared child is unsettled.
    LoanPerChild,
    /// A loan was returned by an execution that didn't borrow it.
    LoanBorrower,
    RevisionOverflow,
}

pub(super) struct ForkOwedAbort;

fn bump(revision: &mut u64) -> Result<u64, Violation> {
    *revision = revision.checked_add(1).ok_or(Violation::RevisionOverflow)?;
    Ok(*revision)
}

impl World {
    /// The stock's return of the pending loan by `task` on `cpu`: `true`
    /// when it accepts (and the loan is gone).
    fn return_loan(&mut self, task: Task, cpu: u8) -> bool {
        let Some(loan) = self.loan else {
            return false;
        };
        let accepts = if mutant::is(Mutant::PendingByCpu) {
            loan.cpu == cpu
        } else if mutant::is(Mutant::ReturnOnBorrowingCpuOnly) {
            loan.task == task && loan.cpu == cpu
        } else if mutant::is(Mutant::AnyExecutionReturns) {
            true
        } else {
            loan.task == task
        };
        if accepts {
            self.loan = None;
            self.misreturned |= loan.task != task;
            if task == Task::Fork && loan.cpu != cpu {
                self.returned_elsewhere = true;
            }
        }
        accepts
    }

    /// Abort the unsettled child from the fork on `cpu`: the stock takes
    /// the loan back. A refused return is a broken invariant.
    fn abort(&mut self, cpu: u8) -> Class {
        if !self.return_loan(Task::Fork, cpu) {
            return Class::Broken;
        }
        self.aborted += 1;
        Class::Done
    }

    fn in_call(&self) -> Option<u8> {
        match self.phase {
            Phase::InCall { cpu } => Some(cpu),
            _ => None,
        }
    }
}

impl ForkOwedAbort {
    /// Whether `op` touches the stock's loan record in `s` (so it must be
    /// `Broken` once the record is corrupted).
    fn touches_loan(&self, s: &World, op: Op) -> bool {
        match op {
            // The owed abort returns it; a fresh fork only borrows when no
            // loan is pending.
            Op::Fork(_) => s.owed && !s.sibling_holds_editor && !mutant::is(Mutant::RerunSkipsOwed),
            // A commit returns it; a backout aborts now unless the editor is
            // held (then the loan stays with the owed abort).
            Op::Settle => {
                if s.claim_held {
                    !s.sibling_holds_editor
                } else {
                    s.records > 0 || !s.sibling_holds_editor
                }
            }
            Op::OtherReturn => true,
            _ => false,
        }
    }

    /// The editor is held where the fork's settlement needs it: owe the
    /// abort and answer "not now" on the next step.
    fn owe(&self, s: &mut World) -> Class {
        s.met_editor = true;
        if mutant::is(Mutant::FatalOnContention) {
            return Class::Broken;
        }
        if mutant::is(Mutant::BusyAsErrno) {
            return Class::Answer(Answer::Declined);
        }
        s.owed = !mutant::is(Mutant::LostOwedAbort);
        s.phase = Phase::Retained;
        Class::Done
    }
}

impl Protocol for ForkOwedAbort {
    type State = World;
    type Op = Op;
    type Violation = Violation;
    const NAME: &'static str = "fork-owed-abort";

    fn nonblocking(&self, _: Op) -> bool {
        false
    }

    fn init(&self) -> World {
        World {
            phase: Phase::Start,
            owed: false,
            claim_backout: false,
            loan: None,
            misreturned: false,
            sibling_holds_editor: false,
            edits_left: 2,
            editor_revision: 0,
            claim_held: false,
            claims_left: 1,
            claim_revision: 0,
            records: 0,
            frees_left: 1,
            other_tries_left: 1,
            loan_corrupt: false,
            prepared: 0,
            aborted: 0,
            committed: 0,
            returned_elsewhere: false,
            met_editor: false,
        }
    }

    fn enabled(&self, s: &World, out: &mut Vec<Op>) {
        if matches!(s.phase, Phase::Start | Phase::Retained) {
            out.push(Op::Fork(0));
            out.push(Op::Fork(1));
        }
        if s.in_call().is_some() {
            out.push(Op::Settle);
        }
        if !s.sibling_holds_editor && s.edits_left > 0 {
            out.push(Op::BeginEdit);
        }
        if s.sibling_holds_editor {
            out.push(Op::FinishEdit);
        }
        if !s.claim_held && s.claims_left > 0 {
            out.push(Op::BeginClaim);
        }
        if s.claim_held {
            out.push(Op::FinishClaim);
        }
        if s.frees_left > 0 {
            out.push(Op::FreeRecord);
        }
        if s.loan.is_some() && s.other_tries_left > 0 {
            out.push(Op::OtherReturn);
        }
        if s.loan.is_some() && !s.loan_corrupt {
            out.push(Op::Corrupt);
        }
    }

    fn actor(&self, op: Op) -> usize {
        match op {
            Op::Fork(_) | Op::Settle => FORK,
            Op::BeginEdit | Op::FinishEdit => SIBLING,
            Op::BeginClaim | Op::FinishClaim => CLAIMER,
            Op::FreeRecord => ALLOCATOR,
            Op::OtherReturn => OTHER,
            Op::Corrupt => SHELL,
        }
    }

    fn kind(&self, op: Op) -> OpKind {
        match op {
            Op::Fork(_) | Op::BeginEdit | Op::BeginClaim | Op::OtherReturn => OpKind::Begin,
            Op::Settle => OpKind::Finish(Effects::NONE),
            Op::FinishEdit => OpKind::Finish(Effects::publish(EDITOR)),
            Op::FinishClaim => OpKind::Finish(Effects::publish(CLAIM)),
            Op::FreeRecord => OpKind::Commit(Effects::NONE),
            Op::Corrupt => OpKind::Corrupt(LOAN),
        }
    }

    fn step(&self, s: &mut World, op: Op, ledger: &mut WaitLedger) -> Result<Class, Violation> {
        if s.loan_corrupt && self.touches_loan(s, op) {
            return Ok(Class::Broken);
        }
        Ok(match op {
            Op::Fork(cpu) => {
                if s.owed && !mutant::is(Mutant::RerunSkipsOwed) {
                    // `fork_owned` takes the owed abort first.
                    if s.sibling_holds_editor {
                        s.met_editor = true;
                        Class::NotNow(EDITOR.at(ledger.epoch(EDITOR)))
                    } else {
                        let class = s.abort(cpu);
                        if class == Class::Done && !mutant::is(Mutant::DoubleAbort) {
                            s.owed = false;
                        }
                        class
                    }
                } else if s.claim_backout && s.claim_held {
                    if mutant::is(Mutant::ClaimParksOnEditor) {
                        Class::NotNow(EDITOR.at(ledger.epoch(EDITOR)))
                    } else {
                        Class::NotNow(CLAIM.at(ledger.epoch(CLAIM)))
                    }
                } else if s.sibling_holds_editor {
                    // `publish_fork` meets the editor: today's "not now".
                    Class::NotNow(EDITOR.at(ledger.epoch(EDITOR)))
                } else {
                    // Prepare and publish under the editor, then release it.
                    s.loan = Some(Loan {
                        task: Task::Fork,
                        cpu,
                    });
                    s.prepared += 1;
                    s.claim_backout = false;
                    s.phase = Phase::InCall { cpu };
                    Class::Done
                }
            }
            Op::Settle => {
                let cpu = s.in_call().expect("Settle is enabled in the call");
                if s.claim_held {
                    if mutant::is(Mutant::ClaimBusyFatal) {
                        return Ok(Class::Broken);
                    }
                    s.claim_backout = true;
                    if s.sibling_holds_editor {
                        self.owe(s)
                    } else {
                        let class = s.abort(cpu);
                        s.phase = Phase::Retained;
                        class
                    }
                } else if s.records > 0 {
                    s.records -= 1;
                    // The commit consumes the loan, by its execution.
                    if !s.return_loan(Task::Fork, cpu) {
                        return Ok(Class::Broken);
                    }
                    s.committed += 1;
                    s.phase = Phase::Forked;
                    Class::Done
                } else if s.sibling_holds_editor {
                    self.owe(s)
                } else {
                    let class = s.abort(cpu);
                    if class != Class::Done {
                        return Ok(class);
                    }
                    s.phase = Phase::NoMemory;
                    Class::Answer(Answer::Settled)
                }
            }
            Op::BeginEdit => {
                s.sibling_holds_editor = true;
                s.edits_left -= 1;
                Class::Done
            }
            Op::FinishEdit => {
                s.sibling_holds_editor = false;
                let next = bump(&mut s.editor_revision)?;
                ledger.advance_to(EDITOR, next);
                ledger.wake(EDITOR);
                Class::Done
            }
            Op::BeginClaim => {
                s.claim_held = true;
                s.claims_left -= 1;
                Class::Done
            }
            Op::FinishClaim => {
                s.claim_held = false;
                let next = bump(&mut s.claim_revision)?;
                ledger.advance_to(CLAIM, next);
                ledger.wake(CLAIM);
                Class::Done
            }
            Op::FreeRecord => {
                s.records += 1;
                s.frees_left -= 1;
                Class::Done
            }
            Op::OtherReturn => {
                s.other_tries_left -= 1;
                if s.return_loan(Task::Other, 0) {
                    Class::Done
                } else {
                    // The stock refuses a return its borrower didn't make.
                    Class::Answer(Answer::Settled)
                }
            }
            Op::Corrupt => {
                s.loan_corrupt = true;
                Class::Done
            }
        })
    }

    fn check(&self, s: &World) -> Result<(), Violation> {
        if s.misreturned {
            return Err(Violation::LoanBorrower);
        }
        let in_call = u8::from(s.in_call().is_some());
        let owed = u8::from(s.owed);
        if s.aborted + s.committed + in_call + owed != s.prepared {
            return Err(Violation::Conservation);
        }
        if s.owed && !matches!(s.phase, Phase::Retained) {
            return Err(Violation::OwedFirst);
        }
        if s.loan.is_some() != (in_call + owed > 0) {
            return Err(Violation::LoanPerChild);
        }
        Ok(())
    }

    fn invariant(&self, violation: &Violation) -> &'static str {
        match violation {
            Violation::Conservation => "conservation",
            Violation::OwedFirst => "owed-first",
            Violation::LoanPerChild => "loan-per-child",
            Violation::LoanBorrower => "loan-borrower",
            Violation::RevisionOverflow => "revision-overflow",
        }
    }

    fn reads(&self, s: &World, op: Op, object: ObjectId) -> bool {
        object == LOAN && self.touches_loan(s, op)
    }

    fn reached(&self, s: &World, ledger: &WaitLedger, coverage: &mut Coverage) {
        if s.phase == Phase::Forked && s.aborted > 0 && s.met_editor {
            coverage.note("busy on the editor, then forked");
        }
        if s.returned_elsewhere {
            coverage.note("the owed abort returned its loan on another cpu");
        }
        if ledger.parked(FORK).is_some_and(|park| park.wait == CLAIM) {
            coverage.note("parked on the claim");
        }
        if s.phase == Phase::NoMemory {
            coverage.note("answered enomem");
        }
        if s.other_tries_left == 0 && s.loan.is_some() {
            coverage.note("the other task's return was refused");
        }
        if ledger.ended() {
            coverage.note("a corrupted loan is fatal");
        }
    }
}

/// Past the longest trace: every actor's ops are finite.
const CLOSED_DEPTH: usize = 40;

#[test]
fn the_owed_abort_protocol_is_live_with_its_known_state_count() {
    let report = explore(&ForkOwedAbort, Bound::depth(CLOSED_DEPTH))
        .unwrap_or_else(|why| panic!("the owed-abort protocol keeps I1 to I5: {why:?}"));
    std::println!(
        "fork-owed-abort closed: {} states, {} transitions, {} quiescent; coverage {:?}",
        report.states,
        report.transitions,
        report.quiescent,
        report.coverage.shapes().collect::<Vec<_>>()
    );
    assert!(report.liveness_judged(), "{report:?}");
    for shape in [
        "busy on the editor, then forked",
        "the owed abort returned its loan on another cpu",
        "parked on the claim",
        "answered enomem",
        "the other task's return was refused",
        "a corrupted loan is fatal",
    ] {
        assert!(report.coverage.has(shape), "missing coverage: {shape}");
    }
    assert_eq!(
        (report.states, report.quiescent),
        (OWED_ABORT_STATES, OWED_ABORT_QUIESCENT),
        "the known answer moved"
    );
}

/// The correct protocol's distinct states and quiescent states, explored to
/// closure. A pin: a change that moves either must say why.
const OWED_ABORT_STATES: usize = 5710;
const OWED_ABORT_QUIESCENT: usize = 1132;

#[test]
fn each_bad_construction_is_rejected_by_its_invariant() {
    let cases = [
        (
            Mutant::FatalOnContention,
            Mutant::FatalOnContention.name(),
            InvariantId::I5,
        ),
        (
            Mutant::ClaimBusyFatal,
            Mutant::ClaimBusyFatal.name(),
            InvariantId::I5,
        ),
        (
            Mutant::BusyAsErrno,
            Mutant::BusyAsErrno.name(),
            InvariantId::I2,
        ),
        (
            Mutant::LostOwedAbort,
            Mutant::LostOwedAbort.name(),
            InvariantId::Protocol("conservation"),
        ),
        (
            Mutant::DoubleAbort,
            Mutant::DoubleAbort.name(),
            InvariantId::Protocol("conservation"),
        ),
        (
            Mutant::RerunSkipsOwed,
            Mutant::RerunSkipsOwed.name(),
            InvariantId::Protocol("owed-first"),
        ),
        (
            Mutant::ClaimParksOnEditor,
            Mutant::ClaimParksOnEditor.name(),
            InvariantId::I1,
        ),
        (
            Mutant::PendingByCpu,
            Mutant::PendingByCpu.name(),
            InvariantId::Protocol("loan-borrower"),
        ),
        (
            Mutant::ReturnOnBorrowingCpuOnly,
            Mutant::ReturnOnBorrowingCpuOnly.name(),
            InvariantId::I5,
        ),
        (
            Mutant::AnyExecutionReturns,
            Mutant::AnyExecutionReturns.name(),
            InvariantId::Protocol("loan-borrower"),
        ),
    ];
    assert_eq!(cases.len(), Mutant::ALL.len());
    let found = mutants_killed(&cases, |which| {
        mutant::with(which, || {
            explore(&ForkOwedAbort, Bound::depth(CLOSED_DEPTH))
        })
    })
    .unwrap_or_else(|why| panic!("{why}"));
    for counterexample in &found {
        std::println!("{counterexample:?}");
        let replayed =
            replay_line::<ForkOwedAbort, Mutant>(&ForkOwedAbort, &counterexample.replay_line())
                .expect_err("the replay line reproduces the kill");
        assert_eq!(replayed.invariant, counterexample.invariant);
    }
    let lengths: Vec<usize> = found.iter().map(|c| c.trace.len()).collect();
    assert_eq!(lengths, OWED_ABORT_KILL_LENGTHS, "the shortest kills moved");
}

/// Each bad construction's shortest kill, derived by hand before the run:
/// - FatalOnContention: fork, edit begins, settle owes: 3;
/// - ClaimBusyFatal: fork, claim begins, settle: 3;
/// - BusyAsErrno: fork, edit begins, settle answers EAGAIN: 3;
/// - LostOwedAbort: fork, edit begins, settle parks with nothing owed: 3;
/// - DoubleAbort: fork, edit, settle owes, edit ends, the rerun aborts and
///   still owes: 5;
/// - RerunSkipsOwed: fork, edit, settle owes, edit ends, the rerun forks
///   afresh: 5;
/// - ClaimParksOnEditor: fork, claim, settle backs out, the rerun parks on
///   the editor, the claim ends (its release moves, no wake): 5;
/// - PendingByCpu: fork on cpu 0, the other task returns the loan: 2;
/// - ReturnOnBorrowingCpuOnly: fork on cpu 0, edit, settle owes, edit
///   ends, the rerun's abort on cpu 1 is refused: 5;
/// - AnyExecutionReturns: fork, the other task returns the loan: 2.
const OWED_ABORT_KILL_LENGTHS: [usize; 10] = [3, 3, 3, 3, 5, 5, 5, 2, 5, 2];

/// "Busy once, then success," with the owed abort run on the other CPU:
/// fork on cpu 0; the sibling takes the editor; the settle finds no record
/// and owes the abort; the rerun on cpu 1 is "not now" on the editor; a
/// record frees; the editor's release wakes the fork; the rerun on cpu 1
/// runs the owed abort (its loan returned there), forks afresh and commits.
#[test]
fn busy_once_then_success_returns_the_loan_on_the_other_cpu() {
    let p = ForkOwedAbort;
    let mut path = Vec::new();
    for op in [
        Op::Fork(0),
        Op::BeginEdit,
        Op::Settle,
        Op::Fork(1),
        Op::FreeRecord,
        Op::FinishEdit,
        Op::Fork(1),
        Op::Fork(1),
        Op::Settle,
    ] {
        let (_, state, ledger) = replay_to(&p, &path, Bound::depth(CLOSED_DEPTH))
            .unwrap_or_else(|why| panic!("{why:?}"));
        let mut ops = Vec::new();
        p.enabled(&state, &mut ops);
        ops.retain(|&o| ledger.is_runnable(p.actor(o)));
        let index = ops
            .iter()
            .position(|&o| o == op)
            .unwrap_or_else(|| panic!("{op:?} is not enabled in {state:?}"));
        path.push(index);
    }
    let (trace, end, _) =
        replay_to(&p, &path, Bound::depth(CLOSED_DEPTH)).unwrap_or_else(|why| panic!("{why:?}"));
    let classes: Vec<Class> = trace.iter().map(|step| step.class).collect();
    assert_eq!(
        classes,
        [
            Class::Done,
            Class::Done,
            Class::Done,
            Class::NotNow(EDITOR.at(0)),
            Class::Done,
            Class::Done,
            Class::Done,
            Class::Done,
            Class::Done,
        ]
    );
    assert_eq!(
        (
            end.phase,
            end.prepared,
            end.aborted,
            end.committed,
            end.loan
        ),
        (Phase::Forked, 2, 1, 1, None)
    );
    assert!(end.returned_elsewhere && !end.owed);
}
