//! vfork(2) lends the parent's MM to its child (#3799).
//!
//! The `CLONE_VM|CLONE_VFORK` child runs on its parent's MM. The parent's
//! process keeps ownership of the MM; the child holds a loan that ends at
//! exactly two points, its exec commit or its exit, and the loan's end is
//! the release the suspended parent enrols on. The protocol, with the
//! production call each op stands for (`carrick-el1-linux`'s native process
//! runtime):
//!
//! - **`Wait`** (the parent's `vfork_wait_for`): enrol on the loan's release
//!   at the epoch observed, then probe the release row
//!   (`Graph::vfork_parents`) once. An ended loan returns the clone's pid
//!   and the parent runs on its MM again; a live one is "not now".
//! - **`StageExec`** (the child's `publish_exec`): the exec's arguments are
//!   staged. The child still runs on the lent MM.
//! - **`ExecFails`** (the carrier answers the staged exec with an errno):
//!   the child returns to user mode on the lent MM.
//! - **`ExecCommit`** (`commit_exec_successor`, the point of no return): the
//!   child's row takes its fresh successor MM; the loan ends.
//! - **`Exit`** (the child's `exit_with_status`, `_exit` or a fatal signal
//!   before exec): the loan ends before `exit_notify`.
//! - **`GroupExit`** (a sibling thread of the parent calls `exit_group`, or
//!   the parent takes a fatal signal while it lends): the parent's process
//!   becomes terminal. Its MM is retired now if no loan is live, or owed to
//!   the loan's end otherwise.
//!
//! The invariants: the parent never runs on its MM while the child still
//! does (`lender-suspended`); the MM is never retired while the child runs
//! on it (`no-retire-under-borrower`); it is retired exactly once
//! (`retired-once`), and once the lender is terminal and the loan ended
//! (`retired-at-last-release`). Every loan end wakes the parent (I1).
//!
//! Known bad constructions, each a seeded mutant that must die:
//!
//! - `ReleaseAtStaging` (main before #3799): the parent is released when the
//!   exec's arguments are staged. That was sound for a copy-on-write child;
//!   a lent MM's exec can still fail, and the child then returns on the MM
//!   the parent already runs on: `lender-suspended`.
//! - `RetireAtLenderExit`: the lender's terminal path retires its MM while
//!   the loan is live: `no-retire-under-borrower`.
//! - `OwedRetireDropped`: the loan's end forgets the retirement the
//!   terminal lender owed: `retired-at-last-release`.
//! - `ExitSkipsWake`: the child's exit ends the loan without publishing its
//!   release, so the suspended parent is never woken: I1.
//! - `ReturnRecordAtExecCommit`: the exec commit returns the child's
//!   lifecycle record to the stock, as if it belonged to the lent MM. The
//!   record is process custody and follows the successor MM:
//!   `record-held-while-child-lives`.
//! - `ExitLeaksRecord`: the child's exit before exec ends the MM loan but
//!   never returns its lifecycle-only loan: `record-returned-at-exit`.
//!
//! The child's own lifecycle record comes from a lifecycle-only stock loan
//! (`carrick-hal`'s `ForkStock::lend_lifecycle`, the director's option (A)),
//! never from a fork loan with tables. It is lent with the clone, moves to
//! the successor MM's custody at the exec commit, and is returned cleared
//! (`ForkStock::return_lent_lifecycle`) at an exit before exec, exactly
//! once (`record-returned-once`).

use std::vec::Vec;

use crate::explore::{Bound, Coverage, Protocol, explore, mutants_killed};
use crate::ledger::WaitLedger;
use crate::mutant;
use crate::{Class, Effects, InvariantId, ObjectId, OpKind, WaitId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mutant {
    ReleaseAtStaging,
    RetireAtLenderExit,
    OwedRetireDropped,
    ExitSkipsWake,
    ReturnRecordAtExecCommit,
    ExitLeaksRecord,
}
crate::mutants!(Mutant {
    ReleaseAtStaging,
    RetireAtLenderExit,
    OwedRetireDropped,
    ExitSkipsWake,
    ReturnRecordAtExecCommit,
    ExitLeaksRecord,
});
use crate::Mutant as _;

/// The loan's release: the parent's process channel in production.
const LOAN: WaitId = WaitId::software(1);
const PARENT: usize = 0;
const CHILD: usize = 1;
const SIBLING: usize = 2;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Child {
    /// Running on the lent MM.
    OnLoan,
    /// Exec arguments staged; still on the lent MM.
    Staged,
    /// Past one failed exec: back in user mode on the lent MM.
    Failed,
    /// Exec committed: on its own successor MM.
    Execd,
    Exited,
}

impl Child {
    fn on_lent_mm(self) -> bool {
        matches!(self, Self::OnLoan | Self::Staged | Self::Failed)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Parent {
    /// Suspended in its clone, waiting on the loan's release.
    Suspended,
    /// The clone returned: the parent runs on its MM.
    Running,
    /// Its process is terminal (group exit or fatal signal).
    Terminal,
}

/// The child's lifecycle record, from its lifecycle-only loan.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Record {
    /// Lent with the clone; the stock holds it as a lifecycle-only loan.
    Lent,
    /// Moved to the successor MM's custody at the exec commit.
    Successor,
    /// Returned cleared to the reusable stock.
    Returned,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct World {
    record: Record,
    /// Returns of the lifecycle-only loan to the stock.
    record_returns: u8,
    child: Child,
    parent: Parent,
    /// The release row (`Graph::vfork_parents`): set while the loan is live.
    loan: bool,
    /// The terminal lender's retirement waits on the loan's end.
    retire_owed: bool,
    retired: u8,
    revision: u64,
    /// The terminal parent's suspended continuation was retired.
    cancelled: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Op {
    Wait,
    StageExec,
    ExecFails,
    ExecCommit,
    Exit,
    GroupExit,
}

#[derive(Debug)]
pub(super) enum Violation {
    LenderRanOnLoan,
    RetiredUnderBorrower,
    RetiredTwice,
    RetirementLost,
    RevisionOverflow,
    RecordReturnedUnderChild,
    RecordReturnedTwice,
    RecordLeaked,
}

pub(super) struct VforkLoan;

impl VforkLoan {
    /// End the loan: publish its release and run any owed retirement.
    fn end_loan(s: &mut World, ledger: &mut WaitLedger, wake: bool) -> Result<(), Violation> {
        if !s.loan {
            return Ok(());
        }
        s.loan = false;
        if wake {
            let next = s
                .revision
                .checked_add(1)
                .ok_or(Violation::RevisionOverflow)?;
            s.revision = next;
            ledger.advance_to(LOAN, next);
            ledger.wake(LOAN);
        }
        if s.retire_owed && !mutant::is(Mutant::OwedRetireDropped) {
            s.retire_owed = false;
            s.retired += 1;
        }
        Ok(())
    }
}

impl Protocol for VforkLoan {
    type State = World;
    type Op = Op;
    type Violation = Violation;
    const NAME: &'static str = "vfork-loan";

    fn nonblocking(&self, _: Op) -> bool {
        false
    }

    fn init(&self) -> World {
        World {
            record: Record::Lent,
            record_returns: 0,
            child: Child::OnLoan,
            parent: Parent::Suspended,
            loan: true,
            retire_owed: false,
            retired: 0,
            revision: 0,
            cancelled: false,
        }
    }

    fn enabled(&self, s: &World, out: &mut Vec<Op>) {
        if s.parent == Parent::Suspended || (s.parent == Parent::Terminal && !s.cancelled) {
            out.push(Op::Wait);
        }
        match s.child {
            Child::OnLoan | Child::Failed => {
                out.push(Op::StageExec);
                out.push(Op::Exit);
            }
            Child::Staged => {
                // One failure at most: the fixture's ENOENT, then its good path.
                out.push(Op::ExecCommit);
                out.push(Op::ExecFails);
            }
            Child::Execd | Child::Exited => {}
        }
        // The window this protocol owns: the parent's group ends while it
        // lends. A group exit after the loan ended is an ordinary exit.
        if s.parent != Parent::Terminal && s.loan {
            out.push(Op::GroupExit);
        }
    }

    fn actor(&self, op: Op) -> usize {
        match op {
            Op::Wait => PARENT,
            Op::StageExec | Op::ExecFails | Op::ExecCommit | Op::Exit => CHILD,
            Op::GroupExit => SIBLING,
        }
    }

    fn kind(&self, op: Op) -> OpKind {
        match op {
            Op::StageExec if mutant::is(Mutant::ReleaseAtStaging) => {
                OpKind::Finish(Effects::publish(LOAN))
            }
            Op::Wait | Op::StageExec | Op::ExecFails => OpKind::Begin,
            // The terminal group cancels the suspended parent's continuation.
            Op::GroupExit => OpKind::Finish(Effects::publish(LOAN)),
            Op::ExecCommit => OpKind::Finish(Effects::publish(LOAN)),
            Op::Exit if mutant::is(Mutant::ExitSkipsWake) => OpKind::Finish(Effects::NONE),
            Op::Exit => OpKind::Finish(Effects::publish(LOAN)),
        }
    }

    fn step(&self, s: &mut World, op: Op, ledger: &mut WaitLedger) -> Result<Class, Violation> {
        Ok(match op {
            Op::Wait => {
                let observed = ledger.epoch(LOAN);
                if s.parent == Parent::Terminal {
                    // Retired by its terminal group: it never runs again.
                    s.cancelled = true;
                    Class::Done
                } else if s.loan {
                    Class::NotNow(LOAN.at(observed))
                } else {
                    s.parent = Parent::Running;
                    Class::Done
                }
            }
            Op::StageExec => {
                s.child = Child::Staged;
                if mutant::is(Mutant::ReleaseAtStaging) {
                    Self::end_loan(s, ledger, true)?;
                }
                Class::Done
            }
            Op::ExecFails => {
                s.child = Child::Failed;
                Class::Done
            }
            Op::ExecCommit => {
                s.child = Child::Execd;
                if mutant::is(Mutant::ReturnRecordAtExecCommit) {
                    s.record = Record::Returned;
                    s.record_returns += 1;
                } else {
                    s.record = Record::Successor;
                }
                Self::end_loan(s, ledger, true)?;
                Class::Done
            }
            Op::Exit => {
                s.child = Child::Exited;
                if !mutant::is(Mutant::ExitLeaksRecord) {
                    s.record = Record::Returned;
                    s.record_returns += 1;
                }
                Self::end_loan(s, ledger, !mutant::is(Mutant::ExitSkipsWake))?;
                Class::Done
            }
            Op::GroupExit => {
                s.parent = Parent::Terminal;
                let next = s
                    .revision
                    .checked_add(1)
                    .ok_or(Violation::RevisionOverflow)?;
                s.revision = next;
                ledger.advance_to(LOAN, next);
                ledger.wake(LOAN);
                if s.loan && !mutant::is(Mutant::RetireAtLenderExit) {
                    s.retire_owed = true;
                } else {
                    s.retired += 1;
                }
                Class::Done
            }
        })
    }

    fn check(&self, s: &World) -> Result<(), Violation> {
        if s.parent == Parent::Running && s.child.on_lent_mm() {
            return Err(Violation::LenderRanOnLoan);
        }
        if s.retired > 0 && s.child.on_lent_mm() {
            return Err(Violation::RetiredUnderBorrower);
        }
        if s.retired > 1 {
            return Err(Violation::RetiredTwice);
        }
        if s.parent == Parent::Terminal && !s.loan && s.retired == 0 {
            return Err(Violation::RetirementLost);
        }
        if s.record == Record::Returned && s.child != Child::Exited {
            return Err(Violation::RecordReturnedUnderChild);
        }
        if s.record_returns > 1 {
            return Err(Violation::RecordReturnedTwice);
        }
        if s.child == Child::Exited && s.record == Record::Lent {
            return Err(Violation::RecordLeaked);
        }
        Ok(())
    }

    fn invariant(&self, violation: &Violation) -> &'static str {
        match violation {
            Violation::LenderRanOnLoan => "lender-suspended",
            Violation::RetiredUnderBorrower => "no-retire-under-borrower",
            Violation::RetiredTwice => "retired-once",
            Violation::RetirementLost => "retired-at-last-release",
            Violation::RevisionOverflow => "revision-overflow",
            Violation::RecordReturnedUnderChild => "record-held-while-child-lives",
            Violation::RecordReturnedTwice => "record-returned-once",
            Violation::RecordLeaked => "record-returned-at-exit",
        }
    }

    fn reads(&self, _: &World, _: Op, _: ObjectId) -> bool {
        false
    }

    fn reached(&self, s: &World, _: &WaitLedger, coverage: &mut Coverage) {
        if s.parent == Parent::Running && s.child == Child::Execd {
            coverage.note("released by the exec commit");
        }
        if s.parent == Parent::Running && s.child == Child::Exited {
            coverage.note("released by the exit");
        }
        if s.parent == Parent::Terminal && s.retired == 1 && s.child == Child::Execd {
            coverage.note("terminal lender retired at the exec commit");
        }
        if s.parent == Parent::Terminal && s.retired == 1 && s.child == Child::Exited {
            coverage.note("terminal lender retired at the exit");
        }
    }
}

/// Past the longest trace (wait, stage, fail, stage, group exit, commit,
/// wait).
const DEPTH: usize = 16;

/// The correct protocol's distinct states, closed. A pin: a change that
/// moves it must say why. First run: 27 states, 53 transitions, 4
/// quiescent (released by exec or exit, with or without a terminal lender).
const STATES: usize = 27;

#[test]
fn the_vfork_loan_protocol_is_live_and_covers_every_release() {
    let report = explore(&VforkLoan, Bound::depth(DEPTH)).expect("the correct protocol holds");
    std::println!(
        "vfork-loan: {} states, {} transitions, {} quiescent; coverage {:?}",
        report.states,
        report.transitions,
        report.quiescent,
        report.coverage.shapes().collect::<Vec<_>>()
    );
    assert!(report.liveness_judged(), "{report:?}");
    for shape in [
        "released by the exec commit",
        "released by the exit",
        "terminal lender retired at the exec commit",
        "terminal lender retired at the exit",
    ] {
        assert!(report.coverage.has(shape), "missing coverage: {shape}");
    }
    assert_eq!(report.states, STATES, "the known answer moved");
}

#[test]
fn each_vfork_loan_mutant_dies_on_its_invariant() {
    let cases = [
        (
            Mutant::ReleaseAtStaging,
            Mutant::ReleaseAtStaging.name(),
            InvariantId::Protocol("lender-suspended"),
        ),
        (
            Mutant::RetireAtLenderExit,
            Mutant::RetireAtLenderExit.name(),
            InvariantId::Protocol("no-retire-under-borrower"),
        ),
        (
            Mutant::OwedRetireDropped,
            Mutant::OwedRetireDropped.name(),
            InvariantId::Protocol("retired-at-last-release"),
        ),
        (
            Mutant::ExitSkipsWake,
            Mutant::ExitSkipsWake.name(),
            InvariantId::I1,
        ),
        (
            Mutant::ReturnRecordAtExecCommit,
            Mutant::ReturnRecordAtExecCommit.name(),
            InvariantId::Protocol("record-held-while-child-lives"),
        ),
        (
            Mutant::ExitLeaksRecord,
            Mutant::ExitLeaksRecord.name(),
            InvariantId::Protocol("record-returned-at-exit"),
        ),
    ];
    assert_eq!(cases.len(), Mutant::ALL.len());
    let found = mutants_killed(&cases, |which| {
        mutant::with(which, || explore(&VforkLoan, Bound::depth(DEPTH)))
    })
    .unwrap_or_else(|why| panic!("{why}"));
    for counterexample in &found {
        std::println!("{counterexample:?}");
    }
}
