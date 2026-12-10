//! vfork(2) lends the parent's MM to its child (#3799).
//!
//! The `CLONE_VM|CLONE_VFORK` child runs on its parent's MM. A lent MM has
//! holders: its owner process plus one loan per borrowing child. **The last
//! holder to leave tears the MM down through the ordinary retire path**
//! (`retire_mm`, then the post-vacate edge: `leave_space` →
//! `drain_retired_spaces` → the host's `service_space_retired`). There is
//! no loan-end wake for the teardown and no receipt keyed on an exec
//! successor. The ring `Graph` decides tenancy; the fork stock only
//! verifies it. The protocol, with the production call each op stands for
//! (`carrick-el1-linux`'s native process runtime unless named):
//!
//! - **`Wait(l)`** (lender `l`'s `vfork_wait_for`): enrol on the process
//!   channel at the epoch observed, then probe its own child's loan row
//!   once. An ended loan returns the clone's pid and the lender runs on its
//!   MM again, taking any signal held pending; a live one is "not now". A
//!   pending non-fatal signal never ends the suspension (`vfork(2)`).
//! - **`Lend2`** (a second `CLONE_VFORK` on the same MM by a sibling
//!   thread of the lender): a second loan; each lender waits on its own
//!   child.
//! - **`LendNested`** (the borrowing child's own nested vfork, owner
//!   present or departed): the second loan's lender is the first borrower,
//!   which suspends on it, but the MM it lends is still the owner's: the
//!   nested loan holds the owner's MM (`Graph::vfork_loans` resolves the
//!   MM owner through the lender's own loan).
//! - **`KillNestedLender`** (a fatal signal to the suspended first
//!   borrower): it dies at its signal checkpoint, its loan ends as an exit,
//!   and the nested borrower runs on as a holder of the owner's MM.
//! - **`StageExec(b)`** (borrower `b`'s `publish_exec`): the exec's
//!   arguments are staged; the child still runs on the lent MM.
//! - **`ExecFails`** (the carrier answers the staged exec with an errno):
//!   the first child returns to user mode on the lent MM.
//! - **`ExecCommit(b)`** (`commit_exec_successor`, the point of no return):
//!   the child takes its fresh successor MM; its loan ends, as
//!   `ExecCommit::Borrowed` while another holder remains, or by inheriting
//!   the orphaned MM (a normal `Child`/`Root` commit) as its last holder.
//! - **`Exit(b)`** (`exit_with_status` before exec): the loan ends with the
//!   stock's lifecycle `Return`; the last holder of an orphaned MM inherits
//!   it and runs the ordinary `retire_mm` instead.
//! - **`Park`/`Resume`** (the first borrower's slot leaves its space and
//!   later reinstalls it) and **`Vacate(b)`** (a departed borrower's slot
//!   leaves the lent space): each is a `leave_space`, whose post-vacate
//!   edge publishes the space-retired drain.
//! - **`SpaceRetiredDrain`** (`ForkStock::reclaim` under the host's
//!   `service_space_retired`): tears a retired MM down once no slot has it
//!   installed; "not now" until then. A lent MM never reaches it: finding
//!   one is a broken invariant (#3804's reclaim deferral, now an assertion).
//! - **`FaultOnLentMm(b)`** (a borrower's fault on the lent MM): the stock
//!   serves it from the lender's row, which must exist while the MM is lent,
//!   orphaned or not.
//! - **`GroupExit`** (a sibling of the lender calls `exit_group`, or a fatal
//!   signal): the lender's threads retire, every suspended continuation is
//!   cancelled, and a lent MM becomes `Orphaned`: no `retire_mm`, no
//!   quarantine, its stock row stays serviceable.
//! - **`LenderExec`** (another thread of the lender execs while a loan is
//!   live): exec kills the suspended lender and its sibling threads and
//!   moves the process to a fresh successor MM. The lender's group only
//!   gives up its own hold on the predecessor, exactly as `GroupExit` does:
//!   the MM becomes `Orphaned`, never quarantined, its stock row stays
//!   serviceable for the child that keeps running on it, and its last
//!   holder retires it.
//! - **`Signal`** (a non-fatal signal to the first, suspended lender): held
//!   pending; the lender wakes, re-probes and stays parked.
//! - **`SuccessorExit`/`SuccessorExec`** (the first child's exec successor
//!   exits or execs again): independent of the loan, nothing is keyed on it.
//!
//! The invariants: a lender never runs while its child is on the MM
//! (`lender-suspended`); the MM is never retired while a borrower runs on it
//! (`no-retire-under-borrower`), nor while a borrower's staged exec can
//! still fail back onto it (`exec-owner`); it is retired exactly once
//! (`retired-once`), as soon as its owner has departed and its last loan
//! ended (`retired-at-last-release`), and torn down only after (and
//! eventually after) its last slot vacated (I1, I4,
//! `no-teardown-under-borrower`); a borrower's fault on it is always
//! serviceable (`serviceable-while-borrowed`); a lent MM never reaches the
//! stock's quarantine (`lent-never-quarantined`). Each child's lifecycle
//! record (`ForkStock::lend_lifecycle`) moves to its successor at the exec
//! commit and is returned cleared at an exit before exec, exactly once.
//!
//! Known bad constructions, each a seeded mutant that must die:
//!
//! - `ReleaseAtStaging` (main before #3799): the lender is released when
//!   the exec's arguments are staged, and a failed exec returns the child
//!   onto the MM the lender runs on: `lender-suspended`.
//! - `RetireAtLenderExit`: the lender's terminal path retires its MM while
//!   a loan is live: `no-retire-under-borrower`.
//! - `OwedRetireDropped`: the last borrower of an orphaned MM forgets to
//!   inherit its retirement: `retired-at-last-release`.
//! - `ExitSkipsWake`: the child's exit ends the loan without publishing the
//!   lender's channel: I1.
//! - `ReturnRecordAtExecCommit`: the exec commit returns the lifecycle
//!   record to the stock: `record-held-while-child-lives`.
//! - `ExitLeaksRecord`: the exit never returns the lifecycle-only loan:
//!   `record-returned-at-exit`.
//! - `ReclaimIgnoresLoan` (#3804's construction without its deferral): the
//!   lender's terminal path quarantines its lent row and the drain reclaims
//!   it once the parked borrower's slot vacated:
//!   `no-teardown-under-borrower`.
//! - `ExecReplacesLender` (#3804 review P0-2): a sibling's exec replaces the
//!   lent MM and its settlement tears it down: `no-teardown-under-borrower`.
//! - `SettleKeyedOnSuccessor` (#3827 P0-1): the last borrower's exec commit
//!   parks the orphaned MM's settlement on its successor's exit:
//!   `retired-at-last-release`.
//! - `SettleOnlyOnReturnCrossing` (#3827 P0-2, P0-3): the drain is tried
//!   only at the loan's return crossing, where the borrower's slot is still
//!   installed, and a later vacate publishes nothing: the parked drain is
//!   never woken, I1.
//! - `SettleBeforePermit` (#3827 P0-2(3)): the last borrower inherits and
//!   retires the orphaned MM when its exec is staged, before the commit
//!   permits it: `exec-owner`.
//! - `OrphanRowRemoved` (#3827 P0-4): the lender's terminal path removes the
//!   lent MM's stock row, so a borrower's fault finds nothing to serve:
//!   `serviceable-while-borrowed`.
//! - `FirstLoanEndRetires`: with two loans on an orphaned MM, the first
//!   loan's end retires it under the second borrower:
//!   `no-retire-under-borrower`.
//! - `InterruptReleasesLender` (`vfork_wait_for`'s early return on
//!   `Interrupted`): a pending non-fatal signal returns the clone while the
//!   child still runs on the MM: `lender-suspended`.
//! - `NestedLoanUncounted` (#3837 review P0-1): the owner's holders are
//!   counted over the loans naming it as lender, so a nested loan (whose
//!   lender is the first borrower) is not one; the killed first borrower's
//!   end, or the owner's group exit, finds no holder left and retires the
//!   MM under the nested borrower: `no-retire-under-borrower`.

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
    ReclaimIgnoresLoan,
    ExecReplacesLender,
    SettleKeyedOnSuccessor,
    SettleOnlyOnReturnCrossing,
    SettleBeforePermit,
    OrphanRowRemoved,
    FirstLoanEndRetires,
    InterruptReleasesLender,
    NestedLoanUncounted,
}
crate::mutants!(Mutant {
    ReleaseAtStaging,
    RetireAtLenderExit,
    OwedRetireDropped,
    ExitSkipsWake,
    ReturnRecordAtExecCommit,
    ExitLeaksRecord,
    ReclaimIgnoresLoan,
    ExecReplacesLender,
    SettleKeyedOnSuccessor,
    SettleOnlyOnReturnCrossing,
    SettleBeforePermit,
    OrphanRowRemoved,
    FirstLoanEndRetires,
    InterruptReleasesLender,
    NestedLoanUncounted,
});
use crate::Mutant as _;

/// The lenders' process channel: every loan end publishes it.
const LOAN: WaitId = WaitId::software(1);
/// The space-retired drain's wait: every `leave_space` publishes it.
const SPACE: WaitId = WaitId::software(2);

const PARENT: usize = 0;
const CHILD: usize = 1;
const SIBLING: usize = 2;
/// The fork stock's space-retired drain.
const STOCK: usize = 3;
const LENDER2: usize = 4;
const CHILD2: usize = 5;
const SIGNALER: usize = 6;
/// The sender of the fatal signal to a nested lender.
const KILLER: usize = 7;

/// Which loan: the first (the parent's) or the second (`Lend2`).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Loan {
    First,
    Second,
}

impl Loan {
    const fn index(self) -> usize {
        match self {
            Self::First => 0,
            Self::Second => 1,
        }
    }
    const fn other(self) -> Self {
        match self {
            Self::First => Self::Second,
            Self::Second => Self::First,
        }
    }
    const fn borrower(self) -> usize {
        match self {
            Self::First => CHILD,
            Self::Second => CHILD2,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Child {
    /// Not lent yet (the second loan only).
    Absent,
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
    fn left(self) -> bool {
        matches!(self, Self::Execd | Self::Exited)
    }
}

/// The borrower's slot, as the space census sees it.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Slot {
    Installed,
    /// Parked once: no slot has the lent space installed for it.
    Parked,
    /// Reinstalled after its one park.
    Back,
    /// Left the lent space after the borrower departed.
    Vacated,
}

impl Slot {
    fn installed(self) -> bool {
        matches!(self, Self::Installed | Self::Back)
    }
}

/// The child's lifecycle record, from its lifecycle-only loan.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Record {
    Lent,
    /// Moved to the successor MM's custody at the exec commit.
    Successor,
    /// Returned cleared to the reusable stock.
    Returned,
}

/// The first child's exec successor: its own MM, keyed on nothing here.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Successor {
    None,
    Running,
    Gone,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Borrower {
    child: Child,
    slot: Slot,
    record: Record,
    returns: u8,
}

impl Borrower {
    const ABSENT: Self = Self {
        child: Child::Absent,
        slot: Slot::Vacated,
        record: Record::Lent,
        returns: 0,
    };
    const LENT: Self = Self {
        child: Child::OnLoan,
        slot: Slot::Installed,
        record: Record::Lent,
        returns: 0,
    };
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Lender {
    /// Not lending (the second lender before `Lend2`).
    Idle,
    /// Suspended in its clone, parked on the process channel.
    Suspended,
    /// The clone returned: it runs on its MM.
    Running,
    /// Its group is terminal; its suspended continuation is still owed a
    /// cancel.
    Cancelling,
    /// Retired with its group.
    Gone,
}

/// Who lent the second loan: a sibling thread of the owner, or the first
/// borrower (a nested vfork). Either way the MM is the owner's.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum SecondLender {
    Sibling,
    FirstBorrower,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Owner {
    Present,
    /// Its process went terminal: a lent MM is `Orphaned`.
    Departed,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct World {
    owner: Owner,
    lenders: [Lender; 2],
    borrowers: [Borrower; 2],
    second: SecondLender,
    successor: Successor,
    /// `retire_mm` runs on the MM (the ordinary path).
    retired: u8,
    /// The MM sits in the stock's quarantine for the space-retired drain.
    quarantined: bool,
    /// The drain cleared its tables.
    torn_down: bool,
    /// The lender's stock row still serves the MM.
    row: bool,
    /// `SettleKeyedOnSuccessor`'s parked settlement.
    successor_owes: bool,
    /// `SettleBeforePermit` already inherited at staging.
    inherited_early: bool,
    lender_exec_committed: bool,
    /// A non-fatal signal to the first lender: sent, and still pending.
    signalled: bool,
    signal_pending: bool,
    loan_revision: u64,
    space_revision: u64,
}

impl World {
    fn loan_open(&self, loan: Loan) -> bool {
        self.borrowers[loan.index()].child.on_lent_mm()
    }
    fn any_loan_open(&self) -> bool {
        self.loan_open(Loan::First) || self.loan_open(Loan::Second)
    }
    fn nested(&self) -> bool {
        self.second == SecondLender::FirstBorrower && self.borrowers[1].child != Child::Absent
    }
    /// The first borrower is suspended in its own nested vfork: it runs no
    /// code until that loan ends or it is killed.
    fn first_suspended(&self) -> bool {
        self.nested() && matches!(self.lenders[1], Lender::Suspended | Lender::Cancelling)
    }
    /// Whether `loan` holds the owner's MM, as the loan table counts it.
    /// Every live loan does; `NestedLoanUncounted` counts only the loans
    /// naming the owner as their lender.
    fn holds_owner_mm(&self, loan: Loan) -> bool {
        self.loan_open(loan)
            && !(loan == Loan::Second && self.nested() && mutant::is(Mutant::NestedLoanUncounted))
    }
    fn any_installed(&self) -> bool {
        self.borrowers.iter().any(|b| b.slot.installed())
    }
    fn any(&self, child: Child) -> bool {
        self.borrowers.iter().any(|b| b.child == child)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Op {
    Wait(Loan),
    Lend2,
    LendNested,
    KillNestedLender,
    StageExec(Loan),
    ExecFails,
    ExecCommit(Loan),
    Exit(Loan),
    Park,
    Resume,
    Vacate(Loan),
    SpaceRetiredDrain,
    FaultOnLentMm(Loan),
    GroupExit,
    LenderExec,
    Signal,
    SuccessorExit,
    SuccessorExec,
}

#[derive(Debug)]
pub(super) enum Violation {
    LenderRanOnLoan,
    RetiredUnderBorrower,
    RetiredUnderStagedExec,
    RetiredTwice,
    RetirementLost,
    LentQuarantined,
    RevisionOverflow,
    RecordReturnedUnderChild,
    RecordReturnedTwice,
    RecordLeaked,
    TornDownUnderBorrower,
    NotServiceable,
}

pub(super) struct VforkLoan;

impl VforkLoan {
    fn publish(revision: &mut u64, wait: WaitId, ledger: &mut WaitLedger) -> Result<(), Violation> {
        let next = revision.checked_add(1).ok_or(Violation::RevisionOverflow)?;
        *revision = next;
        ledger.advance_to(wait, next);
        ledger.wake(wait);
        Ok(())
    }

    /// The ordinary retire path: `retire_mm` quarantines the MM for the
    /// space-retired drain.
    fn retire(s: &mut World) {
        s.retired += 1;
        s.quarantined = true;
        s.row = false;
    }

    /// Loan `loan` ended (its child exited or committed an exec). The last
    /// holder of an orphaned MM inherits it and retires it; a borrower that
    /// is not the last holder only returns its loan.
    fn loan_ended(
        s: &mut World,
        loan: Loan,
        exec: bool,
        ledger: &mut WaitLedger,
        wake: bool,
    ) -> Result<(), Violation> {
        if wake {
            Self::publish(&mut s.loan_revision, LOAN, ledger)?;
        }
        if s.owner == Owner::Present || s.inherited_early {
            return Ok(());
        }
        let last = !s.holds_owner_mm(loan.other());
        if !last && !mutant::is(Mutant::FirstLoanEndRetires) {
            return Ok(());
        }
        if mutant::is(Mutant::OwedRetireDropped) {
            return Ok(());
        }
        if exec && mutant::is(Mutant::SettleKeyedOnSuccessor) {
            s.successor_owes = true;
            return Ok(());
        }
        Self::retire(s);
        Ok(())
    }

    fn leave_space(s: &mut World, ledger: &mut WaitLedger) -> Result<(), Violation> {
        if mutant::is(Mutant::SettleOnlyOnReturnCrossing) {
            return Ok(());
        }
        Self::publish(&mut s.space_revision, SPACE, ledger)
    }

    fn successor_gone(s: &mut World) {
        s.successor = Successor::Gone;
        if s.successor_owes {
            s.successor_owes = false;
            Self::retire(s);
        }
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
            owner: Owner::Present,
            lenders: [Lender::Suspended, Lender::Idle],
            borrowers: [Borrower::LENT, Borrower::ABSENT],
            second: SecondLender::Sibling,
            successor: Successor::None,
            retired: 0,
            quarantined: false,
            torn_down: false,
            row: true,
            successor_owes: false,
            inherited_early: false,
            lender_exec_committed: false,
            signalled: false,
            signal_pending: false,
            loan_revision: 0,
            space_revision: 0,
        }
    }

    fn enabled(&self, s: &World, out: &mut Vec<Op>) {
        for loan in [Loan::First, Loan::Second] {
            if matches!(
                s.lenders[loan.index()],
                Lender::Suspended | Lender::Cancelling
            ) {
                out.push(Op::Wait(loan));
            }
        }
        if s.borrowers[1].child == Child::Absent {
            if s.owner == Owner::Present {
                out.push(Op::Lend2);
            }
            let first = s.borrowers[0];
            if matches!(first.child, Child::OnLoan | Child::Failed) && first.slot.installed() {
                out.push(Op::LendNested);
            }
        }
        if s.nested() && s.lenders[1] == Lender::Suspended {
            out.push(Op::KillNestedLender);
        }
        for loan in [Loan::First, Loan::Second] {
            let b = s.borrowers[loan.index()];
            let runs = !(loan == Loan::First && s.first_suspended());
            if runs && b.child.on_lent_mm() && b.slot.installed() {
                out.push(Op::FaultOnLentMm(loan));
                match b.child {
                    Child::OnLoan | Child::Failed => {
                        out.push(Op::StageExec(loan));
                        out.push(Op::Exit(loan));
                    }
                    Child::Staged => {
                        out.push(Op::ExecCommit(loan));
                        // One failure at most, and only for the first child.
                        if loan == Loan::First {
                            out.push(Op::ExecFails);
                        }
                    }
                    _ => {}
                }
            }
            if b.child.left() && b.slot.installed() {
                out.push(Op::Vacate(loan));
            }
        }
        let first = s.borrowers[0];
        if first.child.on_lent_mm() {
            match first.slot {
                Slot::Installed => out.push(Op::Park),
                Slot::Parked => out.push(Op::Resume),
                _ => {}
            }
        }
        if s.quarantined && !s.torn_down {
            out.push(Op::SpaceRetiredDrain);
        }
        // The window this protocol owns: the lender's group ends while it
        // lends. A group exit with no live loan is an ordinary exit.
        if s.owner == Owner::Present && s.any_loan_open() {
            out.push(Op::GroupExit);
            if !s.lender_exec_committed && !s.torn_down {
                out.push(Op::LenderExec);
            }
        }
        if s.lenders[0] == Lender::Suspended && !s.signalled {
            out.push(Op::Signal);
        }
        if s.successor == Successor::Running {
            out.push(Op::SuccessorExit);
            out.push(Op::SuccessorExec);
        }
    }

    fn actor(&self, op: Op) -> usize {
        match op {
            Op::Wait(Loan::First) => PARENT,
            Op::Wait(Loan::Second) | Op::Lend2 => LENDER2,
            Op::LendNested => CHILD,
            Op::KillNestedLender => KILLER,
            Op::StageExec(loan)
            | Op::ExecCommit(loan)
            | Op::Exit(loan)
            | Op::Vacate(loan)
            | Op::FaultOnLentMm(loan) => loan.borrower(),
            Op::ExecFails | Op::Park | Op::Resume | Op::SuccessorExit | Op::SuccessorExec => CHILD,
            Op::GroupExit | Op::LenderExec => SIBLING,
            Op::SpaceRetiredDrain => STOCK,
            Op::Signal => SIGNALER,
        }
    }

    fn kind(&self, op: Op) -> OpKind {
        let vacate = if mutant::is(Mutant::SettleOnlyOnReturnCrossing) {
            Effects::NONE
        } else {
            Effects::publish(SPACE)
        };
        match op {
            Op::StageExec(_) if mutant::is(Mutant::ReleaseAtStaging) => {
                OpKind::Finish(Effects::publish(LOAN))
            }
            Op::Wait(_)
            | Op::Lend2
            | Op::LendNested
            | Op::StageExec(_)
            | Op::ExecFails
            | Op::Resume
            | Op::SpaceRetiredDrain
            | Op::FaultOnLentMm(_) => OpKind::Begin,
            // The terminal group cancels the suspended continuations; the
            // signal's sender publishes the lender's channel.
            Op::GroupExit | Op::ExecCommit(_) | Op::LenderExec | Op::Signal => {
                OpKind::Finish(Effects::publish(LOAN))
            }
            Op::Exit(_) | Op::KillNestedLender if mutant::is(Mutant::ExitSkipsWake) => {
                OpKind::Finish(Effects::NONE)
            }
            Op::Exit(_) | Op::KillNestedLender => OpKind::Finish(Effects::publish(LOAN)),
            Op::Park | Op::Vacate(_) => OpKind::Finish(vacate),
            Op::SuccessorExit | Op::SuccessorExec => OpKind::Finish(Effects::NONE),
        }
    }

    fn step(&self, s: &mut World, op: Op, ledger: &mut WaitLedger) -> Result<Class, Violation> {
        Ok(match op {
            Op::Wait(loan) => {
                let observed = ledger.epoch(LOAN);
                let l = loan.index();
                if s.lenders[l] == Lender::Cancelling {
                    // Retired by its terminal group: it never runs again.
                    s.lenders[l] = Lender::Gone;
                    Class::Done
                } else if s.loan_open(loan)
                    && !(loan == Loan::First
                        && s.signal_pending
                        && mutant::is(Mutant::InterruptReleasesLender))
                {
                    // A pending non-fatal signal stays pending.
                    Class::NotNow(LOAN.at(observed))
                } else {
                    s.lenders[l] = Lender::Running;
                    if loan == Loan::First {
                        // Taken at the released lender's user return.
                        s.signal_pending = false;
                    }
                    Class::Done
                }
            }
            Op::Lend2 => {
                s.borrowers[1] = Borrower::LENT;
                s.lenders[1] = Lender::Suspended;
                s.second = SecondLender::Sibling;
                Class::Done
            }
            Op::LendNested => {
                s.borrowers[1] = Borrower::LENT;
                s.lenders[1] = Lender::Suspended;
                s.second = SecondLender::FirstBorrower;
                Class::Done
            }
            Op::KillNestedLender => {
                // Its suspended continuation is owed a cancel; it dies at its
                // signal checkpoint, an exit before exec.
                s.lenders[1] = Lender::Cancelling;
                let b = &mut s.borrowers[0];
                b.child = Child::Exited;
                if !mutant::is(Mutant::ExitLeaksRecord) {
                    b.record = Record::Returned;
                    b.returns += 1;
                }
                Self::loan_ended(
                    s,
                    Loan::First,
                    false,
                    ledger,
                    !mutant::is(Mutant::ExitSkipsWake),
                )?;
                Class::Done
            }
            Op::StageExec(loan) => {
                s.borrowers[loan.index()].child = Child::Staged;
                if mutant::is(Mutant::ReleaseAtStaging) {
                    Self::publish(&mut s.loan_revision, LOAN, ledger)?;
                    s.lenders[loan.index()] = match s.lenders[loan.index()] {
                        Lender::Suspended => Lender::Running,
                        other => other,
                    };
                }
                if mutant::is(Mutant::SettleBeforePermit)
                    && s.owner == Owner::Departed
                    && !s.loan_open(loan.other())
                    && !s.inherited_early
                {
                    s.inherited_early = true;
                    Self::retire(s);
                }
                Class::Done
            }
            Op::ExecFails => {
                s.borrowers[0].child = Child::Failed;
                Class::Done
            }
            Op::ExecCommit(loan) => {
                let b = &mut s.borrowers[loan.index()];
                b.child = Child::Execd;
                if mutant::is(Mutant::ReturnRecordAtExecCommit) {
                    b.record = Record::Returned;
                    b.returns += 1;
                } else {
                    b.record = Record::Successor;
                }
                if loan == Loan::First {
                    s.successor = Successor::Running;
                }
                Self::loan_ended(s, loan, true, ledger, true)?;
                Class::Done
            }
            Op::Exit(loan) => {
                let b = &mut s.borrowers[loan.index()];
                b.child = Child::Exited;
                if !mutant::is(Mutant::ExitLeaksRecord) {
                    b.record = Record::Returned;
                    b.returns += 1;
                }
                Self::loan_ended(s, loan, false, ledger, !mutant::is(Mutant::ExitSkipsWake))?;
                Class::Done
            }
            Op::Park => {
                s.borrowers[0].slot = Slot::Parked;
                Self::leave_space(s, ledger)?;
                Class::Done
            }
            Op::Resume => {
                s.borrowers[0].slot = Slot::Back;
                Class::Done
            }
            Op::Vacate(loan) => {
                s.borrowers[loan.index()].slot = Slot::Vacated;
                Self::leave_space(s, ledger)?;
                Class::Done
            }
            Op::SpaceRetiredDrain => {
                let observed = ledger.epoch(SPACE);
                if s.any_installed() {
                    Class::NotNow(SPACE.at(observed))
                } else if s.any_loan_open() && !mutant::is(Mutant::ReclaimIgnoresLoan) {
                    // Fatal in production: a lent MM reached quarantine.
                    return Err(Violation::LentQuarantined);
                } else {
                    s.torn_down = true;
                    Class::Done
                }
            }
            Op::FaultOnLentMm(_) => {
                if !s.row {
                    return Err(Violation::NotServiceable);
                }
                Class::Done
            }
            Op::GroupExit => {
                s.owner = Owner::Departed;
                // A nested lender is the first borrower, outside the owner's
                // group: the group exit leaves it alone.
                let nested = s.nested();
                for (i, lender) in s.lenders.iter_mut().enumerate() {
                    if i == 1 && nested {
                        continue;
                    }
                    *lender = match *lender {
                        Lender::Suspended => Lender::Cancelling,
                        Lender::Idle | Lender::Running => Lender::Gone,
                        other => other,
                    };
                }
                Self::publish(&mut s.loan_revision, LOAN, ledger)?;
                let held = s.holds_owner_mm(Loan::First) || s.holds_owner_mm(Loan::Second);
                if !held || mutant::is(Mutant::RetireAtLenderExit) {
                    Self::retire(s);
                } else if mutant::is(Mutant::ReclaimIgnoresLoan) {
                    s.quarantined = true;
                } else if mutant::is(Mutant::OrphanRowRemoved) {
                    s.row = false;
                }
                // Otherwise the MM is orphaned: its row stays serviceable.
                Class::Done
            }
            Op::LenderExec => {
                if mutant::is(Mutant::ExecReplacesLender) {
                    s.torn_down = true;
                } else {
                    // The owner only leaves: the MM is orphaned for its
                    // holders, exactly as a group exit leaves it.
                    s.owner = Owner::Departed;
                    s.lender_exec_committed = true;
                    for lender in &mut s.lenders {
                        *lender = match *lender {
                            Lender::Suspended => Lender::Cancelling,
                            Lender::Idle | Lender::Running => Lender::Gone,
                            other => other,
                        };
                    }
                    Self::publish(&mut s.loan_revision, LOAN, ledger)?;
                }
                Class::Done
            }
            Op::Signal => {
                s.signalled = true;
                s.signal_pending = true;
                Self::publish(&mut s.loan_revision, LOAN, ledger)?;
                Class::Done
            }
            Op::SuccessorExit | Op::SuccessorExec => {
                Self::successor_gone(s);
                Class::Done
            }
        })
    }

    fn check(&self, s: &World) -> Result<(), Violation> {
        for loan in [Loan::First, Loan::Second] {
            if s.lenders[loan.index()] == Lender::Running && s.loan_open(loan) {
                return Err(Violation::LenderRanOnLoan);
            }
        }
        if s.retired > 0 && s.any(Child::Staged) {
            return Err(Violation::RetiredUnderStagedExec);
        }
        if s.retired > 0 && s.any_loan_open() {
            return Err(Violation::RetiredUnderBorrower);
        }
        if s.retired > 1 {
            return Err(Violation::RetiredTwice);
        }
        if s.owner == Owner::Departed && !s.any_loan_open() && s.retired == 0 {
            return Err(Violation::RetirementLost);
        }
        for b in &s.borrowers {
            if b.record == Record::Returned && b.child != Child::Exited {
                return Err(Violation::RecordReturnedUnderChild);
            }
            if b.returns > 1 {
                return Err(Violation::RecordReturnedTwice);
            }
            if b.child == Child::Exited && b.record == Record::Lent {
                return Err(Violation::RecordLeaked);
            }
        }
        if s.torn_down && s.any_loan_open() {
            return Err(Violation::TornDownUnderBorrower);
        }
        Ok(())
    }

    fn invariant(&self, violation: &Violation) -> &'static str {
        match violation {
            Violation::LenderRanOnLoan => "lender-suspended",
            Violation::RetiredUnderBorrower => "no-retire-under-borrower",
            Violation::RetiredUnderStagedExec => "exec-owner",
            Violation::RetiredTwice => "retired-once",
            Violation::RetirementLost => "retired-at-last-release",
            Violation::LentQuarantined => "lent-never-quarantined",
            Violation::RevisionOverflow => "revision-overflow",
            Violation::RecordReturnedUnderChild => "record-held-while-child-lives",
            Violation::RecordReturnedTwice => "record-returned-once",
            Violation::RecordLeaked => "record-returned-at-exit",
            Violation::TornDownUnderBorrower => "no-teardown-under-borrower",
            Violation::NotServiceable => "serviceable-while-borrowed",
        }
    }

    fn reads(&self, _: &World, _: Op, _: ObjectId) -> bool {
        false
    }

    fn reached(&self, s: &World, ledger: &WaitLedger, coverage: &mut Coverage) {
        let first = s.borrowers[0].child;
        if s.lenders[0] == Lender::Running && first == Child::Execd {
            coverage.note("released by the exec commit");
        }
        if s.lenders[0] == Lender::Running && first == Child::Exited {
            coverage.note("released by the exit");
        }
        if s.owner == Owner::Departed && s.retired == 1 {
            if s.borrowers.iter().all(|b| b.child != Child::Exited) {
                coverage.note("orphaned MM inherited by its last borrower's exec commit");
            }
            if s.borrowers.iter().all(|b| b.child != Child::Execd) {
                coverage.note("orphaned MM inherited by its last borrower's exit");
            }
        }
        if s.owner == Owner::Departed && s.loan_open(Loan::First) && s.loan_open(Loan::Second) {
            coverage.note("two loans on an orphaned MM");
        }
        if s.owner == Owner::Departed
            && s.retired == 0
            && s.borrowers.iter().any(|b| b.child.left())
            && s.any_loan_open()
        {
            coverage.note("first of two loans ended without retiring");
        }
        if s.owner == Owner::Departed && s.row && s.any_loan_open() {
            coverage.note("orphaned MM still serviceable");
        }
        if ledger.parked(STOCK).is_some() && s.quarantined && !s.torn_down {
            coverage.note("drain parked on an installed slot");
        }
        if s.torn_down && s.owner == Owner::Departed {
            coverage.note("torn down after the last holder vacated");
        }
        if s.lender_exec_committed && s.any_loan_open() {
            coverage.note("lender exec orphaned the predecessor under the loan");
        }
        if s.signal_pending && s.lenders[0] == Lender::Suspended && s.loan_open(Loan::First) {
            coverage.note("signal held pending across the suspension");
        }
        if s.signalled && !s.signal_pending && s.lenders[0] == Lender::Running {
            coverage.note("signal taken at the release");
        }
        if s.nested() && s.borrowers[0].child == Child::Exited && s.loan_open(Loan::Second) {
            coverage.note("nested loan outlives its killed lender");
        }
        if s.nested()
            && s.owner == Owner::Departed
            && s.retired == 1
            && s.borrowers[0].child == Child::Exited
        {
            coverage.note("orphaned MM inherited by a nested borrower");
        }
        if s.successor == Successor::Gone && s.retired == 0 && s.any_loan_open() {
            coverage.note("successor gone while the MM stays lent");
        }
    }
}

/// Past the longest trace (signal and re-park, second or nested lend, a stage that
/// fails, park and resume, lender exec commit, group exit, both cancels,
/// both children's ends, the successor's end, both vacates, the drain's
/// park and teardown).
const DEPTH: usize = 40;

/// The correct protocol's distinct states, closed. A pin: a change that
/// moves it must say why. First run: 27 states, 53 transitions, 4
/// quiescent. The stock's reclaim drain and a lender sibling's exec (#3804
/// review P0-2) took it to 84 states, 198 transitions, 8 quiescent. The
/// holders model (#3799 spec A: a second loan, the orphaned owner, the
/// successor, the slots' vacates and the space-retired drain, the faults
/// and a held signal) took it to 97452 states, 358679 transitions, 728
/// quiescent. The nested vfork apart from the sibling one (#3837 review
/// P0-1: `LendNested`, `KillNestedLender`, the group exit sparing a nested
/// lender) took it to 151180 states, 521069 transitions, 1560 quiescent.
/// A lender exec that quarantined its predecessor until the last borrower
/// left (#3860 review P0-2) took it to 167453 states, 609282 transitions,
/// 1270 quiescent. A lender exec that only orphans its predecessor, as a
/// group exit does (#3860 review round 3), takes it to 132183 states,
/// 453263 transitions, 1270 quiescent.
const STATES: usize = 132_183;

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
        "orphaned MM inherited by its last borrower's exec commit",
        "orphaned MM inherited by its last borrower's exit",
        "two loans on an orphaned MM",
        "first of two loans ended without retiring",
        "orphaned MM still serviceable",
        "drain parked on an installed slot",
        "torn down after the last holder vacated",
        "lender exec orphaned the predecessor under the loan",
        "signal held pending across the suspension",
        "signal taken at the release",
        "successor gone while the MM stays lent",
        "nested loan outlives its killed lender",
        "orphaned MM inherited by a nested borrower",
    ] {
        assert!(report.coverage.has(shape), "missing coverage: {shape}");
    }
    assert_eq!(report.states, STATES, "the known answer moved");
}

#[test]
fn each_vfork_loan_mutant_dies_on_its_invariant() {
    let protocol = |name| InvariantId::Protocol(name);
    let cases = [
        (Mutant::ReleaseAtStaging, protocol("lender-suspended")),
        (
            Mutant::RetireAtLenderExit,
            protocol("no-retire-under-borrower"),
        ),
        (
            Mutant::OwedRetireDropped,
            protocol("retired-at-last-release"),
        ),
        (Mutant::ExitSkipsWake, InvariantId::I1),
        (
            Mutant::ReturnRecordAtExecCommit,
            protocol("record-held-while-child-lives"),
        ),
        (Mutant::ExitLeaksRecord, protocol("record-returned-at-exit")),
        (
            Mutant::ReclaimIgnoresLoan,
            protocol("no-teardown-under-borrower"),
        ),
        (
            Mutant::ExecReplacesLender,
            protocol("no-teardown-under-borrower"),
        ),
        (
            Mutant::SettleKeyedOnSuccessor,
            protocol("retired-at-last-release"),
        ),
        (Mutant::SettleOnlyOnReturnCrossing, InvariantId::I1),
        (Mutant::SettleBeforePermit, protocol("exec-owner")),
        (
            Mutant::OrphanRowRemoved,
            protocol("serviceable-while-borrowed"),
        ),
        (
            Mutant::FirstLoanEndRetires,
            protocol("no-retire-under-borrower"),
        ),
        (
            Mutant::InterruptReleasesLender,
            protocol("lender-suspended"),
        ),
        (
            Mutant::NestedLoanUncounted,
            protocol("no-retire-under-borrower"),
        ),
    ]
    .map(|(which, invariant)| (which, which.name(), invariant));
    assert_eq!(cases.len(), Mutant::ALL.len());
    let found = mutants_killed(&cases, |which| {
        mutant::with(which, || explore(&VforkLoan, Bound::depth(DEPTH)))
    })
    .unwrap_or_else(|why| panic!("{why}"));
    for counterexample in &found {
        std::println!("{counterexample:?}");
    }
}
