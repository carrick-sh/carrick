//! The fork-stock crossing's custody protocol (#3675 slice 2a).
//!
//! The ring's process venue asks its carrier for a fork's custody through
//! one crossing (`GRANT_OP_FORK_STOCK`). `carrick-hal`'s
//! `fork_stock::crossing::serve_fork_stock_crossing` is the one service
//! every carrier runs; carriers implement only their memory mechanics
//! (`ForkStockCrossing`). The ops, with the production call each stands
//! for:
//!
//! - **`Loan`** (the parent's `Loan` record, `ForkStockCrossing::loan`):
//!   the stock lends the fork's tables, lifecycle record and control
//!   window.
//! - **`Reserve`** (`ForkStockCrossing::reserve`): the child's custody rows
//!   are retained on the loan.
//! - **`Commit` / `Abort`** (`ForkStockCrossing::settle`): the loan
//!   settles; the parent no longer names it.
//! - **`Publish`** (`ForkStockCrossing::publish_settled`, run by the
//!   service after a settled `Commit` or `Abort`): the `PendingEdit`
//!   release on the parent MM.
//! - **`Refused`** (a settlement the stock refuses, `Stale` or
//!   `Invalid`): the loan still names the parent, and nothing is
//!   published.
//! - **`Doorbell`** (a settlement doorbell refused `ForkLoanPending`):
//!   enrol on `PendingEdit` at the epoch observed, then probe the loan
//!   once. A settled loan lets it run; a live one is "not now".
//! - **`Stranger`** (a routed record with no authenticated execution: a
//!   stale CPU, a foreign root): `ForkStockCrossing::unauthenticated`,
//!   with no custody step.
//! - **`Unrouted`** (a tag neither record family names):
//!   `ForkStockCrossing::unrouted`, with no custody step.
//! - **`VforkLend` / `VforkReturn`** (a borrowing vfork child's
//!   lifecycle-only loan, #3799): a lifecycle record, never a fork loan.
//!
//! The invariants: no custody step runs without an authenticated execution
//! (`custody-needs-authority`) or for an unrouted tag
//! (`unrouted-touches-nothing`); a reserve needs a live loan
//! (`reserve-after-loan`); a release is published only for a settled loan
//! (`release-names-settled-loan`); a vfork lend takes no fork loan
//! (`vfork-takes-no-fork-loan`); and every settlement wakes the doorbell
//! enrolled on it (I1).
//!
//! Known bad constructions, one seeded mutant per custody transition:
//!
//! - `LoanUnauthenticated` (`Loan`): the stranger's record is served as a
//!   loan: `custody-needs-authority`.
//! - `ReserveWithoutLoan` (`Reserve`): `reserve-after-loan`.
//! - `CommitSkipsRelease` (`Commit`): the doorbell is never woken: I1.
//! - `AbortSkipsRelease` (`Abort`): I1.
//! - `PublishBeforeSettle` (`Publish`): the release goes out before the
//!   custody step, while the loan still names the parent:
//!   `release-names-settled-loan`.
//! - `PublishRefusedSettle` (`Refused`): a refused settlement publishes:
//!   `release-names-settled-loan`.
//! - `VforkTakesForkLoan` (`VforkLend`): the lifecycle-only tag routes to
//!   the fork loan: `vfork-takes-no-fork-loan`.
//! - `UnroutedServed` (`Unrouted`): an unknown tag takes a custody step:
//!   `unrouted-touches-nothing`.

use std::vec::Vec;

use crate::explore::{Bound, Coverage, Protocol, explore, mutants_killed};
use crate::ledger::WaitLedger;
use crate::mutant;
use crate::{Class, Effects, InvariantId, ObjectId, OpKind, WaitId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mutant {
    LoanUnauthenticated,
    ReserveWithoutLoan,
    CommitSkipsRelease,
    AbortSkipsRelease,
    PublishBeforeSettle,
    PublishRefusedSettle,
    VforkTakesForkLoan,
    UnroutedServed,
}
crate::mutants!(Mutant {
    LoanUnauthenticated,
    ReserveWithoutLoan,
    CommitSkipsRelease,
    AbortSkipsRelease,
    PublishBeforeSettle,
    PublishRefusedSettle,
    VforkTakesForkLoan,
    UnroutedServed,
});
use crate::Mutant as _;

/// The parent MM's `PendingEdit` release.
const PENDING: WaitId = WaitId::software(1);
const PARENT: usize = 0;
const DOORBELL: usize = 1;
const STRANGER: usize = 2;
const BORROWER: usize = 3;

/// The parent's fork loan, as the stock holds it.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Loan {
    Free,
    Lent,
    Reserved,
    /// Settled by its custody step; the release is owed.
    Settled,
    /// Settled and its release published.
    Released,
}

impl Loan {
    fn names_parent(self) -> bool {
        matches!(self, Self::Lent | Self::Reserved)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Doorbell {
    /// Not yet run: it rings once the loan is lent, and while it is "not
    /// now" the explorer holds it parked on the release.
    Idle,
    /// Saw a settled loan: its settlement reruns.
    Ran,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Borrower {
    Idle,
    Lent,
    Returned,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct World {
    loan: Loan,
    doorbell: Doorbell,
    borrower: Borrower,
    /// Whether the parent's settlement was refused once already.
    refused: bool,
    /// Whether the stranger's and the unrouted record have been served.
    stranger_done: bool,
    unrouted_done: bool,
    /// Custody steps run without authority or route.
    unauthorised_custody: bool,
    unrouted_custody: bool,
    /// Fork loans taken by a vfork lend.
    vfork_fork_loans: u8,
    /// A reserve ran with no live loan.
    reserve_without_loan: bool,
    /// A release published while the loan still named the parent.
    early_release: bool,
    revision: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Op {
    Loan,
    Reserve,
    Commit,
    Abort,
    Refused,
    Publish,
    Doorbell,
    Stranger,
    Unrouted,
    VforkLend,
    VforkReturn,
}

#[derive(Debug)]
pub(super) enum Violation {
    CustodyWithoutAuthority,
    UnroutedCustody,
    ReserveWithoutLoan,
    ReleaseBeforeSettle,
    VforkForkLoan,
    RevisionOverflow,
}

pub(super) struct ForkStockCrossing;

impl ForkStockCrossing {
    fn publish(s: &mut World, ledger: &mut WaitLedger) -> Result<(), Violation> {
        let next = s
            .revision
            .checked_add(1)
            .ok_or(Violation::RevisionOverflow)?;
        s.revision = next;
        ledger.advance_to(PENDING, next);
        ledger.wake(PENDING);
        Ok(())
    }

    /// The custody step of a commit or an abort.
    fn settle(s: &mut World, ledger: &mut WaitLedger, skip: Mutant) -> Result<(), Violation> {
        let _ = ledger;
        // The service publishes the owed release next (`Publish`); the
        // mutant drops it with the settlement.
        s.loan = if mutant::is(skip) {
            Loan::Released
        } else {
            Loan::Settled
        };
        Ok(())
    }
}

impl Protocol for ForkStockCrossing {
    type State = World;
    type Op = Op;
    type Violation = Violation;
    const NAME: &'static str = "fork-stock-crossing";

    fn nonblocking(&self, _: Op) -> bool {
        false
    }

    fn init(&self) -> World {
        World {
            loan: Loan::Free,
            doorbell: Doorbell::Idle,
            borrower: Borrower::Idle,
            refused: false,
            stranger_done: false,
            unrouted_done: false,
            unauthorised_custody: false,
            unrouted_custody: false,
            vfork_fork_loans: 0,
            reserve_without_loan: false,
            early_release: false,
            revision: 0,
        }
    }

    fn enabled(&self, s: &World, out: &mut Vec<Op>) {
        match s.loan {
            Loan::Free => {
                out.push(Op::Loan);
                if mutant::is(Mutant::ReserveWithoutLoan) {
                    out.push(Op::Reserve);
                }
            }
            Loan::Lent | Loan::Reserved => {
                if s.loan == Loan::Lent {
                    out.push(Op::Reserve);
                } else {
                    out.push(Op::Commit);
                }
                out.push(Op::Abort);
                if !s.refused {
                    out.push(Op::Refused);
                }
                if mutant::is(Mutant::PublishBeforeSettle) && !s.early_release {
                    out.push(Op::Publish);
                }
            }
            Loan::Settled => out.push(Op::Publish),
            Loan::Released => {}
        }
        if s.doorbell == Doorbell::Idle && s.loan != Loan::Free {
            out.push(Op::Doorbell);
        }
        // The foreign records arrive while the parent's loan is live, the
        // window in which a served one would touch its custody. One actor,
        // in a fixed order, keeps the interleavings to that window.
        if s.loan == Loan::Lent {
            if !s.stranger_done {
                out.push(Op::Stranger);
            } else if !s.unrouted_done {
                out.push(Op::Unrouted);
            }
        }
        // A borrowing vfork child's loan opens and closes beside the fork's.
        match (s.borrower, s.loan) {
            (Borrower::Idle, Loan::Lent) => out.push(Op::VforkLend),
            (Borrower::Lent, Loan::Reserved | Loan::Settled | Loan::Released) => {
                out.push(Op::VforkReturn);
            }
            _ => {}
        }
    }

    fn actor(&self, op: Op) -> usize {
        match op {
            Op::Loan | Op::Reserve | Op::Commit | Op::Abort | Op::Refused | Op::Publish => PARENT,
            Op::Doorbell => DOORBELL,
            Op::Stranger | Op::Unrouted => STRANGER,
            Op::VforkLend | Op::VforkReturn => BORROWER,
        }
    }

    fn kind(&self, op: Op) -> OpKind {
        match op {
            Op::Doorbell => OpKind::Begin,
            Op::Publish => OpKind::Finish(Effects::publish(PENDING)),
            Op::Refused if mutant::is(Mutant::PublishRefusedSettle) => {
                OpKind::Finish(Effects::publish(PENDING))
            }
            _ => OpKind::Finish(Effects::NONE),
        }
    }

    fn step(&self, s: &mut World, op: Op, ledger: &mut WaitLedger) -> Result<Class, Violation> {
        Ok(match op {
            Op::Loan => {
                s.loan = Loan::Lent;
                Class::Done
            }
            Op::Reserve => {
                if s.loan != Loan::Lent {
                    s.reserve_without_loan = true;
                }
                s.loan = Loan::Reserved;
                Class::Done
            }
            Op::Commit => {
                Self::settle(s, ledger, Mutant::CommitSkipsRelease)?;
                Class::Done
            }
            Op::Abort => {
                Self::settle(s, ledger, Mutant::AbortSkipsRelease)?;
                Class::Done
            }
            Op::Refused => {
                s.refused = true;
                if mutant::is(Mutant::PublishRefusedSettle) {
                    s.early_release = true;
                    Self::publish(s, ledger)?;
                }
                Class::Done
            }
            Op::Publish => {
                if s.loan.names_parent() {
                    s.early_release = true;
                } else {
                    s.loan = Loan::Released;
                }
                Self::publish(s, ledger)?;
                Class::Done
            }
            Op::Doorbell => {
                let observed = ledger.epoch(PENDING);
                if s.loan == Loan::Released {
                    s.doorbell = Doorbell::Ran;
                    Class::Done
                } else {
                    Class::NotNow(PENDING.at(observed))
                }
            }
            Op::Stranger => {
                s.stranger_done = true;
                if mutant::is(Mutant::LoanUnauthenticated) {
                    s.unauthorised_custody = true;
                }
                Class::Done
            }
            Op::Unrouted => {
                s.unrouted_done = true;
                if mutant::is(Mutant::UnroutedServed) {
                    s.unrouted_custody = true;
                }
                Class::Done
            }
            Op::VforkLend => {
                s.borrower = Borrower::Lent;
                if mutant::is(Mutant::VforkTakesForkLoan) {
                    s.vfork_fork_loans += 1;
                }
                Class::Done
            }
            Op::VforkReturn => {
                s.borrower = Borrower::Returned;
                Class::Done
            }
        })
    }

    fn check(&self, s: &World) -> Result<(), Violation> {
        if s.unauthorised_custody {
            return Err(Violation::CustodyWithoutAuthority);
        }
        if s.unrouted_custody {
            return Err(Violation::UnroutedCustody);
        }
        if s.reserve_without_loan {
            return Err(Violation::ReserveWithoutLoan);
        }
        if s.early_release {
            return Err(Violation::ReleaseBeforeSettle);
        }
        if s.vfork_fork_loans > 0 {
            return Err(Violation::VforkForkLoan);
        }
        Ok(())
    }

    fn invariant(&self, violation: &Violation) -> &'static str {
        match violation {
            Violation::CustodyWithoutAuthority => "custody-needs-authority",
            Violation::UnroutedCustody => "unrouted-touches-nothing",
            Violation::ReserveWithoutLoan => "reserve-after-loan",
            Violation::ReleaseBeforeSettle => "release-names-settled-loan",
            Violation::VforkForkLoan => "vfork-takes-no-fork-loan",
            Violation::RevisionOverflow => "revision-overflow",
        }
    }

    fn reads(&self, _: &World, _: Op, _: ObjectId) -> bool {
        false
    }

    fn reached(&self, s: &World, _: &WaitLedger, coverage: &mut Coverage) {
        if s.doorbell == Doorbell::Ran {
            coverage.note("doorbell woken by the settled release");
        }
        if s.refused && s.loan == Loan::Released {
            coverage.note("settled after a refused settlement");
        }
        if s.borrower == Borrower::Returned && s.loan == Loan::Released {
            coverage.note("vfork lend and return beside a fork");
        }
        if s.stranger_done && s.unrouted_done && s.loan == Loan::Released {
            coverage.note("stranger and unrouted records refused");
        }
    }
}

/// Past the longest trace (loan, reserve, refused, doorbell, commit,
/// publish, doorbell, stranger, unrouted, lend, return).
const DEPTH: usize = 16;

/// The correct protocol's distinct states, closed. A pin: a change that
/// moves it must say why. First run: 151 states, 341 transitions, 12
/// quiescent.
const STATES: usize = 151;

#[test]
fn the_fork_stock_crossing_protocol_is_live_and_covers_every_route() {
    let report =
        explore(&ForkStockCrossing, Bound::depth(DEPTH)).expect("the correct protocol holds");
    std::println!(
        "fork-stock-crossing: {} states, {} transitions, {} quiescent; coverage {:?}",
        report.states,
        report.transitions,
        report.quiescent,
        report.coverage.shapes().collect::<Vec<_>>()
    );
    assert!(report.liveness_judged(), "{report:?}");
    for shape in [
        "doorbell woken by the settled release",
        "settled after a refused settlement",
        "vfork lend and return beside a fork",
        "stranger and unrouted records refused",
    ] {
        assert!(report.coverage.has(shape), "missing coverage: {shape}");
    }
    assert_eq!(report.states, STATES, "the known answer moved");
}

#[test]
fn each_fork_stock_crossing_mutant_dies_on_its_invariant() {
    let cases = [
        (
            Mutant::LoanUnauthenticated,
            Mutant::LoanUnauthenticated.name(),
            InvariantId::Protocol("custody-needs-authority"),
        ),
        (
            Mutant::ReserveWithoutLoan,
            Mutant::ReserveWithoutLoan.name(),
            InvariantId::Protocol("reserve-after-loan"),
        ),
        (
            Mutant::CommitSkipsRelease,
            Mutant::CommitSkipsRelease.name(),
            InvariantId::I1,
        ),
        (
            Mutant::AbortSkipsRelease,
            Mutant::AbortSkipsRelease.name(),
            InvariantId::I1,
        ),
        (
            Mutant::PublishBeforeSettle,
            Mutant::PublishBeforeSettle.name(),
            InvariantId::Protocol("release-names-settled-loan"),
        ),
        (
            Mutant::PublishRefusedSettle,
            Mutant::PublishRefusedSettle.name(),
            InvariantId::Protocol("release-names-settled-loan"),
        ),
        (
            Mutant::VforkTakesForkLoan,
            Mutant::VforkTakesForkLoan.name(),
            InvariantId::Protocol("vfork-takes-no-fork-loan"),
        ),
        (
            Mutant::UnroutedServed,
            Mutant::UnroutedServed.name(),
            InvariantId::Protocol("unrouted-touches-nothing"),
        ),
    ];
    assert_eq!(cases.len(), Mutant::ALL.len());
    let found = mutants_killed(&cases, |which| {
        mutant::with(which, || explore(&ForkStockCrossing, Bound::depth(DEPTH)))
    })
    .unwrap_or_else(|why| panic!("{why}"));
    for counterexample in &found {
        std::println!("{counterexample:?}");
    }
}
