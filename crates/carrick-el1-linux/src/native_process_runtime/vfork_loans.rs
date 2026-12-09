//! The ring `Graph`'s vfork loan table (#3799): the one decider of who holds
//! a lender's MM.
//!
//! A `CLONE_VM|CLONE_VFORK` clone opens a loan from its suspended lender
//! (the calling task's process) to the exact borrower (the clone). The loan
//! ends exactly once, at the borrower's exec commit or at its exit, and its
//! end is the release the suspended lender's continuation enrols on. Two
//! sibling threads that vfork hold two loans on one MM; a vfork from a
//! borrower nests a second loan.
//!
//! A loan names two tasks: the lender, the suspended process its end
//! wakes, and the MM owner, the process whose MM the borrower runs on. They
//! differ for a nested vfork: the borrowing child owns no MM of its own, so
//! its borrower holds the MM it borrowed, resolved through its own loan
//! when the nested loan opens (#3837 review P0-1). The MM owner's tenancy is
//! derived from the table: `Owned` while no loan holds its MM, `Lent` with
//! the live holder count otherwise, sibling and nested loans alike. Physical
//! custody (`carrick-hal`'s `ForkStock`) verifies this decision; it never
//! makes it. The table's fields are private to this module, so a loan is
//! opened, ended or restored only through the operations below.

use core::num::NonZeroU32;

use super::{SmallMap, TaskKey};

/// One live loan: the lender process the borrower's clone suspended, and
/// the process whose MM the borrower runs on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct VforkLoan {
    lender: TaskKey,
    mm_owner: TaskKey,
}

impl VforkLoan {
    /// The lender process whose suspended task waits on this loan's end.
    pub(super) fn lender(self) -> TaskKey {
        self.lender
    }

    /// The process whose MM this loan holds: the lender, or for a nested
    /// loan the MM owner of the lender's own loan. The table counts on
    /// the field; the borrow crossings (#3799 step 4) read it.
    #[cfg(test)]
    pub(super) fn mm_owner(self) -> TaskKey {
        self.mm_owner
    }
}

/// Why a loan ended: the two points clone(2) names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LoanEnd {
    /// The borrower's exec committed (past its point of no return).
    ExecCommit,
    /// The borrower exited, or was killed, before an exec committed.
    Return,
}

/// A lender MM's tenancy, as the table decides it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum MmTenancy {
    /// No live loan names the lender.
    Owned,
    /// `holders` live loans hold the MM (siblings or nested).
    Lent { holders: NonZeroU32 },
}

/// A loan the table refused to open: a broken invariant, never contention.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LoanRefusal {
    /// The borrower already holds a loan: a clone is published once.
    BorrowerHoldsLoan,
    /// The borrower is the lender, or the owner of the MM it would borrow.
    SelfLoan,
}

/// The verdict of a loan's end: the borrower whose loan ended, the lender
/// to release and the tenancy the MM owner's MM is left in. Its fields are
/// private: only `end` makes one, and only `restore` consumes it.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct LoanEndVerdict {
    borrower: TaskKey,
    loan: VforkLoan,
    end: LoanEnd,
    tenancy: MmTenancy,
}

impl LoanEndVerdict {
    pub(super) fn loan(&self) -> VforkLoan {
        self.loan
    }

    #[cfg(test)]
    pub(super) fn end(&self) -> LoanEnd {
        self.end
    }

    /// The MM owner's tenancy once this loan ended.
    #[cfg(test)]
    pub(super) fn tenancy(&self) -> MmTenancy {
        self.tenancy
    }
}

/// What an exiting process does with the MM it runs on (#3799 step 8),
/// decided by the table alone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ExitMm {
    /// It owns the MM and no loan holds it: the ordinary retirement.
    Retire,
    /// It owns the MM and live loans hold it: the MM is orphaned. Nothing
    /// is retired; its last holder inherits the teardown.
    Orphan,
    /// It borrows the MM and another holder remains (the owner, or another
    /// loan): it returns its record and retires nothing.
    Return,
    /// It borrows an orphaned MM as its last holder: it returns its record
    /// and then retires the MM through the ordinary path.
    Inherit,
}

/// Live vfork loans, keyed by the exact borrower.
#[derive(Default)]
pub(super) struct VforkLoans {
    by_borrower: SmallMap<TaskKey, VforkLoan>,
    /// MM owners that exited while loans held their MM.
    orphaned: SmallMap<TaskKey, ()>,
}

impl VforkLoans {
    pub(super) const fn new() -> Self {
        Self {
            by_borrower: SmallMap::new(),
            orphaned: SmallMap::new(),
        }
    }

    /// Decide what `task`'s exit does with the MM it runs on, and record
    /// the decision: an owner whose MM is still held is marked orphaned,
    /// and the last holder of an orphaned MM takes the mark with it. The
    /// caller's loan itself still ends through [`Self::end`]. Called once,
    /// by the exit that is past its point of no return.
    pub(super) fn exit_mm(&mut self, task: TaskKey) -> ExitMm {
        match self.loan_of(task) {
            None => match self.tenancy(task) {
                MmTenancy::Owned => ExitMm::Retire,
                MmTenancy::Lent { .. } => {
                    self.orphaned.insert(task, ());
                    ExitMm::Orphan
                }
            },
            Some(loan) => {
                let last = self.tenancy(loan.mm_owner)
                    == MmTenancy::Lent {
                        holders: NonZeroU32::MIN,
                    };
                if last && self.orphaned.remove(&loan.mm_owner).is_some() {
                    ExitMm::Inherit
                } else {
                    ExitMm::Return
                }
            }
        }
    }

    /// Whether `mm_owner` exited while loans held its MM.
    #[cfg(test)]
    pub(super) fn is_orphaned(&self, mm_owner: TaskKey) -> bool {
        self.orphaned.contains_key(&mm_owner)
    }

    /// Open `borrower`'s loan from `lender`. The MM it borrows is the one
    /// `lender` runs on: its own, or, when `lender` is itself a borrower (a
    /// nested vfork), the MM owner of `lender`'s loan.
    pub(super) fn lend(&mut self, lender: TaskKey, borrower: TaskKey) -> Result<(), LoanRefusal> {
        let mm_owner = self
            .by_borrower
            .get(&lender)
            .map_or(lender, |loan| loan.mm_owner);
        if lender == borrower || mm_owner == borrower {
            return Err(LoanRefusal::SelfLoan);
        }
        if self.by_borrower.contains_key(&borrower) {
            return Err(LoanRefusal::BorrowerHoldsLoan);
        }
        self.by_borrower
            .insert(borrower, VforkLoan { lender, mm_owner });
        Ok(())
    }

    /// The live loan `borrower` holds, if any.
    pub(super) fn loan_of(&self, borrower: TaskKey) -> Option<VforkLoan> {
        self.by_borrower.get(&borrower).copied()
    }

    /// Whether `borrower` holds a live loan of exactly `lender`'s MM.
    pub(super) fn lent_by(&self, borrower: TaskKey, lender: TaskKey) -> bool {
        self.loan_of(borrower)
            .is_some_and(|loan| loan.lender == lender)
    }

    /// `mm_owner`'s MM tenancy: every live loan holding its MM, whichever
    /// process lent it.
    pub(super) fn tenancy(&self, mm_owner: TaskKey) -> MmTenancy {
        let holders = self
            .by_borrower
            .0
            .iter()
            .filter(|(_, loan)| loan.mm_owner == mm_owner)
            .count();
        NonZeroU32::new(u32::try_from(holders).unwrap_or(u32::MAX))
            .map_or(MmTenancy::Owned, |holders| MmTenancy::Lent { holders })
    }

    /// End `borrower`'s loan. `None` when it holds none: a borrower's
    /// second release (an exit after its exec commit) is not a loan end.
    pub(super) fn end(&mut self, borrower: TaskKey, end: LoanEnd) -> Option<LoanEndVerdict> {
        let loan = self.by_borrower.remove(&borrower)?;
        let tenancy = self.tenancy(loan.mm_owner);
        // An orphaned MM whose last holder left by its exec commit has no
        // holder left to inherit it: the mark goes with the loan.
        if end == LoanEnd::ExecCommit && tenancy == MmTenancy::Owned {
            self.orphaned.remove(&loan.mm_owner);
        }
        Some(LoanEndVerdict {
            borrower,
            loan,
            end,
            tenancy,
        })
    }

    /// Reopen the loan `verdict` ended, whose end could not be published:
    /// its lender is still parked on it, so the borrower's next release must
    /// find it. A borrower that opened another loan meanwhile is refused,
    /// with the table unchanged.
    pub(super) fn restore(&mut self, verdict: LoanEndVerdict) -> Result<(), LoanRefusal> {
        if self.by_borrower.contains_key(&verdict.borrower) {
            return Err(LoanRefusal::BorrowerHoldsLoan);
        }
        self.by_borrower.insert(verdict.borrower, verdict.loan);
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.by_borrower.is_empty()
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.by_borrower.len()
    }

    /// The one borrower `lender` lent to, for a witness with exactly one.
    #[cfg(test)]
    pub(super) fn borrower_lent_by(&self, lender: TaskKey) -> Option<TaskKey> {
        let mut borrowers = self
            .by_borrower
            .iter()
            .filter(|(_, loan)| loan.lender == lender)
            .map(|(borrower, _)| *borrower);
        let first = borrowers.next();
        if borrowers.next().is_some() {
            None
        } else {
            first
        }
    }

    /// The single live loan, for a witness with exactly one.
    #[cfg(test)]
    pub(super) fn only(&self) -> Option<(TaskKey, VforkLoan)> {
        let mut loans = self.by_borrower.iter();
        let first = loans.next().map(|(borrower, loan)| (*borrower, *loan));
        if loans.next().is_some() { None } else { first }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrick_core::TaskSerial;

    fn key(pid: i32) -> TaskKey {
        TaskKey {
            id: carrick_personality_linux::identity::task_id_from_linux_pid(pid).unwrap(),
            serial: TaskSerial::from_raw_u64(pid as u64 + 0x100).unwrap(),
        }
    }

    fn lent(holders: u32) -> MmTenancy {
        MmTenancy::Lent {
            holders: NonZeroU32::new(holders).unwrap(),
        }
    }

    /// Two sibling threads' vforks hold two loans on one MM, and a vfork
    /// from a borrower nests a loan of that same MM: the borrowing child
    /// owns no MM, so the nested loan holds its MM owner's. Each loan ends
    /// once, waking its own lender, and the MM is `Owned` only after its
    /// last holder ends, whether the ends are exec commits, exits or the
    /// exit of a lender killed while suspended on its nested borrower.
    #[test]
    fn a_lender_mm_is_lent_until_its_last_loan_ends() {
        let (owner, first, second, nested) = (key(41), key(42), key(43), key(44));
        let mut loans = VforkLoans::new();
        assert_eq!(loans.tenancy(owner), MmTenancy::Owned);
        loans.lend(owner, first).unwrap();
        loans.lend(owner, second).unwrap();
        loans.lend(first, nested).unwrap();
        assert_eq!(loans.tenancy(owner), lent(3));
        assert_eq!(loans.tenancy(first), MmTenancy::Owned);
        assert!(loans.lent_by(nested, first) && !loans.lent_by(nested, owner));
        assert_eq!(loans.loan_of(nested).unwrap().mm_owner(), owner);

        // `first` is killed while suspended on `nested`: its loan ends as a
        // return and wakes `owner`, but `nested` still holds the MM.
        let verdict = loans.end(first, LoanEnd::Return).unwrap();
        assert_eq!(verdict.loan().lender(), owner);
        assert_eq!(verdict.end(), LoanEnd::Return);
        assert_eq!(verdict.tenancy(), lent(2));
        // A borrower's second release is not a loan end.
        assert_eq!(loans.end(first, LoanEnd::ExecCommit), None);
        let verdict = loans.end(second, LoanEnd::ExecCommit).unwrap();
        assert_eq!(verdict.tenancy(), lent(1));
        // A third-level vfork after its grandparent borrower died still
        // holds the owner's MM.
        let third = key(45);
        loans.lend(nested, third).unwrap();
        assert_eq!(loans.loan_of(third).unwrap().mm_owner(), owner);
        assert_eq!(loans.tenancy(owner), lent(2));
        assert_eq!(loans.tenancy(nested), MmTenancy::Owned);
        let verdict = loans.end(nested, LoanEnd::ExecCommit).unwrap();
        assert_eq!(verdict.loan().lender(), first);
        assert_eq!(verdict.tenancy(), lent(1));
        // Past its exec commit `nested` owns a fresh MM: a vfork from it
        // lends that MM, not the owner's.
        let fourth = key(46);
        loans.lend(nested, fourth).unwrap();
        assert_eq!(loans.loan_of(fourth).unwrap().mm_owner(), nested);
        assert_eq!(loans.tenancy(nested), lent(1));
        assert_eq!(loans.tenancy(owner), lent(1));
        let verdict = loans.end(third, LoanEnd::Return).unwrap();
        assert_eq!(verdict.loan().lender(), nested);
        assert_eq!(verdict.tenancy(), MmTenancy::Owned);
        assert_eq!(
            loans.end(fourth, LoanEnd::Return).unwrap().tenancy(),
            MmTenancy::Owned
        );
        assert!(loans.is_empty());
    }

    /// A borrower is lent to once, and a task never lends to itself: both
    /// refusals leave the table unchanged.
    #[test]
    fn a_second_or_self_loan_is_refused_unchanged() {
        let (lender, other, borrower) = (key(41), key(45), key(42));
        let mut loans = VforkLoans::new();
        loans.lend(lender, borrower).unwrap();
        assert_eq!(
            loans.lend(other, borrower),
            Err(LoanRefusal::BorrowerHoldsLoan)
        );
        assert_eq!(loans.lend(other, other), Err(LoanRefusal::SelfLoan));
        // A borrower never vforks its own MM owner back into a loan.
        assert_eq!(loans.lend(borrower, lender), Err(LoanRefusal::SelfLoan));
        let only = VforkLoan {
            lender,
            mm_owner: lender,
        };
        assert_eq!(loans.only(), Some((borrower, only)));
        assert_eq!(loans.tenancy(other), MmTenancy::Owned);
        assert_eq!(
            loans.tenancy(lender),
            MmTenancy::Lent {
                holders: NonZeroU32::MIN
            }
        );
    }

    /// A refused publication reopens the exact loan it ended.
    #[test]
    fn a_restored_loan_names_its_lender_again() {
        let (lender, borrower) = (key(41), key(42));
        let mut loans = VforkLoans::new();
        loans.lend(lender, borrower).unwrap();
        let verdict = loans.end(borrower, LoanEnd::ExecCommit).unwrap();
        assert!(loans.is_empty());
        loans.restore(verdict).unwrap();
        assert!(loans.lent_by(borrower, lender));
    }

    /// A restore never overwrites a loan its borrower holds: refused, the
    /// table unchanged.
    #[test]
    fn a_restore_over_a_held_loan_is_refused_unchanged() {
        let (lender, other, borrower) = (key(41), key(45), key(42));
        let mut loans = VforkLoans::new();
        loans.lend(lender, borrower).unwrap();
        let verdict = loans.end(borrower, LoanEnd::ExecCommit).unwrap();
        loans.lend(other, borrower).unwrap();
        assert_eq!(loans.restore(verdict), Err(LoanRefusal::BorrowerHoldsLoan));
        assert!(loans.lent_by(borrower, other) && !loans.lent_by(borrower, lender));
        assert_eq!(loans.len(), 1);
    }
}
