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
//! The lender's MM tenancy is derived from the table: `Owned` while no loan
//! names the lender, `Lent` with the live loan count otherwise. Physical
//! custody (`carrick-hal`'s `ForkStock`) verifies this decision; it never
//! makes it. The table's fields are private to this module, so a loan is
//! opened, ended or restored only through the operations below.

use core::num::NonZeroU32;

use super::{SmallMap, TaskKey};

/// One live loan: the lender process the borrower's clone suspended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct VforkLoan {
    lender: TaskKey,
}

impl VforkLoan {
    /// The lender process whose suspended task waits on this loan's end.
    pub(super) fn lender(self) -> TaskKey {
        self.lender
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
    /// `holders` live loans name the lender (siblings or nested).
    Lent { holders: NonZeroU32 },
}

/// A loan the table refused to open: a broken invariant, never contention.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LoanRefusal {
    /// The borrower already holds a loan: a clone is published once.
    BorrowerHoldsLoan,
    /// The lender and the borrower are one task.
    SelfLoan,
}

/// The verdict of a loan's end: the lender to release and the tenancy its
/// MM is left in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct LoanEndVerdict {
    pub(super) loan: VforkLoan,
    pub(super) end: LoanEnd,
    pub(super) tenancy: MmTenancy,
}

/// Live vfork loans, keyed by the exact borrower.
#[derive(Default)]
pub(super) struct VforkLoans {
    by_borrower: SmallMap<TaskKey, VforkLoan>,
}

impl VforkLoans {
    pub(super) const fn new() -> Self {
        Self {
            by_borrower: SmallMap::new(),
        }
    }

    /// Open `borrower`'s loan of `lender`'s MM.
    pub(super) fn lend(&mut self, lender: TaskKey, borrower: TaskKey) -> Result<(), LoanRefusal> {
        if lender == borrower {
            return Err(LoanRefusal::SelfLoan);
        }
        if self.by_borrower.contains_key(&borrower) {
            return Err(LoanRefusal::BorrowerHoldsLoan);
        }
        self.by_borrower.insert(borrower, VforkLoan { lender });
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

    /// `lender`'s MM tenancy.
    pub(super) fn tenancy(&self, lender: TaskKey) -> MmTenancy {
        let holders = self
            .by_borrower
            .0
            .iter()
            .filter(|(_, loan)| loan.lender == lender)
            .count();
        u32::try_from(holders)
            .ok()
            .and_then(NonZeroU32::new)
            .map_or(MmTenancy::Owned, |holders| MmTenancy::Lent { holders })
    }

    /// End `borrower`'s loan. `None` when it holds none: a borrower's
    /// second release (an exit after its exec commit) is not a loan end.
    pub(super) fn end(&mut self, borrower: TaskKey, end: LoanEnd) -> Option<LoanEndVerdict> {
        let loan = self.by_borrower.remove(&borrower)?;
        Some(LoanEndVerdict {
            loan,
            end,
            tenancy: self.tenancy(loan.lender),
        })
    }

    /// Reopen a loan whose end could not be published: its lender is still
    /// parked on it, so the borrower's next release must find it.
    pub(super) fn restore(&mut self, borrower: TaskKey, verdict: LoanEndVerdict) {
        let _ = self.by_borrower.insert(borrower, verdict.loan);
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

    /// Two sibling threads' vforks hold two loans on one lender MM, and a
    /// vfork from a borrower nests a loan of its own: each loan ends once,
    /// and the lender's MM is `Owned` only after its last loan ends.
    #[test]
    fn a_lender_mm_is_lent_until_its_last_loan_ends() {
        let (lender, first, second, nested) = (key(41), key(42), key(43), key(44));
        let mut loans = VforkLoans::new();
        assert_eq!(loans.tenancy(lender), MmTenancy::Owned);
        loans.lend(lender, first).unwrap();
        loans.lend(lender, second).unwrap();
        loans.lend(first, nested).unwrap();
        let two = NonZeroU32::new(2).unwrap();
        assert_eq!(loans.tenancy(lender), MmTenancy::Lent { holders: two });
        assert_eq!(
            loans.tenancy(first),
            MmTenancy::Lent {
                holders: NonZeroU32::MIN
            }
        );
        assert!(loans.lent_by(nested, first) && !loans.lent_by(nested, lender));

        let verdict = loans.end(first, LoanEnd::ExecCommit).unwrap();
        assert_eq!(verdict.loan.lender(), lender);
        assert_eq!(
            verdict.tenancy,
            MmTenancy::Lent {
                holders: NonZeroU32::MIN
            }
        );
        // A borrower's second release (its exit after the exec commit) is
        // not a loan end.
        assert_eq!(loans.end(first, LoanEnd::Return), None);
        let verdict = loans.end(second, LoanEnd::Return).unwrap();
        assert_eq!(verdict.tenancy, MmTenancy::Owned);
        assert_eq!(
            loans.end(nested, LoanEnd::Return).unwrap().loan.lender(),
            first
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
        assert_eq!(loans.only(), Some((borrower, VforkLoan { lender })));
        assert_eq!(loans.tenancy(other), MmTenancy::Owned);
    }

    /// A refused publication reopens the exact loan it ended.
    #[test]
    fn a_restored_loan_names_its_lender_again() {
        let (lender, borrower) = (key(41), key(42));
        let mut loans = VforkLoans::new();
        loans.lend(lender, borrower).unwrap();
        let verdict = loans.end(borrower, LoanEnd::ExecCommit).unwrap();
        assert!(loans.is_empty());
        loans.restore(borrower, verdict);
        assert!(loans.lent_by(borrower, lender));
    }
}
