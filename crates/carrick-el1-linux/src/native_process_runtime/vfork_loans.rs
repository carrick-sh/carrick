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
use carrick_el1_abi::ReservationMm;

/// The incarnation of an MM owner. A process keeps its [`TaskKey`] across
/// exec, so the MM is part of the identity: an exec successor may lend its
/// new MM while an earlier vfork child still holds the predecessor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct MmOwner {
    task: TaskKey,
    mm: ReservationMm,
}

impl Ord for MmOwner {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        (self.task, self.mm.raw()).cmp(&(other.task, other.mm.raw()))
    }
}

impl PartialOrd for MmOwner {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// One live loan: the lender process the borrower's clone suspended, and
/// the process whose MM the borrower runs on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct VforkLoan {
    lender: TaskKey,
    mm_owner: MmOwner,
    /// The borrower's exit has given up its hold on the MM
    /// ([`VforkLoans::depart`]). The loan stays until its end is published,
    /// which is what wakes the lender, but it no longer counts as a holder.
    departed: bool,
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
        self.mm_owner.task
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Orphaned {
    /// The owner exited; the last borrower inherits ordinary retirement.
    Exit,
    /// The owner execed; fork stock already quarantined the predecessor.
    Exec,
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
    /// This end removed the MM owner's orphan mark: a restore puts it back.
    took_orphan_mark: Option<Orphaned>,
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
/// decided by the table alone, in one step with giving up its hold.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ExitMm {
    /// It owns the MM and no loan holds it: the ordinary retirement.
    Retire,
    /// It owns the MM and live loans hold it: the MM is orphaned. Nothing
    /// is retired; its last holder inherits the teardown. A root owner
    /// leaves no mark (its exit ends the run, and its MM is never stock to
    /// retire), so its borrowers only ever `Return`.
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
    orphaned: SmallMap<MmOwner, Orphaned>,
}

impl VforkLoans {
    pub(super) const fn new() -> Self {
        Self {
            by_borrower: SmallMap::new(),
            orphaned: SmallMap::new(),
        }
    }

    /// `task`'s exit gives up its hold on the MM it runs on, and learns
    /// in the same step what that leaves it to do. Holding and deciding
    /// are one operation under the graph lock, so of any holders leaving
    /// at once exactly one is last: an owner whose MM is still held marks
    /// it orphaned (never the root's), and the last holder of an orphaned
    /// MM takes the mark with it. A departed borrower's loan stays in the
    /// table, uncounted, until [`Self::end`] publishes its end.
    ///
    /// The caller departs only once it needs nothing more of the MM: its
    /// members cancelled and, for a borrower, its lifecycle record
    /// returned. It may still be running on the MM when a later holder
    /// retires it; all it does there is leave.
    pub(super) fn depart_on(&mut self, task: TaskKey, mm: ReservationMm, root: bool) -> ExitMm {
        let Some(loan) = self.by_borrower.get_mut(&task) else {
            let owner = MmOwner { task, mm };
            return match self.tenancy_of(owner) {
                MmTenancy::Owned => ExitMm::Retire,
                MmTenancy::Lent { .. } => {
                    if !root {
                        self.orphaned.insert(owner, Orphaned::Exit);
                    }
                    ExitMm::Orphan
                }
            };
        };
        loan.departed = true;
        let mm_owner = loan.mm_owner;
        if self.tenancy_of(mm_owner) == MmTenancy::Owned {
            match self.orphaned.remove(&mm_owner) {
                Some(Orphaned::Exit) => ExitMm::Inherit,
                Some(Orphaned::Exec) | None => ExitMm::Return,
            }
        } else {
            ExitMm::Return
        }
    }

    #[cfg(test)]
    pub(super) fn depart(&mut self, task: TaskKey, root: bool) -> ExitMm {
        self.depart_on(task, test_mm(task), root)
    }

    /// A lender's successful exec leaves its predecessor to live borrowers,
    /// but fork stock has already quarantined that predecessor. The last
    /// borrower therefore returns it rather than issuing a second retire.
    pub(super) fn orphan_for_exec(&mut self, task: TaskKey, mm: ReservationMm) -> bool {
        let owner = MmOwner { task, mm };
        if !matches!(self.tenancy_of(owner), MmTenancy::Lent { .. }) {
            return false;
        }
        self.orphaned.insert(owner, Orphaned::Exec);
        true
    }

    /// Whether `mm_owner` exited while loans held its MM.
    #[cfg(test)]
    pub(super) fn is_orphaned(&self, mm_owner: TaskKey) -> bool {
        self.is_orphaned_on(mm_owner, test_mm(mm_owner))
    }

    #[cfg(test)]
    pub(super) fn is_orphaned_on(&self, task: TaskKey, mm: ReservationMm) -> bool {
        self.orphaned.contains_key(&MmOwner { task, mm })
    }

    /// Open `borrower`'s loan from `lender`. The MM it borrows is the one
    /// `lender` runs on: its own, or, when `lender` is itself a borrower (a
    /// nested vfork), the MM owner of `lender`'s loan.
    pub(super) fn lend_on(
        &mut self,
        lender: TaskKey,
        lender_mm: ReservationMm,
        borrower: TaskKey,
    ) -> Result<(), LoanRefusal> {
        let mm_owner = self.by_borrower.get(&lender).map_or(
            MmOwner {
                task: lender,
                mm: lender_mm,
            },
            |loan| loan.mm_owner,
        );
        if lender == borrower || mm_owner.task == borrower {
            return Err(LoanRefusal::SelfLoan);
        }
        if self.by_borrower.contains_key(&borrower) {
            return Err(LoanRefusal::BorrowerHoldsLoan);
        }
        self.by_borrower.insert(
            borrower,
            VforkLoan {
                lender,
                mm_owner,
                departed: false,
            },
        );
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn lend(&mut self, lender: TaskKey, borrower: TaskKey) -> Result<(), LoanRefusal> {
        self.lend_on(lender, test_mm(lender), borrower)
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

    /// `mm_owner`'s MM tenancy: every live loan still holding its MM,
    /// whichever process lent it. A departed borrower holds nothing.
    fn tenancy_of(&self, mm_owner: MmOwner) -> MmTenancy {
        let holders = self
            .by_borrower
            .0
            .iter()
            .filter(|(_, loan)| loan.mm_owner == mm_owner && !loan.departed)
            .count();
        NonZeroU32::new(u32::try_from(holders).unwrap_or(u32::MAX))
            .map_or(MmTenancy::Owned, |holders| MmTenancy::Lent { holders })
    }

    pub(super) fn tenancy_on(&self, mm_owner: TaskKey, mm: ReservationMm) -> MmTenancy {
        self.tenancy_of(MmOwner { task: mm_owner, mm })
    }

    #[cfg(test)]
    pub(super) fn tenancy(&self, mm_owner: TaskKey) -> MmTenancy {
        self.tenancy_on(mm_owner, test_mm(mm_owner))
    }

    /// End `borrower`'s loan. `None` when it holds none: a borrower's
    /// second release (an exit after its exec commit) is not a loan end.
    pub(super) fn end(&mut self, borrower: TaskKey, end: LoanEnd) -> Option<LoanEndVerdict> {
        let loan = self.by_borrower.remove(&borrower)?;
        let tenancy = self.tenancy_of(loan.mm_owner);
        // An orphaned MM whose last holder left by its exec commit has no
        // holder left to inherit it: the mark goes with the loan.
        let took_orphan_mark = if end == LoanEnd::ExecCommit && tenancy == MmTenancy::Owned {
            self.orphaned.remove(&loan.mm_owner)
        } else {
            None
        };
        Some(LoanEndVerdict {
            borrower,
            loan,
            end,
            tenancy,
            took_orphan_mark,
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
        if let Some(orphaned) = verdict.took_orphan_mark {
            self.orphaned.insert(verdict.loan.mm_owner, orphaned);
        }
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
fn test_mm(task: TaskKey) -> ReservationMm {
    ReservationMm::new(task.id.raw() as u64).expect("test task ids are nonzero MM ids")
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
            mm_owner: MmOwner {
                task: lender,
                mm: test_mm(lender),
            },
            departed: false,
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

    /// #3860 review P0-3 (1): a root owner's exit never marks its MM
    /// orphaned, so a borrower leaving afterwards returns its record and
    /// retires nothing: the root's MM is no fork stock.
    #[test]
    fn a_root_owner_leaves_no_orphan_mark_for_its_borrower() {
        let (root, borrower) = (key(41), key(42));
        let mut loans = VforkLoans::new();
        loans.lend(root, borrower).unwrap();
        assert_eq!(loans.depart(root, true), ExitMm::Orphan);
        assert!(!loans.is_orphaned(root));
        assert_eq!(loans.depart(borrower, false), ExitMm::Return);
        // The same exits of a fork-born owner hand its MM to the borrower.
        let (owner, heir) = (key(51), key(52));
        loans.lend(owner, heir).unwrap();
        assert_eq!(loans.depart(owner, false), ExitMm::Orphan);
        assert!(loans.is_orphaned(owner));
        assert_eq!(loans.depart(heir, false), ExitMm::Inherit);
        assert!(!loans.is_orphaned(owner));
    }

    /// #3860 review P0-3 (3): a borrower that departed but whose loan end
    /// is not yet published is no holder. Its lender, exiting in that
    /// window, owns its MM outright and retires it: no orphan mark is left
    /// with nobody to inherit it.
    #[test]
    fn an_owner_leaving_after_its_departed_borrower_retires_its_mm() {
        let (owner, borrower) = (key(41), key(42));
        let mut loans = VforkLoans::new();
        loans.lend(owner, borrower).unwrap();
        assert_eq!(loans.depart(borrower, false), ExitMm::Return);
        // The loan row is still there for its end to wake the lender.
        assert!(loans.lent_by(borrower, owner));
        assert_eq!(loans.tenancy(owner), MmTenancy::Owned);
        assert_eq!(loans.depart(owner, false), ExitMm::Retire);
        assert!(!loans.is_orphaned(owner));
        let verdict = loans.end(borrower, LoanEnd::Return).unwrap();
        assert_eq!(verdict.loan().lender(), owner);
        assert!(loans.is_empty());
    }

    /// #3860 review P0-3 (4): two borrowers of an orphaned MM leave before
    /// either loan end is published. The first returns, the second is the
    /// last holder and inherits: exactly one retirement, whatever the
    /// order.
    #[test]
    fn of_two_borrowers_leaving_an_orphaned_mm_exactly_the_last_inherits() {
        for flip in [false, true] {
            let (owner, a, b) = (key(41), key(42), key(43));
            let mut loans = VforkLoans::new();
            loans.lend(owner, a).unwrap();
            loans.lend(owner, b).unwrap();
            assert_eq!(loans.depart(owner, false), ExitMm::Orphan);
            let (first, second) = if flip { (b, a) } else { (a, b) };
            assert_eq!(loans.depart(first, false), ExitMm::Return);
            assert!(loans.is_orphaned(owner));
            assert_eq!(loans.depart(second, false), ExitMm::Inherit);
            assert!(!loans.is_orphaned(owner));
            assert_eq!(loans.len(), 2, "both ends are still to be published");
        }
    }

    /// #3860 review P1-3: an exec commit that took an orphan mark with it
    /// puts the mark back when its publication is refused and the loan is
    /// restored, so the borrower's exit still inherits the MM.
    #[test]
    fn a_restored_last_loan_restores_its_orphan_mark() {
        let (owner, borrower) = (key(41), key(42));
        let mut loans = VforkLoans::new();
        loans.lend(owner, borrower).unwrap();
        assert_eq!(loans.depart(owner, false), ExitMm::Orphan);
        let verdict = loans.end(borrower, LoanEnd::ExecCommit).unwrap();
        assert!(!loans.is_orphaned(owner));
        loans.restore(verdict).unwrap();
        assert!(loans.is_orphaned(owner));
        assert_eq!(loans.depart(borrower, false), ExitMm::Inherit);
    }

    /// #3860 review P0-2: a lender keeps its TaskKey across exec. Its live
    /// child holds the predecessor MM, while the successor may open another
    /// vfork loan under the same process key. The two MM incarnations never
    /// share holder counts, and the old one's last borrower returns into the
    /// exec quarantine instead of issuing a second retirement.
    #[test]
    fn a_lender_exec_separates_predecessor_and_successor_mm_loans() {
        let (owner, old_child, new_child) = (key(41), key(42), key(43));
        let old_mm = ReservationMm::new(0x4100).unwrap();
        let new_mm = ReservationMm::new(0x5100).unwrap();
        let mut loans = VforkLoans::new();
        loans.lend_on(owner, old_mm, old_child).unwrap();
        assert!(loans.orphan_for_exec(owner, old_mm));
        loans.lend_on(owner, new_mm, new_child).unwrap();
        assert_eq!(loans.tenancy_on(owner, old_mm), lent(1));
        assert_eq!(loans.tenancy_on(owner, new_mm), lent(1));

        assert_eq!(loans.depart_on(old_child, old_mm, false), ExitMm::Return);
        assert_eq!(loans.tenancy_on(owner, old_mm), MmTenancy::Owned);
        assert_eq!(loans.tenancy_on(owner, new_mm), lent(1));
        assert_eq!(
            loans.depart_on(new_child, new_mm, false),
            ExitMm::Return,
            "the successor owner remains live"
        );
    }
}
