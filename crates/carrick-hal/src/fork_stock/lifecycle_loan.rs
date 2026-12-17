//! The lifecycle-only loan of a borrowing vfork child (#3799, the
//! director's option (A)).
//!
//! A `CLONE_VM|CLONE_VFORK` child runs on its parent's MM, so it needs no
//! child tables, no address tag and no inherited custody: only its own
//! `ThreadLifecyclePage` and the control window beside it. Both live in the
//! carrier's supervisor metadata aperture, which every root of the carrier
//! maps, so the record is reachable from the lender's root without a table
//! edit. This loan draws exactly those two resources from the same stock a
//! fork loan draws them from, and nothing else: no
//! [`ForkStock::loan`] table arena, no [`ForkStock::reserve_custody`] walk.
//!
//! Custody is keyed by a [`LifecycleLoanId`] the stock alone issues, and
//! bound to the lender's exact address context (MM, root and root
//! incarnation, under an issued binding of that MM) and to the borrowing
//! task ([`VforkBorrower`]). Only an execution on that exact context (the
//! lender's lane, which aborts an unpublished child, or the borrowing child
//! itself, which runs on it until its exec commits), naming that borrower,
//! can return the loan. A numeric MM alone never authenticates: a later
//! incarnation reusing it is refused. The record returns to the reusable
//! stock only once it is proven cleared; a record that can't be cleared
//! stays lent, never reissued.
//!
//! While a loan is live its lender's MM is pinned: the stock's reclaim
//! defers a quarantined lender (the borrower still runs on it, on a slot or
//! parked off one), and an exec cannot replace it.

use std::num::NonZeroU64;

use std::collections::BTreeSet;

use carrick_el1_abi::{
    ForkCapacityResource, ForkLifecycleLoan, ForkStockRefusal, ReservationMm, VforkBorrower,
};
use carrick_guest_arch::{AddressContext, RootGpa};

use super::{
    ChildAddressTags, ChildCustodyAccess, ExecutionIdentity, ForkControlCapacity, ForkStock,
    ForkStockServiceError, GrantExecution, MmKey,
};

/// One lifecycle-only loan's identity. Only [`ForkStock::lend_lifecycle`]
/// issues one, and [`ForkStock::lent_lifecycle_id`] finds a live one; no
/// other crate can construct it:
///
/// ```compile_fail,E0423
/// let _ = carrick_hal::fork_stock::LifecycleLoanId(core::num::NonZeroU64::MIN);
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct LifecycleLoanId(NonZeroU64);

impl LifecycleLoanId {
    /// The wire value a guest names the loan by.
    pub fn raw(self) -> NonZeroU64 {
        self.0
    }
}

/// What a borrowing child receives: its lifecycle record and the base of
/// its thread control window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LentLifecycleGrant {
    pub id: LifecycleLoanId,
    pub lifecycle: ForkLifecycleLoan,
    pub control_base: u64,
}

/// A live lifecycle-only loan, held by the stock until it is returned.
#[derive(Debug)]
pub(super) struct LentLifecycle {
    /// The lender's exact address context: MM, root and root incarnation.
    lender: AddressContext<RootGpa>,
    lender_key: MmKey,
    borrower: VforkBorrower,
    lifecycle: ForkLifecycleLoan,
    pub(super) control: ForkControlCapacity,
}

impl<T: ChildAddressTags, C> ForkStock<T, C> {
    /// Lend a lifecycle record and a control window to the vfork child
    /// `borrower` the stopped `execution` is creating on its own MM. The
    /// execution must be the exact live owner of that MM: an issued binding
    /// of the MM it runs on, its stock child or root row's root and
    /// incarnation, and an MM neither retired (quarantined) nor an exec's
    /// pending predecessor; anything else is [`ForkStockRefusal::Stale`], as
    /// is a borrower a live loan already names. `lifecycle_fresh`
    /// proves the issued record is cleared storage, as for a fork loan; a
    /// dirty record is withdrawn for good and the loan refused as
    /// [`ForkStockRefusal::Inventory`]. A capacity refusal is counted under
    /// its resource, as a fork loan's is (EAGAIN).
    pub fn lend_lifecycle(
        &mut self,
        execution: GrantExecution,
        borrower: VforkBorrower,
        lifecycle_fresh: impl FnOnce(ForkLifecycleLoan) -> bool,
    ) -> Result<LentLifecycleGrant, ForkStockRefusal> {
        let Some(lender_key) = self.exact_lender(execution) else {
            self.count_refusal(ForkStockRefusal::Stale);
            return Err(ForkStockRefusal::Stale);
        };
        if self
            .lent_lifecycles
            .values()
            .any(|lent| lent.borrower == borrower)
        {
            self.count_refusal(ForkStockRefusal::Stale);
            return Err(ForkStockRefusal::Stale);
        }
        if self.lifecycles.is_empty() && !self.draw_lifecycle() {
            let refusal = ForkStockRefusal::Capacity(ForkCapacityResource::Lifecycle);
            self.count_refusal(refusal);
            return Err(refusal);
        }
        if self.controls.is_empty() && self.unused_control.is_none() {
            let refusal = ForkStockRefusal::Capacity(ForkCapacityResource::Control);
            self.count_refusal(refusal);
            return Err(refusal);
        }
        let Some(next) = self.next_loan.checked_add(1) else {
            let refusal = ForkStockRefusal::Capacity(ForkCapacityResource::LoanIdentity);
            self.count_refusal(refusal);
            return Err(refusal);
        };
        let Some(control) = self.unused_control.or_else(|| self.controls.pop()) else {
            self.count_refusal(ForkStockRefusal::Invalid);
            return Err(ForkStockRefusal::Invalid);
        };
        let Some(lifecycle) = self.lifecycles.pop() else {
            if control.is_exclusive() {
                self.controls.push(control);
            }
            self.count_refusal(ForkStockRefusal::Invalid);
            return Err(ForkStockRefusal::Invalid);
        };
        if !lifecycle_fresh(lifecycle) {
            // One hygiene policy for every loan: a dirty record is a custody
            // fault in that record. It is withdrawn, never reissued.
            if control.is_exclusive() {
                self.controls.push(control);
            }
            self.counters.withdrawn_lifecycles =
                self.counters.withdrawn_lifecycles.saturating_add(1);
            self.count_refusal(ForkStockRefusal::Inventory);
            return Err(ForkStockRefusal::Inventory);
        }
        let id = LifecycleLoanId(self.next_loan);
        self.next_loan = next;
        self.lent_lifecycles.insert(
            id,
            LentLifecycle {
                lender: execution.context,
                lender_key,
                borrower,
                lifecycle,
                control,
            },
        );
        self.counters.lifecycle_loans = self.counters.lifecycle_loans.saturating_add(1);
        Ok(LentLifecycleGrant {
            id,
            lifecycle,
            control_base: control.base(),
        })
    }

    /// Return lifecycle loan `id`, lent to `borrower`, from an `execution`
    /// on the lender's exact address context: the lender aborting a child
    /// it could not publish, or the borrowing child at its exit before
    /// exec. A lender retired meanwhile (quarantined) still takes its
    /// borrower's return: that return is what lets its reclaim proceed.
    /// `clear_lifecycle` clears the record; only a cleared record returns to
    /// the reusable stock. A refusal changes nothing: a foreign id, MM,
    /// root, incarnation, binding or borrower is
    /// [`ForkStockServiceError::LoanMismatch`], a record that can't be
    /// cleared [`ForkStockServiceError::ExposedDirtyTable`] (it stays lent).
    pub fn return_lent_lifecycle(
        &mut self,
        id: LifecycleLoanId,
        execution: GrantExecution,
        borrower: VforkBorrower,
        clear_lifecycle: impl FnOnce(ForkLifecycleLoan) -> bool,
    ) -> Result<(), ForkStockServiceError> {
        let on = ExecutionIdentity::of(execution).map(|id| id.key);
        let lent = self
            .lent_lifecycles
            .get(&id)
            .ok_or(ForkStockServiceError::LoanMismatch)?;
        if on != Some(lent.lender_key)
            || execution.context != lent.lender
            || borrower != lent.borrower
        {
            return Err(ForkStockServiceError::LoanMismatch);
        }
        if !clear_lifecycle(lent.lifecycle) {
            return Err(ForkStockServiceError::ExposedDirtyTable);
        }
        let lent = self
            .lent_lifecycles
            .remove(&id)
            .ok_or(ForkStockServiceError::LoanMismatch)?;
        self.lifecycles.push(lent.lifecycle);
        if lent.control.is_exclusive() {
            self.controls.push(lent.control);
        }
        self.counters.lifecycle_loan_returns =
            self.counters.lifecycle_loan_returns.saturating_add(1);
        Ok(())
    }

    /// Return the live loan a guest names by its wire id `raw`, exactly as
    /// [`Self::return_lent_lifecycle`]; an id no live loan carries is
    /// [`ForkStockServiceError::LoanMismatch`].
    pub fn return_lent_lifecycle_named(
        &mut self,
        raw: NonZeroU64,
        execution: GrantExecution,
        borrower: VforkBorrower,
        clear_lifecycle: impl FnOnce(ForkLifecycleLoan) -> bool,
    ) -> Result<(), ForkStockServiceError> {
        let id = self
            .lent_lifecycle_id(raw)
            .ok_or(ForkStockServiceError::LoanMismatch)?;
        self.return_lent_lifecycle(id, execution, borrower, clear_lifecycle)
    }

    /// The live loan a guest's wire id names, if any. The id alone is never
    /// authority: [`Self::return_lent_lifecycle`] still binds it to the
    /// lender's exact context and the borrower.
    pub fn lent_lifecycle_id(&self, raw: NonZeroU64) -> Option<LifecycleLoanId> {
        let id = LifecycleLoanId(raw);
        self.lent_lifecycles.contains_key(&id).then_some(id)
    }
}

/// Linear, unforgeable proof that `borrower` currently holds a live vfork
/// lifecycle loan from the live, non-quarantined registered root `lender`
/// (matching exact carrier, MM, root incarnation, live root GPA, and
/// `VforkBorrower` `(TaskId, TaskSerial)`).
///
/// Minted exclusively by [`ForkStock::authenticate_vfork_root_borrower`].
/// External code cannot construct, clone, or reuse this proof:
///
/// ```compile_fail,E0451
/// use carrick_el1_abi::{El1MmHandle, VforkBorrower};
/// use carrick_hal::fork_stock::LiveVforkRootBorrower;
/// fn forge(lender: El1MmHandle, borrower: VforkBorrower) -> LiveVforkRootBorrower {
///     LiveVforkRootBorrower { lender, borrower, _private: () }
/// }
/// ```
///
/// ```compile_fail,E0599
/// use carrick_hal::fork_stock::LiveVforkRootBorrower;
/// fn clone_proof(proof: LiveVforkRootBorrower) -> LiveVforkRootBorrower {
///     proof.clone()
/// }
/// ```
///
/// ```compile_fail,E0382
/// use carrick_el1_abi::{El1MmHandle, VforkBorrower};
/// use carrick_hal::fork_stock::LiveVforkRootBorrower;
/// fn spend_twice(proof: LiveVforkRootBorrower, lender: El1MmHandle, borrower: VforkBorrower) {
///     let _ = proof.verify(lender, borrower);
///     let _ = proof.verify(lender, borrower);
/// }
/// ```
#[must_use]
#[derive(Debug)]
pub struct LiveVforkRootBorrower {
    lender: carrick_el1_abi::El1MmHandle,
    borrower: VforkBorrower,
    _private: (),
}

impl LiveVforkRootBorrower {
    /// Consume this proof linearly and verify it matches the exact `lender`
    /// handle and `borrower` `(TaskId, TaskSerial)`.
    pub fn verify(self, lender: carrick_el1_abi::El1MmHandle, borrower: VforkBorrower) -> bool {
        self.lender == lender && self.borrower == borrower
    }
}

impl<T: ChildAddressTags, C> ForkStock<T, C> {
    /// Authenticate that `borrower` currently holds a live vfork lifecycle loan
    /// from the live, non-quarantined registered root `lender` (matching exact
    /// carrier, MM, root incarnation, live root GPA, and `VforkBorrower`
    /// `(TaskId, TaskSerial)`), minting a linear [`LiveVforkRootBorrower`] proof.
    ///
    /// Used by `HostFile` admission so a root `vfork` child (whose `origin` is
    /// `Descendant` and whose `birth.mm` is the borrowed root MM, not a child
    /// entry in `self.children`) is positively authenticated for pre-`execve`
    /// file operations without weakening stale/quarantined descendant refusal.
    pub fn authenticate_vfork_root_borrower(
        &self,
        lender: carrick_el1_abi::El1MmHandle,
        borrower: VforkBorrower,
    ) -> Option<LiveVforkRootBorrower> {
        let lender_key = MmKey::of(lender.mm())?;
        let &(owner, root, _) = self.roots.get(&lender_key)?;
        (owner == lender
            && owner.carrier() == self.carrier
            && !self.quarantine.contains_key(&lender_key)
            && !self.children.contains_key(&lender_key)
            && self.lent_lifecycles.values().any(|lent| {
                lent.lender_key == lender_key
                    && lent.lender.root == root
                    && lent.borrower == borrower
            }))
        .then_some(LiveVforkRootBorrower {
            lender,
            borrower,
            _private: (),
        })
    }
}

impl<T: ChildAddressTags, C> ForkStock<T, C> {
    /// The live loan the stopped `execution` runs under, if it is a
    /// borrowing vfork child (#3799 step 7): a loan whose lender context is
    /// exactly the one the execution runs on and whose borrower is the
    /// executing task. The carrier picks an exec's borrowed form from this,
    /// its own authenticated state, never from a word the guest supplies.
    /// Two loans naming one task on one context is a broken invariant and
    /// answers `None`: the exec then takes the owner's form and is refused.
    pub fn lifecycle_loan_of(
        &self,
        execution: GrantExecution,
    ) -> Option<(LifecycleLoanId, VforkBorrower)> {
        // An execution whose binding is unissued or names another MM has
        // no loan, whatever its context says.
        ExecutionIdentity::of(execution)?;
        let task = execution.binding.task.raw();
        // The binding's task key is the task id alone. A borrower's serial
        // draws from the same small integers, so matching it too would
        // confuse one loan's serial with a sibling loan's task id.
        let mut found = self.lent_lifecycles.iter().filter(|(_, lent)| {
            lent.lender == execution.context && u64::from(lent.borrower.task_id()) == task
        });
        let (id, lent) = found.next()?;
        found.next().is_none().then_some((*id, lent.borrower))
    }

    /// Lifecycle-only loans still live.
    pub fn lent_lifecycles(&self) -> usize {
        self.lent_lifecycles.len()
    }

    /// True while a live loan names `mm` as its lender: the borrower still
    /// runs on it, so it may be neither reclaimed nor replaced by an exec.
    pub fn is_lent_lender(&self, mm: ReservationMm) -> bool {
        MmKey::of(mm).is_some_and(|key| self.lends(key))
    }

    pub(super) fn lends(&self, key: MmKey) -> bool {
        self.lent_lifecycles
            .values()
            .any(|lent| lent.lender_key == key)
    }

    /// The MMs a live loan names as its lender. Reclaim defers each.
    pub(super) fn lent_lenders(&self) -> BTreeSet<MmKey> {
        self.lent_lifecycles
            .values()
            .map(|lent| lent.lender_key)
            .collect()
    }

    /// The MM key of `execution` when it is the exact live owner of the MM
    /// it runs on, so it may lend it: an issued binding of that MM, the
    /// root and incarnation of its stock row (a fork child's, or an exec
    /// successor root's; the carrier's boot-built root has none), and an MM
    /// that is neither retired nor an exec's pending predecessor.
    fn exact_lender(&self, execution: GrantExecution) -> Option<MmKey> {
        let id = ExecutionIdentity::of(execution)?;
        let live_owner = if self.children.contains_key(&id.key) {
            self.authenticate_child_execution(execution, ChildCustodyAccess::Live)
                .is_some()
        } else {
            !self.quarantine.contains_key(&id.key)
                && self.matches_root_or_unregistered_execution(id)
        };
        let exec_pending = self
            .exec_predecessors
            .values()
            .any(|pending| pending.predecessor == id.mm);
        (live_owner && !exec_pending).then_some(id.key)
    }

    /// Pure read-only validation of [`Self::commit_borrowed_exec`] without
    /// mutating stock, loans, or tags (#4145 P0-6).
    pub(super) fn validate_borrowed_exec(
        &self,
        id: LifecycleLoanId,
        borrower: VforkBorrower,
        execution: GrantExecution,
        lender_mm: ReservationMm,
        successor: carrick_el1_abi::El1MmHandle,
    ) -> Result<(), ForkStockServiceError> {
        let on = ExecutionIdentity::of(execution).map(|id| id.key);
        let lender = MmKey::of(lender_mm);
        let lent = self
            .lent_lifecycles
            .get(&id)
            .ok_or(ForkStockServiceError::LoanMismatch)?;
        if on != Some(lent.lender_key)
            || lender != Some(lent.lender_key)
            || execution.context != lent.lender
            || borrower != lent.borrower
        {
            return Err(ForkStockServiceError::LoanMismatch);
        }
        let successor_mm = successor.mm();
        let successor_key = MmKey::of(successor_mm).ok_or(ForkStockServiceError::InvalidRecord)?;
        if successor.carrier() != self.carrier
            || successor_mm == lender_mm
            || self.children.contains_key(&successor_key)
            || self.committed_tables.contains_key(&successor_key)
            || self.quarantine.contains_key(&successor_key)
        {
            return Err(ForkStockServiceError::StaleExecution);
        }
        Ok(())
    }

    /// A borrowing vfork child's exec commit (#3799): loan `id`'s record and
    /// control window become the successor's process custody, exactly as a
    /// fork child's do at its exec, and the lender's MM keeps every row it
    /// had: its tables, tag, root and physical custody are the lender's, so
    /// there is no predecessor to settle. Every refusing check precedes
    /// mutation, and a refusal releases the unpublished `successor_tag`.
    /// A foreign id, or an execution or borrower the loan doesn't name (as
    /// for [`Self::return_lent_lifecycle`]), is
    /// [`ForkStockServiceError::LoanMismatch`].
    #[allow(clippy::too_many_arguments)]
    pub(super) fn commit_borrowed_exec(
        &mut self,
        id: LifecycleLoanId,
        borrower: VforkBorrower,
        execution: GrantExecution,
        lender_mm: ReservationMm,
        successor: carrick_el1_abi::El1MmHandle,
        successor_root: carrick_guest_arch::RootGpa,
        successor_tag: T::Tag,
        successor_physical: C,
        successor_tables: Vec<carrick_guest_arch::RootGpa>,
    ) -> Result<super::ExecCommit<T::Tag>, (ForkStockServiceError, C)> {
        let refuse = |tags: &mut T, error: ForkStockServiceError, physical| {
            let released = tags.release_unpublished(successor_tag);
            Err((released.err().unwrap_or(error), physical))
        };
        let on = ExecutionIdentity::of(execution).map(|id| id.key);
        let lender = MmKey::of(lender_mm);
        let Some(lent) = self.lent_lifecycles.get(&id) else {
            return refuse(
                &mut self.tags,
                ForkStockServiceError::LoanMismatch,
                successor_physical,
            );
        };
        if on != Some(lent.lender_key)
            || lender != Some(lent.lender_key)
            || execution.context != lent.lender
            || borrower != lent.borrower
        {
            return refuse(
                &mut self.tags,
                ForkStockServiceError::LoanMismatch,
                successor_physical,
            );
        }
        let successor_mm = successor.mm();
        let Some(successor_key) = MmKey::of(successor_mm) else {
            return refuse(
                &mut self.tags,
                ForkStockServiceError::InvalidRecord,
                successor_physical,
            );
        };
        if successor.carrier() != self.carrier
            || successor_mm == lender_mm
            || self.children.contains_key(&successor_key)
            || self.committed_tables.contains_key(&successor_key)
            || self.quarantine.contains_key(&successor_key)
        {
            return refuse(
                &mut self.tags,
                ForkStockServiceError::StaleExecution,
                successor_physical,
            );
        }
        // Mint the exact live lender child identity through the one custody
        // entry before mutating anything: only that incarnation may be
        // retired by a later `PREDECESSOR_RETIRED` settlement.
        let retained_child = self.authenticate_child_execution(execution, ChildCustodyAccess::Live);
        // All validation completed; the removal is exact by the lookup above.
        let Some(lent) = self.lent_lifecycles.remove(&id) else {
            return refuse(
                &mut self.tags,
                ForkStockServiceError::LoanMismatch,
                successor_physical,
            );
        };
        super::insert_vacant(
            &mut self.children,
            successor_key,
            super::CommittedChild {
                owner: successor,
                root: successor_root,
                lifecycle: Some(lent.lifecycle),
                control: Some(lent.control),
                tag: super::ChildTag::bind(successor_tag, successor_mm),
                physical: successor_physical,
            },
        );
        if !successor_tables.is_empty() {
            self.committed_tables
                .insert(successor_key, successor_tables);
        }
        self.counters.lifecycle_loan_exec_commits =
            self.counters.lifecycle_loan_exec_commits.saturating_add(1);
        Ok(super::ExecCommit::Borrowed(super::BorrowedExecCommit {
            stock: self.stock,
            lender: lender_mm,
            successor: successor_mm,
            successor_tag,
            retained_child,
        }))
    }
}

/// Adopted execs of borrowing vfork children that still await the ring's
/// settlement (#3799 step 7), shared by every carrier. A borrowed commit
/// owes no predecessor release: its settlement only spends its row here,
/// once, and only for the exact adoption key, lender and successor the
/// commit recorded. `K` is whatever else the carrier authenticates a
/// settlement by (x86: its exec adoption receipt; a carrier with nothing
/// more uses `()`). A row is built only from a
/// [`BorrowedExecCommit`](super::BorrowedExecCommit), which only the stock's
/// own commit issues: no other crate can forge one to adopt.
///
/// ```compile_fail,E0451
/// let mm = carrick_el1_abi::ReservationMm::new(7).unwrap();
/// let _forged = carrick_hal::fork_stock::BorrowedExecCommit::<()> {
///     stock: unreachable!(),
///     lender: mm,
///     successor: mm,
///     successor_tag: (),
///     retained_child: None,
/// };
/// ```
#[derive(Debug)]
pub struct BorrowedExecSettlements<K, T> {
    rows: Vec<(K, super::BorrowedExecCommit<T>)>,
}

impl<K, T> BorrowedExecSettlements<K, T> {
    pub const fn new() -> Self {
        Self { rows: Vec::new() }
    }
}

impl<K, T> Default for BorrowedExecSettlements<K, T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: PartialEq, T: Copy> BorrowedExecSettlements<K, T> {
    /// Record a committed borrowed exec under its adoption `key`.
    pub fn adopt(&mut self, key: K, commit: super::BorrowedExecCommit<T>) {
        self.rows.push((key, commit));
    }

    fn position(
        &self,
        key: &K,
        lender: carrick_el1_abi::ReservationMm,
        successor: carrick_el1_abi::ReservationMm,
    ) -> Option<usize> {
        self.rows.iter().position(|(adopted, commit)| {
            adopted == key && commit.lender() == lender && commit.successor() == successor
        })
    }

    /// Whether exactly this settlement is owed. Reads only.
    pub fn owes(
        &self,
        key: &K,
        lender: carrick_el1_abi::ReservationMm,
        successor: carrick_el1_abi::ReservationMm,
    ) -> bool {
        self.position(key, lender, successor).is_some()
    }

    /// Whether any adopted borrowed exec names `(lender, successor)`. Reads
    /// only; spending still requires the exact adoption `key` via [`Self::settle`].
    pub fn has_pair(
        &self,
        lender: carrick_el1_abi::ReservationMm,
        successor: carrick_el1_abi::ReservationMm,
    ) -> bool {
        self.rows
            .iter()
            .any(|(_, commit)| commit.lender() == lender && commit.successor() == successor)
    }

    /// Spend the settlement of the borrowed exec adopted under `key` from
    /// `lender` to `successor`. Anything else answers `None` and leaves
    /// every row as it was.
    pub fn settle(
        &mut self,
        key: &K,
        lender: carrick_el1_abi::ReservationMm,
        successor: carrick_el1_abi::ReservationMm,
    ) -> Option<super::BorrowedExecCommit<T>> {
        let index = self.position(key, lender, successor)?;
        Some(self.rows.swap_remove(index).1)
    }

    /// Borrowed execs still awaiting settlement.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

#[cfg(test)]
mod tests;
