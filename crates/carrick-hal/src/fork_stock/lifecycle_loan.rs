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
//! bound to the lender's MM. Only an execution running on that MM (the
//! lender's lane, which aborts an unpublished child, or the borrowing child
//! itself, which runs on it until its exec commits) can return the loan.
//! The record returns to the reusable stock only once it is proven cleared;
//! a record that can't be cleared stays lent, never reissued.

use std::num::NonZeroU64;

use carrick_el1_abi::{ForkCapacityResource, ForkLifecycleLoan, ForkStockRefusal, ReservationMm};

use super::{
    ChildAddressTags, ForkControlCapacity, ForkStock, ForkStockServiceError, GrantExecution, MmKey,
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
    lender: MmKey,
    lifecycle: ForkLifecycleLoan,
    control: ForkControlCapacity,
}

impl<T: ChildAddressTags, C> ForkStock<T, C> {
    /// Lend a lifecycle record and a control window to the vfork child the
    /// stopped `execution` is creating on its own MM. `lifecycle_fresh`
    /// proves the issued record is cleared storage, as for a fork loan; a
    /// dirty record is withdrawn for good and the loan refused as
    /// [`ForkStockRefusal::Inventory`]. A capacity refusal is counted under
    /// its resource, as a fork loan's is (EAGAIN).
    pub fn lend_lifecycle(
        &mut self,
        execution: GrantExecution,
        lifecycle_fresh: impl FnOnce(ForkLifecycleLoan) -> bool,
    ) -> Result<LentLifecycleGrant, ForkStockRefusal> {
        let Some(lender) = ReservationMm::new(execution.context.mm.raw().get()).and_then(MmKey::of)
        else {
            self.count_refusal(ForkStockRefusal::Stale);
            return Err(ForkStockRefusal::Stale);
        };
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
                lender,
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

    /// Return lifecycle loan `id`, from an `execution` running on the
    /// lender's MM: the lender aborting a child it could not publish, or
    /// the borrowing child at its exit before exec. `clear_lifecycle` clears
    /// the record; only a cleared record returns to the reusable stock. A
    /// refusal changes nothing: a foreign id or MM is
    /// [`ForkStockServiceError::LoanMismatch`], a record that can't be
    /// cleared [`ForkStockServiceError::ExposedDirtyTable`] (it stays lent).
    pub fn return_lent_lifecycle(
        &mut self,
        id: LifecycleLoanId,
        execution: GrantExecution,
        clear_lifecycle: impl FnOnce(ForkLifecycleLoan) -> bool,
    ) -> Result<(), ForkStockServiceError> {
        let on = ReservationMm::new(execution.context.mm.raw().get()).and_then(MmKey::of);
        let lent = self
            .lent_lifecycles
            .get(&id)
            .ok_or(ForkStockServiceError::LoanMismatch)?;
        if on != Some(lent.lender) {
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

    /// The live loan a guest's wire id names, if any. The id alone is never
    /// authority: [`Self::return_lent_lifecycle`] still binds it to the
    /// lender's MM.
    pub fn lent_lifecycle_id(&self, raw: NonZeroU64) -> Option<LifecycleLoanId> {
        let id = LifecycleLoanId(raw);
        self.lent_lifecycles.contains_key(&id).then_some(id)
    }

    /// Lifecycle-only loans still live.
    pub fn lent_lifecycles(&self) -> usize {
        self.lent_lifecycles.len()
    }
}

#[cfg(test)]
mod tests;
