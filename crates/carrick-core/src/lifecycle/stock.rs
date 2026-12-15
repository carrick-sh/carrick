//! Standing thread-birth stock policy shared by host and native owners.
use super::{GateState, Lifecycle};

pub const DEFAULT_THREAD_POOL_DEPTH: usize = 4;

/// The graph adapter retains identity, control and limit custody before it
/// publishes a stock entry. A refusal leaves all of that custody with it.
pub trait ThreadStock {
    fn page(&self) -> &dyn Lifecycle;
    fn standing(&self) -> usize;
    fn reserve_and_stock(&mut self) -> bool;
}

/// Refill after a birth or retirement, through the same admission transaction
/// as initial stock. Closed admission never acquires a new reservation.
pub fn replenish(stock: &mut impl ThreadStock, depth: usize) {
    while stock.page().gate() == GateState::Open && stock.standing() < depth {
        if !stock.reserve_and_stock() {
            break;
        }
    }
}

/// Whether `page` holds an issued, unclaimed (`Reserved`) entry: stock a ring
/// clone can claim now. A host stocker's answer to a waiting clone (#1974) is
/// this, read after its replenish, never the size of its own ledger.
pub fn claimable(page: &dyn Lifecycle) -> bool {
    (0..page.entry_count()).any(|index| {
        page.state(index)
            .is_some_and(|(_, state)| state == super::EntryState::Reserved)
    })
}

/// The thread control of each pool entry. A fixed pool keeps them in one
/// slab behind the leader's (slot zero); a pool that grows resolves an
/// extension entry through its own segment.
pub trait PoolControls<T> {
    fn pool_control(&self, index: usize) -> Option<&T>;
}

impl<T> PoolControls<T> for [T] {
    fn pool_control(&self, index: usize) -> Option<&T> {
        self.get(index.checked_add(1)?)
    }
}

/// Identities retained by a stock owner until both lifecycle exit and the final
/// control pin have settled. `I` owns the adapter's namespace reservation.
pub struct StockEntries<I> {
    identities: alloc::vec::Vec<(super::EntryRef, I)>,
}

impl<I> Default for StockEntries<I> {
    fn default() -> Self {
        Self {
            identities: alloc::vec::Vec::new(),
        }
    }
}

/// Queue-locked admission result. Changed must be probed again, never slept
/// on: a final control release raced the notification enrollment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StockAdmission {
    Ready,
    Waiting,
    Exhausted,
    Changed,
}

/// Whether every entry of `page` is still `Vacant`: no other owner has
/// stocked, claimed or born into it, so a root stock may own the page.
pub fn fresh_root_page(page: &impl Lifecycle) -> Result<(), super::TransitionError> {
    for index in 0..page.entry_count() {
        let (_, state) = page
            .state(index)
            .ok_or(super::TransitionError::NoSuchEntry)?;
        if state != super::EntryState::Vacant {
            return Err(super::TransitionError::WrongState(state));
        }
    }
    Ok(())
}

impl<I> StockEntries<I> {
    /// Root admission may issue stock only on a page with no borrowed pool
    /// identity. Fork-child pages instead retain their existing leader entry.
    pub fn for_fresh_root(page: &impl Lifecycle) -> Result<Self, super::TransitionError> {
        fresh_root_page(page)?;
        Ok(Self::default())
    }

    /// Withdraw only this stock owner's unused identities after terminal
    /// admission closes. A racing claimant keeps its own live/rollback and
    /// settlement authority; its later settlement calls this owner again.
    pub fn drain_closed<T: super::MemberControl>(
        &mut self,
        page: &dyn Lifecycle,
        controls: &(impl PoolControls<T> + ?Sized),
    ) -> Result<(), super::TransitionError> {
        use super::{EntryState, TransitionError};
        if !page.gate().is_terminal() {
            return Ok(());
        }
        for (entry, _) in &self.identities {
            let (generation, state) = page
                .state(entry.index())
                .ok_or(TransitionError::NoSuchEntry)?;
            if generation != entry.generation() {
                return Err(TransitionError::StaleGeneration);
            }
            if state == EntryState::Reserved {
                let control = controls
                    .pool_control(entry.index())
                    .ok_or(TransitionError::NoSuchEntry)?;
                match super::revoke_unborn_control(page, *entry, control) {
                    Ok(()) | Err(TransitionError::WrongState(EntryState::Claimed)) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        self.settle(page, controls)
    }

    pub fn try_reserve_exact(
        &mut self,
        additional: usize,
    ) -> Result<(), alloc::collections::TryReserveError> {
        self.identities.try_reserve_exact(additional)
    }

    /// Reserve bookkeeping for a pool of `entries` slots, before a pool that
    /// grows publishes the slots: `insert` must never allocate.
    pub fn try_reserve_total(
        &mut self,
        entries: usize,
    ) -> Result<(), alloc::collections::TryReserveError> {
        self.identities
            .try_reserve_exact(entries.saturating_sub(self.identities.len()))
    }

    /// Whether the pool is about to change without growth: a sibling's birth
    /// is claimed and unsettled, or a retained identity is on its way back
    /// (exiting, or exited with a control pin still out). A clone waits for
    /// that, as [`Self::admission`] does, before it asks for more entries.
    pub fn retiring(&self, page: &dyn Lifecycle) -> bool {
        use super::EntryState;
        (0..page.entry_count()).any(|index| {
            page.state(index)
                .is_some_and(|(_, state)| state == EntryState::Claimed)
        }) || self.identities.iter().any(|(entry, _)| {
            page.state(entry.index())
                .is_some_and(|(generation, state)| {
                    generation == entry.generation()
                        && matches!(
                            state,
                            EntryState::ExitingBorn
                                | EntryState::ExitingPublished
                                | EntryState::ExitedInZone
                                | EntryState::Reaped
                                | EntryState::Revoked
                        )
                })
        })
    }

    pub fn insert(&mut self, entry: super::EntryRef, identity: I) {
        self.identities.push((entry, identity));
    }

    /// Reap only exact exited incarnations whose control references are gone.
    /// Namespace custody drops here, before the next reservation can reuse it.
    pub fn settle<T: super::MemberControl>(
        &mut self,
        page: &dyn Lifecycle,
        controls: &(impl PoolControls<T> + ?Sized),
    ) -> Result<(), super::TransitionError> {
        use super::{EntryState, TransitionError};
        let mut index = 0;
        while index < self.identities.len() {
            let entry = self.identities[index].0;
            let (generation, state) = page
                .state(entry.index())
                .ok_or(TransitionError::StaleGeneration)?;
            if generation != entry.generation() {
                return Err(TransitionError::StaleGeneration);
            }
            let control = controls
                .pool_control(entry.index())
                .ok_or(TransitionError::NoSuchEntry)?;
            if matches!(
                state,
                EntryState::ExitedInZone | EntryState::Reaped | EntryState::Revoked
            ) && !control.exit_custody().referenced()
            {
                if state == EntryState::ExitedInZone {
                    page.reap(entry)?;
                }
                self.identities.swap_remove(index);
            } else {
                index += 1;
            }
        }
        Ok(())
    }

    pub fn standing(&self, page: &dyn Lifecycle) -> usize {
        self.identities
            .iter()
            .filter(|(entry, _)| {
                page.state(entry.index()) == Some((entry.generation(), super::EntryState::Reserved))
            })
            .count()
    }

    /// Select only a returned slot with no predecessor control pins. The
    /// adapter must still acquire the control's reset authority before stock.
    pub fn recyclable<T: super::MemberControl>(
        &self,
        page: &dyn Lifecycle,
        controls: &(impl PoolControls<T> + ?Sized),
    ) -> Option<usize> {
        (0..page.entry_count()).find(|&index| {
            page.state(index).is_some_and(|(_, state)| {
                matches!(
                    state,
                    super::EntryState::Vacant
                        | super::EntryState::Reaped
                        | super::EntryState::Revoked
                )
            }) && controls
                .pool_control(index)
                .is_some_and(|control| !control.exit_custody().referenced())
                // A final pin can drop after settle examined this entry. The
                // predecessor must still be removed before we reuse its slot.
                && !self
                    .identities
                    .iter()
                    .any(|(entry, _)| entry.index() == index)
        })
    }

    /// Decide admission and arm every possible final-pin source under the
    /// caller's already-enrolled object queue. Claimed births are notified by
    /// birth settlement; host claims are deliberately outside this stock.
    ///
    /// # Safety
    /// The retained release source and controls must remain reachable in the
    /// execution lane which drops the final pin (see `arm_member_release`).
    /// The caller excludes control reuse during this call, and every probe of
    /// the same incarnation must name the same broadcast notification source.
    pub unsafe fn admission<'a, T: super::MemberControl, R: super::MemberControlRelease + 'a>(
        &self,
        page: &dyn Lifecycle,
        controls: &'a (impl PoolControls<T> + ?Sized),
        release: alloc::sync::Arc<R>,
    ) -> StockAdmission {
        use super::EntryState;
        if self.standing(page) != 0 {
            return StockAdmission::Ready;
        }
        let mut pending = (0..page.entry_count()).any(|index| {
            page.state(index)
                .is_some_and(|(_, state)| state == EntryState::Claimed)
        });
        for (entry, _) in &self.identities {
            if page
                .state(entry.index())
                .is_some_and(|(generation, state)| {
                    generation == entry.generation()
                        && matches!(
                            state,
                            EntryState::ExitingBorn
                                | EntryState::ExitingPublished
                                | EntryState::ExitedInZone
                                | EntryState::Reaped
                                | EntryState::Revoked
                        )
                })
            {
                let Some(control) = controls.pool_control(entry.index()) else {
                    return StockAdmission::Changed;
                };
                // SAFETY: the caller retains this source in the final-pin lane.
                if !unsafe { super::arm_member_release(control, release.clone()) } {
                    return StockAdmission::Changed;
                }
                pending = true;
            }
        }
        if pending {
            StockAdmission::Waiting
        } else {
            StockAdmission::Exhausted
        }
    }
}
