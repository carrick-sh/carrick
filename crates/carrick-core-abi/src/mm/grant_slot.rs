//! An EL1-authorized lazy window and an isolated descriptor submission. The
//! ordinary descriptor drain cannot publish this grant before root revalidation.

use carrick_mmu_core::aarch64::descriptor_txn::{
    DescriptorReceipt, DescriptorTxn, DescriptorTxnSlot,
};

use carrick_mmu_core::live_descriptor_words::GrantRefusalTrace;

use core::num::NonZeroU64;
use core::sync::atomic::{AtomicU64, Ordering};

use super::PortalGrantWindow;

/// Why [`PortalGrantSlot::supply_cow_selection`] supplied nothing. The slot
/// holds no selection of the lane's after any of these.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum CowSupplyRefusal<E> {
    /// Another selection occupies the lane's slot; nothing was published.
    SlotOccupied,
    /// The window is not a single-page replacement demand; nothing was
    /// published. A caller bug, never contention.
    Invalid,
    /// The carrier supplied nothing and the lane withdrew its selection,
    /// with the crossing's own refusal when it reported one. A crossing that
    /// reports none met contention (the MM's editor held elsewhere).
    Unserved(Option<E>),
    /// The selection was neither supplied nor withdrawable by the lane.
    Lost,
}

/// Why [`PortalGrantSlot::lease_cow_selection`] published nothing.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum CowLeaseRefusal {
    /// Another selection occupies the lane's slot.
    SlotOccupied,
    /// The window is not a single-page replacement demand: a caller bug.
    Invalid,
}

/// A lane's published copy-on-write selection, held across the carrier's
/// crossing. [`Self::settle`] ends it exactly once, reporting whether the
/// carrier took it or the lane withdrew it. Dropping it unsettled (an early
/// return or an unwind) withdraws exactly this selection (reserved, so a
/// successor is never consumed in its place).
#[must_use = "dropping a COW selection lease withdraws the selection"]
pub struct CowSelectionLease<'a> {
    slot: &'a PortalGrantSlot,
    window: PortalGrantWindow,
}

/// What became of a leased selection after the carrier's crossing. Every
/// outcome consumes the lease, so the lane's slot is settled exactly once.
#[must_use]
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum CowSettlement {
    /// The carrier took the exact selection.
    Taken,
    /// The carrier supplied nothing; the lane withdrew its exact selection.
    Withdrawn,
    /// The slot neither held this selection nor was empty: a broken
    /// invariant, since the leasing lane exclusively owns its slot while it
    /// holds the lease (another selection, or a reservation in progress).
    /// Nothing is withdrawn.
    Lost,
}

impl CowSelectionLease<'_> {
    pub fn window(&self) -> PortalGrantWindow {
        self.window
    }
    /// End the lease after the carrier's crossing returned. The withdrawal
    /// itself is the test: an exact reserved take of this selection means the
    /// carrier left it (`Withdrawn`); otherwise an empty slot means the
    /// carrier took it (`Taken`), and anything else is `Lost`.
    pub fn settle(self) -> CowSettlement {
        let (slot, window) = (self.slot, self.window);
        // The settlement below is the lease's one end; Drop must not run.
        core::mem::forget(self);
        if slot.take_cow_fault_selection(window) {
            CowSettlement::Withdrawn
        } else if slot.state.load(Ordering::Acquire) == 0 {
            CowSettlement::Taken
        } else {
            CowSettlement::Lost
        }
    }
}

impl Drop for CowSelectionLease<'_> {
    fn drop(&mut self) {
        // Exact and reserved: a slot that no longer holds this selection is
        // left as it is.
        let _ = self.slot.take_cow_fault_selection(self.window);
    }
}

/// A fault selection still on the publishing CPU's lane slot, named by its
/// exact sequence. The only way to put it in a service request is
/// [`Self::bind_into`], which moves it into the request's own reply slot: a
/// parked request therefore never leaves a selection on a CPU lane, where a
/// successor thread on that CPU would meet an occupied slot and a claim on
/// another CPU would read the wrong lane (#3393, #3326).
#[must_use = "a lane selection must be bound into its request or withdrawn"]
pub struct LaneFaultSelection<'a> {
    lane: &'a PortalGrantSlot,
    mm: NonZeroU64,
    sequence: NonZeroU64,
    release: &'a dyn Fn(NonZeroU64),
}

impl Drop for LaneFaultSelection<'_> {
    /// An unbound selection is withdrawn exactly, so no path leaves it on
    /// the lane for a successor to meet.
    fn drop(&mut self) {
        self.withdraw();
    }
}

impl LaneFaultSelection<'_> {
    #[cold]
    #[inline(never)]
    fn withdraw(&self) {
        if self
            .lane
            .withdraw_lane_selection(self.mm.get(), self.sequence)
        {
            (self.release)(self.mm);
        }
    }
    pub fn sequence(&self) -> NonZeroU64 {
        self.sequence
    }
    /// Move the selection into `reply`, the request's own slot. `None` when
    /// the lane no longer holds this exact selection or the reply slot is not
    /// empty: a broken invariant, since the publishing lane exclusively owns
    /// its slot until its thread leaves the CPU.
    pub fn bind_into(self, reply: &PortalGrantSlot) -> Option<NonZeroU64> {
        if !self.lane.transfer_native_selection(reply, self.sequence) {
            // Drop withdraws whatever exact selection the lane still holds.
            return None;
        }
        let sequence = self.sequence;
        core::mem::forget(self);
        Some(sequence)
    }
}

/// The kind of a lane's published native fault demand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeDemand {
    /// A missing page the native fault service backs.
    Backing,
    /// An inherited page the native fault service copies.
    Cow,
}

#[repr(C, align(64))]
#[derive(zerocopy::FromZeros)]
pub struct PortalGrantSlot {
    state: AtomicU64,
    window: [AtomicU64; 13],
    fault_generation: AtomicU64,
    descriptor: DescriptorTxnSlot,
}
impl Default for PortalGrantSlot {
    fn default() -> Self {
        Self::new()
    }
}
impl PortalGrantSlot {
    /// Included in the image ABI hash: older hosts cannot serve this demand.
    pub const PREPARED_SELECTION_STATE: u64 = 5;
    /// Terminal backing-capacity refusal for an authenticated fault selection.
    pub const REFUSED_SELECTION_STATE: u64 = 6;
    /// A reservation-pool wait reply ([`Self::complete_pool_wait`]), with
    /// the pool queue's pre-probe revision carried in `fault_generation`.
    pub const POOL_WAIT_STATE: u64 = 7;
    /// Base state code for typed owner-wait replies ([`Self::complete_owner_wait`]):
    /// `OWNER_WAIT_STATE_BASE + cause.encode()` carries the cause while
    /// `fault_generation` carries its pre-probe revision.
    const OWNER_WAIT_STATE_BASE: u64 = 8;

    pub fn publish_prepared_fault_selection(
        &self,
        request_generation: u64,
        window: PortalGrantWindow,
    ) -> bool {
        if window.range.len() != 4096
            || window.range.start() != window.fault_page
            || !self.publish_fault_selection(request_generation, window)
        {
            return false;
        }
        // The publishing ring lane still exclusively owns its slot. Intake
        // cannot start until the lane stamps the retained service request.
        self.state
            .store(Self::PREPARED_SELECTION_STATE, Ordering::Release);
        true
    }

    pub fn pending_prepared_fault_selection(
        &self,
        mm: u64,
        address: u64,
    ) -> Option<(u64, PortalGrantWindow)> {
        if self.state.load(Ordering::Acquire) != Self::PREPARED_SELECTION_STATE {
            return None;
        }
        let generation = self.fault_generation.load(Ordering::Relaxed);
        let window = PortalGrantWindow::decode(core::array::from_fn(|i| {
            self.window[i].load(Ordering::Relaxed)
        }))?;
        (window.operation.mm.raw() == mm && window.fault_page == address & !4095)
            .then_some((generation, window))
    }

    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
            window: [const { AtomicU64::new(0) }; 13],
            fault_generation: AtomicU64::new(0),
            descriptor: DescriptorTxnSlot::new(),
        }
    }
    pub fn publish_fault_selection(
        &self,
        request_generation: u64,
        window: PortalGrantWindow,
    ) -> bool {
        if request_generation == 0
            || !window.valid()
            || self
                .state
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return false;
        }
        for (word, value) in self.window.iter().zip(window.words()) {
            word.store(value, Ordering::Relaxed);
        }
        self.fault_generation
            .store(request_generation, Ordering::Relaxed);
        self.state.store(3, Ordering::Release);
        true
    }
    /// Select a physical replacement loan; this never admits a Prepare descriptor.
    pub fn publish_cow_fault_selection(
        &self,
        request_generation: u64,
        window: PortalGrantWindow,
    ) -> bool {
        if request_generation == 0
            || !Self::is_cow_demand(window)
            || self
                .state
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return false;
        }
        for (word, value) in self.window.iter().zip(window.words()) {
            word.store(value, Ordering::Relaxed);
        }
        self.fault_generation
            .store(request_generation, Ordering::Relaxed);
        self.state.store(4, Ordering::Release);
        true
    }
    pub fn pending_cow_fault_selection(
        &self,
        mm_key: u64,
        fault_va: u64,
    ) -> Option<(u64, PortalGrantWindow)> {
        if self.state.load(Ordering::Acquire) != 4 {
            return None;
        }
        let generation = self.fault_generation.load(Ordering::Relaxed);
        let window = PortalGrantWindow::decode(core::array::from_fn(|i| {
            self.window[i].load(Ordering::Relaxed)
        }))?;
        (window.operation.mm.raw() == mm_key && window.fault_page == fault_va & !4095)
            .then_some((generation, window))
    }
    /// Read the exact selected operation while the ring still owns this lane.
    pub fn native_fault_sequence(&self, mm: u64, address: u64) -> Option<core::num::NonZeroU64> {
        let (generation, window) = self
            .pending_cow_fault_selection(mm, address)
            .or_else(|| self.pending_prepared_fault_selection(mm, address))
            .or_else(|| self.pending_fault_selection(mm, address))?;
        (generation == window.operation.sequence.get()).then_some(window.operation.sequence)
    }
    /// The selection this lane holds for `mm` stamped `sequence`, of any
    /// kind, as custody its request can take (see [`LaneFaultSelection`]).
    pub fn lane_selection<'a>(
        &'a self,
        mm: NonZeroU64,
        sequence: NonZeroU64,
        release: &'a dyn Fn(NonZeroU64),
    ) -> Option<LaneFaultSelection<'a>> {
        let state = self.state.load(Ordering::Acquire);
        let window = PortalGrantWindow::decode(core::array::from_fn(|i| {
            self.window[i].load(Ordering::Relaxed)
        }))?;
        (matches!(state, 3 | 4 | Self::PREPARED_SELECTION_STATE)
            && self.fault_generation.load(Ordering::Relaxed) == sequence.get()
            && window.operation.sequence == sequence
            && window.operation.mm.raw() == mm.get())
        .then_some(LaneFaultSelection {
            lane: self,
            mm,
            sequence,
            release,
        })
    }
    /// Withdraw this lane's exact selection for `mm` stamped `sequence`, of
    /// any kind it publishes (backing, COW or prepared), leaving the slot
    /// empty. Another request's selection is left as it is.
    fn withdraw_lane_selection(&self, mm: u64, sequence: NonZeroU64) -> bool {
        let state = self.state.load(Ordering::Acquire);
        if !matches!(state, 3 | 4 | Self::PREPARED_SELECTION_STATE)
            || self
                .state
                .compare_exchange(state, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return false;
        }
        let exact = self.fault_generation.load(Ordering::Relaxed) == sequence.get()
            && PortalGrantWindow::decode(core::array::from_fn(|i| {
                self.window[i].load(Ordering::Relaxed)
            }))
            .is_some_and(|window| {
                window.operation.mm.raw() == mm && window.operation.sequence == sequence
            });
        self.state
            .store(if exact { 0 } else { state }, Ordering::Release);
        exact
    }
    /// Withdraw the exact selection of `mm` stamped `sequence` from a
    /// request's reply slot, when the ring drops the reply before the host
    /// took it (#3422). `true` only for the one withdrawal of a selection
    /// still there: a host take or an earlier withdrawal leaves `false`.
    pub fn withdraw_bound_selection(&self, mm: u64, sequence: NonZeroU64) -> bool {
        self.withdraw_lane_selection(mm, sequence)
    }
    /// Move this lane's exact selection stamped `sequence` into `into`, the
    /// fault request's own reply slot, leaving the lane empty. Both slots are
    /// reserved while the words move, so neither a host intake nor a
    /// successor publication can observe half a selection.
    fn transfer_native_selection(&self, into: &PortalGrantSlot, sequence: NonZeroU64) -> bool {
        let state = self.state.load(Ordering::Acquire);
        if !matches!(state, 3 | 4 | Self::PREPARED_SELECTION_STATE)
            || self
                .state
                .compare_exchange(state, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return false;
        }
        let words: [u64; 13] = core::array::from_fn(|i| self.window[i].load(Ordering::Relaxed));
        // The state CAS above reserved this lane; its words were published with this generation (lane_selection decoded them).
        let exact = self.fault_generation.load(Ordering::Relaxed) == sequence.get();
        if !exact
            || into
                .state
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            self.state.store(state, Ordering::Release);
            return false;
        }
        for (word, value) in into.window.iter().zip(words) {
            word.store(value, Ordering::Relaxed);
        }
        into.fault_generation
            .store(sequence.get(), Ordering::Relaxed);
        into.state.store(state, Ordering::Release);
        self.state.store(0, Ordering::Release);
        true
    }
    /// Read-only diagnostic view of this lane slot: its protocol state, the
    /// stamped request generation and, when it decodes, the stamped window.
    /// Grants no authority; a refused intake reports it with real values.
    pub fn selection_snapshot(&self) -> (u64, u64, Option<PortalGrantWindow>) {
        let state = self.state.load(Ordering::Acquire);
        let generation = self.fault_generation.load(Ordering::Relaxed);
        let window = PortalGrantWindow::decode(core::array::from_fn(|i| {
            self.window[i].load(Ordering::Relaxed)
        }));
        (state, generation, window)
    }
    /// Transfer only the selection stamped into the retained native request.
    pub(crate) fn take_native_fault_selection<
        P: core::ops::Deref<Target = crate::service::ServiceCell>,
    >(
        &self,
        ticket: &crate::service::ServiceTicket<P>,
    ) -> Result<Option<crate::service::ServiceFaultSupply>, crate::service::ServiceError> {
        use crate::service::{ServiceError, ServiceFaultSupply, ServiceOperation};
        let request = ticket.request();
        let ServiceOperation::Fault(fault) = request.operation else {
            return Ok(None);
        };
        let state = self.state.load(Ordering::Acquire);
        let Some(sequence) = request.fault_sequence else {
            return if state == 0 {
                Ok(None)
            } else {
                Err(ServiceError::Stale)
            };
        };
        if !matches!(state, 3 | 4 | Self::PREPARED_SELECTION_STATE) {
            return Err(ServiceError::Stale);
        }
        self.state
            .compare_exchange(state, 1, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| ServiceError::Stale)?;
        // Reservation excludes publication and reclamation while the stamp and
        // payload are checked, including ABA through a same-MM/page successor.
        let selected = PortalGrantWindow::decode(core::array::from_fn(|i| {
            self.window[i].load(Ordering::Relaxed)
        }))
        .filter(|window| {
            window.operation.sequence == sequence
                && self.fault_generation.load(Ordering::Relaxed) == sequence.get()
                && window.operation.mm == request.identity.birth.mm.mm()
                && window.operation.carrier == request.identity.birth.mm.carrier()
                && window.operation.incarnation == request.identity.birth.mm.incarnation()
                && window.fault_page == fault.address.raw() & !4095
        });
        let Some(window) = selected else {
            self.state.store(state, Ordering::Release);
            return Err(ServiceError::Stale);
        };
        self.state.store(0, Ordering::Release);
        Ok(Some(if state == Self::PREPARED_SELECTION_STATE {
            ServiceFaultSupply::Prepared(window)
        } else if state == 4 {
            ServiceFaultSupply::Cow(window)
        } else {
            ServiceFaultSupply::Backing(window)
        }))
    }
    /// Consume the exact demand only after its replacement loan is published.
    /// Reservation (state 1) excludes publication and every other take while
    /// the stamped generation and window are compared, so a same-MM/page
    /// successor can never be consumed in this one's place.
    pub fn take_cow_fault_selection(&self, window: PortalGrantWindow) -> bool {
        if self
            .state
            .compare_exchange(4, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        let exact = self.fault_generation.load(Ordering::Relaxed)
            == window.operation.sequence.get()
            && PortalGrantWindow::decode(core::array::from_fn(|i| {
                self.window[i].load(Ordering::Relaxed)
            })) == Some(window);
        self.state
            .store(if exact { 0 } else { 4 }, Ordering::Release);
        exact
    }
    /// Publish `window` as this lane's copy-on-write demand and lease it to
    /// the lane across the carrier's crossing. The lease is linear:
    /// [`CowSelectionLease::settle`] ends it as taken or withdrawn, and
    /// dropping it on any other path, an unwind included, withdraws exactly
    /// this selection, so a selection the carrier did not serve is never left
    /// for a later request on this CPU (#3040). The caller is the publishing
    /// lane, which exclusively owns this slot while it holds the lease. A
    /// valid demand that meets an occupied slot is `SlotOccupied`
    /// (contention); only a window that is no single-page demand is
    /// `Invalid`.
    pub fn lease_cow_selection(
        &self,
        window: PortalGrantWindow,
    ) -> Result<CowSelectionLease<'_>, CowLeaseRefusal> {
        // Decided from the window alone, before the slot is touched: a valid
        // demand that does not publish met an occupied slot, which is
        // contention, never a caller bug.
        if !Self::is_cow_demand(window) {
            return Err(CowLeaseRefusal::Invalid);
        }
        if self.publish_cow_fault_selection(window.operation.sequence.get(), window) {
            Ok(CowSelectionLease { slot: self, window })
        } else {
            Err(CowLeaseRefusal::SlotOccupied)
        }
    }
    /// A single-page physical replacement demand: the only window a COW
    /// selection may carry.
    fn is_cow_demand(window: PortalGrantWindow) -> bool {
        window.valid()
            && window.host_backing.is_none()
            && window.range.len() == 4096
            && window.range.start() == window.fault_page
    }
    /// Lease the copy-on-write selection this lane already published for
    /// `mm`'s page at `address` (an EL0 fault's selection), on the same
    /// terms as [`Self::lease_cow_selection`].
    pub fn adopt_cow_selection(&self, mm: u64, address: u64) -> Option<CowSelectionLease<'_>> {
        let (generation, window) = self.pending_cow_fault_selection(mm, address)?;
        (generation == window.operation.sequence.get())
            .then_some(CowSelectionLease { slot: self, window })
    }
    /// Ask the carrier for `window`'s copy-on-write replacement through the
    /// lane's synchronous supply crossing, leaving this slot empty on every
    /// outcome (#3040): the lane leases its selection, crosses, and settles
    /// the lease, which withdraws a supply the carrier did not take.
    pub fn supply_cow_selection<E>(
        &self,
        window: PortalGrantWindow,
        cross: impl FnOnce() -> Result<(), E>,
    ) -> Result<(), CowSupplyRefusal<E>> {
        let lease = self
            .lease_cow_selection(window)
            .map_err(|refusal| match refusal {
                CowLeaseRefusal::SlotOccupied => CowSupplyRefusal::SlotOccupied,
                CowLeaseRefusal::Invalid => CowSupplyRefusal::Invalid,
            })?;
        let crossed = cross();
        match (lease.settle(), crossed) {
            (CowSettlement::Taken, Ok(())) => Ok(()),
            (CowSettlement::Withdrawn, crossed) => Err(CowSupplyRefusal::Unserved(crossed.err())),
            // Taken while the crossing refused, or replaced under the lane:
            // the slot no longer names this lane's request.
            (CowSettlement::Taken | CowSettlement::Lost, _) => Err(CowSupplyRefusal::Lost),
        }
    }
    pub fn fault_selection(
        &self,
        mm_key: u64,
        request_generation: u64,
    ) -> Option<PortalGrantWindow> {
        if self.state.load(Ordering::Acquire) != 3
            || self.fault_generation.load(Ordering::Relaxed) != request_generation
        {
            return None;
        }
        let window = PortalGrantWindow::decode(core::array::from_fn(|i| {
            self.window[i].load(Ordering::Relaxed)
        }))?;
        (window.operation.mm.raw() == mm_key).then_some(window)
    }
    /// Observe a selected window for stopped native-service file preparation.
    /// This grants no service, MM or backing authority; intake claims the exact
    /// ticket and takes this same window before any physical publication.
    pub fn pending_fault_selection_for_mm(
        &self,
        mm: super::ReservationMm,
    ) -> Option<(u64, PortalGrantWindow)> {
        if self.state.load(Ordering::Acquire) != 3 {
            return None;
        }
        let generation = self.fault_generation.load(Ordering::Relaxed);
        let window = self.fault_selection(mm.raw(), generation)?;
        Some((generation, window))
    }

    /// The demand this lane published for `mm`, a missing page (backing) or
    /// a write the live leaf refuses (copy-on-write), named by its selection
    /// and not by a caller's address: a copy that spans two pages selects
    /// the page it needs, which may be the later one (#2976). Grants no
    /// authority; intake claims the exact ticket and takes this same window.
    pub fn pending_native_demand(&self, mm: u64) -> Option<(u64, PortalGrantWindow, NativeDemand)> {
        let generation = self.fault_generation.load(Ordering::Relaxed);
        match self.state.load(Ordering::Acquire) {
            3 => self
                .fault_selection(mm, generation)
                .map(|window| (generation, window, NativeDemand::Backing)),
            4 => PortalGrantWindow::decode(core::array::from_fn(|i| {
                self.window[i].load(Ordering::Relaxed)
            }))
            .filter(|window| window.operation.mm.raw() == mm)
            .map(|window| (generation, window, NativeDemand::Cow)),
            _ => None,
        }
    }
    /// Withdraw this MM's exact lane selection, including prepared backing.
    /// Returns true only for the caller responsible for releasing its count.
    #[must_use]
    pub fn withdraw_native_demand(&self, mm: u64, request_generation: u64) -> bool {
        NonZeroU64::new(request_generation)
            .is_some_and(|sequence| self.withdraw_lane_selection(mm, sequence))
    }

    pub fn pending_fault_selection(
        &self,
        mm_key: u64,
        fault_va: u64,
    ) -> Option<(u64, PortalGrantWindow)> {
        self.pending_fault_selection_for_mm(super::ReservationMm::new(mm_key)?)
            .filter(|(_, window)| window.fault_page == fault_va & !4095)
    }
    fn claim_pending_fault_selection(
        &self,
        window: PortalGrantWindow,
        request_generation: u64,
    ) -> Option<u64> {
        let state = loop {
            let state = self.state.load(Ordering::Acquire);
            if !matches!(state, 3 | Self::PREPARED_SELECTION_STATE) {
                return None;
            }
            if self
                .state
                .compare_exchange(state, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break state;
            }
        };
        let matches = self.fault_generation.load(Ordering::Relaxed) == request_generation
            && PortalGrantWindow::decode(core::array::from_fn(|i| {
                self.window[i].load(Ordering::Relaxed)
            })) == Some(window);
        if !matches {
            self.state.store(state, Ordering::Release);
            return None;
        }
        Some(state)
    }
    pub fn cancel_fault_selection(
        &self,
        window: PortalGrantWindow,
        request_generation: u64,
    ) -> bool {
        if self
            .claim_pending_fault_selection(window, request_generation)
            .is_none()
        {
            return false;
        }
        self.state.store(0, Ordering::Release);
        true
    }
    /// Complete a pending fault selection with a typed owner wait that travels
    /// through the grant slot (`ReservationPool`, `Reservations`, or
    /// `PendingEdit`), keeping the slot's window identity until the faulting
    /// ring lane consumes it with [`Self::take_owner_wait`]. `Editor` waits
    /// cancel the selection instead.
    pub fn complete_owner_wait(
        &self,
        window: PortalGrantWindow,
        request_generation: u64,
        wait: crate::PortalOwnerWait,
    ) -> bool {
        let state = match wait.cause() {
            crate::PortalWaitCause::ReservationPool => Self::POOL_WAIT_STATE,
            crate::PortalWaitCause::Reservations | crate::PortalWaitCause::PendingEdit => {
                Self::OWNER_WAIT_STATE_BASE + wait.cause().encode()
            }
            _ => return false,
        };
        let handle = wait.handle();
        if handle.carrier() != window.operation.carrier
            || handle.mm() != window.operation.mm
            || handle.incarnation() != window.operation.incarnation
            || self
                .claim_pending_fault_selection(window, request_generation)
                .is_none()
        {
            return false;
        }
        self.fault_generation
            .store(wait.revision(), Ordering::Relaxed);
        self.state.store(state, Ordering::Release);
        true
    }
    /// Complete a pending fault selection with a reservation-pool wait (a
    /// temporary carrier table shortage, #3017), keeping the slot's window
    /// identity until the faulting ring lane consumes it with
    /// [`Self::take_pool_wait`]. Only that one cause travels this way: an
    /// Editor wait cancels the selection instead.
    pub fn complete_pool_wait(
        &self,
        window: PortalGrantWindow,
        request_generation: u64,
        wait: crate::PortalOwnerWait,
    ) -> bool {
        wait.cause() == crate::PortalWaitCause::ReservationPool
            && self.complete_owner_wait(window, request_generation, wait)
    }
    /// Consume a typed owner wait published by [`Self::complete_owner_wait`]
    /// (including [`Self::complete_pool_wait`]) for this exact MM and fault
    /// page, and return this slot to idle (`0`).
    pub fn take_owner_wait(&self, mm_key: u64, fault_va: u64) -> Option<crate::PortalOwnerWait> {
        let state = self.state.load(Ordering::Acquire);
        let cause = if state == Self::POOL_WAIT_STATE {
            crate::PortalWaitCause::ReservationPool
        } else {
            let encoded = state.checked_sub(Self::OWNER_WAIT_STATE_BASE)?;
            match crate::PortalWaitCause::decode(encoded)? {
                cause @ (crate::PortalWaitCause::Reservations
                | crate::PortalWaitCause::PendingEdit) => cause,
                _ => return None,
            }
        };
        self.state
            .compare_exchange(state, 1, Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        let selected = PortalGrantWindow::decode(core::array::from_fn(|i| {
            self.window[i].load(Ordering::Relaxed)
        }))
        .filter(|window| {
            window.operation.mm.raw() == mm_key && window.fault_page == fault_va & !4095
        });
        let Some(window) = selected else {
            self.state.store(state, Ordering::Release);
            return None;
        };
        let revision = self.fault_generation.load(Ordering::Relaxed);
        // SAFETY: `complete_owner_wait` matched the wait's handle against
        // `window.operation.{carrier, mm, incarnation}` before publishing it.
        let handle = unsafe {
            crate::El1MmHandle::from_admitted_owner(
                window.operation.carrier,
                window.operation.mm,
                window.operation.incarnation,
            )
        };
        self.state.store(0, Ordering::Release);
        Some(crate::PortalOwnerWait::from_slot(handle, cause, revision))
    }
    /// Consume a reservation-pool wait published by
    /// [`Self::complete_pool_wait`] for this exact MM and fault page, and
    /// return this slot to idle (`0`).
    pub fn take_pool_wait(&self, mm_key: u64, fault_va: u64) -> Option<crate::PortalOwnerWait> {
        if self.state.load(Ordering::Acquire) != Self::POOL_WAIT_STATE {
            return None;
        }
        self.take_owner_wait(mm_key, fault_va)
    }
    /// Mark a pending fault selection terminally refused for backing capacity
    /// so the faulting ring lane delivers `SIGSEGV` and resets the slot.
    pub fn refuse_fault_selection(
        &self,
        window: PortalGrantWindow,
        request_generation: u64,
    ) -> bool {
        if self
            .claim_pending_fault_selection(window, request_generation)
            .is_none()
        {
            return false;
        }
        self.state
            .store(Self::REFUSED_SELECTION_STATE, Ordering::Release);
        true
    }
    /// Consume a terminal backing-capacity refusal published by
    /// [`Self::refuse_fault_selection`] and return this slot to idle (`0`).
    pub fn take_refused_fault_selection(&self, mm_key: u64, fault_va: u64) -> bool {
        if self
            .state
            .compare_exchange(
                Self::REFUSED_SELECTION_STATE,
                1,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return false;
        }
        let matches = PortalGrantWindow::decode(core::array::from_fn(|i| {
            self.window[i].load(Ordering::Relaxed)
        }))
        .is_some_and(|window| {
            window.operation.mm.raw() == mm_key && window.fault_page == fault_va & !4095
        });
        if !matches {
            self.state
                .store(Self::REFUSED_SELECTION_STATE, Ordering::Release);
            return false;
        }
        self.state.store(0, Ordering::Release);
        true
    }
    #[doc(hidden)]
    pub fn enter_writing_for_test(&self) -> bool {
        self.state
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
    #[doc(hidden)]
    pub fn abort_writing_for_test(&self) {
        self.state.store(0, Ordering::Release);
    }
    pub fn has_outstanding_for(&self, mm_key: u64) -> bool {
        let state = self.state.load(Ordering::Acquire);
        state != 0
            && (state == 1
                || PortalGrantWindow::decode(core::array::from_fn(|i| {
                    self.window[i].load(Ordering::Relaxed)
                }))
                .is_none_or(|window| window.operation.mm.raw() == mm_key))
    }
    pub fn submit(&self, window: PortalGrantWindow, txn: &DescriptorTxn) -> bool {
        self.submit_with_trace(window, txn, false)
    }

    pub fn submit_with_trace(
        &self,
        window: PortalGrantWindow,
        txn: &DescriptorTxn,
        trace: bool,
    ) -> bool {
        if !window.valid() || txn.id.mm_key.get() != window.operation.mm.raw() || {
            let state = self.state.load(Ordering::Acquire);
            let selected = matches!(state, 3 | Self::PREPARED_SELECTION_STATE)
                && PortalGrantWindow::decode(core::array::from_fn(|i| {
                    self.window[i].load(Ordering::Relaxed)
                })) == Some(window);
            (!selected && state != 0)
                || self
                    .state
                    .compare_exchange(state, 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
        } {
            return false;
        }
        if !self.descriptor.submit_with_grant_trace(txn, trace) {
            self.state.store(0, Ordering::Release);
            return false;
        }
        for (word, value) in self.window.iter().zip(window.words()) {
            word.store(value, Ordering::Relaxed);
        }
        self.state.store(2, Ordering::Release);
        true
    }
    pub fn window(&self) -> Option<PortalGrantWindow> {
        if self.state.load(Ordering::Acquire) != 2 {
            return None;
        }
        PortalGrantWindow::decode(core::array::from_fn(|i| {
            self.window[i].load(Ordering::Relaxed)
        }))
    }
    /// The caller validates this slot's window under the exact MM editor before
    /// passing this isolated slot to the existing descriptor executor.
    pub fn descriptor(&self) -> &DescriptorTxnSlot {
        &self.descriptor
    }
    pub fn withdraw(&self, window: PortalGrantWindow, txn: &DescriptorTxn) -> bool {
        if self.window() != Some(window) || !self.descriptor.withdraw(txn.id) {
            return false;
        }
        self.state.store(0, Ordering::Release);
        true
    }
    /// Inspect an exact receipt without returning the transport to IDLE.
    /// The serialized native publication owner settles physical and table
    /// custody before calling take_receipt to acknowledge it.
    pub fn inspect_receipt(
        &self,
        window: PortalGrantWindow,
        txn: &DescriptorTxn,
    ) -> Option<DescriptorReceipt> {
        (self.window() == Some(window)).then(|| self.descriptor.inspect_receipt(txn.id))?
    }
    pub fn inspect_receipt_with_trace(
        &self,
        window: PortalGrantWindow,
        txn: &DescriptorTxn,
    ) -> Option<(DescriptorReceipt, Option<GrantRefusalTrace>)> {
        (self.window() == Some(window))
            .then(|| self.descriptor.inspect_receipt_with_grant_trace(txn.id))?
    }

    pub fn take_receipt_with_trace(
        &self,
        window: PortalGrantWindow,
        txn: &DescriptorTxn,
    ) -> Option<(DescriptorReceipt, Option<GrantRefusalTrace>)> {
        self.consume_receipt(window, || {
            self.descriptor.take_receipt_with_grant_trace(txn.id)
        })
    }

    pub fn take_receipt(
        &self,
        window: PortalGrantWindow,
        txn: &DescriptorTxn,
    ) -> Option<DescriptorReceipt> {
        self.consume_receipt(window, || self.descriptor.take_receipt(txn.id))
    }

    fn consume_receipt<T>(
        &self,
        window: PortalGrantWindow,
        take: impl FnOnce() -> Option<T>,
    ) -> Option<T> {
        if self.window() != Some(window) {
            return None;
        }
        let receipt = take()?;
        self.state.store(0, Ordering::Release);
        Some(receipt)
    }
}

/// Borrowed transport views, with no reservation or grant authority of their own.
pub trait GrantSlotVenue {
    fn carrier(&self) -> Option<core::num::NonZeroU64>;
    fn grant(&self, slot: usize) -> Option<&PortalGrantSlot>;
}

// Literal wire layout captured from 3fd7862be on a 64-bit host.
// Keep these values fixed when moving the shared kernel implementation.
#[cfg(test)]
mod layout_manifest {
    extern crate std;

    use super::*;
    use core::mem::{align_of, offset_of, size_of};

    macro_rules! field {
        ($record:ty, $field:ident, $ty:ty, $offset:literal, $size:literal, $align:literal) => {
            // Type-check the manifest's field type without constructing a record.
            let _ = |record: &$record| {
                let _: &$ty = &record.$field;
            };
            assert_eq!(
                (
                    offset_of!($record, $field),
                    size_of::<$ty>(),
                    align_of::<$ty>()
                ),
                ($offset, $size, $align),
                concat!(stringify!($record), "::", stringify!($field))
            );
        };
    }

    /// #3398 review P2: an unbound lane selection is withdrawn on drop in
    /// every selection state the lane publishes and releases its count.
    #[test]
    fn a_dropped_lane_selection_withdraws_every_kind() {
        let window =
            PortalGrantWindow::decode([1, 77, 2, 3, 4, 0x4000, 0x5000, 3, 0x4000, 0, 0, 0, 0])
                .unwrap();
        let sequence = core::num::NonZeroU64::new(3).unwrap();
        for publish in [
            PortalGrantSlot::publish_fault_selection,
            PortalGrantSlot::publish_cow_fault_selection,
            PortalGrantSlot::publish_prepared_fault_selection,
        ] {
            let slot = PortalGrantSlot::new();
            assert!(publish(&slot, 3, window));
            let state = slot.selection_snapshot().0;
            let mm = NonZeroU64::new(77).unwrap();
            let releases = core::cell::Cell::new(0);
            drop(
                slot.lane_selection(mm, sequence, &|released| {
                    assert_eq!(released, mm);
                    releases.set(releases.get() + 1);
                })
                .expect("the lane's own selection"),
            );
            assert_eq!(releases.get(), 1);
            assert_eq!(
                slot.selection_snapshot().0,
                0,
                "state {state} left published"
            );
        }
    }

    /// #2976: a copy's COW demand that admission refused (or whose
    /// operation ended) is withdrawn exactly, so the CPU's next publication
    /// meets an empty slot: "Busy once, then success". A demand of another
    /// request is left. Withdrawing only a backing demand (state 3) leaves the
    /// COW demand published, and the rerun's publication then fails forever.
    #[test]
    fn withdrawn_cow_demand_frees_the_slot_for_the_rerun() {
        let window =
            PortalGrantWindow::decode([1, 77, 2, 3, 4, 0x4000, 0x5000, 3, 0x4000, 0, 0, 0, 0])
                .unwrap();
        let slot = PortalGrantSlot::new();
        assert!(slot.publish_cow_fault_selection(3, window));
        assert_eq!(
            slot.pending_native_demand(77),
            Some((3, window, NativeDemand::Cow))
        );
        // Another MM, or another request's stamp, withdraws nothing.
        assert!(!slot.withdraw_native_demand(78, 3));
        assert!(!slot.withdraw_native_demand(77, 4));
        assert!(
            !slot.publish_cow_fault_selection(3, window),
            "slot still held"
        );
        // The exact request's withdrawal empties the slot; the rerun publishes.
        assert!(slot.withdraw_native_demand(77, 3));
        assert_eq!(slot.selection_snapshot().0, 0);
        assert!(slot.publish_cow_fault_selection(3, window));
        assert!(slot.take_cow_fault_selection(window));
        // A backing demand is withdrawn by the same call.
        assert!(slot.publish_fault_selection(3, window));
        assert_eq!(
            slot.pending_native_demand(77),
            Some((3, window, NativeDemand::Backing))
        );
        assert!(slot.withdraw_native_demand(77, 3));
        assert_eq!(slot.selection_snapshot().0, 0);
    }

    /// #2976: the demand is named by the selected page, not the caller's
    /// address, so a copy that straddles into a later page finds it.
    #[test]
    fn native_demand_names_the_selected_page() {
        let window =
            PortalGrantWindow::decode([1, 77, 2, 3, 4, 0x4000, 0x5000, 3, 0x4000, 0, 0, 0, 0])
                .unwrap();
        let slot = PortalGrantSlot::new();
        assert!(slot.publish_cow_fault_selection(3, window));
        // A copy that starts on the page before still names this demand.
        assert!(slot.pending_cow_fault_selection(77, 0x3ff8).is_none());
        let (_, selected, _) = slot.pending_native_demand(77).unwrap();
        assert_eq!(selected.fault_page, 0x4000);
        assert!(slot.withdraw_native_demand(77, 3));
    }

    #[test]
    fn cow_selection_is_distinct_exact_and_consumed_once() {
        let window =
            PortalGrantWindow::decode([1, 77, 2, 3, 4, 0x4000, 0x5000, 3, 0x4000, 0, 0, 0, 0])
                .unwrap();
        let slot = PortalGrantSlot::new();
        assert!(slot.publish_cow_fault_selection(3, window));
        assert!(slot.pending_fault_selection(77, 0x4003).is_none());
        assert_eq!(
            slot.pending_cow_fault_selection(77, 0x4003),
            Some((3, window))
        );
        assert!(slot.pending_cow_fault_selection(78, 0x4003).is_none());
        assert!(slot.pending_cow_fault_selection(77, 0x5000).is_none());
        let mut stale = window;
        stale.operation.incarnation = core::num::NonZeroU64::new(9).unwrap();
        assert!(!slot.take_cow_fault_selection(stale));
        assert!(slot.take_cow_fault_selection(window));
        assert!(!slot.take_cow_fault_selection(window));
        assert!(slot.publish_fault_selection(4, window));
        assert!(slot.pending_cow_fault_selection(77, 0x4000).is_none());
        assert_eq!(slot.pending_fault_selection(77, 0x4000), Some((4, window)));
    }

    /// #3040: a lane withdraws only the selection stamped for its own
    /// request. A same-window selection stamped with another request
    /// generation belongs to someone else and must stay published.
    #[test]
    fn cow_take_leaves_a_selection_stamped_for_another_request() {
        let window =
            PortalGrantWindow::decode([1, 77, 2, 3, 4, 0x4000, 0x5000, 3, 0x4000, 0, 0, 0, 0])
                .unwrap();
        let slot = PortalGrantSlot::new();
        let other = window.operation.sequence.get() + 1;
        assert!(slot.publish_cow_fault_selection(other, window));
        assert!(
            !slot.take_cow_fault_selection(window),
            "a take by window alone consumed another request's selection"
        );
        assert_eq!(
            slot.pending_cow_fault_selection(77, 0x4000),
            Some((other, window))
        );
    }

    /// #3040: a leased COW selection ends only by the carrier's
    /// exact take; every other end of the lease, an unwind included,
    /// withdraws exactly that selection and leaves a successor alone.
    #[test]
    fn cow_selection_lease_is_withdrawn_unless_the_carrier_takes_it() {
        let window =
            PortalGrantWindow::decode([1, 77, 2, 3, 4, 0x4000, 0x5000, 3, 0x4000, 0, 0, 0, 0])
                .unwrap();
        let (mm, page) = (window.operation.mm.raw(), window.fault_page);
        let slot = PortalGrantSlot::new();
        let idle = |slot: &PortalGrantSlot| slot.selection_snapshot().0 == 0;

        // Dropped: withdrawn.
        let lease = slot.lease_cow_selection(window).unwrap();
        assert_eq!(lease.window(), window);
        assert_eq!(
            slot.pending_cow_fault_selection(mm, page),
            Some((window.operation.sequence.get(), window))
        );
        // The lane's slot holds one selection at a time.
        assert!(matches!(
            slot.lease_cow_selection(window),
            Err(CowLeaseRefusal::SlotOccupied)
        ));
        drop(lease);
        assert!(idle(&slot));

        // Unwound through the crossing: withdrawn.
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _lease = slot.lease_cow_selection(window).unwrap();
            panic!("crossing unwound");
        }));
        assert!(unwound.is_err());
        assert!(idle(&slot));

        // Unserved after the crossing: settling withdraws it.
        let lease = slot.lease_cow_selection(window).unwrap();
        assert!(!idle(&slot));
        assert_eq!(lease.settle(), CowSettlement::Withdrawn);
        assert!(idle(&slot));

        // A reservation in progress on the lane's slot when it settles is a
        // broken invariant (the lane owns its slot while leased): Lost, and
        // the settlement touches nothing, so the reserver's own outcome
        // stands.
        let lease = slot.lease_cow_selection(window).unwrap();
        slot.state.store(1, Ordering::Release);
        assert_eq!(lease.settle(), CowSettlement::Lost);
        assert_eq!(slot.selection_snapshot().0, 1);
        slot.state.store(4, Ordering::Release);
        assert!(slot.take_cow_fault_selection(window));
        assert!(idle(&slot));

        // Taken by the carrier: consumed, nothing to withdraw.
        let lease = slot.lease_cow_selection(window).unwrap();
        assert!(slot.take_cow_fault_selection(window));
        assert!(matches!(lease.settle(), CowSettlement::Taken));
        assert!(idle(&slot));

        // Replaced under the lane: lost, and the successor stays.
        let lease = slot.lease_cow_selection(window).unwrap();
        assert!(slot.take_cow_fault_selection(window));
        assert!(slot.publish_fault_selection(9, window));
        assert!(matches!(lease.settle(), CowSettlement::Lost));
        assert_eq!(slot.pending_fault_selection(mm, page), Some((9, window)));
        assert!(slot.cancel_fault_selection(window, 9));

        // A dropped lease never consumes a same-page successor of another
        // generation.
        let lease = slot.lease_cow_selection(window).unwrap();
        assert!(slot.take_cow_fault_selection(window));
        let mut successor = window;
        successor.operation.sequence = core::num::NonZeroU64::new(5).unwrap();
        assert!(slot.publish_cow_fault_selection(5, successor));
        drop(lease);
        assert_eq!(
            slot.pending_cow_fault_selection(mm, page),
            Some((5, successor))
        );
        assert!(slot.take_cow_fault_selection(successor));

        // Adopting an EL0 fault's published selection: the same terms.
        assert!(slot.publish_cow_fault_selection(window.operation.sequence.get(), window));
        assert!(slot.adopt_cow_selection(mm + 1, page).is_none());
        assert!(slot.adopt_cow_selection(mm, page + 4096).is_none());
        drop(slot.adopt_cow_selection(mm, page + 3).unwrap());
        assert!(idle(&slot));
        // A selection stamped with another generation is not the lane's.
        assert!(slot.publish_cow_fault_selection(window.operation.sequence.get() + 1, window));
        assert!(slot.adopt_cow_selection(mm, page).is_none());
        assert!(!slot.take_cow_fault_selection(window));
        assert!(!idle(&slot));

        // Not a single-page demand: nothing published.
        let fresh = PortalGrantSlot::new();
        let mut invalid = window;
        invalid.fault_page += 4096;
        assert!(matches!(
            fresh.lease_cow_selection(invalid),
            Err(CowLeaseRefusal::Invalid)
        ));
        assert!(idle(&fresh));
        // The refusal is decided by the window, never by the slot's state:
        // an invalid window against an occupied slot is still Invalid, and
        // a valid one is contention.
        assert!(fresh.publish_fault_selection(9, window));
        assert!(matches!(
            fresh.lease_cow_selection(invalid),
            Err(CowLeaseRefusal::Invalid)
        ));
        assert!(matches!(
            fresh.lease_cow_selection(window),
            Err(CowLeaseRefusal::SlotOccupied)
        ));
        assert_eq!(fresh.pending_fault_selection(mm, page), Some((9, window)));
    }

    #[test]
    fn fault_wait_and_refused_selection_preserve_identity_and_consume_once() {
        let window =
            PortalGrantWindow::decode([1, 77, 2, 3, 4, 0x4000, 0x5000, 3, 0x4000, 0, 0, 0, 0])
                .unwrap();
        let slot = PortalGrantSlot::new();
        assert!(slot.publish_fault_selection(3, window));
        // SAFETY: test fixture matches window.operation identity.
        let handle = unsafe {
            crate::El1MmHandle::from_admitted_owner(
                window.operation.carrier,
                window.operation.mm,
                window.operation.incarnation,
            )
        };
        let wait = crate::PortalOwnerWait::reservation_pool(handle, 0xdead_beef_cafe_1234);
        assert!(!slot.complete_pool_wait(window, 99, wait));
        assert!(
            !slot.complete_pool_wait(window, 3, crate::PortalOwnerWait::host_readiness(handle, 1)),
            "only a reservation-pool wait travels through the grant slot"
        );
        assert!(slot.complete_pool_wait(window, 3, wait));
        assert!(slot.has_outstanding_for(77));
        assert!(!slot.has_outstanding_for(78));
        assert!(slot.take_pool_wait(78, 0x4003).is_none());
        assert!(slot.take_pool_wait(77, 0x5000).is_none());
        assert_eq!(slot.take_pool_wait(77, 0x4003), Some(wait));
        assert!(slot.take_pool_wait(77, 0x4003).is_none());
        assert!(!slot.has_outstanding_for(77));

        assert!(slot.publish_fault_selection(5, window));
        assert!(!slot.refuse_fault_selection(window, 99));
        assert!(slot.refuse_fault_selection(window, 5));
        assert!(slot.has_outstanding_for(77));
        assert!(!slot.take_refused_fault_selection(78, 0x4003));
        assert!(!slot.take_refused_fault_selection(77, 0x5000));
        assert!(slot.take_refused_fault_selection(77, 0x4003));
        assert!(!slot.take_refused_fault_selection(77, 0x4003));
        assert!(!slot.has_outstanding_for(77));
    }

    #[test]
    fn owner_wait_round_trips_and_rejects_unlisted_causes() {
        let window =
            PortalGrantWindow::decode([1, 77, 2, 3, 4, 0x4000, 0x5000, 3, 0x4000, 0, 0, 0, 0])
                .unwrap();
        let slot = PortalGrantSlot::new();
        // SAFETY: test fixture matches window.operation identity.
        let handle = unsafe {
            crate::El1MmHandle::from_admitted_owner(
                window.operation.carrier,
                window.operation.mm,
                window.operation.incarnation,
            )
        };
        assert!(slot.publish_fault_selection(7, window));
        for rejected in [
            crate::PortalWaitCause::Editor,
            crate::PortalWaitCause::Gate,
            crate::PortalWaitCause::Metadata,
            crate::PortalWaitCause::HostReadiness,
            crate::PortalWaitCause::Selection,
            crate::PortalWaitCause::Transfer,
        ] {
            let wait = crate::PortalOwnerWait::from_slot(handle, rejected, 0x8000_0000_0000_0001);
            assert!(
                !slot.complete_owner_wait(window, 7, wait),
                "unlisted cause {rejected:?} must not travel through PortalGrantSlot"
            );
        }
        assert!(slot.pending_fault_selection(77, 0x4000).is_some());
        assert!(slot.cancel_fault_selection(window, 7));

        for (step, cause) in [
            crate::PortalWaitCause::ReservationPool,
            crate::PortalWaitCause::Reservations,
            crate::PortalWaitCause::PendingEdit,
        ]
        .into_iter()
        .enumerate()
        {
            let generation = 10 + step as u64;
            let revision = 0x8000_0000_cafe_0000 | (step as u64 + 1);
            assert!(slot.publish_fault_selection(generation, window));
            let wait = crate::PortalOwnerWait::from_slot(handle, cause, revision);
            assert!(!slot.complete_owner_wait(window, generation + 1, wait));
            assert!(slot.complete_owner_wait(window, generation, wait));
            assert!(slot.has_outstanding_for(77));
            assert!(!slot.has_outstanding_for(78));
            assert!(slot.take_owner_wait(78, 0x4003).is_none());
            assert!(slot.take_owner_wait(77, 0x5000).is_none());
            if cause != crate::PortalWaitCause::ReservationPool {
                assert!(
                    slot.take_pool_wait(77, 0x4003).is_none(),
                    "take_pool_wait must not consume non-pool cause {cause:?}"
                );
            }
            assert_eq!(slot.take_owner_wait(77, 0x4003), Some(wait));
            assert!(slot.take_owner_wait(77, 0x4003).is_none());
            assert!(!slot.has_outstanding_for(77));
        }
    }

    #[test]
    fn portal_grant_slot() {
        assert_eq!(
            (size_of::<PortalGrantSlot>(), align_of::<PortalGrantSlot>()),
            (512, 64)
        );
        // Exhaustive pattern makes newly added fields require a manifest entry.
        let _ = |PortalGrantSlot {
                     state: _,
                     window: _,
                     fault_generation: _,
                     descriptor: _,
                 }: PortalGrantSlot| {};
        field!(PortalGrantSlot, state, AtomicU64, 0, 8, 8);
        field!(PortalGrantSlot, window, [AtomicU64; 13], 8, 104, 8);
        field!(PortalGrantSlot, fault_generation, AtomicU64, 112, 8, 8);
        field!(PortalGrantSlot, descriptor, DescriptorTxnSlot, 128, 384, 64);
    }
}

#[cfg(not(target_os = "none"))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for PortalGrantSlot {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                state: _,
                window: _,
                fault_generation: _,
                descriptor: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.state,
            base_offset + ::core::mem::offset_of!(Self, state) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.window,
            base_offset + ::core::mem::offset_of!(Self, window) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.fault_generation,
            base_offset + ::core::mem::offset_of!(Self, fault_generation) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.descriptor,
            base_offset + ::core::mem::offset_of!(Self, descriptor) as u64,
            sink,
        );
    }
}
