//! One MM admission, selection and prepared service transaction for both ISAs.
use super::MmError;
use crate::mm::reservation::{
    ClaimedPreparedCopy, ReservationGeometry, ReservationPolicy, Reservations,
    ResolvedReservationNodes, RootReleaseVenue, SharedReservations,
};
use crate::mm::transfer::resolver::{CowResolution, CowResolver, PreparedPageResolver};
use crate::mm::transfer::{GuestVa, SelectedChunk, TransferContinuation, ValidatedChunk};
use carrick_core_abi::PortalTransferIntent as TransferIntent;
use carrick_core_abi::*;
use carrick_guest_arch::UserVa;
use carrick_mmu_core::aarch64::descriptor_txn::{LiveDescriptorWords, PageSpan};
use carrick_mmu_core::aarch64::{GuestPreparedCommit, LeafAccess};
use carrick_mmu_core::owner_mmu::{Aarch64Mmu, OwnerMmu, OwnerMmuRefusal};
use carrick_sched_core::{AddressSpaces, SpaceEditor};
use core::num::NonZeroU64;

/// Native wake delivery and Linux wire encoding, with no MM owner state.
pub trait OwnerVenue<
    Context: Copy + Send + Sync + zerocopy::FromZeros = carrick_sched_core::ThreadCtx,
>
{
    fn space_access(
        zone: &carrick_sched_core::ZoneTables<Context>,
        slot: carrick_sched_core::SlotId,
    ) -> carrick_sched_core::spaces::notification::SpaceAccess<'_, Context>;
    fn deliver_completion(
        zone: &carrick_sched_core::ZoneTables<Context>,
        slot: carrick_sched_core::SlotId,
        effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, Context>,
    );
    fn encode_error(error: MmError) -> u32;
    fn cancelled_copy_code() -> u32;
}

/// Independently borrowed venues; no owner state or permit is created here.
pub struct SelectionVenues<'a, R, C> {
    pub prepared: &'a mut R,
    pub cow: &'a mut C,
    pub residency: &'a FrameGrantResidencyTable,
    pub slot: u32,
}

/// At most one Linux page is fenced through a host memcpy. Bigger transfers
/// retain their byte offset and select/revalidate each next page separately.
pub const TRANSFER_CHUNK_BYTES: u64 = 4096;

pub struct MmPortal<
    'a,
    P: PinnedMetadataExtent,
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    Venue: OwnerVenue<Context>,
    B: OwnerMmu = Aarch64Mmu,
    Context: Copy + Send + Sync + zerocopy::FromZeros = carrick_sched_core::ThreadCtx,
> {
    pub backend: core::marker::PhantomData<(B, Venue)>,
    pub carrier: NonZeroU64,
    pub roots: &'a SharedReservations<Policy, Geometry>,
    pub spaces: &'a AddressSpaces,
    pub nodes: Option<&'a ResolvedReservationNodes<P, Policy, Geometry>>,
    pub zone: Option<&'a carrick_sched_core::ZoneTables<Context>>,
    #[cfg(any(test, feature = "host-test"))]
    pub vma_visits: core::sync::atomic::AtomicUsize,
}

/// Authenticated before effects, while dropping the claim can restore LIVE.
/// Publication cannot reject a prepared settlement afterward.
enum PreparedDelivery<
    'a,
    Venue: OwnerVenue<Context>,
    Context: Copy + Send + Sync + zerocopy::FromZeros,
> {
    Standalone,
    Scheduler {
        venue: core::marker::PhantomData<Venue>,
        zone: &'a carrick_sched_core::ZoneTables<Context>,
        key: carrick_sched_core::object_wait::ObjectWaitKey,
        waker: carrick_sched_core::SlotId,
    },
}
impl<Venue: OwnerVenue<Context>, Context: Copy + Send + Sync + zerocopy::FromZeros>
    PreparedDelivery<'_, Venue, Context>
{
    fn publish(self) {
        if let Self::Scheduler {
            zone, key, waker, ..
        } = self
        {
            let completion = |effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
                '_,
                Context,
            >| { Venue::deliver_completion(zone, waker, effects) };
            // SAFETY: this capability came from the exact claimed node's
            // retained PREPARE admission, before that claim was released.
            unsafe { zone.retained_object_notification(key) }
                .publish(carrick_sched_core::Waker::El1 { slot: waker }, &completion);
        }
    }
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub enum TransferStep {
    Selected(SelectedChunk),
    Supply(carrick_core_abi::PortalGrantWindow),
    CowSupply(carrick_core_abi::PortalGrantWindow),
    /// A copy-on-write found no residency slot and changed nothing. The MM
    /// editor is released: grow the table through the selection's COW
    /// resolver, then select again.
    GrowResidency,
    /// A gate/editor wait or the existing lazy FrameGrantRequest path. No
    /// root lock, editor, or physical pin survives this return.
    Suspended,
    /// The next page lies in an owed return (#3312). No root lock, editor or
    /// pin survives this return: the venue settles the MM's owed returns
    /// through its carrier, then selects again at the same offset.
    SettleOwed,
    Complete,
}

impl<
    'a,
    P: PinnedMetadataExtent,
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    Venue: OwnerVenue<Context>,
    Context: Copy + Send + Sync + zerocopy::FromZeros,
> MmPortal<'a, P, Policy, Geometry, Venue, Aarch64Mmu, Context>
{
    pub fn new(
        carrier: NonZeroU64,
        roots: &'a SharedReservations<Policy, Geometry>,
        spaces: &'a AddressSpaces,
        nodes: &'a ResolvedReservationNodes<P, Policy, Geometry>,
    ) -> Self {
        Self {
            backend: core::marker::PhantomData,
            carrier,
            roots,
            spaces,
            nodes: Some(nodes),
            zone: None,
            #[cfg(any(test, feature = "host-test"))]
            vma_visits: core::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Construct a portal bound to an active zone without pre-resolved reservation nodes.
    pub fn for_zone(
        carrier: NonZeroU64,
        roots: &'a SharedReservations<Policy, Geometry>,
        zone: &'a carrick_sched_core::ZoneTables<Context>,
    ) -> Self {
        Self {
            backend: core::marker::PhantomData,
            carrier,
            roots,
            spaces: &zone.spaces,
            nodes: None,
            zone: Some(zone),
            #[cfg(any(test, feature = "host-test"))]
            vma_visits: core::sync::atomic::AtomicUsize::new(0),
        }
    }
    /// Select descriptor geometry without reconstructing owner state.
    pub fn with_mmu<B: OwnerMmu>(
        self,
        _: B,
    ) -> MmPortal<'a, P, Policy, Geometry, Venue, B, Context> {
        MmPortal {
            backend: core::marker::PhantomData,
            carrier: self.carrier,
            roots: self.roots,
            spaces: self.spaces,
            nodes: self.nodes,
            zone: self.zone,
            #[cfg(any(test, feature = "host-test"))]
            vma_visits: self.vma_visits,
        }
    }
}
impl<
    'a,
    P: PinnedMetadataExtent,
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    Venue: OwnerVenue<Context>,
    B: OwnerMmu,
    Context: Copy + Send + Sync + zerocopy::FromZeros,
> MmPortal<'a, P, Policy, Geometry, Venue, B, Context>
{
    pub fn fork_mapping_count(
        &self,
        mm: carrick_core_abi::ReservationMm,
        worker: u32,
    ) -> Result<usize, MmError> {
        let mut root = self.root(mm, worker)?;
        let mut count = 0usize;
        root.observe_mappings(&mut |_| count += 1)?;
        Ok(count)
    }
    pub fn fork_mapping_count_for(
        &self,
        handle: El1MmHandle,
        worker: u32,
    ) -> Result<usize, MmError> {
        let pending = self.observe_wait(handle, carrick_core_abi::PortalWaitCause::PendingEdit)?;
        let mut root = self.root_for(handle, worker)?;
        if !root.fork_ready() {
            return Err(pending.map_or(MmError::Busy, MmError::Wait));
        }
        let mut count = 0usize;
        root.observe_mappings(&mut |_| count += 1)?;
        Ok(count)
    }
    pub fn child_root(
        &self,
        mm: carrick_core_abi::ReservationMm,
        worker: u32,
    ) -> Result<Reservations<'_, Policy, Geometry, Context>, MmError> {
        self.root_any(mm, worker)
    }

    /// The handle of `mm`, a fork child that was published but never opened
    /// (#3708). Fork publication admitted the child root and its release
    /// source, so a holder of the child's editor or root releases there;
    /// this handle lets a refused child-side edit name the wait to enrol on
    /// rather than a bare `Busy`. The closed-child edit itself refuses a
    /// child whose gate opened. `None` only for a source-free model fixture,
    /// which has no source to wait on.
    pub fn closed_child_handle(
        &self,
        mm: carrick_core_abi::ReservationMm,
        slot: u32,
    ) -> Result<Option<El1MmHandle>, MmError> {
        if self.zone.is_none() {
            #[cfg(any(test, feature = "host-test"))]
            return Ok(None);
            #[cfg(not(any(test, feature = "host-test")))]
            return Err(MmError::Stale);
        }
        self.admitted_handle(mm, slot).map(Some)
    }

    /// The root of the closed fork child `mm`, observing its `Reservations`
    /// source (named by `handle`, from [`Self::closed_child_handle`]) before
    /// the lock probe, as [`Self::root_for`] does for an admitted MM: a held
    /// child root answers [`MmError::Wait`] on its holder's release (#3708).
    pub fn closed_child_root(
        &self,
        mm: carrick_core_abi::ReservationMm,
        handle: Option<El1MmHandle>,
        worker: u32,
    ) -> Result<Reservations<'_, Policy, Geometry, Context>, MmError> {
        if handle.is_some_and(|handle| handle.mm() != mm) {
            return Err(MmError::Stale);
        }
        let observed = handle
            .map(|handle| {
                self.observe_wait(handle, carrick_core_abi::PortalWaitCause::Reservations)
            })
            .transpose()?
            .flatten();
        let root = self.child_root(mm, worker).map_err(|error| match error {
            MmError::Busy => observed.map_or(MmError::Busy, MmError::Wait),
            other => other,
        })?;
        if handle.is_some_and(|handle| root.incarnation().raw() != handle.incarnation().get()) {
            return Err(MmError::Stale);
        }
        Ok(root)
    }

    /// Add the production scheduler, using the same address-space authority.
    pub fn with_zone(
        mut self,
        zone: &'a carrick_sched_core::ZoneTables<Context>,
    ) -> Result<Self, MmError> {
        if !core::ptr::eq(self.spaces, &zone.spaces) {
            return Err(MmError::Stale);
        }
        self.zone = Some(zone);
        Ok(self)
    }
    pub fn prepared_wait_key(
        &self,
        handle: El1MmHandle,
    ) -> Result<carrick_sched_core::object_wait::ObjectWaitKey, MmError> {
        if handle.carrier() != self.carrier {
            return Err(MmError::Stale);
        }
        let index = self
            .spaces
            .find(handle.mm().raw())
            .ok_or(MmError::Stale)?
            .index();
        carrick_sched_core::object_wait::ObjectWaitKey::address_space(
            index,
            handle.incarnation().get(),
        )
        .ok_or(MmError::Stale)
    }
    fn prepared_delivery(
        &self,
        claim: &ClaimedPreparedCopy<'_, Policy, Geometry>,
        slot: u32,
    ) -> Result<PreparedDelivery<'_, Venue, Context>, MmError> {
        let Some(key) = claim.notification() else {
            return Ok(PreparedDelivery::Standalone);
        };
        let zone = self.zone.ok_or(MmError::Core)?;
        let waker =
            carrick_sched_core::SlotId::from_index(slot as usize).ok_or(MmError::Invalid)?;
        Ok(PreparedDelivery::Scheduler {
            venue: core::marker::PhantomData,
            zone,
            key,
            waker,
        })
    }
    /// Release semantic custody by exact atomic identity. This does not
    /// acquire the root or descriptor editor, even while either is held.
    pub fn cancel_prepared(
        &self,
        permit: carrick_core_abi::PortalPreparedPermit,
        request: carrick_core_abi::PortalTransferRequest,
        slot: u32,
    ) -> Result<(), MmError> {
        if request.operation.carrier != self.carrier
            || carrick_sched_core::SlotId::from_index(slot as usize).is_none()
        {
            return Err(MmError::Stale);
        }
        let claim = self.roots.claim_prepared(self.nodes, permit, request)?;
        let delivery = self.prepared_delivery(&claim, slot)?;
        if !claim.release() {
            return Err(MmError::Stale);
        }
        delivery.publish();
        Ok(())
    }
    pub fn space_access(
        &self,
        slot: u32,
    ) -> Result<carrick_sched_core::spaces::notification::SpaceAccess<'_, Context>, MmError> {
        if let Some(zone) = self.zone {
            let slot =
                carrick_sched_core::SlotId::from_index(slot as usize).ok_or(MmError::Invalid)?;
            return Ok(Venue::space_access(zone, slot));
        }
        #[cfg(any(test, feature = "host-test"))]
        {
            Ok(
                carrick_sched_core::spaces::notification::SpaceAccess::source_free_with_context(
                    self.spaces,
                ),
            )
        }
        #[cfg(not(any(test, feature = "host-test")))]
        Err(MmError::Stale)
    }
    /// The venue that wakes this carrier's Metadata waiters from `slot`
    /// when a node bank or residency segment window closes (#3085). A
    /// source-free (zone-less) portal has no waiters to wake.
    pub fn metadata_waiters(
        &self,
        slot: u32,
    ) -> Result<
        Option<carrick_sched_core::spaces::notification::SpaceReleaseVenue<'_, Context>>,
        MmError,
    > {
        Ok(self.space_access(slot)?.venue())
    }
    pub fn root_any(
        &self,
        mm: ReservationMm,
        slot: u32,
    ) -> Result<Reservations<'_, Policy, Geometry, Context>, MmError> {
        self.root_any_observing(mm, slot, &crate::mm::reservation::NoRootWait)
    }
    /// [`Self::root_any`], shown the holder of a held root through `wait`
    /// (which only observes: EL1 never waits for a holder). A fixture
    /// portal without a release venue shows no holder.
    pub fn root_any_observing(
        &self,
        mm: ReservationMm,
        slot: u32,
        wait: &dyn crate::mm::reservation::RootWait,
    ) -> Result<Reservations<'_, Policy, Geometry, Context>, MmError> {
        let index = self.spaces.find(mm.raw()).ok_or(MmError::Stale)?.index();
        if let Some(venue) = self.space_access(slot)?.venue() {
            let roots = RootReleaseVenue::new(self.roots, venue)?;
            return match self.nodes {
                Some(nodes) => Ok(roots.lock_el1_resolved_observing(index, mm, nodes, slot, wait)?),
                None => Ok(roots.lock_el1_observing(index, mm, slot, wait)?),
            };
        }
        #[cfg(any(test, feature = "host-test"))]
        {
            match self.nodes {
                Some(nodes) => Ok(self
                    .roots
                    .lock_el1_resolved_with_context(index, mm, nodes, slot)?),
                None => Ok(self.roots.lock_el1_with_context(index, mm, slot)?),
            }
        }
        #[cfg(not(any(test, feature = "host-test")))]
        Err(MmError::Stale)
    }
    pub fn root(
        &self,
        mm: ReservationMm,
        slot: u32,
    ) -> Result<Reservations<'_, Policy, Geometry, Context>, MmError> {
        let index = self.spaces.find(mm.raw()).ok_or(MmError::Stale)?.index();
        if !self.roots.admitted(index, mm) {
            return Err(MmError::Stale);
        }
        self.root_any(mm, slot)
    }

    pub fn admitted_handle(&self, mm: ReservationMm, slot: u32) -> Result<El1MmHandle, MmError> {
        if let Some(zone) = self.zone {
            let index = self.spaces.find(mm.raw()).ok_or(MmError::Stale)?.index();
            if !self.roots.admitted(index, mm) {
                return Err(MmError::Stale);
            }
            let entry = zone
                .space_entry(NonZeroU64::new(mm.raw()).ok_or(MmError::Stale)?)
                .ok_or(MmError::Stale)?;
            let source = entry.live_notifications().map_err(|_| MmError::Stale)?;
            // SAFETY: root admission published this exact MM notification
            // incarnation. The retained source excludes reuse while observed;
            // every later operation revalidates the handle before effects.
            return Ok(unsafe {
                El1MmHandle::from_admitted_owner(self.carrier, mm, source.identity().incarnation)
            });
        }
        // Explicit source-free model fixtures have no publication source.
        let root = self.root(mm, slot)?;
        // SAFETY: this exact root is production-admitted and retained above.
        Ok(unsafe {
            El1MmHandle::from_admitted_owner(
                self.carrier,
                mm,
                NonZeroU64::new(root.incarnation().raw()).ok_or(MmError::Stale)?,
            )
        })
    }
    pub fn begin(
        &self,
        handle: El1MmHandle,
        address: GuestVa,
        len: u64,
        intent: TransferIntent,
        slot: u32,
    ) -> Result<TransferContinuation, MmError> {
        if handle.carrier() != self.carrier {
            return Err(MmError::Stale);
        }
        let mut root = self.root_for(handle, slot)?;
        if root.incarnation().raw() != handle.incarnation().get() {
            return Err(MmError::Stale);
        }
        let sequence = root.next_transfer_sequence()?;
        unsafe { TransferContinuation::from_owner_sequence(handle, address, len, intent, sequence) }
            .map_err(MmError::from)
    }
    pub fn begin_fork_parent_write(
        &self,
        handle: El1MmHandle,
        address: GuestVa,
        len: u64,
        intent: TransferIntent,
        fork_sequence: NonZeroU64,
        slot: u32,
    ) -> Result<TransferContinuation, MmError> {
        if handle.carrier() != self.carrier
            || !matches!(intent, TransferIntent::UserRead | TransferIntent::UserWrite)
        {
            return Err(MmError::Stale);
        }
        let mut root = self.root_for(handle, slot)?;
        if root.incarnation().raw() != handle.incarnation().get() {
            return Err(MmError::Stale);
        }
        let sequence = root.next_fork_write_sequence(fork_sequence)?;
        let continuation = unsafe {
            TransferContinuation::from_owner_sequence(handle, address, len, intent, sequence)
        }
        .map_err(MmError::from)?;
        Ok(unsafe { continuation.with_fork_sequence(fork_sequence) })
    }
    pub fn observe_wait(
        &self,
        handle: El1MmHandle,
        cause: carrick_core_abi::PortalWaitCause,
    ) -> Result<Option<carrick_core_abi::PortalOwnerWait>, MmError> {
        use carrick_core_abi::PortalWaitCause as Wire;
        use carrick_sched_core::spaces::notification::SpaceWaitCause as Cause;
        if handle.carrier() != self.carrier {
            return Err(MmError::Stale);
        }
        let Some(zone) = self.zone else {
            #[cfg(any(test, feature = "host-test"))]
            return Ok(None);
            #[cfg(not(any(test, feature = "host-test")))]
            return Err(MmError::Stale);
        };
        let entry = zone
            .space_entry(NonZeroU64::new(handle.mm().raw()).ok_or(MmError::Stale)?)
            .ok_or(MmError::Stale)?;
        let source = entry
            .notifications(handle.incarnation())
            .map_err(|_| MmError::Stale)?;
        let source_cause = match cause {
            Wire::Editor => Cause::Editor,
            Wire::Reservations => Cause::Reservations,
            Wire::PendingEdit => Cause::PendingEdit,
            Wire::Gate => Cause::Gate,
            Wire::Metadata => Cause::Metadata,
            Wire::Selection => Cause::Selection,
            Wire::Transfer => Cause::Transfer,
            // Not MM resources: the pool has its own queue, and a host
            // readiness wait is observed on the waiting member's queue.
            Wire::ReservationPool | Wire::HostReadiness => return Err(MmError::Invalid),
        };
        // SAFETY: exact live source authenticated above; caller probes afterward.
        Ok(Some(unsafe {
            carrick_core_abi::PortalOwnerWait::from_owner(
                handle,
                cause,
                source.observe(source_cause).revision(),
            )
        }))
    }
    /// The `Editor` wait of the exact parent incarnation a fork refused as
    /// [`MmError::CowUnsettled`], observed after the fork released its own
    /// editor, and whether another member holds that editor now. Observed
    /// first, so a release after the check moves the revision the wait
    /// enrols at. `None`: the parent was retired or replaced (the rerun
    /// refuses it), or a source-free model fixture (#2947).
    pub fn fork_parent_editor(
        &self,
        mm: ReservationMm,
        incarnation: NonZeroU64,
        slot: u32,
    ) -> Option<(carrick_core_abi::PortalOwnerWait, bool)> {
        let handle = self
            .admitted_handle(mm, slot)
            .ok()
            .filter(|handle| handle.incarnation() == incarnation)?;
        let editor = self
            .observe_wait(handle, carrick_core_abi::PortalWaitCause::Editor)
            .ok()
            .flatten()?;
        let held = self
            .spaces
            .find(mm.raw())
            .is_some_and(|index| self.spaces.active_editor(index).is_some());
        Some((editor, held))
    }
    /// Observe the fork parent's Metadata cause before the fork supplies a
    /// node bank or residency segment with every guard released (#3085). A
    /// grant in flight, or another supplier's held window, parks the fork
    /// on this observation: the grant's publication and every window close
    /// wake the cause, so a wake between this sample and the park is never
    /// lost. `None` for a parent that is no longer this exact admitted MM.
    pub fn fork_metadata_wait(
        &self,
        mm: ReservationMm,
        incarnation: NonZeroU64,
        slot: u32,
    ) -> Option<carrick_core_abi::PortalOwnerWait> {
        let handle = self
            .admitted_handle(mm, slot)
            .ok()
            .filter(|handle| handle.incarnation() == incarnation)?;
        self.observe_wait(handle, carrick_core_abi::PortalWaitCause::Metadata)
            .ok()
            .flatten()
    }
    /// Take the exact admitted MM's editor (Ordinary class: admits only from a
    /// wholly zero word, deferring to any set fork intent). A held editor,
    /// raised gate or closed target returns [`MmError::Wait`] carrying the
    /// observed release, so the caller enrols on the holder instead of retrying
    /// a bare `Busy`.
    pub fn editor_for(
        &self,
        handle: El1MmHandle,
        slot: u32,
    ) -> Result<SpaceEditor<'_, Context>, MmError> {
        use carrick_core_abi::PortalWaitCause;
        use carrick_sched_core::spaces::{EditAdmissionRefusal, EditorHolder};
        let editor = self.observe_wait(handle, PortalWaitCause::Editor)?;
        let gate = self.observe_wait(handle, PortalWaitCause::Gate)?;
        let index = self.spaces.find(handle.mm().raw()).ok_or(MmError::Stale)?;
        let access = self.space_access(slot)?;
        self.spaces
            .try_begin_edit_cause(
                index,
                handle.mm().raw(),
                EditorHolder::from_worker(slot).ok_or(MmError::Invalid)?,
                access.venue(),
            )
            .map_err(|cause| match cause {
                EditAdmissionRefusal::Editor => editor.map_or(MmError::Busy, MmError::Wait),
                // An owned transfer suspends on a closed target too: its
                // gate key is published when the entry opens, and the
                // source's terminal publication ends the wait at retirement.
                EditAdmissionRefusal::Gate | EditAdmissionRefusal::Closed => {
                    gate.map_or(MmError::Busy, MmError::Wait)
                }
                EditAdmissionRefusal::Stale => MmError::Stale,
            })
    }
    /// Take the exact admitted MM's editor for a forking thread (Intending
    /// class: marks the fork's intent when refused by a held editor, wins its
    /// probe under its own intent, and defers to a foreign fork intent).
    /// Returns the typed refusal cause and whether a new intent mark was
    /// placed so the caller can account reruns by cause (#3633).
    pub fn editor_for_fork(
        &self,
        handle: El1MmHandle,
        slot: u32,
        fork_intent: &mut carrick_sched_core::ForkIntentSlot,
    ) -> Result<SpaceEditor<'_, Context>, ForkEditorRefusal> {
        self.editor_reserving(
            handle,
            slot,
            fork_intent,
            carrick_sched_core::IntentClass::Fork,
        )
    }
    /// Take the exact admitted MM's editor for one hold of a write into the
    /// caller's own memory. With a `turn` a refused write is next, and the
    /// hold ends that turn (#4374); without one this is [`Self::editor_for`].
    pub fn editor_for_write(
        &self,
        handle: El1MmHandle,
        slot: u32,
        turn: Option<&mut carrick_sched_core::ForkIntentSlot>,
    ) -> Result<SpaceEditor<'_, Context>, MmError> {
        match turn {
            Some(turn) => self
                .editor_reserving(handle, slot, turn, carrick_sched_core::IntentClass::Copy)
                .map_err(|refusal| refusal.error),
            None => self.editor_for(handle, slot),
        }
    }
    fn editor_reserving(
        &self,
        handle: El1MmHandle,
        slot: u32,
        intent: &mut carrick_sched_core::ForkIntentSlot,
        class: carrick_sched_core::IntentClass,
    ) -> Result<SpaceEditor<'_, Context>, ForkEditorRefusal> {
        use carrick_core_abi::PortalWaitCause;
        use carrick_sched_core::spaces::{EditorHolder, IntendingEditRefusal};
        let fail = |error| ForkEditorRefusal {
            error,
            editor_kind: None,
            newly_marked: false,
        };
        let editor = self
            .observe_wait(handle, PortalWaitCause::Editor)
            .map_err(fail)?;
        let gate = self
            .observe_wait(handle, PortalWaitCause::Gate)
            .map_err(fail)?;
        let index = self
            .spaces
            .find(handle.mm().raw())
            .ok_or_else(|| fail(MmError::Stale))?;
        let access = self.space_access(slot).map_err(fail)?;
        let holder = EditorHolder::from_worker(slot).ok_or_else(|| fail(MmError::Invalid))?;
        self.spaces
            .try_begin_edit_reserving(
                index,
                handle.mm().raw(),
                holder,
                access.venue(),
                intent,
                class,
            )
            .map_err(|cause| match cause {
                IntendingEditRefusal::Editor { kind, newly_marked } => ForkEditorRefusal {
                    error: editor.map_or(MmError::Busy, MmError::Wait),
                    editor_kind: Some(kind),
                    newly_marked,
                },
                IntendingEditRefusal::Gate | IntendingEditRefusal::Closed => ForkEditorRefusal {
                    error: gate.map_or(MmError::Busy, MmError::Wait),
                    editor_kind: None,
                    newly_marked: false,
                },
                IntendingEditRefusal::Stale => fail(MmError::Stale),
            })
    }
    /// Acquire the root of an already authenticated MM handle, observing its
    /// `Reservations` source before the lock probe. A held root returns
    /// [`MmError::Wait`] carrying that exact observation, so the caller enrols
    /// on the holder's release instead of checkpoint-retrying a bare `Busy`.
    /// The observation is `None` only for a source-free model fixture.
    pub fn root_for(
        &self,
        handle: El1MmHandle,
        slot: u32,
    ) -> Result<Reservations<'_, Policy, Geometry, Context>, MmError> {
        let observed =
            self.observe_wait(handle, carrick_core_abi::PortalWaitCause::Reservations)?;
        let root = self.root(handle.mm(), slot).map_err(|error| match error {
            MmError::Busy => observed.map_or(MmError::Busy, MmError::Wait),
            other => other,
        })?;
        if root.incarnation().raw() != handle.incarnation().get() {
            return Err(MmError::Stale);
        }
        Ok(root)
    }
    fn authorize(
        &self,
        continuation: &TransferContinuation,
        va: u64,
        len: u64,
        slot: u32,
    ) -> Result<u64, MmError> {
        if continuation.handle.carrier() != self.carrier {
            return Err(MmError::Stale);
        }
        let pending = self.observe_wait(
            continuation.handle,
            carrick_core_abi::PortalWaitCause::PendingEdit,
        )?;
        let mut root = self.root_for(continuation.handle, slot)?;
        if root.fork_pending() && !root.fork_write_authorized(continuation.fork_sequence()) {
            return Err(pending.map_or(MmError::Busy, MmError::Wait));
        }
        if root.incarnation().raw() != continuation.handle.incarnation().get() {
            return Err(MmError::Stale);
        }
        if root.pending().is_some() {
            return Err(pending.map_or(MmError::Busy, MmError::Wait));
        }
        if continuation.intent.is_internal() {
            // Only named Carrick control windows bypass user-VMA permission
            // selection. Live translation and exact owner validation still apply.
            let authorized = match continuation.intent {
                TransferIntent::CarrickInternalRead => Geometry::authorizes_internal_read(
                    continuation.address().raw(),
                    continuation.len(),
                ),
                TransferIntent::CarrickIdentityWrite => Geometry::authorizes_identity_write(
                    continuation.address().raw(),
                    continuation.len(),
                ),
                _ => false,
            };
            if !authorized {
                return Err(MmError::Fault);
            }
        } else {
            let mapping = root.mapping(va).ok_or(MmError::Fault)?;
            let access = match continuation.intent {
                TransferIntent::UserWrite => ReservationProtection::WRITE,
                TransferIntent::ReadInstruction => ReservationProtection::EXECUTE,
                _ => ReservationProtection::READ,
            };
            if !mapping.protection.permits(access) || va + len > mapping.range.end() {
                return Err(MmError::Fault);
            }
        }
        #[cfg(any(test, feature = "host-test"))]
        self.vma_visits
            .fetch_add(root.work, core::sync::atomic::Ordering::Relaxed);
        Ok(root.generation().raw())
    }

    /// Select the continuation's next page under a hold of its own. The page
    /// can be taken back as soon as this returns, so its user must
    /// [`Self::revalidate`] it. That is for a host copy, which pins physical
    /// custody in between; a guest copy uses [`Self::write_user`], whose hold
    /// covers both.
    pub fn select<W: LiveDescriptorWords + ?Sized, R: PreparedPageResolver, C: CowResolver>(
        &self,
        continuation: &TransferContinuation,
        words: &W,
        venues: SelectionVenues<'_, R, C>,
    ) -> Result<TransferStep, MmError> {
        if continuation.is_complete() {
            return Ok(TransferStep::Complete);
        }
        let editor = match self.editor_for(continuation.handle, venues.slot) {
            Err(MmError::Busy) => return Ok(TransferStep::Suspended),
            result => result?,
        };
        self.select_held(&editor, continuation, words, venues)
    }

    // These are independently borrowed production owner venues, not portal state.
    /// [`Self::select`] under the caller's hold: the page stays as selected
    /// until `editor` is released.
    pub(crate) fn select_held<
        W: LiveDescriptorWords + ?Sized,
        R: PreparedPageResolver,
        C: CowResolver,
    >(
        &self,
        editor: &SpaceEditor<'_, Context>,
        continuation: &TransferContinuation,
        words: &W,
        venues: SelectionVenues<'_, R, C>,
    ) -> Result<TransferStep, MmError> {
        let SelectionVenues {
            prepared,
            cow,
            residency,
            slot,
        } = venues;
        if continuation.is_complete() {
            return Ok(TransferStep::Complete);
        }
        let mm = continuation.handle.mm().raw();
        if editor.key() != mm {
            return Err(MmError::Stale);
        }
        let index = editor.index();
        let retry = self.observe_wait(
            continuation.handle,
            carrick_core_abi::PortalWaitCause::Reservations,
        )?;
        let gate =
            self.observe_wait(continuation.handle, carrick_core_abi::PortalWaitCause::Gate)?;
        let Some(grant) = self.spaces.grant(index, mm) else {
            return match gate {
                Some(wait) => Err(MmError::Wait(wait)),
                None => Ok(TransferStep::Suspended),
            };
        };
        let va = continuation.address().raw() + continuation.offset();
        let len = (continuation.len() - continuation.offset()).min(4096 - (va & 4095));
        let generation = match self.authorize(continuation, va, len, slot) {
            Err(MmError::Busy) => return Ok(TransferStep::Suspended),
            result => result?,
        };
        let access = match continuation.intent {
            TransferIntent::UserWrite | TransferIntent::CarrickIdentityWrite => LeafAccess::Write,
            TransferIntent::ReadInstruction => LeafAccess::Execute,
            _ => LeafAccess::Read,
        };
        let root = B::root(grant.ttbr0).map_err(mmu_error)?;
        // A write the live leaf refuses is a fork-armed page: resolve its
        // copy, then translate again. A prepared leaf the fork left to be
        // armed at residency becomes exactly such a page when it is committed
        // below, so the same arm serves the translation after the commit
        // (#2701): one COW path, whichever translation reports the refusal.
        let mut committed = false;
        let leaf = loop {
            let leaf = match translated::<B, W>(words, root, va, access, continuation.intent) {
                Err(MmError::Fault) if access == LeafAccess::Write => {
                    B::classify_cow(words, root, UserVa::new(va), cow.executable_publication())
                        .map_err(mmu_error)?;
                    match cow.resolve_cow_outcome(grant.ttbr0, mm, va) {
                        CowResolution::Resolved => {
                            #[cfg(target_os = "none")]
                            cow.finish_resolution(
                                slot,
                                continuation.handle,
                                continuation.fork_sequence(),
                                words,
                            )?;
                        }
                        CowResolution::Refused(_) => return Err(MmError::Core),
                        CowResolution::NeedsResidency => return Ok(TransferStep::GrowResidency),
                        CowResolution::NeedsSupply => {
                            let mut root = self.root(continuation.handle.mm(), slot)?;
                            return Ok(TransferStep::CowSupply(
                                crate::mm::fault::select_cow_supply_window(
                                    &mut root,
                                    carrick_core_abi::PortalOperation {
                                        carrier: continuation.handle.carrier(),
                                        mm: continuation.handle.mm(),
                                        incarnation: continuation.handle.incarnation(),
                                        sequence: continuation.sequence(),
                                    },
                                    UserVa::new(va),
                                    continuation.fork_sequence(),
                                )?,
                            ));
                        }
                    }
                    translated::<B, W>(words, root, va, access, continuation.intent)?
                }
                result => result?,
            };
            if leaf.is_some() || committed {
                break leaf;
            }
            committed = true;
            let Some(page) = residency.lookup(mm, va) else {
                break leaf;
            };
            if !matches!(
                prepared.commit_prepared(
                    grant.ttbr0,
                    PageSpan::containing(va).va,
                    page.expected_ipa,
                    access,
                ),
                Ok(GuestPreparedCommit::Committed | GuestPreparedCommit::AlreadyResident)
            ) {
                break leaf;
            }
            residency.record_commit(page);
        };
        let Some((ipa, executable)) = leaf else {
            // Permission policy was already checked. Reuse the one lazy supply
            // owner receipt; no fault-mailbox transport is consumed by selection.
            let bits = match access {
                LeafAccess::Read => 1,
                LeafAccess::Write => 2,
                LeafAccess::Execute => 4,
            };
            let pending = self.observe_wait(
                continuation.handle,
                carrick_core_abi::PortalWaitCause::PendingEdit,
            )?;
            let mut root = self.root_for(continuation.handle, slot)?;
            if root.fork_pending() && !root.fork_write_authorized(continuation.fork_sequence()) {
                return Err(pending.map_or(MmError::Busy, MmError::Wait));
            }
            // The page lies in an owed return (#3312): its retired leaf still
            // names a frame the carrier has not taken back, so no supply may
            // publish there. The venue settles the MM's owed returns, then
            // this continuation selects again at the same offset.
            if root.owed_return_at(va) {
                return Ok(TransferStep::SettleOwed);
            }
            let target = if root
                .mapping(va)
                .is_some_and(|mapping| mapping.host_backing.is_some())
            {
                4096
            } else {
                carrick_core_abi::EL1_FRAME_GRANT_TARGET_SIZE
            };
            let plan = root
                .fork_transfer_fault_plan(
                    va,
                    target,
                    ReservationProtection::from_bits(bits).ok_or(MmError::Invalid)?,
                    continuation.fork_sequence(),
                )
                .map_err(|refusal| match MmError::from(refusal) {
                    MmError::Busy => pending.map_or(MmError::Busy, MmError::Wait),
                    other => other,
                })?;
            let host_backing = root.mapping(plan.range.start()).and_then(|mapping| {
                mapping
                    .host_backing
                    .and_then(|source| source.advance(plan.range.start() - mapping.range.start()))
            });
            drop(root);
            let window = carrick_core_abi::PortalGrantWindow {
                operation: carrick_core_abi::PortalOperation {
                    carrier: continuation.handle.carrier(),
                    mm: continuation.handle.mm(),
                    incarnation: continuation.handle.incarnation(),
                    sequence: continuation.sequence(),
                },
                mapping_incarnation: plan.mapping_incarnation,
                range: plan.range,
                protection: plan.protection,
                fault_page: plan.fault_page,
                host_backing,
                fork_sequence: continuation.fork_sequence(),
            };
            // The plan is the mapping's window; pages in it may already be
            // backed (an earlier supply, before the mapping grew). Supply
            // only the unused span around the page, as the fault path does:
            // the supplier refuses a window that holds a published page.
            use carrick_mmu_core::descriptor_refusal::DescriptorRefusal;
            let window = match prepared.select_backing_window(grant.ttbr0, window) {
                Ok(window) => window,
                // The page's own descriptor is in use (an inherited prepared
                // output, a prepared first-touch leaf). The narrowing is only
                // for a free fault page: the supplier resolves an in-use page
                // from its custody over the owner's whole window, as it did
                // before the narrowing. A one-page window outside that
                // custody killed the aarch64 soft-CPU dynamic glibc and
                // CPython witnesses (an `HVC #2` current-EL fault).
                Err(DescriptorRefusal::AlreadyValid | DescriptorRefusal::Occupied) => window,
                // This venue reads no live descriptors: its supplier checks.
                Err(_) => window,
            };
            return Ok(TransferStep::Supply(window));
        };
        // SAFETY: the exact editor, admitted MM, reservation and translation
        // license this selection. Copy still requires physical custody and revalidation.
        Ok(TransferStep::Selected(unsafe {
            SelectedChunk::from_owner_selection(
                continuation.handle,
                continuation.sequence(),
                PortalSelectedData {
                    root_generation: NonZeroU64::new(generation).ok_or(MmError::Stale)?,
                    offset: continuation.offset(),
                    ipa,
                    executable: continuation.intent.is_write() && executable,
                },
                PortalByteRange::new(va, len).ok_or(MmError::Invalid)?,
                continuation.fork_sequence(),
                retry,
            )
        }))
    }

    /// Physical pins have been acquired, with no MM/root lock held. A stale
    /// selection returns Suspended so the caller releases pins and resumes
    /// selection at the current byte offset instead of restarting at zero.
    pub fn revalidate<W: LiveDescriptorWords + ?Sized>(
        &self,
        continuation: &TransferContinuation,
        selected: SelectedChunk,
        words: &W,
        slot: u32,
    ) -> Result<Option<ValidatedChunk<'_, Context>>, MmError> {
        if !selected.matches(continuation) {
            return Err(MmError::Stale);
        }
        let mm = selected.handle().mm().raw();
        let index = self.spaces.find(mm).ok_or(MmError::Stale)?;
        let editor = match self.editor_for(selected.handle(), slot) {
            Err(MmError::Busy) => return Ok(None),
            result => result?,
        };
        let gate = self.observe_wait(selected.handle(), carrick_core_abi::PortalWaitCause::Gate)?;
        let Some(grant) = self.spaces.grant(index, mm) else {
            return match gate {
                Some(wait) => Err(MmError::Wait(wait)),
                None => Ok(None),
            };
        };
        let generation = match self.authorize(continuation, selected.va.raw(), selected.len, slot) {
            Err(MmError::Fault | MmError::Busy) => return Ok(None),
            result => result?,
        };
        let access = match continuation.intent {
            TransferIntent::UserWrite | TransferIntent::CarrickIdentityWrite => LeafAccess::Write,
            TransferIntent::ReadInstruction => LeafAccess::Execute,
            _ => LeafAccess::Read,
        };
        let current = match translated::<B, W>(
            words,
            B::root(grant.ttbr0).map_err(mmu_error)?,
            selected.va.raw(),
            access,
            continuation.intent,
        ) {
            Err(MmError::Fault) => return Ok(None),
            result => result?,
        };
        // SAFETY: exact-MM editor, mapping incarnation and live output
        // were authenticated above; core publishes the sole bounded fence.
        unsafe {
            crate::mm::transaction::validate_selection(
                continuation,
                selected,
                editor,
                generation,
                current,
            )
        }
        .map_err(MmError::from)
    }
}

fn mmu_error(error: OwnerMmuRefusal) -> MmError {
    match error {
        OwnerMmuRefusal::Protection => MmError::Fault,
        OwnerMmuRefusal::Unreachable => MmError::Core,
        OwnerMmuRefusal::ExecutableCow => MmError::UnsupportedExecutableCow,
    }
}
fn translated<B: OwnerMmu, W: LiveDescriptorWords + ?Sized>(
    words: &W,
    root: carrick_guest_arch::RootGpa,
    va: u64,
    access: LeafAccess,
    intent: TransferIntent,
) -> Result<Option<(u64, bool)>, MmError> {
    B::translate(words, root, UserVa::new(va), access, !intent.is_internal())
        .map(|leaf| leaf.map(|leaf| (leaf.output.raw(), leaf.executable)))
        .map_err(mmu_error)
}

/// PREPARE finishes all fault/supply work and authenticates physical custody
/// before publishing semantic admission. A refusal occurs before consumption.
pub fn prepare_transfer<
    P: PinnedMetadataExtent,
    W: LiveDescriptorWords + ?Sized,
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    Venue: OwnerVenue<Context>,
    B: OwnerMmu,
    Context: Copy + Send + Sync + zerocopy::FromZeros,
>(
    portal: &MmPortal<'_, P, Policy, Geometry, Venue, B, Context>,
    request: carrick_core_abi::PortalTransferRequest,
    words: &W,
    slot: u32,
) -> Result<Option<carrick_core_abi::PortalPreparedPermit>, MmError> {
    // SAFETY: revalidate below authenticates every field before any effect.
    let handle = unsafe {
        El1MmHandle::from_admitted_owner(
            request.operation.carrier,
            request.operation.mm,
            request.operation.incarnation,
        )
    };
    // SAFETY: candidate only; live owner revalidation below precedes effects.
    let continuation = unsafe { TransferContinuation::from_request(request) }?;
    let selected = unsafe { SelectedChunk::from_request(request) };
    let Some(fence) = portal.revalidate(&continuation, selected, words, slot)? else {
        return Ok(None);
    };
    let mut root = portal.root_for(handle, slot)?;
    let notification = root.notification_ticket(
        carrick_sched_core::spaces::notification::SpaceWaitCause::PreparedOverlap,
    );
    // On allocation refusal the ticket cancels its admission before returning.
    let key = notification.as_ref().map(|ticket| ticket.key());
    let permit = root.prepare_copy(request, key)?;
    if let Some(ticket) = notification {
        let _ = ticket.detach();
    }
    drop(root);
    drop(fence);
    Ok(Some(permit))
}

/// One-shot transfers and two-phase ready-source copies share the same owner
/// permit. COMMIT never revalidates or reacquires a root/editor after consuming.
pub fn serve_transfer<
    P: PinnedMetadataExtent,
    W: LiveDescriptorWords + ?Sized,
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    Venue: OwnerVenue<Context>,
    B: OwnerMmu,
    Context: Copy + Send + Sync + zerocopy::FromZeros,
>(
    portal: &MmPortal<'_, P, Policy, Geometry, Venue, B, Context>,
    service: carrick_core_abi::PortalTransferService<'_>,
    words: &W,
    slot: u32,
    host_copy: impl FnOnce(),
) -> Result<(), MmError> {
    use carrick_core_abi::PortalTransferPhase;
    let request = service.request();
    let permit = match service.phase() {
        PortalTransferPhase::Transfer | PortalTransferPhase::Prepare => {
            // Sample before probing. A rejected selection names completed
            // owner mutation; metadata supply names its distinct producer.
            // COMMIT/CANCEL deliberately never revisit these admissions.
            let handle = unsafe {
                El1MmHandle::from_admitted_owner(
                    request.operation.carrier,
                    request.operation.mm,
                    request.operation.incarnation,
                )
            };
            let observations = (|| {
                Ok::<_, MmError>((
                    portal.observe_wait(handle, carrick_core_abi::PortalWaitCause::Reservations)?,
                    portal.observe_wait(handle, carrick_core_abi::PortalWaitCause::Metadata)?,
                ))
            })();
            let (changed, metadata) = match observations {
                Ok(observations) => observations,
                Err(error) => {
                    service.complete(0, Venue::encode_error(error));
                    return Err(error);
                }
            };
            match prepare_transfer(portal, request, words, slot) {
                Ok(Some(permit)) => permit,
                Ok(None) | Err(MmError::Busy) => {
                    service.suspend_prepare(changed.map_or(
                        carrick_core_abi::PortalPrepareSuspension::SelectionChanged,
                        carrick_core_abi::PortalPrepareSuspension::Owner,
                    ));
                    return Ok(());
                }
                Err(MmError::Wait(wait)) => {
                    if !service
                        .suspend_prepare(carrick_core_abi::PortalPrepareSuspension::Owner(wait))
                    {
                        return Err(MmError::Stale);
                    }
                    return Ok(());
                }
                Err(MmError::MetadataRequired) => {
                    service.suspend_prepare(metadata.map_or(
                        carrick_core_abi::PortalPrepareSuspension::ReservationMetadata,
                        carrick_core_abi::PortalPrepareSuspension::Owner,
                    ));
                    return Ok(());
                }
                Err(error) => {
                    service.complete(0, Venue::encode_error(error));
                    return Err(error);
                }
            }
        }
        PortalTransferPhase::Commit | PortalTransferPhase::Cancel => {
            service.permit().ok_or(MmError::Stale)?
        }
    };
    if service.phase() == PortalTransferPhase::Prepare {
        if !service.complete_prepared(permit) {
            portal.cancel_prepared(permit, request, slot)?;
            return Err(MmError::Stale);
        }
        return Ok(());
    }
    settle_prepared_service(portal, service, permit, slot, host_copy)
}

/// Exact prepared settlement has no descriptor-table or live-MM gate input.
pub fn settle_prepared_service<
    P: PinnedMetadataExtent,
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    Venue: OwnerVenue<Context>,
    B: OwnerMmu,
    Context: Copy + Send + Sync + zerocopy::FromZeros,
>(
    portal: &MmPortal<'_, P, Policy, Geometry, Venue, B, Context>,
    service: carrick_core_abi::PortalTransferService<'_>,
    permit: carrick_core_abi::PortalPreparedPermit,
    slot: u32,
    host_copy: impl FnOnce(),
) -> Result<(), MmError> {
    let request = service.request();
    if request.operation.carrier != portal.carrier
        || carrick_sched_core::SlotId::from_index(slot as usize).is_none()
    {
        service.complete(0, Venue::encode_error(MmError::Stale));
        return Err(MmError::Stale);
    }
    let claim = match portal.roots.claim_prepared(portal.nodes, permit, request) {
        Ok(claim) => claim,
        Err(error) => {
            service.complete(0, Venue::encode_error(MmError::from(error)));
            return Err(error.into());
        }
    };
    let delivery = match portal.prepared_delivery(&claim, slot) {
        Ok(delivery) => delivery,
        Err(error) => {
            // Claim Drop restores exact LIVE custody. Refusal completes the
            // wire request without copying or releasing the retained permit.
            drop(claim);
            service.complete(0, Venue::encode_error(error));
            return Err(error);
        }
    };
    let cancel = service.phase() == carrick_core_abi::PortalTransferPhase::Cancel;
    let copied = !cancel && (service.copy_len() == 0 || service.copy_with(host_copy));
    let completed = if copied { service.copy_len() } else { 0 };
    let errno = if copied || cancel {
        0
    } else {
        Venue::cancelled_copy_code()
    };
    if !claim.release() {
        return Err(MmError::Stale);
    }
    delivery.publish();
    if !service.complete(completed, errno) {
        return Err(MmError::Stale);
    }
    Ok(())
}

/// Resolve the pre-service root before a hardware table window can be built.
/// Kept in the VM-free owner layer so the hardware preamble's refusal uses
/// the same exact operation and release producer as the transfer body.
pub fn admit_service_root<
    's,
    P: PinnedMetadataExtent,
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    Venue: OwnerVenue<Context>,
    B: OwnerMmu,
    Context: Copy + Send + Sync + zerocopy::FromZeros,
>(
    portal: &MmPortal<'_, P, Policy, Geometry, Venue, B, Context>,
    service: carrick_core_abi::PortalTransferService<'s>,
) -> Option<(
    carrick_core_abi::PortalTransferService<'s>,
    carrick_sched_core::spaces::SpaceGrant,
)> {
    let request = service.request();
    // SAFETY: candidate identity only; observe_wait authenticates the exact
    // current incarnation and carrier before returning a release receipt.
    let handle = unsafe {
        El1MmHandle::from_admitted_owner(
            request.operation.carrier,
            request.operation.mm,
            request.operation.incarnation,
        )
    };
    // Observe BEFORE checking the gate. Release before enrollment then
    // reports Changed; release after enrollment delivers this owned wait.
    let gate = match portal.observe_wait(handle, carrick_core_abi::PortalWaitCause::Gate) {
        Ok(gate) => gate,
        Err(error) => {
            service.complete(0, Venue::encode_error(error));
            return None;
        }
    };
    let Some(index) = portal.spaces.find(request.operation.mm.raw()) else {
        service.complete(0, Venue::encode_error(MmError::Stale));
        return None;
    };
    let Some(grant) = portal.spaces.grant(index, request.operation.mm.raw()) else {
        if let Some(wait) = gate {
            service.suspend_prepare(carrick_core_abi::PortalPrepareSuspension::Owner(wait));
        } else {
            // VM-free portals without a zone have no producer to enroll on.
            // Production always authenticates a zone notification above.
            service.complete(0, Venue::encode_error(MmError::Busy));
        }
        return None;
    };
    Some((service, grant))
}

pub fn bind_service_root(
    spaces: &carrick_sched_core::AddressSpaces,
    mm: ReservationMm,
    closed: bool,
    expected_root: u64,
) -> Result<u64, MmError> {
    let index = spaces.find(mm.raw()).ok_or(MmError::Stale)?;
    if closed {
        let root = spaces
            .closed_root_identity(index, mm.raw())
            .ok_or(MmError::Stale)?;
        if root != expected_root {
            return Err(MmError::Stale);
        }
        Ok(root)
    } else {
        Ok(spaces.grant(index, mm.raw()).ok_or(MmError::Busy)?.ttbr0)
    }
}

/// A forking child's closed space index with its reservation root
/// published, before the fork publishes the child. A refused fork releases
/// both together: it retires the root, then frees the index. Freeing the
/// index alone left the root's key behind, so the next MM to claim that
/// index (the same child MM, when the fork reruns after contention) was
/// refused `Collision` and answered EFAULT (#2919 review P0-1). Once the
/// fork has published its child, [`Self::keep`] hands the root to the
/// published child, whose abort retires it.
#[must_use = "dropping releases the child's root and space index"]
pub struct ClosedChildSpace<
    'p,
    'a,
    P: PinnedMetadataExtent,
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    Venue: OwnerVenue<Context>,
    B: OwnerMmu,
    Context: Copy + Send + Sync + zerocopy::FromZeros,
> {
    portal: &'p MmPortal<'a, P, Policy, Geometry, Venue, B, Context>,
    index: carrick_sched_core::SpaceIndex,
    mm: ReservationMm,
    worker: u32,
    armed: bool,
}

impl<
    'p,
    'a,
    P: PinnedMetadataExtent,
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    Venue: OwnerVenue<Context>,
    B: OwnerMmu,
    Context: Copy + Send + Sync + zerocopy::FromZeros,
> ClosedChildSpace<'p, 'a, P, Policy, Geometry, Venue, B, Context>
{
    /// Publish `mm`'s root at the closed space `index` the caller just
    /// published for it. A refused root frees the index: nothing was
    /// published at it.
    pub fn publish(
        portal: &'p MmPortal<'a, P, Policy, Geometry, Venue, B, Context>,
        index: carrick_sched_core::SpaceIndex,
        mm: ReservationMm,
        layout: impl Into<crate::mm::reservation::Layout>,
        worker: u32,
    ) -> Result<Self, crate::mm::reservation::Refusal> {
        if let Err(refusal) = portal.roots.publish(index.index(), mm, layout) {
            portal.spaces.free(index);
            return Err(refusal);
        }
        Ok(Self {
            portal,
            index,
            mm,
            worker,
            armed: true,
        })
    }

    pub fn index(&self) -> carrick_sched_core::SpaceIndex {
        self.index
    }

    /// The fork refused before publishing its child: retire the root, then
    /// free the index (also what dropping does).
    pub fn release(self) {}

    /// The fork published its child, which now owns the root.
    pub fn keep(mut self) -> carrick_sched_core::SpaceIndex {
        self.armed = false;
        self.index
    }
}

/// Detailed refusal from [`MmPortal::editor_for_fork`], preserving both the
/// owner wait/error and the exact editor-word cause for rerun accounting (#3633).
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct ForkEditorRefusal {
    pub error: MmError,
    pub editor_kind: Option<carrick_sched_core::EditorRefusalKind>,
    pub newly_marked: bool,
}

impl<
    P: PinnedMetadataExtent,
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    Venue: OwnerVenue<Context>,
    B: OwnerMmu,
    Context: Copy + Send + Sync + zerocopy::FromZeros,
> Drop for ClosedChildSpace<'_, '_, P, Policy, Geometry, Venue, B, Context>
{
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // The root was published here and never admitted: nothing else
        // holds it, so its retirement settles nothing and cannot owe.
        if let Ok(root) = self.portal.root_any(self.mm, self.worker) {
            let _ = root.retire();
        }
        self.portal.spaces.free(self.index);
    }
}
