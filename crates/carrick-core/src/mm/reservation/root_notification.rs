//! Authenticated delivery venue of the actual carrier root and scheduler.
use super::*;
use carrick_sched_core::ThreadCtx;
use carrick_sched_core::spaces::notification::{
    ROOT_NOTIFICATION_REQUIRED, ResourceUnlocked, SpaceNotificationIdentity, SpaceReleaseVenue,
    SpaceWaitCause,
};
use core::num::NonZeroU64;

#[cfg(feature = "test-support")]
static INJECT_ROOT_BUSY: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

/// Hold the next EL1 reservation-root acquisition until its waiter enrolls.
/// This symbol does not exist in an ordinary Carrick guest image.
#[cfg(feature = "test-support")]
pub fn inject_root_busy_once() -> bool {
    INJECT_ROOT_BUSY
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

#[cfg(feature = "test-support")]
fn injected_root_busy() -> bool {
    match INJECT_ROOT_BUSY.compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => true,
        Err(2) => true,
        Err(_) => false,
    }
}

/// Release the injected root holder after the real wait record is published.
#[cfg(feature = "test-support")]
pub fn release_injected_root_busy() -> bool {
    INJECT_ROOT_BUSY
        .compare_exchange(2, 0, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}
pub(super) enum RootAuthority<
    'a,
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros = ThreadCtx,
> {
    Bound(RootReleaseVenue<'a, Policy, Geometry, C>),
    #[cfg(any(test, feature = "host-test"))]
    SourceFree(SourceFreeReservations<'a, Policy, Geometry>),
}
impl<
    'a,
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
> RootAuthority<'a, Policy, Geometry, C>
{
    pub fn release(self) -> Option<RootReleaseVenue<'a, Policy, Geometry, C>> {
        match self {
            Self::Bound(venue) => Some(venue),
            #[cfg(any(test, feature = "host-test"))]
            Self::SourceFree(fixture) => {
                let _ = fixture.0;
                None
            }
        }
    }
}
#[cfg(any(test, feature = "host-test"))]
pub struct SourceFreeReservations<'a, Policy: ReservationPolicy, Geometry: ReservationGeometry>(
    &'a SharedReservations<Policy, Geometry>,
);
#[cfg(any(test, feature = "host-test"))]
impl<Policy: ReservationPolicy, Geometry: ReservationGeometry>
    SharedReservations<Policy, Geometry>
{
    pub fn source_free(&self) -> SourceFreeReservations<'_, Policy, Geometry> {
        SourceFreeReservations(self)
    }
}
impl<Policy: ReservationPolicy, Geometry: ReservationGeometry>
    SharedReservations<Policy, Geometry>
{
    pub fn lock_in<'a, C: Copy + Send + Sync + zerocopy::FromZeros>(
        &'a self,
        spaces: carrick_sched_core::spaces::notification::SpaceAccess<'a, C>,
        index: usize,
        mm: ReservationMm,
        slot: u32,
    ) -> Result<Reservations<'a, Policy, Geometry, C>, Refusal> {
        #[cfg(feature = "test-support")]
        if injected_root_busy() {
            return Err(Refusal::Busy);
        }
        if let Some(venue) = spaces.venue() {
            return RootReleaseVenue::new(self, venue)?.lock_el1(index, mm, slot);
        }
        // The source-free EL1 stand-in reaches published banks as the image
        // does, by identity: a host test's metadata allocator hands out host
        // addresses, so its table grows on the production provisioning path.
        #[cfg(any(test, feature = "host-test"))]
        {
            self.lock_using(
                index,
                mm,
                RootStorageAccess {
                    banks: None,
                    identity: true,
                },
                &NoRootWait,
                RootHolder::El1Slot(slot).word(),
                RootAuthority::<Policy, Geometry, C>::SourceFree(self.source_free()),
            )
        }
        #[cfg(not(any(test, feature = "host-test")))]
        Err(Refusal::Stale)
    }

    /// Take the root of the MM `editor` was admitted for, under that
    /// editor: the one lock order, the exact-MM editor and then its
    /// reservation root (#3225). The index and MM come from the guard, so a
    /// caller can't name a root without holding its editor first. Release
    /// the root before the editor.
    pub fn lock_root<'a, C: Copy + Send + Sync + zerocopy::FromZeros>(
        &'a self,
        spaces: carrick_sched_core::spaces::notification::SpaceAccess<'a, C>,
        editor: &carrick_sched_core::spaces::SpaceEditor<'a, C>,
        slot: u32,
    ) -> Result<Reservations<'a, Policy, Geometry, C>, Refusal> {
        let mm = ReservationMm::new(editor.key()).ok_or(Refusal::Stale)?;
        self.lock_in(spaces, editor.index().index(), mm, slot)
    }
}
pub struct RootReleaseVenue<
    'a,
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros = ThreadCtx,
> {
    pub(super) table: &'a SharedReservations<Policy, Geometry>,
    pub(crate) release: SpaceReleaseVenue<'a, C>,
}
impl<
    'a,
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
> RootReleaseVenue<'a, Policy, Geometry, C>
{
    pub fn new(
        table: &'a SharedReservations<Policy, Geometry>,
        release: SpaceReleaseVenue<'a, C>,
    ) -> Result<Self, Refusal> {
        let root_region = (table as *const _ as usize).checked_sub(Geometry::RESERVATIONS_OFFSET);
        let zone_region = (release.zone as *const _ as usize).checked_sub(Geometry::ZONE_OFFSET);
        if root_region.is_none() || root_region != zone_region {
            return Err(Refusal::Stale);
        }
        Ok(Self { table, release })
    }
    pub fn lock(
        self,
        index: usize,
        mm: ReservationMm,
        wait: &dyn RootWait,
    ) -> Result<Reservations<'a, Policy, Geometry, C>, Refusal> {
        self.table.lock_using(
            index,
            mm,
            RootStorageAccess {
                banks: None,
                identity: cfg!(target_os = "none"),
            },
            wait,
            RootHolder::Host.word(),
            RootAuthority::Bound(self),
        )
    }
    /// A host thread's one-attempt hold of `mm`'s root for its owed-return
    /// journal alone (settlement observe and acknowledge). It reaches no
    /// reservation node, so it needs no metadata banks. `Busy`: another
    /// holder has the root; the settlement leaves its returns owed.
    pub fn lock_returns(
        self,
        index: usize,
        mm: ReservationMm,
    ) -> Result<RootReturns<'a, Policy, Geometry, C>, Refusal> {
        self.table
            .lock_using(
                index,
                mm,
                RootStorageAccess {
                    banks: None,
                    identity: true,
                },
                &NoRootWait,
                RootHolder::Host.word(),
                RootAuthority::Bound(self),
            )
            .map(RootReturns)
    }
    pub fn lock_el1(
        self,
        index: usize,
        mm: ReservationMm,
        slot: u32,
    ) -> Result<Reservations<'a, Policy, Geometry, C>, Refusal> {
        self.lock_el1_observing(index, mm, slot, &NoRootWait)
    }
    /// [`Self::lock_el1`], shown the holder of a held root through `wait`
    /// (EL1 never waits: `wait` only observes and answers `false`).
    pub fn lock_el1_observing(
        self,
        index: usize,
        mm: ReservationMm,
        slot: u32,
        wait: &dyn RootWait,
    ) -> Result<Reservations<'a, Policy, Geometry, C>, Refusal> {
        self.table.lock_using(
            index,
            mm,
            RootStorageAccess {
                banks: None,
                identity: cfg!(target_os = "none"),
            },
            wait,
            RootHolder::El1Slot(slot).word(),
            RootAuthority::Bound(self),
        )
    }
    pub fn lock_resolved<P: PinnedMetadataExtent>(
        self,
        index: usize,
        mm: ReservationMm,
        nodes: &'a ResolvedReservationNodes<P, Policy, Geometry>,
        wait: &dyn RootWait,
    ) -> Result<Reservations<'a, Policy, Geometry, C>, Refusal> {
        if !core::ptr::eq(nodes.table, self.table) {
            return Err(Refusal::Stale);
        }
        self.table.lock_using(
            index,
            mm,
            RootStorageAccess {
                banks: Some(nodes),
                identity: false,
            },
            wait,
            RootHolder::Host.word(),
            RootAuthority::Bound(self),
        )
    }
    pub fn lock_el1_resolved<P: PinnedMetadataExtent>(
        self,
        index: usize,
        mm: ReservationMm,
        nodes: &'a ResolvedReservationNodes<P, Policy, Geometry>,
        slot: u32,
    ) -> Result<Reservations<'a, Policy, Geometry, C>, Refusal> {
        self.lock_el1_resolved_observing(index, mm, nodes, slot, &NoRootWait)
    }
    /// [`Self::lock_el1_resolved`], shown the holder of a held root through
    /// `wait`, as [`Self::lock_el1_observing`].
    pub fn lock_el1_resolved_observing<P: PinnedMetadataExtent>(
        self,
        index: usize,
        mm: ReservationMm,
        nodes: &'a ResolvedReservationNodes<P, Policy, Geometry>,
        slot: u32,
        wait: &dyn RootWait,
    ) -> Result<Reservations<'a, Policy, Geometry, C>, Refusal> {
        if !core::ptr::eq(nodes.table, self.table) {
            return Err(Refusal::Stale);
        }
        self.table.lock_using(
            index,
            mm,
            RootStorageAccess {
                banks: Some(nodes),
                identity: false,
            },
            wait,
            RootHolder::El1Slot(slot).word(),
            RootAuthority::Bound(self),
        )
    }
}
impl<
    'a,
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
> Reservations<'a, Policy, Geometry, C>
{
    pub(super) fn notification_identity(&self) -> Result<SpaceNotificationIdentity, Refusal> {
        Ok(SpaceNotificationIdentity {
            mm: NonZeroU64::new(self.mm.raw()).ok_or(Refusal::Stale)?,
            incarnation: NonZeroU64::new(self.incarnation().raw()).ok_or(Refusal::Stale)?,
        })
    }
    pub(super) fn admit_notifications(&mut self) -> Result<(), Refusal> {
        if self.notification.is_some() {
            return Ok(());
        }
        let Some(venue) = self.release_venue else {
            #[cfg(any(test, feature = "host-test"))]
            {
                return Ok(());
            }
            #[cfg(not(any(test, feature = "host-test")))]
            return Err(Refusal::Stale);
        };
        let identity = self.notification_identity()?;
        let entry = venue
            .release
            .zone
            .space_entry(identity.mm)
            .ok_or(Refusal::Stale)?;
        if entry.index().index() != self.index() {
            return Err(Refusal::Stale);
        }
        let completion =
            |effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, C>| {
                venue
                    .release
                    .deliver
                    .invoke(venue.release.zone, venue.release.waker, effects)
            };
        entry
            .admit_notifications(
                identity.incarnation,
                &carrick_sched_core::BoundedSpin(0),
                &completion,
            )
            .map_err(|_| Refusal::Busy)?;
        self.notification = Some(
            entry
                .notifications(identity.incarnation)
                .map_err(|_| Refusal::Stale)?,
        );
        self.unlocked = ResourceUnlocked::NotificationRoot;
        self.root
            .locked
            .fetch_or(ROOT_NOTIFICATION_REQUIRED, Ordering::Release);
        Ok(())
    }
    pub fn notification_ticket(
        &self,
        cause: SpaceWaitCause,
    ) -> Option<carrick_sched_core::object_wait::ObjectNotificationTicket<'a, C>> {
        self.notification.as_ref().map(|lease| lease.reserve(cause))
    }
}

impl<
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
> Copy for RootReleaseVenue<'_, Policy, Geometry, C>
{
}
impl<
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
> Clone for RootReleaseVenue<'_, Policy, Geometry, C>
{
    fn clone(&self) -> Self {
        *self
    }
}

impl<
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
> Copy for RootAuthority<'_, Policy, Geometry, C>
{
}
impl<
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
> Clone for RootAuthority<'_, Policy, Geometry, C>
{
    fn clone(&self) -> Self {
        *self
    }
}

#[cfg(any(test, feature = "host-test"))]
impl<Policy: ReservationPolicy, Geometry: ReservationGeometry> Copy
    for SourceFreeReservations<'_, Policy, Geometry>
{
}
#[cfg(any(test, feature = "host-test"))]
impl<Policy: ReservationPolicy, Geometry: ReservationGeometry> Clone
    for SourceFreeReservations<'_, Policy, Geometry>
{
    fn clone(&self) -> Self {
        *self
    }
}

/// One root's owed-return journal, held by a host thread
/// ([`RootReleaseVenue::lock_returns`]). Only the journal is reachable; its
/// drop releases the root and publishes `Reservations` like any guard.
pub struct RootReturns<
    'a,
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros = ThreadCtx,
>(Reservations<'a, Policy, Geometry, C>);
impl<
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
> ReturnJournal for RootReturns<'_, Policy, Geometry, C>
{
    fn owed_returns(&self) -> Result<ReturnSettlementRequest, Refusal> {
        self.0.owed_returns()
    }
    fn acknowledge_chunk(&mut self, chunk: SettledChunk) -> Result<ChunkAcknowledgement, Refusal> {
        self.0.acknowledge_chunk(chunk)
    }
}
