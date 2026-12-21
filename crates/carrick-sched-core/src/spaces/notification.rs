//! Exact live-MM notification custody. No shared record contains a host pointer.
use super::SpaceIndex;
use crate::object_wait::{
    BorrowedObjectNotificationSource, ObjectNotificationTicket, ObjectWaitError, ObjectWaitKey,
    ObjectWaitSnapshot, OwnedObjectWakeEffects, release_notifications,
};
use crate::{LockWait, ThreadCtx, Waker, ZoneTables};
use core::num::NonZeroU64;
use core::sync::atomic::{AtomicU64, Ordering};

/// Independent producers: a root reader cannot wake a pending edit waiter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum SpaceWaitCause {
    PreparedOverlap,
    Editor,
    Reservations,
    PendingEdit,
    Gate,
    Metadata,
    /// A fault selection of the MM left its lane or reply. A fork waiting
    /// on the MM's live selections re-probes (#3422).
    Selection,
    /// An outstanding transfer or fault-grant slot of the MM settled (#3438).
    Transfer,
}
impl SpaceWaitCause {
    pub const ALL: [Self; 8] = [
        Self::PreparedOverlap,
        Self::Editor,
        Self::Reservations,
        Self::PendingEdit,
        Self::Gate,
        Self::Metadata,
        Self::Selection,
        Self::Transfer,
    ];
    /// The causes a held MM resource's release publishes: every cause but
    /// `Selection`, which a live selection's exit publishes
    /// ([`ZoneTables::release_bound_selection`]) and a retirement's terminal
    /// edge. Kept apart so a resource release's frame does not grow.
    pub const RESOURCE: [Self; 6] = [
        Self::PreparedOverlap,
        Self::Editor,
        Self::Reservations,
        Self::PendingEdit,
        Self::Gate,
        Self::Metadata,
    ];
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpaceNotificationIdentity {
    pub mm: NonZeroU64,
    pub incarnation: NonZeroU64,
}
pub type CapturedSpaceWake<'a, C> =
    dyn for<'z> Fn(&'z ZoneTables<C>, Waker, OwnedObjectWakeEffects<'z, C>) + 'a;

/// Delivery authority borrowed for the lifetime of a release venue.
#[derive(Clone, Copy)]
pub enum SpaceWakeDelivery<'a, C: Copy + Send + Sync + zerocopy::FromZeros = ThreadCtx> {
    Function(for<'z> fn(&'z ZoneTables<C>, Waker, OwnedObjectWakeEffects<'z, C>)),
    Captured(&'a CapturedSpaceWake<'a, C>),
}
impl<C: Copy + Send + Sync + zerocopy::FromZeros> SpaceWakeDelivery<'_, C> {
    pub fn invoke(
        self,
        zone: &ZoneTables<C>,
        waker: Waker,
        effects: OwnedObjectWakeEffects<'_, C>,
    ) {
        match self {
            Self::Function(deliver) => deliver(zone, waker, effects),
            Self::Captured(deliver) => deliver(zone, waker, effects),
        }
    }
}
#[derive(Clone, Copy)]
pub struct SpaceReleaseVenue<'a, C: Copy + Send + Sync + zerocopy::FromZeros = ThreadCtx> {
    pub zone: &'a ZoneTables<C>,
    pub waker: Waker,
    pub deliver: SpaceWakeDelivery<'a, C>,
}
impl<C: Copy + Send + Sync + zerocopy::FromZeros> SpaceReleaseVenue<'_, C> {
    pub fn publish(self, ticket: ObjectNotificationTicket<'_, C>) {
        ticket.publish(self.waker, &|effects| {
            self.deliver.invoke(self.zone, self.waker, effects)
        });
    }
}
/// Lock-word state after releasing a resource. The high flag requires the
/// next root holder to carry authenticated notification authority.
#[derive(Clone, Copy)]
pub enum ResourceUnlocked {
    Plain,
    NotificationRoot,
}
pub const ROOT_NOTIFICATION_REQUIRED: u64 = 1 << 63;
impl ResourceUnlocked {
    pub fn word(self) -> u64 {
        match self {
            Self::Plain => 0,
            Self::NotificationRoot => ROOT_NOTIFICATION_REQUIRED,
        }
    }
}
const ACTIVE: u64 = 1 << 63;
const CLOSING: u64 = 1 << 62;
const BINDING: u64 = 1 << 61;
const FINISHING: u64 = 1 << 60;
const COUNT: u64 = FINISHING - 1;
/// Appended to a SpaceEntry. One base publisher per cause, one live admission
/// count around derivation. Counted tickets independently exclude queue rebind.
#[repr(C)]
pub(super) struct NotificationSource {
    state: AtomicU64,
    mm: AtomicU64,
    incarnation: AtomicU64,
    retirement: AtomicU64,
}
impl NotificationSource {
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
            mm: AtomicU64::new(0),
            incarnation: AtomicU64::new(0),
            retirement: AtomicU64::new(0),
        }
    }
    pub fn empty(&self) -> bool {
        self.state.load(Ordering::Acquire) == 0
    }
    pub fn attached(&self) -> bool {
        self.state.load(Ordering::Acquire) & ACTIVE != 0
    }
    /// Claim the entry's unique retirement and unpublish it at once: from
    /// here no lookup finds the MM ([`super::AddressSpaces::unpublished`]
    /// holds), whatever borrowers remain. Only the index's reuse waits for
    /// the last borrower ([`Self::finish_entry_retirement`]), so a
    /// borrower's release is never the unpublication a carrier waits for.
    pub(super) fn claim_entry_retirement(&self, spaces: &super::AddressSpaces, index: SpaceIndex) {
        assert!(
            self.retirement
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok(),
            "entry retirement is unique"
        );
        spaces.clear_retired_entry(index);
    }
    pub(super) fn reusable(&self) -> bool {
        self.empty() && matches!(self.retirement.load(Ordering::Acquire), 0 | 2)
    }
    pub(super) fn prepare_entry(&self) {
        self.retirement.store(0, Ordering::Release);
    }
    /// The last borrower of a retired (already unpublished) entry makes
    /// its index reusable.
    pub(super) fn finish_entry_retirement(&self) {
        if self.empty() {
            let _ = self
                .retirement
                .compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire);
        }
    }
    fn identity(&self) -> Option<SpaceNotificationIdentity> {
        Some(SpaceNotificationIdentity {
            mm: NonZeroU64::new(self.mm.load(Ordering::Acquire))?,
            incarnation: NonZeroU64::new(self.incarnation.load(Ordering::Acquire))?,
        })
    }
    fn release<C: Copy + Send + Sync + zerocopy::FromZeros>(
        &self,
        zone: &ZoneTables<C>,
        index: SpaceIndex,
    ) {
        let previous = self.state.fetch_sub(1, Ordering::AcqRel);
        assert!(previous & COUNT != 0, "notification admission underflow");
        if previous & COUNT == 1 {
            self.finish(zone, index);
            self.finish_entry_retirement();
        }
    }
    fn finish<C: Copy + Send + Sync + zerocopy::FromZeros>(
        &self,
        zone: &ZoneTables<C>,
        index: SpaceIndex,
    ) {
        let state = self.state.load(Ordering::Acquire);
        if state & COUNT != 0 || state & (BINDING | FINISHING) != 0 || state & CLOSING == 0 {
            return;
        }
        if self
            .state
            .compare_exchange(state, FINISHING, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let incarnation = self.incarnation.load(Ordering::Acquire);
        if state & ACTIVE != 0 {
            for cause in SpaceWaitCause::ALL {
                let key = notification_key(index, incarnation, cause);
                // SAFETY: FINISHING uniquely owns the detached durable base pins;
                // every borrower that could derive from them has released admission.
                drop(unsafe { zone.retained_object_notification(key) });
            }
        }
        // Failed/inactive admissions may have incremented the low count during
        // destruction. Preserve it; rebinding requires the exact empty word.
        self.state
            .fetch_and(!(FINISHING | CLOSING), Ordering::Release);
        self.finish_entry_retirement();
    }
}
fn notification_key(index: SpaceIndex, incarnation: u64, cause: SpaceWaitCause) -> ObjectWaitKey {
    ObjectWaitKey::live_space_cause(index.index(), incarnation, cause)
}
/// Zone-bound membership. The index is discovered from the exact live MM;
/// callers cannot transplant an index or pair it with another zone.
#[derive(Clone, Copy)]
pub struct SpaceEntryHandle<'a, C: Copy + Send + Sync + zerocopy::FromZeros = ThreadCtx> {
    zone: &'a ZoneTables<C>,
    index: SpaceIndex,
    mm: NonZeroU64,
}
impl<'a, C: Copy + Send + Sync + zerocopy::FromZeros> SpaceEntryHandle<'a, C> {
    pub fn index(self) -> SpaceIndex {
        self.index
    }
    fn identity(self, incarnation: NonZeroU64) -> SpaceNotificationIdentity {
        SpaceNotificationIdentity {
            mm: self.mm,
            incarnation,
        }
    }
    pub fn notification_key(
        self,
        incarnation: NonZeroU64,
        cause: SpaceWaitCause,
    ) -> Result<ObjectWaitKey, ObjectWaitError> {
        if self.zone.spaces.key(self.index) != self.mm.get() {
            return Err(ObjectWaitError::Stale);
        }
        Ok(notification_key(self.index, incarnation.get(), cause))
    }
    pub fn admit_notifications(
        self,
        incarnation: NonZeroU64,
        wait: &impl LockWait<C>,
        completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
    ) -> Result<(), ObjectWaitError> {
        self.zone.admit_space_notifications(
            self.index,
            self.identity(incarnation),
            wait,
            completion,
        )
    }
    /// Borrow the currently published source for this exact MM. Admission
    /// authenticates ACTIVE, identity and key while retaining source lifetime;
    /// the reservation mutex is not required to observe its publication.
    pub fn live_notifications(self) -> Result<SpaceNotificationLease<'a, C>, ObjectWaitError> {
        self.zone
            .editor_notification(self.index, self.mm.get())
            .ok_or(ObjectWaitError::Stale)
    }
    pub fn notifications(
        self,
        incarnation: NonZeroU64,
    ) -> Result<SpaceNotificationLease<'a, C>, ObjectWaitError> {
        self.zone
            .borrow_space_notifications(self.index, self.identity(incarnation))
    }
    /// Retire a closed entry without waiting for already admitted source
    /// borrowers. The entry is unpublished before this returns, so the MM's
    /// retirement is complete for every observer of
    /// [`super::AddressSpaces::unpublished`] (the carrier's reclaim). The
    /// last borrower only makes the index reusable; publication skips it
    /// until then.
    pub fn retire_entry(self, venue: SpaceReleaseVenue<'_, C>) {
        assert!(
            core::ptr::eq(venue.zone, self.zone),
            "retirement source zone"
        );
        assert!(self.zone.spaces.gate(self.index) & super::GATE_CLOSED != 0);
        assert!(self.zone.spaces.is_editor_word_clear(self.index));
        assert_eq!(self.zone.spaces.key(self.index), self.mm.get());
        let source = &self.zone.spaces.entry(self.index).notifications;
        // Pin before claiming retirement, so a concurrent last borrower cannot
        // finish/recycle the entry underneath this terminal publisher. Inspect
        // ACTIVE only after excluding new admissions: a binder may have become
        // live between the pin and retirement claim.
        let previous = source.state.fetch_add(1, Ordering::AcqRel);
        assert!(
            previous & COUNT != COUNT,
            "notification admission exhaustion"
        );
        source.claim_entry_retirement(&self.zone.spaces, self.index);
        let closing = source.state.fetch_or(CLOSING, Ordering::SeqCst);
        if closing & !COUNT == ACTIVE {
            let Some(identity) = source.identity() else {
                unreachable!("active source identity");
            };
            assert_eq!(identity.mm, self.mm);
            SpaceNotificationLease {
                zone: self.zone,
                index: self.index,
                source,
                identity,
            }
            .publish_terminal(venue);
        } else {
            source.release(self.zone, self.index);
        }
        source.finish(self.zone, self.index);
    }
    pub fn close_notifications(
        self,
        incarnation: NonZeroU64,
        venue: SpaceReleaseVenue<'_, C>,
    ) -> Result<(), ObjectWaitError> {
        assert!(core::ptr::eq(venue.zone, self.zone), "closing source zone");
        self.zone
            .close_space_notifications(self.index, self.identity(incarnation), venue)
    }
}
/// Private release custody: unlock exactly once before revision advancement
/// and retain every advanced publication through callback unwinding.
struct ResourceRelease<'a, 'z, 'c, C: Copy + Send + Sync + zerocopy::FromZeros = ThreadCtx> {
    word: Option<&'a AtomicU64>,
    unlocked: ResourceUnlocked,
    publications: [Option<crate::object_wait::ObjectNotificationPublication<'z, 'c, C>>;
        SpaceWaitCause::RESOURCE.len()],
}
impl<C: Copy + Send + Sync + zerocopy::FromZeros> ResourceRelease<'_, '_, '_, C> {
    fn unlock(&mut self) {
        #[cfg(test)]
        if self.word.is_some() {
            tests::before_resource_unlock();
        }
        if let Some(word) = self.word.take() {
            word.store(self.unlocked.word(), Ordering::SeqCst);
        }
    }
}
impl<C: Copy + Send + Sync + zerocopy::FromZeros> Drop for ResourceRelease<'_, '_, '_, C> {
    fn drop(&mut self) {
        self.unlock();
        for publication in &mut self.publications {
            if let Some(publication) = publication.take() {
                publication.publish();
            }
        }
    }
}
/// Non-owning view licensed by a counted live-source admission. Its Drop can
/// complete retirement but never reconstructs or decrements a base pin twice.
pub struct SpaceNotificationLease<'a, C: Copy + Send + Sync + zerocopy::FromZeros = ThreadCtx> {
    zone: &'a ZoneTables<C>,
    index: SpaceIndex,
    source: &'a NotificationSource,
    identity: SpaceNotificationIdentity,
}
impl<'a, C: Copy + Send + Sync + zerocopy::FromZeros> SpaceNotificationLease<'a, C> {
    fn publish_terminal(self, venue: SpaceReleaseVenue<'_, C>) {
        // CLOSING is already visible: this edge means the exact source is
        // unavailable, not that a resource is ready for another attempt.
        // Retain all receipts before the first callback can run.
        let complete = |effects: OwnedObjectWakeEffects<'_, C>| {
            venue.deliver.invoke(venue.zone, venue.waker, effects)
        };
        let publications = release_notifications(
            SpaceWaitCause::ALL.map(|cause| Some(self.reserve(cause))),
            || {}, // Source closure is already visible.
            venue.waker,
            &complete,
        );
        for publication in publications.into_iter().flatten() {
            publication.publish();
        }
    }

    /// Closing admission is visible to a waiter before it publishes a park.
    pub fn is_live(&self) -> bool {
        let state = self.source.state.load(Ordering::Acquire);
        state & (ACTIVE | CLOSING) == ACTIVE
            && self.source.retirement.load(Ordering::Acquire) == 0
            && self.zone.spaces.key(self.index) == self.identity.mm.get()
    }
    pub fn identity(&self) -> SpaceNotificationIdentity {
        self.identity
    }
    pub fn key(&self, cause: SpaceWaitCause) -> ObjectWaitKey {
        notification_key(self.index, self.identity.incarnation.get(), cause)
    }
    pub fn reserve(&self, cause: SpaceWaitCause) -> ObjectNotificationTicket<'a, C> {
        // This view's lifetime is bounded by the live admission below. No
        // owning source reconstruction, queue admission or lock acquisition.
        BorrowedObjectNotificationSource::from_live_admission(self.zone, self.key(cause), self)
            .reserve()
    }
    /// Close an exact source and release its final protected resource before
    /// delivering terminal edges. The counted lease keeps all cause pins live.
    ///
    /// `held_by` names the editor a closed child retires under (#3708): that
    /// guard still holds the child's editor word, so no other lane can take
    /// it between retirement and this release; it releases after `CLOSING`
    /// is visible, when a new admission is already refused as stale.
    ///
    /// # Safety
    /// The caller owns `word` exclusively for this exact MM and has finished
    /// all protected mutation. It must not unlock or access that resource again.
    pub unsafe fn release_retiring_resource(
        &self,
        venue: SpaceReleaseVenue<'_, C>,
        word: &AtomicU64,
        unlocked: ResourceUnlocked,
        held_by: Option<super::EditorHolder>,
    ) {
        assert!(core::ptr::eq(venue.zone, self.zone), "retiring source zone");
        assert!(self.zone.spaces.gate(self.index) & super::GATE_CLOSED != 0);
        match held_by {
            None => assert!(self.zone.spaces.is_editor_word_clear(self.index)),
            Some(holder) => assert_eq!(
                self.zone.spaces.active_editor(self.index),
                Some(holder),
                "a closed child retires under its own held editor"
            ),
        }
        self.source.state.fetch_or(CLOSING, Ordering::SeqCst);
        // SAFETY: the caller supplies the same exact exclusive resource custody.
        unsafe { self.release_resource(venue, word, unlocked, &SpaceWaitCause::RESOURCE) };
        // The fork gate's cause holds no resource: its terminal edge alone.
        self.publish_selection_edge(venue);
        self.publish_transfer_edge(venue);
    }
    #[cold]
    #[inline(never)]
    fn publish_transfer_edge(&self, venue: SpaceReleaseVenue<'_, C>) {
        venue.publish(self.reserve(SpaceWaitCause::Transfer));
    }
    /// Publish this source's `Selection` edge. Out of line: the root guard's
    /// drop inlines its release, and this ticket must not grow that frame.
    #[cold]
    #[inline(never)]
    pub fn publish_selection_edge(&self, venue: SpaceReleaseVenue<'_, C>) {
        venue.publish(self.reserve(SpaceWaitCause::Selection));
    }
    /// Unlock before advancing revisions, then publish with retained source
    /// custody. A contender that refused the held resource cannot sample a
    /// revision newer than that resource's final unlock.
    ///
    /// # Safety
    /// The caller owns the exact MM resource represented by `word`, exclusively
    /// until this method stores the typed unlocked state. It must cease using
    /// protected data before calling and must not unlock a second time.
    pub unsafe fn release_resource(
        &self,
        venue: SpaceReleaseVenue<'_, C>,
        word: &AtomicU64,
        unlocked: ResourceUnlocked,
        causes: &[SpaceWaitCause],
    ) {
        assert!(
            core::ptr::eq(venue.zone, self.zone),
            "release belongs to exact source zone"
        );
        let completion = |effects: crate::object_wait::OwnedObjectWakeEffects<'_, C>| {
            venue.deliver.invoke(venue.zone, venue.waker, effects)
        };
        let mut release = ResourceRelease {
            word: Some(word),
            unlocked,
            publications: [const { None }; SpaceWaitCause::RESOURCE.len()],
        };
        // `Selection` holds no resource: its edge is published by
        // `publish_selection_edge`, never by a resource's release.
        debug_assert!(!causes.contains(&SpaceWaitCause::Selection));
        let tickets = SpaceWaitCause::RESOURCE
            .map(|cause| causes.contains(&cause).then(|| self.reserve(cause)));
        release.publications =
            release_notifications(tickets, || release.unlock(), venue.waker, &completion);
        drop(release);
    }

    pub fn observe(&self, cause: SpaceWaitCause) -> ObjectWaitSnapshot {
        self.zone.notification_snapshot(self.key(cause))
    }
    /// True while `key` names one of this source's causes and that cause
    /// still reads `observed`. A park rechecks the key its probe named, never
    /// the cause that first refused the call: the two differ when the holder
    /// changed between the refusal and the probe (#2763).
    pub fn still_at(&self, key: ObjectWaitKey, observed: ObjectWaitSnapshot) -> bool {
        SpaceWaitCause::ALL
            .into_iter()
            .any(|cause| self.key(cause) == key && self.observe(cause) == observed)
    }
}
impl<C: Copy + Send + Sync + zerocopy::FromZeros> Drop for SpaceNotificationLease<'_, C> {
    fn drop(&mut self) {
        self.source.release(self.zone, self.index);
    }
}
impl<C: Copy + Send + Sync + zerocopy::FromZeros> ZoneTables<C> {
    pub fn space_entry(&self, mm: NonZeroU64) -> Option<SpaceEntryHandle<'_, C>> {
        self.spaces.find(mm.get()).map(|index| SpaceEntryHandle {
            zone: self,
            index,
            mm,
        })
    }

    /// Uncount the selection that left `mm`'s lane or reply, then publish
    /// the MM's `Selection` release so a waiting fork re-probes once. The count falls before the revision moves: a fork that sampled
    /// the revision and then read a nonzero count is woken by this publish.
    /// `Err` on an uncounted selection, a broken invariant.
    pub fn release_bound_selection(
        &self,
        mm: NonZeroU64,
        venue: SpaceReleaseVenue<'_, C>,
    ) -> Result<(), super::UncountedSelection> {
        self.spaces.unbind_selection(mm.get())?;
        if let Some(entry) = self.space_entry(mm)
            && let Ok(lease) = entry.live_notifications()
        {
            lease.publish_selection_edge(venue);
            venue.publish(lease.reserve(SpaceWaitCause::Transfer));
        }
        Ok(())
    }

    /// Publish one release `cause` on `mm`'s live notification source
    /// through `venue`, so every parker that observed that cause re-probes
    /// once. The source is held while the release publishes. `false`, with
    /// nothing published, when `mm` has no live source: no caller can be
    /// parked on one of its causes.
    pub fn publish_space_release(
        &self,
        mm: NonZeroU64,
        cause: SpaceWaitCause,
        venue: SpaceReleaseVenue<'_, C>,
    ) -> bool {
        let Some(lease) = self
            .space_entry(mm)
            .and_then(|entry| entry.live_notifications().ok())
        else {
            return false;
        };
        venue.publish(lease.reserve(cause));
        true
    }

    /// Publish a carrier-wide `SpaceWaitCause::Metadata` wake to every
    /// currently live address space so waiters parked on metadata capacity or
    /// residency growth re-probe once new capacity arrives.
    /// Publish `SpaceWaitCause::Transfer` to `mm`'s live notifications, or
    /// every live address space when a slot settled before decoding `mm`.
    pub fn notify_transfer_waiters(&self, mm: Option<NonZeroU64>, venue: SpaceReleaseVenue<'_, C>) {
        if let Some(mm) = mm {
            self.publish_space_release(mm, SpaceWaitCause::Transfer, venue);
            return;
        }
        for raw in 0..super::ADDRESS_SPACES {
            let Some(index) = SpaceIndex::from_index(raw) else {
                continue;
            };
            let Some(mm) = NonZeroU64::new(self.spaces.key(index)) else {
                continue;
            };
            let entry = SpaceEntryHandle {
                zone: self,
                index,
                mm,
            };
            if let Ok(lease) = entry.live_notifications() {
                venue.publish(lease.reserve(SpaceWaitCause::Transfer));
            }
        }
    }

    pub fn notify_metadata_waiters(&self, venue: SpaceReleaseVenue<'_, C>) {
        for raw in 0..super::ADDRESS_SPACES {
            let Some(index) = SpaceIndex::from_index(raw) else {
                continue;
            };
            let Some(mm) = NonZeroU64::new(self.spaces.key(index)) else {
                continue;
            };
            let entry = SpaceEntryHandle {
                zone: self,
                index,
                mm,
            };
            if let Ok(lease) = entry.live_notifications() {
                venue.publish(lease.reserve(SpaceWaitCause::Metadata));
            }
        }
    }

    /// Bind while the root's admission guard excludes publication/retirement.
    /// All cause pins are acquired before ACTIVE publication; refusal unwinds
    /// every acquired pin, leaving no admitted source.
    pub(crate) fn admit_space_notifications(
        &self,
        index: SpaceIndex,
        identity: SpaceNotificationIdentity,
        wait: &impl LockWait<C>,
        completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
    ) -> Result<(), ObjectWaitError> {
        let entry = self.spaces.entry(index);
        if self.spaces.key(index) != identity.mm.get() {
            return Err(ObjectWaitError::Stale);
        }
        let source = &entry.notifications;
        source
            .state
            .compare_exchange(0, BINDING, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| ObjectWaitError::Occupied)?;
        let result = (|| {
            if self.spaces.key(index) != identity.mm.get()
                || source.retirement.load(Ordering::Acquire) != 0
            {
                return Err(ObjectWaitError::Stale);
            }
            let mut pins: [Option<crate::object_wait::ObjectNotificationSource<'_, C>>;
                SpaceWaitCause::ALL.len()] = core::array::from_fn(|_| None);
            for (at, cause) in SpaceWaitCause::ALL.into_iter().enumerate() {
                let key = notification_key(index, identity.incarnation.get(), cause);
                if self.notification_generation(key) != key.generation() {
                    self.bind_object_wait_with_completion(key, wait, completion)?;
                }
                pins[at] = Some(
                    self.admit_object_notification(key, wait, completion)?
                        .into_source(),
                );
            }
            source.mm.store(identity.mm.get(), Ordering::Relaxed);
            source
                .incarnation
                .store(identity.incarnation.get(), Ordering::Relaxed);
            for pin in pins.into_iter().flatten() {
                let _ = pin.detach();
            }
            Ok(())
        })();
        if result.is_ok() {
            source.state.fetch_xor(BINDING | ACTIVE, Ordering::Release);
        } else {
            source.state.fetch_and(!BINDING, Ordering::Release);
        }
        if source.retirement.load(Ordering::Acquire) != 0 {
            source.state.fetch_or(CLOSING, Ordering::AcqRel);
            source.finish(self, index);
            return Err(ObjectWaitError::Stale);
        }
        source.finish(self, index);
        result
    }
    pub(crate) fn borrow_space_notifications(
        &self,
        index: SpaceIndex,
        identity: SpaceNotificationIdentity,
    ) -> Result<SpaceNotificationLease<'_, C>, ObjectWaitError> {
        let source = &self.spaces.entry(index).notifications;
        if source.retirement.load(Ordering::Acquire) != 0 {
            return Err(ObjectWaitError::Stale);
        }
        let previous = source.state.fetch_add(1, Ordering::AcqRel);
        assert!(
            previous & COUNT != COUNT,
            "notification admission exhaustion"
        );
        if previous & !COUNT != ACTIVE
            || source.identity() != Some(identity)
            || self.spaces.key(index) != identity.mm.get()
        {
            source.release(self, index);
            return Err(ObjectWaitError::Stale);
        }
        Ok(SpaceNotificationLease {
            zone: self,
            index,
            source,
            identity,
        })
    }
    pub(crate) fn close_space_notifications(
        &self,
        index: SpaceIndex,
        identity: SpaceNotificationIdentity,
        venue: SpaceReleaseVenue<'_, C>,
    ) -> Result<(), ObjectWaitError> {
        if self.spaces.gate(index) & super::GATE_CLOSED == 0
            || !self.spaces.is_editor_word_clear(index)
        {
            return Err(ObjectWaitError::Occupied);
        }
        let lease = self.borrow_space_notifications(index, identity)?;
        lease.source.state.fetch_or(CLOSING, Ordering::SeqCst);
        lease.publish_terminal(venue);
        Ok(())
    }
    pub(super) fn editor_notification(
        &self,
        index: SpaceIndex,
        mm: u64,
    ) -> Option<SpaceNotificationLease<'_, C>> {
        let source = &self.spaces.entry(index).notifications;
        if !source.attached() {
            return None;
        }
        let identity = source.identity()?;
        if identity.mm.get() != mm {
            return None;
        }
        self.borrow_space_notifications(index, identity).ok()
    }
}

/// A space table paired with its release venue at the owning entrypoint.
/// Source-free construction is explicit and available only to model fixtures.
#[derive(Clone, Copy)]
pub struct SpaceAccess<'a, C: Copy + Send + Sync + zerocopy::FromZeros = ThreadCtx> {
    spaces: &'a super::AddressSpaces,
    venue: Option<SpaceReleaseVenue<'a, C>>,
}
/// Fallible host exclusion of one exact MM's guest editor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExclusionRefusal {
    Stale,
    Busy,
}

/// Owns one gate raise and its sourceful release until physical work finishes.
pub struct SpaceExclusion<'a, C: Copy + Send + Sync + zerocopy::FromZeros = ThreadCtx> {
    access: SpaceAccess<'a, C>,
    index: SpaceIndex,
    proof: super::ExcludedEditor<'a>,
    release: Option<(SpaceReleaseVenue<'a, C>, SpaceNotificationLease<'a, C>)>,
}
impl<C: Copy + Send + Sync + zerocopy::FromZeros> SpaceExclusion<'_, C> {
    pub fn proof(&self) -> &super::ExcludedEditor<'_> {
        &self.proof
    }
}
impl<C: Copy + Send + Sync + zerocopy::FromZeros> Drop for SpaceExclusion<'_, C> {
    fn drop(&mut self) {
        self.access
            .release_gate_with_custody(self.index, false, self.release.take());
    }
}

impl<'a, C: Copy + Send + Sync + zerocopy::FromZeros> SpaceAccess<'a, C> {
    /// Source-free tests retain the caller's exact parked context type.
    #[cfg(any(test, feature = "host-test"))]
    pub fn source_free_with_context(spaces: &'a super::AddressSpaces) -> Self {
        Self {
            spaces,
            venue: None,
        }
    }

    pub fn notified(venue: SpaceReleaseVenue<'a, C>) -> Self {
        Self {
            spaces: &venue.zone.spaces,
            venue: Some(venue),
        }
    }
    pub fn venue(self) -> Option<SpaceReleaseVenue<'a, C>> {
        self.venue
    }
    /// Retire a closed entry through its unique notification owner. A live
    /// borrower keeps the index unavailable until its final release; callers
    /// must not require synchronous source destruction.
    pub fn retire_entry(self, index: SpaceIndex) -> Result<(), ObjectWaitError> {
        if let Some(venue) = self.venue {
            let mm = NonZeroU64::new(self.spaces.key(index)).ok_or(ObjectWaitError::Stale)?;
            let entry = venue.zone.space_entry(mm).ok_or(ObjectWaitError::Stale)?;
            assert_eq!(entry.index(), index);
            entry.retire_entry(venue);
        } else {
            self.spaces.free(index);
        }
        Ok(())
    }
    pub fn table(self) -> &'a super::AddressSpaces {
        self.spaces
    }
    pub fn try_exclude_editor(
        self,
        index: SpaceIndex,
        key: u64,
    ) -> Result<SpaceExclusion<'a, C>, ExclusionRefusal> {
        if key == 0 || self.spaces.key(index) != key {
            return Err(ExclusionRefusal::Stale);
        }
        let release = if self.spaces.entry(index).notifications.attached() {
            let venue = self.venue.ok_or(ExclusionRefusal::Stale)?;
            let lease = venue
                .zone
                .editor_notification(index, key)
                .ok_or(ExclusionRefusal::Stale)?;
            Some((venue, lease))
        } else {
            None
        };
        // A known active editor cannot be excluded. Refuse before raising the
        // gate so observe/reprobe does not publish unrelated Gate releases on
        // every miss. The post-raise check below still closes editor admission
        // races and the retained source authenticates a future Editor release.
        if self.spaces.active_editor(index).is_some() {
            return Err(ExclusionRefusal::Busy);
        }
        self.spaces.raise(index);
        let exclusion = SpaceExclusion {
            access: self,
            index,
            proof: self.spaces.excluded(index),
            release,
        };
        if self.spaces.key(index) != key {
            return Err(ExclusionRefusal::Stale);
        }
        if self.spaces.active_editor(index).is_some() {
            return Err(ExclusionRefusal::Busy);
        }
        Ok(exclusion)
    }
    /// Preserve the nested host pause count and notify after decrementing it.
    pub fn lower(self, index: SpaceIndex) {
        self.release_gate(index, false);
    }
    pub fn open(self, index: SpaceIndex) {
        self.release_gate(index, true);
    }
    fn release_gate(self, index: SpaceIndex, opening: bool) {
        let entry = self.spaces.entry(index);
        let release = if entry.notifications.attached() {
            let Some(venue) = self.venue else {
                unreachable!("admitted gate release requires its venue");
            };
            let Some(lease) = venue
                .zone
                .editor_notification(index, self.spaces.key(index))
            else {
                unreachable!("live gate release admission");
            };
            Some((venue, lease))
        } else {
            None
        };
        self.release_gate_with_custody(index, opening, release);
    }
    fn release_gate_with_custody(
        self,
        index: SpaceIndex,
        opening: bool,
        release: Option<(SpaceReleaseVenue<'a, C>, SpaceNotificationLease<'a, C>)>,
    ) {
        let entry = self.spaces.entry(index);
        if let Some((venue, lease)) = release {
            let completion = |effects: OwnedObjectWakeEffects<'_, C>| {
                venue.deliver.invoke(venue.zone, venue.waker, effects)
            };
            let [Some(publication)] = release_notifications(
                [Some(lease.reserve(SpaceWaitCause::Gate))],
                || {
                    #[cfg(test)]
                    tests::before_resource_unlock();
                    if opening {
                        entry.gate.fetch_and(
                            !(super::GATE_CLOSED | super::GATE_INITIAL_BIND),
                            Ordering::SeqCst,
                        );
                    } else {
                        entry.gate.fetch_sub(1, Ordering::SeqCst);
                    }
                },
                venue.waker,
                &completion,
            ) else {
                unreachable!("one gate release ticket");
            };
            publication.publish();
        } else if opening {
            self.spaces.open(index);
        } else {
            self.spaces.lower(index);
        }
        // A slot asleep over threads only this gate held back has no object
        // wait on it: the release owes it a look at its queue (#4258).
        if let Some(venue) = self.venue
            && let Some(kicks) = OwnedObjectWakeEffects::reschedules(
                venue.zone,
                venue.waker,
                venue.zone.take_gate_sleepers(),
            )
        {
            venue.deliver.invoke(venue.zone, venue.waker, kicks);
        }
    }
    pub fn try_begin_edit(
        self,
        index: SpaceIndex,
        key: u64,
        owner: super::EditorHolder,
    ) -> Option<super::SpaceEditor<'a, C>> {
        self.spaces
            .try_begin_edit_with_venue(index, key, owner, self.venue)
    }
    pub fn try_begin_passing_edit(
        self,
        index: SpaceIndex,
        key: u64,
        owner: super::EditorHolder,
    ) -> Result<super::SpaceEditor<'a, C>, super::EditAdmissionRefusal> {
        self.spaces
            .try_begin_passing_edit(index, key, owner, self.venue)
    }
    pub fn try_begin_edit_intending(
        self,
        index: SpaceIndex,
        key: u64,
        owner: super::EditorHolder,
        slot: &mut super::ForkIntentSlot,
    ) -> Result<super::SpaceEditor<'a, C>, super::IntendingEditRefusal> {
        self.spaces
            .try_begin_edit_intending(index, key, owner, self.venue, slot)
    }
    pub fn give_up_fork_intent(self, claim: super::ForkIntentClaim) {
        self.spaces.give_up_fork_intent(claim, self.venue);
    }
    pub fn abandon_fork_intent(self, claim: super::ForkIntentClaim) {
        self.spaces.abandon_fork_intent(claim, self.venue);
    }
    pub fn try_begin_closed_child_edit(
        self,
        index: SpaceIndex,
        key: u64,
        owner: super::EditorHolder,
    ) -> Option<super::ClosedChildEditor<'a, C>> {
        self.spaces
            .try_begin_closed_child_edit_with_venue(index, key, owner, self.venue)
    }
    /// [`Self::try_begin_closed_child_edit`], naming its refusal (#3708):
    /// only [`super::EditAdmissionRefusal::Editor`] is contention.
    pub fn try_begin_closed_child_edit_cause(
        self,
        index: SpaceIndex,
        key: u64,
        owner: super::EditorHolder,
    ) -> Result<super::ClosedChildEditor<'a, C>, super::EditAdmissionRefusal> {
        self.spaces
            .try_begin_closed_child_edit_cause_with_venue(index, key, owner, self.venue)
    }
    pub fn try_begin_edit_bounded(
        self,
        index: SpaceIndex,
        key: u64,
        owner: super::EditorHolder,
        spins: u32,
    ) -> Option<super::SpaceEditor<'a, C>> {
        for _ in 0..spins.max(1) {
            if let Some(editor) = self.try_begin_edit(index, key, owner) {
                return Some(editor);
            }
            if self.spaces.gate(index) != 0
                || self.spaces.key(index) != key
                || self.spaces.has_fork_intent(index)
            {
                return None;
            }
            core::hint::spin_loop();
        }
        None
    }
}
impl<'a> SpaceAccess<'a> {
    #[cfg(any(test, feature = "host-test"))]
    pub fn source_free(spaces: &'a super::AddressSpaces) -> Self {
        Self::source_free_with_context(spaces)
    }
}

impl<C: Copy + Send + Sync + zerocopy::FromZeros> core::ops::Deref for SpaceAccess<'_, C> {
    type Target = super::AddressSpaces;
    fn deref(&self) -> &Self::Target {
        self.spaces
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for NotificationSource {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                state: _,
                mm: _,
                incarnation: _,
                retirement: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.state,
            base_offset + ::core::mem::offset_of!(Self, state) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.mm,
            base_offset + ::core::mem::offset_of!(Self, mm) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.incarnation,
            base_offset + ::core::mem::offset_of!(Self, incarnation) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.retirement,
            base_offset + ::core::mem::offset_of!(Self, retirement) as u64,
            sink,
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::BoundedSpin;
    std::thread_local! {
        static BEFORE_RESOURCE_UNLOCK: std::cell::RefCell<Option<std::boxed::Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    }
    pub(super) fn before_resource_unlock() {
        let hook = BEFORE_RESOURCE_UNLOCK.with(|slot| slot.borrow_mut().take());
        if let Some(hook) = hook {
            hook();
        }
    }
    fn zone() -> std::boxed::Box<ZoneTables> {
        let ptr = unsafe { std::alloc::alloc_zeroed(std::alloc::Layout::new::<ZoneTables>()) };
        assert!(!ptr.is_null());
        unsafe { std::boxed::Box::from_raw(ptr.cast()) }
    }
    fn deliver(_: &ZoneTables, _: Waker, effects: OwnedObjectWakeEffects<'_>) {
        let _ = effects.deliver_handbacks(&mut |_| {});
    }
    fn access(zone: &ZoneTables) -> SpaceAccess<'_> {
        SpaceAccess::notified(SpaceReleaseVenue {
            zone,
            waker: Waker::Host,
            deliver: crate::spaces::notification::SpaceWakeDelivery::Function(deliver),
        })
    }
    fn admitted(zone: &ZoneTables) -> SpaceEntryHandle<'_> {
        zone.spaces.publish_closed(77, 0x30000, 0x30000).unwrap();
        let entry = zone.space_entry(NonZeroU64::new(77).unwrap()).unwrap();
        entry
            .admit_notifications(NonZeroU64::new(1).unwrap(), &BoundedSpin(0), &|effects| {
                let _ = effects.deliver_handbacks(&mut |_| {});
            })
            .unwrap();
        entry
    }
    #[test]
    fn captured_release_delivers_exact_admitted_gate_notification() {
        let zone = zone();
        let entry = admitted(&zone);
        let notifications = entry.notifications(NonZeroU64::MIN).unwrap();
        let before = notifications.observe(SpaceWaitCause::Gate);
        let calls = core::cell::Cell::new(0);
        let delivery = |actual: &ZoneTables, waker: Waker, effects: OwnedObjectWakeEffects<'_>| {
            assert!(core::ptr::eq(actual, &*zone));
            assert_eq!(waker, Waker::Host);
            let (actual_waker, work) =
                effects.deliver_handbacks(&mut |_| panic!("no waiters enrolled"));
            assert_eq!(actual_waker, Waker::Host);
            assert_eq!(work, crate::WakeEffects::default());
            calls.set(calls.get() + 1);
        };
        SpaceAccess::notified(SpaceReleaseVenue {
            zone: &zone,
            waker: Waker::Host,
            deliver: SpaceWakeDelivery::Captured(&delivery),
        })
        .open(entry.index());
        assert_eq!(zone.spaces.gate(entry.index()), 0);
        assert_ne!(notifications.observe(SpaceWaitCause::Gate), before);
        assert_eq!(calls.get(), 1);
    }
    #[test]
    fn source_retirement_completes_already_parked_gate_operation() {
        let zone = zone();
        let entry = admitted(&zone);
        let incarnation = NonZeroU64::new(1).unwrap();
        let lease = entry.notifications(incarnation).unwrap();
        let record = zone
            .alloc_record(crate::ThreadIdentity {
                tid: 77,
                serial: 1,
                mm: 77,
                file_table: 1,
                generation: 1,
                affinity_source: crate::AffinitySource::UNBOUND,
                affinity: 0,
                lifecycle_page: 0,
                control_slot: 0,
            })
            .unwrap();
        let complete = |effects: OwnedObjectWakeEffects<'_>| {
            let _ = effects.deliver_handbacks(&mut |_| {});
        };
        lease
            .reserve(SpaceWaitCause::Gate)
            .park_host_rechecked(
                lease.observe(SpaceWaitCause::Gate),
                record,
                crate::object_wait::OperationToken::new(77, 1).unwrap(),
                &complete,
                || true,
            )
            .unwrap();
        drop(lease);
        entry
            .close_notifications(incarnation, access(&zone).venue().unwrap())
            .unwrap();
        entry.retire_entry(access(&zone).venue().unwrap());
        assert!(
            matches!(zone.record(record).claim(), crate::Claim::Host { .. }),
            "terminal source closure must return the owned operation"
        );
        assert_eq!(
            unsafe { zone.record(record).take_object_operation() }
                .unwrap()
                .index(),
            77
        );
    }

    #[test]
    fn source_close_after_predicate_observation_refuses_park_publication() {
        let zone = zone();
        let entry = admitted(&zone);
        let incarnation = NonZeroU64::new(1).unwrap();
        let lease = entry.notifications(incarnation).unwrap();
        let record = zone
            .alloc_record(crate::ThreadIdentity {
                tid: 78,
                serial: 1,
                mm: 77,
                file_table: 1,
                generation: 1,
                affinity_source: crate::AffinitySource::UNBOUND,
                affinity: 0,
                lifecycle_page: 0,
                control_slot: 0,
            })
            .unwrap();
        let complete = |effects: OwnedObjectWakeEffects<'_>| {
            let _ = effects.deliver_handbacks(&mut |_| {});
        };
        let result = lease.reserve(SpaceWaitCause::Gate).park_host_rechecked(
            lease.observe(SpaceWaitCause::Gate),
            record,
            crate::object_wait::OperationToken::new(78, 1).unwrap(),
            &complete,
            || {
                let observed = lease.is_live();
                entry
                    .close_notifications(incarnation, access(&zone).venue().unwrap())
                    .unwrap();
                observed
            },
        );
        assert_eq!(
            result,
            Err((
                ObjectWaitError::Changed,
                crate::object_wait::OperationToken::new(78, 1).unwrap()
            ))
        );
        assert!(!zone.record(record).has_object_operation());
        entry.retire_entry(access(&zone).venue().unwrap());
    }

    #[test]
    fn direct_entry_retirement_returns_every_enrolled_cause() {
        let zone = zone();
        let entry = admitted(&zone);
        let lease = entry.notifications(NonZeroU64::new(1).unwrap()).unwrap();
        let complete = |effects: OwnedObjectWakeEffects<'_>| {
            let _ = effects.deliver_handbacks(&mut |_| {});
        };
        let records = SpaceWaitCause::ALL.map(|cause| {
            let record = zone
                .alloc_record(crate::ThreadIdentity {
                    tid: 90 + cause as u64,
                    serial: 1,
                    mm: 77,
                    file_table: 1,
                    generation: 1,
                    affinity_source: crate::AffinitySource::UNBOUND,
                    affinity: 0,
                    lifecycle_page: 0,
                    control_slot: 0,
                })
                .unwrap();
            lease
                .reserve(cause)
                .park_host_rechecked(
                    lease.observe(cause),
                    record,
                    crate::object_wait::OperationToken::new(90 + cause as u64, 1).unwrap(),
                    &complete,
                    || true,
                )
                .unwrap();
            record
        });
        drop(lease);
        entry.retire_entry(access(&zone).venue().unwrap());
        for record in records {
            assert!(matches!(
                zone.record(record).claim(),
                crate::Claim::Host { .. }
            ));
            assert!(unsafe { zone.record(record).take_object_operation() }.is_some());
        }
    }

    #[test]
    fn root_then_entry_retirement_returns_every_enrolled_cause() {
        let zone = zone();
        let entry = admitted(&zone);
        let lease = entry.notifications(NonZeroU64::new(1).unwrap()).unwrap();
        let complete = |effects: OwnedObjectWakeEffects<'_>| {
            let _ = effects.deliver_handbacks(&mut |_| {});
        };
        let records = SpaceWaitCause::ALL.map(|cause| {
            let record = zone
                .alloc_record(crate::ThreadIdentity {
                    tid: 90 + cause as u64,
                    serial: 1,
                    mm: 77,
                    file_table: 1,
                    generation: 1,
                    affinity_source: crate::AffinitySource::UNBOUND,
                    affinity: 0,
                    lifecycle_page: 0,
                    control_slot: 0,
                })
                .unwrap();
            lease
                .reserve(cause)
                .park_host_rechecked(
                    lease.observe(cause),
                    record,
                    crate::object_wait::OperationToken::new(90 + cause as u64, 1).unwrap(),
                    &complete,
                    || true,
                )
                .unwrap();
            record
        });
        let venue = access(&zone).venue().unwrap();
        zone.spaces.close(entry.index());
        let held = core::sync::atomic::AtomicU64::new(1);
        // SAFETY: models the reservations guard's ordered root release before entry retirement.
        unsafe { lease.release_retiring_resource(venue, &held, ResourceUnlocked::Plain, None) };
        drop(lease);
        entry.retire_entry(venue);
        for record in records {
            assert!(matches!(
                zone.record(record).claim(),
                crate::Claim::Host { .. }
            ));
            assert!(unsafe { zone.record(record).take_object_operation() }.is_some());
        }
    }

    /// #4258 §2.1 rule 2, `Gate`: a native record queued on an idle slot
    /// while a pause of its space is raised is no work of that slot's
    /// executor, a record behind it still runs, and lowering the gate owes
    /// the slot the reschedule that makes its idle vCPU look again.
    #[test]
    fn a_released_gate_reschedules_the_slot_that_queues_its_space() {
        let zone = zone();
        let entry = admitted(&zone);
        access(&zone).open(entry.index());
        let slot = crate::SlotId::new(1);
        let passes = crate::OwedPasses::new();
        let record = zone
            .alloc_record(crate::ThreadIdentity {
                tid: 81,
                serial: 1,
                mm: 77,
                file_table: 1,
                generation: 1,
                affinity_source: crate::AffinitySource::UNBOUND,
                affinity: 0,
                lifecycle_page: 0,
                control_slot: 0,
            })
            .unwrap();
        assert!(zone.mark_native_owned(record));
        assert!(zone.requeue_preempted(slot, record, &passes).is_queued());
        assert!(!zone.head_needs_host(slot), "an open space runs in ring");

        access(&zone).raise(entry.index());
        assert!(
            !zone.head_needs_host(slot),
            "a gate-blocked native head is not its executor's to load"
        );
        assert_eq!(zone.runnable_head(slot), None);
        assert_eq!(zone.head_demand(slot), crate::HeadDemand::Gate);
        assert!(
            zone.enter_idle(slot, true, &passes),
            "the slot sleeps: nothing it could poll for makes its head run"
        );

        let owed = core::cell::RefCell::new(std::vec::Vec::new());
        let delivery = |_: &ZoneTables, _: Waker, effects: OwnedObjectWakeEffects<'_>| {
            let (_, work) = effects.deliver_handbacks(&mut |_| {});
            owed.borrow_mut().extend(work.sgi_slots());
        };
        SpaceAccess::notified(SpaceReleaseVenue {
            zone: &zone,
            waker: Waker::Host,
            deliver: SpaceWakeDelivery::Captured(&delivery),
        })
        .lower(entry.index());
        assert_eq!(*owed.borrow(), [slot], "the release wakes the queuing slot");
        assert_eq!(zone.runnable_head(slot), Some(record));
        assert!(passes.is_empty());
    }

    #[test]
    fn nested_gate_release_keeps_count_and_publishes_final_edge() {
        let zone = zone();
        let entry = admitted(&zone);
        let spaces = access(&zone);
        spaces.open(entry.index());
        let lease = entry.notifications(NonZeroU64::new(1).unwrap()).unwrap();
        let key = lease.key(SpaceWaitCause::Gate);
        spaces.raise(entry.index());
        spaces.raise(entry.index());
        spaces.lower(entry.index());
        assert_eq!(spaces.gate(entry.index()), 1);
        assert!(
            spaces
                .try_begin_edit(
                    entry.index(),
                    77,
                    super::super::EditorHolder::from_worker(0).unwrap()
                )
                .is_none()
        );
        let before = zone.object_queue_census(key.index()).unwrap().epoch;
        spaces.lower(entry.index());
        assert_eq!(spaces.gate(entry.index()), 0);
        assert!(
            zone.object_queue_census(key.index()).unwrap().epoch > before,
            "final nested gate release must publish its actual producer edge"
        );
        assert!(
            spaces
                .try_begin_edit(
                    entry.index(),
                    77,
                    super::super::EditorHolder::from_worker(0).unwrap()
                )
                .is_some()
        );
        spaces.close(entry.index());
        entry
            .close_notifications(NonZeroU64::new(1).unwrap(), access(&zone).venue().unwrap())
            .unwrap();
    }
    #[test]
    fn close_with_live_borrow_defers_entry_reuse_until_last_release() {
        let zone = zone();
        let entry = admitted(&zone);
        let index = entry.index();
        let incarnation = NonZeroU64::new(1).unwrap();
        let lease = entry.notifications(incarnation).unwrap();
        let ticket = lease.reserve(SpaceWaitCause::Editor);
        entry.retire_entry(access(&zone).venue().unwrap());
        assert!(entry.notifications(incarnation).is_err());
        // rev3022d P0: retirement unpublishes the entry itself; the
        // borrower's release (which a carrier never observes) only frees
        // the index for reuse.
        assert_eq!(
            zone.spaces.key(index),
            super::super::FREED,
            "retirement unpublishes the entry past a live borrow"
        );
        assert!(zone.spaces.find(77).is_none());
        assert!(zone.spaces.unpublished(77).is_some());
        assert!(
            !zone.spaces.entry(index).notifications.reusable(),
            "borrow retains the old index"
        );
        assert_ne!(
            zone.spaces
                .publish_closed(77 + super::super::ADDRESS_SPACES as u64, 0x60000, 0x60000),
            Some(index),
            "a borrowed retired index is not reused"
        );
        drop(lease);
        assert!(zone.spaces.entry(index).notifications.reusable());
        let replacement_mm = 77 + 2 * super::super::ADDRESS_SPACES as u64;
        let replacement = zone
            .spaces
            .publish_closed(replacement_mm, 0x50000, 0x50000)
            .unwrap();
        assert_eq!(replacement, index);
        let next = zone
            .space_entry(NonZeroU64::new(replacement_mm).unwrap())
            .unwrap();
        let complete = |effects: OwnedObjectWakeEffects<'_>| {
            let _ = effects.deliver_handbacks(&mut |_| {});
        };
        assert_eq!(
            next.admit_notifications(NonZeroU64::new(2).unwrap(), &BoundedSpin(0), &complete),
            Err(ObjectWaitError::Occupied),
            "outstanding old ticket prevents cause queue rebind"
        );
        ticket.publish(Waker::Host, &complete);
        next.admit_notifications(NonZeroU64::new(2).unwrap(), &BoundedSpin(0), &complete)
            .unwrap();
        assert!(entry.notifications(incarnation).is_err());
        next.retire_entry(access(&zone).venue().unwrap());
    }
    #[test]
    fn source_binding_loses_to_entry_retirement_without_resurrection() {
        let zone = zone();
        let index = zone.spaces.publish_closed(77, 0x30000, 0x30000).unwrap();
        let entry = zone.space_entry(NonZeroU64::new(77).unwrap()).unwrap();
        let source = &zone.spaces.entry(index).notifications;
        // Exact admission gap: the binder has won shared exclusion, but has
        // not validated the key or published any base pin yet.
        source.state.store(BINDING, Ordering::Release);
        entry.retire_entry(access(&zone).venue().unwrap());
        assert_eq!(zone.spaces.key(index), super::super::FREED);
        assert!(!source.reusable());
        source.state.fetch_and(!BINDING, Ordering::Release);
        source.finish(&zone, index);
        let complete = |effects: OwnedObjectWakeEffects<'_>| {
            let _ = effects.deliver_handbacks(&mut |_| {});
        };
        assert_eq!(
            entry.admit_notifications(NonZeroU64::new(1).unwrap(), &BoundedSpin(0), &complete),
            Err(ObjectWaitError::Stale)
        );
        assert!(source.reusable());
    }
    #[test]
    fn cause_identity_and_appended_geometry_are_exact() {
        let zone = zone();
        let entry = admitted(&zone);
        for cause in SpaceWaitCause::ALL {
            let key = entry
                .notification_key(NonZeroU64::new(1).unwrap(), cause)
                .unwrap();
            assert_eq!(
                key,
                ObjectWaitKey::address_space_cause(entry.index().index(), 1, cause).unwrap()
            );
            for other in SpaceWaitCause::ALL {
                if other != cause {
                    assert_ne!(
                        key.index(),
                        entry
                            .notification_key(NonZeroU64::new(1).unwrap(), other)
                            .unwrap()
                            .index()
                    );
                }
            }
        }
        assert_eq!(
            core::mem::size_of_val(&zone.space_cause_waits),
            (SpaceWaitCause::ALL.len() - 1)
                * super::super::ADDRESS_SPACES
                * core::mem::size_of::<crate::object_wait::ObjectQueue>()
        );
        assert_eq!(core::mem::size_of::<super::super::SpaceEntry>(), 384);
        assert_eq!(
            core::mem::offset_of!(super::super::SpaceEntry, notifications),
            344
        );
        entry.retire_entry(access(&zone).venue().unwrap());
    }
    #[test]
    fn every_cause_refuses_release_before_enrollment_and_ignores_other_causes() {
        use crate::object_wait::OperationToken;
        for cause in SpaceWaitCause::ALL {
            let zone = zone();
            let entry = admitted(&zone);
            let lease = entry.notifications(NonZeroU64::new(1).unwrap()).unwrap();
            let snapshot = lease.observe(cause);
            let other = if cause == SpaceWaitCause::Editor {
                SpaceWaitCause::Reservations
            } else {
                SpaceWaitCause::Editor
            };
            access(&zone).venue().unwrap().publish(lease.reserve(other));
            assert_eq!(
                lease.observe(cause),
                snapshot,
                "unrelated producer cannot reschedule this cause"
            );
            access(&zone).venue().unwrap().publish(lease.reserve(cause));
            let complete = |effects: OwnedObjectWakeEffects<'_>| {
                let _ = effects.deliver_handbacks(&mut |_| {});
            };
            let queue = zone
                .object_wait_with_completion(lease.key(cause), &BoundedSpin(0), &complete)
                .unwrap();
            let record = zone
                .alloc_record(crate::ThreadIdentity {
                    tid: 77,
                    serial: 1,
                    mm: 77,
                    file_table: 1,
                    generation: 1,
                    affinity_source: crate::AffinitySource::UNBOUND,
                    affinity: 0,
                    lifecycle_page: 0,
                    control_slot: 0,
                })
                .unwrap();
            assert!(matches!(
                queue.park(snapshot, record, OperationToken::new(77, 1).unwrap()),
                Err((ObjectWaitError::Changed, _))
            ));
            assert!(!zone.record(record).has_object_operation());
            drop(queue);
            entry.retire_entry(access(&zone).venue().unwrap());
        }
    }

    #[test]
    fn abandoned_release_unlocks_before_delivering_advanced_receipt() {
        let zone = zone();
        let entry = admitted(&zone);
        let lease = entry.notifications(NonZeroU64::new(1).unwrap()).unwrap();
        let word = AtomicU64::new(17);
        let delivered = core::cell::Cell::new(0);
        let completion = |effects: OwnedObjectWakeEffects<'_>| {
            assert_eq!(
                word.load(Ordering::SeqCst),
                0,
                "unlock must precede unwind delivery"
            );
            delivered.set(delivered.get() + 1);
            let _ = effects.deliver_handbacks(&mut |_| {});
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut release = ResourceRelease {
                word: Some(&word),
                unlocked: ResourceUnlocked::Plain,
                publications: core::array::from_fn(|_| None),
            };
            release.publications = release_notifications(
                core::array::from_fn(|index| {
                    (index == 0).then(|| lease.reserve(SpaceWaitCause::Editor))
                }),
                || release.unlock(),
                Waker::Host,
                &completion,
            );
            panic!("abandon release custody after advancing revision");
        }));
        assert!(result.is_err());
        assert_eq!(word.load(Ordering::SeqCst), 0);
        assert_eq!(delivered.get(), 1);
        entry.retire_entry(access(&zone).venue().unwrap());
    }

    #[test]
    fn release_after_enrollment_reprobes_before_park_for_every_cause() {
        use crate::object_wait::OperationToken;
        for cause in SpaceWaitCause::ALL {
            let zone = zone();
            let entry = admitted(&zone);
            let lease = entry.notifications(NonZeroU64::new(1).unwrap()).unwrap();
            let snapshot = lease.observe(cause);
            let complete = |effects: OwnedObjectWakeEffects<'_>| {
                let _ = effects.deliver_handbacks(&mut |_| {});
            };
            let queue = zone
                .object_wait_with_completion(lease.key(cause), &BoundedSpin(0), &complete)
                .unwrap();
            let record = zone
                .alloc_record(crate::ThreadIdentity {
                    tid: 77,
                    serial: 1,
                    mm: 77,
                    file_table: 1,
                    generation: 1,
                    affinity_source: crate::AffinitySource::UNBOUND,
                    affinity: 0,
                    lifecycle_page: 0,
                    control_slot: 0,
                })
                .unwrap();
            let operation = OperationToken::new(77, 1).unwrap();
            let refused = queue.park_rechecked(snapshot, record, operation, || {
                assert_eq!(
                    zone.object_queue_census(lease.key(cause).index())
                        .unwrap()
                        .waiters,
                    1
                );
                // A real producer may advance without taking this held queue.
                lease.reserve(cause).publish(Waker::Host, &complete);
                true
            });
            assert_eq!(
                refused,
                Err((
                    ObjectWaitError::Changed,
                    OperationToken::new(77, 1).unwrap()
                ))
            );
            assert!(!zone.record(record).has_object_operation());
            assert_eq!(
                zone.object_queue_census(lease.key(cause).index())
                    .unwrap()
                    .waiters,
                0
            );
            drop(queue);
            entry.retire_entry(access(&zone).venue().unwrap());
        }
    }
    #[test]
    fn failed_editor_admission_releases_the_claimed_editor_with_notification() {
        let zone = zone();
        let entry = admitted(&zone);
        let lease = entry.notifications(NonZeroU64::new(1).unwrap()).unwrap();
        let before = lease.observe(SpaceWaitCause::Editor);
        assert!(
            access(&zone)
                .try_begin_edit(
                    entry.index(),
                    77,
                    super::super::EditorHolder::from_worker(0).unwrap()
                )
                .is_none()
        );
        assert_ne!(lease.observe(SpaceWaitCause::Editor), before);
        assert!(zone.spaces.active_editor(entry.index()).is_none());
        entry
            .close_notifications(NonZeroU64::new(1).unwrap(), access(&zone).venue().unwrap())
            .unwrap();
        let before = lease.observe(SpaceWaitCause::Editor);
        assert!(
            access(&zone)
                .try_begin_edit(
                    entry.index(),
                    77,
                    super::super::EditorHolder::from_worker(0).unwrap()
                )
                .is_none()
        );
        assert_eq!(
            lease.observe(SpaceWaitCause::Editor),
            before,
            "closing source refuses before claiming editor"
        );
    }
    #[test]
    fn actual_gate_refusal_during_final_release_cannot_park_after_it() {
        use crate::object_wait::OperationToken;
        use std::sync::{Arc, Mutex};
        for opening in [true, false] {
            let cause = SpaceWaitCause::Gate;
            let zone: Arc<ZoneTables> = Arc::from(zone());
            let entry = admitted(&zone);
            let lease = entry.notifications(NonZeroU64::new(1).unwrap()).unwrap();
            if !opening {
                access(&zone).open(entry.index());
                access(&zone).raise(entry.index());
            }
            let observed = Arc::new(Mutex::new(None));
            let observer_zone = zone.clone();

            let observer_result = observed.clone();
            BEFORE_RESOURCE_UNLOCK.with(|slot| {
                *slot.borrow_mut() = Some(std::boxed::Box::new(move || {
                    let entry = observer_zone
                        .space_entry(NonZeroU64::new(77).unwrap())
                        .unwrap();
                    let lease = entry.notifications(NonZeroU64::new(1).unwrap()).unwrap();
                    let snapshot = lease.observe(cause);
                    assert_ne!(observer_zone.spaces.gate(entry.index()), 0);
                    *observer_result.lock().unwrap() = Some(snapshot);
                }));
            });
            if opening {
                access(&zone).open(entry.index());
            } else {
                access(&zone).lower(entry.index());
            }
            assert_eq!(zone.spaces.gate(entry.index()), 0);
            let snapshot = observed.lock().unwrap().take().unwrap();
            let record = zone
                .alloc_record(crate::ThreadIdentity {
                    tid: 77,
                    serial: 1,
                    mm: 77,
                    file_table: 1,
                    generation: 1,
                    affinity_source: crate::AffinitySource::UNBOUND,
                    affinity: 0,
                    lifecycle_page: 0,
                    control_slot: 0,
                })
                .unwrap();
            let complete = |effects: OwnedObjectWakeEffects<'_>| {
                let _ = effects.deliver_handbacks(&mut |_| {});
            };
            let result = lease.reserve(cause).park_host_rechecked(
                snapshot,
                record,
                OperationToken::new(77, 1).unwrap(),
                &complete,
                || lease.is_live(),
            );
            let Err((error, operation)) = result else {
                panic!("owner parked after the final {cause:?} release with no producer");
            };
            assert_eq!(error, ObjectWaitError::Changed);
            assert_eq!(operation.index(), 77);
            assert!(!zone.record(record).has_object_operation());
            access(&zone).close(entry.index());
            entry.retire_entry(access(&zone).venue().unwrap());
        }
    }
    #[test]
    fn actual_resource_refusal_during_final_release_cannot_park_after_it() {
        use crate::object_wait::OperationToken;
        use std::sync::{Arc, Mutex};
        // `Selection` names no resource; its edge has its own publisher
        // (`release_bound_selection`, `publish_selection_edge`).
        for cause in SpaceWaitCause::RESOURCE {
            let zone: Arc<ZoneTables> = Arc::from(zone());
            let entry = admitted(&zone);
            let lease = entry.notifications(NonZeroU64::new(1).unwrap()).unwrap();
            let word = Arc::new(AtomicU64::new(1));
            let observed = Arc::new(Mutex::new(None));
            let observer_zone = zone.clone();
            let observer_word = word.clone();
            let observer_result = observed.clone();
            BEFORE_RESOURCE_UNLOCK.with(|slot| {
                *slot.borrow_mut() = Some(std::boxed::Box::new(move || {
                    let entry = observer_zone
                        .space_entry(NonZeroU64::new(77).unwrap())
                        .unwrap();
                    let lease = entry.notifications(NonZeroU64::new(1).unwrap()).unwrap();
                    let snapshot = lease.observe(cause);
                    assert_eq!(
                        observer_word.compare_exchange(0, 2, Ordering::SeqCst, Ordering::SeqCst),
                        Err(1)
                    );
                    *observer_result.lock().unwrap() = Some(snapshot);
                }));
            });
            // The production release entry point owns the real notification
            // stream and the exclusively held resource word.
            unsafe {
                lease.release_resource(
                    access(&zone).venue().unwrap(),
                    &word,
                    ResourceUnlocked::Plain,
                    &[cause],
                );
            }
            assert_eq!(word.load(Ordering::SeqCst), 0);
            let snapshot = observed.lock().unwrap().take().unwrap();
            let record = zone
                .alloc_record(crate::ThreadIdentity {
                    tid: 77,
                    serial: 1,
                    mm: 77,
                    file_table: 1,
                    generation: 1,
                    affinity_source: crate::AffinitySource::UNBOUND,
                    affinity: 0,
                    lifecycle_page: 0,
                    control_slot: 0,
                })
                .unwrap();
            let complete = |effects: OwnedObjectWakeEffects<'_>| {
                let _ = effects.deliver_handbacks(&mut |_| {});
            };
            let result = lease.reserve(cause).park_host_rechecked(
                snapshot,
                record,
                OperationToken::new(77, 1).unwrap(),
                &complete,
                || lease.is_live(),
            );
            let Err((error, operation)) = result else {
                panic!("owner parked after the final {cause:?} release with no producer");
            };
            assert_eq!(error, ObjectWaitError::Changed);
            assert_eq!(operation.index(), 77);
            assert!(!zone.record(record).has_object_operation());
            entry.retire_entry(access(&zone).venue().unwrap());
        }
    }
    #[test]
    fn actual_editor_refusal_during_final_release_cannot_park_after_it() {
        use crate::object_wait::OperationToken;
        use std::sync::{Arc, Mutex};
        let zone: Arc<ZoneTables> = Arc::from(zone());
        let entry = admitted(&zone);
        let spaces = access(&zone);
        spaces.open(entry.index());
        let editor = spaces
            .try_begin_edit(
                entry.index(),
                77,
                super::super::EditorHolder::from_worker(0).unwrap(),
            )
            .unwrap();
        let observed = Arc::new(Mutex::new(None));
        let observer_zone = zone.clone();
        let observer_result = observed.clone();
        super::super::editor_test_hook::install_before_release(move || {
            let entry = observer_zone
                .space_entry(NonZeroU64::new(77).unwrap())
                .unwrap();
            let lease = entry.notifications(NonZeroU64::new(1).unwrap()).unwrap();
            let snapshot = lease.observe(SpaceWaitCause::Editor);
            assert!(matches!(
                observer_zone.spaces.try_begin_edit_cause(
                    entry.index(),
                    77,
                    super::super::EditorHolder::from_worker(1).unwrap(),
                    access(&observer_zone).venue()
                ),
                Err(super::super::EditAdmissionRefusal::Editor)
            ));
            *observer_result.lock().unwrap() = Some(snapshot);
        });
        // Drive the actual editor destructor. The hook schedules a second
        // owner's observe/refuse between revision publication and unlock.
        drop(editor);
        let lease = entry.notifications(NonZeroU64::new(1).unwrap()).unwrap();
        let snapshot = observed.lock().unwrap().take().unwrap();
        let record = zone
            .alloc_record(crate::ThreadIdentity {
                tid: 77,
                serial: 1,
                mm: 77,
                file_table: 1,
                generation: 1,
                affinity_source: crate::AffinitySource::UNBOUND,
                affinity: 0,
                lifecycle_page: 0,
                control_slot: 0,
            })
            .unwrap();
        let complete = |effects: OwnedObjectWakeEffects<'_>| {
            let _ = effects.deliver_handbacks(&mut |_| {});
        };
        let operation = OperationToken::new(77, 1).unwrap();
        let result = lease.reserve(SpaceWaitCause::Editor).park_host_rechecked(
            snapshot,
            record,
            operation,
            &complete,
            || lease.is_live(),
        );
        let Err((error, operation)) = result else {
            panic!("owner parked after the final editor release with no producer");
        };
        assert_eq!(error, ObjectWaitError::Changed);
        assert_eq!(operation.index(), 77);
        assert!(!zone.record(record).has_object_operation());
        spaces.close(entry.index());
        entry.retire_entry(access(&zone).venue().unwrap());
    }
    #[test]
    fn actual_editor_release_under_held_queue_delivers_only_after_unlock() {
        use crate::object_wait::OperationToken;
        let zone = zone();
        let entry = admitted(&zone);
        let spaces = access(&zone);
        spaces.open(entry.index());
        let editor = spaces
            .try_begin_edit(
                entry.index(),
                77,
                super::super::EditorHolder::from_worker(0).unwrap(),
            )
            .unwrap();
        let lease = entry.notifications(NonZeroU64::new(1).unwrap()).unwrap();
        let delivered = core::cell::Cell::new(0);
        let complete = |effects: OwnedObjectWakeEffects<'_>| {
            assert!(zone.spaces.active_editor(entry.index()).is_none());
            let _ = effects.deliver_handbacks(&mut |_| delivered.set(delivered.get() + 1));
        };
        let queue = zone
            .object_wait_with_completion(
                lease.key(SpaceWaitCause::Editor),
                &BoundedSpin(0),
                &complete,
            )
            .unwrap();
        let record = zone
            .alloc_record(crate::ThreadIdentity {
                tid: 77,
                serial: 1,
                mm: 77,
                file_table: 1,
                generation: 1,
                affinity_source: crate::AffinitySource::UNBOUND,
                affinity: 0,
                lifecycle_page: 0,
                control_slot: 0,
            })
            .unwrap();
        queue
            .park(
                queue.snapshot(),
                record,
                OperationToken::new(77, 1).unwrap(),
            )
            .unwrap();
        // Derivation and the actual release never admit this held queue again.
        drop(editor);
        assert_eq!(delivered.get(), 0);
        drop(queue);
        assert_eq!(delivered.get(), 1);
        spaces.close(entry.index());
        entry.retire_entry(access(&zone).venue().unwrap());
    }
    #[test]
    fn enrollment_predicate_unwind_removes_unparked_registration() {
        use crate::object_wait::OperationToken;
        let zone = zone();
        let entry = admitted(&zone);
        let lease = entry.notifications(NonZeroU64::new(1).unwrap()).unwrap();
        let complete = |effects: OwnedObjectWakeEffects<'_>| {
            let _ = effects.deliver_handbacks(&mut |_| {});
        };
        let queue = zone
            .object_wait_with_completion(
                lease.key(SpaceWaitCause::Editor),
                &BoundedSpin(0),
                &complete,
            )
            .unwrap();
        let record = zone
            .alloc_record(crate::ThreadIdentity {
                tid: 77,
                serial: 1,
                mm: 77,
                file_table: 1,
                generation: 1,
                affinity_source: crate::AffinitySource::UNBOUND,
                affinity: 0,
                lifecycle_page: 0,
                control_slot: 0,
            })
            .unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = queue.park_rechecked(
                queue.snapshot(),
                record,
                OperationToken::new(77, 1).unwrap(),
                || panic!("predicate unwind"),
            );
        }));
        assert!(result.is_err());
        assert_eq!(
            zone.object_queue_census(lease.key(SpaceWaitCause::Editor).index())
                .unwrap()
                .waiters,
            0
        );
        assert!(!zone.record(record).has_object_operation());
        drop(queue);
        entry.retire_entry(access(&zone).venue().unwrap());
    }
    #[test]
    fn busy_editor_probe_preserves_gate_revision_then_succeeds_after_release() {
        use crate::refusal::{
            Attempt, CancelReason, ContentionSource, InvariantKind, Refusal, ReleaseCause, Settled,
        };
        let zone = zone();
        let entry = admitted(&zone);
        let index = entry.index();
        let access = access(&zone);
        access.open(index);
        let source = entry.notifications(NonZeroU64::MIN).unwrap();
        let editor = access
            .try_begin_edit(
                index,
                77,
                super::super::EditorHolder::from_worker(0).unwrap(),
            )
            .unwrap();
        let before = source.observe(SpaceWaitCause::Gate);
        let Err(Refusal::Contended(ticket)) = source.contend(|| {
            access
                .try_exclude_editor(index, 77)
                .map_err(|error| match error {
                    ExclusionRefusal::Busy => {
                        Attempt::<()>::Contended(ReleaseCause::Space(SpaceWaitCause::Editor))
                    }
                    ExclusionRefusal::Stale => {
                        Attempt::Settled(Settled::Invariant(InvariantKind {
                            domain: "test_exclusion",
                            code: 1,
                        }))
                    }
                })
        }) else {
            panic!("held editor must contend");
        };
        ticket.cancel(CancelReason::OperationCancelled);
        assert_eq!(
            source.observe(SpaceWaitCause::Gate),
            before,
            "a refused editor probe must not publish unrelated Gate releases"
        );
        drop(editor);
        let exclusion = access.try_exclude_editor(index, 77).unwrap();
        drop(exclusion);
        assert_eq!(zone.spaces.gate(index), 0);
    }
    #[test]
    fn transient_editor_exclusion_refuses_without_waiting_and_reopens_gate() {
        let zone = zone();
        let index = zone.spaces.publish_closed(77, 0x1000, 0).unwrap();
        let access = SpaceAccess::source_free(&zone.spaces);
        access.open(index);
        std::thread::scope(|scope| {
            let (observed_tx, observed_rx) = std::sync::mpsc::sync_channel(1);
            let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
            let spaces = &zone.spaces;
            let worker = scope.spawn(move || {
                super::super::editor_test_hook::install(move || {
                    observed_tx.send(()).unwrap();
                    resume_rx
                        .recv_timeout(std::time::Duration::from_secs(5))
                        .unwrap();
                });
                SpaceAccess::source_free(spaces)
                    .try_begin_edit(
                        index,
                        77,
                        super::super::EditorHolder::from_worker(0).unwrap(),
                    )
                    .is_some()
            });
            observed_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                access.try_exclude_editor(index, 77)
            }));
            // Preserve cleanup even against the compiled old waiting body.
            if result.is_err() {
                access.lower(index);
            }
            let reopened = zone.spaces.gate(index) == 0;
            resume_tx.send(()).unwrap();
            let licensed = worker.join().unwrap();
            assert!(
                result.is_ok(),
                "transient editor must return Busy rather than invoke a wait/fatal callback"
            );
            assert!(matches!(result.unwrap(), Err(ExclusionRefusal::Busy)));
            assert!(reopened);
            assert!(
                licensed,
                "refusal restored the gate before the real editor recheck"
            );
        });
    }
    #[test]
    fn held_exclusion_proof_rejects_a_delayed_editor_and_releases_once() {
        let zone = zone();
        let index = zone.spaces.publish_closed(78, 0x2000, 0).unwrap();
        let access = SpaceAccess::source_free(&zone.spaces);
        access.open(index);
        let exclusion = access.try_exclude_editor(index, 78).unwrap();
        assert_eq!(exclusion.proof().key(), 78);
        assert_eq!(zone.spaces.gate(index), 1);
        std::thread::scope(|scope| {
            let (observed_tx, observed_rx) = std::sync::mpsc::sync_channel(1);
            let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
            let spaces = &zone.spaces;
            let worker = scope.spawn(move || {
                super::super::editor_test_hook::install(move || {
                    observed_tx.send(()).unwrap();
                    resume_rx
                        .recv_timeout(std::time::Duration::from_secs(5))
                        .unwrap();
                });
                SpaceAccess::source_free(spaces)
                    .try_begin_edit(
                        index,
                        78,
                        super::super::EditorHolder::from_worker(0).unwrap(),
                    )
                    .is_some()
            });
            observed_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            assert!(zone.spaces.active_editor(index).is_some());
            resume_tx.send(()).unwrap();
            assert!(
                !worker.join().unwrap(),
                "held proof prevents editor admission after its delayed CAS"
            );
        });
        assert!(zone.spaces.active_editor(index).is_none());
        drop(exclusion);
        assert_eq!(zone.spaces.gate(index), 0);
        assert!(
            access
                .try_begin_edit(
                    index,
                    78,
                    super::super::EditorHolder::from_worker(0).unwrap()
                )
                .is_some()
        );
    }
    #[test]
    fn exclusion_retains_notification_custody_through_source_closure() {
        let zone = zone();
        let entry = admitted(&zone);
        let index = entry.index();
        let access = access(&zone);
        access.open(index);
        let observer = entry.notifications(NonZeroU64::MIN).unwrap();
        let before = observer.observe(SpaceWaitCause::Gate);
        let exclusion = access.try_exclude_editor(index, 77).unwrap();
        zone.spaces.close(index);
        entry
            .close_notifications(NonZeroU64::MIN, access.venue().unwrap())
            .unwrap();
        assert!(entry.notifications(NonZeroU64::MIN).is_err());
        drop(exclusion);
        assert_eq!(zone.spaces.gate(index), super::super::GATE_CLOSED);
        assert_ne!(observer.observe(SpaceWaitCause::Gate), before);
        assert!(matches!(
            access.try_exclude_editor(index, 77),
            Err(ExclusionRefusal::Stale)
        ));
        assert_eq!(zone.spaces.gate(index), super::super::GATE_CLOSED);
    }
}
