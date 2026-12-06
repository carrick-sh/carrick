//! Neutral wait records and enrollment authority.

use crate::{EntryContext, ReservationMm};
use carrick_sched_core::object_wait::{
    ObjectWaitError, ObjectWaitKey, ObjectWaitSnapshot, OperationToken, OwnedObjectWakeEffects,
};
use carrick_sched_core::spaces::notification::{
    SpaceAccess, SpaceNotificationLease, SpaceWaitCause,
};
use carrick_sched_core::{RecordId, SlotId, ThreadCtx, ZoneTables};

/// A wait its call accepted at entry, retained by the native owner while the
/// call waits for an execution resource (an IPC operation slot) and reruns.
/// The rerun keeps this absolute expiry instead of restarting a relative
/// timeout; whatever temporary signal mask the call accepted stays armed in
/// the thread's control slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AcceptedWait {
    /// The wait's absolute expiry (`None`: untimed).
    pub deadline: Option<carrick_guest_arch::CounterTick>,
}

/// Adapter-selected guest re-entry PC, distinct from a syscall return value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperationResumePc(u64);

impl OperationResumePc {
    pub const fn new(pc: u64) -> Option<Self> {
        if pc == 0 || !pc.is_multiple_of(4) {
            None
        } else {
            Some(Self(pc))
        }
    }

    pub const fn from_raw(pc: u64) -> Option<Self> {
        if pc == 0 { None } else { Some(Self(pc)) }
    }

    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// A published park. Consuming this ticket switches only after all object
/// and queue guards have been released by the caller.
#[must_use = "a published park must be followed by scheduling another thread"]
pub struct ObjectParked<'a, C: crate::EntryContext = ThreadCtx> {
    zone: &'a ZoneTables<C>,
    slot: SlotId,
    receipt: Option<crate::EntryHandoffReceipt<C>>,
}

impl<'a, C: crate::EntryContext> ObjectParked<'a, C> {
    pub const fn new(
        zone: &'a ZoneTables<C>,
        slot: SlotId,
        receipt: Option<crate::EntryHandoffReceipt<C>>,
    ) -> Self {
        Self {
            zone,
            slot,
            receipt,
        }
    }

    pub fn take_receipt(&mut self) -> Option<crate::EntryHandoffReceipt<C>> {
        self.receipt.take()
    }

    pub const fn zone(&self) -> &'a ZoneTables<C> {
        self.zone
    }

    pub const fn slot(&self) -> SlotId {
        self.slot
    }

    pub fn matches(&self, zone: &ZoneTables<C>, slot: SlotId) -> bool {
        self.slot == slot && core::ptr::eq(self.zone, zone)
    }
}

/// Authenticated carrier/zone pairing retained at an execution entry boundary.
/// A safe caller cannot relabel a ticket using an unrelated carrier handle.
pub struct PortalWaitAuthority<'z, C: Copy + Send + Sync + zerocopy::FromZeros = ThreadCtx> {
    zone: &'z ZoneTables<C>,
    owner: crate::El1MmHandle,
}
impl<'z, C: Copy + Send + Sync + zerocopy::FromZeros> PortalWaitAuthority<'z, C> {
    /// # Safety
    /// The retained carrier region must own `zone` and match `owner.carrier()`.
    /// The caller authenticates that pairing before entering this boundary.
    pub unsafe fn from_retained_zone(zone: &'z ZoneTables<C>, owner: crate::El1MmHandle) -> Self {
        Self { zone, owner }
    }
}

/// Enrollment authority joined from one retained carrier region and its exact
/// live MM source. It cannot be paired with another zone or recycled MM.
pub struct PortalWaitEnrollment<'a, C: EntryContext = ThreadCtx> {
    source: SpaceNotificationLease<'a, C>,
    cause: SpaceWaitCause,
    snapshot: carrick_sched_core::object_wait::ObjectStateSnapshot,
}

impl<'a, C: EntryContext> PortalWaitEnrollment<'a, C> {
    pub fn from_ticket(
        authority: &PortalWaitAuthority<'a, C>,
        operation: OperationToken,
        ticket: carrick_sched_core::refusal::ReleaseTicket<'a, C>,
    ) -> Result<
        carrick_sched_core::refusal::Rerun<(Self, OperationToken), OperationToken>,
        (carrick_sched_core::refusal::InvariantKind, OperationToken),
    > {
        let zone = authority.zone;
        let expected = authority.owner;
        use carrick_sched_core::refusal::{ReleaseCause, Rerun};
        // SAFETY: this adapter transfers the owned operation through the existing
        // scheduler enrollment or returns it; witnesses use the same real queue.
        unsafe {
            ticket.park_and_rerun(operation, |operation, enrollment| {
                let bad = || carrick_sched_core::refusal::InvariantKind {
                    domain: "portal_ticket_owner",
                    code: 1,
                };
                if !enrollment.belongs_to(zone) {
                    return Err((bad(), operation));
                }
                let Some(identity) = enrollment.identity() else {
                    return Err((bad(), operation));
                };
                if identity.mm.get() != expected.mm().raw()
                    || identity.incarnation != expected.incarnation()
                {
                    return Err((bad(), operation));
                }
                let ReleaseCause::Space(cause) = enrollment.cause() else {
                    return Err((bad(), operation));
                };
                if !enrollment.unchanged() {
                    return Ok(Rerun::Now(operation));
                }
                let Some(source) = zone
                    .space_entry(identity.mm)
                    .and_then(|entry| entry.notifications(identity.incarnation).ok())
                else {
                    // A source may retire after the first epoch check. Only
                    // that observed race licenses a rerun; a missing live
                    // source with an unchanged ticket is an invariant.
                    return if !enrollment.unchanged() {
                        Ok(Rerun::Now(operation))
                    } else {
                        Err((bad(), operation))
                    };
                };
                Ok(Rerun::Park((
                    Self::new(
                        source,
                        cause,
                        carrick_sched_core::object_wait::ObjectStateSnapshot::before_object_probe(
                            enrollment.observed(),
                        ),
                    ),
                    operation,
                )))
            })
        }
    }

    const fn new(
        source: SpaceNotificationLease<'a, C>,
        cause: SpaceWaitCause,
        snapshot: carrick_sched_core::object_wait::ObjectStateSnapshot,
    ) -> Self {
        Self {
            source,
            cause,
            snapshot,
        }
    }

    pub const fn cause(&self) -> SpaceWaitCause {
        self.cause
    }

    pub const fn revision(&self) -> u64 {
        self.snapshot.observed().revision()
    }

    /// Authenticate a ring-owned continuation against its retained birth MM.
    pub fn for_owner(
        zone: &'a ZoneTables<C>,
        expected: crate::El1MmHandle,
        receipt: crate::PortalOwnerWait,
    ) -> Result<Self, ObjectWaitError> {
        if receipt.handle() != expected {
            return Err(ObjectWaitError::Stale);
        }
        use crate::PortalWaitCause;
        let cause = match receipt.cause() {
            PortalWaitCause::Editor => SpaceWaitCause::Editor,
            PortalWaitCause::Reservations => SpaceWaitCause::Reservations,
            PortalWaitCause::PendingEdit => SpaceWaitCause::PendingEdit,
            PortalWaitCause::Gate => SpaceWaitCause::Gate,
            PortalWaitCause::Metadata => SpaceWaitCause::Metadata,
            PortalWaitCause::Selection => SpaceWaitCause::Selection,
            PortalWaitCause::Transfer => SpaceWaitCause::Transfer,
            // Neither is an MM resource cause: the reservation pool has its
            // own queue, and a host readiness wait parks on the member's.
            PortalWaitCause::ReservationPool | PortalWaitCause::HostReadiness => {
                return Err(ObjectWaitError::Stale);
            }
        };
        let entry = zone
            .space_entry(
                core::num::NonZeroU64::new(expected.mm().raw()).ok_or(ObjectWaitError::Stale)?,
            )
            .ok_or(ObjectWaitError::Stale)?;
        let source = entry.notifications(expected.incarnation())?;
        // SAFETY: the exact owner and live incarnation were authenticated above.
        // The ratcheted owner wire producers sample under their object-state
        // lock before refusing the operation; they retain that observation.
        let snapshot = unsafe {
            carrick_sched_core::object_wait::ObjectStateSnapshot::taken_under_owner_state_lock(
                source.key(cause),
                receipt.revision(),
            )
        };
        Ok(Self::new(source, cause, snapshot))
    }
    pub fn service_request(&self) -> ServiceParkRequest {
        ServiceParkRequest {
            key: self.source.key(self.cause),
            snapshot: Some(self.observed_snapshot().observed()),
            deadline: None,
        }
    }
    pub fn is_live(&self) -> bool {
        self.source.is_live()
    }
    pub fn key(&self) -> ObjectWaitKey {
        self.source.key(self.cause)
    }
    pub fn observed_snapshot(&self) -> carrick_sched_core::object_wait::ObjectStateSnapshot {
        self.snapshot
    }

    pub fn park_host(
        self,
        record: RecordId,
        operation: OperationToken,
        completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
    ) -> Result<(), (ObjectWaitError, OperationToken)> {
        self.source.reserve(self.cause).park_host_rechecked(
            self.observed_snapshot().observed(),
            record,
            operation,
            completion,
            || self.source.is_live(),
        )
    }
}

/// Outcome of coordinating a prepared reservation edit wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditWaitOutcome<T> {
    /// No conflicting prepared edit overlaps the requested range; proceed with edit.
    NoConflict,
    /// Resumed operation token does not match the active root wait key generation.
    StaleToken,
    /// Wait was enrolled and the thread was parked.
    Parked(T),
    /// Root admission or lock failed, or park was refused.
    Refused,
    /// A host request on the exact running record closed park admission
    /// (#1467, #3694). Contention is "not now": nothing was enrolled and the
    /// operation is unchanged, so the caller reruns it. The rerun leaves
    /// through the owner's exit, where the host's request is honoured.
    HostRequested,
}

/// Authority for a native owner whose save_context closure probes readiness
/// while the object queue is locked. This is not a post-probe epoch fallback.
pub struct OwnerProbeUnderQueueLock(());
impl OwnerProbeUnderQueueLock {
    /// # Safety
    /// The paired save_context closure must check the owned operation's
    /// readiness while park_object_record holds its object queue guard.
    /// Changed/completed operations must refuse the park from that closure.
    pub const unsafe fn for_save_context_probe() -> Self {
        Self(())
    }
}

/// Request parameters for parking an object wait record.
#[derive(Debug)]
pub struct ObjectParkRequest {
    pub key: ObjectWaitKey,
    snapshot: Option<ObjectWaitSnapshot>,
    owner_entry: Option<carrick_sched_core::object_wait::OwnerEntry>,
    pub operation: OperationToken,
    pub deadline: Option<u64>,
}

impl ObjectParkRequest {
    /// Ticket front door. No raw post-probe revision can be supplied here.
    /// ```compile_fail,E0133
    /// use carrick_core_abi::wait::ObjectParkRequest;
    /// use carrick_sched_core::{ZoneTables, object_wait::OperationToken, refusal::ReleaseTicket};
    /// fn escape(zone: &ZoneTables, op: OperationToken, ticket: ReleaseTicket<'_>) {
    ///     let _ = ObjectParkRequest::from_ticket(zone, op, ticket);
    /// }
    /// ```
    /// An observed snapshot cannot be injected through the ticket front door.
    /// ```compile_fail,E0061
    /// use carrick_core_abi::wait::ObjectParkRequest;
    /// use carrick_sched_core::{ZoneTables, object_wait::{OperationToken, ObjectWaitSnapshot}, refusal::ReleaseTicket};
    /// fn forge(zone: &ZoneTables, op: OperationToken, ticket: ReleaseTicket<'_>, snapshot: ObjectWaitSnapshot) {
    ///     let _ = unsafe { ObjectParkRequest::from_ticket(zone, op, ticket, snapshot) };
    /// }
    /// ```
    /// # Safety
    /// A returned request must be enrolled only against `zone`, before its
    /// retained entry authority is released; a raw request cannot retain zone custody.
    pub unsafe fn from_ticket<C: EntryContext>(
        zone: &ZoneTables<C>,
        operation: OperationToken,
        ticket: carrick_sched_core::refusal::ReleaseTicket<'_, C>,
    ) -> Result<
        carrick_sched_core::refusal::Rerun<Self, OperationToken>,
        (carrick_sched_core::refusal::InvariantKind, OperationToken),
    > {
        use carrick_sched_core::refusal::Rerun;
        // SAFETY: this adapter transfers the owned operation through the existing
        // scheduler enrollment or returns it; witnesses use the same real queue.
        unsafe {
            ticket.park_and_rerun(operation, |operation, enrollment| {
                if !enrollment.belongs_to(zone) {
                    return Err((
                        carrick_sched_core::refusal::InvariantKind {
                            domain: "object_ticket_zone",
                            code: 1,
                        },
                        operation,
                    ));
                }
                if !enrollment.unchanged() {
                    return Ok(Rerun::Now(operation));
                }
                Ok(Rerun::Park(Self::new(
                    enrollment.key(),
                    enrollment.observed(),
                    operation,
                    None,
                )))
            })
        }
    }

    /// Explicit object-lock observation front door for existing wait protocols.
    /// Raw snapshots cannot bypass that authority.
    /// ```compile_fail,E0308
    /// use carrick_core_abi::wait::ObjectParkRequest;
    /// use carrick_sched_core::object_wait::{ObjectWaitKey, ObjectWaitSnapshot, OperationToken};
    /// fn forge(key: ObjectWaitKey, snapshot: ObjectWaitSnapshot, op: OperationToken) {
    ///     let _ = ObjectParkRequest::from_locked_snapshot(key, snapshot, op, None);
    /// }
    /// ```
    pub const fn from_locked_snapshot(
        key: ObjectWaitKey,
        snapshot: carrick_sched_core::object_wait::ObjectStateSnapshot,
        operation: OperationToken,
        deadline: Option<u64>,
    ) -> Self {
        Self::new(key, snapshot.observed(), operation, deadline)
    }

    /// Explicit owner-entry front door for an already-authenticated locked
    /// snapshot (such as [`PortalWaitEnrollment::observed_snapshot`]).
    /// Raw snapshots cannot bypass that authority.
    /// ```compile_fail,E0308
    /// use carrick_core_abi::wait::ObjectParkRequest;
    /// use carrick_sched_core::object_wait::{ObjectWaitKey, ObjectWaitSnapshot, OperationToken, OwnerEntry};
    /// fn forge(key: ObjectWaitKey, snapshot: ObjectWaitSnapshot, op: OperationToken) {
    ///     let _ = ObjectParkRequest::owner_from_locked_snapshot(key, snapshot, op, OwnerEntry::Syscall);
    /// }
    /// ```
    pub const fn owner_from_locked_snapshot(
        key: ObjectWaitKey,
        snapshot: carrick_sched_core::object_wait::ObjectStateSnapshot,
        operation: OperationToken,
        entry: carrick_sched_core::object_wait::OwnerEntry,
    ) -> Self {
        Self {
            key,
            snapshot: Some(snapshot.observed()),
            owner_entry: Some(entry),
            operation,
            deadline: None,
        }
    }

    const fn new(
        key: ObjectWaitKey,
        snapshot: ObjectWaitSnapshot,
        operation: OperationToken,
        deadline: Option<u64>,
    ) -> Self {
        Self {
            key,
            snapshot: Some(snapshot),
            owner_entry: None,
            operation,
            deadline,
        }
    }
    /// The owner checks readiness from save_context while the object guard is
    /// held. The request and its native entry remain one scheduler operation.
    pub const fn owner(
        key: ObjectWaitKey,
        operation: OperationToken,
        entry: carrick_sched_core::object_wait::OwnerEntry,
        _probe: OwnerProbeUnderQueueLock,
    ) -> Self {
        Self {
            key,
            snapshot: None,
            owner_entry: Some(entry),
            operation,
            deadline: None,
        }
    }
    pub const fn observed(&self) -> Option<ObjectWaitSnapshot> {
        self.snapshot
    }
    pub const fn owner_entry(&self) -> Option<carrick_sched_core::object_wait::OwnerEntry> {
        self.owner_entry
    }
}

/// Request parameters for a native service's link-only park (#3368 P1):
/// the queue, the producer's observed revision, and the service's own
/// deadline. It carries no operation: the service never parks under the
/// record's operation slot.
#[derive(Debug, Clone, Copy)]
pub struct ServiceParkRequest {
    pub key: ObjectWaitKey,
    snapshot: Option<ObjectWaitSnapshot>,
    pub deadline: Option<u64>,
}

impl ServiceParkRequest {
    /// The service probes its completion and cancellation from
    /// `save_context` while this queue's guard is held.
    pub const fn owner(key: ObjectWaitKey, _probe: OwnerProbeUnderQueueLock) -> Self {
        Self {
            key,
            snapshot: None,
            deadline: None,
        }
    }
    /// A member's park on its own host-readiness queue
    /// ([`crate::PortalWaitCause::HostReadiness`]). The carrier sampled the
    /// receipt's revision from this exact queue before the non-blocking probe
    /// that found its host object not ready, so a readiness notification
    /// published after that sample makes this park rerun at once. A receipt
    /// of another cause or a record without an incarnation is `None`.
    pub fn host_readiness(
        record: carrick_sched_core::RecordRef,
        receipt: crate::PortalOwnerWait,
        deadline: Option<u64>,
    ) -> Option<Self> {
        if receipt.cause() != crate::PortalWaitCause::HostReadiness {
            return None;
        }
        let key = ObjectWaitKey::native_host_ready(record)?;
        // SAFETY: the record names this exact member queue, and the carrier
        // sampled the receipt's revision from it before its failed probe.
        let snapshot = unsafe {
            carrick_sched_core::object_wait::ObjectStateSnapshot::taken_under_owner_state_lock(
                key,
                receipt.revision(),
            )
        };
        Some(Self {
            key,
            snapshot: Some(snapshot.observed()),
            deadline,
        })
    }
    /// A park on the carrier's reservation-pool release queue
    /// ([`crate::PortalWaitCause::ReservationPool`]). The carrier sampled the
    /// receipt's revision from this exact queue before the non-blocking probe
    /// that found a temporary pool or table shortage, and enrolled its release
    /// wakeup against the stock's pre-probe release epoch, so any return after
    /// that probe makes this park rerun at once.
    pub fn reservation_pool(
        expected: crate::El1MmHandle,
        receipt: crate::PortalOwnerWait,
    ) -> Option<Self> {
        if receipt.handle() != expected
            || receipt.cause() != crate::PortalWaitCause::ReservationPool
        {
            return None;
        }
        let key = ObjectWaitKey::reservation_pool(expected.carrier());
        // SAFETY: the handle names this exact carrier pool queue, and the
        // carrier sampled the receipt's revision from it before its failed
        // probe.
        let snapshot = unsafe {
            carrick_sched_core::object_wait::ObjectStateSnapshot::taken_under_owner_state_lock(
                key,
                receipt.revision(),
            )
        };
        Some(Self {
            key,
            snapshot: Some(snapshot.observed()),
            deadline: None,
        })
    }
    pub const fn observed(&self) -> Option<ObjectWaitSnapshot> {
        self.snapshot
    }
}

/// Target venue for coordinating an edit wait against the reservation table.
#[derive(Clone, Copy)]
pub struct EditWaitTarget<'a, C: crate::EntryContext = ThreadCtx> {
    pub space_access: SpaceAccess<'a, C>,
    pub space_index: usize,
    pub mm: ReservationMm,
    pub slot: SlotId,
}

impl<'a, C: crate::EntryContext> EditWaitTarget<'a, C> {
    pub const fn new(
        space_access: SpaceAccess<'a, C>,
        space_index: usize,
        mm: ReservationMm,
        slot: SlotId,
    ) -> Self {
        Self {
            space_access,
            space_index,
            mm,
            slot,
        }
    }
}

/// MM-wire adapter; the ticket remains the only source of new wait receipts.
/// The existing wire consumer authenticates the carrier and exact owner handle.
pub trait ReleaseTicketPortalExt<C: Copy + Send + Sync + zerocopy::FromZeros = ThreadCtx> {
    fn into_portal_wait(
        self,
        authority: &PortalWaitAuthority<'_, C>,
    ) -> Result<crate::PortalOwnerWait, carrick_sched_core::refusal::InvariantKind>;
}
impl<C: Copy + Send + Sync + zerocopy::FromZeros> ReleaseTicketPortalExt<C>
    for carrick_sched_core::refusal::ReleaseTicket<'_, C>
{
    fn into_portal_wait(
        self,
        authority: &PortalWaitAuthority<'_, C>,
    ) -> Result<crate::PortalOwnerWait, carrick_sched_core::refusal::InvariantKind> {
        let expected = authority.owner;
        use carrick_sched_core::refusal::{InvariantKind, ReleaseCause};
        // SAFETY: this adapter transfers the owned operation through the existing
        // scheduler enrollment or returns it; witnesses use the same real queue.
        unsafe {
            self.park_and_rerun((), |(), enrollment| {
                let bad = || InvariantKind {
                    domain: "portal_ticket_owner",
                    code: 1,
                };
                if !enrollment.belongs_to(authority.zone) {
                    return Err(bad());
                }
                let identity = enrollment.identity().ok_or_else(bad)?;
                if identity.mm.get() != expected.mm().raw()
                    || identity.incarnation != expected.incarnation()
                {
                    return Err(bad());
                }
                let ReleaseCause::Space(cause) = enrollment.cause() else {
                    return Err(bad());
                };
                let cause = match cause {
                    SpaceWaitCause::Editor => crate::PortalWaitCause::Editor,
                    SpaceWaitCause::Reservations => crate::PortalWaitCause::Reservations,
                    SpaceWaitCause::PendingEdit => crate::PortalWaitCause::PendingEdit,
                    SpaceWaitCause::Gate => crate::PortalWaitCause::Gate,
                    SpaceWaitCause::Metadata => crate::PortalWaitCause::Metadata,
                    SpaceWaitCause::Selection => crate::PortalWaitCause::Selection,
                    SpaceWaitCause::Transfer => crate::PortalWaitCause::Transfer,
                    SpaceWaitCause::PreparedOverlap => return Err(bad()),
                };
                // SAFETY: the sealed probe retained this exact admitted source and
                // observed its cause before the failed probe. The wire keeps the
                // expected carrier identity for the existing authenticated decoder.
                Ok(crate::PortalOwnerWait::from_owner(
                    expected,
                    cause,
                    enrollment.observed().revision(),
                ))
            })
        }
    }
}

#[cfg(test)]
mod ticket_tests {
    extern crate std;
    use super::*;
    use carrick_sched_core::refusal::{Attempt, ContentionSource, Refusal, ReleaseCause, Rerun};
    use carrick_sched_core::{ShortLockSpin, Waker};
    use core::num::NonZeroU64;
    use std::boxed::Box;

    fn zone() -> Box<ZoneTables> {
        // SAFETY: allocate the all-zero initial shared ABI directly off-stack.
        unsafe {
            let ptr = std::alloc::alloc_zeroed(std::alloc::Layout::new::<ZoneTables>());
            assert!(!ptr.is_null());
            Box::from_raw(ptr.cast())
        }
    }
    fn complete(effects: OwnedObjectWakeEffects<'_>) {
        let _ = effects.deliver_handbacks(&mut |_| {});
    }
    fn source(zone: &ZoneTables) -> SpaceNotificationLease<'_> {
        zone.spaces.publish_closed(77, 0x30000, 0x30000).unwrap();
        let entry = zone.space_entry(NonZeroU64::new(77).unwrap()).unwrap();
        entry
            .admit_notifications(NonZeroU64::MIN, &ShortLockSpin, &complete)
            .unwrap();
        entry.notifications(NonZeroU64::MIN).unwrap()
    }
    fn ticket<'z>(
        source: &SpaceNotificationLease<'z>,
    ) -> carrick_sched_core::refusal::ReleaseTicket<'z> {
        let Err(Refusal::Contended(ticket)) = source.contend(|| {
            Err::<(), _>(Attempt::<()>::Contended(ReleaseCause::Space(
                SpaceWaitCause::Editor,
            )))
        }) else {
            panic!("ticket");
        };
        ticket
    }
    fn handle() -> crate::El1MmHandle {
        // SAFETY: fixture owns the admitted exact MM and incarnation.
        unsafe {
            crate::El1MmHandle::from_admitted_owner(
                NonZeroU64::MIN,
                crate::ReservationMm::new(77).unwrap(),
                NonZeroU64::MIN,
            )
        }
    }
    fn authority(zone: &ZoneTables, owner: crate::El1MmHandle) -> PortalWaitAuthority<'_> {
        // SAFETY: this fixture allocates and retains each carrier's own zone.
        unsafe { PortalWaitAuthority::from_retained_zone(zone, owner) }
    }
    #[test]
    fn object_front_door_preserves_operation_on_release_race() {
        let zone = zone();
        let source = source(&zone);
        let ticket = ticket(&source);
        source
            .reserve(SpaceWaitCause::Editor)
            .publish(Waker::Host, &complete);
        let operation = OperationToken::new(19, 3).unwrap();
        let Rerun::Now(operation) =
            (unsafe { ObjectParkRequest::from_ticket(&zone, operation, ticket) }).unwrap()
        else {
            panic!("must rerun");
        };
        assert_eq!((operation.index(), operation.generation()), (19, 3));
    }
    #[test]
    fn portal_front_door_authenticates_source_and_owns_one_enrollment() {
        let zone = zone();
        let source = source(&zone);
        let record = zone
            .alloc_record(carrick_sched_core::ThreadIdentity {
                tid: 77,
                serial: 1,
                mm: 77,
                file_table: 1,
                generation: 1,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 0,
                lifecycle_page: 0,
                control_slot: 0,
            })
            .unwrap();
        let Rerun::Park((enrollment, operation)) = PortalWaitEnrollment::from_ticket(
            &authority(&zone, handle()),
            OperationToken::new(19, 3).unwrap(),
            ticket(&source),
        )
        .unwrap() else {
            panic!("must enroll");
        };
        assert_eq!(enrollment.cause(), SpaceWaitCause::Editor);
        // Operation ownership is transferred exactly once through the existing
        // host enrollment path; the source publishes completion afterwards.
        enrollment.park_host(record, operation, &complete).unwrap();
        let mut handed = 0;
        let guard = zone
            .object_wait_with_completion(
                source.key(SpaceWaitCause::Editor),
                &ShortLockSpin,
                &complete,
            )
            .unwrap();
        assert_eq!(
            guard
                .notify_object_host(
                    &mut |_| handed += 1,
                    &mut |_| {},
                    &carrick_sched_core::OwedPasses::new()
                )
                .unwrap()
                .visited,
            1
        );
        assert_eq!(
            guard
                .notify_object_host(
                    &mut |_| handed += 1,
                    &mut |_| {},
                    &carrick_sched_core::OwedPasses::new()
                )
                .unwrap()
                .visited,
            0
        );
        assert_eq!(handed, 1);
    }
    #[test]
    fn wire_preserves_exact_owner_and_rejects_foreign_mm() {
        let zone = zone();
        let source = source(&zone);
        let wire = ticket(&source)
            .into_portal_wait(&authority(&zone, handle()))
            .unwrap();
        assert_eq!(wire.handle(), handle());
        assert_eq!(wire.cause(), crate::PortalWaitCause::Editor);
        let foreign = unsafe {
            crate::El1MmHandle::from_admitted_owner(
                NonZeroU64::MIN,
                crate::ReservationMm::new(78).unwrap(),
                NonZeroU64::MIN,
            )
        };
        assert!(
            ticket(&source)
                .into_portal_wait(&authority(&zone, foreign))
                .is_err()
        );
    }
    #[test]
    fn wire_rejects_foreign_carrier_region() {
        let zone = zone();
        let source = source(&zone);
        // SAFETY: independently admitted fixture carrier, same numeric MM/incarnation.
        let other_handle = unsafe {
            crate::El1MmHandle::from_admitted_owner(
                NonZeroU64::new(2).unwrap(),
                crate::ReservationMm::new(77).unwrap(),
                NonZeroU64::MIN,
            )
        };
        let other_zone = self::zone();
        let _other_source = self::source(&other_zone);
        assert!(
            ticket(&source)
                .into_portal_wait(&authority(&other_zone, other_handle))
                .is_err()
        );
    }
    #[test]
    fn portal_front_door_rejects_owner_and_zone_mismatch_as_invariants() {
        let zone = zone();
        let source = source(&zone);
        let other = self::zone();
        let foreign = unsafe {
            crate::El1MmHandle::from_admitted_owner(
                NonZeroU64::MIN,
                crate::ReservationMm::new(78).unwrap(),
                NonZeroU64::MIN,
            )
        };
        for authority in [authority(&zone, foreign), authority(&other, handle())] {
            let Err((kind, operation)) = PortalWaitEnrollment::from_ticket(
                &authority,
                OperationToken::new(19, 3).unwrap(),
                ticket(&source),
            ) else {
                panic!("mismatch must be an invariant");
            };
            assert_eq!(kind.domain, "portal_ticket_owner");
            assert_eq!((operation.index(), operation.generation()), (19, 3));
        }
    }
    #[test]
    fn dropped_tickets_fail_in_production_dependency() {
        let zone = zone();
        let source = source(&zone);
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(ticket(&source))))
                .is_err()
        );
        assert_eq!(
            zone.counters
                .contention_tickets_dropped
                .load(core::sync::atomic::Ordering::Relaxed),
            1
        );
    }
    #[test]
    fn dropped_ticket_during_dependency_unwind_does_not_abort() {
        let zone = zone();
        let source = source(&zone);
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ticket = ticket(&source);
            panic!("original dependency panic");
        }))
        .unwrap_err();
        assert_eq!(
            panic.downcast_ref::<&str>(),
            Some(&"original dependency panic")
        );
        assert_eq!(
            zone.counters
                .contention_tickets_dropped
                .load(core::sync::atomic::Ordering::Relaxed),
            1
        );
    }
    #[test]
    fn foreign_zone_cannot_enroll_a_ticket() {
        let zone = zone();
        let other = self::zone();
        let source = source(&zone);
        assert!(matches!(
            unsafe {
                ObjectParkRequest::from_ticket(
                    &other,
                    OperationToken::new(19, 3).unwrap(),
                    ticket(&source),
                )
            },
            Err((
                carrick_sched_core::refusal::InvariantKind {
                    domain: "object_ticket_zone",
                    ..
                },
                _
            ))
        ));
    }
}
