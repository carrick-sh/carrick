//! Neutral wait mechanisms: queue observation, one-winner wake/cancel,
//! release-before-enrollment edit coordination, and owned park continuations.

pub use carrick_core_abi::wait::*;
use carrick_sched_core::object_wait::{
    ObjectWaitError, ObjectWaitKey, ObjectWaitSnapshot, ObjectWakeReport, OperationToken,
    OwnedObjectWakeEffects,
};
use carrick_sched_core::spaces::notification::{
    SpaceAccess, SpaceNotificationLease, SpaceReleaseVenue, SpaceWaitCause,
};
use carrick_sched_core::{
    RecordId, ShortLockSpin, SlotId, ThreadIdentity, WakeEffects, Waker, ZoneTables,
};
use core::sync::atomic::Ordering;

/// Snapshot before checking the object predicate.
pub fn observe_object<C: carrick_core_abi::EntryContext>(
    zone: &ZoneTables<C>,
    slot: SlotId,
    key: ObjectWaitKey,
    completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
) -> Result<ObjectWaitSnapshot, ObjectWaitError> {
    let _ = slot;
    let guard = if zone.completion_enabled(key) {
        zone.object_wait_with_completion(key, &ShortLockSpin, completion)?
    } else {
        zone.object_wait(key, &ShortLockSpin, completion)?
    };
    Ok(guard.snapshot())
}

/// Whether a park of the running thread on `slot` may carry a deadline:
/// admitted records each own capacity in the shared deadline index.
pub fn may_time_park<C: carrick_core_abi::EntryContext>(
    zone: &ZoneTables<C>,
    slot: SlotId,
) -> bool {
    zone.timer_admission_available(slot)
}

/// Whether the switched-in record's last object park ended at its deadline.
pub fn object_wait_expired<C: carrick_core_abi::EntryContext>(
    zone: &ZoneTables<C>,
    slot: SlotId,
) -> bool {
    zone.slot(slot)
        .current()
        .is_some_and(|record| zone.record(record).object_wait_expired())
}

/// Save and park a pending operation record without switching while caller locks
/// might still be live. On Changed the caller rechecks the predicate.
pub fn park_object_record<'a, S, C: carrick_core_abi::EntryContext>(
    zone: &'a ZoneTables<C>,
    slot: SlotId,
    request: ObjectParkRequest,
    completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
    save_context: S,
) -> Result<ObjectParked<'a, C>, (ObjectWaitError, OperationToken)>
where
    S: FnOnce() -> Result<(RecordId, bool), ObjectWaitError>,
{
    park_object_record_with_recheck(zone, slot, request, completion, save_context, false, || {
        true
    })
}

/// Enroll an owned operation, then recheck its nonblocking predicate while
/// the queue guard still closes publication. A false predicate or advanced
/// revision rolls enrollment back and returns the operation to the caller.
pub fn park_object_record_rechecked<'a, S, R, C: carrick_core_abi::EntryContext>(
    zone: &'a ZoneTables<C>,
    slot: SlotId,
    request: ObjectParkRequest,
    completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
    save_context: S,
    still_blocked: R,
) -> Result<ObjectParked<'a, C>, (ObjectWaitError, OperationToken)>
where
    S: FnOnce() -> Result<(RecordId, bool), ObjectWaitError>,
    R: FnOnce() -> bool,
{
    park_object_record_with_recheck(
        zone,
        slot,
        request,
        completion,
        save_context,
        true,
        still_blocked,
    )
}

fn park_object_record_with_recheck<'a, S, R, C: carrick_core_abi::EntryContext>(
    zone: &'a ZoneTables<C>,
    slot: SlotId,
    request: ObjectParkRequest,
    completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
    save_context: S,
    recheck: bool,
    still_blocked: R,
) -> Result<ObjectParked<'a, C>, (ObjectWaitError, OperationToken)>
where
    S: FnOnce() -> Result<(RecordId, bool), ObjectWaitError>,
    R: FnOnce() -> bool,
{
    if request.deadline.is_some() && !may_time_park(zone, slot) {
        return Err((ObjectWaitError::Occupied, request.operation));
    }
    let result = if zone.completion_enabled(request.key) {
        zone.object_wait_with_completion(request.key, &ShortLockSpin, completion)
    } else {
        zone.object_wait(request.key, &ShortLockSpin, completion)
    };
    let guard = match result {
        Ok(guard) => guard,
        Err(error) => return Err((error, request.operation)),
    };
    let owner_entry = request.owner_entry();
    let snapshot = match (request.observed(), owner_entry) {
        (Some(snapshot), _) => snapshot,
        (None, Some(_)) => {
            // SAFETY: owner-entry save_context probes native object state while
            // this queue guard is held; no release can pass between this
            // observation and that probe. Only the explicit owner constructor
            // admits this protocol, never an ordinary raw snapshot request.
            unsafe {
                carrick_sched_core::object_wait::ObjectStateSnapshot::taken_under_object_lock(
                    guard.snapshot(),
                )
            }
            .observed()
        }
        (None, None) => return Err((ObjectWaitError::Stale, request.operation)),
    };
    let (record, fresh) = match save_context() {
        Ok(pair) => pair,
        Err(err) => {
            drop(guard);
            return Err((err, request.operation));
        }
    };
    let identity = zone.record(record).identity();
    let binding = carrick_core_abi::ExecutionBinding {
        task: carrick_core_abi::EntryTaskKey::from_raw(identity.tid),
        generation: carrick_core_abi::SnapshotGeneration::from_raw(identity.generation),
        mm: carrick_core_abi::EntryMmKey::from_raw(identity.mm),
        thread_generation: carrick_core_abi::EntryThreadGeneration::from_raw(identity.serial),
    };
    let start = crate::entry::prepare_handoff(
        binding,
        carrick_core_abi::BornInZoneSource { zone, slot },
        record,
    );
    let seq = zone.next_seq(record);
    if request.deadline.is_some() && zone.arm_timer(slot, record, seq).is_err() {
        drop(guard);
        if fresh {
            zone.discard_unpublished(slot, record);
        }
        return Err((ObjectWaitError::Occupied, request.operation));
    }
    let deadline_ticks = request.deadline.unwrap_or_default();
    let parked = match owner_entry {
        Some(entry) => guard.park_owner_rechecked(
            snapshot,
            record,
            request.operation,
            deadline_ticks,
            entry,
            still_blocked,
        ),
        // The running record already owns an operation (a signal handler
        // borrows a thread whose interrupted wait reruns after it, #3694):
        // this wait borrows only the link and its own token is not installed.
        // That is only sound for a token that owns nothing and a wait with
        // no deadline (`borrows_retained_link`), and only for the slot's
        // committed running record (`running_record`). Everything else is
        // the refusal it always was.
        None if recheck && borrows_retained_link(zone, record, &request) => {
            match zone.running_record(slot, record) {
                Some(running) => guard
                    .park_running_retained_rechecked(snapshot, running, still_blocked)
                    .map_err(|(error, _)| (error, request.operation)),
                None => Err((ObjectWaitError::Occupied, request.operation)),
            }
        }
        None if recheck => guard.park_rechecked(snapshot, record, request.operation, still_blocked),
        None => guard.park_until(snapshot, record, request.operation, deadline_ticks),
    };
    if let Err(error) = parked {
        zone.cancel_timer_admission(zone.record_ref(record));
        drop(guard);
        if fresh {
            zone.discard_unpublished(slot, record);
        }
        return Err(error);
    }
    drop(guard);
    zone.clear_current(slot);
    zone.counters.el1_parks.fetch_add(1, Ordering::Relaxed);
    Ok(ObjectParked::new(
        zone,
        slot,
        start.map(crate::entry::HandoffStart::published),
    ))
}

/// Whether `request` may borrow only the link of `record`, which still owns
/// the operation of a wait that already ended
/// ([`carrick_sched_core::object_wait::ObjectWaitGuard::park_running_retained_rechecked`]).
///
/// The borrowed park installs nothing, so the request's own token is
/// dropped and its deadline is never armed. That is only correct for a
/// fault wait's untimed metadata request, which owns nothing. A token that
/// owns an adapter's operation or an edit's replay, and any timed request,
/// stay the `Occupied` refusal with the token returned. A service-parked
/// record's link is its service's: the borrowed park itself refuses it.
fn borrows_retained_link<C: carrick_core_abi::EntryContext>(
    zone: &ZoneTables<C>,
    record: RecordId,
    request: &ObjectParkRequest,
) -> bool {
    request.deadline.is_none()
        && request.operation.kind() == carrick_sched_core::object_wait::OperationKind::Metadata
        && zone.record(record).has_object_operation()
}

/// Park a native service by its link alone (#3368 P1) on `request`'s queue:
/// the service's own wait, never the record's operation slot. `save_context`
/// probes completion and cancellation under the queue guard, as for an owner
/// park. `on_linked` runs under that guard after the park is published and
/// before any waker can end it, so the service's row holds its link before
/// its resume can look for it. A refused park leaves the record as it was.
#[allow(clippy::too_many_arguments)] // One link-park transaction.
#[inline(always)]
pub fn park_service_link_record<'a, S, R, L, C: carrick_core_abi::EntryContext>(
    zone: &'a ZoneTables<C>,
    slot: SlotId,
    request: ServiceParkRequest,
    sequence: core::num::NonZeroU64,
    entry: carrick_sched_core::object_wait::OwnerEntry,
    completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
    save_context: S,
    still_blocked: R,
    on_linked: L,
) -> Result<ObjectParked<'a, C>, ObjectWaitError>
where
    S: FnOnce() -> Result<(RecordId, bool), ObjectWaitError>,
    R: FnOnce() -> bool,
    L: FnOnce(carrick_sched_core::object_wait::ServiceLink),
{
    // One body for every caller (the EL1 image budget): the closures run
    // at most once each, through `dyn`.
    let (mut save, mut recheck, mut linked) =
        (Some(save_context), Some(still_blocked), Some(on_linked));
    park_service_link_dyn(
        zone,
        slot,
        request,
        sequence,
        entry,
        completion,
        &mut || save.take().map_or(Err(ObjectWaitError::Stale), |f| f()),
        &mut || recheck.take().is_some_and(|f| f()),
        &mut |link| {
            if let Some(f) = linked.take() {
                f(link)
            }
        },
    )
}

#[allow(clippy::too_many_arguments)] // One link-park transaction.
#[inline(never)]
fn park_service_link_dyn<'a, C: carrick_core_abi::EntryContext>(
    zone: &'a ZoneTables<C>,
    slot: SlotId,
    request: ServiceParkRequest,
    sequence: core::num::NonZeroU64,
    entry: carrick_sched_core::object_wait::OwnerEntry,
    completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
    save_context: &mut dyn FnMut() -> Result<(RecordId, bool), ObjectWaitError>,
    still_blocked: &mut dyn FnMut() -> bool,
    on_linked: &mut dyn FnMut(carrick_sched_core::object_wait::ServiceLink),
) -> Result<ObjectParked<'a, C>, ObjectWaitError> {
    if request.deadline.is_some() && !may_time_park(zone, slot) {
        return Err(ObjectWaitError::Occupied);
    }
    let guard = if zone.completion_enabled(request.key) {
        zone.object_wait_with_completion(request.key, &ShortLockSpin, completion)
    } else {
        zone.object_wait(request.key, &ShortLockSpin, completion)
    }?;
    let snapshot = match request.observed() {
        Some(snapshot) => snapshot,
        // SAFETY: save_context probes the service's state while this queue
        // guard is held; no release can pass between this observation and
        // that probe. Only `ServiceParkRequest::owner` leaves it unset.
        None => unsafe {
            carrick_sched_core::object_wait::ObjectStateSnapshot::taken_under_object_lock(
                guard.snapshot(),
            )
        }
        .observed(),
    };
    let (record, fresh) = match save_context() {
        Ok(pair) => pair,
        Err(err) => {
            drop(guard);
            return Err(err);
        }
    };
    let identity = zone.record(record).identity();
    let binding = carrick_core_abi::ExecutionBinding {
        task: carrick_core_abi::EntryTaskKey::from_raw(identity.tid),
        generation: carrick_core_abi::SnapshotGeneration::from_raw(identity.generation),
        mm: carrick_core_abi::EntryMmKey::from_raw(identity.mm),
        thread_generation: carrick_core_abi::EntryThreadGeneration::from_raw(identity.serial),
    };
    let start = crate::entry::prepare_handoff(
        binding,
        carrick_core_abi::BornInZoneSource { zone, slot },
        record,
    );
    let parked = guard.park_service_rechecked(
        snapshot,
        record,
        sequence,
        request.deadline.unwrap_or_default(),
        entry,
        still_blocked,
    );
    let link = match parked {
        Ok(link) => link,
        Err(error) => {
            drop(guard);
            if fresh {
                zone.discard_unpublished(slot, record);
            }
            return Err(error);
        }
    };
    on_linked(link);
    drop(guard);
    zone.clear_current(slot);
    zone.counters.el1_parks.fetch_add(1, Ordering::Relaxed);
    Ok(ObjectParked::new(
        zone,
        slot,
        start.map(crate::entry::HandoffStart::published),
    ))
}

/// Keep a running service pending without a queue link when its park was
/// closed by a host request or a ready completion: it leaves through the
/// owner checkpoint and must still reach its native resume.
pub fn hold_service_record<C: carrick_core_abi::EntryContext>(
    zone: &ZoneTables<C>,
    slot: SlotId,
    expected: ThreadIdentity,
    sequence: core::num::NonZeroU64,
    queue: ObjectWaitKey,
) -> Result<carrick_sched_core::object_wait::ServiceLink, ObjectWaitError> {
    let record = lane_record_id(zone, slot, expected)?;
    // SAFETY: the lane's exact record/MM custody was checked above.
    unsafe {
        zone.record(record)
            .hold_service_unlinked(zone.record_ref(record), sequence, queue)
    }
}

/// The service's resume under the lane's exact record: end its link flag and
/// mint the row's one obligation. The owner's slot is not read. `by` names
/// the caller for the zone's `SERVICE_PARK` end counters.
pub fn consume_service_record<C: carrick_core_abi::EntryContext>(
    zone: &ZoneTables<C>,
    slot: SlotId,
    expected: ThreadIdentity,
    link: carrick_sched_core::object_wait::ServiceLink,
    by: carrick_sched_core::ServiceParkClear,
) -> Result<carrick_sched_core::object_wait::ServiceObligation, ObjectWaitError> {
    let record = lane_record_id(zone, slot, expected)?;
    if record != link.record().id {
        return Err(ObjectWaitError::Stale);
    }
    let obligation = zone.record(record).consume_service_park(link)?;
    zone.count_service_park_clear(by);
    Ok(obligation)
}

fn lane_record_id<C: carrick_core_abi::EntryContext>(
    zone: &ZoneTables<C>,
    slot: SlotId,
    expected: ThreadIdentity,
) -> Result<RecordId, ObjectWaitError> {
    let record = zone
        .slot(slot)
        .current()
        .or_else(|| zone.slot(slot).host_record())
        .ok_or(ObjectWaitError::Stale)?;
    if !owns_operation_record(zone, slot, record, expected) {
        return Err(ObjectWaitError::Stale);
    }
    Ok(record)
}

/// Consume the scheduler-owned token after a resumed anonymous edit commits.
///
/// A caught signal unlinks the wait but deliberately leaves its operation on
/// the record while the handler borrows execution.  A successful replay is
/// the terminal owner of that token.  Match it against this MM's typed space
/// notification keys before taking it so an unrelated adapter operation can
/// never be consumed by the anonymous path.
pub fn complete_anonymous_edit_replay<C: carrick_core_abi::EntryContext>(
    zone: &ZoneTables<C>,
    slot: SlotId,
    mm_key: u64,
) -> Result<bool, ObjectWaitError> {
    let Some(record) = zone
        .slot(slot)
        .current()
        .or_else(|| zone.slot(slot).host_record())
    else {
        return Ok(false);
    };
    let retained = zone.record(record);
    let Some(census) = retained.object_wait_census() else {
        return Ok(false);
    };
    let notifications = core::num::NonZeroU64::new(mm_key)
        .and_then(|mm| zone.space_entry(mm))
        .and_then(|entry| entry.live_notifications().ok());
    let Some(notifications) = notifications else {
        return Ok(false);
    };
    let own = SpaceWaitCause::ALL.into_iter().any(|cause| {
        let key = notifications.key(cause);
        OperationToken::anonymous_edit(key).is_some_and(|token| {
            token.index() == census.operation && token.generation() == census.operation_generation
        })
    });
    // A full owed-return table parks the edit on a foreign holder's release
    // (#1482 P0-1, [`coordinate_holder_release_wait`]): its token names that
    // holder's queue, which may have retired by now. Only an anonymous-edit
    // token can name a space queue, so no adapter operation matches.
    let holder = !own
        && retained.object_operation_kind()
            == Some(carrick_sched_core::object_wait::OperationKind::AnonymousEdit);
    if !own && !holder {
        return Ok(false);
    }
    take_object_operation(zone, slot, retained.identity())?
        .map(|_| true)
        .ok_or(ObjectWaitError::Stale)
}

/// Authenticate exact record ownership, identity and address space, then take the operation token.
pub fn take_object_operation<C: carrick_core_abi::EntryContext>(
    zone: &ZoneTables<C>,
    slot: SlotId,
    expected: ThreadIdentity,
) -> Result<Option<OperationToken>, ObjectWaitError> {
    let Some(record): Option<RecordId> = zone
        .slot(slot)
        .current()
        .or_else(|| zone.slot(slot).host_record())
    else {
        return Ok(None);
    };
    let rec = zone.record(record);
    if !owns_operation_record(zone, slot, record, expected) {
        return Err(ObjectWaitError::Stale);
    }
    // A service-parked record's slot is its owner's: the service never takes
    // it (#3368 P1, the model's `ParkTakesOwnerSlot`/`ResumeConsumesOwner`),
    // and the owner settles only after the service's resume consumed the park.
    if rec.service_parked() {
        return Err(ObjectWaitError::Occupied);
    }
    // SAFETY: the common entry owner authenticated this executing or host-loaded
    // record and exact MM; a waker detached any prior queue registration.
    Ok(unsafe { rec.take_object_operation() })
}

/// Restore an owned adapter token while the execution lane exclusively owns
/// this exact record and installed MM. A preparation may change its wait key,
/// but never its endpoint or cursor owner.
pub fn restore_object_operation<C: carrick_core_abi::EntryContext>(
    zone: &ZoneTables<C>,
    slot: SlotId,
    expected: ThreadIdentity,
    operation: OperationToken,
) -> Result<(), (ObjectWaitError, OperationToken)> {
    let Some(record) = zone
        .slot(slot)
        .current()
        .or_else(|| zone.slot(slot).host_record())
    else {
        return Err((ObjectWaitError::Stale, operation));
    };
    let rec = zone.record(record);
    if !owns_operation_record(zone, slot, record, expected) {
        return Err((ObjectWaitError::Stale, operation));
    }
    // As `take_object_operation`: no slot edit under a service park.
    if rec.service_parked() {
        return Err((ObjectWaitError::Occupied, operation));
    }
    // SAFETY: the lane's exact record/MM custody was checked above.
    unsafe { rec.restore_object_operation(operation) }
}

fn owns_operation_record<C: carrick_core_abi::EntryContext>(
    zone: &ZoneTables<C>,
    slot: SlotId,
    record: RecordId,
    expected: ThreadIdentity,
) -> bool {
    let id = zone.record(record).identity();
    let binding = carrick_core_abi::ExecutionBinding {
        task: carrick_core_abi::EntryTaskKey::from_raw(id.tid),
        generation: carrick_core_abi::SnapshotGeneration::from_raw(id.generation),
        mm: carrick_core_abi::EntryMmKey::from_raw(id.mm),
        thread_generation: carrick_core_abi::EntryThreadGeneration::from_raw(id.serial),
    };
    id == expected
        && crate::entry::record_binding(
            binding,
            carrick_core_abi::BornInZoneSource { zone, slot },
            record,
        )
        .is_some()
}

/// Notify under the caller's object lock.
pub fn notify_object<C: carrick_core_abi::EntryContext>(
    zone: &ZoneTables<C>,
    slot: SlotId,
    key: ObjectWaitKey,
    completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
) -> Result<(ObjectWakeReport, WakeEffects), ObjectWaitError> {
    // A previous incarnation's late holder of a recycled queue must not stall
    // a wake for an incarnation that was never bound: nobody waits on it.
    if zone.object_incarnation_unbound(key) {
        return Err(ObjectWaitError::Stale);
    }
    let guard = zone.object_wait(key, &ShortLockSpin, completion)?;
    let mut effects = WakeEffects::default();
    let report = guard.notify_object(slot, &mut effects)?;
    Ok((report, effects))
}

/// Bind space release notification authority for zone and execution slot.
pub fn space_access<'a, C: Copy + Send + Sync + zerocopy::FromZeros>(
    zone: &'a ZoneTables<C>,
    slot: SlotId,
    deliver: fn(&ZoneTables<C>, Waker, OwnedObjectWakeEffects<'_, C>),
) -> SpaceAccess<'a, C> {
    SpaceAccess::notified(SpaceReleaseVenue {
        zone,
        waker: Waker::El1 { slot },
        deliver: carrick_sched_core::spaces::notification::SpaceWakeDelivery::Function(deliver),
    })
}

/// Result of admitting a selected thread through its MM gate.
#[must_use]
#[derive(::core::fmt::Debug)]
pub enum GatedSwitchIn {
    Ready(Option<u64>),
    Parked,
    Refused(carrick_sched_core::SwitchedIn),
}

/// Try to install the selected thread's MM. A raised gate parks the selection
/// on the exact release, or retries the install if it already lowered. The
/// result leaves scheduler custody only after the install succeeds.
#[inline(never)]
pub fn admit_gated_switch_in<C: carrick_core_abi::EntryContext>(
    zone: &ZoneTables<C>,
    slot: SlotId,
    mm: core::num::NonZeroU64,
    mut switched: carrick_sched_core::SwitchedIn,
    completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
    mut install: impl FnMut() -> bool,
) -> GatedSwitchIn {
    while !install() {
        let Some(entry) = zone.space_entry(mm) else {
            return GatedSwitchIn::Refused(switched);
        };
        let index = entry.index();
        let gate_raised = || zone.spaces.gate(index) != 0;
        if !gate_raised() && zone.spaces.installed_grant(index, mm.get()).is_none() {
            return GatedSwitchIn::Refused(switched);
        }
        let Ok(lease) = entry.live_notifications() else {
            return GatedSwitchIn::Refused(switched);
        };
        match defer_switched_in_record(
            zone,
            &lease,
            SpaceWaitCause::Gate,
            switched,
            completion,
            gate_raised,
        ) {
            RetainedDeferral::Parked => return GatedSwitchIn::Parked,
            RetainedDeferral::Rerun(retry) => switched = retry,
            RetainedDeferral::Refused(refused) => return GatedSwitchIn::Refused(refused),
        }
    }
    GatedSwitchIn::Ready(zone.commit_switch_in(slot, switched))
}

/// What became of a switched-in record its address space refused to run.
#[derive(::core::fmt::Debug, ::core::cmp::PartialEq, ::core::cmp::Eq)]
enum RetainedDeferral {
    /// It waits on the refusal's release with its settled wait untouched;
    /// the slot no longer holds it.
    Parked,
    /// The release published before the enrolment closed: install again.
    Rerun(carrick_sched_core::SwitchedIn),
    /// The source retired, or a host request won the record's `OnCpu`.
    Refused(carrick_sched_core::SwitchedIn),
}

/// Defer the record switched in on `slot` behind `source`'s release of
/// `cause` (#2660). Its wait is already over (it was selected to run), but
/// its address space refused the install: that is "not now". Observe the
/// release, probe `refused` once, then park the record on the release with
/// everything it resumes with kept
/// ([`carrick_sched_core::object_wait::ObjectWaitGuard::park_retained_rechecked`]),
/// so its next switch-in resumes exactly as this one would have. A release
/// between the observation and the enrolment reruns instead of sleeping.
fn defer_switched_in_record<C: carrick_core_abi::EntryContext>(
    zone: &ZoneTables<C>,
    source: &SpaceNotificationLease<'_, C>,
    cause: SpaceWaitCause,
    switched: carrick_sched_core::SwitchedIn,
    completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
    refused: impl Fn() -> bool,
) -> RetainedDeferral {
    if !source.is_live() {
        return RetainedDeferral::Refused(switched);
    }
    let observed = source.observe(cause);
    if !refused() {
        return RetainedDeferral::Rerun(switched);
    }
    let key = source.key(cause);
    let guard = if zone.completion_enabled(key) {
        zone.object_wait_with_completion(key, &ShortLockSpin, completion)
    } else {
        zone.object_wait(key, &ShortLockSpin, completion)
    };
    let Ok(guard) = guard else {
        return RetainedDeferral::Refused(switched);
    };
    match guard.park_retained_rechecked(observed, switched, || {
        source.is_live() && source.observe(cause) == observed
    }) {
        Ok(()) => {
            drop(guard);
            zone.counters.el1_parks.fetch_add(1, Ordering::Relaxed);
            RetainedDeferral::Parked
        }
        Err((ObjectWaitError::Changed, switched)) => RetainedDeferral::Rerun(switched),
        Err((_, switched)) => RetainedDeferral::Refused(switched),
    }
}

/// Coordinate a retryable anonymous edit against the exact live MM source.
/// Observe before the failed predicate probe so a release in the gap is a
/// Changed result, never a sleeping waiter. `probe` must drop root and editor
/// custody before it returns; the parked operation has made no effects.
pub fn coordinate_anonymous_edit_wait<P, F, T, Context: carrick_core_abi::EntryContext>(
    source: &SpaceNotificationLease<'_, Context>,
    resumed: Option<OperationToken>,
    mut probe: P,
    mut park: F,
) -> EditWaitOutcome<T>
where
    P: FnMut() -> Option<Option<SpaceWaitCause>>,
    F: FnMut(
        ObjectWaitKey,
        carrick_sched_core::object_wait::ObjectStateSnapshot,
        OperationToken,
    ) -> Result<T, (ObjectWaitError, OperationToken)>,
{
    // Every cause has a release publisher on the exact MM. `Metadata` is the
    // bank window's: MetadataRequired is served by synchronous provisioning,
    // and a provisioning that meets another supplier's held window parks
    // here until its close publishes `Metadata` to every live space (#3259).
    // An edit never waits on `Selection`, the fork gate's release (#3422):
    // it is not observed here, which keeps this frame within its EL1 stack
    // budget. A probe naming it finds no snapshot and refuses.
    const CAUSES: [SpaceWaitCause; 6] = [
        SpaceWaitCause::PreparedOverlap,
        SpaceWaitCause::Editor,
        SpaceWaitCause::Reservations,
        SpaceWaitCause::PendingEdit,
        SpaceWaitCause::Gate,
        SpaceWaitCause::Metadata,
    ];
    loop {
        if !source.is_live() {
            return EditWaitOutcome::Refused;
        }
        let observed = CAUSES.map(|cause| source.observe(cause));
        let Some(conflict) = probe() else {
            return EditWaitOutcome::Refused;
        };
        let Some(cause) = conflict else {
            return EditWaitOutcome::NoConflict;
        };
        let key = source.key(cause);
        if resumed
            .as_ref()
            .is_some_and(|token| !token.is_anonymous_edit_for(key))
        {
            return EditWaitOutcome::StaleToken;
        }
        let Some(snapshot) = CAUSES
            .into_iter()
            .zip(observed)
            .find_map(|(candidate, snapshot)| (candidate == cause).then_some(snapshot))
        else {
            return EditWaitOutcome::Refused;
        };
        let Some(token) = OperationToken::anonymous_edit(key) else {
            return EditWaitOutcome::Refused;
        };
        // SAFETY: the source observation precedes the failed predicate probe;
        // park revalidates this exact revision before enrollment.
        let snapshot = unsafe {
            carrick_sched_core::object_wait::ObjectStateSnapshot::before_object_probe(snapshot)
        };
        match park(key, snapshot, token) {
            Ok(parked) => return EditWaitOutcome::Parked(parked),
            Err((ObjectWaitError::Changed, _)) => continue,
            Err(_) => return EditWaitOutcome::Refused,
        }
    }
}

/// Coordinate a conflicting reservation edit wait: validates active wait key,
/// detects overlap against prepared proposals, releases root lock before enrollment,
/// and retries if the predicate changed before the park was published.
pub fn coordinate_prepared_edit_wait<P, G, O, C, F, T, Context: carrick_core_abi::EntryContext>(
    table: &crate::mm::reservation::SharedReservations<P, G>,
    target: EditWaitTarget<'_, Context>,
    resumed: Option<OperationToken>,
    mut observe: O,
    mut check_conflict: C,
    mut park: F,
) -> EditWaitOutcome<T>
where
    P: carrick_core_abi::ReservationPolicy,
    G: carrick_core_abi::ReservationGeometry,
    O: FnMut(ObjectWaitKey) -> Result<ObjectWaitSnapshot, ObjectWaitError>,
    C: FnMut(&mut crate::mm::reservation::Reservations<'_, P, G, Context>) -> Option<bool>,
    F: FnMut(
        ObjectWaitKey,
        carrick_sched_core::object_wait::ObjectStateSnapshot,
        OperationToken,
    ) -> Result<T, (ObjectWaitError, OperationToken)>,
{
    loop {
        let Ok(mut root) = table.lock_in(
            target.space_access,
            target.space_index,
            target.mm,
            target.slot.raw() as u32,
        ) else {
            return EditWaitOutcome::Refused;
        };
        let Some(key) = root.prepared_wait_key() else {
            return EditWaitOutcome::Refused;
        };
        if resumed
            .as_ref()
            .is_some_and(|token| !token.is_prepared_edit_for(key))
        {
            return EditWaitOutcome::StaleToken;
        }

        // Source custody is established at root admission. Contention here
        // must never try to bind a queue while retaining this root guard.
        let snapshot = match observe(key) {
            Ok(s) => s,
            Err(_) => return EditWaitOutcome::Refused,
        };
        // SAFETY: this reservation root guard owns the object state while
        // sampling the epoch and probing the prepared-overlap predicate.
        let snapshot = unsafe {
            carrick_sched_core::object_wait::ObjectStateSnapshot::taken_under_object_lock(snapshot)
        };
        let conflict = match check_conflict(&mut root) {
            Some(c) => c,
            None => return EditWaitOutcome::Refused,
        };
        drop(root);
        if !conflict {
            return EditWaitOutcome::NoConflict;
        }
        let Some(token) = OperationToken::prepared_edit(key) else {
            return EditWaitOutcome::Refused;
        };
        match park(key, snapshot, token) {
            Ok(parked) => return EditWaitOutcome::Parked(parked),
            Err((ObjectWaitError::Changed, _)) => continue,
            Err(_) => return EditWaitOutcome::Refused,
        }
    }
}

/// Whether a refusing holder's fence is still raised: the one probe a
/// waiter makes after it enrols and before it parks (#1482 P0-1). A held
/// editor is read from the holder's exact editor word. A root guard or a
/// fork loan is owned by its holder or the carrier, whose release advances
/// the cause's revision, so for those the fence is the revision itself.
pub fn holder_fence_raised<C: Copy + Send + Sync + zerocopy::FromZeros>(
    zone: &ZoneTables<C>,
    holder: core::num::NonZeroU64,
    cause: SpaceWaitCause,
) -> bool {
    let Some(entry) = zone.space_entry(holder) else {
        return false;
    };
    match cause {
        SpaceWaitCause::Editor => zone.spaces.active_editor(entry.index()).is_some(),
        _ => true,
    }
}

/// Park an anonymous edit on the release of the foreign holder that keeps a
/// full owed-return table full (#1482 P0-1): the carrier's drain freed no
/// slot and answered `holder`, the oldest holder that refused it, with the
/// revision of that holder's release read before the refused attempt.
///
/// Enrol, probe once, park: observe the holder's exact live source; a
/// revision other than the carrier's means the release already happened,
/// and so does a fence ([`holder_fence_raised`]) no longer raised: rerun
/// (`NoConflict`). Otherwise park on that release, rechecked under the
/// queue guard (`still_blocked`), releasing the caller's execution capacity:
/// the wake reruns the unchanged call. A holder with no live source is
/// retiring, which is its release: rerun. The caller's own root and editor
/// are released before this runs (a [`EditWaitOutcome`] probe's custody
/// rule); nothing is fatal and nothing is an errno.
pub fn coordinate_holder_release_wait<F, T, C: carrick_core_abi::EntryContext>(
    zone: &ZoneTables<C>,
    holder: carrick_core_abi::HolderWait,
    mut park: F,
) -> EditWaitOutcome<T>
where
    F: FnMut(
        ObjectWaitKey,
        carrick_sched_core::object_wait::ObjectStateSnapshot,
        OperationToken,
        &dyn Fn() -> bool,
    ) -> Result<T, (ObjectWaitError, OperationToken)>,
{
    let Some(mm) = core::num::NonZeroU64::new(holder.mm().raw()) else {
        return EditWaitOutcome::Refused;
    };
    let Some(source) = zone
        .space_entry(mm)
        .and_then(|entry| entry.live_notifications().ok())
    else {
        return EditWaitOutcome::NoConflict;
    };
    let cause = holder.cause();
    let observed = source.observe(cause);
    if observed.revision() != holder.revision() || !holder_fence_raised(zone, mm, cause) {
        return EditWaitOutcome::NoConflict;
    }
    let key = source.key(cause);
    let Some(token) = OperationToken::anonymous_edit(key) else {
        return EditWaitOutcome::Refused;
    };
    // SAFETY: the holder's revision was read (by the carrier, and again
    // here) before the fence probe above; park revalidates it before
    // enrollment and the recheck closes publication.
    let snapshot = unsafe {
        carrick_sched_core::object_wait::ObjectStateSnapshot::before_object_probe(observed)
    };
    let still_blocked = || source.is_live() && source.observe(cause) == observed;
    match park(key, snapshot, token, &still_blocked) {
        Ok(parked) => EditWaitOutcome::Parked(parked),
        Err((ObjectWaitError::Changed, _)) => EditWaitOutcome::NoConflict,
        Err(_) => EditWaitOutcome::Refused,
    }
}
