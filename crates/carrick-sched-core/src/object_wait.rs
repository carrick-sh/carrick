//! Neutral object readiness waits. No private-futex address or numeric fd is
//! an object identity. T1 assigns a queue index per readiness class, binds its
//! strictly increasing object generation, and owns the pinned operation arena.
//! T3 saves an adapter-selected resumption entry and consumes the operation
//! token there BEFORE resolving any numeric fd. T5 does the same at handback,
//! including signal/control/cancellation; `Handback::Resumed` means registers
//! are preserved, not that a pending operation has completed.
//!
//! Lock order: object state, this queue, one execution slot. Observe readiness
//! under object state after taking a snapshot; release object state before
//! parking. Every readiness mutation must call `notify_object` before releasing
//! object state. Epoch validation then closes check/enroll/park races even when
//! the notification found no waiters. No lock crosses a switch or SGI delivery.

use super::*;
// Object waits are outside the first-entry loom model.
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
mod delegated;
pub mod ipc_release;
pub use delegated::{
    DELEGATED_FILE_WAIT_QUEUES, DelegatedFileWaitIndex, DelegatedLockRelease, DelegatedReleaseVenue,
};

/// Zone-wide IPC object ceiling, shared with the elastic object store.
pub const IPC_OBJECT_CAPACITY: usize = 1 << 18;
/// Two readiness lanes per admitted object, plus the reserved zero index.
pub const IPC_WAIT_QUEUES: usize = 1 + 2 * IPC_OBJECT_CAPACITY;
/// Queue storage is provisioned once with the zone; transfers allocate no
/// entries. Metadata and MM queues follow all admitted IPC readiness lanes,
/// independently of the number of parked thread records or execution slots.
pub const ADDRESS_SPACE_WAIT_BASE: usize = IPC_WAIT_QUEUES;
pub const ORIGINAL_OBJECT_WAIT_QUEUES: usize =
    (ADDRESS_SPACE_WAIT_BASE + 1 + spaces::ADDRESS_SPACES).div_ceil(64) * 64;
const METADATA_WAIT_INDEX: usize = ADDRESS_SPACE_WAIT_BASE;
const RESERVATION_POOL_WAIT_INDEX: usize = ADDRESS_SPACE_WAIT_BASE + 1 + spaces::ADDRESS_SPACES;
const IPC_OPERATION_SLOT_WAIT_INDEX: usize = RESERVATION_POOL_WAIT_INDEX + 1;
pub const EXTRA_CAUSE_QUEUES: usize =
    (spaces::notification::SpaceWaitCause::ALL.len() - 1) * spaces::ADDRESS_SPACES;
const DELEGATED_FILE_WAIT_BASE: usize = ORIGINAL_OBJECT_WAIT_QUEUES + EXTRA_CAUSE_QUEUES;
const NATIVE_SERVICE_WAIT_BASE: usize = DELEGATED_FILE_WAIT_BASE + DELEGATED_FILE_WAIT_QUEUES;
const MEMBER_RELEASE_WAIT_BASE: usize = NATIVE_SERVICE_WAIT_BASE + ZONE_RECORDS;
const IPC_LOCK_RELEASE_WAIT_BASE: usize = MEMBER_RELEASE_WAIT_BASE + ZONE_RECORDS;
const NATIVE_HOST_READY_WAIT_BASE: usize =
    IPC_LOCK_RELEASE_WAIT_BASE + ipc_release::IPC_LOCK_RELEASE_QUEUES;
pub const OBJECT_WAIT_QUEUES: usize = NATIVE_HOST_READY_WAIT_BASE + ZONE_RECORDS;

// Every producer owns one disjoint index range. Keep this a compile-time gate
// so adding a queue cannot silently alias another owner or its generation.
const _: () = {
    assert!(IPC_OPERATION_SLOT_WAIT_INDEX < ORIGINAL_OBJECT_WAIT_QUEUES);
    let domains = [
        (1, IPC_WAIT_QUEUES),
        (METADATA_WAIT_INDEX, METADATA_WAIT_INDEX + 1),
        (ADDRESS_SPACE_WAIT_BASE + 1, RESERVATION_POOL_WAIT_INDEX),
        (RESERVATION_POOL_WAIT_INDEX, RESERVATION_POOL_WAIT_INDEX + 1),
        (
            IPC_OPERATION_SLOT_WAIT_INDEX,
            IPC_OPERATION_SLOT_WAIT_INDEX + 1,
        ),
        (ORIGINAL_OBJECT_WAIT_QUEUES, DELEGATED_FILE_WAIT_BASE),
        (DELEGATED_FILE_WAIT_BASE, NATIVE_SERVICE_WAIT_BASE),
        (NATIVE_SERVICE_WAIT_BASE, MEMBER_RELEASE_WAIT_BASE),
        (MEMBER_RELEASE_WAIT_BASE, IPC_LOCK_RELEASE_WAIT_BASE),
        (IPC_LOCK_RELEASE_WAIT_BASE, NATIVE_HOST_READY_WAIT_BASE),
        (NATIVE_HOST_READY_WAIT_BASE, OBJECT_WAIT_QUEUES),
    ];
    let mut i = 0;
    while i < domains.len() {
        assert!(domains[i].0 < domains[i].1 && domains[i].1 <= OBJECT_WAIT_QUEUES);
        let mut j = i + 1;
        while j < domains.len() {
            assert!(domains[i].1 <= domains[j].0 || domains[j].1 <= domains[i].0);
            j += 1;
        }
        i += 1;
    }
};

const fn cause_queue_index(index: usize, cause: spaces::notification::SpaceWaitCause) -> usize {
    if cause as usize == 0 {
        ADDRESS_SPACE_WAIT_BASE + 1 + index
    } else {
        ORIGINAL_OBJECT_WAIT_QUEUES + (cause as usize - 1) * spaces::ADDRESS_SPACES + index
    }
}
pub const OBJECT_WAIT_PROTOCOL: u64 = 20;
pub const OBJECT_WAIT_LAYOUT_HASH: u64 = {
    let words = [
        OBJECT_WAIT_PROTOCOL,
        PREPARED_EDIT_OPERATION_TAG,
        ANONYMOUS_EDIT_OPERATION_TAG,
        SERVICE_PARK as u64,
        SERVICE_EXPIRED as u64,
        OBJECT_EXPIRED as u64,
        OBJECT_HOST_CONTINUATION as u64,
        OWNER_CONTINUATION as u64,
        OWNER_EXCEPTION_ENTRY as u64,
        ADMISSION_PENDING as u64,
        ADMISSION_CUSTODY as u64,
        ADMISSION_POSTED as u64,
        ADMISSION_RELEASED as u64,
        ADMISSION_LOCK_RELEASE as u64,
        core::mem::offset_of!(crate::ZoneTables, object_admission_handbacks) as u64,
        core::mem::offset_of!(crate::ZoneTables, delegated_host_pending) as u64,
        DELEGATED_FILE_WAIT_QUEUES.div_ceil(64) as u64,
        (core::mem::size_of::<crate::completion_queue::CompletionQueue>() * OBJECT_WAIT_QUEUES)
            as u64,
        core::mem::offset_of!(ObjectRecord, expired) as u64,
        OBJECT_WAIT_QUEUES as u64,
        ORIGINAL_OBJECT_WAIT_QUEUES as u64,
        METADATA_WAIT_INDEX as u64,
        RESERVATION_POOL_WAIT_INDEX as u64,
        IPC_OPERATION_SLOT_WAIT_INDEX as u64,
        DELEGATED_FILE_WAIT_BASE as u64,
        DELEGATED_FILE_WAIT_QUEUES as u64,
        core::mem::offset_of!(crate::ZoneTables, delegated_file_waits) as u64,
        core::mem::offset_of!(crate::ZoneTables, space_cause_waits) as u64,
        core::mem::offset_of!(crate::ZoneTables, native_service_waits) as u64,
        NATIVE_SERVICE_WAIT_BASE as u64,
        MEMBER_RELEASE_WAIT_BASE as u64,
        IPC_LOCK_RELEASE_WAIT_BASE as u64,
        ipc_release::IPC_LOCK_RELEASE_QUEUES as u64,
        core::mem::offset_of!(crate::ZoneTables, ipc_lock_release_waits) as u64,
        core::mem::offset_of!(crate::ZoneTables, member_release_waits) as u64,
        NATIVE_HOST_READY_WAIT_BASE as u64,
        core::mem::offset_of!(crate::ZoneTables, native_host_ready_waits) as u64,
        crate::spaces::SPACE_NOTIFICATION_LAYOUT_HASH,
        core::mem::size_of::<ObjectQueue>() as u64,
        core::mem::offset_of!(ObjectQueue, generation) as u64,
        core::mem::offset_of!(ObjectQueue, epoch) as u64,
        core::mem::offset_of!(ObjectQueue, completion_mode) as u64,
        core::mem::offset_of!(ObjectQueue, publishers) as u64,
        core::mem::size_of::<crate::completion_queue::CompletionQueue>() as u64,
    ];
    let mut hash = 0xcbf29ce484222325u64;
    let mut i = 0;
    while i < words.len() {
        hash = (hash ^ words[i]).wrapping_mul(0x100000001b3);
        i += 1;
    }
    hash
};

/// Direct queue index plus the exact object incarnation. Different readiness
/// classes of one object have different indices, assigned by its authority.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
#[repr(C)]
pub struct ObjectWaitKey {
    index: u32,
    generation: u64,
}

/// Custody of one carrier's physical IPC readiness lock, not a readiness
/// incarnation or a notification publisher. Rebinding cannot invalidate it.
///
/// ```compile_fail,E0451
/// use carrick_sched_core::object_wait::ReadinessLockCustody;
/// let custody = ReadinessLockCustody { zone: todo!(), index: 1 };
/// ```
#[must_use]
pub struct ReadinessLockCustody<'z, C: Copy + Send + Sync + zerocopy::FromZeros> {
    zone: &'z ZoneTables<C>,
    index: u32,
}
impl<C: Copy + Send + Sync + zerocopy::FromZeros> core::fmt::Debug for ReadinessLockCustody<'_, C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReadinessLockCustody")
            .field("index", &self.index)
            .finish_non_exhaustive()
    }
}
impl<C: Copy + Send + Sync + zerocopy::FromZeros> ReadinessLockCustody<'_, C> {
    /// Transfer the exact owned operation to this lock's existing admission
    /// chain. Failure returns the operation without transferring its record.
    /// The execution venue must release its lease after successful enrollment.
    pub fn defer(
        self,
        record: RecordId,
        operation: OperationToken,
        completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
    ) -> Result<(), (ObjectWaitError, OperationToken)> {
        let key = ObjectWaitKey {
            index: self.index,
            generation: self
                .zone
                .object_queue(self.index as usize)
                .generation
                .load(Ordering::Acquire),
        };
        self.zone.defer_object_admission(
            key,
            record,
            operation,
            completion,
            AdmissionKind::LockRelease,
            || {},
            || {},
        )
    }
}

/// A storage owner's release queue, separate from service and IPC readiness.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct MemberReleaseIndex(usize);
impl MemberReleaseIndex {
    pub const fn new(index: usize) -> Option<Self> {
        if index < ZONE_RECORDS {
            Some(Self(index))
        } else {
            None
        }
    }
}

/// Incarnation allocated by the carrier's existing monotone serial issuer.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct MemberReleaseGeneration(core::num::NonZeroU64);
impl MemberReleaseGeneration {
    pub const fn from_issued(serial: core::num::NonZeroU64) -> Self {
        Self(serial)
    }
}

impl ObjectWaitKey {
    pub const fn member_release(
        index: MemberReleaseIndex,
        serial: MemberReleaseGeneration,
    ) -> Self {
        Self {
            index: (MEMBER_RELEASE_WAIT_BASE + index.0) as u32,
            generation: serial.0.get(),
        }
    }

    pub const fn new(index: u32, generation: u64) -> Option<Self> {
        if index == 0 || index as usize >= ORIGINAL_OBJECT_WAIT_QUEUES || generation == 0 {
            None
        } else {
            Some(Self { index, generation })
        }
    }

    /// One native member owns one service queue across execution-slot reuse.
    /// Its record incarnation separates this domain from recycled records.
    pub const fn native_service(record: RecordRef) -> Option<Self> {
        if record.incarnation == 0 {
            return None;
        }
        Some(Self {
            index: (NATIVE_SERVICE_WAIT_BASE + record.id.raw() as usize) as u32,
            generation: record.incarnation,
        })
    }

    /// One native member's wait for a host object's readiness (a host
    /// network socket's): the carrier samples it before its non-blocking
    /// probe and its readiness producer notifies it. Record-scoped like
    /// [`Self::native_service`]; the record incarnation separates reuse.
    pub const fn native_host_ready(record: RecordRef) -> Option<Self> {
        if record.incarnation == 0 {
            return None;
        }
        Some(Self {
            index: (NATIVE_HOST_READY_WAIT_BASE + record.id.raw() as usize) as u32,
            generation: record.incarnation,
        })
    }

    /// Carrier metadata has its own queue, outside IPC's admitted indices.
    pub const fn metadata_request(generation: u64) -> Option<Self> {
        if generation == 0 {
            None
        } else {
            Some(Self {
                index: METADATA_WAIT_INDEX as u32,
                generation,
            })
        }
    }

    pub const fn delegated_file(
        index: DelegatedFileWaitIndex,
        generation: core::num::NonZeroU64,
    ) -> Self {
        Self {
            index: (DELEGATED_FILE_WAIT_BASE + index.index()) as u32,
            generation: generation.get(),
        }
    }
    /// One carrier's IPC operation arena; disjoint from every object lane.
    pub const fn ipc_operation_slots(generation: core::num::NonZeroU64) -> Self {
        Self {
            index: IPC_OPERATION_SLOT_WAIT_INDEX as u32,
            generation: generation.get(),
        }
    }

    /// Carrier reservation-pool progress uses the first rounded spare queue,
    /// disjoint from metadata, IPC objects and exact-MM prepared-overlap queues.
    pub const fn reservation_pool(generation: core::num::NonZeroU64) -> Self {
        Self {
            index: RESERVATION_POOL_WAIT_INDEX as u32,
            generation: generation.get(),
        }
    }

    /// Exact admitted MM incarnation, independent of its mutable policy
    /// generation. No IPC readiness lane can name this index domain.
    pub const fn address_space(index: usize, incarnation: u64) -> Option<Self> {
        if index >= spaces::ADDRESS_SPACES {
            None
        } else {
            Self::new((ADDRESS_SPACE_WAIT_BASE + 1 + index) as u32, incarnation)
        }
    }

    #[cfg(test)]
    pub(crate) const fn address_space_cause(
        index: usize,
        incarnation: u64,
        cause: spaces::notification::SpaceWaitCause,
    ) -> Option<Self> {
        if index >= spaces::ADDRESS_SPACES {
            None
        } else {
            if incarnation == 0 {
                None
            } else {
                Some(Self {
                    index: cause_queue_index(index, cause) as u32,
                    generation: incarnation,
                })
            }
        }
    }

    pub(crate) fn live_space_cause(
        index: usize,
        incarnation: u64,
        cause: spaces::notification::SpaceWaitCause,
    ) -> Self {
        assert!(index < spaces::ADDRESS_SPACES && incarnation != 0);
        Self {
            index: cause_queue_index(index, cause) as u32,
            generation: incarnation,
        }
    }
    fn from_retained_registration(index: u32, generation: u64) -> Option<Self> {
        if index == 0 || index as usize >= OBJECT_WAIT_QUEUES || generation == 0 {
            None
        } else {
            Some(Self { index, generation })
        }
    }
    pub const fn index(self) -> u32 {
        self.index
    }

    pub const fn generation(self) -> u64 {
        self.generation
    }
}

/// Owned locator of a pinned operation in the object authority's shared arena.
/// The authority, not this scheduler, defines its payload (endpoint, buffer,
/// length, progress and operation kind). No host pointer or fd is stored here.
/// Construct only when transferring an admitted operation to the scheduler;
/// consuming it transfers responsibility for completion/cancellation back.
#[derive(::core::fmt::Debug, ::core::cmp::Eq, ::core::cmp::PartialEq)]
#[must_use = "an operation token must be resumed, reparked, or cancelled by its authority"]
#[repr(C)]
pub struct OperationToken {
    index: u64,
    generation: u64,
}

const PREPARED_EDIT_OPERATION_TAG: u64 = 1 << 63;
const ANONYMOUS_EDIT_OPERATION_TAG: u64 = 1 << 62;
const EDIT_OPERATION_TAGS: u64 = PREPARED_EDIT_OPERATION_TAG | ANONYMOUS_EDIT_OPERATION_TAG;
const OPERATION_TAGS: u64 = EDIT_OPERATION_TAGS;

/// The operation authority, independent of the queue it currently waits on.
/// Replay tokens own no adapter pin, even after their queue is unlinked.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum OperationKind {
    Adapter,
    Metadata,
    PreparedEdit,
    AnonymousEdit,
}

impl OperationKind {
    pub const fn replays_syscall(self) -> bool {
        matches!(
            self,
            Self::Metadata | Self::PreparedEdit | Self::AnonymousEdit
        )
    }
}

const fn operation_kind(index: u64) -> OperationKind {
    if index == u64::MAX {
        OperationKind::Metadata
    } else if index & PREPARED_EDIT_OPERATION_TAG != 0 {
        OperationKind::PreparedEdit
    } else if index & ANONYMOUS_EDIT_OPERATION_TAG != 0 {
        OperationKind::AnonymousEdit
    } else {
        OperationKind::Adapter
    }
}

/// Whether `index` is one of an address space's cause queues: the
/// `PreparedOverlap` lane, or the `EXTRA_CAUSE_QUEUES` lanes of every other
/// cause through `Selection` (#3422; `Metadata`, the bank window's release,
/// #3259). An anonymous
/// edit may wait on each of them.
const fn anonymous_edit_key(index: u32) -> bool {
    let index = index as usize;
    (index > ADDRESS_SPACE_WAIT_BASE && index < RESERVATION_POOL_WAIT_INDEX)
        || (index >= ORIGINAL_OBJECT_WAIT_QUEUES && index < DELEGATED_FILE_WAIT_BASE)
}
// The cause lanes end exactly where the delegated file queues begin.
const _: () = assert!(
    cause_queue_index(
        spaces::ADDRESS_SPACES - 1,
        spaces::notification::SpaceWaitCause::Transfer
    ) + 1
        == DELEGATED_FILE_WAIT_BASE
);

/// Authentication of an operation held by a scheduler record; not ownership.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct OperationIdentity {
    index: u64,
    generation: u64,
}

impl OperationIdentity {
    pub const fn kind(self) -> OperationKind {
        operation_kind(self.index)
    }

    /// Whether this identity names the operation installed on `census`.
    pub const fn is_installed_in(self, census: &ObjectWaitCensus) -> bool {
        census.operation == self.index && census.operation_generation == self.generation
    }
}

impl OperationToken {
    pub const fn identity(&self) -> OperationIdentity {
        OperationIdentity {
            index: self.index,
            generation: self.generation,
        }
    }

    /// An adapter's untagged token. Every tagged kind has its own owner.
    pub const fn new(index: u64, generation: u64) -> Option<Self> {
        if index == 0 || index == u64::MAX || index & OPERATION_TAGS != 0 || generation == 0 {
            None
        } else {
            Some(Self { index, generation })
        }
    }

    pub const fn kind(&self) -> OperationKind {
        operation_kind(self.index)
    }

    /// An anonymous syscall replay on one of the six published MM causes.
    pub const fn anonymous_edit(key: ObjectWaitKey) -> Option<Self> {
        if !anonymous_edit_key(key.index) || key.generation == 0 {
            return None;
        }
        Some(Self {
            index: ANONYMOUS_EDIT_OPERATION_TAG | key.index as u64,
            generation: key.generation,
        })
    }

    pub const fn is_anonymous_edit_for(&self, key: ObjectWaitKey) -> bool {
        matches!(self.kind(), OperationKind::AnonymousEdit)
            && self.index & !EDIT_OPERATION_TAGS == key.index as u64
            && self.generation == key.generation
    }

    /// A prepared portal edit replay, distinct from anonymous waits that
    /// share the same address-space notification queue.
    pub const fn prepared_edit(key: ObjectWaitKey) -> Option<Self> {
        let index = PREPARED_EDIT_OPERATION_TAG | key.index as u64;
        if key.generation == 0 {
            None
        } else {
            Some(Self {
                index,
                generation: key.generation,
            })
        }
    }

    pub const fn is_prepared_edit_for(&self, key: ObjectWaitKey) -> bool {
        self.index == PREPARED_EDIT_OPERATION_TAG | key.index as u64
            && self.generation == key.generation
    }

    const fn stored_edit(index: u64, generation: u64) -> Option<Self> {
        let key = index & !EDIT_OPERATION_TAGS;
        if key == 0
            || key > u32::MAX as u64
            || generation == 0
            || index & EDIT_OPERATION_TAGS == EDIT_OPERATION_TAGS
            || (index & ANONYMOUS_EDIT_OPERATION_TAG != 0 && !anonymous_edit_key(key as u32))
        {
            None
        } else {
            Some(Self { index, generation })
        }
    }

    /// An owned metadata request wait; no IPC operation arena owns this token.
    pub const fn metadata_request(generation: u64) -> Option<Self> {
        if generation == 0 {
            None
        } else {
            Some(Self {
                index: u64::MAX,
                generation,
            })
        }
    }

    pub const fn metadata_generation(&self) -> Option<u64> {
        if self.index == u64::MAX {
            Some(self.generation)
        } else {
            None
        }
    }

    pub const fn index(&self) -> u64 {
        self.index
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }
}

/// Readiness version sampled before the object predicate is checked.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct ObjectWaitSnapshot {
    key: ObjectWaitKey,
    epoch: u64,
}

impl ObjectWaitSnapshot {
    pub const fn revision(self) -> u64 {
        self.epoch
    }
    pub(crate) const fn at_revision(key: ObjectWaitKey, epoch: u64) -> Self {
        Self { key, epoch }
    }
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum ObjectWaitError {
    Busy,
    Stale,
    Changed,
    Occupied,
    Exhausted,
}

/// Exact work receipt: each visit is to a member of this object's queue;
/// unrelated records, objects and futex buckets are never visited.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct ObjectWakeReport {
    pub visited: u32,
    pub queued: u32,
    /// A home slot stopped or address-space admission prevented placement.
    /// The registration stays live; its mutation must be settled by the
    /// boundary adapter, never silently treated as a delivered wake.
    pub deferred: u32,
}

/// Host notification receipt. Every claimed waiter is either queued through
/// the host placement boundary or transferred to the caller for handback.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct HostObjectWakeReport {
    pub visited: u32,
    pub queued: u32,
    pub handed: u32,
}

/// Linear effect custody passed from a queue holder after unlocking. The
/// delivery venue owns SGIs and any required host handback.
#[must_use = "queue completion effects must be delivered after unlock"]
pub struct OwnedObjectWakeEffects<
    'a,
    C: Copy + Send + Sync + zerocopy::FromZeros = crate::ThreadCtx,
> {
    zone: &'a ZoneTables<C>,
    key: ObjectWaitKey,
    waker: Waker,
    effects: WakeEffects,
    handed: u32,
}
impl<'a, C: Copy + Send + Sync + zerocopy::FromZeros> OwnedObjectWakeEffects<'a, C> {
    pub(crate) fn missing_venue(self) {
        assert_eq!(
            self.zone
                .object_queue(self.key.index as usize)
                .completion_mode
                .load(Ordering::Acquire),
            0,
            "completion-enabled queue requires an effect delivery venue"
        );
    }

    /// The authenticated zone that owns these effects and detached claims.
    pub fn zone(&self) -> &'a ZoneTables<C> {
        self.zone
    }

    pub fn into_parts(mut self) -> (Waker, WakeEffects) {
        assert_eq!(self.handed, 0, "owned handbacks require delivery");
        (self.waker, core::mem::take(&mut self.effects))
    }
    fn take_ready_handback(&mut self) -> Option<RecordId> {
        while let Some(id) = RecordId::from_raw(self.handed) {
            let rec = self.zone.record(id);
            // Read the successor before transferring custody: the final
            // publisher can deliver and recycle this record immediately.
            self.handed = rec.object.next.load(Ordering::Relaxed);
            if rec.object.prev.load(Ordering::Acquire) & ADMISSION_CUSTODY != 0 {
                let state = rec
                    .object
                    .prev
                    .fetch_or(ADMISSION_RELEASED, Ordering::AcqRel);
                if state & ADMISSION_POSTED == 0 {
                    // Original publisher now owns the detached transfer. It
                    // cannot return the operation before posting its edge.
                    continue;
                }
                rec.object.prev.store(0, Ordering::Relaxed);
            }
            return Some(id);
        }
        None
    }
    /// Host venue consumes exact detached claims after queue unlock.
    pub fn deliver_handbacks(mut self, handed: &mut impl FnMut(RecordRef)) -> (Waker, WakeEffects) {
        let zone = self.zone;
        while let Some(id) = self.take_ready_handback() {
            let transfer = zone.completion_transfer(id);
            if let Some(record) = transfer.publish() {
                handed(record);
            }
        }
        (self.waker, core::mem::take(&mut self.effects))
    }
    /// Guest venue moves detached claims to the existing carrier handback
    /// boundary. The caller must force that boundary after publication.
    pub fn defer_handbacks(mut self) -> (Waker, WakeEffects, bool) {
        let zone = self.zone;
        let mut head = 0;
        let mut tail = 0;
        while let Some(id) = self.take_ready_handback() {
            zone.record(id).object.next.store(0, Ordering::Relaxed);
            if tail == 0 {
                head = id.raw();
            } else {
                zone.record(RecordId(tail))
                    .object
                    .next
                    .store(id.raw(), Ordering::Relaxed);
            }
            tail = id.raw();
        }
        let deferred = head != 0;
        if deferred {
            zone.completion_handbacks
                .push(head, tail, |previous, next| {
                    zone.record(RecordId(previous))
                        .object
                        .next
                        .store(next, Ordering::Release)
                });
        }
        (self.waker, core::mem::take(&mut self.effects), deferred)
    }
}
impl<C: Copy + Send + Sync + zerocopy::FromZeros> Drop for OwnedObjectWakeEffects<'_, C> {
    fn drop(&mut self) {
        assert!(
            self.handed == 0 && self.effects == WakeEffects::default(),
            "owned queue completion effects were not delivered"
        );
    }
}

/// Durable exact-incarnation publication custody. A source is admitted once
/// while its object is published and lends queue-lock-free counted tickets.
/// Its Rust borrow excludes source retirement during derivation; a detached
/// source requires the same exclusion from its owning shared object guard.
#[must_use = "retain publication custody until object retirement"]
pub struct ObjectNotificationSource<
    'a,
    C: Copy + Send + Sync + zerocopy::FromZeros = crate::ThreadCtx,
> {
    ticket: ObjectNotificationTicket<'a, C>,
}
impl<'a, C: Copy + Send + Sync + zerocopy::FromZeros> ObjectNotificationSource<'a, C> {
    pub fn key(&self) -> ObjectWaitKey {
        self.ticket.key
    }
    pub fn borrow(&self) -> BorrowedObjectNotificationSource<'_, 'a, C> {
        BorrowedObjectNotificationSource {
            zone: self.ticket.zone,
            key: self.ticket.key,
            _source: core::marker::PhantomData,
        }
    }
    pub fn reserve(&self) -> ObjectNotificationTicket<'a, C> {
        self.borrow().reserve()
    }
    /// Move this source's one admission into its owner-protected record.
    pub fn detach(self) -> ObjectWaitKey {
        self.ticket.detach()
    }
}

/// Borrowed derivation authority. Dropping a view never releases the durable
/// source's admission. The scope borrow excludes retirement during reserve;
/// each derived ticket thereafter owns its own independently counted custody.
pub struct BorrowedObjectNotificationSource<
    'scope,
    'zone,
    C: Copy + Send + Sync + zerocopy::FromZeros = crate::ThreadCtx,
> {
    zone: &'zone ZoneTables<C>,
    key: ObjectWaitKey,
    _source: core::marker::PhantomData<&'scope ()>,
}
impl<'scope, 'zone, C: Copy + Send + Sync + zerocopy::FromZeros>
    BorrowedObjectNotificationSource<'scope, 'zone, C>
{
    pub(crate) fn observe(&self) -> ObjectWaitSnapshot {
        self.zone.notification_snapshot(self.key)
    }
    pub fn reserve(&self) -> ObjectNotificationTicket<'zone, C> {
        let queue = self.zone.object_queue(self.key.index as usize);
        // The borrowed source retains a publisher, excluding rebind while
        // deriving. No queue lock, retry loop, or owning source reconstruction.
        assert_eq!(
            queue.generation.load(Ordering::Acquire),
            self.key.generation,
            "retained source incarnation"
        );
        let previous = queue.publishers.fetch_add(1, Ordering::AcqRel);
        assert!(
            previous != 0 && previous != u64::MAX,
            "source publisher exhaustion"
        );
        ObjectNotificationTicket {
            zone: self.zone,
            key: self.key,
            retained: true,
        }
    }
}

impl<'scope, 'zone, C: Copy + Send + Sync + zerocopy::FromZeros>
    BorrowedObjectNotificationSource<'scope, 'zone, C>
{
    pub(crate) fn from_live_admission(
        zone: &'zone ZoneTables<C>,
        key: ObjectWaitKey,
        _admission: &'scope crate::spaces::notification::SpaceNotificationLease<'zone, C>,
    ) -> Self {
        Self {
            zone,
            key,
            _source: core::marker::PhantomData,
        }
    }
}

/// An observation authenticated by the object's admission protocol. This
/// explicit boundary is for existing protocols that cannot yet issue a ticket.
#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug)]
pub struct ObjectStateSnapshot(ObjectWaitSnapshot);
impl ObjectStateSnapshot {
    /// # Safety
    /// The caller holds the object's state lock across both this observation
    /// and its blocked-predicate probe, in either order. The lock excludes a
    /// release between them. Retain the observation when unlocking to enroll.
    pub const unsafe fn taken_under_object_lock(snapshot: ObjectWaitSnapshot) -> Self {
        Self(snapshot)
    }
    /// Authenticate an epoch sampled before probing the object predicate.
    /// # Safety
    /// The observation precedes the failed predicate probe. Enrollment must
    /// revalidate this exact epoch; no post-probe epoch may be substituted.
    pub const unsafe fn before_object_probe(snapshot: ObjectWaitSnapshot) -> Self {
        Self(snapshot)
    }
    /// Reconstitute an observation carried by the legacy owner wire protocol.
    /// # Safety
    /// The receipt authenticates this exact key and incarnation, and the owner
    /// held its object-state lock across sampling revision and the failed probe.
    pub const unsafe fn taken_under_owner_state_lock(key: ObjectWaitKey, revision: u64) -> Self {
        Self(ObjectWaitSnapshot::at_revision(key, revision))
    }
    pub const fn observed(self) -> ObjectWaitSnapshot {
        self.0
    }
}

/// Linear notification custody; no source may be consumed before admission.
#[must_use = "notification admission must be published, detached, or cancelled"]
pub struct ObjectNotificationTicket<
    'a,
    C: Copy + Send + Sync + zerocopy::FromZeros = crate::ThreadCtx,
> {
    zone: &'a ZoneTables<C>,
    key: ObjectWaitKey,
    retained: bool,
}
impl<'a, C: Copy + Send + Sync + zerocopy::FromZeros> ObjectNotificationTicket<'a, C> {
    pub(crate) fn record_dropped_ticket(&self) {
        self.zone
            .counters
            .contention_tickets_dropped
            .fetch_add(1, Ordering::Relaxed);
    }
    pub(crate) fn record_cancelled_ticket(&self, reason: crate::refusal::CancelReason) {
        self.zone.counters.contention_tickets_cancelled[reason as usize]
            .fetch_add(1, Ordering::Relaxed);
    }
    pub(crate) fn unchanged(&self, snapshot: ObjectWaitSnapshot) -> bool {
        self.zone.notification_generation(self.key) == self.key.generation()
            && self.zone.notification_snapshot(self.key) == snapshot
    }
    pub(crate) fn space_is_live(
        &self,
        id: crate::spaces::notification::SpaceNotificationIdentity,
    ) -> bool {
        self.zone
            .space_entry(id.mm)
            .and_then(|entry| entry.notifications(id.incarnation).ok())
            .is_some_and(|source| source.is_live())
    }
    pub fn belongs_to(&self, zone: &ZoneTables<C>) -> bool {
        core::ptr::eq(self.zone, zone)
    }
    pub fn into_source(self) -> ObjectNotificationSource<'a, C> {
        ObjectNotificationSource { ticket: self }
    }
    pub fn key(&self) -> ObjectWaitKey {
        self.key
    }
    /// Move custody into an authority's exact-generation durable record.
    pub fn detach(mut self) -> ObjectWaitKey {
        self.retained = false;
        self.key
    }
    /// One enrollment try. Queue contention transfers this exact operation
    /// to an admission handback owned by the queue's real unlock producer.
    /// Success owns the record in Parked or Transferring state; no caller may
    /// reclaim it until normal completion/cancellation returns its token.
    pub fn park_host_rechecked(
        self,
        snapshot: ObjectWaitSnapshot,
        record: RecordId,
        operation: OperationToken,
        completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
        still_blocked: impl FnOnce() -> bool,
    ) -> Result<(), (ObjectWaitError, OperationToken)> {
        if snapshot.key != self.key {
            return Err((ObjectWaitError::Stale, operation));
        }
        match self
            .zone
            .object_wait_with_completion(self.key, &BoundedSpin(0), completion)
        {
            Ok(guard) => guard.park_host_rechecked(snapshot, record, operation, still_blocked),
            Err(ObjectWaitError::Busy) => {
                self.defer_admission_with(record, operation, completion, || {})
            }
            Err(error) => Err((error, operation)),
        }
    }
    fn defer_admission_with(
        self,
        record: RecordId,
        operation: OperationToken,
        completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
        before_link: impl FnOnce(),
    ) -> Result<(), (ObjectWaitError, OperationToken)> {
        self.defer_admission_with_hooks(record, operation, completion, before_link, || {})
    }
    fn defer_admission_with_hooks(
        self,
        record: RecordId,
        operation: OperationToken,
        completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
        before_link: impl FnOnce(),
        after_link: impl FnOnce(),
    ) -> Result<(), (ObjectWaitError, OperationToken)> {
        self.zone.defer_object_admission(
            self.key,
            record,
            operation,
            completion,
            AdmissionKind::Notification,
            before_link,
            after_link,
        )
    }
    /// Never waits or retries. A current holder or this publisher owns delivery.
    pub fn publish(self, waker: Waker, completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>)) {
        let [Some(revision)] = release_notifications([Some(self)], || {}, waker, completion) else {
            unreachable!("one notification ticket");
        };
        revision.publish();
    }
}

/// Release the resource before advancing any producer revision. Retain every
/// receipt before delivery so callbacks cannot invalidate sibling producers.
pub(crate) fn release_notifications<'a, 'c, C, const N: usize>(
    tickets: [Option<ObjectNotificationTicket<'a, C>>; N],
    release: impl FnOnce(),
    waker: Waker,
    completion: &'c dyn Fn(OwnedObjectWakeEffects<'_, C>),
) -> [Option<ObjectNotificationPublication<'a, 'c, C>>; N]
where
    C: Copy + Send + Sync + zerocopy::FromZeros,
{
    release();
    tickets.map(|ticket| {
        ticket.map(|ticket| {
            let queue = ticket.zone.object_queue(ticket.key.index as usize);
            assert_eq!(
                queue.generation.load(Ordering::Acquire),
                ticket.key.generation,
                "admitted notification incarnation"
            );
            let previous = queue.epoch.fetch_add(1, Ordering::SeqCst);
            assert!(previous != u64::MAX, "notification epoch exhaustion");
            ObjectNotificationPublication {
                ticket,
                waker,
                completion,
            }
        })
    })
}
#[must_use = "publish the producer revision after resource release"]
pub(crate) struct ObjectNotificationPublication<
    'a,
    'c,
    C: Copy + Send + Sync + zerocopy::FromZeros = crate::ThreadCtx,
> {
    ticket: ObjectNotificationTicket<'a, C>,
    waker: Waker,
    completion: &'c dyn Fn(OwnedObjectWakeEffects<'_, C>),
}
impl<C: Copy + Send + Sync + zerocopy::FromZeros> ObjectNotificationPublication<'_, '_, C> {
    pub fn publish(mut self) {
        self.publish_inner();
    }
    fn publish_inner(&mut self) {
        if !self.ticket.retained {
            return;
        }
        let waker = self.waker;
        let completion = self.completion;
        let key = self.ticket.key;
        self.ticket.retained = false;
        let queue = self.ticket.zone.object_queue(key.index as usize);
        queue
            .notification_waker
            .store(encode_notification_waker(waker), Ordering::Release);
        let state = queue.lock.fetch_or(NOTIFY_PENDING, Ordering::SeqCst);
        // The pending bit/queue holder now owns notification delivery. Release
        // publisher custody before calling a host callback that may unwind.
        queue.publishers.fetch_sub(1, Ordering::AcqRel);
        let _ = state;
        self.ticket.zone.try_drain_object_pending(key, completion);
    }
}
impl<C: Copy + Send + Sync + zerocopy::FromZeros> Drop
    for ObjectNotificationPublication<'_, '_, C>
{
    fn drop(&mut self) {
        self.publish_inner();
    }
}
impl<C: Copy + Send + Sync + zerocopy::FromZeros> Drop for ObjectNotificationTicket<'_, C> {
    fn drop(&mut self) {
        if self.retained {
            self.zone
                .object_queue(self.key.index as usize)
                .publishers
                .fetch_sub(1, Ordering::AcqRel);
        }
    }
}
// This tag participates in OBJECT_WAIT_PROTOCOL even though the stored
// word has not changed size. A host publisher owns no EL1 execution slot.
const HOST_NOTIFICATION_WAKER: u32 = ZONE_SLOTS as u32;
fn encode_notification_waker(waker: Waker) -> u32 {
    match waker {
        Waker::El1 { slot } => u32::from(slot.raw()),
        Waker::Host => HOST_NOTIFICATION_WAKER,
    }
}
fn decode_notification_waker(word: u32) -> Waker {
    if word == HOST_NOTIFICATION_WAKER {
        return Waker::Host;
    }
    assert!(word < HOST_NOTIFICATION_WAKER, "valid notification waker");
    Waker::El1 {
        slot: SlotId::new(word as u8),
    }
}
const OWNED_LOCK: u32 = 2;
const NOTIFY_PENDING: u32 = 4;
const ADMISSION_PENDING: u32 = 8;
const OBJECT_EXPIRED: u32 = 1;
const OBJECT_HOST_CONTINUATION: u32 = 2;
const OWNER_CONTINUATION: u32 = 4;
const OWNER_EXCEPTION_ENTRY: u32 = 8;
/// The record is linked by [`ObjectWaitGuard::park_retained_rechecked`]: its
/// wake, result and operation were settled before the park, which only
/// defers when it runs. A wake re-queues it without replacing them.
const RETAINED_WAIT: u32 = 16;
/// The record is linked by [`ObjectWaitGuard::park_service_rechecked`]: a
/// native service parks by its link alone (#3368 P1, model
/// `service_park_slot`). The owner's operation slot and wake state
/// (`handback`, `result`, `deadline`, [`OBJECT_EXPIRED`]) stay its owner's
/// for the whole service. Set until the service's resume consumes it
/// ([`ZoneRecord::consume_service_park`]); a wake unlinks but keeps it.
const SERVICE_PARK: u32 = 32;
/// A timed service park ended at its deadline: the service's own expiry,
/// never the owner's [`OBJECT_EXPIRED`].
const SERVICE_EXPIRED: u32 = 64;

/// The entry whose native context the retained owner parked.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum OwnerEntry {
    /// The ISA saved the return PC after its syscall instruction.
    Syscall,
    /// The ISA saved an exception/fault PC. Only the in-zone checkpoint may
    /// resume this owner; it cannot be replayed as a host syscall entry.
    Exception,
}

/// The owner decides whether a readiness notification completes a user call.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum ResumeDisposition {
    UserReturn,
    OwnerContinuation(OwnerEntry),
}
// `prev` is not a queue backlink while an admission handback is Transferring.
// These bits couple its original publication to its after-unlock delivery.
const ADMISSION_CUSTODY: u32 = 1 << 31;
const ADMISSION_POSTED: u32 = 1 << 30;
const ADMISSION_RELEASED: u32 = 1 << 29;
const ADMISSION_LOCK_RELEASE: u32 = 1 << 28;

#[derive(::core::clone::Clone, ::core::marker::Copy)]
enum AdmissionKind {
    Notification,
    LockRelease,
}
/// Where an owned operation may execute after its producer completes.
#[derive(::core::clone::Clone, ::core::marker::Copy)]
enum OperationDestination {
    Guest,
    Host,
    Owner(OwnerEntry),
}

#[repr(C)]
pub(super) struct ObjectQueue {
    lock: AtomicU32,
    head: AtomicU32,
    tail: AtomicU32,
    generation: AtomicU64,
    epoch: AtomicU64,
    /// Appended mode: completion-enabled queues require a delivery hook.
    completion_mode: AtomicU32,
    notification_waker: AtomicU32,
    publishers: AtomicU64,
}

#[repr(C)]
pub(super) struct ObjectRecord {
    queue: AtomicU32,
    prev: AtomicU32,
    next: AtomicU32,
    /// Completion flags: bit 0 means the deadline ended the park; bit 1
    /// retains a host syscall continuation; bit 2 requires the native owner's
    /// continuation checkpoint before returning to userspace. Reset for each
    /// allocation and object park; read after taking the operation token.
    expired: AtomicU32,
    generation: AtomicU64,
    operation: AtomicU64,
    operation_generation: AtomicU64,
}

impl ObjectRecord {
    /// A recycled record may next carry a futex park rather than an object
    /// park. Completion flags describe only the previous incarnation; the
    /// allocator owns this record before publishing its new claim.
    /// True when the previous incarnation still carried `SERVICE_PARK`.
    pub(super) fn reset_completion_flags(&self) -> bool {
        self.expired.swap(0, Ordering::Relaxed) & SERVICE_PARK != 0
    }

    /// Whether the current park is a retained deferral
    /// ([`ObjectWaitGuard::park_retained_rechecked`]): its wake keeps the
    /// record's settled handback and result.
    pub(super) fn retained_wait(&self) -> bool {
        self.expired.load(Ordering::Acquire) & RETAINED_WAIT != 0
    }
}

/// The queue guard also authenticates its zone, index and incarnation. It
/// cannot be used with a different zone's queue by accident.
type ObjectWakeCompletion<'a, C> = &'a dyn Fn(OwnedObjectWakeEffects<'_, C>);

pub struct ObjectWaitGuard<'a, C: Copy + Send + Sync + zerocopy::FromZeros = crate::ThreadCtx> {
    zone: &'a ZoneTables<C>,
    key: ObjectWaitKey,
    completion: ObjectWakeCompletion<'a, C>,
}

// A host predicate may unwind before the record is parked. Keep the newly
// linked operation private until both rechecks pass, and undo it on any exit.
struct EnrollmentRollback<'g, 'z, C: Copy + Send + Sync + zerocopy::FromZeros = crate::ThreadCtx> {
    queue: &'g ObjectWaitGuard<'z, C>,
    record: RecordId,
    armed: bool,
    /// The park installed its operation (a retained park installed none).
    installed_operation: bool,
    /// The park is a service link: roll back its `SERVICE_PARK`.
    service_link: bool,
    /// A service link's owner-continuation bits before it published its
    /// own, restored by its rollback.
    service_continuation: u32,
}
impl<C: Copy + Send + Sync + zerocopy::FromZeros> Drop for EnrollmentRollback<'_, '_, C> {
    fn drop(&mut self) {
        if self.armed {
            self.queue.unlink(self.record);
            let rec = self.queue.zone.record(self.record);
            if self.installed_operation {
                rec.object.operation.store(0, Ordering::Release);
            } else if self.service_link {
                let before = self.service_continuation;
                rec.object
                    .expired
                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
                        Some((old & !(OWNER_CONTINUATION | OWNER_EXCEPTION_ENTRY)) | before)
                    })
                    .ok();
                if rec.end_link_flag(SERVICE_PARK) {
                    self.queue
                        .zone
                        .count_service_park_clear(crate::ServiceParkClear::EnrollmentRollback);
                }
            } else {
                rec.end_retained_wait();
            }
        }
    }
}

impl<C: Copy + Send + Sync + zerocopy::FromZeros> Drop for ObjectWaitGuard<'_, C> {
    fn drop(&mut self) {
        self.release_with(|| {});
    }
}
impl<C: Copy + Send + Sync + zerocopy::FromZeros> ObjectWaitGuard<'_, C> {
    /// Observe the exact native member while its service queue serializes
    /// intake against cancellation and consumption. This observation grants
    /// no MM ownership; the member's service cell authenticates the request.
    pub fn native_service_member(&self, record: RecordRef) -> Option<crate::ThreadIdentity> {
        if ObjectWaitKey::native_service(record) != Some(self.key) {
            return None;
        }
        let member = self.zone.live(record).or_else(|| {
            let home = self.zone.record(record.id);
            // An admitted root can still run on its host executor with a Free
            // native home. Only its exact published owner continuation admits
            // intake before park; the service cell still authenticates the MM.
            (home.incarnation() == record.incarnation
                && home.is_native_owned()
                && matches!(
                    home.resume_disposition(),
                    ResumeDisposition::OwnerContinuation(_)
                ))
            .then_some(home)
        })?;
        // The retained service may expose its notice before park enrollment
        // installs the operation token. Its cell authenticates the request;
        // this observation never grants MM or execution ownership.
        (member.is_native_owned()
            || matches!(
                member.resume_disposition(),
                ResumeDisposition::OwnerContinuation(_)
            ))
        .then(|| member.identity())
    }

    fn release_with(&self, mut before_unlock: impl FnMut()) {
        let queue = self.queue();
        let completion = self.completion;
        let mut effects = WakeEffects::default();
        let mut handed = 0;
        let mut notified = false;
        let mut waker = Waker::Host;
        let mut transitions = 0;
        loop {
            let state = queue.lock.fetch_and(!ADMISSION_PENDING, Ordering::SeqCst);
            if state & NOTIFY_PENDING != 0 && !notified {
                notified = true;
                waker = decode_notification_waker(queue.notification_waker.load(Ordering::Acquire));
                self.drain_completion(waker, &mut effects, &mut handed);
            }
            if state & ADMISSION_PENDING != 0 {
                self.drain_admission(&mut handed);
            }
            before_unlock();
            let expected = OWNED_LOCK | if notified { NOTIFY_PENDING } else { 0 };
            if queue
                .lock
                .compare_exchange(expected, 0, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                break;
            }
            // Each record can contribute one inherited post whose earlier
            // consumer already unlocked, then one fresh admission. The fresh
            // transfer cannot return until this holder unlocks. Publication
            // custody forbids accumulating old posts across record reuse.
            // NOTIFY_PENDING contributes at most one sticky transition.
            transitions += 1;
            assert!(
                transitions <= 2 * ZONE_RECORDS + 1,
                "object release work exceeds retained record population"
            );
        }
        if notified || handed != 0 || effects != WakeEffects::default() {
            completion(OwnedObjectWakeEffects {
                zone: self.zone,
                key: self.key,
                waker,
                effects,
                handed,
            });
        }
    }
    fn drain_admission(&self, handed: &mut u32) {
        while let Some(raw) = unsafe {
            self.zone.object_admission_handbacks[self.key.index as usize].pop(
                |raw| {
                    self.zone
                        .record(RecordId(raw))
                        .object
                        .next
                        .load(Ordering::Acquire)
                },
                |raw, next| {
                    self.zone
                        .record(RecordId(raw))
                        .object
                        .next
                        .store(next, Ordering::Release)
                },
            )
        } {
            let rec = self.zone.record(RecordId(raw));
            assert!(matches!(rec.claim(), Claim::Transferring { .. }));
            if rec.object.prev.load(Ordering::Acquire) & ADMISSION_LOCK_RELEASE == 0 {
                assert_eq!(
                    rec.object.generation.load(Ordering::Acquire),
                    self.key.generation
                );
                // SAFETY: notification admission owns a detached exact-source pin.
                drop(unsafe { self.zone.retained_object_notification(self.key) });
            }
            rec.object.next.store(*handed, Ordering::Relaxed);
            *handed = raw;
        }
    }
}

impl<'a, C: Copy + Send + Sync + zerocopy::FromZeros> ObjectWaitGuard<'a, C> {
    fn drain_completion(&self, waker: Waker, effects: &mut WakeEffects, handed: &mut u32) {
        let passes = OwedPasses::new();
        let mut cursor = self.queue().head.load(Ordering::Relaxed);
        while let Some(record) = RecordId::from_raw(cursor) {
            let rec = self.zone.record(record);
            cursor = rec.object.next.load(Ordering::Relaxed);
            let from @ Claim::Parked { .. } = rec.claim() else {
                continue;
            };
            let placed = !rec.object_host_continuation()
                && match waker {
                    Waker::El1 { slot } => self.zone.claim_for_el1_with_wait(
                        (record, from, 0),
                        slot,
                        effects,
                        || self.unlink(record),
                        true,
                    ),
                    Waker::Host => {
                        match self.zone.place_in_guest(
                            record,
                            from,
                            None,
                            &BoundedSpin(0),
                            |rec| {
                                self.unlink(record);
                                self.zone.mark_woken(rec, 0);
                            },
                            &passes,
                        ) {
                            Placement::Placed(placement) => {
                                if placement.resched {
                                    effects.push_sgi(placement.slot);
                                }
                                effects.host_placed = true;
                                true
                            }
                            Placement::Lost => true,
                            Placement::NoSlot => false,
                        }
                    }
                };
            if placed {
                continue;
            }
            if let Some(transfer) = self
                .zone
                .begin_host_transfer(self.zone.record_ref(record), from)
            {
                if waker == Waker::Host {
                    self.zone
                        .counters
                        .host_wakes
                        .fetch_add(1, Ordering::Relaxed);
                }
                self.unlink(record);
                self.zone.mark_woken(rec, 0);
                rec.object.next.store(*handed, Ordering::Relaxed);
                *handed = record.raw();
                // The intrusive receipt exclusively owns this transfer.
                let _ = transfer;
            }
        }
        passes.fold_into(effects);
    }
    fn queue(&self) -> &ObjectQueue {
        self.zone.object_queue(self.key.index as usize)
    }

    pub fn snapshot(&self) -> ObjectWaitSnapshot {
        ObjectWaitSnapshot {
            key: self.key,
            epoch: self.queue().epoch.load(Ordering::Relaxed),
        }
    }

    /// Host-side readiness publication, under object state and this queue.
    /// Uses the same host placement transaction as host futex wakes, without
    /// pretending the caller is a running guest slot. A waiter resumes its
    /// saved operation; readiness never completes a syscall with zero bytes.
    ///
    /// Callbacks only collect ownership/effects into preallocated storage.
    /// Release this guard and object state before handback or reschedule
    /// delivery. If no guest slot admits a waiter, `handed` owns its exact
    /// detached record and pending operation, which must be resumed or settled.
    pub fn notify_object_host(
        &self,
        handed: &mut impl FnMut(RecordRef),
        placed: &mut impl FnMut(HostPlacement),
        passes: &OwedPasses,
    ) -> Result<HostObjectWakeReport, ObjectWaitError> {
        self.queue()
            .epoch
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |epoch| {
                epoch.checked_add(1)
            })
            .map_err(|_| ObjectWaitError::Exhausted)?;
        let mut report = HostObjectWakeReport::default();
        let mut cursor = self.queue().head.load(Ordering::Relaxed);
        while let Some(record) = RecordId::from_raw(cursor) {
            let rec = self.zone.record(record);
            cursor = rec.object.next.load(Ordering::Relaxed);
            report.visited += 1;
            let from @ Claim::Parked { .. } = rec.claim() else {
                continue;
            };
            match self.zone.place_in_guest(
                record,
                from,
                None,
                &SpinForever,
                |rec| {
                    self.unlink(record);
                    self.zone.mark_woken(rec, 0);
                },
                passes,
            ) {
                Placement::Placed(placement) => {
                    report.queued += 1;
                    placed(placement);
                }
                Placement::NoSlot => {
                    if let Some(transfer) = self
                        .zone
                        .begin_host_transfer(self.zone.record_ref(record), from)
                    {
                        self.unlink(record);
                        self.zone.mark_woken(rec, 0);
                        self.zone
                            .counters
                            .host_wakes
                            .fetch_add(1, Ordering::Relaxed);
                        if let Some(ready) = transfer.publish() {
                            report.handed += 1;
                            handed(ready);
                        }
                    }
                }
                Placement::Lost => {}
            }
        }
        Ok(report)
    }

    /// Enroll and publish one owned record atomically with respect to object
    /// notifications. On refusal ownership of `operation` stays with caller.
    /// Caller owns the record/context and has released every object lock.
    pub fn park(
        &self,
        snapshot: ObjectWaitSnapshot,
        record: RecordId,
        operation: OperationToken,
    ) -> Result<(), (ObjectWaitError, OperationToken)> {
        self.park_until(snapshot, record, operation, 0)
    }

    /// [`Self::park`] bounded by `deadline` (a `CNTVCT` value; 0: untimed).
    /// A timed park is ended by whichever comes first: a notification, or
    /// the timer of the record's home slot ([`ZoneTables::arm_timer`], armed
    /// by the parker after this returns), which queues the record with its
    /// operation and [`ZoneRecord::object_wait_expired`] set. Both claim the
    /// record under this queue's lock, so exactly one wins.
    pub fn park_until(
        &self,
        snapshot: ObjectWaitSnapshot,
        record: RecordId,
        operation: OperationToken,
        deadline: u64,
    ) -> Result<(), (ObjectWaitError, OperationToken)> {
        self.park_until_rechecked(
            snapshot,
            record,
            operation,
            deadline,
            OperationDestination::Guest,
            || true,
        )
    }

    /// Preserve native exception/syscall custody together with the operation
    /// token. Cancellation must return this owner to its ring checkpoint.
    pub fn park_owner_until(
        &self,
        snapshot: ObjectWaitSnapshot,
        record: RecordId,
        operation: OperationToken,
        deadline: u64,
        entry: OwnerEntry,
    ) -> Result<(), (ObjectWaitError, OperationToken)> {
        self.park_until_rechecked(
            snapshot,
            record,
            operation,
            deadline,
            OperationDestination::Owner(entry),
            || true,
        )
    }

    /// Preserve native exception/syscall custody together with the operation
    /// token, rechecking `still_blocked` after linking and before parking.
    /// A false recheck or advanced revision rolls enrollment back and returns
    /// the operation to its current execution owner.
    pub fn park_owner_rechecked(
        &self,
        snapshot: ObjectWaitSnapshot,
        record: RecordId,
        operation: OperationToken,
        deadline: u64,
        entry: OwnerEntry,
        still_blocked: impl FnOnce() -> bool,
    ) -> Result<(), (ObjectWaitError, OperationToken)> {
        self.park_until_rechecked(
            snapshot,
            record,
            operation,
            deadline,
            OperationDestination::Owner(entry),
            still_blocked,
        )
    }

    /// Recheck a nonblocking resource predicate after linking, before parking.
    /// The producer's revision is also checked after this predicate. A false
    /// result returns the same operation to its current execution owner.
    pub fn park_rechecked(
        &self,
        snapshot: ObjectWaitSnapshot,
        record: RecordId,
        operation: OperationToken,
        still_blocked: impl FnOnce() -> bool,
    ) -> Result<(), (ObjectWaitError, OperationToken)> {
        self.park_until_rechecked(
            snapshot,
            record,
            operation,
            0,
            OperationDestination::Guest,
            still_blocked,
        )
    }
    /// Keep the operation host-owned after wake, even with an eligible guest
    /// executor. The same completion transfer/handback owns exactly-once delivery.
    pub fn park_host_rechecked(
        &self,
        snapshot: ObjectWaitSnapshot,
        record: RecordId,
        operation: OperationToken,
        still_blocked: impl FnOnce() -> bool,
    ) -> Result<(), (ObjectWaitError, OperationToken)> {
        if self.queue().completion_mode.load(Ordering::Acquire) == 0 {
            return Err((ObjectWaitError::Occupied, operation));
        }
        self.park_until_rechecked(
            snapshot,
            record,
            operation,
            0,
            OperationDestination::Host,
            still_blocked,
        )
    }
    /// Defer a switched-in record that may not run yet (its address space
    /// refused the install) until this queue's release, without touching
    /// what it resumes with. Unlike every other park, the record's wait is
    /// already over: its operation token, completion flags, deadline,
    /// handback and result stay exactly as its switch-in found them (the
    /// wake `switched` consumed goes back on the record, #3519), and a
    /// wake only queues it again (`ZoneTables::mark_woken`), so its next
    /// switch-in sees the same resume. A host claim treats it as the woken
    /// thread it is (`settle_claimed_handback`), never as an interrupted wait.
    ///
    /// The record must be `OnCpu` on its slot with no wait registration. A
    /// false recheck, a moved epoch or a host request that won `OnCpu`
    /// returns it unchanged to its running owner.
    pub fn park_retained_rechecked(
        &self,
        snapshot: ObjectWaitSnapshot,
        mut switched: crate::SwitchedIn,
        still_blocked: impl FnOnce() -> bool,
    ) -> Result<(), (ObjectWaitError, crate::SwitchedIn)> {
        let record = switched.record();
        if snapshot.key != self.key {
            return Err((ObjectWaitError::Stale, switched));
        }
        if snapshot.epoch != self.queue().epoch.load(Ordering::Relaxed) {
            return Err((ObjectWaitError::Changed, switched));
        }
        let rec = self.zone.record(record);
        let observed = rec.claim();
        let crate::Claim::OnCpu { slot, .. } = observed else {
            return Err((ObjectWaitError::Occupied, switched));
        };
        let current = switched.current_word();
        if !switched.belongs_to(self.zone, slot)
            || rec.object.queue.load(Ordering::Relaxed) != 0
            || rec.entry_count() != 0
            || self.zone.slot(slot).current.load(Ordering::Acquire) != current
        {
            return Err((ObjectWaitError::Occupied, switched));
        }
        rec.object
            .generation
            .store(self.key.generation, Ordering::Relaxed);
        rec.object
            .expired
            .fetch_or(RETAINED_WAIT, Ordering::Relaxed);
        let tail = self.queue().tail.load(Ordering::Relaxed);
        rec.object.prev.store(tail, Ordering::Relaxed);
        rec.object.next.store(NIL, Ordering::Relaxed);
        rec.object.queue.store(self.key.index, Ordering::Release);
        if let Some(tail) = RecordId::from_raw(tail) {
            self.zone
                .record(tail)
                .object
                .next
                .store(record.raw(), Ordering::Relaxed);
        } else {
            self.queue().head.store(record.raw(), Ordering::Relaxed);
        }
        self.queue().tail.store(record.raw(), Ordering::Relaxed);
        let mut rollback = EnrollmentRollback {
            queue: self,
            record,
            armed: true,
            installed_operation: false,
            service_link: false,
            service_continuation: 0,
        };
        if !still_blocked() || snapshot.epoch != self.queue().epoch.load(Ordering::SeqCst) {
            return Err((ObjectWaitError::Changed, switched));
        }
        if !self.zone.publish_retained_park(
            record,
            self.zone.next_seq(record),
            observed,
            &switched.consumed,
        ) {
            return Err((ObjectWaitError::Occupied, switched));
        }
        rollback.armed = false;
        switched.consumed.settle();
        self.zone.clear_retained_switch_in(slot, current);
        Ok(())
    }

    /// Park a running record that already owns an operation on this queue's
    /// release, by its link alone (#3694).
    ///
    /// A record owns one operation slot. While a signal handler borrows a
    /// thread whose wait a caught signal interrupted, that wait's operation
    /// stays on the record for the call's rerun. A user fault in the handler
    /// that has to wait for its MM's owner cannot install a second one, and
    /// taking the first off the record would hide it from cancellation. So
    /// the fault borrows only the link, as a gate-deferred switch-in does
    /// ([`Self::park_retained_rechecked`]): the operation, its completion
    /// flags and deadline stay as they are, a wake only queues the record
    /// again, and its next switch-in resumes the saved context exactly as a
    /// preempted thread's does.
    ///
    /// `running` is the scheduler's proof that the record is its slot's
    /// committed current thread ([`crate::ZoneTables::running_record`]); a
    /// switch-in that still owes its consumed wake has none, and parks
    /// through [`Self::park_retained_rechecked`] with its `SwitchedIn`
    /// instead. The proof is checked again under this queue's guard: it must
    /// be this zone's, name the record's live incarnation and the exact
    /// `OnCpu` claim it was issued for, and the slot word must be the plain
    /// record. The record must own an operation and have no wait
    /// registration, no service park (a service's link is its own) and no
    /// retained wait already. Success consumes the proof and frees the slot.
    /// A refusal, a false recheck, a moved epoch or a host request that won
    /// `OnCpu` returns the proof with the record exactly as it was.
    ///
    /// The proof cannot be forged, and a raw record id is not accepted:
    /// ```compile_fail,E0308
    /// use carrick_sched_core::object_wait::{ObjectWaitGuard, ObjectWaitSnapshot};
    /// use carrick_sched_core::RecordId;
    /// fn bypass(guard: &ObjectWaitGuard<'_>, snapshot: ObjectWaitSnapshot, record: RecordId) {
    ///     let _ = guard.park_running_retained_rechecked(snapshot, record, || true);
    /// }
    /// ```
    /// ```compile_fail,E0451
    /// use carrick_sched_core::{RecordRef, RunningRecord, SlotId, ThreadCtx, ZoneTables};
    /// fn forge(zone: &ZoneTables, record: RecordRef, slot: SlotId) -> RunningRecord<'_, ThreadCtx> {
    ///     RunningRecord { zone, record, slot, seq: 1 }
    /// }
    /// ```
    pub fn park_running_retained_rechecked<'r>(
        &self,
        snapshot: ObjectWaitSnapshot,
        running: crate::RunningRecord<'r, C>,
        still_blocked: impl FnOnce() -> bool,
    ) -> Result<(), (ObjectWaitError, crate::RunningRecord<'r, C>)> {
        if !core::ptr::eq(running.zone, self.zone) || snapshot.key != self.key {
            return Err((ObjectWaitError::Stale, running));
        }
        if snapshot.epoch != self.queue().epoch.load(Ordering::Relaxed) {
            return Err((ObjectWaitError::Changed, running));
        }
        let record = running.record.id;
        let slot = running.slot;
        let rec = self.zone.record(record);
        let observed = rec.claim();
        if self.zone.record_ref(record) != running.record {
            return Err((ObjectWaitError::Stale, running));
        }
        // A host request (`OnCpuRequested`) closes the park, as it closes
        // every other one; a claim of another park number is not the one
        // the proof was issued for.
        if observed
            != (crate::Claim::OnCpu {
                slot,
                seq: running.seq,
            })
        {
            return Err((ObjectWaitError::Occupied, running));
        }
        if !rec.has_object_operation()
            || rec.object.expired.load(Ordering::Relaxed) & (SERVICE_PARK | RETAINED_WAIT) != 0
            || rec.object.queue.load(Ordering::Relaxed) != 0
            || rec.entry_count() != 0
            || self.zone.slot(slot).current.load(Ordering::Acquire) != record.raw()
        {
            return Err((ObjectWaitError::Occupied, running));
        }
        // The link's generation word is this queue's while the link is
        // borrowed; a closed park puts the owner's back.
        let owner_generation = rec
            .object
            .generation
            .swap(self.key.generation, Ordering::Relaxed);
        rec.object
            .expired
            .fetch_or(RETAINED_WAIT, Ordering::Relaxed);
        let tail = self.queue().tail.load(Ordering::Relaxed);
        rec.object.prev.store(tail, Ordering::Relaxed);
        rec.object.next.store(NIL, Ordering::Relaxed);
        rec.object.queue.store(self.key.index, Ordering::Release);
        if let Some(tail) = RecordId::from_raw(tail) {
            self.zone
                .record(tail)
                .object
                .next
                .store(record.raw(), Ordering::Relaxed);
        } else {
            self.queue().head.store(record.raw(), Ordering::Relaxed);
        }
        self.queue().tail.store(record.raw(), Ordering::Relaxed);
        let mut rollback = EnrollmentRollback {
            queue: self,
            record,
            armed: true,
            installed_operation: false,
            service_link: false,
            service_continuation: 0,
        };
        let closed =
            if !still_blocked() || snapshot.epoch != self.queue().epoch.load(Ordering::SeqCst) {
                Some(ObjectWaitError::Changed)
            } else if !self.zone.publish_running_retained_park(
                record,
                self.zone.next_seq(record),
                observed,
            ) {
                Some(ObjectWaitError::Occupied)
            } else {
                None
            };
        if let Some(error) = closed {
            drop(rollback);
            rec.object
                .generation
                .store(owner_generation, Ordering::Relaxed);
            return Err((error, running));
        }
        rollback.armed = false;
        // The proof is spent: the record is parked and its slot is free
        // before any waker can see the link.
        self.zone.clear_retained_switch_in(slot, record.raw());
        Ok(())
    }

    /// Park a native service by its link alone (#3368 P1; the model
    /// `service_park_slot`'s `Take`). The record joins this queue and sets
    /// `SERVICE_PARK`; its operation slot, `handback`, `result`, `deadline`
    /// and owner completion bits are never read or written, so whatever its
    /// owner holds (an IPC adapter's operation, a woken edit's replay
    /// receipt, a metadata receipt, or nothing) is its owner's again when
    /// the service resumes. The park stores this queue's generation in
    /// `object.generation`; the flag's clear restores the owner's
    /// (`ZoneRecord::end_link_flag`). `deadline` (0: untimed) arms this
    /// park's own timer ticket.
    ///
    /// The queue is the service's wait: its member's native-service queue,
    /// an owner wait's queue, or a notice holder's queue. Its wakers end the
    /// park by this link ([`Self::wake_service_link`], or a readiness
    /// notification), never by an operation identity.
    ///
    /// The record must be `Free` or `OnCpu` on its slot, unlinked, with no
    /// `SERVICE_PARK` already set (one link). A false recheck, a moved epoch
    /// or a host request that won `OnCpu` leaves it exactly as it was.
    pub fn park_service_rechecked(
        &self,
        snapshot: ObjectWaitSnapshot,
        record: RecordId,
        sequence: core::num::NonZeroU64,
        deadline: u64,
        entry: OwnerEntry,
        still_blocked: impl FnOnce() -> bool,
    ) -> Result<ServiceLink, ObjectWaitError> {
        if deadline != 0 && self.queue().completion_mode.load(Ordering::Acquire) != 0 {
            return Err(ObjectWaitError::Occupied);
        }
        if snapshot.key != self.key {
            return Err(ObjectWaitError::Stale);
        }
        if snapshot.epoch != self.queue().epoch.load(Ordering::Relaxed) {
            return Err(ObjectWaitError::Changed);
        }
        let rec = self.zone.record(record);
        let observed = rec.claim();
        if rec.object.queue.load(Ordering::Relaxed) != 0
            || rec.entry_count() != 0
            || rec.object.expired.load(Ordering::Relaxed) & (SERVICE_PARK | RETAINED_WAIT) != 0
            || !matches!(observed, Claim::Free | Claim::OnCpu { .. })
        {
            return Err(ObjectWaitError::Occupied);
        }
        rec.object
            .generation
            .store(self.key.generation, Ordering::Relaxed);
        // The service's own owner continuation: the running lane's bits,
        // never the owner's completion flags (`OBJECT_EXPIRED` and the
        // owner's host continuation stay as they are).
        let continuation = OWNER_CONTINUATION
            | match entry {
                OwnerEntry::Syscall => 0,
                OwnerEntry::Exception => OWNER_EXCEPTION_ENTRY,
            };
        let before = rec
            .object
            .expired
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
                Some((old & !OWNER_EXCEPTION_ENTRY) | SERVICE_PARK | continuation)
            })
            .unwrap_or_else(|old| old)
            & (OWNER_CONTINUATION | OWNER_EXCEPTION_ENTRY);
        let tail = self.queue().tail.load(Ordering::Relaxed);
        rec.object.prev.store(tail, Ordering::Relaxed);
        rec.object.next.store(NIL, Ordering::Relaxed);
        rec.object.queue.store(self.key.index, Ordering::Release);
        if let Some(tail) = RecordId::from_raw(tail) {
            self.zone
                .record(tail)
                .object
                .next
                .store(record.raw(), Ordering::Relaxed);
        } else {
            self.queue().head.store(record.raw(), Ordering::Relaxed);
        }
        self.queue().tail.store(record.raw(), Ordering::Relaxed);
        let mut rollback = EnrollmentRollback {
            queue: self,
            record,
            armed: true,
            installed_operation: false,
            service_link: true,
            service_continuation: before,
        };
        if !still_blocked() || snapshot.epoch != self.queue().epoch.load(Ordering::SeqCst) {
            return Err(ObjectWaitError::Changed);
        }
        if !self.zone.publish_service_park(
            record,
            self.zone.next_seq(record),
            observed,
            (deadline != 0).then_some(deadline),
        ) {
            return Err(ObjectWaitError::Occupied);
        }
        rollback.armed = false;
        Ok(ServiceLink {
            record: self.zone.record_ref(record),
            sequence,
            queue: self.key,
        })
    }
    #[allow(clippy::too_many_arguments)] // One enrollment transaction for both execution destinations.
    fn park_until_rechecked(
        &self,
        snapshot: ObjectWaitSnapshot,
        record: RecordId,
        operation: OperationToken,
        deadline: u64,
        destination: OperationDestination,
        still_blocked: impl FnOnce() -> bool,
    ) -> Result<(), (ObjectWaitError, OperationToken)> {
        if deadline != 0 && self.queue().completion_mode.load(Ordering::Acquire) != 0 {
            return Err((ObjectWaitError::Occupied, operation));
        }
        if snapshot.key != self.key {
            return Err((ObjectWaitError::Stale, operation));
        }
        if snapshot.epoch != self.queue().epoch.load(Ordering::Relaxed) {
            return Err((ObjectWaitError::Changed, operation));
        }
        let rec = self.zone.record(record);
        let observed = rec.claim();
        if rec.holds_custody()
            || rec.object.queue.load(Ordering::Relaxed) != 0
            || rec.entry_count() != 0
            || !matches!(observed, Claim::Free | Claim::OnCpu { .. })
        {
            return Err((ObjectWaitError::Occupied, operation));
        }
        rec.object
            .operation_generation
            .store(operation.generation, Ordering::Relaxed);
        rec.object
            .operation
            .store(operation.index, Ordering::Release);
        rec.object
            .generation
            .store(self.key.generation, Ordering::Relaxed);
        let tail = self.queue().tail.load(Ordering::Relaxed);
        rec.object.prev.store(tail, Ordering::Relaxed);
        rec.object.next.store(NIL, Ordering::Relaxed);
        rec.object.queue.store(self.key.index, Ordering::Release);
        if let Some(tail) = RecordId::from_raw(tail) {
            self.zone
                .record(tail)
                .object
                .next
                .store(record.raw(), Ordering::Relaxed);
        } else {
            self.queue().head.store(record.raw(), Ordering::Relaxed);
        }
        self.queue().tail.store(record.raw(), Ordering::Relaxed);
        let mut rollback = EnrollmentRollback {
            queue: self,
            record,
            armed: true,
            installed_operation: true,
            service_link: false,
            service_continuation: 0,
        };
        if !still_blocked() || snapshot.epoch != self.queue().epoch.load(Ordering::SeqCst) {
            return Err((ObjectWaitError::Changed, operation));
        }
        let previous_expired = rec.object.expired.load(Ordering::Relaxed);
        let previous_deadline = rec.deadline().unwrap_or(0);
        rec.object.expired.store(
            match destination {
                OperationDestination::Guest => 0,
                OperationDestination::Host => OBJECT_HOST_CONTINUATION,
                OperationDestination::Owner(OwnerEntry::Syscall) => OWNER_CONTINUATION,
                OperationDestination::Owner(OwnerEntry::Exception) => {
                    OWNER_CONTINUATION | OWNER_EXCEPTION_ENTRY
                }
            },
            Ordering::Relaxed,
        );
        self.zone.set_deadline(record, deadline);
        // A host request that won OnCpu after the admission check above
        // closes this park: withdraw it and leave the running owner, with
        // its operation, to honour that request at its exit.
        if !self
            .zone
            .publish_object_park(record, self.zone.next_seq(record), observed)
        {
            rec.object
                .expired
                .store(previous_expired, Ordering::Relaxed);
            self.zone.set_deadline(record, previous_deadline);
            return Err((ObjectWaitError::Occupied, operation));
        }
        rollback.armed = false;
        Ok(())
    }

    fn unlink(&self, record: RecordId) {
        self.zone.timers.cancel_record(record);
        let rec = self.zone.record(record);
        let prev = rec.object.prev.load(Ordering::Relaxed);
        let next = rec.object.next.load(Ordering::Relaxed);
        if let Some(prev) = RecordId::from_raw(prev) {
            self.zone
                .record(prev)
                .object
                .next
                .store(next, Ordering::Relaxed);
        } else {
            self.queue().head.store(next, Ordering::Relaxed);
        }
        if let Some(next) = RecordId::from_raw(next) {
            self.zone
                .record(next)
                .object
                .prev
                .store(prev, Ordering::Relaxed);
        } else {
            self.queue().tail.store(prev, Ordering::Relaxed);
        }
        rec.object.queue.store(0, Ordering::Release);
    }

    /// End exactly one owned park under its queue authority. Readiness keeps
    /// the existing guest placement; interruption retains an owned handback
    /// for publication after unlock through the carrier completion boundary.
    ///
    /// A readiness claim takes the target slot's queue lock, and releasing it
    /// can owe idle scans a pass (#3083) even when the claim is lost and this
    /// returns `None`: those go into `passes`, which the caller delivers on
    /// every outcome.
    pub fn wake_owner_operation(
        &self,
        record: RecordRef,
        operation: OperationIdentity,
        waker: SlotId,
        kind: Handback,
        passes: &OwedPasses,
    ) -> Option<OwnedObjectWakeEffects<'a, C>> {
        let rec = self.zone.live(record)?;
        // A service park owns the record's link (the model's link owner), so
        // an owner-operation wake never matches it, even on the service's
        // own queue with the owner's operation installed. A retained wait
        // borrows the link the same way (#3694): the operation's own wait
        // already ended, and only the link's release ends this park.
        if rec.object.queue.load(Ordering::Acquire) != self.key.index
            || rec.object.generation.load(Ordering::Relaxed) != self.key.generation
            || rec.service_parked()
            || rec.object.retained_wait()
            || rec.installed_identity() != Some(operation)
        {
            return None;
        }
        let from @ Claim::Parked { .. } = rec.claim() else {
            return None;
        };
        let mut effects = WakeEffects::default();
        let handed = match kind {
            Handback::Resumed => {
                if !self.zone.claim_for_el1_owing(
                    (record.id, from, 0),
                    waker,
                    &mut effects,
                    || self.unlink(record.id),
                    false,
                    passes,
                ) {
                    return None;
                }
                0
            }
            Handback::Signal | Handback::Timeout => {
                // Initialization has no resource dependency and cannot wait on
                // this queue. Retain the interruption through its short race.
                while !self.zone.completion_handbacks.initialize() {
                    core::hint::spin_loop();
                }
                let transfer = self.zone.begin_host_transfer(record, from)?;
                self.unlink(record.id);
                let _ = rec.store_owner_wake(kind, None);
                self.zone.counters.host_claims[kind as usize].fetch_add(1, Ordering::Relaxed);
                rec.object.next.store(0, Ordering::Relaxed);
                // The returned completion receipt owns this detached transfer.
                let _ = transfer;
                record.id.raw()
            }
            _ => return None,
        };
        Some(OwnedObjectWakeEffects {
            zone: self.zone,
            key: self.key,
            waker: Waker::El1 { slot: waker },
            effects,
            handed,
        })
    }

    /// End exactly one service park on this queue by its link (the model's
    /// `Complete`, `Cancel` and `Interrupt`): the record must still be
    /// linked here, at this queue's generation, under `SERVICE_PARK`. The
    /// owner's slot and wake state are never read or written; the service's
    /// own cell carries why it woke. A park that already ended returns
    /// `None`, and `passes` collects what the claim owes idle scans, as for
    /// [`Self::wake_owner_operation`].
    pub fn has_parked_service_link(&self, link: ServiceLink) -> bool {
        link.queue == self.key
            && self.zone.live(link.record).is_some_and(|rec| {
                rec.object.queue.load(Ordering::Acquire) == self.key.index
                    && rec.object.generation.load(Ordering::Relaxed) == self.key.generation
                    && rec.service_parked()
                    && matches!(rec.claim(), Claim::Parked { .. })
            })
    }

    pub fn wake_service_link(
        &self,
        link: ServiceLink,
        waker: SlotId,
        passes: &OwedPasses,
    ) -> Option<OwnedObjectWakeEffects<'a, C>> {
        if link.queue != self.key {
            return None;
        }
        let rec = self.zone.live(link.record)?;
        if rec.object.queue.load(Ordering::Acquire) != self.key.index
            || rec.object.generation.load(Ordering::Relaxed) != self.key.generation
            || !rec.service_parked()
        {
            return None;
        }
        let from @ Claim::Parked { .. } = rec.claim() else {
            return None;
        };
        let mut effects = WakeEffects::default();
        if !self.zone.claim_for_el1_owing(
            (link.record.id, from, 0),
            waker,
            &mut effects,
            || self.unlink(link.record.id),
            false,
            passes,
        ) {
            return None;
        }
        Some(OwnedObjectWakeEffects {
            zone: self.zone,
            key: self.key,
            waker: Waker::El1 { slot: waker },
            effects,
            handed: 0,
        })
    }

    /// Publish a readiness change, even with no waiters. Called by a running
    /// guest slot while holding object state (host venue integration must use
    /// its own placement boundary, never impersonate a running guest slot).
    /// Release this guard AND object state before delivering the returned SGIs.
    pub fn notify_object(
        &self,
        waker: SlotId,
        effects: &mut WakeEffects,
    ) -> Result<ObjectWakeReport, ObjectWaitError> {
        self.queue()
            .epoch
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |epoch| {
                epoch.checked_add(1)
            })
            .map_err(|_| ObjectWaitError::Exhausted)?;
        let mut report = ObjectWakeReport::default();
        let mut cursor = self.queue().head.load(Ordering::Relaxed);
        while let Some(record) = RecordId::from_raw(cursor) {
            let rec = self.zone.record(record);
            cursor = rec.object.next.load(Ordering::Relaxed);
            report.visited += 1;
            if let Claim::Parked { seq } = rec.claim() {
                // Readiness is already committed by the object. Even when no
                // slot in the guest admits it now, queue the owned operation
                // on the slot that owns it (`ZoneTables::owner_candidates`).
                // A waiter no other slot owns stays on the waker, reported
                // via WakeEffects::misplaced, only when the waker's executor
                // may serve it; one whose affinity excludes the waker's CPU
                // goes to the host (WakeEffects::handed_to_host).
                if self
                    .zone
                    .claim_for_el1(record, seq, 0, waker, effects, || self.unlink(record))
                {
                    report.queued += 1;
                }
            }
            // A host claimant removes its own registration after dropping
            // the claim CAS. Never touch an operation that it now owns.
        }
        Ok(report)
    }
}

/// Read-only view of one record's object-wait registration (census only;
/// each word is read once, values may be torn across fields).
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct ObjectWaitCensus {
    /// The queue index it is linked on (0: not linked).
    pub queue: u32,
    /// The object incarnation it enrolled for.
    pub generation: u64,
    /// The owned operation token's index and generation (0: none).
    pub operation: u64,
    pub operation_generation: u64,
}

impl ObjectWaitCensus {
    pub(crate) const fn has_anonymous_edit_operation(&self) -> bool {
        matches!(operation_kind(self.operation), OperationKind::AnonymousEdit)
            && self.operation_generation != 0
            && self.operation_generation == self.generation
    }

    /// Whether this census names an anonymous reservation edit on its exact
    /// address-space notification incarnation.
    pub const fn is_anonymous_edit(&self) -> bool {
        (self.operation & !EDIT_OPERATION_TAGS) == self.queue as u64
            && self.has_anonymous_edit_operation()
    }
}

/// Read-only view of one object wait queue (census only).
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct ObjectQueueCensus {
    pub generation: u64,
    pub epoch: u64,
    pub head: u32,
    pub tail: u32,
    /// Records reached from `head` (bounded by the record count).
    pub waiters: u32,
    pub locked: bool,
}

impl<C: Copy + Send + Sync + zerocopy::FromZeros> ZoneRecord<C> {
    /// Readiness resumes retained owner custody, not a completed user call.
    ///
    /// # Safety
    /// The caller exclusively owns this record and has retained the operation
    /// in its native owner before publishing the park.
    pub unsafe fn publish_owner_continuation(&self, entry: OwnerEntry) {
        let flags = OWNER_CONTINUATION
            | match entry {
                OwnerEntry::Syscall => 0,
                OwnerEntry::Exception => OWNER_EXCEPTION_ENTRY,
            };
        self.object
            .expired
            .fetch_update(Ordering::Release, Ordering::Relaxed, |old| {
                Some((old & !OWNER_EXCEPTION_ENTRY) | flags)
            })
            .ok();
    }

    /// Whether the owner's continuation is retained, without reading its
    /// entry kind.
    pub(crate) fn has_owner_continuation(&self) -> bool {
        self.object.expired.load(Ordering::Acquire) & OWNER_CONTINUATION != 0
    }

    pub fn resume_disposition(&self) -> ResumeDisposition {
        let flags = self.object.expired.load(Ordering::Acquire);
        if flags & OWNER_CONTINUATION != 0 {
            ResumeDisposition::OwnerContinuation(if flags & OWNER_EXCEPTION_ENTRY != 0 {
                OwnerEntry::Exception
            } else {
                OwnerEntry::Syscall
            })
        } else {
            ResumeDisposition::UserReturn
        }
    }

    /// # Safety
    /// The caller owns the selected record and is consuming its retained
    /// native continuation before any user return or subsequent park.
    pub unsafe fn consume_owner_continuation(&self) {
        self.object.expired.fetch_and(
            !(OWNER_CONTINUATION | OWNER_EXCEPTION_ENTRY),
            Ordering::AcqRel,
        );
    }

    /// This record's object-wait registration, if it has one or owns a
    /// pending object operation.
    pub fn object_wait_census(&self) -> Option<ObjectWaitCensus> {
        let census = ObjectWaitCensus {
            queue: self.object.queue.load(Ordering::Acquire),
            generation: self.object.generation.load(Ordering::Relaxed),
            operation: self.object.operation.load(Ordering::Acquire),
            operation_generation: self.object.operation_generation.load(Ordering::Relaxed),
        };
        (census.queue != 0 || census.operation != 0).then_some(census)
    }

    /// End a retained deferral's registration; true when one was set. It
    /// borrowed only the link, so an anonymous-edit replay token gets back
    /// the incarnation it was issued for (its token generation, by
    /// construction), which census checks pair with it.
    pub(super) fn end_retained_wait(&self) -> bool {
        self.end_link_flag(RETAINED_WAIT)
    }

    /// End a link-only park's flag (`RETAINED_WAIT` or `SERVICE_PARK`); true
    /// when it was set. Both borrowed only the link, so an anonymous-edit
    /// replay token gets back the incarnation it was issued for (the model's
    /// `clear_flag`: every flag clear restores the owner's generation).
    pub(super) fn end_link_flag(&self, flag: u32) -> bool {
        if self.object.expired.fetch_and(!flag, Ordering::AcqRel) & flag == 0 {
            return false;
        }
        if self.object_operation_kind() == Some(OperationKind::AnonymousEdit) {
            self.object.generation.store(
                self.object.operation_generation.load(Ordering::Relaxed),
                Ordering::Relaxed,
            );
        }
        true
    }

    pub fn has_object_operation(&self) -> bool {
        self.object.operation.load(Ordering::Acquire) != 0
    }

    /// Whether this record holds an adapter-owned IPC operation token
    /// with an external endpoint pin. Metadata and anonymous-edit replay
    /// tokens are scheduler-owned and have no adapter arena entry.
    pub fn has_adapter_operation(&self) -> bool {
        matches!(self.object_operation_kind(), Some(OperationKind::Adapter))
    }

    /// Whether a native service's link-only park owns this record's link
    /// (`SERVICE_PARK`), linked or woken and not yet resumed.
    pub fn service_parked(&self) -> bool {
        self.object.expired.load(Ordering::Acquire) & SERVICE_PARK != 0
    }

    /// The owner's operation, or a native service park. On main before
    /// #3368 P1 a service-parked record always held a token in its slot, so
    /// this is what the slot answered for it then.
    pub fn holds_custody(&self) -> bool {
        self.has_object_operation() || self.service_parked()
    }

    /// The record must reach its native checkpoint: its owner settles an
    /// adapter's operation, or its service resumes.
    pub fn needs_native_checkpoint(&self) -> bool {
        self.has_adapter_operation() || self.service_parked()
    }

    /// Whether a timed service park ended at its deadline.
    pub fn service_park_expired(&self) -> bool {
        self.object.expired.load(Ordering::Acquire) & SERVICE_EXPIRED != 0
    }

    /// The service's resume (the model's `Resume`): end `SERVICE_PARK` and
    /// `SERVICE_EXPIRED` on the exact unlinked record its link names, and
    /// mint the row's obligation. The owner's slot is not read.
    pub fn consume_service_park(
        &self,
        link: ServiceLink,
    ) -> Result<ServiceObligation, ObjectWaitError> {
        if self.incarnation() != link.record.incarnation {
            return Err(ObjectWaitError::Stale);
        }
        if self.object.queue.load(Ordering::Acquire) != 0 {
            return Err(ObjectWaitError::Occupied);
        }
        if self.object.expired.load(Ordering::Acquire) & SERVICE_PARK == 0 {
            return Err(ObjectWaitError::Stale);
        }
        self.object
            .expired
            .fetch_and(!SERVICE_EXPIRED, Ordering::AcqRel);
        self.end_link_flag(SERVICE_PARK);
        Ok(ServiceObligation { link })
    }

    /// Keep a running service's park pending without a queue link (the
    /// model's `Take` followed at once by its wake): a park that a host
    /// request or a ready completion closed leaves through the owner
    /// checkpoint, and this record must still reach its native resume, which
    /// consumes the returned link. The owner's slot and wake state are not
    /// touched.
    ///
    /// # Safety
    /// The caller's execution lane owns this exact running record.
    pub unsafe fn hold_service_unlinked(
        &self,
        record: RecordRef,
        sequence: core::num::NonZeroU64,
        queue: ObjectWaitKey,
    ) -> Result<ServiceLink, ObjectWaitError> {
        if self.incarnation() != record.incarnation {
            return Err(ObjectWaitError::Stale);
        }
        if self.object.queue.load(Ordering::Acquire) != 0
            || self.object.expired.load(Ordering::Acquire) & (SERVICE_PARK | RETAINED_WAIT) != 0
        {
            return Err(ObjectWaitError::Occupied);
        }
        self.object
            .generation
            .store(queue.generation, Ordering::Relaxed);
        self.object
            .expired
            .fetch_or(SERVICE_PARK, Ordering::Release);
        Ok(ServiceLink {
            record,
            sequence,
            queue,
        })
    }

    pub fn object_operation_kind(&self) -> Option<OperationKind> {
        let index = self.object.operation.load(Ordering::Acquire);
        if index == 0 {
            None
        } else {
            Some(operation_kind(index))
        }
    }

    /// The exclusive expiry transfer retains the object operation's marker.
    pub(super) fn mark_object_timeout(&self) {
        self.object
            .expired
            .fetch_or(self.expiry_flag(), Ordering::Release);
    }

    /// A service park's deadline is the service's, never the owner's
    /// (the model's `ExpireSetsOwnerExpired`).
    fn expiry_flag(&self) -> u32 {
        if self.service_parked() {
            SERVICE_EXPIRED
        } else {
            OBJECT_EXPIRED
        }
    }

    /// Whether the last object park ended at its deadline, after claim.
    pub fn object_wait_expired(&self) -> bool {
        self.object.expired.load(Ordering::Acquire) & OBJECT_EXPIRED != 0
    }
    pub fn object_host_continuation(&self) -> bool {
        self.object.expired.load(Ordering::Acquire) & OBJECT_HOST_CONTINUATION != 0
    }

    /// Settle a detached metadata receipt under terminal record custody.
    /// Cancellation owns the ordinary host/slot claims (`Host`,
    /// `Transferring`, `OnCpu`, `OnCpuRequested`). A first-entry adopter owns
    /// `Retiring` after retaining the saved retry context in its host thread,
    /// so no adapter can run on that old record again. Unlike an IPC
    /// operation, this token has no external pin or adapter cleanup: its only
    /// resource is this record. Do not manufacture an orphan adapter handback.
    pub(crate) fn retire_terminal_metadata_operation(&self) {
        // The owner's slot is settled only after its service has ended (the
        // model's `RetireIgnoresServicePark`).
        if self.service_parked() {
            return;
        }
        let claim = self.claim();
        let terminal = matches!(claim, Claim::Retiring { .. })
            || (self.is_cancelled()
                && matches!(
                    claim,
                    Claim::Host { .. }
                        | Claim::Transferring { .. }
                        | Claim::OnCpu { .. }
                        | Claim::OnCpuRequested { .. }
                ));
        if !terminal || self.object.queue.load(Ordering::Acquire) != 0 {
            return;
        }
        // The reserved metadata index cannot name an external operation.
        // The CAS consumes that receipt once; all adapter-owned tokens stay
        // attached until the adapter releases their endpoint pins.
        let _ = self.object.operation.compare_exchange(
            u64::MAX,
            0,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    /// A terminal release takes an unlinked scheduler-owned replay receipt:
    /// an anonymous-edit token (#3653) or a metadata receipt (#3759, the x86
    /// contended-fault park's token). Neither has an adapter arena entry or
    /// an endpoint pin, and the ordinary owner of each is the call's or the
    /// fault's replay. A thread its owner retires instead of returning to
    /// user mode never replays, so the terminal release is the receipt's last
    /// owner: left on the record it would read as a pending operation and
    /// requeue a thread that has already chosen to exit. A linked wait still
    /// belongs to its queue's waker or canceller, a service park's slot to
    /// the service's resume, and an adapter or prepared-edit token to its own
    /// settle. Returns the taken index so a refused commit can put it back.
    pub(crate) fn take_terminal_replay_operation(&self) -> Option<u64> {
        if self.service_parked() || self.object.queue.load(Ordering::Acquire) != 0 {
            return None;
        }
        let index = self.object.operation.load(Ordering::Acquire);
        if index == 0
            || !matches!(
                operation_kind(index),
                OperationKind::AnonymousEdit | OperationKind::Metadata
            )
        {
            return None;
        }
        self.object
            .operation
            .compare_exchange(index, 0, Ordering::AcqRel, Ordering::Acquire)
            .ok()
    }

    /// Undo [`Self::take_terminal_replay_operation`] when the terminal
    /// owner's commit refused: the record and its receipt stay as they were.
    pub(crate) fn restore_terminal_replay_operation(&self, index: u64) {
        let _ =
            self.object
                .operation
                .compare_exchange(0, index, Ordering::AcqRel, Ordering::Acquire);
    }

    /// Retire an anonymous-edit replay token after its queue link is removed.
    /// The retained operation index and generation preserve the typed identity
    /// until the transfer owner settles cancellation. Unlike adapter operations
    /// it owns no external pin and needs no host handback.
    pub(super) fn retire_cancelled_anonymous_operation(&self) {
        if !self.is_cancelled() || self.service_parked() {
            return;
        }
        let Some(census) = self.object_wait_census() else {
            return;
        };
        if !census.has_anonymous_edit_operation() {
            return;
        }
        let _ = self.object.operation.compare_exchange(
            census.operation,
            0,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    /// Consume a resumed metadata operation receipt under the execution
    /// owner's exclusive `OnCpu` custody without disturbing adapter-owned
    /// tokens (`index != u64::MAX`).
    ///
    /// # Safety
    /// Caller exclusively owns the `OnCpu` record on its execution slot.
    pub unsafe fn consume_metadata_operation(&self) -> bool {
        self.object
            .operation
            .compare_exchange(u64::MAX, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Return adapter custody to the exclusively executing record before a
    /// physical preparation wait. No queue or second owner may already exist.
    /// # Safety
    /// Caller owns this exact executing record (or its unqueued host-loaded
    /// record) and has authenticated its installed MM through the entry owner.
    pub unsafe fn restore_object_operation(
        &self,
        operation: OperationToken,
    ) -> Result<(), (ObjectWaitError, OperationToken)> {
        if self.object.queue.load(Ordering::Acquire) != 0 || self.has_object_operation() {
            return Err((ObjectWaitError::Occupied, operation));
        }
        self.object
            .operation_generation
            .store(operation.generation(), Ordering::Relaxed);
        self.object
            .operation
            .store(operation.index(), Ordering::Release);
        Ok(())
    }

    /// Transfer a pending operation to its adapter exactly once.
    ///
    /// # Safety
    /// Caller exclusively owns the record's context under the claim protocol,
    /// and all registrations have been unlinked. In guest it must have loaded
    /// the record's exact MM and task identity before touching user memory.
    pub unsafe fn take_object_operation(&self) -> Option<OperationToken> {
        let index = self.object.operation.swap(0, Ordering::AcqRel);
        let generation = self.object.operation_generation.load(Ordering::Relaxed);
        if index == u64::MAX {
            OperationToken::metadata_request(generation)
        } else if index & EDIT_OPERATION_TAGS != 0 {
            OperationToken::stored_edit(index, generation)
        } else {
            OperationToken::new(index, generation)
        }
    }

    fn installed_identity(&self) -> Option<OperationIdentity> {
        let index = self.object.operation.load(Ordering::Acquire);
        (index != 0).then(|| OperationIdentity {
            index,
            generation: self.object.operation_generation.load(Ordering::Relaxed),
        })
    }
}

/// A native service's link-only park (#3368 P1): the record, the service
/// request's sequence, and the service queue's generation the park stored.
/// Only [`ObjectWaitGuard::park_service_rechecked`] builds one. It lives in
/// the service's row, never in the record's operation slot.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct ServiceLink {
    record: RecordRef,
    sequence: core::num::NonZeroU64,
    queue: ObjectWaitKey,
}

impl ServiceLink {
    pub const fn record(&self) -> RecordRef {
        self.record
    }
    pub const fn sequence(&self) -> core::num::NonZeroU64 {
        self.sequence
    }
    /// The queue the service parked on: its member's own native-service
    /// queue, an owner wait's MM resource, host-readiness or pool queue, or
    /// a notice holder's queue.
    pub const fn queue(&self) -> ObjectWaitKey {
        self.queue
    }
    pub const fn queue_generation(&self) -> u64 {
        self.queue.generation
    }
}

/// A resumed service's row is owed exactly one removal (the model's
/// `Owed`). [`ZoneRecord::consume_service_park`] mints it and
/// [`Self::discharge`] is its one consumer. Dropping it is a broken
/// invariant in every build (signed lanes are release builds).
#[must_use = "a resumed service's row must be discharged exactly once"]
#[derive(::core::fmt::Debug)]
pub struct ServiceObligation {
    link: ServiceLink,
}

/// Proof that a service's row was removed: the closing owner may then
/// settle the owner's slot for this exact record and request.
#[derive(::core::fmt::Debug, ::core::cmp::Eq, ::core::cmp::PartialEq)]
pub struct Discharged {
    record: RecordRef,
    sequence: core::num::NonZeroU64,
}

impl Discharged {
    pub const fn record(&self) -> RecordRef {
        self.record
    }
    pub const fn sequence(&self) -> core::num::NonZeroU64 {
        self.sequence
    }
}

impl ServiceObligation {
    pub const fn link(&self) -> ServiceLink {
        self.link
    }

    /// Remove the row this obligation names. `remove_row` removes the
    /// lane's own row for `(record, sequence)` under the graph lock and
    /// answers whether it did; a handed-off record has no row under this
    /// lane and reads [`ObjectWaitError::Stale`] (the model's `!held`).
    pub fn discharge(
        self,
        remove_row: impl FnOnce(RecordRef, core::num::NonZeroU64) -> bool,
    ) -> Result<Discharged, ObjectWaitError> {
        let link = self.link;
        core::mem::forget(self);
        if remove_row(link.record, link.sequence) {
            Ok(Discharged {
                record: link.record,
                sequence: link.sequence,
            })
        } else {
            Err(ObjectWaitError::Stale)
        }
    }
}

impl Drop for ServiceObligation {
    fn drop(&mut self) {
        // A broken invariant in every build: each resumed row is removed
        // exactly once, through `discharge`. A literal message: no `Debug`
        // formatting in the EL1 and CPL0 images (sched-core has no
        // `carrick_fatal!`; its panic handler is the image's fatal).
        unreachable!("undischarged native service obligation");
    }
}

impl<C: Copy + Send + Sync + zerocopy::FromZeros> ZoneTables<C> {
    fn object_queue(&self, index: usize) -> &ObjectQueue {
        if index < ORIGINAL_OBJECT_WAIT_QUEUES {
            &self.object_waits[index]
        } else if index < DELEGATED_FILE_WAIT_BASE {
            &self.space_cause_waits[index - ORIGINAL_OBJECT_WAIT_QUEUES]
        } else if index < NATIVE_SERVICE_WAIT_BASE {
            &self.delegated_file_waits[index - DELEGATED_FILE_WAIT_BASE]
        } else if index < MEMBER_RELEASE_WAIT_BASE {
            &self.native_service_waits[index - NATIVE_SERVICE_WAIT_BASE]
        } else if index < IPC_LOCK_RELEASE_WAIT_BASE {
            &self.member_release_waits[index - MEMBER_RELEASE_WAIT_BASE]
        } else if index < NATIVE_HOST_READY_WAIT_BASE {
            &self.ipc_lock_release_waits[index - IPC_LOCK_RELEASE_WAIT_BASE]
        } else {
            &self.native_host_ready_waits[index - NATIVE_HOST_READY_WAIT_BASE]
        }
    }

    fn initialize_object_handbacks(
        &self,
        key: ObjectWaitKey,
        wait: &impl LockWait<C>,
    ) -> Result<(), ObjectWaitError> {
        for chain in [
            &self.completion_handbacks,
            &self.object_admission_handbacks[key.index as usize],
        ] {
            if !chain.initialize_with_wait(|attempt| wait.wait(attempt)) {
                return Err(ObjectWaitError::Busy);
            }
        }
        Ok(())
    }

    /// Bind before publishing the IPC region. The caller owns publication;
    /// no operation can probe or retire until this returns successfully.
    pub fn bind_ipc_operation_slots(
        &self,
        generation: core::num::NonZeroU64,
        wait: &impl LockWait<C>,
        completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
    ) -> Result<(), ObjectWaitError> {
        let key = ObjectWaitKey::ipc_operation_slots(generation);
        if self.notification_generation(key) == key.generation {
            return Ok(());
        }
        self.initialize_object_handbacks(key, wait)?;
        let guard = self.lock_completion_index(key, wait, completion)?;
        let queue = guard.queue();
        let actual = queue.generation.load(Ordering::Acquire);
        if actual == key.generation {
            return Ok(());
        }
        if actual != 0 {
            return Err(ObjectWaitError::Stale);
        }
        queue.completion_mode.store(1, Ordering::Release);
        queue.epoch.store(1, Ordering::SeqCst);
        queue.publishers.store(1, Ordering::Release);
        queue.generation.store(key.generation, Ordering::Release);
        Ok(())
    }

    /// Borrow the already published source. Missing or mismatched binding is
    /// an invariant refusal, never contention without a release subscription.
    pub fn ipc_operation_slot_source(
        &self,
        generation: core::num::NonZeroU64,
        _completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
    ) -> Result<BorrowedObjectNotificationSource<'_, '_, C>, ObjectWaitError> {
        let key = ObjectWaitKey::ipc_operation_slots(generation);
        if self.notification_generation(key) != key.generation {
            return Err(ObjectWaitError::Stale);
        }
        Ok(BorrowedObjectNotificationSource {
            zone: self,
            key,
            _source: core::marker::PhantomData,
        })
    }

    /// Publish after the free-list push, without acquiring the waiter lock.
    /// The source is bound before the IPC region is published to the zone.
    /// An absent or foreign binding is rejected without touching any queue.
    pub fn notify_ipc_operation_slot_release(
        &self,
        generation: core::num::NonZeroU64,
        waker: Waker,
        completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
    ) {
        let key = ObjectWaitKey::ipc_operation_slots(generation);
        let actual = self.notification_generation(key);
        if actual == 0 {
            return;
        }
        if actual != key.generation {
            return;
        }
        BorrowedObjectNotificationSource {
            zone: self,
            key,
            _source: core::marker::PhantomData,
        }
        .reserve()
        .publish(waker, completion);
    }

    /// Authenticate the IPC readiness domain and retain its physical lock
    /// identity, including before first bind or across incarnation reuse.
    /// This custody cannot enroll on another zone or a metadata/release queue.
    /// Every holder must supply the existing completion delivery venue.
    pub fn readiness_lock_custody(
        &self,
        key: ObjectWaitKey,
    ) -> Result<ReadinessLockCustody<'_, C>, ObjectWaitError> {
        if key.index == 0 || key.index as usize >= IPC_WAIT_QUEUES {
            return Err(ObjectWaitError::Exhausted);
        }
        Ok(ReadinessLockCustody {
            zone: self,
            index: key.index,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn defer_object_admission(
        &self,
        key: ObjectWaitKey,
        record: RecordId,
        operation: OperationToken,
        completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
        kind: AdmissionKind,
        before_link: impl FnOnce(),
        after_link: impl FnOnce(),
    ) -> Result<(), (ObjectWaitError, OperationToken)> {
        let zone = self;
        // Initialization precedes claiming the record; even a never-bound
        // legacy queue can inherit custody from its first contending creator.
        for queue in [
            &zone.completion_handbacks,
            &zone.object_admission_handbacks[key.index as usize],
        ] {
            if !queue.initialize_with_wait(|_| {
                core::hint::spin_loop();
                true
            }) {
                unreachable!("short initialization cannot refuse");
            }
        }
        let rec = zone.record(record);
        let claim = rec.claim();
        if rec.holds_custody()
            || rec.object.queue.load(Ordering::Acquire) != 0
            || rec.entry_count() != 0
            || !matches!(claim, Claim::Free | Claim::OnCpu { .. })
        {
            return Err((ObjectWaitError::Occupied, operation));
        }
        let Some(transfer) = zone.begin_host_transfer(zone.record_ref(record), claim) else {
            return Err((ObjectWaitError::Occupied, operation));
        };
        rec.object
            .operation_generation
            .store(operation.generation, Ordering::Relaxed);
        rec.object
            .operation
            .store(operation.index, Ordering::Release);
        rec.object
            .generation
            .store(key.generation, Ordering::Relaxed);
        rec.object
            .expired
            .store(OBJECT_HOST_CONTINUATION, Ordering::Relaxed);
        rec.object.next.store(0, Ordering::Relaxed);
        rec.object.prev.store(
            ADMISSION_CUSTODY
                | if matches!(kind, AdmissionKind::LockRelease) {
                    ADMISSION_LOCK_RELEASE
                } else {
                    0
                },
            Ordering::Release,
        );
        zone.mark_woken(rec, 0);
        // The chain and the in-flight publisher retain separate counts. A
        // different publisher can drain this linked record before we post our
        // pending bit; its handback must not let the queue rebind underneath us.
        if matches!(kind, AdmissionKind::Notification) {
            let previous = zone
                .object_queue(key.index as usize)
                .publishers
                .fetch_add(1, Ordering::AcqRel);
            assert!(
                previous != 0 && previous != u64::MAX,
                "admission publisher exhaustion"
            );
        }
        let _ = transfer; // Exact transfer custody moves into this intrusive chain.
        zone.object_admission_handbacks[key.index as usize].push(
            record.raw(),
            record.raw(),
            |previous, next| {
                before_link();
                zone.record(RecordId(previous))
                    .object
                    .next
                    .store(next, Ordering::Release);
            },
        );
        after_link();
        zone.object_queue(key.index as usize)
            .lock
            .fetch_or(ADMISSION_PENDING, Ordering::SeqCst);
        let previous = rec.object.prev.fetch_or(ADMISSION_POSTED, Ordering::AcqRel);
        if previous & ADMISSION_RELEASED != 0 {
            // The earlier consumer already unlocked and transferred this
            // exact claim to us. No record reuse precedes this pending post.
            rec.object.next.store(0, Ordering::Relaxed);
            completion(OwnedObjectWakeEffects {
                zone,
                key,
                waker: Waker::Host,
                effects: WakeEffects::default(),
                handed: record.raw(),
            });
        }
        zone.try_drain_object_pending(key, completion);
        Ok(())
    }

    fn completion_transfer(&self, id: RecordId) -> HostTransfer<'_, C> {
        let claim = self.record(id).claim();
        assert!(
            matches!(claim, Claim::Transferring { .. }),
            "completion chain exact transfer custody"
        );
        let seq = claim.seq();
        HostTransfer {
            zone: self,
            record: self.record_ref(id),
            seq,
        }
    }
    /// Queue one detached transfer on the carrier's completion chain, which
    /// owns it from here; [`Self::take_completion_handbacks`] rebuilds and
    /// publishes it at the host boundary the caller must owe.
    pub(super) fn defer_completion_handback(&self, transfer: HostTransfer<'_, C>) {
        // Initialization has no resource dependency and cannot wait on this
        // queue (the object-wait interruption path makes the same call).
        while !self.completion_handbacks.initialize() {
            core::hint::spin_loop();
        }
        let id = transfer.record.id;
        self.record(id).object.next.store(0, Ordering::Relaxed);
        let _ = transfer;
        self.completion_handbacks
            .push(id.raw(), id.raw(), |previous, next| {
                self.record(RecordId(previous))
                    .object
                    .next
                    .store(next, Ordering::Release)
            });
    }
    /// Called at a notified host boundary, never as a periodic poll.
    pub fn take_completion_handbacks(
        &self,
        wait: &impl LockWait<C>,
        handed: &mut impl FnMut(RecordRef),
    ) {
        // Host boundary only. Producers never acquire this consumer lock.
        let mut attempt = 0;
        while self
            .completion_consumer
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            assert!(
                wait.wait(attempt),
                "completion consumer must retain delivery custody"
            );
            attempt = attempt.saturating_add(1);
        }
        while let Some(id) = unsafe {
            self.completion_handbacks.pop(
                |id| {
                    self.record(RecordId(id))
                        .object
                        .next
                        .load(Ordering::Acquire)
                },
                |id, next| {
                    self.record(RecordId(id))
                        .object
                        .next
                        .store(next, Ordering::Release)
                },
            )
        } {
            // A woken `futex_waitv` park still has entries on its other
            // futexes' buckets ([`ZoneTables::hand_waitv_to_host`]); no
            // bucket lock is held here. Object waiters have none.
            self.unlink_entries(RecordId(id), wait);
            if let Some(record) = self.completion_transfer(RecordId(id)).publish() {
                handed(record);
            }
        }
        self.completion_consumer.store(0, Ordering::Release);
    }
    fn try_drain_object_pending(
        &self,
        key: ObjectWaitKey,
        completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
    ) {
        let queue = self.object_queue(key.index as usize);
        let state = queue.lock.load(Ordering::SeqCst);
        if state != 0
            && state & OWNED_LOCK == 0
            && queue
                .lock
                .compare_exchange(
                    state,
                    state | OWNED_LOCK,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                )
                .is_ok()
        {
            drop(ObjectWaitGuard {
                zone: self,
                key: ObjectWaitKey {
                    index: key.index,
                    generation: queue.generation.load(Ordering::Acquire),
                },
                completion,
            });
        }
    }
    /// Admission only: bind a previously unused index or advance a quiescent
    /// index to a strictly newer object generation. T1 must retain the old
    /// object while any operation pin exists, even if this queue is empty.
    pub fn bind_object_wait(
        &self,
        key: ObjectWaitKey,
        wait: &impl LockWait<C>,
        completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
    ) -> Result<(), ObjectWaitError> {
        if self
            .object_queue(key.index as usize)
            .completion_mode
            .load(Ordering::Acquire)
            != 0
        {
            return Err(ObjectWaitError::Occupied);
        }
        let guard = self.lock_completion_index(key, wait, completion)?;
        let queue = guard.queue();
        if queue.completion_mode.load(Ordering::Acquire) != 0
            || queue.publishers.load(Ordering::Acquire) != 0
        {
            return Err(ObjectWaitError::Occupied);
        }
        if queue.generation.load(Ordering::Relaxed) >= key.generation {
            return Err(ObjectWaitError::Stale);
        }
        if queue.head.load(Ordering::Relaxed) != NIL {
            return Err(ObjectWaitError::Occupied);
        }
        queue.generation.store(key.generation, Ordering::Relaxed);
        queue.epoch.store(1, Ordering::Relaxed);
        Ok(())
    }

    /// Undo an unpublished object's admission. The owner excludes users;
    /// retain the generation tombstone so stale keys cannot be readmitted.
    pub fn unbind_object_wait(
        &self,
        key: ObjectWaitKey,
        wait: &impl LockWait<C>,
        completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
    ) -> Result<(), ObjectWaitError> {
        let guard = self.object_wait(key, wait, completion)?;
        let queue = guard.queue();
        if queue.head.load(Ordering::Relaxed) != NIL
            || queue.publishers.load(Ordering::Acquire) != 0
        {
            return Err(ObjectWaitError::Occupied);
        }
        queue.epoch.store(0, Ordering::Release);
        Ok(())
    }

    /// Generic admission. Rebinding cannot pass an admitted publisher or a
    /// holder responsible for its deferred effects.
    pub fn bind_object_wait_with_completion(
        &self,
        key: ObjectWaitKey,
        wait: &impl LockWait<C>,
        completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
    ) -> Result<(), ObjectWaitError> {
        let guard = self.lock_completion_index(key, wait, completion)?;
        self.bind_completion_queue(&guard, key)
    }
    fn bind_completion_queue(
        &self,
        guard: &ObjectWaitGuard<'_, C>,
        key: ObjectWaitKey,
    ) -> Result<(), ObjectWaitError> {
        let queue = guard.queue();
        if queue.generation.load(Ordering::Acquire) >= key.generation {
            return Err(ObjectWaitError::Stale);
        }
        if queue.head.load(Ordering::Relaxed) != NIL
            || queue.publishers.load(Ordering::Acquire) != 0
        {
            return Err(ObjectWaitError::Occupied);
        }
        queue.completion_mode.store(1, Ordering::Release);
        queue.generation.store(key.generation, Ordering::Release);
        queue.epoch.store(1, Ordering::SeqCst);
        Ok(())
    }
    /// Bind new storage and retain its publication source under one queue
    /// guard. Another allocator cannot rebind between publication and retain.
    pub fn bind_object_notification_source<'a>(
        &'a self,
        key: ObjectWaitKey,
        wait: &impl LockWait<C>,
        completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
    ) -> Result<ObjectNotificationSource<'a, C>, ObjectWaitError> {
        self.initialize_object_handbacks(key, wait)?;
        let guard = self.lock_completion_index(key, wait, completion)?;
        self.bind_completion_queue(&guard, key)?;
        guard.queue().publishers.store(1, Ordering::Release);
        Ok(ObjectNotificationTicket {
            zone: self,
            key,
            retained: true,
        }
        .into_source())
    }
    fn lock_completion_index<'a>(
        &'a self,
        key: ObjectWaitKey,
        wait: &impl LockWait<C>,
        completion: &'a dyn Fn(OwnedObjectWakeEffects<'_, C>),
    ) -> Result<ObjectWaitGuard<'a, C>, ObjectWaitError> {
        let queue = self.object_queue(key.index as usize);
        let mut attempt = 0;
        loop {
            let state = queue.lock.load(Ordering::SeqCst);
            if state & OWNED_LOCK == 0
                && queue
                    .lock
                    .compare_exchange(
                        state,
                        OWNED_LOCK | state,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    )
                    .is_ok()
            {
                // A pending notification always names the current incarnation.
                let actual = queue.generation.load(Ordering::Acquire);
                let guard = ObjectWaitGuard {
                    zone: self,
                    key: ObjectWaitKey {
                        index: key.index,
                        generation: actual,
                    },
                    completion,
                };
                return Ok(guard);
            }
            if !wait.wait(attempt) {
                return Err(ObjectWaitError::Busy);
            }
            attempt = attempt.saturating_add(1);
        }
    }
    /// Lock-free: `key`'s incarnation has no bound queue, so no waiter can be
    /// enrolled on it. A recycled index whose queue still carries an older
    /// incarnation's generation (or none) is the case; its lock belongs to
    /// the previous incarnation's parties and is never taken for `key`.
    ///
    /// Sound for a notifier that published its state change before asking: a
    /// waiter binds the queue before it probes (inside the same object-lock
    /// section), so a bind this read misses is followed by a probe that
    /// observes the change, and no wake is lost.
    pub fn object_incarnation_unbound(&self, key: ObjectWaitKey) -> bool {
        self.object_queue(key.index as usize)
            .generation
            .load(Ordering::Acquire)
            < key.generation
    }
    pub fn completion_enabled(&self, key: ObjectWaitKey) -> bool {
        self.object_queue(key.index as usize)
            .completion_mode
            .load(Ordering::Acquire)
            != 0
    }
    pub fn object_wait_with_completion<'a>(
        &'a self,
        key: ObjectWaitKey,
        wait: &impl LockWait<C>,
        completion: &'a dyn Fn(OwnedObjectWakeEffects<'_, C>),
    ) -> Result<ObjectWaitGuard<'a, C>, ObjectWaitError> {
        let guard = self.lock_completion_index(key, wait, completion)?;
        if guard.queue().completion_mode.load(Ordering::Acquire) == 0
            || guard.key.generation != key.generation
        {
            return Err(ObjectWaitError::Stale);
        }
        Ok(guard)
    }
    /// Reserve before a consuming operation becomes ready. The ticket pins
    /// this exact queue incarnation until cancellation or publication.
    pub fn admit_object_notification<'a>(
        &'a self,
        key: ObjectWaitKey,
        wait: &impl LockWait<C>,
        completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
    ) -> Result<ObjectNotificationTicket<'a, C>, ObjectWaitError> {
        self.initialize_object_handbacks(key, wait)?;
        let guard = self.object_wait_with_completion(key, wait, completion)?;
        guard
            .queue()
            .publishers
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_add(1))
            .map_err(|_| ObjectWaitError::Exhausted)?;
        Ok(ObjectNotificationTicket {
            zone: self,
            key,
            retained: true,
        })
    }
    /// Reconstitute custody moved into an owner-owned, exact-generation record.
    ///
    /// # Safety
    /// The caller exclusively owns one detached admission for this key.
    pub unsafe fn retained_object_notification(
        &self,
        key: ObjectWaitKey,
    ) -> ObjectNotificationTicket<'_, C> {
        ObjectNotificationTicket {
            zone: self,
            key,
            retained: true,
        }
    }
    pub(crate) fn notification_generation(&self, key: ObjectWaitKey) -> u64 {
        self.object_queue(key.index as usize)
            .generation
            .load(Ordering::Acquire)
    }
    pub(crate) fn notification_snapshot(&self, key: ObjectWaitKey) -> ObjectWaitSnapshot {
        let queue = self.object_queue(key.index as usize);
        assert_eq!(queue.generation.load(Ordering::Acquire), key.generation);
        ObjectWaitSnapshot {
            key,
            epoch: queue.epoch.load(Ordering::SeqCst),
        }
    }
    /// Lock-free census of queue `index` (never takes its lock).
    pub fn object_queue_census(&self, index: u32) -> Option<ObjectQueueCensus> {
        if index as usize >= OBJECT_WAIT_QUEUES {
            return None;
        }
        let queue = self.object_queue(index as usize);
        let head = queue.head.load(Ordering::Acquire);
        let mut waiters = 0u32;
        let mut cursor = head;
        while let Some(record) = RecordId::from_raw(cursor) {
            if waiters as usize >= ZONE_RECORDS {
                break;
            }
            waiters += 1;
            cursor = self.record(record).object.next.load(Ordering::Relaxed);
        }
        Some(ObjectQueueCensus {
            generation: queue.generation.load(Ordering::Relaxed),
            epoch: queue.epoch.load(Ordering::Relaxed),
            head,
            tail: queue.tail.load(Ordering::Relaxed),
            waiters,
            locked: queue.lock.load(Ordering::Relaxed) != 0,
        })
    }

    /// Acquisition must name a delivery venue even on a legacy readiness
    /// queue: a concurrent lock admission may transfer completion custody.
    ///
    /// ```compile_fail,E0061
    /// use carrick_sched_core::{BoundedSpin, ZoneTables};
    /// use carrick_sched_core::object_wait::ObjectWaitKey;
    /// fn missing_venue(zone: &ZoneTables, key: ObjectWaitKey) {
    ///     let _ = zone.object_wait(key, &BoundedSpin(0));
    /// }
    /// ```
    pub fn object_wait<'a>(
        &'a self,
        key: ObjectWaitKey,
        wait: &impl LockWait<C>,
        completion: &'a dyn Fn(OwnedObjectWakeEffects<'_, C>),
    ) -> Result<ObjectWaitGuard<'a, C>, ObjectWaitError> {
        if self.completion_enabled(key) {
            return Err(ObjectWaitError::Occupied);
        }
        let guard = self.lock_completion_index(key, wait, completion)?;
        if guard.queue().completion_mode.load(Ordering::Acquire) != 0 {
            return Err(ObjectWaitError::Occupied);
        }
        if guard.queue().generation.load(Ordering::Relaxed) != key.generation
            || guard.queue().epoch.load(Ordering::Relaxed) == 0
        {
            return Err(ObjectWaitError::Stale);
        }
        Ok(guard)
    }

    /// EL1 timer: end the timed object park of `record` (parked under `seq`
    /// on `slot`, its home). Claimed under the record's queue lock, then the
    /// slot's (the lock order), exactly like a notification: the record is
    /// queued on `slot` with its operation, marked expired, and resumes at
    /// its saved entry (registers untouched). `Ok(false)`: a notification or
    /// a host claim won it first. `Err(())`: the queue lock stayed busy.
    pub(super) fn expire_object_park(
        &self,
        slot: SlotId,
        exact: RecordRef,
        seq: u32,
        completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
        passes: &OwedPasses,
    ) -> Result<bool, ()> {
        let record = exact.id;
        let Some(rec) = self.live(exact) else {
            return Ok(false);
        };
        let index = rec.object.queue.load(Ordering::Acquire);
        let Some(key) = ObjectWaitKey::from_retained_registration(
            index,
            rec.object.generation.load(Ordering::Relaxed),
        ) else {
            return Ok(false);
        };
        let guard = match self.object_wait(key, &BoundedSpin(EL1_SLOT_LOCK_SPINS), completion) {
            Ok(guard) => guard,
            Err(ObjectWaitError::Busy) => return Err(()),
            Err(_) => return Ok(false),
        };
        let Some(slot_guard) = self.slot_lock(slot, &SpinForever, passes) else {
            return Err(());
        };
        if self.live(exact).is_none()
            || rec.object.queue.load(Ordering::Acquire) != index
            || !rec.cas(Claim::Parked { seq }, Claim::Queued { slot, seq })
        {
            return Ok(false);
        }
        rec.object
            .expired
            .fetch_or(rec.expiry_flag(), Ordering::Release);
        guard.unlink(record);
        self.mark_woken(rec, 0);
        self.push_locked(&slot_guard, record, None);
        Ok(true)
    }

    /// The claim owner removes at most one object registration, by direct
    /// index and intrusive links, before consuming the operation token.
    pub(super) fn unlink_object(
        &self,
        record: RecordId,
        wait: &impl LockWait<C>,
        completion: &dyn Fn(OwnedObjectWakeEffects<'_, C>),
    ) {
        let rec = self.record(record);
        loop {
            let index = rec.object.queue.load(Ordering::Acquire);
            if index == 0 {
                return;
            }
            let Some(key) = ObjectWaitKey::from_retained_registration(
                index,
                rec.object.generation.load(Ordering::Relaxed),
            ) else {
                return;
            };
            let result = if self.completion_enabled(key) {
                self.object_wait_with_completion(key, wait, completion)
            } else {
                self.object_wait(key, wait, completion)
            };
            let Ok(guard) = result else {
                continue;
            };
            if rec.object.queue.load(Ordering::Acquire) == index {
                guard.unlink(record);
                // The claim owner, not a wake, ended a retained deferral.
                rec.end_retained_wait();
            }
            return;
        }
    }
}

#[cfg(all(test, not(feature = "loom")))]
mod host_tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;
    use std::{boxed::Box, sync::Barrier, vec::Vec};

    const SLOT: SlotId = SlotId::new(3);
    const MM: u64 = 7;

    fn fixture(running: bool) -> Box<ZoneTables> {
        let zone = unsafe {
            // SAFETY: the shared zone ABI's empty state is all-zero.
            let ptr = std::alloc::alloc_zeroed(std::alloc::Layout::new::<ZoneTables>());
            assert!(!ptr.is_null());
            Box::from_raw(ptr.cast::<ZoneTables>())
        };
        if running {
            zone.drive(SLOT, u64::from(SLOT.raw()) + 1, &OwedPasses::new());
            zone.publish_slot(SLOT, MM, None, 0, &OwedPasses::new());
            assert!(zone.occupancy.replace(ExecutionSlot::zone(SLOT), 0, MM));
            zone.enter_guest(SLOT);
        }
        zone.bind_object_wait(key(1), &SpinForever, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        zone.bind_object_wait(key(2), &SpinForever, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        zone
    }

    #[test]
    fn readiness_lock_custody_rejects_foreign_domains_before_transfer() {
        let zone = fixture(true);
        let record = allocate(&zone, 506);
        let exact = zone.record_ref(record);
        for key in [
            ObjectWaitKey {
                index: 0,
                generation: 1,
            },
            ObjectWaitKey::metadata_request(1).unwrap(),
            ObjectWaitKey::ipc_operation_slots(core::num::NonZeroU64::new(1).unwrap()),
            super::ipc_release::IpcLockIndex::object(0)
                .unwrap()
                .key(core::num::NonZeroU64::new(1).unwrap()),
        ] {
            let error = zone
                .readiness_lock_custody(key)
                .expect_err("foreign domain is not an IPC readiness lock");
            assert_eq!(error, ObjectWaitError::Exhausted);
        }
        assert_eq!(zone.record_ref(record), exact);
        assert!(!zone.record(record).has_object_operation());
        assert_eq!(zone.record(record).claim(), Claim::Free);
    }

    fn readiness_custody_two_threads<C: Copy + Send + Sync + zerocopy::FromZeros>() {
        use std::sync::{Mutex, mpsc};
        use std::time::Duration;
        let zone = unsafe {
            // SAFETY: the empty scheduler ABI uses zeroed, natively aligned storage.
            let ptr = std::alloc::alloc_zeroed(std::alloc::Layout::new::<ZoneTables<C>>());
            assert!(!ptr.is_null());
            Box::from_raw(ptr.cast::<ZoneTables<C>>())
        };
        let foreign = unsafe {
            // SAFETY: same aligned zeroed ABI, independently owned by this fixture.
            let ptr = std::alloc::alloc_zeroed(std::alloc::Layout::new::<ZoneTables<C>>());
            assert!(!ptr.is_null());
            Box::from_raw(ptr.cast::<ZoneTables<C>>())
        };
        let records = [507, 508].map(|tid| {
            let identity = ThreadIdentity {
                tid,
                serial: tid,
                mm: 7,
                file_table: 99,
                generation: 1,
                affinity_source: crate::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: 0,
                control_slot: 0,
            };
            let record = zone.alloc_record(identity).unwrap();
            assert_eq!(foreign.alloc_record(identity).unwrap(), record);
            record
        });
        let old = ObjectWaitKey::new(3, 1).unwrap();
        let newer = ObjectWaitKey::new(old.index(), 2).unwrap();
        let delivered = Mutex::new(Vec::new());
        let completion = |owned: OwnedObjectWakeEffects<'_, C>| {
            let _ = owned.deliver_handbacks(&mut |r| delivered.lock().unwrap().push(r));
        };
        zone.bind_object_wait(old, &BoundedSpin(0), &completion)
            .unwrap();
        let held = zone.object_wait(old, &BoundedSpin(0), &completion).unwrap();
        std::thread::scope(|scope| {
            let (enrolled_tx, enrolled_rx) = mpsc::channel();
            let mut actors = Vec::new();
            for (i, record) in records.into_iter().enumerate() {
                let enrolled = enrolled_tx.clone();
                let zone = &zone;
                let completion = &completion;
                let (release_tx, release_rx) = mpsc::channel();
                actors.push((
                    release_tx,
                    scope.spawn(move || {
                        assert_eq!(
                            zone.bind_object_wait(newer, &BoundedSpin(0), completion),
                            Err(ObjectWaitError::Busy)
                        );
                        zone.readiness_lock_custody(newer)
                            .unwrap()
                            .defer(
                                record,
                                OperationToken::new(i as u64 + 1, 19).unwrap(),
                                completion,
                            )
                            .unwrap();
                        enrolled.send(()).unwrap();
                        release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                    }),
                ));
            }
            for _ in &records {
                enrolled_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            }
            assert!(delivered.lock().unwrap().is_empty());
            for record in records {
                assert!(matches!(
                    zone.record(record).claim(),
                    Claim::Transferring { .. }
                ));
                assert_eq!(foreign.record(record).claim(), Claim::Free);
                assert!(!foreign.record(record).has_object_operation());
            }
            drop(held);
            zone.bind_object_wait(newer, &BoundedSpin(0), &completion)
                .unwrap();
            for (release, actor) in actors {
                release.send(()).unwrap();
                actor.join().unwrap();
            }
        });
        assert_eq!(delivered.lock().unwrap().len(), records.len());
        for (i, record) in records.into_iter().enumerate() {
            assert_eq!(
                delivered
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|r| r.id == record)
                    .count(),
                1
            );
            assert_eq!(
                unsafe { zone.record(record).take_object_operation() }
                    .unwrap()
                    .identity(),
                OperationToken::new(i as u64 + 1, 19).unwrap().identity()
            );
            assert!(unsafe { zone.record(record).take_object_operation() }.is_none());
        }
    }

    #[test]
    fn readiness_lock_custody_two_live_threads_cpl0() {
        readiness_custody_two_threads::<crate::ParkedContextWords>();
    }

    #[test]
    fn readiness_lock_custody_two_live_threads_aarch64() {
        readiness_custody_two_threads::<crate::Aarch64ParkedContext>();
    }

    #[test]
    fn legacy_lock_release_returns_two_owned_operations_after_unlock() {
        use std::cell::RefCell;
        let zone = fixture(true);
        let old = key(1);
        let delivered = RefCell::new(Vec::new());
        let completion = |owned: OwnedObjectWakeEffects<'_>| {
            assert!(!zone.object_queue_census(old.index()).unwrap().locked);
            let _ = owned.deliver_handbacks(&mut |record| delivered.borrow_mut().push(record));
        };
        let held = zone.object_wait(old, &BoundedSpin(0), &completion).unwrap();
        let mut waiters = Vec::new();
        for tid in [501, 502] {
            let record = allocate(&zone, tid);
            let newer = ObjectWaitKey::new(old.index(), tid).unwrap();
            assert_eq!(
                zone.bind_object_wait(newer, &BoundedSpin(0), &completion),
                Err(ObjectWaitError::Busy)
            );
            zone.readiness_lock_custody(newer)
                .unwrap()
                .defer(record, OperationToken::new(tid, 19).unwrap(), &completion)
                .unwrap();
            assert!(matches!(
                zone.record(record).claim(),
                Claim::Transferring { .. }
            ));
            waiters.push((record, newer, tid));
        }
        assert!(delivered.borrow().is_empty());
        assert_eq!(held.queue().publishers.load(Ordering::Acquire), 0);
        drop(held);
        assert_eq!(delivered.borrow().len(), 2);
        for (record, newer, tid) in waiters {
            assert!(delivered.borrow().contains(&zone.record_ref(record)));
            assert!(matches!(zone.record(record).claim(), Claim::Host { .. }));
            assert_eq!(
                unsafe { zone.record(record).take_object_operation() }
                    .unwrap()
                    .identity(),
                OperationToken::new(tid, 19).unwrap().identity()
            );
            zone.bind_object_wait(newer, &BoundedSpin(0), &completion)
                .unwrap();
        }
        assert_eq!(
            zone.object_queue(old.index() as usize)
                .publishers
                .load(Ordering::Acquire),
            0
        );
    }

    #[test]
    fn legacy_first_bind_and_release_before_enrollment_return_custody() {
        use std::cell::RefCell;
        for first_bind in [false, true] {
            let zone = fixture(true);
            let key = ObjectWaitKey::new(3, 27).unwrap();
            let delivered = RefCell::new(Vec::new());
            let completion = |owned: OwnedObjectWakeEffects<'_>| {
                assert!(!zone.object_queue_census(key.index()).unwrap().locked);
                let _ = owned.deliver_handbacks(&mut |record| delivered.borrow_mut().push(record));
            };
            // A fresh queue has never initialized either handback chain. A
            // lock-release enrollment cannot assume a notification generation.
            let held = zone
                .lock_completion_index(key, &BoundedSpin(0), &completion)
                .unwrap();
            assert_eq!(held.key.generation(), 0);
            let record = allocate(&zone, 503);
            if first_bind {
                assert_eq!(
                    zone.bind_object_wait(key, &BoundedSpin(0), &completion),
                    Err(ObjectWaitError::Busy)
                );
                zone.readiness_lock_custody(key)
                    .unwrap()
                    .defer(record, OperationToken::new(503, 1).unwrap(), &completion)
                    .unwrap();
                assert!(delivered.borrow().is_empty());
                drop(held);
            } else {
                drop(held);
                zone.readiness_lock_custody(key)
                    .unwrap()
                    .defer(record, OperationToken::new(503, 1).unwrap(), &completion)
                    .unwrap();
            }
            assert_eq!(*delivered.borrow(), [zone.record_ref(record)]);
            assert_eq!(
                unsafe { zone.record(record).take_object_operation() }
                    .unwrap()
                    .identity(),
                OperationToken::new(503, 1).unwrap().identity()
            );
            zone.bind_object_wait(key, &BoundedSpin(0), &completion)
                .unwrap();
            zone.object_wait(key, &BoundedSpin(0), &completion).unwrap();
        }
    }

    #[test]
    fn legacy_release_during_admission_post_survives_rebinding() {
        use std::cell::{Cell, RefCell};
        let zone = fixture(true);
        let old = key(1);
        let newer = ObjectWaitKey::new(old.index(), 2).unwrap();
        let delivered = RefCell::new(Vec::new());
        let completion = |owned: OwnedObjectWakeEffects<'_>| {
            let _ = owned.deliver_handbacks(&mut |record| delivered.borrow_mut().push(record));
        };
        let held = Cell::new(Some(
            zone.object_wait(old, &BoundedSpin(0), &completion).unwrap(),
        ));
        let record = allocate(&zone, 504);
        zone.defer_object_admission(
            newer,
            record,
            OperationToken::new(504, 1).unwrap(),
            &completion,
            AdmissionKind::LockRelease,
            || {},
            || {
                drop(held.take());
                // The original producer has linked but not posted. A
                // different creator may bind; no publisher pin is assumed.
                assert!(delivered.borrow().is_empty());
                zone.bind_object_wait(newer, &BoundedSpin(0), &completion)
                    .unwrap();
            },
        )
        .unwrap();
        assert_eq!(*delivered.borrow(), [zone.record_ref(record)]);
        assert_eq!(
            unsafe { zone.record(record).take_object_operation() }
                .unwrap()
                .identity(),
            OperationToken::new(504, 1).unwrap().identity()
        );
        assert_eq!(
            zone.object_queue(old.index() as usize)
                .publishers
                .load(Ordering::Acquire),
            0
        );
    }

    #[test]
    fn cancelled_legacy_lock_admission_returns_owned_endpoint_once() {
        let zone = fixture(true);
        let key = key(1);
        let delivered = std::cell::RefCell::new(Vec::new());
        let completion = |owned: OwnedObjectWakeEffects<'_>| {
            let _ = owned.deliver_handbacks(&mut |record| delivered.borrow_mut().push(record));
        };
        let held = zone.object_wait(key, &BoundedSpin(0), &completion).unwrap();
        let record = allocate(&zone, 505);
        let exact = zone.record_ref(record);
        zone.readiness_lock_custody(key)
            .unwrap()
            .defer(record, OperationToken::new(505, 1).unwrap(), &completion)
            .unwrap();
        assert_eq!(
            zone.claim_for_host(
                exact,
                None,
                Handback::Cancelled,
                &BoundedSpin(0),
                &completion,
                &OwedPasses::new()
            ),
            HostClaim::Deferred
        );
        drop(held);
        assert_eq!(*delivered.borrow(), [exact]);
        assert_eq!(zone.record(record).handback(), Some(Handback::Cancelled));
        assert_eq!(
            unsafe { zone.record(record).take_object_operation() }
                .unwrap()
                .identity(),
            OperationToken::new(505, 1).unwrap().identity()
        );
        assert_eq!(
            zone.object_queue(key.index() as usize)
                .publishers
                .load(Ordering::Acquire),
            0
        );
    }

    #[test]
    fn legacy_bind_rechecks_live_source_after_waiting_for_the_lock() {
        use std::cell::{Cell, RefCell};
        let zone = fixture(true);
        let old = key(1);
        let source_key = ObjectWaitKey::new(old.index(), 2).unwrap();
        let requested = ObjectWaitKey::new(old.index(), 3).unwrap();
        let completion = |owned: OwnedObjectWakeEffects<'_>| {
            let _ = owned.deliver_handbacks(&mut |_| {});
        };
        let held = Cell::new(Some(
            zone.object_wait(old, &BoundedSpin(0), &completion).unwrap(),
        ));
        let source = RefCell::new(None);
        struct Interleave<F>(F);
        impl<F: Fn()> LockWait for Interleave<F> {
            fn wait(&self, _: u32) -> bool {
                (self.0)();
                true
            }
        }
        let wait = Interleave(|| {
            drop(held.take());
            *source.borrow_mut() = Some(
                zone.bind_object_notification_source(source_key, &BoundedSpin(0), &completion)
                    .unwrap(),
            );
        });
        assert_eq!(
            zone.bind_object_wait(requested, &wait, &completion),
            Err(ObjectWaitError::Occupied),
            "legacy bind overwrote a live notification source"
        );
        assert_eq!(
            zone.notification_generation(source_key),
            source_key.generation()
        );
        source
            .borrow()
            .as_ref()
            .unwrap()
            .reserve()
            .publish(Waker::Host, &completion);
    }

    /// Both APIs protect the same object queue; completion admission must not
    /// create a second exclusive owner while an IPC readiness holder is live.
    #[test]
    fn legacy_object_holder_excludes_completion_admission() {
        let zone = fixture(true);
        let key = key(1);
        let held = zone
            .object_wait(key, &BoundedSpin(0), &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        let completion = |owned: OwnedObjectWakeEffects<'_>| {
            let _ = owned.deliver_handbacks(&mut |_| {});
        };
        let second = zone.lock_completion_index(key, &BoundedSpin(0), &completion);
        let excluded = match second {
            Err(ObjectWaitError::Busy) => true,
            Err(other) => panic!("unexpected refusal: {other:?}"),
            Ok(second) => {
                // The known-bad implementation grants overlapping exclusive
                // custody. Do not run that invalid second owner's destructor.
                core::mem::forget(second);
                false
            }
        };
        drop(held);
        assert!(
            excluded,
            "completion admission acquired a live IPC queue lock"
        );
        zone.object_wait(key, &BoundedSpin(0), &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
    }

    #[test]
    fn native_service_wake_preserves_exception_and_exact_operation() {
        let zone = fixture(true);
        let record = allocate(&zone, 101);
        let record_ref = zone.record_ref(record);
        let key = ObjectWaitKey::native_service(record_ref).unwrap();
        zone.bind_object_wait(key, &SpinForever, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let operation = OperationToken::new(u64::from(record.raw()), 19).unwrap();
        {
            let queue = zone
                .object_wait(key, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            queue
                .park_owner_until(
                    queue.snapshot(),
                    record,
                    operation,
                    0,
                    OwnerEntry::Exception,
                )
                .unwrap();
        }
        assert_eq!(
            zone.record(record).resume_disposition(),
            ResumeDisposition::OwnerContinuation(OwnerEntry::Exception)
        );
        let queue = zone
            .object_wait(key, &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        let mut effects = crate::WakeEffects::default();
        let report = queue.notify_object(SLOT, &mut effects).unwrap();
        assert_eq!(report.visited, 1);
        drop(queue);
        assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(record));
        assert_eq!(
            zone.record(record).resume_disposition(),
            ResumeDisposition::OwnerContinuation(OwnerEntry::Exception)
        );
        // SAFETY: switch_in gave this fixture exclusive OnCpu custody.
        unsafe {
            let completed = zone.record(record).take_object_operation().unwrap();
            assert_eq!(completed.index(), u64::from(record.raw()));
            assert_eq!(completed.generation(), 19);
            assert!(zone.record(record).take_object_operation().is_none());
        }
    }

    /// #1467: a host request may win a running record (OnCpu ->
    /// OnCpuRequested, no queue lock) after enrollment checked its claim.
    /// The park must refuse and withdraw, not overwrite that request.
    #[test]
    fn host_request_after_admission_refuses_the_park() {
        let zone = fixture(true);
        let record = allocate(&zone, 101);
        let record_ref = zone.record_ref(record);
        assert!(
            zone.requeue_preempted(SLOT, record, &OwedPasses::new())
                .is_queued()
        );
        assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(record));
        let key = ObjectWaitKey::native_service(record_ref).unwrap();
        zone.bind_object_wait(key, &SpinForever, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let operation = OperationToken::new(u64::from(record.raw()), 23).unwrap();
        let queue = zone
            .object_wait(key, &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        let refused = queue.park_rechecked(queue.snapshot(), record, operation, || {
            assert_eq!(
                zone.claim_for_host(
                    record_ref,
                    None,
                    Handback::Control,
                    &SpinForever,
                    &|owned| {
                        let _ = owned.into_parts();
                    },
                    &OwedPasses::new()
                ),
                HostClaim::El1Held { slot: SLOT }
            );
            true
        });
        let (error, returned) = refused.unwrap_err();
        assert_eq!(error, ObjectWaitError::Occupied);
        assert_eq!(returned.generation(), 23);
        drop(queue);
        // The running owner still holds the requested record, unenrolled and
        // with no operation, so its exit can hand it to the host requester.
        assert!(matches!(
            zone.record(record).claim(),
            Claim::OnCpuRequested { slot, .. } if slot == SLOT
        ));
        assert!(zone.record(record).host_wanted());
        assert!(!zone.record(record).has_object_operation());
        let queue = zone
            .object_wait(key, &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        let report = queue
            .notify_object(SLOT, &mut crate::WakeEffects::default())
            .unwrap();
        assert_eq!(report.visited, 0);
        drop(queue);
        // Busy once, then success: the owner leaves, the host takes it, and a
        // later park from a fresh OnCpu custody enrolls normally.
        assert!(
            zone.running_record(SLOT, record)
                .is_some_and(|running| running.unswitch(&OwedPasses::new()))
        );
        assert_eq!(
            zone.claim_for_host(
                record_ref,
                None,
                Handback::Control,
                &SpinForever,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new()
            ),
            HostClaim::Claimed
        );
        assert!(zone.requeue_on(SLOT, record, &OwedPasses::new()).is_some());
        assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(record));
        let queue = zone
            .object_wait(key, &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        queue
            .park_owner_until(queue.snapshot(), record, returned, 0, OwnerEntry::Syscall)
            .unwrap();
        drop(queue);
        assert!(matches!(zone.record(record).claim(), Claim::Parked { .. }));
    }

    #[test]
    fn metadata_completion_follows_parked_record_after_slot_switch() {
        let zone = fixture(true);
        let key = ObjectWaitKey::metadata_request(17).unwrap();
        zone.bind_object_wait(key, &SpinForever, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let original = allocate(&zone, 101);
        let original_ref = zone.record_ref(original);
        let queue = zone
            .object_wait(key, &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        queue
            .park(
                queue.snapshot(),
                original,
                OperationToken::metadata_request(17).unwrap(),
            )
            .unwrap();
        drop(queue);
        let mut census = std::string::String::new();
        zone.write_census(&mut census).unwrap();
        assert!(census.contains(&std::format!(
            "zone object queue {}: generation=17",
            key.index(),
        )));
        // A different guest now occupies the executor slot. Reconciliation
        // hands that record back; it must not receive the metadata wake.
        let occupant = park(&zone, 1, 202);
        notify(&zone, 1);
        assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(occupant));
        zone.leave_guest(SLOT, &SpinForever, &OwedPasses::new());
        assert_eq!(
            zone.handback_current(SLOT, occupant),
            CurrentHandback::HandedBack
        );
        let occupant_claim = zone.record(occupant).claim();
        let queue = zone
            .object_wait(key, &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        let mut handed = Vec::new();
        let report = queue
            .notify_object_host(
                &mut |record| handed.push(record),
                &mut |_| {},
                &OwedPasses::new(),
            )
            .unwrap();
        assert_eq!(report.visited, 1);
        assert_eq!(handed.as_slice(), &[original_ref]);
        assert_eq!(zone.record(occupant).claim(), occupant_claim);
        assert_eq!(
            unsafe { zone.record(original).take_object_operation() }
                .unwrap()
                .metadata_generation(),
            Some(17)
        );
        drop(queue);
        // A later incarnation cannot alias an outstanding earlier wait.
        let next = ObjectWaitKey::metadata_request(18).unwrap();
        zone.bind_object_wait(next, &SpinForever, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        assert!(
            zone.object_wait(key, &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .is_err()
        );
    }

    /// A woken anonymous edit switched back in at its SVC, then released.
    fn switched_in_anonymous_replay(zone: &ZoneTables, tid: u64) -> RecordId {
        let key = ObjectWaitKey::address_space(0, 17).unwrap();
        zone.bind_object_wait(key, &SpinForever, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let record = allocate(zone, tid);
        let queue = zone
            .object_wait(key, &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        queue
            .park(
                queue.snapshot(),
                record,
                OperationToken::anonymous_edit(key).unwrap(),
            )
            .unwrap();
        queue
            .notify_object(SLOT, &mut WakeEffects::default())
            .unwrap();
        drop(queue);
        assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(record));
        assert_eq!(
            zone.record(record).object_operation_kind(),
            Some(OperationKind::AnonymousEdit)
        );
        record
    }

    /// #3655: the terminal release is the last owner of an unlinked
    /// anonymous-edit replay token. It retires the token with its commit and
    /// frees the record instead of requeueing a thread that will never
    /// replay its call. (The host boundary keeps it: see
    /// `anonymous_cancel_after_wake_has_no_ipc_handback`.)
    #[test]
    fn terminal_release_retires_an_unlinked_anonymous_replay_token() {
        let zone = fixture(true);
        let record = switched_in_anonymous_replay(&zone, 131);
        assert_eq!(
            zone.release_current_with(SLOT, record, &SpinForever, || true, &OwedPasses::new()),
            Some(CurrentRelease::Released)
        );
        assert_eq!(zone.slot(SLOT).current(), None);
        assert_eq!(zone.slot(SLOT).queued(), 0, "nothing is requeued");
    }

    /// A refused terminal commit retains the record exactly as it was, its
    /// replay token included: the host boundary then still requeues it.
    #[test]
    fn refused_terminal_commit_keeps_the_anonymous_replay_token() {
        let zone = fixture(true);
        let record = switched_in_anonymous_replay(&zone, 132);
        assert_eq!(
            zone.release_current_with(SLOT, record, &SpinForever, || false, &OwedPasses::new()),
            None
        );
        assert_eq!(
            zone.record(record).object_operation_kind(),
            Some(OperationKind::AnonymousEdit),
            "a refused commit must not consume the token"
        );
        assert_eq!(
            zone.release_current(SLOT, record, &SpinForever, &OwedPasses::new()),
            CurrentRelease::Requeued
        );
    }

    /// The host-home terminal release retires an unlinked replay token too.
    #[test]
    fn terminal_host_home_release_retires_an_unlinked_anonymous_replay_token() {
        let zone = fixture(true);
        let record = zone
            .current_or_new(
                SLOT,
                ThreadIdentity {
                    tid: 133,
                    serial: 133,
                    mm: MM,
                    file_table: 99,
                    generation: 1,
                    affinity_source: crate::AffinitySource::UNBOUND,
                    affinity: 0,
                    lifecycle_page: 0,
                    control_slot: 0,
                },
            )
            .unwrap();
        let key = ObjectWaitKey::address_space(0, 17).unwrap();
        // SAFETY: this test owns the unqueued host-home record exclusively.
        unsafe {
            zone.record(record)
                .restore_object_operation(OperationToken::anonymous_edit(key).unwrap())
        }
        .unwrap();
        assert!(zone.record(record).holds_custody());
        assert!(zone.release_host_home_with(SLOT, record, || true));
        assert_eq!(zone.slot(SLOT).host_record(), None);
    }

    /// #3759: the x86 contended-fault park's metadata receipt on the edit
    /// key, woken (unlinked) and switched in, not cancelled.
    fn switched_in_metadata_replay(zone: &ZoneTables, tid: u64) -> RecordId {
        let key = ObjectWaitKey::address_space(0, 17).unwrap();
        zone.bind_object_wait(key, &SpinForever, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let record = allocate(zone, tid);
        let queue = zone
            .object_wait(key, &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        queue
            .park(
                queue.snapshot(),
                record,
                OperationToken::metadata_request(0x8000_0000_0000_0011).unwrap(),
            )
            .unwrap();
        queue
            .notify_object(SLOT, &mut WakeEffects::default())
            .unwrap();
        drop(queue);
        assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(record));
        assert_eq!(
            zone.record(record).object_operation_kind(),
            Some(OperationKind::Metadata)
        );
        assert!(!zone.record(record).is_cancelled());
        record
    }

    /// #3759: the terminal release is the last owner of an unlinked metadata
    /// receipt too. Before, only a cancelled record's receipt was consumed,
    /// so a member woken before its group's close requeued here and the
    /// closing lane quarantined.
    #[test]
    fn terminal_release_retires_an_unlinked_metadata_receipt() {
        let zone = fixture(true);
        let record = switched_in_metadata_replay(&zone, 141);
        assert_eq!(
            zone.release_current_with(SLOT, record, &SpinForever, || true, &OwedPasses::new()),
            Some(CurrentRelease::Released)
        );
        assert_eq!(zone.slot(SLOT).current(), None);
        assert_eq!(zone.slot(SLOT).queued(), 0, "nothing is requeued");
    }

    /// A refused terminal commit keeps the metadata receipt, and the host
    /// boundary keeps it for the fault's replay: it requeues.
    #[test]
    fn refused_terminal_commit_and_host_boundary_keep_the_metadata_receipt() {
        let zone = fixture(true);
        let record = switched_in_metadata_replay(&zone, 142);
        assert_eq!(
            zone.release_current_with(SLOT, record, &SpinForever, || false, &OwedPasses::new()),
            None
        );
        assert_eq!(
            zone.record(record).object_operation_kind(),
            Some(OperationKind::Metadata),
            "a refused commit must not consume the receipt"
        );
        assert_eq!(
            zone.release_current(SLOT, record, &SpinForever, &OwedPasses::new()),
            CurrentRelease::Requeued
        );
        assert_eq!(
            zone.record(record).object_operation_kind(),
            Some(OperationKind::Metadata),
            "the host boundary keeps the receipt for the replay"
        );
    }

    /// A linked metadata wait belongs to its queue's waker or canceller: the
    /// terminal take refuses it and leaves the record as it was.
    #[test]
    fn terminal_take_refuses_a_linked_metadata_wait() {
        let zone = fixture(true);
        let key = ObjectWaitKey::address_space(0, 17).unwrap();
        zone.bind_object_wait(key, &SpinForever, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let record = allocate(&zone, 143);
        let queue = zone
            .object_wait(key, &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        queue
            .park(
                queue.snapshot(),
                record,
                OperationToken::metadata_request(0x11).unwrap(),
            )
            .unwrap();
        drop(queue);
        assert_eq!(zone.record(record).take_terminal_replay_operation(), None);
        assert_eq!(
            zone.record(record).object_operation_kind(),
            Some(OperationKind::Metadata)
        );
        assert_eq!(
            zone.object_queue_census(key.index()).unwrap().waiters,
            1,
            "the linked wait stays on its queue"
        );
    }

    /// The host-home terminal release retires an unlinked metadata receipt.
    #[test]
    fn terminal_host_home_release_retires_an_unlinked_metadata_receipt() {
        let zone = fixture(true);
        let record = zone
            .current_or_new(
                SLOT,
                ThreadIdentity {
                    tid: 144,
                    serial: 144,
                    mm: MM,
                    file_table: 99,
                    generation: 1,
                    affinity_source: crate::AffinitySource::UNBOUND,
                    affinity: 0,
                    lifecycle_page: 0,
                    control_slot: 0,
                },
            )
            .unwrap();
        // SAFETY: this test owns the unqueued host-home record exclusively.
        unsafe {
            zone.record(record)
                .restore_object_operation(OperationToken::metadata_request(0x11).unwrap())
        }
        .unwrap();
        assert!(zone.record(record).holds_custody());
        assert!(zone.release_host_home_with(SLOT, record, || true));
        assert_eq!(zone.slot(SLOT).host_record(), None);
    }

    #[test]
    fn anonymous_cancel_after_wake_has_no_ipc_handback() {
        let zone = fixture(true);
        let key = ObjectWaitKey::address_space(0, 17).unwrap();
        zone.bind_object_wait(key, &SpinForever, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let record = allocate(&zone, 101);
        let reference = zone.record_ref(record);
        let queue = zone
            .object_wait(key, &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        queue
            .park(
                queue.snapshot(),
                record,
                OperationToken::anonymous_edit(key).unwrap(),
            )
            .unwrap();
        queue
            .notify_object(SLOT, &mut WakeEffects::default())
            .unwrap();
        drop(queue);
        // Cancellation loses the park race: the operation is already unlinked
        // and executing, so its current slot owns terminal settlement.
        assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(record));
        assert_eq!(
            zone.claim_for_host(
                reference,
                None,
                Handback::Cancelled,
                &SpinForever,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new()
            ),
            HostClaim::El1Held { slot: SLOT }
        );
        assert_eq!(
            zone.release_current(SLOT, record, &SpinForever, &OwedPasses::new()),
            CurrentRelease::Requeued
        );
        let mut handed = Vec::new();
        assert_eq!(
            zone.take_host_wanted(SLOT, &mut |r| handed.push(r), &OwedPasses::new()),
            0,
            "an anonymous replay has no IPC authority on the host"
        );
        assert!(handed.is_empty());
        assert_eq!(zone.sweep_cancelled(SLOT, &OwedPasses::new()), 1);
        assert!(zone.live(reference).is_none());
        assert!(!zone.record(record).has_object_operation());
    }

    #[test]
    fn cancellation_preserves_operation_token_domains() {
        use spaces::notification::SpaceWaitCause;
        // Each case goes through the production host cancellation entry.
        // Include the boundaries and every reserved queue producer.
        let mut cases = std::vec![(
            "metadata",
            ObjectWaitKey::metadata_request(17).unwrap(),
            OperationToken::metadata_request(17).unwrap(),
            false
        ),];
        for cause in SpaceWaitCause::ALL {
            let key = ObjectWaitKey::address_space_cause(0, 17, cause).unwrap();
            cases.push((
                "prepared",
                key,
                OperationToken::prepared_edit(key).unwrap(),
                false,
            ));
            cases.push((
                "space",
                key,
                OperationToken::anonymous_edit(key).unwrap(),
                true,
            ));
        }
        for index in [
            1,
            ADDRESS_SPACE_WAIT_BASE,
            ADDRESS_SPACE_WAIT_BASE + 1,
            ORIGINAL_OBJECT_WAIT_QUEUES,
            RESERVATION_POOL_WAIT_INDEX,
            IPC_OPERATION_SLOT_WAIT_INDEX,
            ORIGINAL_OBJECT_WAIT_QUEUES - 1,
            DELEGATED_FILE_WAIT_BASE,
            NATIVE_SERVICE_WAIT_BASE,
            MEMBER_RELEASE_WAIT_BASE,
            OBJECT_WAIT_QUEUES,
        ] {
            // Adapter token values must not acquire anonymous retirement just
            // because their numeric index lies above the MM queues.
            let key = ObjectWaitKey::metadata_request(17).unwrap();
            cases.push((
                "other",
                key,
                OperationToken::new(index as u64, 17).unwrap(),
                false,
            ));
        }
        for (kind, key, operation, anonymous) in cases {
            let zone = fixture(false);
            zone.bind_object_wait(key, &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
            let id = allocate(&zone, 1);
            let reference = zone.record_ref(id);
            let identity = operation.identity();
            let guard = zone
                .object_wait(key, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            guard.park(guard.snapshot(), id, operation).unwrap();
            drop(guard);
            assert_eq!(
                zone.claim_for_host(
                    reference,
                    None,
                    Handback::Cancelled,
                    &SpinForever,
                    &|owned| {
                        let _ = owned.into_parts();
                    },
                    &OwedPasses::new()
                ),
                if anonymous {
                    HostClaim::Stale
                } else {
                    HostClaim::Claimed
                },
                "{kind}: {identity:?}"
            );
            if anonymous {
                assert!(zone.live(reference).is_none());
                assert!(!zone.record(id).has_object_operation());
            } else {
                assert!(zone.live(reference).is_some());
                // Cancellation leaves non-anonymous receipts in host custody.
                let retained = unsafe { zone.record(id).take_object_operation() }.unwrap();
                assert_eq!(retained.identity(), identity, "{kind}");
            }
            assert_eq!(zone.record(id).object.queue.load(Ordering::Acquire), 0);
        }
        let zone = fixture(false);
        let id = allocate(&zone, 1);
        let reference = zone.record_ref(id);
        assert_eq!(
            zone.claim_for_host(
                reference,
                None,
                Handback::Cancelled,
                &SpinForever,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new()
            ),
            HostClaim::Stale
        );
        assert!(zone.live(reference).is_none());
        assert!(!zone.record(id).has_object_operation());
    }

    #[test]
    fn metadata_wait_cancellation_unlinks_its_reserved_queue() {
        let zone = fixture(false);
        let key = ObjectWaitKey::metadata_request(1).unwrap();
        zone.bind_object_wait(key, &SpinForever, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let record = allocate(&zone, 1);
        let queue = zone
            .object_wait(key, &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        queue
            .park(
                queue.snapshot(),
                record,
                OperationToken::metadata_request(1).unwrap(),
            )
            .unwrap();
        drop(queue);
        assert_eq!(
            zone.claim_for_host(
                zone.record_ref(record),
                None,
                Handback::Control,
                &SpinForever,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new()
            ),
            HostClaim::Claimed
        );
        let queue = zone
            .object_wait(key, &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        assert_eq!(
            queue
                .notify_object_host(
                    &mut |_| panic!("cancelled metadata record woke"),
                    &mut |_| {},
                    &OwedPasses::new()
                )
                .unwrap()
                .visited,
            0
        );
    }

    fn key(index: u32) -> ObjectWaitKey {
        ObjectWaitKey::new(index, 1).unwrap()
    }

    fn allocate(zone: &ZoneTables, tid: u64) -> RecordId {
        zone.alloc_record(ThreadIdentity {
            tid,
            serial: tid,
            mm: MM,
            file_table: 99,
            generation: 1,
            affinity_source: crate::AffinitySource::UNBOUND,
            affinity: 0,
            lifecycle_page: 0,
            control_slot: 0,
        })
        .unwrap()
    }

    fn park(zone: &ZoneTables, index: u32, tid: u64) -> RecordId {
        let record = allocate(zone, tid);
        let guard = zone
            .object_wait(key(index), &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        guard
            .park(
                guard.snapshot(),
                record,
                OperationToken::new(tid, 1).unwrap(),
            )
            .unwrap();
        record
    }

    fn notify(zone: &ZoneTables, index: u32) -> (HostObjectWakeReport, Vec<RecordId>) {
        let mut handed = Vec::with_capacity(64);
        let guard = zone
            .object_wait(key(index), &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        let report = guard
            .notify_object_host(&mut |r| handed.push(r.id), &mut |_| {}, &OwedPasses::new())
            .unwrap();
        (report, handed)
    }

    #[test]
    fn ipc_operation_slot_source_is_bound_before_admission() {
        let zone = fixture(false);
        let generation = core::num::NonZeroU64::new(42).unwrap();
        let completion = |owned: OwnedObjectWakeEffects<'_>| {
            let _ = owned.into_parts();
        };
        assert!(matches!(
            zone.ipc_operation_slot_source(generation, &completion),
            Err(ObjectWaitError::Stale)
        ));
        zone.bind_ipc_operation_slots(generation, &SpinForever, &completion)
            .unwrap();
        let key = ObjectWaitKey::ipc_operation_slots(generation);
        assert!(key.index() as usize >= ZONE_RECORDS);
        assert_ne!(key, ObjectWaitKey::reservation_pool(generation));
        let before = zone.object_queue_census(key.index()).unwrap().epoch;
        let held = zone
            .lock_completion_index(key, &BoundedSpin(0), &completion)
            .unwrap();
        assert!(
            zone.ipc_operation_slot_source(generation, &completion)
                .is_ok()
        );
        // A foreign arena must fail closed even while the queue is locked.
        zone.notify_ipc_operation_slot_release(
            core::num::NonZeroU64::new(43).unwrap(),
            Waker::Host,
            &completion,
        );
        drop(held);
        assert_eq!(zone.object_queue_census(key.index()).unwrap().epoch, before);
        assert!(
            zone.ipc_operation_slot_source(generation, &completion)
                .is_ok()
        );
    }

    #[test]
    fn ipc_operation_slot_release_before_enrollment_cannot_park_stale_probe() {
        let zone = fixture(true);
        let generation = core::num::NonZeroU64::new(42).unwrap();
        let completion = |owned: OwnedObjectWakeEffects<'_>| {
            let _ = owned.into_parts();
        };
        zone.bind_ipc_operation_slots(generation, &SpinForever, &completion)
            .unwrap();
        let source = zone
            .ipc_operation_slot_source(generation, &completion)
            .unwrap();
        let ticket = source.reserve();
        let before = source.observe();
        zone.notify_ipc_operation_slot_release(generation, Waker::Host, &completion);
        let record = allocate(&zone, 408);
        let operation = OperationToken::new(408, 1).unwrap();
        let expected = operation.identity();
        let (error, operation) = ticket
            .park_host_rechecked(before, record, operation, &completion, || true)
            .unwrap_err();
        assert_eq!(error, ObjectWaitError::Changed);
        assert_eq!(operation.identity(), expected);
        assert_eq!(
            zone.object_queue_census(source.reserve().key().index())
                .unwrap()
                .waiters,
            0
        );
        assert!(!zone.record(record).has_object_operation());
    }

    #[test]
    fn ipc_operation_slot_release_under_queue_contention_is_delivered_once() {
        use std::cell::Cell;
        let zone = fixture(true);
        let generation = core::num::NonZeroU64::new(42).unwrap();
        let key = ObjectWaitKey::ipc_operation_slots(generation);
        let delivered = Cell::new(0);
        let completion = |owned: OwnedObjectWakeEffects<'_>| {
            assert!(!zone.object_queue_census(key.index()).unwrap().locked);
            let _ = owned.deliver_handbacks(&mut |_| panic!("available slot"));
            delivered.set(delivered.get() + 1);
        };
        zone.bind_ipc_operation_slots(generation, &SpinForever, &completion)
            .unwrap();
        let source = zone
            .ipc_operation_slot_source(generation, &completion)
            .unwrap();
        let before = source.observe();
        let record = allocate(&zone, 409);
        let operation = OperationToken::new(409, 1).unwrap();
        let identity = operation.identity();
        let guard = zone
            .object_wait_with_completion(key, &BoundedSpin(0), &completion)
            .unwrap();
        guard.park(before, record, operation).unwrap();
        zone.notify_ipc_operation_slot_release(generation, Waker::El1 { slot: SLOT }, &completion);
        assert_eq!(
            delivered.get(),
            0,
            "release never waits for the queue holder"
        );
        assert_ne!(source.observe(), before);
        drop(guard);
        assert_eq!(delivered.get(), 1);
        assert!(matches!(zone.record(record).claim(), Claim::Queued { .. }));
        assert_eq!(
            zone.record(record).object.operation.load(Ordering::Acquire),
            identity.index
        );
        assert_eq!(
            zone.record(record)
                .object
                .operation_generation
                .load(Ordering::Acquire),
            identity.generation
        );
    }

    #[test]
    fn completion_held_queue_publication_advances_epoch_and_holder_delivers() {
        use std::cell::Cell;
        let zone = fixture(true);
        let key = ObjectWaitKey::new(3, 11).unwrap();
        let delivered = Cell::new(0);
        let completion = |owned: OwnedObjectWakeEffects<'_>| {
            assert!(!zone.object_queue_census(key.index()).unwrap().locked);
            let (_, effects) =
                owned.deliver_handbacks(&mut |_| panic!("available slot should queue"));
            assert!(effects.queued_own);
            delivered.set(delivered.get() + 1);
        };
        zone.bind_object_wait_with_completion(key, &BoundedSpin(0), &completion)
            .unwrap();
        assert!(matches!(
            zone.object_wait(key, &BoundedSpin(0), &|owned| {
                let _ = owned.into_parts();
            }),
            Err(ObjectWaitError::Occupied)
        ));
        let ticket = zone
            .admit_object_notification(key, &BoundedSpin(0), &completion)
            .unwrap();
        let record = allocate(&zone, 401);
        let guard = zone
            .object_wait_with_completion(key, &BoundedSpin(0), &completion)
            .unwrap();
        let snapshot = guard.snapshot();
        guard
            .park(snapshot, record, OperationToken::new(401, 11).unwrap())
            .unwrap();
        ticket.publish(Waker::El1 { slot: SLOT }, &completion);
        assert_eq!(
            delivered.get(),
            0,
            "publication must return while queue remains held"
        );
        assert!(zone.object_queue_census(key.index()).unwrap().epoch > snapshot.epoch);
        let other = allocate(&zone, 402);
        assert!(matches!(
            guard.park(snapshot, other, OperationToken::new(402, 11).unwrap()),
            Err((ObjectWaitError::Changed, _))
        ));
        drop(guard);
        assert_eq!(delivered.get(), 1);
        assert_eq!(zone.object_queue_census(key.index()).unwrap().waiters, 0);
        assert!(matches!(zone.record(record).claim(), Claim::Queued { .. }));
        zone.free_record(other);
    }

    #[test]
    fn completion_admission_blocks_rebind_and_rejects_stale_incarnation() {
        let zone = fixture(false);
        let old = ObjectWaitKey::new(3, 11).unwrap();
        let new = ObjectWaitKey::new(3, 12).unwrap();
        let completion = |owned: OwnedObjectWakeEffects<'_>| {
            let _ = owned.into_parts();
        };
        zone.bind_object_wait_with_completion(old, &BoundedSpin(0), &completion)
            .unwrap();
        let ticket = zone
            .admit_object_notification(old, &BoundedSpin(0), &completion)
            .unwrap();
        assert_eq!(
            zone.bind_object_wait_with_completion(new, &BoundedSpin(0), &completion),
            Err(ObjectWaitError::Occupied)
        );
        let guard = zone
            .object_wait_with_completion(old, &BoundedSpin(0), &completion)
            .unwrap();
        ticket.publish(Waker::El1 { slot: SLOT }, &completion);
        assert_eq!(
            zone.bind_object_wait_with_completion(new, &BoundedSpin(0), &completion),
            Err(ObjectWaitError::Busy)
        );
        drop(guard);
        zone.bind_object_wait_with_completion(new, &BoundedSpin(0), &completion)
            .unwrap();
        assert!(matches!(
            zone.admit_object_notification(old, &BoundedSpin(0), &completion),
            Err(ObjectWaitError::Stale)
        ));
        assert_eq!(
            zone.object_queue_census(new.index()).unwrap().generation,
            12
        );
    }

    #[test]
    fn admission_post_link_gap_keeps_record_unreusable_until_original_post() {
        let zone = fixture(true);
        let key = ObjectWaitKey::new(3, 11).unwrap();
        let delivered = core::cell::RefCell::new(Vec::new());
        let complete = |effects: OwnedObjectWakeEffects<'_>| {
            let _ = effects.deliver_handbacks(&mut |r| delivered.borrow_mut().push(r));
        };
        zone.bind_object_wait_with_completion(key, &BoundedSpin(0), &complete)
            .unwrap();
        let source = zone
            .admit_object_notification(key, &BoundedSpin(0), &complete)
            .unwrap()
            .into_source();
        let guard = zone
            .object_wait_with_completion(key, &BoundedSpin(0), &complete)
            .unwrap();
        let record = allocate(&zone, 503);
        let prior = allocate(&zone, 504);
        source
            .reserve()
            .defer_admission_with(
                prior,
                OperationToken::new(504, 11).unwrap(),
                &complete,
                || {},
            )
            .unwrap();
        source
            .reserve()
            .defer_admission_with_hooks(
                record,
                OperationToken::new(503, 11).unwrap(),
                &complete,
                || {},
                || {
                    drop(guard);
                    assert!(
                        matches!(zone.record(record).claim(), Claim::Transferring { .. }),
                        "linked record must remain unreusable before its original pending post"
                    );
                    assert!(!delivered.borrow().contains(&zone.record_ref(record)));
                },
            )
            .unwrap();
        assert_eq!(
            delivered.borrow().iter().filter(|r| r.id == record).count(),
            1
        );
        assert_eq!(
            unsafe { zone.record(record).take_object_operation() }
                .unwrap()
                .index(),
            503
        );
    }

    #[test]
    fn admission_inherited_post_and_reuse_reaches_exact_linear_release_bound() {
        use std::sync::mpsc;
        use std::time::Duration;
        for n in [1, 4, 16] {
            let zone = fixture(true);
            let key = ObjectWaitKey::new(3, 11).unwrap();
            let delivered = std::sync::Mutex::new(Vec::new());
            let complete = |effects: OwnedObjectWakeEffects<'_>| {
                let _ = effects.deliver_handbacks(&mut |r| delivered.lock().unwrap().push(r));
            };
            zone.bind_object_wait_with_completion(key, &BoundedSpin(0), &complete)
                .unwrap();
            let source = zone
                .admit_object_notification(key, &BoundedSpin(0), &complete)
                .unwrap()
                .into_source();
            let old_guard = zone
                .object_wait_with_completion(key, &BoundedSpin(0), &complete)
                .unwrap();
            let seed = allocate(&zone, 600);
            source
                .reserve()
                .defer_admission_with(
                    seed,
                    OperationToken::new(600, 11).unwrap(),
                    &complete,
                    || {},
                )
                .unwrap();
            let records = (0..n).map(|i| allocate(&zone, 601 + i)).collect::<Vec<_>>();
            std::thread::scope(|scope| {
                let mut controls = Vec::new();
                for (i, record) in records.iter().copied().enumerate() {
                    let (linked_tx, linked_rx) = mpsc::channel();
                    let (post_tx, post_rx) = mpsc::channel();
                    let (go_tx, go_rx) = mpsc::channel();
                    let (reuse_tx, reuse_rx) = mpsc::channel();
                    let (done_tx, done_rx) = mpsc::channel();
                    let source = &source;
                    let zone = &zone;
                    let complete = &complete;
                    scope.spawn(move || {
                        let publisher_complete = |effects: OwnedObjectWakeEffects<'_>| {
                            let _ = effects.deliver_handbacks(&mut |r| {
                                assert_eq!(r.id, record);
                                post_tx.send(()).unwrap();
                                reuse_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                                assert!(
                                    unsafe { zone.record(record).take_object_operation() }
                                        .is_some()
                                );
                                zone.free_record(record);
                                let reused = allocate(zone, 1000 + i as u64);
                                assert_eq!(
                                    reused, record,
                                    "same physical record is recycled only after original post"
                                );
                                source
                                    .reserve()
                                    .defer_admission_with(
                                        reused,
                                        OperationToken::new(1000 + i as u64, 12).unwrap(),
                                        complete,
                                        || {},
                                    )
                                    .unwrap();
                                done_tx.send(()).unwrap();
                            });
                        };
                        source
                            .reserve()
                            .defer_admission_with_hooks(
                                record,
                                OperationToken::new(601 + i as u64, 11).unwrap(),
                                &publisher_complete,
                                || {},
                                || {
                                    linked_tx.send(()).unwrap();
                                    go_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                                },
                            )
                            .unwrap();
                    });
                    linked_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                    controls.push((go_tx, post_rx, reuse_tx, done_rx));
                }
                drop(old_guard);
                assert_eq!(
                    delivered.lock().unwrap().len(),
                    1,
                    "only completed seed can return"
                );
                for record in &records {
                    assert!(matches!(
                        zone.record(*record).claim(),
                        Claim::Transferring { .. }
                    ));
                }
                let guard = core::mem::ManuallyDrop::new(
                    zone.object_wait_with_completion(key, &BoundedSpin(0), &complete)
                        .unwrap(),
                );
                let mut pass = 0;
                guard.release_with(|| {
                    if pass == 0 {
                        source.reserve().publish(Waker::Host, &complete);
                    } else if pass <= 2 * n as usize {
                        let (go, posted, reuse, done) = &controls[(pass - 1) / 2];
                        if pass % 2 == 1 {
                            go.send(()).unwrap();
                            posted.recv_timeout(Duration::from_secs(5)).unwrap();
                        } else {
                            reuse.send(()).unwrap();
                            done.recv_timeout(Duration::from_secs(5)).unwrap();
                        }
                    }
                    pass += 1;
                });
                assert_eq!(
                    pass - 1,
                    2 * n as usize + 1,
                    "N inherited posts + N new admissions + one sticky resource edge"
                );
                assert_eq!(delivered.lock().unwrap().len(), n as usize + 1);
            });
        }
    }

    #[test]
    fn admission_guest_handback_also_waits_for_original_pending_post() {
        let zone = fixture(true);
        let key = ObjectWaitKey::new(3, 11).unwrap();
        let complete = |effects: OwnedObjectWakeEffects<'_>| {
            let (_, work, _) = effects.defer_handbacks();
            assert_eq!(work, WakeEffects::default());
        };
        zone.bind_object_wait_with_completion(key, &BoundedSpin(0), &complete)
            .unwrap();
        let source = zone
            .admit_object_notification(key, &BoundedSpin(0), &complete)
            .unwrap()
            .into_source();
        let guard = zone
            .object_wait_with_completion(key, &BoundedSpin(0), &complete)
            .unwrap();
        let first = allocate(&zone, 510);
        let second = allocate(&zone, 511);
        source
            .reserve()
            .defer_admission_with(
                first,
                OperationToken::new(510, 11).unwrap(),
                &complete,
                || {},
            )
            .unwrap();
        let mut handed = Vec::new();
        source
            .reserve()
            .defer_admission_with_hooks(
                second,
                OperationToken::new(511, 11).unwrap(),
                &complete,
                || {},
                || {
                    drop(guard);
                    zone.take_completion_handbacks(&BoundedSpin(0), &mut |r| handed.push(r));
                    assert_eq!(handed, [zone.record_ref(first)]);
                    assert!(matches!(
                        zone.record(second).claim(),
                        Claim::Transferring { .. }
                    ));
                },
            )
            .unwrap();
        zone.take_completion_handbacks(&BoundedSpin(0), &mut |r| handed.push(r));
        assert_eq!(handed, [zone.record_ref(first), zone.record_ref(second)]);
    }

    #[test]
    fn admission_chain_geometry_appends_exactly_one_queue_per_object() {
        assert_eq!(
            core::mem::size_of::<crate::completion_queue::CompletionQueue>(),
            16
        );
        assert_eq!(
            core::mem::offset_of!(ZoneTables, native_host_ready_waits),
            core::mem::offset_of!(ZoneTables, ipc_lock_release_waits)
                + core::mem::size_of::<ObjectQueue>() * ipc_release::IPC_LOCK_RELEASE_QUEUES
        );
        assert_eq!(
            core::mem::offset_of!(ZoneTables, object_admission_handbacks),
            core::mem::offset_of!(ZoneTables, native_host_ready_waits)
                + core::mem::size_of::<ObjectQueue>() * crate::ZONE_RECORDS
        );
        assert_eq!(
            core::mem::offset_of!(ZoneTables, delegated_host_pending)
                - core::mem::offset_of!(ZoneTables, object_admission_handbacks),
            16 * OBJECT_WAIT_QUEUES
        );
        assert_eq!(ADDRESS_SPACE_WAIT_BASE, 1 + 2 * IPC_OBJECT_CAPACITY);
        assert_eq!(DELEGATED_FILE_WAIT_QUEUES.div_ceil(64), 2);
    }

    #[test]
    fn admission_late_link_and_cancel_keep_exact_transfer_until_producer_finishes() {
        let zone = fixture(true);
        let key = ObjectWaitKey::new(3, 11).unwrap();
        let delivered = std::sync::Mutex::new(Vec::new());
        let complete = |owned: OwnedObjectWakeEffects<'_>| {
            assert_eq!(
                zone.object_queue(key.index as usize)
                    .lock
                    .load(Ordering::SeqCst),
                0
            );
            let _ = owned.deliver_handbacks(&mut |r| delivered.lock().unwrap().push(r));
        };
        zone.bind_object_wait_with_completion(key, &BoundedSpin(0), &complete)
            .unwrap();
        let source = zone
            .admit_object_notification(key, &BoundedSpin(0), &complete)
            .unwrap()
            .into_source();
        let guard = zone
            .object_wait_with_completion(key, &BoundedSpin(0), &complete)
            .unwrap();
        let first = allocate(&zone, 501);
        let second = allocate(&zone, 502);
        source
            .reserve()
            .defer_admission_with(
                first,
                OperationToken::new(501, 11).unwrap(),
                &complete,
                || {},
            )
            .unwrap();
        let exchanged = Barrier::new(2);
        let release_link = Barrier::new(2);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                source
                    .reserve()
                    .defer_admission_with(
                        second,
                        OperationToken::new(502, 11).unwrap(),
                        &complete,
                        || {
                            exchanged.wait();
                            release_link.wait();
                        },
                    )
                    .unwrap();
            });
            exchanged.wait();
            drop(guard); // A missing MPSC link never spins or reclaims its preceding record.
            assert!(delivered.lock().unwrap().is_empty());
            assert!(matches!(
                zone.record(first).claim(),
                Claim::Transferring { .. }
            ));
            assert_eq!(
                zone.claim_for_host(
                    zone.record_ref(first),
                    None,
                    Handback::Cancelled,
                    &BoundedSpin(0),
                    &|owned| {
                        let _ = owned.into_parts();
                    },
                    &OwedPasses::new()
                ),
                HostClaim::Deferred
            );
            release_link.wait();
        });
        let mut actual = delivered
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.id.raw())
            .collect::<Vec<_>>();
        actual.sort_unstable();
        let mut expected = [first.raw(), second.raw()];
        expected.sort_unstable();
        assert_eq!(actual, expected);
        assert_eq!(zone.record(first).handback(), Some(Handback::Cancelled));
        assert_eq!(zone.record(second).handback(), Some(Handback::Resumed));
        for (record, expected) in [(first, 501), (second, 502)] {
            assert_eq!(
                unsafe { zone.record(record).take_object_operation() }
                    .unwrap()
                    .index(),
                expected
            );
            assert!(unsafe { zone.record(record).take_object_operation() }.is_none());
            zone.free_record(record);
        }
        assert_eq!(
            zone.object_queue(key.index as usize)
                .publishers
                .load(Ordering::Acquire),
            1
        );
        assert_eq!(
            zone.notification_snapshot(key).revision(),
            1,
            "queue admission never publishes resource readiness"
        );
    }

    #[test]
    fn admission_unlock_work_is_bounded_by_retained_records_not_notifications() {
        let zone = fixture(true);
        let key = ObjectWaitKey::new(3, 11).unwrap();
        let delivered = core::cell::RefCell::new(Vec::new());
        let complete = |owned: OwnedObjectWakeEffects<'_>| {
            assert_eq!(
                zone.object_queue(key.index as usize)
                    .lock
                    .load(Ordering::SeqCst),
                0
            );
            let _ = owned.deliver_handbacks(&mut |r| delivered.borrow_mut().push(r));
        };
        zone.bind_object_wait_with_completion(key, &BoundedSpin(0), &complete)
            .unwrap();
        let source = zone
            .admit_object_notification(key, &BoundedSpin(0), &complete)
            .unwrap()
            .into_source();
        let guard = core::mem::ManuallyDrop::new(
            zone.object_wait_with_completion(key, &BoundedSpin(0), &complete)
                .unwrap(),
        );
        let n = 256;
        let records = (1..=n).map(|tid| allocate(&zone, tid)).collect::<Vec<_>>();
        let mut passes = 0;
        // This is the actual Drop transaction, with an injected competing
        // publication at its drain-to-unlock edge; ManuallyDrop avoids double unlock.
        guard.release_with(|| {
            assert!(delivered.borrow().is_empty());
            for _ in 0..16 {
                source.reserve().publish(Waker::Host, &complete);
            }
            if let Some(record) = records.get(passes) {
                source
                    .reserve()
                    .defer_admission_with(
                        *record,
                        OperationToken::new(record.raw().into(), 11).unwrap(),
                        &complete,
                        || {},
                    )
                    .unwrap();
            }
            passes += 1;
        });
        assert_eq!(
            passes,
            n as usize + 1,
            "repeated notify bit adds no retries after its one transition"
        );
        assert_eq!(delivered.borrow().len(), n as usize);
        for record in records {
            assert!(unsafe { zone.record(record).take_object_operation() }.is_some());
            zone.free_record(record);
        }
        assert_eq!(
            zone.object_queue(key.index as usize)
                .publishers
                .load(Ordering::Acquire),
            1
        );
    }

    #[test]
    fn completion_host_operation_never_enters_available_guest_executor() {
        for waker in [Waker::Host, Waker::El1 { slot: SLOT }] {
            let zone = fixture(true);
            let key = ObjectWaitKey::new(3, 11).unwrap();
            let delivered = std::cell::RefCell::new(Vec::new());
            let complete = |owned: OwnedObjectWakeEffects<'_>| {
                let (_, effects) =
                    owned.deliver_handbacks(&mut |record| delivered.borrow_mut().push(record));
                assert!(!effects.queued_own);
            };
            zone.bind_object_wait_with_completion(key, &BoundedSpin(0), &complete)
                .unwrap();
            let source = zone
                .admit_object_notification(key, &BoundedSpin(0), &complete)
                .unwrap();
            let record = allocate(&zone, 403);
            {
                let guard = zone
                    .object_wait_with_completion(key, &BoundedSpin(0), &complete)
                    .unwrap();
                guard
                    .park_host_rechecked(
                        guard.snapshot(),
                        record,
                        OperationToken::new(403, 11).unwrap(),
                        || true,
                    )
                    .unwrap();
            }
            source.publish(waker, &complete);
            assert_eq!(*delivered.borrow(), [zone.record_ref(record)]);
            assert_eq!(zone.slot(SLOT).queued(), 0);
            let rec = zone.record(record);
            assert!(matches!(rec.claim(), Claim::Host { .. }));
            assert!(rec.object_host_continuation());
            assert!(!rec.object_wait_expired());
            assert_eq!(unsafe { rec.take_object_operation() }.unwrap().index(), 403);
            assert!(unsafe { rec.take_object_operation() }.is_none());
        }
    }

    #[test]
    fn completion_held_slot_transfers_exact_saved_operation_to_host_boundary() {
        for held in [false, true] {
            let zone = fixture(true);
            let key = ObjectWaitKey::new(3, 11).unwrap();
            let completion = |owned: OwnedObjectWakeEffects<'_>| {
                let (_, _, deferred) = owned.defer_handbacks();
                assert!(deferred);
            };
            zone.bind_object_wait_with_completion(key, &BoundedSpin(0), &completion)
                .unwrap();
            let ticket = zone
                .admit_object_notification(key, &BoundedSpin(0), &completion)
                .unwrap();
            let record = allocate(&zone, 403);
            // SAFETY: unpublished fixture record is exclusively owned here.
            unsafe {
                let context = zone.record(record).ctx_mut();
                context.pc = 0x1000;
                context.x[8] = 215;
                context.x[0] = 0x4000;
            }
            {
                let guard = zone
                    .object_wait_with_completion(key, &BoundedSpin(0), &completion)
                    .unwrap();
                guard
                    .park(
                        guard.snapshot(),
                        record,
                        OperationToken::new(403, 11).unwrap(),
                    )
                    .unwrap();
            }
            let held_passes = OwedPasses::new();
            let slot = if held {
                Some(zone.slot_lock(SLOT, &BoundedSpin(0), &held_passes).unwrap())
            } else {
                zone.leave_guest(SLOT, &SpinForever, &OwedPasses::new());
                zone.drive(SLOT, 999, &OwedPasses::new()); // Original waker executor was detached/replaced.
                None
            };
            ticket.publish(Waker::El1 { slot: SLOT }, &completion);
            assert!(matches!(
                zone.record(record).claim(),
                Claim::Transferring { .. }
            ));
            assert_eq!(zone.object_queue_census(key.index()).unwrap().waiters, 0);
            drop(slot);
            let mut delivered = Vec::new();
            zone.take_completion_handbacks(&SpinForever, &mut |r| delivered.push(r));
            assert_eq!(delivered, [zone.record_ref(record)]);
            assert!(matches!(zone.record(record).claim(), Claim::Host { .. }));
            assert_eq!(zone.record(record).handback(), Some(Handback::Resumed));
            // SAFETY: boundary now owns this exact Host record and operation.
            let rec = zone.record(record);
            assert_eq!(unsafe { rec.ctx_mut() }.pc, 0x1000);
            assert_eq!(unsafe { rec.take_object_operation() }.unwrap().index(), 403);
        }
    }

    #[test]
    fn completion_internal_cancel_unlink_delivers_pending_wake_after_unlock() {
        use std::cell::Cell;
        let zone = fixture(true);
        let key = ObjectWaitKey::new(3, 11).unwrap();
        let delivered = Cell::new(false);
        let completion = |owned: OwnedObjectWakeEffects<'_>| {
            assert!(!zone.object_queue_census(key.index()).unwrap().locked);
            let _ = owned.deliver_handbacks(&mut |_| {});
            delivered.set(true);
        };
        struct Venue<'a>(&'a dyn Fn(OwnedObjectWakeEffects));
        impl LockWait for Venue<'_> {
            fn wait(&self, _: u32) -> bool {
                false
            }
            fn complete_object_wake(&self, _: &ZoneTables, effects: OwnedObjectWakeEffects) {
                (self.0)(effects);
            }
        }
        zone.bind_object_wait_with_completion(key, &BoundedSpin(0), &completion)
            .unwrap();
        let ticket = zone
            .admit_object_notification(key, &BoundedSpin(0), &completion)
            .unwrap();
        let cancelled = allocate(&zone, 404);
        let other = allocate(&zone, 405);
        let guard = zone
            .object_wait_with_completion(key, &BoundedSpin(0), &completion)
            .unwrap();
        guard
            .park(
                guard.snapshot(),
                cancelled,
                OperationToken::new(404, 11).unwrap(),
            )
            .unwrap();
        guard
            .park(
                guard.snapshot(),
                other,
                OperationToken::new(405, 11).unwrap(),
            )
            .unwrap();
        let transfer = zone
            .begin_host_transfer(zone.record_ref(cancelled), zone.record(cancelled).claim())
            .unwrap();
        assert_eq!(
            zone.claim_for_host(
                zone.record_ref(cancelled),
                None,
                Handback::Cancelled,
                &Venue(&completion),
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new()
            ),
            HostClaim::Deferred
        );
        ticket.publish(Waker::El1 { slot: SLOT }, &completion);
        // Leave the already pending queue unlocked for internal cleanup; the
        // exact host transfer, not a queue observer, must supply delivery.
        core::mem::forget(guard);
        zone.object_queue(key.index as usize)
            .lock
            .store(NOTIFY_PENDING, Ordering::Release);
        let ready = transfer.finish(&Venue(&completion), &completion).unwrap();
        assert_eq!(ready, zone.record_ref(cancelled));
        assert_eq!(zone.record(cancelled).handback(), Some(Handback::Cancelled));
        assert!(delivered.get());
        assert!(matches!(zone.record(other).claim(), Claim::Queued { .. }));
        assert_eq!(zone.object_queue_census(key.index()).unwrap().waiters, 0);
    }

    #[test]
    fn completion_publication_unlock_races_always_deliver() {
        use std::sync::atomic::AtomicUsize;
        let zone = fixture(true);
        let key = ObjectWaitKey::new(3, 11).unwrap();
        let deliveries = AtomicUsize::new(0);
        let completion = |owned: OwnedObjectWakeEffects<'_>| {
            let _ = owned.deliver_handbacks(&mut |_| {});
            deliveries.fetch_add(1, Ordering::SeqCst);
        };
        zone.bind_object_wait_with_completion(key, &SpinForever, &completion)
            .unwrap();
        for tid in 500..564 {
            let ticket = zone
                .admit_object_notification(key, &SpinForever, &completion)
                .unwrap();
            let record = allocate(&zone, tid);
            let guard = zone
                .object_wait_with_completion(key, &SpinForever, &completion)
                .unwrap();
            guard
                .park(
                    guard.snapshot(),
                    record,
                    OperationToken::new(tid, 11).unwrap(),
                )
                .unwrap();
            let barrier = Barrier::new(2);
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    barrier.wait();
                    ticket.publish(Waker::El1 { slot: SLOT }, &completion);
                });
                barrier.wait();
                drop(guard);
            });
            assert_eq!(zone.object_queue_census(key.index()).unwrap().waiters, 0);
            assert!(matches!(zone.record(record).claim(), Claim::Queued { .. }));
        }
        assert_eq!(deliveries.load(Ordering::SeqCst), 64);
    }

    #[test]
    fn el1_ipc_wait_unplaceable_wake_keeps_owned_operation_runnable() {
        let zone = fixture(true);
        let record = zone
            .alloc_record(ThreadIdentity {
                tid: 202,
                serial: 202,
                mm: MM + 1, // No open address space or other admissible slot.
                file_table: 202,
                generation: 1,
                affinity_source: crate::AffinitySource::UNBOUND,
                affinity: 0,
                lifecycle_page: 0,
                control_slot: 0,
            })
            .unwrap();
        let guard = zone
            .object_wait(key(1), &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        guard
            .park(
                guard.snapshot(),
                record,
                OperationToken::new(202, 1).unwrap(),
            )
            .unwrap();
        assert_eq!(zone.placement(record, SLOT), None);
        let mut effects = WakeEffects::default();
        let report = guard.notify_object(SLOT, &mut effects).unwrap();
        assert_eq!(report.queued, 1, "readiness must retain runnable ownership");
        assert_eq!(report.deferred, 0);
        assert!(effects.queued_own && effects.misplaced);
        assert!(matches!(zone.record(record).claim(), Claim::Queued { slot, .. } if slot == SLOT));
        assert!(zone.record(record).has_object_operation());
        assert_eq!(zone.record(record).object.queue.load(Ordering::Acquire), 0);
    }

    #[test]
    fn el1_ipc_wait_host_wake_scales_and_preserves_operation() {
        for n in [1, 8, 64] {
            let zone = fixture(true);
            for tid in 1..=128 {
                park(&zone, 2, tid);
            }
            for tid in 129..129 + n {
                park(&zone, 1, tid);
            }
            let (report, handed) = notify(&zone, 1);
            assert_eq!(report.visited, n as u32);
            assert_eq!(report.queued, n as u32);
            assert_eq!(report.handed, 0);
            assert!(handed.is_empty());
            assert_eq!(
                zone.counters
                    .host_service_placements
                    .load(Ordering::Relaxed),
                0
            );
            for _ in 0..n {
                let switched = zone.switch_in_full(SLOT, &OwedPasses::new()).unwrap();
                assert_eq!(switched.result(), None);
                let rec = zone.record(switched.record());
                // SAFETY: the test owns the switched-in context.
                assert_eq!(
                    unsafe { rec.take_object_operation() }.unwrap().index(),
                    rec.identity().tid
                );
                assert_eq!(
                    zone.release_current(SLOT, switched.record(), &SpinForever, &OwedPasses::new()),
                    crate::CurrentRelease::Released
                );
            }
            assert_eq!(notify(&zone, 1).0.visited, 0);
        }
    }

    #[test]
    fn el1_ipc_wait_host_wake_closes_concurrent_enroll_gap() {
        let zone = fixture(true);
        let snapshot = zone
            .object_wait(key(1), &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap()
            .snapshot();
        let barrier = Barrier::new(2);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                notify(&zone, 1);
                barrier.wait();
            });
            barrier.wait();
            let record = allocate(&zone, 1);
            let guard = zone
                .object_wait(key(1), &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            let (error, operation) = guard
                .park(snapshot, record, OperationToken::new(1, 1).unwrap())
                .unwrap_err();
            assert_eq!(error, ObjectWaitError::Changed);
            guard.park(guard.snapshot(), record, operation).unwrap();
        });
        assert_eq!(notify(&zone, 1).0.queued, 1);
    }

    #[test]
    fn el1_ipc_wait_host_wake_races_signal_control_once() {
        for kind in [
            Handback::Signal,
            Handback::Control,
            Handback::Cancelled,
            Handback::GroupStop,
        ] {
            let zone = fixture(true);
            let records: Vec<_> = (1..=64).map(|tid| park(&zone, 1, tid)).collect();
            let barrier = Barrier::new(2);
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    barrier.wait();
                    notify(&zone, 1);
                });
                barrier.wait();
                for record in records {
                    assert_eq!(
                        zone.claim_for_host(
                            zone.record_ref(record),
                            None,
                            kind,
                            &SpinForever,
                            &|owned| {
                                let _ = owned.into_parts();
                            },
                            &OwedPasses::new()
                        ),
                        HostClaim::Claimed
                    );
                    let rec = zone.record(record);
                    assert_eq!(rec.handback(), Some(kind));
                    // SAFETY: host claim detached all wait and run registrations.
                    unsafe {
                        assert_eq!(
                            rec.take_object_operation().unwrap().index(),
                            rec.identity().tid
                        );
                        assert!(rec.take_object_operation().is_none());
                    }
                    zone.free_record(record);
                }
            });
            assert_eq!(notify(&zone, 1).0.visited, 0);
            assert_eq!(zone.slot(SLOT).queued(), 0);
        }
    }

    /// A timed park of the slot's home record (an epoll wait with a finite
    /// timeout): parked with `deadline` and armed on the slot's timer.
    fn park_home_until(zone: &ZoneTables, index: u32, deadline: u64) -> RecordId {
        let record = zone
            .current_or_new(
                SLOT,
                ThreadIdentity {
                    tid: 77,
                    serial: 77,
                    mm: MM,
                    file_table: 99,
                    generation: 1,
                    affinity_source: crate::AffinitySource::UNBOUND,
                    affinity: 0,
                    lifecycle_page: 0,
                    control_slot: 0,
                },
            )
            .unwrap();
        let seq = zone.next_seq(record);
        zone.arm_timer(SLOT, record, seq).unwrap();
        let guard = zone
            .object_wait(key(index), &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        guard
            .park_until(
                guard.snapshot(),
                record,
                OperationToken::new(77, 1).unwrap(),
                deadline,
            )
            .unwrap();
        drop(guard);
        zone.clear_current(SLOT);
        record
    }

    /// The deadline alone ends the park: the record is queued on its home
    /// slot with its operation, marked expired, its registers untouched, and
    /// the queue no longer holds it.
    #[test]
    fn el1_epoll_timed_object_park_expires_at_its_deadline() {
        let zone = fixture(true);
        let record = park_home_until(&zone, 1, 1_000);
        assert_eq!(zone.timer_deadline(SLOT), Some(1_000));
        assert_eq!(
            zone.expire_timer(
                SLOT,
                999,
                0,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new(),
                &mut WakeEffects::default()
            ),
            Ok(false),
            "not yet"
        );
        assert_eq!(
            zone.expire_timer(
                SLOT,
                1_000,
                0,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new(),
                &mut WakeEffects::default()
            ),
            Ok(true)
        );
        let rec = zone.record(record);
        assert!(matches!(rec.claim(), Claim::Queued { slot, .. } if slot == SLOT));
        assert!(rec.object_wait_expired());
        assert!(rec.has_object_operation());
        assert_eq!(rec.handback(), Some(Handback::Resumed));
        assert_eq!(notify(&zone, 1).0.visited, 0, "unlinked from its queue");
        assert_eq!(zone.timer_deadline(SLOT), None);
        let switched = zone.switch_in_full(SLOT, &OwedPasses::new()).unwrap();
        assert_eq!(switched.record(), record);
        assert_eq!(
            switched.result(),
            None,
            "the SVC re-enters with its registers"
        );
        // SAFETY: the test owns the switched-in context.
        assert_eq!(unsafe { rec.take_object_operation() }.unwrap().index(), 77);
    }

    /// A timed object park that expired, then switched in: what a retained
    /// deferral must hand back unchanged on its next switch-in.
    /// The owner's whole wake state, which a service's link-only park must
    /// leave alone (the model's owner-untouched invariant).
    fn owner_wake_state(rec: &ZoneRecord) -> (Option<Handback>, u64, u64, u64, bool, Option<u64>) {
        (
            rec.handback(),
            rec.result(),
            rec.object.operation.load(Ordering::Acquire),
            rec.object.operation_generation.load(Ordering::Acquire),
            rec.object_wait_expired(),
            rec.deadline(),
        )
    }

    /// #3368 P1: a native service parks by its link alone on a record whose
    /// slot holds its owner's expired, interrupted adapter operation. The
    /// park, the wake and the resume never write the owner's operation,
    /// handback, result, expiry or deadline; the link names the record, the
    /// request's sequence and the service queue's generation; and the
    /// resume mints the one obligation that discharges the row.
    #[test]
    fn service_link_park_keeps_the_owners_operation_and_wake_state() {
        let zone = fixture(true);
        let record = switched_in_expired_operation(&zone);
        let rec = zone.record(record);
        assert_eq!(
            rec.store_owner_wake(Handback::Signal, None),
            crate::OwnerWake::Written
        );
        let owner = owner_wake_state(rec);
        assert_eq!(owner.0, Some(Handback::Signal));
        assert!(owner.4, "the owner's park expired");
        let record_ref = zone.record_ref(record);
        let key = ObjectWaitKey::native_service(record_ref).unwrap();
        zone.bind_object_wait(key, &SpinForever, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let link = {
            let queue = zone
                .object_wait(key, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            queue
                .park_service_rechecked(
                    queue.snapshot(),
                    record,
                    SERVICE_SEQUENCE,
                    0,
                    OwnerEntry::Syscall,
                    || true,
                )
                .unwrap()
        };
        zone.clear_current(SLOT);
        assert_eq!(
            (
                link.record(),
                link.sequence().get(),
                link.queue_generation()
            ),
            (record_ref, 41, key.generation())
        );
        assert!(rec.service_parked());
        assert!(rec.holds_custody());
        assert_eq!(
            owner_wake_state(rec),
            owner,
            "the park wrote no owner state"
        );
        let census = rec.object_wait_census().unwrap();
        assert_eq!(
            (census.queue, census.generation),
            (key.index(), key.generation())
        );
        // One link: a second park of the flagged record is refused.
        {
            let queue = zone
                .object_wait(key, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            assert!(matches!(
                queue.park_service_rechecked(
                    queue.snapshot(),
                    record,
                    SERVICE_SEQUENCE,
                    0,
                    OwnerEntry::Syscall,
                    || true
                ),
                Err(ObjectWaitError::Occupied)
            ));
        }
        // The carrier's completion wakes the member; its wake writes none of
        // the owner's state and keeps the flag until the resume.
        {
            let queue = zone
                .object_wait(key, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            let mut effects = crate::WakeEffects::default();
            assert_eq!(queue.notify_object(SLOT, &mut effects).unwrap().queued, 1);
        }
        assert_eq!(
            owner_wake_state(rec),
            owner,
            "the wake wrote no owner state"
        );
        assert!(rec.service_parked());
        let switched = zone.switch_in_full(SLOT, &OwedPasses::new()).unwrap();
        assert_eq!(switched.record(), record);
        assert_eq!(
            owner_wake_state(rec),
            owner,
            "the switch-in wrote no owner state"
        );
        let obligation = rec.consume_service_park(link).unwrap();
        assert!(!rec.service_parked());
        assert!(!rec.service_park_expired());
        assert_eq!(
            owner_wake_state(rec),
            owner,
            "the resume wrote no owner state"
        );
        let discharged = obligation
            .discharge(|record, sequence| record == record_ref && sequence == SERVICE_SEQUENCE)
            .unwrap();
        assert_eq!(
            (discharged.record(), discharged.sequence().get()),
            (record_ref, 41)
        );
        // A second resume of the same link finds no service park.
        assert!(matches!(
            rec.consume_service_park(link),
            Err(ObjectWaitError::Stale)
        ));
    }

    /// #3368 P1, the re-check's condition 2: a host request (a `Signal`)
    /// on a parked or woken service-parked record is the model's `HostClaim`:
    /// the claim takes nothing and no host value lands in the owner's wake
    /// state; the request waits in `host_wanted`. The stopped executor then
    /// hands the woken record to its host continuation, still with the
    /// owner's wake state, whose native entry resumes the service.
    #[test]
    fn owner_wake_writer_refuses_non_cancelled_and_deadline_under_service_park() {
        const OWNER_RESULT: u64 = 0x9a6d_13c7_e4b2_05f1;
        const REFUSED_WOKEN_RESULT: u64 = 0xd381_74ae_6c29_f05b;
        const REFUSED_RESUMED_RESULT: u64 = 0xb52f_84d1_39a7_c06e;
        const DEADLINE: u64 = 0xe319_5b70_8c42_d6af;
        const REFUSED_DEADLINE: u64 = 0xa57d_0c93_f1e4_2b68;
        let zone = fixture(true);
        let record = switched_in_expired_operation(&zone);
        let rec = zone.record(record);
        let record_ref = zone.record_ref(record);
        // SAFETY: the test owns the switched-in context.
        assert!(unsafe { rec.take_object_operation() }.is_some());
        assert_eq!(
            rec.store_owner_wake(Handback::Signal, Some(OWNER_RESULT)),
            crate::OwnerWake::Written
        );
        zone.set_deadline(record, DEADLINE);
        assert_eq!(rec.deadline(), Some(DEADLINE));
        let key = ObjectWaitKey::native_service(record_ref).unwrap();
        zone.bind_object_wait(key, &SpinForever, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        {
            let queue = zone
                .object_wait(key, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            queue
                .park_service_rechecked(
                    queue.snapshot(),
                    record,
                    SERVICE_SEQUENCE,
                    0,
                    OwnerEntry::Syscall,
                    || true,
                )
                .unwrap();
        }
        zone.clear_current(SLOT);
        assert!(rec.service_parked());
        assert_eq!(
            rec.store_owner_wake(Handback::Woken, Some(REFUSED_WOKEN_RESULT)),
            crate::OwnerWake::ServiceParked
        );
        assert_eq!(
            rec.store_owner_wake(Handback::Resumed, Some(REFUSED_RESUMED_RESULT)),
            crate::OwnerWake::ServiceParked
        );
        zone.set_deadline(record, REFUSED_DEADLINE);
        assert_eq!(rec.handback(), Some(Handback::Signal));
        assert_eq!(rec.result(), OWNER_RESULT);
        assert_eq!(rec.deadline(), Some(DEADLINE));
        assert_eq!(
            rec.store_owner_wake(Handback::Cancelled, None),
            crate::OwnerWake::Written
        );
        assert_eq!(rec.handback(), Some(Handback::Cancelled));
        assert_eq!(rec.result(), OWNER_RESULT);
    }

    #[test]
    fn service_parked_owner_signal_survives_vacate_handback() {
        let zone = fixture(true);
        let record = switched_in_expired_operation(&zone);
        let rec = zone.record(record);
        let record_ref = zone.record_ref(record);
        // Clear the owner's object operation so vacate's keep-check cannot
        // preserve `Signal` via `has_object_operation()`.
        // SAFETY: the test owns the switched-in context.
        assert!(unsafe { rec.take_object_operation() }.is_some());
        assert_eq!(
            rec.store_owner_wake(Handback::Signal, None),
            crate::OwnerWake::Written
        );
        let key = ObjectWaitKey::native_service(record_ref).unwrap();
        zone.bind_object_wait(key, &SpinForever, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        {
            let queue = zone
                .object_wait(key, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            queue
                .park_service_rechecked(
                    queue.snapshot(),
                    record,
                    SERVICE_SEQUENCE,
                    0,
                    OwnerEntry::Syscall,
                    || true,
                )
                .unwrap();
        }
        zone.clear_current(SLOT);
        let mut effects = crate::WakeEffects::default();
        {
            let queue = zone
                .object_wait(key, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            assert_eq!(queue.notify_object(SLOT, &mut effects).unwrap().queued, 1);
        }
        assert!(rec.service_parked());
        assert_eq!(
            rec.handback(),
            Some(Handback::Signal),
            "waking the service park must keep the owner's Signal before vacate"
        );
        let mut drained = 0usize;
        zone.drain_slot(
            SLOT,
            &mut |_, _| {
                drained += 1;
            },
            &OwedPasses::new(),
        );
        assert_eq!(drained, 1, "queued service-parked record must be vacated");
        assert_eq!(
            rec.handback(),
            Some(Handback::Signal),
            "vacating a service-parked record must keep the owner's Signal"
        );
    }

    /// #4225: a service-parked record's switch-in leaves its owner's wake
    /// state for the owner. After the owner's resume consumes the park, the
    /// host yield of the completed context (`unswitch_completed`, which
    /// `carrick_core::entry::yield_current_to_host` runs) replaces only a
    /// plain wake with `Resumed`: a pending `Signal` survives for its own
    /// delivery.
    #[test]
    fn service_parked_owner_signal_survives_the_completed_host_yield() {
        let zone = fixture(true);
        let record = switched_in_expired_operation(&zone);
        let rec = zone.record(record);
        let record_ref = zone.record_ref(record);
        // SAFETY: the test owns the switched-in context.
        assert!(unsafe { rec.take_object_operation() }.is_some());
        assert_eq!(
            rec.store_owner_wake(Handback::Signal, None),
            crate::OwnerWake::Written
        );
        let key = ObjectWaitKey::native_service(record_ref).unwrap();
        zone.bind_object_wait(key, &SpinForever, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let link = {
            let queue = zone
                .object_wait(key, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            queue
                .park_service_rechecked(
                    queue.snapshot(),
                    record,
                    SERVICE_SEQUENCE,
                    0,
                    OwnerEntry::Syscall,
                    || true,
                )
                .unwrap()
        };
        zone.clear_current(SLOT);
        {
            let queue = zone
                .object_wait(key, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            let mut effects = crate::WakeEffects::default();
            assert_eq!(queue.notify_object(SLOT, &mut effects).unwrap().queued, 1);
        }
        let passes = OwedPasses::new();
        let switched = zone.switch_in_full(SLOT, &passes).unwrap();
        assert_eq!(switched.record(), record);
        assert_eq!(zone.commit_switch_in(SLOT, switched), None);
        assert_eq!(rec.handback(), Some(Handback::Signal));
        rec.consume_service_park(link)
            .unwrap()
            .discharge(|record, sequence| record == record_ref && sequence == SERVICE_SEQUENCE)
            .unwrap();
        assert!(!rec.service_parked());
        assert!(
            zone.running_record(SLOT, record)
                .unwrap()
                .unswitch_completed(&passes)
        );
        assert_eq!(
            rec.handback(),
            Some(Handback::Signal),
            "the completed host yield must keep the owner's pending Signal"
        );
    }

    #[test]
    fn host_claim_defers_during_service_park_and_writer_refuses_direct_settlement() {
        let zone = fixture(true);
        let record = switched_in_expired_operation(&zone);
        let rec = zone.record(record);
        let record_ref = zone.record_ref(record);
        // SAFETY: the test owns the switched-in context.
        assert!(unsafe { rec.take_object_operation() }.is_some());
        assert_eq!(
            rec.store_owner_wake(Handback::Signal, None),
            crate::OwnerWake::Written
        );
        let key = ObjectWaitKey::native_service(record_ref).unwrap();
        zone.bind_object_wait(key, &SpinForever, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        {
            let queue = zone
                .object_wait(key, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            queue
                .park_service_rechecked(
                    queue.snapshot(),
                    record,
                    SERVICE_SEQUENCE,
                    0,
                    OwnerEntry::Syscall,
                    || true,
                )
                .unwrap();
        }
        zone.clear_current(SLOT);
        assert!(rec.service_parked());
        // Public host-claim path while Parked: non-Cancelled claim defers and keeps Signal.
        assert_eq!(
            zone.claim_for_host(
                record_ref,
                None,
                Handback::Control,
                &SpinForever,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new(),
            ),
            crate::HostClaim::Deferred
        );
        assert!(rec.host_wanted());
        assert_eq!(
            rec.handback(),
            Some(Handback::Signal),
            "public claim_for_host on a parked service-parked record must defer and keep the owner's Signal"
        );
        // Wake onto the run queue (`Claim::Queued`): public claim still defers (El1Held) and keeps Signal.
        let mut effects = crate::WakeEffects::default();
        {
            let queue = zone
                .object_wait(key, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            assert_eq!(queue.notify_object(SLOT, &mut effects).unwrap().queued, 1);
        }
        assert_eq!(
            zone.claim_for_host(
                record_ref,
                None,
                Handback::Control,
                &SpinForever,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new(),
            ),
            crate::HostClaim::El1Held { slot: SLOT }
        );
        assert_eq!(
            rec.handback(),
            Some(Handback::Signal),
            "public claim_for_host on a queued service-parked record must keep the owner's Signal"
        );
        // Structural writer guard: public claims above defer before settlement.
        // Exercise the private settlement routine only to enforce the type's
        // invariant if a future caller reaches it under SERVICE_PARK.
        rec.settle_claimed_handback(Handback::Control);
        assert_eq!(
            rec.handback(),
            Some(Handback::Signal),
            "claiming a service-parked record with a non-Cancelled kind must keep the owner's Signal"
        );
        rec.settle_claimed_handback(Handback::Woken);
        assert_eq!(
            rec.handback(),
            Some(Handback::Signal),
            "claiming a service-parked record with Woken must keep the owner's Signal"
        );
        rec.settle_claimed_handback(Handback::Cancelled);
        assert_eq!(
            rec.handback(),
            Some(Handback::Cancelled),
            "Cancelled is the sole wake kind allowed to overwrite under SERVICE_PARK"
        );
    }

    #[test]
    fn host_signal_on_a_woken_service_park_waits_for_its_owner() {
        let zone = fixture(true);
        let record = switched_in_expired_operation(&zone);
        let rec = zone.record(record);
        let record_ref = zone.record_ref(record);
        // The owner's own interrupted wait (G1a's shape): its `Signal` must
        // survive the service and the executor's take.
        assert_eq!(
            rec.store_owner_wake(Handback::Signal, None),
            crate::OwnerWake::Written
        );
        let owner = owner_wake_state(rec);
        let key = ObjectWaitKey::native_service(record_ref).unwrap();
        zone.bind_object_wait(key, &SpinForever, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let link = {
            let queue = zone
                .object_wait(key, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            queue
                .park_service_rechecked(
                    queue.snapshot(),
                    record,
                    SERVICE_SEQUENCE,
                    0,
                    OwnerEntry::Syscall,
                    || true,
                )
                .unwrap()
        };
        zone.clear_current(SLOT);
        let claim = |kind| {
            zone.claim_for_host(
                record_ref,
                None,
                kind,
                &SpinForever,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new(),
            )
        };
        // Parked: deferred to the owner, still parked and linked.
        assert_eq!(claim(Handback::Signal), HostClaim::Deferred);
        assert!(matches!(rec.claim(), Claim::Parked { .. }));
        assert_eq!(rec.object_wait_census().unwrap().queue, key.index());
        assert_eq!(owner_wake_state(rec), owner);
        {
            let queue = zone
                .object_wait(key, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            let mut effects = crate::WakeEffects::default();
            assert_eq!(queue.notify_object(SLOT, &mut effects).unwrap().queued, 1);
        }
        // Queued and woken: held by the ring, not taken.
        let Claim::Queued { slot, .. } = rec.claim() else {
            panic!("the woken service is queued: {:?}", rec.claim());
        };
        assert_eq!(claim(Handback::Signal), HostClaim::El1Held { slot });
        assert!(matches!(rec.claim(), Claim::Queued { .. }));
        assert_eq!(
            owner_wake_state(rec),
            owner,
            "no host value in the owner's state"
        );
        assert!(rec.host_wanted());
        // The stopped executor honours the request: the record goes to its
        // host continuation with the owner's wake state untouched, and its
        // native entry resumes the service there.
        let mut taken = 0;
        assert_eq!(
            zone.take_host_wanted(slot, &mut |_| taken += 1, &OwedPasses::new()),
            1,
            "the executor hands a pending service to its host continuation"
        );
        assert_eq!(taken, 1);
        assert!(matches!(rec.claim(), Claim::Host { .. }));
        assert_eq!(
            owner_wake_state(rec),
            owner,
            "the executor's take writes no host value into the owner's state"
        );
        assert!(rec.service_parked());
        assert!(rec.requires_native_entry());
        let obligation = rec.consume_service_park(link).unwrap();
        assert_eq!(owner_wake_state(rec), owner);
        obligation.discharge(|_, _| true).unwrap();
    }

    /// #3404 re-check (#3411's first question): a pending service the
    /// executor took to its host continuation, with no driver left to place
    /// it, waits as `Held`. A host claim on that `Held` record must not land
    /// its value in the owner's wake state either: the owner's interrupted
    /// wait (`Signal`, its operation installed) survives, and the request
    /// waits for the owner's checkpoint (the model's `HostClaim`).
    #[test]
    fn host_claim_on_a_held_service_park_waits_for_its_owner() {
        let zone = fixture(true);
        let record = switched_in_expired_operation(&zone);
        let rec = zone.record(record);
        let record_ref = zone.record_ref(record);
        assert_eq!(
            rec.store_owner_wake(Handback::Signal, None),
            crate::OwnerWake::Written
        );
        let owner = owner_wake_state(rec);
        let key = ObjectWaitKey::native_service(record_ref).unwrap();
        zone.bind_object_wait(key, &SpinForever, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let link = {
            let queue = zone
                .object_wait(key, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            queue
                .park_service_rechecked(
                    queue.snapshot(),
                    record,
                    SERVICE_SEQUENCE,
                    0,
                    OwnerEntry::Syscall,
                    || true,
                )
                .unwrap()
        };
        zone.clear_current(SLOT);
        let claim = |kind| {
            zone.claim_for_host(
                record_ref,
                None,
                kind,
                &SpinForever,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new(),
            )
        };
        assert_eq!(claim(Handback::Signal), HostClaim::Deferred);
        {
            let queue = zone
                .object_wait(key, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            let mut effects = crate::WakeEffects::default();
            assert_eq!(queue.notify_object(SLOT, &mut effects).unwrap().queued, 1);
        }
        let Claim::Queued { slot, .. } = rec.claim() else {
            panic!("the woken service is queued: {:?}", rec.claim());
        };
        assert_eq!(
            zone.take_host_wanted(slot, &mut |_| {}, &OwedPasses::new()),
            1
        );
        assert!(matches!(rec.claim(), Claim::Host { .. }));
        // Its home slot's driver leaves the guest: the native handback holds
        // the record until a driver returns.
        zone.leave_guest(SLOT, &SpinForever, &OwedPasses::new());
        assert!(zone.leave_slot(
            SLOT,
            u64::from(SLOT.raw()) + 1,
            &mut |_| {},
            &mut |_| {},
            &OwedPasses::new()
        ));
        assert_eq!(
            zone.place_native_handback(record_ref, &OwedPasses::new()),
            Some(crate::NativePlacement::Held)
        );
        assert!(matches!(rec.claim(), Claim::Held { .. }));
        assert_eq!(owner_wake_state(rec), owner);
        // A host request on the held service.
        let claimed = claim(Handback::Control);
        assert_eq!(
            owner_wake_state(rec),
            owner,
            "a host claim on a held service park wrote the owner's wake state"
        );
        assert_eq!(claimed, HostClaim::Deferred);
        assert!(matches!(rec.claim(), Claim::Held { .. }));
        assert!(rec.service_parked());
        let obligation = rec.consume_service_park(link).unwrap();
        assert_eq!(owner_wake_state(rec), owner);
        obligation.discharge(|_, _| true).unwrap();
    }

    /// #3368 P1 review P1-5: a service park owns the record's link, so an
    /// owner-operation wake on the service's own queue never matches it,
    /// even with the owner's operation installed and the queue's key and
    /// generation on the record.
    #[test]
    fn owner_operation_wake_refuses_a_service_parked_record() {
        let zone = fixture(true);
        let record = switched_in_expired_operation(&zone);
        let rec = zone.record(record);
        let record_ref = zone.record_ref(record);
        let operation = rec.installed_identity().expect("the owner's operation");
        let key = ObjectWaitKey::native_service(record_ref).unwrap();
        zone.bind_object_wait(key, &SpinForever, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let queue = zone
            .object_wait(key, &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        queue
            .park_service_rechecked(
                queue.snapshot(),
                record,
                SERVICE_SEQUENCE,
                0,
                OwnerEntry::Syscall,
                || true,
            )
            .unwrap();
        zone.clear_current(SLOT);
        assert!(matches!(rec.claim(), Claim::Parked { .. }));
        assert_eq!(rec.installed_identity(), Some(operation));
        let woken = queue.wake_owner_operation(
            record_ref,
            operation,
            SLOT,
            Handback::Resumed,
            &OwedPasses::new(),
        );
        let took = woken.is_some();
        if let Some(owned) = woken {
            let _ = owned.into_parts();
        }
        assert!(
            !took,
            "an owner-operation wake took a service-parked record"
        );
        assert!(matches!(rec.claim(), Claim::Parked { .. }));
        assert_eq!(rec.object_wait_census().unwrap().queue, key.index());
        assert!(rec.service_parked());
    }

    /// #3368 P1, the model's `CancelReaderMissesService`: the group's
    /// cancellation of a woken, queued service park whose owner slot is
    /// empty must not discard the record at the executor's sweep. It reaches
    /// its native checkpoint, where the service resumes and discharges its
    /// row; only then may the closing owner retire it. On main a minted
    /// service token read `has_adapter_operation() == false` here.
    #[test]
    fn a_cancelled_service_park_reaches_its_checkpoint() {
        let zone = fixture(true);
        let record = allocate(&zone, 104);
        let record_ref = zone.record_ref(record);
        let key = ObjectWaitKey::native_service(record_ref).unwrap();
        zone.bind_object_wait(key, &SpinForever, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let link = {
            let queue = zone
                .object_wait(key, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            queue
                .park_service_rechecked(
                    queue.snapshot(),
                    record,
                    SERVICE_SEQUENCE,
                    0,
                    OwnerEntry::Syscall,
                    || true,
                )
                .unwrap()
        };
        assert!(!zone.record(record).has_object_operation());
        {
            let queue = zone
                .object_wait(key, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            let mut effects = crate::WakeEffects::default();
            assert_eq!(queue.notify_object(SLOT, &mut effects).unwrap().queued, 1);
        }
        let Claim::Queued { slot, .. } = zone.record(record).claim() else {
            panic!("the woken service is queued");
        };
        assert_eq!(
            zone.claim_for_host(
                record_ref,
                None,
                Handback::Cancelled,
                &SpinForever,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new()
            ),
            HostClaim::El1Held { slot }
        );
        assert!(zone.record(record).is_cancelled());
        assert_eq!(
            zone.sweep_cancelled(slot, &OwedPasses::new()),
            0,
            "the sweep leaves a cancelled service park to its checkpoint"
        );
        assert!(zone.live(record_ref).is_some());
        assert!(matches!(zone.record(record).claim(), Claim::Queued { .. }));
        let switched = zone.switch_in_full(slot, &OwedPasses::new()).unwrap();
        assert_eq!(switched.record(), record);
        let obligation = zone.record(record).consume_service_park(link).unwrap();
        obligation.discharge(|_, _| true).unwrap();
        assert!(!zone.record(record).service_parked());
    }

    /// #3368 P1, the model's `RetireIgnoresServicePark`: a cancelled record
    /// whose owner holds a woken receipt and whose service is
    /// parked by its link reaches the executor's terminal handback. The
    /// owner's slot is settled only after its service ends, so the handback
    /// keeps the owner's receipt and hands the record back, never retires it.
    fn cancelled_service_park_keeps_the_owners_receipt(
        tid: u64,
        metadata: ObjectWaitKey,
        token: OperationToken,
    ) {
        let zone = fixture(true);
        let record = allocate(&zone, tid);
        let record_ref = zone.record_ref(record);
        let service = ObjectWaitKey::native_service(record_ref).unwrap();
        for key in [metadata, service] {
            zone.bind_object_wait(key, &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        }
        let notify_key = |key| {
            let queue = zone
                .object_wait(key, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            let mut effects = crate::WakeEffects::default();
            assert_eq!(queue.notify_object(SLOT, &mut effects).unwrap().queued, 1);
        };
        // The owner parks on its metadata request and is woken: its receipt
        // stays installed until its own checkpoint consumes it.
        {
            let queue = zone
                .object_wait(metadata, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            queue.park(queue.snapshot(), record, token).unwrap();
        }
        notify_key(metadata);
        assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()).unwrap(), record);
        let receipt = zone.record(record).object.operation.load(Ordering::Acquire);
        assert_ne!(receipt, 0, "the owner's woken receipt is installed");
        // Its service parks by its link alone over that receipt, is woken,
        // and the record is cancelled while queued.
        {
            let queue = zone
                .object_wait(service, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            queue
                .park_service_rechecked(
                    queue.snapshot(),
                    record,
                    SERVICE_SEQUENCE,
                    0,
                    OwnerEntry::Syscall,
                    || true,
                )
                .unwrap();
        }
        notify_key(service);
        let Claim::Queued { slot, .. } = zone.record(record).claim() else {
            panic!("the woken service is queued");
        };
        assert_eq!(
            zone.claim_for_host(
                record_ref,
                None,
                Handback::Cancelled,
                &SpinForever,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new()
            ),
            HostClaim::El1Held { slot }
        );
        assert_eq!(zone.switch_in(slot, &OwedPasses::new()).unwrap(), record);
        assert!(zone.record(record).service_parked());
        assert_eq!(
            zone.handback_current(slot, record),
            CurrentHandback::HandedBack
        );
        assert_eq!(
            zone.record(record).object.operation.load(Ordering::Acquire),
            receipt,
            "a terminal handback under a service park must keep the owner's receipt"
        );
        assert!(zone.record(record).service_parked());
    }

    /// The metadata arm (`retire_terminal_metadata_operation`).
    #[test]
    fn a_cancelled_service_park_keeps_its_owners_metadata_receipt() {
        cancelled_service_park_keeps_the_owners_receipt(
            105,
            ObjectWaitKey::metadata_request(17).unwrap(),
            OperationToken::metadata_request(17).unwrap(),
        );
    }

    /// The anonymous-edit arm (`retire_cancelled_anonymous_operation`).
    #[test]
    fn a_cancelled_service_park_keeps_its_owners_anonymous_edit() {
        let key = ObjectWaitKey::address_space(0, 17).unwrap();
        cancelled_service_park_keeps_the_owners_receipt(
            106,
            key,
            OperationToken::anonymous_edit(key).unwrap(),
        );
    }

    /// #3759 negative witness, the model's `RetireIgnoresServicePark`: the
    /// terminal release refuses to take an unlinked metadata receipt while
    /// the record's service is parked by its link. The owner's slot is
    /// settled only after its service ends, so the record requeues with its
    /// service park and the owner's receipt both intact. Without the
    /// `service_parked()` refusal in `take_terminal_replay_operation`, the
    /// take consumes the receipt and the service park's custody still
    /// requeues the record, now with no receipt for its owner's replay.
    #[test]
    fn terminal_release_keeps_a_service_parked_owners_metadata_receipt() {
        let zone = fixture(true);
        let record = allocate(&zone, 145);
        let record_ref = zone.record_ref(record);
        let metadata = ObjectWaitKey::address_space(0, 17).unwrap();
        let service = ObjectWaitKey::native_service(record_ref).unwrap();
        for key in [metadata, service] {
            zone.bind_object_wait(key, &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        }
        let notify_key = |key| {
            let queue = zone
                .object_wait(key, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            let mut effects = crate::WakeEffects::default();
            assert_eq!(queue.notify_object(SLOT, &mut effects).unwrap().queued, 1);
        };
        // The owner parks with the contended-fault metadata receipt and is
        // woken: the receipt is unlinked and stays installed for its replay.
        {
            let queue = zone
                .object_wait(metadata, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            queue
                .park(
                    queue.snapshot(),
                    record,
                    OperationToken::metadata_request(0x8000_0000_0000_0011).unwrap(),
                )
                .unwrap();
        }
        notify_key(metadata);
        assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(record));
        // Its service parks by its link alone over that receipt, is woken and
        // switched in; nothing cancels the record.
        {
            let queue = zone
                .object_wait(service, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            queue
                .park_service_rechecked(
                    queue.snapshot(),
                    record,
                    SERVICE_SEQUENCE,
                    0,
                    OwnerEntry::Syscall,
                    || true,
                )
                .unwrap();
        }
        notify_key(service);
        let Claim::Queued { slot, .. } = zone.record(record).claim() else {
            panic!("the woken service is queued");
        };
        assert_eq!(zone.switch_in(slot, &OwedPasses::new()), Some(record));
        assert!(zone.record(record).service_parked());
        assert!(!zone.record(record).is_cancelled());
        assert_eq!(
            zone.record(record).object_operation_kind(),
            Some(OperationKind::Metadata)
        );
        let receipt = zone.record(record).object.operation.load(Ordering::Acquire);

        assert_eq!(
            zone.release_current_with(slot, record, &SpinForever, || true, &OwedPasses::new()),
            Some(CurrentRelease::Requeued),
            "the service park's custody requeues the record"
        );
        assert!(
            zone.record(record).service_parked(),
            "the service park survives the terminal release"
        );
        assert_eq!(
            zone.record(record).object_operation_kind(),
            Some(OperationKind::Metadata),
            "a terminal release under a service park must keep the owner's receipt"
        );
        assert_eq!(
            zone.record(record).object.operation.load(Ordering::Acquire),
            receipt
        );
    }

    /// The model's `CancelledExecNeverDischarges` and `ErrorDropsObligation`:
    /// dropping a resumed service's obligation is a broken invariant in
    /// every build, not a debug check.
    #[test]
    #[should_panic(expected = "undischarged native service obligation")]
    fn a_dropped_service_obligation_is_fatal() {
        let zone = fixture(true);
        let record = allocate(&zone, 102);
        let record_ref = zone.record_ref(record);
        let key = ObjectWaitKey::native_service(record_ref).unwrap();
        zone.bind_object_wait(key, &SpinForever, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let link = {
            let queue = zone
                .object_wait(key, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            queue
                .park_service_rechecked(
                    queue.snapshot(),
                    record,
                    SERVICE_SEQUENCE,
                    0,
                    OwnerEntry::Syscall,
                    || true,
                )
                .unwrap()
        };
        {
            let queue = zone
                .object_wait(key, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            let mut effects = crate::WakeEffects::default();
            queue.notify_object(SLOT, &mut effects).unwrap();
        }
        assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(record));
        drop(zone.record(record).consume_service_park(link).unwrap());
    }

    /// A discharge that finds no row under this lane (a handed-off record)
    /// is `Stale`, the model's `!held`.
    #[test]
    fn a_discharge_without_its_row_is_stale() {
        let zone = fixture(true);
        let record = allocate(&zone, 103);
        let record_ref = zone.record_ref(record);
        let key = ObjectWaitKey::native_service(record_ref).unwrap();
        zone.bind_object_wait(key, &SpinForever, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let link = {
            let queue = zone
                .object_wait(key, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            queue
                .park_service_rechecked(
                    queue.snapshot(),
                    record,
                    SERVICE_SEQUENCE,
                    0,
                    OwnerEntry::Syscall,
                    || true,
                )
                .unwrap()
        };
        {
            let queue = zone
                .object_wait(key, &SpinForever, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            let mut effects = crate::WakeEffects::default();
            queue.notify_object(SLOT, &mut effects).unwrap();
        }
        assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(record));
        let obligation = zone.record(record).consume_service_park(link).unwrap();
        assert!(matches!(
            obligation.discharge(|_, _| false),
            Err(ObjectWaitError::Stale)
        ));
    }

    fn switched_in_expired_operation(zone: &ZoneTables) -> RecordId {
        switch_in_expired_operation(zone).record
    }

    fn switch_in_expired_operation(zone: &ZoneTables) -> crate::SwitchedIn {
        let record = park_home_until(zone, 1, 1_000);
        assert_eq!(
            zone.expire_timer(
                SLOT,
                1_000,
                0,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new(),
                &mut WakeEffects::default()
            ),
            Ok(true)
        );
        let switched = zone.switch_in_full(SLOT, &OwedPasses::new()).unwrap();
        assert_eq!(switched.record(), record);
        assert_eq!(switched.result(), None);
        // A word no release writes, so an overwritten result is visible.
        zone.record(record).seed_result_for_test(0x66);
        switched
    }

    fn park_retained(
        zone: &ZoneTables,
        index: u32,
        switched: crate::SwitchedIn,
    ) -> Result<(), (ObjectWaitError, crate::SwitchedIn)> {
        let guard = zone
            .object_wait(key(index), &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        let parked = guard.park_retained_rechecked(guard.snapshot(), switched, || true);
        drop(guard);
        if parked.is_ok() {
            zone.clear_current(SLOT);
        }
        parked
    }

    /// The wait state a retained deferral must not touch.
    fn retained_state(rec: &ZoneRecord) -> (Option<Handback>, u64, u64, bool, bool) {
        (
            rec.handback(),
            rec.result(),
            rec.object.operation.load(Ordering::Acquire),
            rec.object_wait_expired(),
            rec.object.retained_wait(),
        )
    }

    const SERVICE_SEQUENCE: core::num::NonZeroU64 = core::num::NonZeroU64::new(41).unwrap();

    /// #2660: a record whose space refused its install parks on the release
    /// queue with its settled wait (operation, expiry, handback, result,
    /// deadline) untouched, and the host-side release re-queues it so its
    /// next switch-in resumes exactly as the refused one would have.
    #[test]
    fn retained_park_resumes_its_settled_wait_after_a_host_release() {
        let zone = fixture(true);
        let switched = switch_in_expired_operation(&zone);
        let record = switched.record();
        let rec = zone.record(record);
        let before = retained_state(rec);
        let deadline = rec.deadline();
        park_retained(&zone, 2, switched).unwrap();
        assert!(matches!(rec.claim(), Claim::Parked { .. }));
        assert_eq!(
            zone.timer_deadline(SLOT),
            None,
            "no timer for a retained park"
        );
        assert_eq!(rec.deadline(), deadline);
        assert!(rec.object.retained_wait());
        assert_eq!(
            notify(&zone, 1).0.visited,
            0,
            "not on its operation's queue"
        );
        assert_eq!(notify(&zone, 2).0.queued, 1);
        assert!(matches!(rec.claim(), Claim::Queued { slot, .. } if slot == SLOT));
        assert_eq!(retained_state(rec), before);
        let switched = zone.switch_in_full(SLOT, &OwedPasses::new()).unwrap();
        assert_eq!(switched.record(), record);
        assert_eq!(
            switched.result(),
            None,
            "the SVC re-enters with its registers"
        );
        // SAFETY: the test owns the switched-in context.
        assert_eq!(unsafe { rec.take_object_operation() }.unwrap().index(), 77);
    }

    /// The in-guest release path (an EL1 waker) keeps the settled wait too,
    /// including a woken scalar wait's result.
    #[test]
    fn retained_park_keeps_a_woken_result_through_an_el1_release() {
        let zone = fixture(true);
        let switched = switch_in_expired_operation(&zone);
        let record = switched.record();
        let rec = zone.record(record);
        // SAFETY: the test owns the switched-in context.
        assert!(unsafe { rec.take_object_operation() }.is_some());
        assert_eq!(
            rec.store_owner_wake(Handback::Woken, Some(0x55)),
            crate::OwnerWake::Written
        );
        park_retained(&zone, 2, switched).unwrap();
        let guard = zone
            .object_wait(key(2), &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        let mut effects = crate::WakeEffects::default();
        assert_eq!(guard.notify_object(SLOT, &mut effects).unwrap().queued, 1);
        drop(guard);
        assert!(!rec.object.retained_wait());
        assert_eq!(rec.handback(), Some(Handback::Woken));
        let switched = zone.switch_in_full(SLOT, &OwedPasses::new()).unwrap();
        assert_eq!(
            zone.commit_switch_in(SLOT, switched),
            Some(0x55),
            "the wake's result, not the release's"
        );
    }

    /// A space release queue is a completion queue: a retained deferral
    /// parks there too, and its release (placed or handed) still keeps what
    /// the record resumes with.
    #[test]
    fn retained_park_on_a_completion_queue_keeps_the_settled_wait() {
        let zone = fixture(true);
        let completion = |owned: OwnedObjectWakeEffects<'_>| {
            let _ = owned.into_parts();
        };
        zone.bind_object_wait_with_completion(key(5), &SpinForever, &completion)
            .unwrap();
        let switched = switch_in_expired_operation(&zone);
        let record = switched.record();
        let rec = zone.record(record);
        let before = retained_state(rec);
        let guard = zone
            .object_wait_with_completion(key(5), &SpinForever, &completion)
            .unwrap();
        guard
            .park_retained_rechecked(guard.snapshot(), switched, || true)
            .unwrap();
        drop(guard);
        zone.clear_current(SLOT);
        let guard = zone
            .object_wait_with_completion(key(5), &SpinForever, &completion)
            .unwrap();
        let mut effects = crate::WakeEffects::default();
        guard.notify_object(SLOT, &mut effects).unwrap();
        drop(guard);
        assert!(!matches!(rec.claim(), Claim::Parked { .. }));
        let (handback, result, operation, expired, _) = before;
        assert_eq!(
            retained_state(rec),
            (handback, result, operation, expired, false)
        );
    }

    /// A host claim of a retained deferral treats it as the woken thread it
    /// is: the claimant's signal follows the resume, the settled operation
    /// stays, and the marker never outlives the registration.
    #[test]
    fn retained_park_host_claim_keeps_the_settled_wait() {
        let zone = fixture(true);
        let switched = switch_in_expired_operation(&zone);
        let record = switched.record();
        let rec = zone.record(record);
        // SAFETY: the test owns the switched-in context.
        assert!(unsafe { rec.take_object_operation() }.is_some());
        assert_eq!(
            rec.store_owner_wake(Handback::Woken, None),
            crate::OwnerWake::Written
        );
        park_retained(&zone, 2, switched).unwrap();
        assert_eq!(
            zone.claim_for_host(
                zone.record_ref(record),
                None,
                Handback::Signal,
                &SpinForever,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new(),
            ),
            crate::HostClaim::Claimed
        );
        assert_eq!(rec.handback(), Some(Handback::Woken));
        assert!(!rec.object.retained_wait());
        assert_eq!(notify(&zone, 2).0.visited, 0, "unlinked");
    }

    /// A release between the refusal and the enrolment reruns the install:
    /// the record stays with its running owner, unchanged and unlinked.
    #[test]
    fn retained_park_rerun_leaves_the_record_running_unchanged() {
        let zone = fixture(true);
        let switched = switch_in_expired_operation(&zone);
        let record = switched.record();
        let rec = zone.record(record);
        let before = retained_state(rec);
        let guard = zone
            .object_wait(key(2), &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        let (error, switched) = guard
            .park_retained_rechecked(guard.snapshot(), switched, || false)
            .unwrap_err();
        let _ = zone.commit_switch_in(SLOT, switched);
        assert_eq!(error, ObjectWaitError::Changed);
        drop(guard);
        assert!(matches!(rec.claim(), Claim::OnCpu { .. }));
        assert_eq!(retained_state(rec), before);
        assert_eq!(notify(&zone, 2).0.visited, 0);
    }

    /// A notification before the deadline wins: the expiry finds nothing to
    /// claim, and the record is not marked expired.
    #[test]
    fn el1_epoll_timed_object_park_woken_before_its_deadline() {
        let zone = fixture(true);
        let record = park_home_until(&zone, 1, 1_000);
        assert_eq!(notify(&zone, 1).0.queued, 1);
        assert_eq!(
            zone.expire_timer(
                SLOT,
                5_000,
                0,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new(),
                &mut WakeEffects::default()
            ),
            Ok(false)
        );
        assert_eq!(
            zone.timer_deadline(SLOT),
            None,
            "the stale timer is dropped"
        );
        let rec = zone.record(record);
        assert!(!rec.object_wait_expired());
        assert!(rec.has_object_operation());
        assert_eq!(zone.slot(SLOT).queued(), 1, "queued exactly once");
    }

    /// A notification racing the deadline: exactly one claims the record,
    /// it is queued exactly once, and `expired` says which one did.
    #[test]
    fn el1_epoll_timed_object_park_wake_racing_its_deadline_claims_once() {
        for _ in 0..256 {
            let zone = fixture(true);
            let record = park_home_until(&zone, 1, 1_000);
            let barrier = Barrier::new(2);
            let (woken, expired) = std::thread::scope(|scope| {
                let waker = scope.spawn(|| {
                    barrier.wait();
                    notify(&zone, 1).0.queued
                });
                barrier.wait();
                let expired = loop {
                    match zone.expire_timer(
                        SLOT,
                        1_000,
                        0,
                        &|owned| {
                            let _ = owned.into_parts();
                        },
                        &OwedPasses::new(),
                        &mut WakeEffects::default(),
                    ) {
                        Ok(expired) => break expired,
                        Err(()) => core::hint::spin_loop(),
                    }
                };
                (waker.join().unwrap(), expired)
            });
            assert_eq!(u32::from(expired) + woken, 1, "exactly one claim");
            let rec = zone.record(record);
            assert_eq!(rec.object_wait_expired(), expired);
            assert!(rec.has_object_operation());
            assert_eq!(zone.slot(SLOT).queued(), 1);
            assert_eq!(notify(&zone, 1).0.visited, 0);
        }
    }

    /// A timed object park of `tid` (not the slot's home record) holding
    /// the slot's timer: a thread EL1 switched in on this vCPU.
    fn park_foreign_until(zone: &ZoneTables, index: u32, tid: u64, deadline: u64) -> RecordId {
        let record = allocate(zone, tid);
        let seq = zone.next_seq(record);
        zone.arm_timer(SLOT, record, seq).unwrap();
        let guard = zone
            .object_wait(key(index), &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        guard
            .park_until(
                guard.snapshot(),
                record,
                OperationToken::new(tid, 1).unwrap(),
                deadline,
            )
            .unwrap();
        record
    }

    #[test]
    fn concurrent_timed_parks_share_the_slot_timer() {
        let zone = fixture(true);
        let later = park_foreign_until(&zone, 1, 310, 2_000);
        let earlier = park_foreign_until(&zone, 2, 311, 1_000);
        assert_eq!(zone.timer_deadline(SLOT), Some(1_000));
        assert_eq!(
            zone.expire_timer(
                SLOT,
                1_000,
                0,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new(),
                &mut WakeEffects::default()
            ),
            Ok(true)
        );
        assert!(matches!(zone.record(earlier).claim(), Claim::Queued { .. }));
        assert!(matches!(zone.record(later).claim(), Claim::Parked { .. }));
        assert_eq!(zone.timer_deadline(SLOT), Some(2_000));
        assert_eq!(
            zone.expire_timer(
                SLOT,
                2_000,
                0,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new(),
                &mut WakeEffects::default()
            ),
            Ok(true)
        );
        assert!(matches!(zone.record(later).claim(), Claim::Queued { .. }));
        assert_eq!(zone.timer_deadline(SLOT), None);
    }

    #[test]
    fn native_epoll_departure_timeout_drains_enrollment_and_retains_operation() {
        let zone = fixture(true);
        let record = allocate(&zone, 310);
        assert!(zone.mark_native_owned(record));
        let exact = zone.record_ref(record);
        let seq = zone.next_seq(record);
        zone.arm_timer(SLOT, record, seq).unwrap();
        let guard = zone
            .object_wait(key(1), &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        guard
            .park_until(
                guard.snapshot(),
                record,
                OperationToken::new(310, 1).unwrap(),
                1_000,
            )
            .unwrap();
        drop(guard);
        zone.leave_guest(SLOT, &SpinForever, &OwedPasses::new());
        assert_eq!(zone.take_foreign_timer(SLOT).unwrap().record, exact);
        assert!(zone.reset_slot(SLOT));
        assert_eq!(
            zone.expire_native_timer(crate::CounterTick::new(999), &SpinForever, &|owned| {
                let _ = owned.into_parts();
            }),
            None
        );
        assert_eq!(
            zone.expire_native_timer(crate::CounterTick::new(1_000), &SpinForever, &|owned| {
                let _ = owned.into_parts();
            }),
            Some(exact)
        );
        let rec = zone.record(record);
        assert!(rec.object_wait_expired());
        assert!(rec.needs_native_handback());
        assert_eq!(rec.handback(), Some(Handback::Resumed));
        assert_eq!(notify(&zone, 1).0.visited, 0);
        assert_eq!(zone.timer_node_count(), 0);
        assert_eq!(
            zone.expire_native_timer(crate::CounterTick::new(2_000), &SpinForever, &|owned| {
                let _ = owned.into_parts();
            }),
            None
        );
        // SAFETY: the completed transfer gave this fixture exclusive custody.
        assert_eq!(unsafe { rec.take_object_operation() }.unwrap().index(), 310);
        zone.free_record(record);
        assert!(zone.live(exact).is_none());
    }

    #[test]
    fn native_epoll_departure_preserves_timer_until_notification() {
        let zone = fixture(true);
        let record = allocate(&zone, 310);
        assert!(zone.mark_native_owned(record));
        let seq = zone.next_seq(record);
        zone.arm_timer(SLOT, record, seq).unwrap();
        let guard = zone
            .object_wait(key(1), &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        guard
            .park_until(
                guard.snapshot(),
                record,
                OperationToken::new(310, 1).unwrap(),
                1_000,
            )
            .unwrap();
        drop(guard);
        let foreign = zone.take_foreign_timer(SLOT).unwrap();
        assert_eq!(foreign.record, zone.record_ref(record));
        assert_eq!(
            zone.timer_node_count(),
            1,
            "native timer remains admitted across departure"
        );
        assert_eq!(zone.record(record).claim(), Claim::Parked { seq });
        assert_eq!(notify(&zone, 1).0.queued, 1);
        assert_eq!(
            zone.timer_node_count(),
            0,
            "notification cancels transferred deadline"
        );
        assert_eq!(notify(&zone, 1).0.visited, 0, "one notification winner");
        assert!(!zone.record(record).object_wait_expired());
    }

    /// A slot's timer has exactly one owner, and whichever record owns it
    /// is handed to the host at every way the slot's executor leaves EL1:
    /// with its own thread running (a plain exit), with its own thread
    /// parked untimed (the settle path, before `unhome`), and before the
    /// `reset_slot` of a load. The home record's own deadline instead goes
    /// through `unhome`; a woken or stale owner leaves nothing to hand back.
    #[test]
    fn el1_epoll_slot_timer_owner_is_handed_back_at_every_exit() {
        // Plain exit, own thread running: the foreign owner is handed back.
        let zone = fixture(true);
        let foreign = park_foreign_until(&zone, 1, 300, 1_000);
        let owner = zone.timer_owner(SLOT).unwrap();
        assert_eq!(owner.record, zone.record_ref(foreign));
        let taken = zone.take_foreign_timer(SLOT).unwrap();
        assert_eq!(taken.record, zone.record_ref(foreign));
        assert_eq!(taken.seq, owner.seq);
        assert_eq!(zone.timer_owner(SLOT), None, "taken off the timer");
        assert_eq!(zone.take_foreign_timer(SLOT), None, "exactly once");
        assert_eq!(
            zone.claim_for_host(
                taken.record,
                Some(taken.seq),
                Handback::Control,
                &SpinForever,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new()
            ),
            HostClaim::Claimed
        );
        assert_eq!(notify(&zone, 1).0.visited, 0, "the claim unlinked it");

        // A pending reservation cannot displace another live timed park.
        let zone = fixture(true);
        let foreign = park_foreign_until(&zone, 1, 301, 1_000);
        let other = allocate(&zone, 302);
        assert_eq!(zone.arm_timer(SLOT, other, zone.next_seq(other)), Ok(()));
        assert!(zone.timer_admission_available(SLOT));
        assert_eq!(
            zone.timer_owner(SLOT).unwrap().record,
            zone.record_ref(foreign)
        );

        // Settle path: the home record parked untimed, the foreign record
        // owns the timer. The foreign park is handed back; `unhome` returns
        // no deadline for the home record.
        let home = zone
            .current_or_new(
                SLOT,
                ThreadIdentity {
                    tid: 77,
                    serial: 77,
                    mm: MM,
                    file_table: 99,
                    generation: 1,
                    affinity_source: crate::AffinitySource::UNBOUND,
                    affinity: 0,
                    lifecycle_page: 0,
                    control_slot: 0,
                },
            )
            .unwrap();
        let guard = zone
            .object_wait(key(2), &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        guard
            .park(guard.snapshot(), home, OperationToken::new(77, 1).unwrap())
            .unwrap();
        drop(guard);
        zone.clear_current(SLOT);
        let taken = zone.take_foreign_timer(SLOT).unwrap();
        assert_eq!(taken.record, zone.record_ref(foreign));
        assert_eq!(zone.unhome(SLOT, home, 0), None);

        // The home record's own timed park is not foreign: `unhome` keeps it.
        let zone = fixture(true);
        let home = park_home_until(&zone, 1, 2_000);
        assert_eq!(zone.take_foreign_timer(SLOT), None);
        let seq = zone.timer_owner(SLOT).unwrap().seq;
        assert_eq!(zone.unhome(SLOT, home, 0), Some((seq, 2_000)));

        // Load path: hand back before the reset clears the timer.
        let zone = fixture(true);
        let foreign = park_foreign_until(&zone, 1, 303, 1_000);
        assert_eq!(
            zone.take_foreign_timer(SLOT).map(|t| t.record),
            Some(zone.record_ref(foreign))
        );
        assert!(zone.reset_slot(SLOT));
        assert_eq!(zone.timer_owner(SLOT), None);

        // A woken owner (a notification won it) is not live: nothing to
        // hand back, and the timer is free again.
        let zone = fixture(true);
        let _ = park_foreign_until(&zone, 1, 304, 1_000);
        assert_eq!(notify(&zone, 1).0.queued, 1);
        assert_eq!(zone.take_foreign_timer(SLOT), None);
        assert!(zone.timer_admission_available(SLOT));
    }

    #[test]
    fn group_stop_survives_deferred_handback_but_preserves_completed_results() {
        for completed in [false, true] {
            let zone = fixture(true);
            let record = park(&zone, 1, 1);
            notify(&zone, 1);
            assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(record));
            let exact = zone.record_ref(record);
            assert_eq!(
                zone.claim_for_host(
                    exact,
                    None,
                    Handback::GroupStop,
                    &SpinForever,
                    &|owned| {
                        let _ = owned.into_parts();
                    },
                    &OwedPasses::new()
                ),
                HostClaim::El1Held { slot: SLOT }
            );
            // A later ordinary control nudge cannot erase the stop cause.
            zone.claim_for_host(
                exact,
                None,
                Handback::Control,
                &SpinForever,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new(),
            );
            if completed {
                // SAFETY: this slot owns the operation as its EL1 adapter.
                unsafe {
                    assert!(zone.record(record).take_object_operation().is_some());
                }
            }
            assert_eq!(
                zone.handback_current(SLOT, record),
                crate::CurrentHandback::HandedBack
            );
            assert_eq!(
                zone.record(record).handback(),
                Some(if completed {
                    Handback::Resumed
                } else {
                    Handback::GroupStop
                })
            );
        }
    }

    #[test]
    fn el1_ipc_wait_host_wake_without_slot_hands_back_exact_operation() {
        let zone = fixture(false);
        let record = park(&zone, 1, 1);
        let (report, handed) = notify(&zone, 1);
        assert_eq!(report.handed, 1);
        assert_eq!(report.queued, 0);
        assert_eq!(handed, [record]);
        let rec = zone.record(record);
        assert!(matches!(rec.claim(), Claim::Host { .. }));
        assert_eq!(rec.handback(), Some(Handback::Resumed));
        // SAFETY: the caller owns the detached host handback.
        assert!(unsafe { rec.take_object_operation() }.is_some());
        assert_eq!(notify(&zone, 1).0.visited, 0);
    }
    #[test]
    fn durable_notification_source_derives_while_queue_is_held() {
        let zone = fixture(true);
        let key = ObjectWaitKey::new(3, 11).unwrap();
        let deliveries = std::cell::Cell::new(0);
        let completion = |owned: OwnedObjectWakeEffects<'_>| {
            assert!(!zone.object_queue_census(key.index()).unwrap().locked);
            let _ = owned.deliver_handbacks(&mut |_| {});
            deliveries.set(deliveries.get() + 1);
        };
        zone.bind_object_wait_with_completion(key, &BoundedSpin(0), &completion)
            .unwrap();
        let source = zone
            .admit_object_notification(key, &BoundedSpin(0), &completion)
            .unwrap()
            .into_source();
        let guard = zone
            .object_wait_with_completion(key, &BoundedSpin(0), &completion)
            .unwrap();
        let before = zone.object_queue_census(key.index()).unwrap().epoch;
        let derived = source.reserve();
        derived.publish(Waker::El1 { slot: SLOT }, &completion);
        assert_eq!(
            zone.object_queue_census(key.index()).unwrap().epoch,
            before + 1
        );
        assert!(zone.object_queue_census(key.index()).unwrap().locked);
        assert_eq!(deliveries.get(), 0);
        drop(guard);
        assert_eq!(
            deliveries.get(),
            1,
            "holder must deliver actual owned effects after unlock"
        );
        assert!(!zone.object_queue_census(key.index()).unwrap().locked);
    }
    #[test]
    fn durable_notification_source_and_derived_ticket_exclude_rebind() {
        let zone = fixture(true);
        let key = ObjectWaitKey::new(3, 11).unwrap();
        let successor = ObjectWaitKey::new(3, 12).unwrap();
        let completion = |owned: OwnedObjectWakeEffects<'_>| {
            let _ = owned.deliver_handbacks(&mut |_| {});
        };
        zone.bind_object_wait_with_completion(key, &BoundedSpin(0), &completion)
            .unwrap();
        let source = zone
            .admit_object_notification(key, &BoundedSpin(0), &completion)
            .unwrap()
            .into_source();
        let ticket = source.reserve();
        assert_eq!(
            zone.bind_object_wait_with_completion(successor, &BoundedSpin(0), &completion),
            Err(ObjectWaitError::Occupied)
        );
        drop(source);
        // Retirement of the source cannot recycle an outstanding old ticket.
        assert_eq!(
            zone.bind_object_wait_with_completion(successor, &BoundedSpin(0), &completion),
            Err(ObjectWaitError::Occupied)
        );
        ticket.publish(Waker::El1 { slot: SLOT }, &completion);
        zone.bind_object_wait_with_completion(successor, &BoundedSpin(0), &completion)
            .unwrap();
        let census = zone.object_queue_census(successor.index()).unwrap();
        assert_eq!(census.generation, 12);
        assert_eq!(
            census.epoch, 1,
            "old publication cannot wake recycled incarnation"
        );
        assert!(matches!(
            zone.object_wait_with_completion(key, &BoundedSpin(0), &completion),
            Err(ObjectWaitError::Stale)
        ));
    }
    #[test]
    fn borrowed_notification_source_cannot_retire_its_owner() {
        let zone = fixture(true);
        let key = ObjectWaitKey::new(3, 11).unwrap();
        let successor = ObjectWaitKey::new(3, 12).unwrap();
        let completion = |owned: OwnedObjectWakeEffects<'_>| {
            let _ = owned.deliver_handbacks(&mut |_| {});
        };
        zone.bind_object_wait_with_completion(key, &BoundedSpin(0), &completion)
            .unwrap();
        let source = zone
            .admit_object_notification(key, &BoundedSpin(0), &completion)
            .unwrap()
            .into_source();
        {
            let view = source.borrow();
            drop(view.reserve());
        }
        assert_eq!(
            zone.bind_object_wait_with_completion(successor, &BoundedSpin(0), &completion),
            Err(ObjectWaitError::Occupied),
            "borrowed view must not release durable admission"
        );
        drop(source);
        zone.bind_object_wait_with_completion(successor, &BoundedSpin(0), &completion)
            .unwrap();
    }
    #[test]
    fn completion_host_publisher_needs_no_el1_slot() {
        use std::cell::RefCell;
        for running in [false, true] {
            let zone = fixture(running);
            let key = ObjectWaitKey::new(3, 11).unwrap();
            let delivered = RefCell::new(Vec::new());
            let completion = |owned: OwnedObjectWakeEffects<'_>| {
                assert!(!zone.object_queue_census(key.index()).unwrap().locked);
                let (waker, effects) =
                    owned.deliver_handbacks(&mut |r| delivered.borrow_mut().push(r));
                assert_eq!(waker, Waker::Host);
                assert!(
                    !effects.queued_own && !effects.misplaced,
                    "a host publisher has no own guest slot"
                );
                if running {
                    assert_eq!(effects.sgi_slots().collect::<Vec<_>>(), [SLOT]);
                }
            };
            zone.bind_object_wait_with_completion(key, &BoundedSpin(0), &completion)
                .unwrap();
            let source = zone
                .admit_object_notification(key, &BoundedSpin(0), &completion)
                .unwrap()
                .into_source();
            let record = allocate(&zone, 490);
            {
                let guard = zone
                    .object_wait_with_completion(key, &BoundedSpin(0), &completion)
                    .unwrap();
                guard
                    .park(
                        guard.snapshot(),
                        record,
                        OperationToken::new(490, 11).unwrap(),
                    )
                    .unwrap();
            }
            source.reserve().publish(Waker::Host, &completion);
            if running {
                assert!(matches!(
                    zone.record(record).claim(),
                    Claim::Queued { slot: SLOT, .. }
                ));
                assert!(delivered.borrow().is_empty());
            } else {
                assert!(matches!(zone.record(record).claim(), Claim::Host { .. }));
                assert_eq!(*delivered.borrow(), [zone.record_ref(record)]);
            }
        }
    }

    #[test]
    fn completion_placement_tries_each_distinct_slot_once() {
        use std::cell::Cell;
        struct NoWait(Cell<usize>);
        impl LockWait for NoWait {
            fn wait(&self, attempt: u32) -> bool {
                assert_eq!(attempt, 1, "no repeated lock attempt");
                self.0.set(self.0.get() + 1);
                false
            }
        }
        let zone = fixture(true);
        let record = park(&zone, 1, 492);
        let guard = zone
            .object_wait(key(1), &BoundedSpin(0), &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        let from = zone.record(record).claim();
        let held_passes = OwedPasses::new();
        let held_slot = zone.slot_lock(SLOT, &BoundedSpin(0), &held_passes).unwrap();
        let attempts = NoWait(Cell::new(0));
        assert!(matches!(
            zone.place_in_guest(
                record,
                from,
                None,
                &attempts,
                |_| guard.unlink(record),
                &OwedPasses::new()
            ),
            Placement::NoSlot
        ));
        assert_eq!(attempts.0.get(), 1, "duplicate candidates do not retry");
        assert_eq!(zone.record(record).claim(), from);
        drop(held_slot);
        assert!(matches!(
            zone.place_in_guest(
                record,
                from,
                None,
                &attempts,
                |_| guard.unlink(record),
                &OwedPasses::new()
            ),
            Placement::Placed(_)
        ));
        assert_eq!(attempts.0.get(), 1);
    }

    #[test]
    fn completion_host_publish_held_by_guest_delivers_owned_handback() {
        use std::cell::Cell;
        let zone = fixture(true);
        let key = ObjectWaitKey::new(3, 11).unwrap();
        let delivered = Cell::new(None);
        let guest_completion = |owned: OwnedObjectWakeEffects<'_>| {
            assert!(!zone.object_queue_census(key.index()).unwrap().locked);
            let (waker, effects, deferred) = owned.defer_handbacks();
            assert_eq!(waker, Waker::Host);
            delivered.set(Some((effects, deferred)));
        };
        zone.bind_object_wait_with_completion(key, &BoundedSpin(0), &guest_completion)
            .unwrap();
        let source = zone
            .admit_object_notification(key, &BoundedSpin(0), &guest_completion)
            .unwrap()
            .into_source();
        let record = allocate(&zone, 491);
        let guard = zone
            .object_wait_with_completion(key, &BoundedSpin(0), &guest_completion)
            .unwrap();
        guard
            .park(
                guard.snapshot(),
                record,
                OperationToken::new(491, 11).unwrap(),
            )
            .unwrap();
        let held_passes = OwedPasses::new();
        let held_slot = zone.slot_lock(SLOT, &BoundedSpin(0), &held_passes).unwrap();
        std::thread::scope(|scope| {
            let (release, released) = std::sync::mpsc::channel();
            let holder = scope.spawn(move || {
                // Bound the regression witness, not the production operation.
                let forced = released
                    .recv_timeout(std::time::Duration::from_secs(2))
                    .is_err();
                drop(held_slot);
                forced
            });
            source
                .reserve()
                .publish(Waker::Host, &|_| panic!("queue holder owns delivery"));
            assert!(delivered.get().is_none());
            drop(guard);
            let _ = release.send(());
            assert!(
                !holder.join().unwrap(),
                "completion delivery waited for a held target slot"
            );
        });
        assert_eq!(delivered.get(), Some((WakeEffects::default(), true)));
        assert!(matches!(
            zone.record(record).claim(),
            Claim::Transferring { .. }
        ));
        let mut handed = Vec::new();
        zone.take_completion_handbacks(&SpinForever, &mut |r| handed.push(r));
        assert_eq!(handed, [zone.record_ref(record)]);
        assert!(matches!(zone.record(record).claim(), Claim::Host { .. }));
        let placement = zone.place_from_host(record, &OwedPasses::new()).unwrap();
        assert_eq!(placement.slot, SLOT);
        assert!(zone.place_from_host(record, &OwedPasses::new()).is_none());
        let mut duplicate = Vec::new();
        zone.take_completion_handbacks(&SpinForever, &mut |r| duplicate.push(r));
        assert!(duplicate.is_empty());
        assert_eq!(zone.slot(SLOT).len.load(Ordering::Relaxed), 1);
        // SAFETY: the test owns the exact record and no executor is running.
        assert_eq!(
            unsafe { zone.record(record).take_object_operation() }.unwrap(),
            OperationToken::new(491, 11).unwrap()
        );
    }

    /// #3390: an ordinary IRQ preemption (`requeue_preempted`) that lands after
    /// an interrupted wait is switched in and before its replayed syscall
    /// consumes its installed object operation must preserve `Signal` and
    /// `Timeout` (with `service_parked() == false`), while still resetting a
    /// plain `Woken` handback without an installed object operation to `Resumed`.
    /// A committed running record on `SLOT` that owns an adapter operation,
    /// and a bound queue (another record's service queue) to wait on.
    fn running_owner(zone: &ZoneTables, tid: u64) -> (RecordId, ObjectWaitKey) {
        let record = allocate(zone, tid);
        assert!(zone.mark_native_owned(record));
        assert!(
            zone.requeue_preempted(SLOT, record, &OwedPasses::new())
                .is_queued()
        );
        assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(record));
        // SAFETY: the test lane runs this exact record.
        unsafe {
            zone.record(record).restore_object_operation(
                OperationToken::new(0x4000_0051, 0x8000_0000_0000_0007).unwrap(),
            )
        }
        .unwrap();
        let other = allocate(zone, tid + 1);
        let key = ObjectWaitKey::native_service(zone.record_ref(other)).unwrap();
        zone.bind_object_wait(key, &SpinForever, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        (record, key)
    }

    /// Every word a refused park must leave alone.
    fn park_words(zone: &ZoneTables, record: RecordId) -> (Claim, u32, u32, u64, u64, u32, u32) {
        let rec = zone.record(record);
        (
            rec.claim(),
            rec.object.queue.load(Ordering::Relaxed),
            rec.object.expired.load(Ordering::Relaxed),
            rec.object.generation.load(Ordering::Relaxed),
            rec.object.operation.load(Ordering::Relaxed),
            rec.raw_handback(),
            zone.slot(SLOT).current.load(Ordering::Relaxed),
        )
    }

    /// #3720 review P0-1: the running-record proof is checked again under
    /// the queue guard. Each stale or foreign proof, and each record state
    /// the borrowed link may not enter, is refused with the proof returned
    /// and the record, the queue and the slot word unchanged.
    #[test]
    fn running_retained_park_refuses_every_stale_proof_and_occupied_record_unchanged() {
        #[derive(Clone, Copy, Debug)]
        enum Bad {
            ForeignZone,
            StaleIncarnation,
            StalePark,
            UncommittedWake,
            HostRequested,
            NoOperation,
            RetainedAlready,
            ServiceParked,
        }
        let complete = |owned: OwnedObjectWakeEffects<'_, crate::ThreadCtx>| {
            let _ = owned.into_parts();
        };
        for bad in [
            Bad::ForeignZone,
            Bad::StaleIncarnation,
            Bad::StalePark,
            Bad::UncommittedWake,
            Bad::HostRequested,
            Bad::NoOperation,
            Bad::RetainedAlready,
            Bad::ServiceParked,
        ] {
            let zone = fixture(true);
            let foreign = fixture(true);
            let (record, key) = running_owner(&zone, 0x4000_0611);
            let (foreign_record, _) = running_owner(&foreign, 0x4000_0611);
            assert_eq!(record, foreign_record);
            let rec = zone.record(record);
            let mut running = zone.running_record(SLOT, record).unwrap();
            let expected = match bad {
                Bad::ForeignZone => {
                    running = foreign.running_record(SLOT, foreign_record).unwrap();
                    ObjectWaitError::Stale
                }
                Bad::StaleIncarnation => {
                    running.record.incarnation = running.record.incarnation.wrapping_add(1);
                    ObjectWaitError::Stale
                }
                Bad::StalePark => {
                    // The proof's park ended: the record was preempted and
                    // switched in again under the same slot.
                    let seq = zone.next_seq(record);
                    let Claim::OnCpu { slot, seq: old } = rec.claim() else {
                        panic!()
                    };
                    assert_ne!(seq, old);
                    assert!(rec.cas(Claim::OnCpu { slot, seq: old }, Claim::OnCpu { slot, seq }));
                    ObjectWaitError::Occupied
                }
                Bad::UncommittedWake => {
                    // The slot word of a switch-in that still owes its wake.
                    zone.slot(SLOT)
                        .current
                        .store(record.raw() | crate::SWITCHED_WAKE, Ordering::Release);
                    ObjectWaitError::Occupied
                }
                Bad::HostRequested => {
                    assert!(matches!(
                        zone.claim_for_host(
                            zone.record_ref(record),
                            None,
                            Handback::Control,
                            &SpinForever,
                            &complete,
                            &OwedPasses::new()
                        ),
                        HostClaim::El1Held { slot } if slot == SLOT
                    ));
                    ObjectWaitError::Occupied
                }
                Bad::NoOperation => {
                    // SAFETY: the test lane runs this exact record.
                    assert!(unsafe { rec.take_object_operation() }.is_some());
                    ObjectWaitError::Occupied
                }
                Bad::RetainedAlready => {
                    rec.object
                        .expired
                        .fetch_or(RETAINED_WAIT, Ordering::Relaxed);
                    ObjectWaitError::Occupied
                }
                Bad::ServiceParked => {
                    rec.object.expired.fetch_or(SERVICE_PARK, Ordering::Relaxed);
                    ObjectWaitError::Occupied
                }
            };
            let before = park_words(&zone, record);
            let queue = zone.object_wait(key, &SpinForever, &complete).unwrap();
            let refused = queue.park_running_retained_rechecked(queue.snapshot(), running, || true);
            let Err((error, _proof)) = refused else {
                panic!("{bad:?}: the borrowed-link park admitted the record");
            };
            assert_eq!(error, expected, "{bad:?}");
            assert_eq!(park_words(&zone, record), before, "{bad:?}");
            assert_eq!(queue.queue().head.load(Ordering::Relaxed), NIL, "{bad:?}");
            assert_eq!(queue.queue().tail.load(Ordering::Relaxed), NIL, "{bad:?}");
        }

        // The control: a live proof parks, the slot is free and the proof is
        // spent; the queue's release makes the record runnable again.
        let zone = fixture(true);
        let (record, key) = running_owner(&zone, 0x4000_0611);
        let running = zone.running_record(SLOT, record).unwrap();
        {
            let queue = zone.object_wait(key, &SpinForever, &complete).unwrap();
            assert!(
                queue
                    .park_running_retained_rechecked(queue.snapshot(), running, || true)
                    .is_ok()
            );
            assert_eq!(queue.queue().head.load(Ordering::Relaxed), record.raw());
        }
        assert!(matches!(zone.record(record).claim(), Claim::Parked { .. }));
        assert!(zone.record(record).object.retained_wait());
        assert_eq!(zone.slot(SLOT).current(), None);
        assert!(zone.running_record(SLOT, record).is_none());
    }

    /// #3720 review P0-4 (1): a host request that wins `OnCpu` inside the
    /// park's window closes it, and the owner's handback is what it was.
    /// The switch-in of a running record normally leaves `Resumed` there,
    /// which the park's own `Resumed` would hide, so this row stores the
    /// handback a control claim leaves (`Control`) before the park.
    #[test]
    fn running_retained_park_closed_by_a_host_request_restores_the_handback() {
        let complete = |owned: OwnedObjectWakeEffects<'_, crate::ThreadCtx>| {
            let _ = owned.into_parts();
        };
        let zone = fixture(true);
        let (record, key) = running_owner(&zone, 0x4000_0621);
        let rec = zone.record(record);
        assert_eq!(
            rec.store_owner_wake(Handback::Control, None),
            crate::OwnerWake::Written
        );
        let before = park_words(&zone, record);
        let running = zone.running_record(SLOT, record).unwrap();
        let queue = zone.object_wait(key, &SpinForever, &complete).unwrap();
        let refused = queue.park_running_retained_rechecked(queue.snapshot(), running, || {
            assert!(matches!(
                zone.claim_for_host(
                    zone.record_ref(record),
                    None,
                    Handback::Signal,
                    &SpinForever,
                    &complete,
                    &OwedPasses::new()
                ),
                HostClaim::El1Held { slot } if slot == SLOT
            ));
            true
        });
        assert!(matches!(refused, Err((ObjectWaitError::Occupied, _))));
        let after = park_words(&zone, record);
        assert!(matches!(after.0, Claim::OnCpuRequested { slot, .. } if slot == SLOT));
        assert_eq!(
            (after.1, after.2, after.3, after.4, after.5, after.6),
            (before.1, before.2, before.3, before.4, before.5, before.6),
            "the closed park did not return the record unchanged"
        );
        assert_eq!(rec.raw_handback(), Handback::Control as u32);
        assert_eq!(queue.queue().head.load(Ordering::Relaxed), NIL);
    }

    #[test]
    fn requeue_preempted_preserves_signal_and_timeout_while_object_operation_is_installed() {
        for kind in [Handback::Signal, Handback::Timeout] {
            let zone = fixture(true);
            let record = allocate(&zone, 501);
            assert!(zone.mark_native_owned(record));
            let record_ref = zone.record_ref(record);
            assert!(
                zone.requeue_preempted(SLOT, record, &OwedPasses::new())
                    .is_queued()
            );
            assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(record));
            let key = ObjectWaitKey::native_service(record_ref).unwrap();
            zone.bind_object_wait(key, &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
            let op = OperationToken::new(u64::from(record.raw()), 41).unwrap();
            {
                let queue = zone
                    .object_wait(key, &SpinForever, &|owned| {
                        let _ = owned.into_parts();
                    })
                    .unwrap();
                assert!(
                    queue
                        .park_rechecked(queue.snapshot(), record, op, || true)
                        .is_ok()
                );
            }
            assert_eq!(
                zone.claim_for_host(
                    record_ref,
                    None,
                    kind,
                    &SpinForever,
                    &|owned| {
                        let _ = owned.into_parts();
                    },
                    &OwedPasses::new(),
                ),
                HostClaim::Claimed
            );
            assert!(
                zone.place_native_handback(record_ref, &OwedPasses::new())
                    .is_some()
            );
            let selected = zone.switch_in_full(SLOT, &OwedPasses::new()).unwrap();
            assert_eq!(selected.record(), record);
            assert!(!zone.record(record).service_parked());
            assert!(zone.record(record).has_object_operation());
            assert_eq!(zone.record(record).handback(), Some(kind));

            assert!(
                zone.requeue_preempted(SLOT, record, &OwedPasses::new())
                    .is_queued()
            );
            assert_eq!(
                zone.record(record).handback(),
                Some(kind),
                "requeue_preempted overwrote live {kind:?} handback while object operation was still installed"
            );
            let resumed = zone.switch_in_full(SLOT, &OwedPasses::new()).unwrap();
            assert_eq!(resumed.record(), record);
            assert_eq!(zone.record(record).handback(), Some(kind));
        }

        // Control 1: `Woken` WITH an installed object operation is delivered
        // and consumed at switch-in; preemption leaves it `Resumed`.
        {
            let zone = fixture(true);
            let woken_op = allocate(&zone, 503);
            assert!(zone.mark_native_owned(woken_op));
            let woken_ref = zone.record_ref(woken_op);
            assert!(
                zone.requeue_preempted(SLOT, woken_op, &OwedPasses::new())
                    .is_queued()
            );
            assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(woken_op));
            let key = ObjectWaitKey::native_service(woken_ref).unwrap();
            zone.bind_object_wait(key, &SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
            let op = OperationToken::new(u64::from(woken_op.raw()), 43).unwrap();
            {
                let queue = zone
                    .object_wait(key, &SpinForever, &|owned| {
                        let _ = owned.into_parts();
                    })
                    .unwrap();
                assert!(
                    queue
                        .park_rechecked(queue.snapshot(), woken_op, op, || true)
                        .is_ok()
                );
            }
            assert_eq!(
                zone.claim_for_host(
                    woken_ref,
                    None,
                    Handback::Woken,
                    &SpinForever,
                    &|owned| {
                        let _ = owned.into_parts();
                    },
                    &OwedPasses::new(),
                ),
                HostClaim::Claimed
            );
            assert!(
                zone.place_native_handback(woken_ref, &OwedPasses::new())
                    .is_some()
            );
            assert_eq!(zone.record(woken_op).handback(), Some(Handback::Woken));
            let selected = zone.switch_in_full(SLOT, &OwedPasses::new()).unwrap();
            assert_eq!(selected.record(), woken_op);
            assert!(
                zone.commit_switch_in(SLOT, selected).is_some(),
                "Woken result must be delivered"
            );
            assert!(zone.record(woken_op).has_object_operation());
            assert_eq!(zone.record(woken_op).handback(), Some(Handback::Resumed));
            assert!(
                zone.requeue_preempted(SLOT, woken_op, &OwedPasses::new())
                    .is_queued()
            );
            assert_eq!(
                zone.record(woken_op).handback(),
                Some(Handback::Resumed),
                "requeue_preempted must not restore a consumed Woken handback"
            );
        }

        // Control 2: a plain `Woken` handback without an installed object
        // operation is likewise consumed before preemption.
        let zone = fixture(true);
        let plain = allocate(&zone, 502);
        let bucket = ZoneTables::bucket_of(1, 0x2000);
        let seq = zone.next_seq(plain);
        {
            let guard = zone.lock(bucket, &SpinForever).unwrap();
            zone.enqueue(&guard, plain, seq, 1, 0x2000, u32::MAX, 0)
                .unwrap();
            assert!(zone.publish_guest_park(&guard, SLOT, plain, seq));
        }
        assert_eq!(
            zone.claim_for_host(
                zone.record_ref(plain),
                None,
                Handback::Woken,
                &SpinForever,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new(),
            ),
            HostClaim::Claimed
        );
        assert!(zone.place_from_host(plain, &OwedPasses::new()).is_some());
        assert_eq!(zone.record(plain).handback(), Some(Handback::Woken));
        let selected = zone.switch_in_full(SLOT, &OwedPasses::new()).unwrap();
        assert_eq!(selected.record(), plain);
        assert!(
            zone.commit_switch_in(SLOT, selected).is_some(),
            "Woken result must be delivered"
        );
        assert_eq!(zone.record(plain).handback(), Some(Handback::Resumed));
        assert!(
            zone.requeue_preempted(SLOT, plain, &OwedPasses::new())
                .is_queued()
        );
        assert_eq!(zone.record(plain).handback(), Some(Handback::Resumed));
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for ObjectQueue {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                lock: _,
                head: _,
                tail: _,
                generation: _,
                epoch: _,
                completion_mode: _,
                notification_waker: _,
                publishers: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.lock,
            base_offset + ::core::mem::offset_of!(Self, lock) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.head,
            base_offset + ::core::mem::offset_of!(Self, head) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.tail,
            base_offset + ::core::mem::offset_of!(Self, tail) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.generation,
            base_offset + ::core::mem::offset_of!(Self, generation) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.epoch,
            base_offset + ::core::mem::offset_of!(Self, epoch) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.completion_mode,
            base_offset + ::core::mem::offset_of!(Self, completion_mode) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.notification_waker,
            base_offset + ::core::mem::offset_of!(Self, notification_waker) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.publishers,
            base_offset + ::core::mem::offset_of!(Self, publishers) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for ObjectRecord {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                queue: _,
                prev: _,
                next: _,
                expired: _,
                generation: _,
                operation: _,
                operation_generation: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.queue,
            base_offset + ::core::mem::offset_of!(Self, queue) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.prev,
            base_offset + ::core::mem::offset_of!(Self, prev) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.next,
            base_offset + ::core::mem::offset_of!(Self, next) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.expired,
            base_offset + ::core::mem::offset_of!(Self, expired) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.generation,
            base_offset + ::core::mem::offset_of!(Self, generation) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.operation,
            base_offset + ::core::mem::offset_of!(Self, operation) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.operation_generation,
            base_offset + ::core::mem::offset_of!(Self, operation_generation) as u64,
            sink,
        );
    }
}
