//! Linux read(2)/write(2) on pipes and eventfds served in EL1, on the shared
//! IPC objects (`carrick_el1_abi::ipc`) shared by ring and host venues.
//!
//! Decoding (descriptor access, O_NONBLOCK, buffer sizes) and Linux results
//! (EOF, EAGAIN, EBADF, EINVAL, EPIPE + SIGPIPE) live here; the staged copy
//! and object mechanics are neutral (`substrate::ipc`), and blocking uses the
//! scheduler's object waits.
//!
//! # One operation, one owner
//!
//! A served call pins its exact open description (a brief table lock), then
//! records itself as an [`IpcOperation`] behind an owned [`IpcOpToken`]
//! before any effect. Each attempt locks one object, runs one staged step
//! (only delivered bytes are consumed or published), publishes readiness and
//! notifies the lane's waiters under the object lock, then unlocks and sends
//! SGIs. A blocking call parks with the token and the SVC instruction as its
//! resumption entry; on wake the thread re-enters the SVC with its original
//! registers and this adapter takes the token BEFORE any fd lookup, so a
//! closed or reused descriptor number never redirects it and no byte is
//! replayed. A final description release found on completion is performed
//! here (the object lock is only ever held for short sections, so EL1 waits
//! for it), waking the peer lane.
//!
//! # Leaving EL1
//!
//! - An unchanged `Forward` happens only before any effect of a call that
//!   never parked (host-backed descriptions, unpublished tables, contended
//!   locks, a first copy that faults, EPIPE with no progress).
//! - A call that would block parks in the zone even with host work pending
//!   on the vCPU; the vCPU then leaves at once (`Idle`) so the host settles
//!   the parked thread, delivering a pending signal to it there.
//! - After progress, or for any resumed operation, EL1 never forwards the
//!   original call. It completes it, or hands the owned operation to the host
//!   with an [`IPC_HANDBACK_NR`] frame: `x0` holds the packed raw token, every
//!   other argument register is untouched, and the record says what to do
//!   ([`IpcHandback`]) and carries the original `x0` and syscall number.

extern crate alloc;

use super::sched::{Sched, Served, ThreadCpu, UserWord};
use crate::dispatch::GuestDispatchFrame;
use carrick_core::mm::transaction::{CopyoutDelivery, CopyoutRequest};
use carrick_el1::substrate::file::UserCopy;
use carrick_el1::substrate::ipc::{
    PrefixCopy, StepStatus, from_sched_token, to_sched_token, wait_key, with_ipc_token,
};
#[cfg(test)]
use carrick_el1_abi::TrapFrame;
pub use carrick_el1_abi::ipc::IPC_HANDBACK_NR;
use carrick_el1_abi::ipc::fd::{AccessMode, Error as FdError, Fd, TableId};
use carrick_el1_abi::ipc::pipe::{WaitFor, WakeSet};
use carrick_el1_abi::ipc::{
    IpcBacking, IpcCallFlags, IpcError, IpcEventValue, IpcHandback, IpcLockHolder, IpcMmKey,
    IpcObjectHandle, IpcOpKind, IpcOpToken, IpcOperation, IpcRegion, IpcReleased, IpcSelectOutput,
    IpcTaskKey, IpcUserVa, OfdPin, RawOfdPin, RawTableId, WriteProgress,
};
use carrick_el1_abi::ipc_tables::IpcTableMap;
use carrick_el1_abi::{CurrentTask, EL1_GUEST_LOCK_SPINS, IpcLeave, IpcWait};
use carrick_personality_linux::dispatch::SyscallFrame;
use carrick_sched_core::object_wait::{ObjectStateSnapshot, ObjectWaitError, OperationToken};
use carrick_sched_core::{LockWait, ShortLockSpin, WakeEffects};
use core::sync::atomic::Ordering;

/// Linux AArch64 values this adapter decodes and returns.
mod linux {
    pub const SYS_READ: usize = 63;
    pub const SYS_WRITE: usize = 64;
    pub const SYS_READV: usize = carrick_personality_linux::crossing::nr::READV.raw() as usize;
    pub const SYS_WRITEV: usize = carrick_personality_linux::crossing::nr::WRITEV.raw() as usize;
    pub const SYS_SENDTO: usize = carrick_personality_linux::crossing::nr::SENDTO.raw() as usize;
    pub const SYS_RECVFROM: usize =
        carrick_personality_linux::crossing::nr::RECVFROM.raw() as usize;
    pub const SYS_SPLICE: usize = carrick_personality_linux::crossing::nr::SPLICE.raw() as usize;
    pub const SYS_TEE: usize = carrick_personality_linux::crossing::nr::TEE.raw() as usize;
    pub const EBADF: i64 = -9;
    pub const EAGAIN: i64 = -11;
    pub const EINVAL: i64 = -22;
    pub const EPIPE: i64 = -32;
    pub const ENOTSOCK: i64 = -88;
    /// Largest byte count one read/write transfers (`MAX_RW_COUNT`).
    pub const MAX_RW_COUNT: u64 = 0x7fff_f000;
    /// eventfd reads and writes move one native-endian u64.
    pub const EVENTFD_WORD: u64 = 8;
}
pub use linux::{SYS_READ, SYS_WRITE};

mod epoll;
mod splice;
pub use epoll::{SYS_EPOLL_PWAIT, SYS_EPOLL_PWAIT2};
mod execution;
pub use execution::{IpcExecution, NativeIpcExecution};
mod epoll_harvest;
mod file_lock;
pub mod readiness_set;
pub(crate) use file_lock::{LockCall, serve_file_lock};

/// One Linux syscall argument word from the shared frame.
fn argument_word(frame: &impl GuestDispatchFrame, index: usize) -> u64 {
    frame.argument(index).unwrap_or_else(|| {
        crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding)
    })
}

/// The canonical Linux ordinal family selection decodes.
fn ordinal(frame: &impl GuestDispatchFrame) -> usize {
    frame.canonical_ordinal().raw() as usize
}

fn set_result(frame: &mut impl GuestDispatchFrame, value: u64) {
    frame.set_result(carrick_guest_arch::NativeReturnWord(value));
}

/// Where the venue finds a task's descriptor table in the shared authority.
/// Returns a table only when it is the task's complete descriptor namespace
/// (a missing descriptor is then EBADF, not a host descriptor).
pub trait IpcTables {
    fn table_for_file_table(&self, file_table: u64) -> Option<RawTableId>;
    fn table_of(&self, task: &CurrentTask) -> Option<RawTableId> {
        self.table_for_file_table(task.linux.file_table.load(Ordering::Acquire))
    }
    fn owned_table_of(&self, _task: &CurrentTask) -> Option<RawTableId> {
        None
    }
    fn is_owned_table(&self, task: &CurrentTask) -> bool {
        self.owned_table_of(task).is_some()
    }
}

/// The shared IPC authority as this venue maps it.
pub struct IpcVenue<'a> {
    pub region: IpcRegion<'a>,
    pub tables: &'a dyn IpcTables,
}

/// How a read/write reached the IPC adapter ended.
pub use carrick_personality_linux::dispatch::IpcServed;

/// Retire a native namespace through the same physical-release owner used by
/// host tables. Exit revokes the numeric namespace in ring, then leaves every
/// backing and the table extent on the existing retirement queue. The host
/// drain can take object locks without spinning an EL1 vCPU behind a host
/// holder that may itself be waiting for that vCPU to return.
pub fn retire_namespace(
    region: &IpcRegion<'_>,
    table: carrick_el1_abi::ipc::fd::TableId,
    task: &CurrentTask,
) -> Result<(), carrick_el1_abi::ipc::IpcError> {
    use carrick_el1_abi::ipc::IpcError;
    let authority = region.fd(carrick_sched_core::ShortLockSpin);
    authority
        .retire_table(table, |_| false, |_| {})
        .map_err(IpcError::Fd)?;
    // Publish boundary work after the retirement link is visible. The exit
    // path already crosses to its lifecycle owner, which drains this exact
    // queue and applies EOF/EPIPE wakes through the canonical host release.
    task.linux.mark_pending_host_work();
    Ok(())
}

fn release_native_description<C: carrick_el1_abi::EntryContext>(
    region: &IpcRegion<'_>,
    description: carrick_el1_abi::ipc::fd::Description,
    zone: &carrick_sched_core::ZoneTables<C>,
    slot: carrick_el1_abi::SlotId,
    task: &CurrentTask,
) -> Result<(), carrick_el1_abi::ipc::IpcError> {
    use carrick_el1_abi::ipc::IpcError;
    match region.release_backing(description.backing, &Finish)? {
        IpcReleased::Object { wake, freed } => {
            if wake.host_owed {
                task.linux.mark_pending_host_work();
            }
            let targets = [
                (!freed && wake.readers, wake.object, WaitFor::Readable),
                (!freed && wake.writers, wake.object, WaitFor::Writable),
            ];
            for (due, object, lane) in targets.into_iter().chain(
                wake.epolls
                    .iter()
                    .map(|object| (true, object, WaitFor::Readable)),
            ) {
                let Some(key) = due.then(|| wait_key(object, lane)).flatten() else {
                    continue;
                };
                let result = loop {
                    match carrick_core::wait::notify_object(zone, slot, key, &|owned| {
                        crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
                    }) {
                        Err(ObjectWaitError::Busy) => core::hint::spin_loop(),
                        other => break other,
                    }
                };
                let (report, effects) = match result {
                    Ok(result) => result,
                    Err(ObjectWaitError::Stale) => continue,
                    Err(_) => return Err(IpcError::Corrupt),
                };
                if report.deferred != 0 {
                    task.linux.mark_pending_host_work();
                }
                crate::sched::object_wait::deliver_wake_effects(zone, slot, effects);
            }
        }
        IpcReleased::Epoll => {}
        IpcReleased::Host(_) => return Err(IpcError::Corrupt),
    }
    Ok(())
}

/// Deliver the shared epoll core's publication after dropping object locks.
pub(crate) fn notify_native_wake<C: carrick_el1_abi::EntryContext>(
    wake: carrick_el1_abi::ipc::IpcWake,
    zone: Option<(&carrick_sched_core::ZoneTables<C>, carrick_el1_abi::SlotId)>,
    task: &CurrentTask,
) {
    if wake.host_owed {
        task.linux.mark_pending_host_work();
    }
    let Some((zone, slot)) = zone else {
        return;
    };
    for (due, object, lane) in [
        (wake.readers, wake.object, WaitFor::Readable),
        (wake.writers, wake.object, WaitFor::Writable),
    ]
    .into_iter()
    .chain(
        wake.epolls
            .iter()
            .map(|object| (true, object, WaitFor::Readable)),
    ) {
        let Some(key) = due.then(|| wait_key(object, lane)).flatten() else {
            continue;
        };
        let result = loop {
            match carrick_core::wait::notify_object(zone, slot, key, &|owned| {
                crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
            }) {
                Err(ObjectWaitError::Busy) => core::hint::spin_loop(),
                result => break result,
            }
        };
        if let Ok((report, effects)) = result {
            if report.deferred != 0 {
                task.linux.mark_pending_host_work();
            }
            crate::sched::object_wait::deliver_wake_effects(zone, slot, effects);
        }
    }
}

/// Give up advisory locks in the zone's lock table and wake the waiters
/// parked on it (their calls rerun and probe once). With no zone in hand the
/// wake is the host's: its release drain reaps and publishes again.
pub(crate) fn release_native_locks<C: carrick_el1_abi::EntryContext>(
    region: &IpcRegion<'_>,
    zone: Option<(&carrick_sched_core::ZoneTables<C>, carrick_el1_abi::SlotId)>,
    task: &CurrentTask,
    release: impl FnOnce(&carrick_el1_abi::ipc::fd::record_lock::LockTable<'_>) -> bool,
) -> Result<(), carrick_el1_abi::ipc::IpcError> {
    if let Some(wake) = region.release_file_locks(&EL1_WAIT, release)? {
        if zone.is_none() {
            task.linux.mark_pending_host_work();
        }
        notify_native_wake(wake, zone, task);
    }
    Ok(())
}

/// A close of any descriptor naming `file` through `table` (close(2), the
/// descriptor a dup2(2) replaces, exec's close-on-exec sweep): the table's
/// record locks on that file end (fcntl(2)).
pub(crate) fn release_record_locks<C: carrick_el1_abi::EntryContext>(
    region: &IpcRegion<'_>,
    zone: Option<(&carrick_sched_core::ZoneTables<C>, carrick_el1_abi::SlotId)>,
    task: &CurrentTask,
    table: TableId,
    file: carrick_el1_abi::ipc::fd::record_lock::FileIdentity,
) -> Result<(), carrick_el1_abi::ipc::IpcError> {
    use carrick_el1_abi::ipc::fd::record_lock::LockOwner;
    release_native_locks(region, zone, task, |locks| {
        locks.release_file(file, LockOwner::table(table))
    })
}

/// exec(2)'s close-on-exec sweep closes descriptors of the files it names:
/// release this table's record locks on each before the sweep. A table
/// that holds no record lock scans nothing.
pub(crate) fn release_exec_record_locks<C: carrick_el1_abi::EntryContext>(
    region: &IpcRegion<'_>,
    zone: Option<(&carrick_sched_core::ZoneTables<C>, carrick_el1_abi::SlotId)>,
    task: &CurrentTask,
    table: TableId,
) -> Result<(), carrick_el1_abi::ipc::IpcError> {
    use carrick_el1_abi::ipc::fd::record_lock::{LockClass, LockOwner};
    let holds = match region.existing_file_locks(&EL1_WAIT)? {
        Some(locks) => locks
            .table()
            .holds(LockOwner::table(table), LockClass::Record),
        None => false,
    };
    if !holds {
        return Ok(());
    }
    let authority = region.fd(EL1_WAIT);
    let capacity = authority
        .backing_capacity(table)
        .map_err(carrick_el1_abi::ipc::IpcError::Fd)?;
    for fd in 0..capacity {
        let fd = Fd(fd as i32);
        if authority.getfd(table, fd) == Ok(true)
            && let Ok(Some(file)) = authority.file_identity(table, fd)
        {
            release_record_locks(region, zone, task, table, file)?;
        }
    }
    Ok(())
}

pub(crate) fn is_zone_releasable_backing(
    description: carrick_el1_abi::ipc::fd::Description,
) -> bool {
    !matches!(
        IpcBacking::decode(description.backing),
        Some(IpcBacking::Host(_))
    )
}

#[inline(never)]
pub(crate) fn can_release_backing_in_ring(
    region: &IpcRegion<'_>,
    description: carrick_el1_abi::ipc::fd::Description,
) -> bool {
    match IpcBacking::decode(description.backing) {
        Some(IpcBacking::Epoll { object }) => !region.epoll_needs_host_release(object),
        _ => is_zone_releasable_backing(description),
    }
}

#[inline(never)]
pub(crate) fn unpin_in_ring(
    region: &IpcRegion<'_>,
    pin: OfdPin,
) -> Result<carrick_el1_abi::ipc::fd::DeferredRelease, carrick_el1_abi::ipc::fd::Error> {
    region.fd(EL1_WAIT).unpin_filtered(pin, |description| {
        can_release_backing_in_ring(region, description)
    })
}

pub(crate) fn settle_native_release<C: carrick_el1_abi::EntryContext>(
    region: &IpcRegion<'_>,
    release: carrick_el1_abi::ipc::fd::DeferredRelease,
    zone: Option<(&carrick_sched_core::ZoneTables<C>, carrick_el1_abi::SlotId)>,
    task: &CurrentTask,
) -> Result<(), carrick_el1_abi::ipc::IpcError> {
    use carrick_el1_abi::ipc::fd::DeferredRelease;
    match release {
        DeferredRelease::None => Ok(()),
        DeferredRelease::Deferred(key) => {
            // The description's last reference: its OFD and flock(2) locks
            // end here, whoever drops it (fcntl(2), flock(2)).
            release_native_locks(region, zone, task, |locks| {
                locks.release_owner(
                    carrick_el1_abi::ipc::fd::record_lock::LockOwner::Description(key),
                )
            })?;
            task.linux.mark_pending_host_work();
            Ok(())
        }
        DeferredRelease::Now(description) => {
            if let Some((zone, slot)) = zone {
                release_native_description(region, description, zone, slot, task)
            } else {
                match region.release_backing(description.backing, &Finish)? {
                    IpcReleased::Object { wake, .. } => {
                        if wake.host_owed {
                            task.linux.mark_pending_host_work();
                        }
                        Ok(())
                    }
                    IpcReleased::Epoll => Ok(()),
                    IpcReleased::Host(_) => Err(carrick_el1_abi::ipc::IpcError::Corrupt),
                }
            }
        }
    }
}

/// Tables resolved through the host-published [`IpcTableMap`], keyed by the
/// running task's host file table (which an EL1 switch-in updates): a table
/// with no entry is not served.
pub struct MapTables<'a>(pub &'a IpcTableMap);

impl IpcTables for MapTables<'_> {
    fn table_for_file_table(&self, file_table: u64) -> Option<RawTableId> {
        self.0.lookup(file_table)
    }
    // Execution retains this task's host binding or native namespace.
    // Only unrelated map entries can be mid-publication here.
    fn table_of(&self, task: &CurrentTask) -> Option<RawTableId> {
        self.0
            .lookup_retained_binding(task.linux.file_table.load(Ordering::Acquire))
    }
    fn owned_table_of(&self, task: &CurrentTask) -> Option<RawTableId> {
        self.0
            .lookup_owned(task.linux.file_table.load(Ordering::Acquire))
    }
}

/// The shared IPC authority EL1 serves from: the window the runtime maps at
/// `EL1_IPC_BASE`, once the host authority has published its directory.
/// Unmapped or unpublished, the attach fails and every call forwards.
#[cfg(target_os = "none")]
pub fn guest_venue(slot: u32) -> Option<IpcVenue<'static>> {
    static TABLES: GuestTables = GuestTables;
    // Unmapped at stage-2 until the carrier installs it: never touch the
    // window before the host says so.
    if !carrick_el1_abi::ipc_table_map_guest().window_published() {
        return None;
    }
    let region = carrick_el1_abi::ipc_window_guest()?
        .attach()
        .ok()?
        .for_el1_slot(slot)
        .with_ceiling(&carrick_el1_abi::GUEST_DESCRIPTOR_CEILING);
    Some(IpcVenue {
        region,
        tables: &TABLES,
    })
}

/// Host builds serve no guest: there is no EL1 window to attach.
#[cfg(not(target_os = "none"))]
pub fn guest_venue(_slot: u32) -> Option<IpcVenue<'static>> {
    None
}

#[cfg(target_os = "none")]
struct GuestTables;

#[cfg(target_os = "none")]
impl IpcTables for GuestTables {
    fn table_for_file_table(&self, file_table: u64) -> Option<RawTableId> {
        MapTables(carrick_el1_abi::ipc_table_map_guest()).table_for_file_table(file_table)
    }
    fn table_of(&self, task: &CurrentTask) -> Option<RawTableId> {
        MapTables(carrick_el1_abi::ipc_table_map_guest()).table_of(task)
    }
    fn owned_table_of(&self, task: &CurrentTask) -> Option<RawTableId> {
        MapTables(carrick_el1_abi::ipc_table_map_guest()).owned_table_of(task)
    }
}

const EL1_WAIT: ShortLockSpin = ShortLockSpin;

/// `task`'s complete ring descriptor table, as the fd-core raw table words
/// the native host-file venue names it by. `None` when no complete namespace
/// is published. A host root retains its FileTable binding during execution;
/// a native process retains its directory-owned namespace until retirement.
/// Neither can withdraw this caller's entry while it stages a service, so
/// unrelated in-progress publications must not hide it on either ISA.
pub fn native_table(venue: &IpcVenue<'_>, task: &CurrentTask) -> Option<[u64; 3]> {
    let raw = venue.tables.table_of(task)?;
    Some([raw.authority, raw.index, raw.generation])
}

/// The ring descriptor table a native fork child's `execveat` resolves its
/// descriptor in. A fork child's table is directory-owned and immutable until
/// that process retires it, so this reads the owned entry, which an unrelated
/// in-progress table-map update cannot hide. Unlike [`native_table`], exec
/// requires directory ownership rather than a retained host binding.
pub fn native_exec_table(tables: &dyn IpcTables, task: &CurrentTask) -> Option<[u64; 3]> {
    let raw = tables.owned_table_of(task)?;
    Some([raw.authority, raw.index, raw.generation])
}

/// What `fd` names in `table`, for the native host-file venue. In-zone
/// objects stay with their ring owner; only a host-backed description
/// crosses. `None` when the table is contended: the call keeps its route.
pub fn native_descriptor(
    venue: &IpcVenue<'_>,
    table: [u64; 3],
    fd: i32,
) -> Option<carrick_personality_linux::native_host_file::NativeDescriptor> {
    use carrick_personality_linux::native_host_file::{
        DescriptionAccess, InZoneKind, NativeDescriptor,
    };
    let raw = RawTableId {
        authority: table[0],
        index: table[1],
        generation: table[2],
    };
    match venue
        .region
        .fd(EL1_WAIT)
        .get(TableId::from_raw(raw), Fd(fd))
    {
        Ok(description) => Some(match IpcBacking::decode(description.backing)? {
            IpcBacking::Host(_) => NativeDescriptor::HostBacked {
                access: match description.access {
                    AccessMode::ReadOnly => DescriptionAccess::ReadOnly,
                    AccessMode::WriteOnly => DescriptionAccess::WriteOnly,
                    AccessMode::ReadWrite => DescriptionAccess::ReadWrite,
                    AccessMode::Path => DescriptionAccess::Path,
                },
            },
            IpcBacking::Pipe { object, .. } => NativeDescriptor::InZone(InZoneKind::Pipe(
                carrick_abi::LinuxPipeIdentity::new(object.index(), object.generation()),
            )),
            IpcBacking::EventFd { .. } => NativeDescriptor::InZone(InZoneKind::EventFd),
            IpcBacking::Epoll { .. } => NativeDescriptor::InZone(InZoneKind::Epoll),
            IpcBacking::Stream { object, end } => {
                NativeDescriptor::InZone(InZoneKind::Stream(carrick_abi::LinuxSocketIdentity::new(
                    object.index(),
                    object.generation(),
                    end == carrick_el1_abi::ipc::StreamEnd::Second,
                )))
            }
        }),
        Err(FdError::BadFd) => Some(NativeDescriptor::Absent),
        Err(_) => None,
    }
}

/// An object lock's wait, by holder: unbounded while EL1 on another vCPU
/// holds it, bounded ([`EL1_GUEST_LOCK_SPINS`]) while a host thread does.
struct ObjectLockWait<'r, 'a> {
    region: &'r IpcRegion<'a>,
    object: IpcObjectHandle,
}
impl LockWait for ObjectLockWait<'_, '_> {
    fn wait(&self, attempt: u32) -> bool {
        core::hint::spin_loop();
        attempt <= EL1_GUEST_LOCK_SPINS
            || matches!(
                self.region.lock_holder(self.object),
                Some(IpcLockHolder::El1 { .. }) | None
            )
    }
}

/// Wait for a lock held only by another party's short section (an object
/// or queue lock: never held across I/O, a switch or a host wait).
struct Finish;
impl LockWait for Finish {
    fn wait(&self, _attempt: u32) -> bool {
        core::hint::spin_loop();
        true
    }
}

/// Serve read(2)/write(2) on a pipe or eventfd, and epoll_pwait(2) on a
/// zone epoll, in EL1.
pub fn serve_ipc<E: IpcExecution, M: UserCopy>(
    sched: &mut E,
    frame: &mut E::Frame,
    venue: &IpcVenue<'_>,
    user: &mut M,
) -> IpcServed {
    serve_ipc_with_signals(sched, frame, venue, user, false, &mut || false).0
}

/// Serve IPC with the native signal owner. The pending-interruption probe
/// runs after enrollment and before settling an interrupted retained operation.
/// `sigpipe_owed` lets that same owner raise SIGPIPE without a host task.
pub fn serve_ipc_with_signals<E: IpcExecution, M: UserCopy>(
    sched: &mut E,
    frame: &mut E::Frame,
    venue: &IpcVenue<'_>,
    user: &mut M,
    native_signals: bool,
    interrupt: &mut dyn FnMut() -> bool,
) -> (IpcServed, bool) {
    let nr = ordinal(frame);
    if nr != SYS_READ
        && nr != SYS_WRITE
        && nr != linux::SYS_READV
        && nr != linux::SYS_WRITEV
        && nr != linux::SYS_SENDTO
        && nr != linux::SYS_RECVFROM
        && nr != linux::SYS_SPLICE
        && nr != linux::SYS_TEE
        && !matches!(nr, SYS_EPOLL_PWAIT | SYS_EPOLL_PWAIT2)
    {
        return (IpcServed::Forward, false);
    }
    let taken = match sched.take_object_operation() {
        // The replay receipt of an operation-slot wait (`epoll::admit_output`)
        // owns nothing: what the call accepted is its native owner's.
        Ok(Some(t)) if t.metadata_generation().is_some() => Ok(None),
        taken => taken,
    };
    let (token, op, resumed) = match taken {
        // The slot's record is not this task's: the host settles it.
        Err(_) => {
            return (
                leave(sched, IpcLeave::StaleOperation, IpcServed::Forward),
                false,
            );
        }
        Ok(Some(t)) => {
            let Some(token) = from_sched_token(t) else {
                return (
                    leave(sched, IpcLeave::StaleOperation, IpcServed::Forward),
                    false,
                );
            };
            let Ok(op) = venue.region.operation(&token) else {
                return (
                    leave(sched, IpcLeave::StaleOperation, IpcServed::Forward),
                    false,
                );
            };
            if op.task != task_key(sched.task()) || op.mm != mm_key(sched.task()) {
                if native_signals {
                    retain_native_operation(sched, token);
                    crate::dispatch::invalid_completion(
                        crate::dispatch::NativeInvariant::EntryBinding,
                    );
                }
                let served = handback(sched, frame, token, &op, IpcHandback::Continue, 0, venue);
                return (leave(sched, IpcLeave::ForeignOperation, served), false);
            }
            let reason = sched
                .zone()
                .slot(sched.slot())
                .current()
                .or_else(|| sched.zone().slot(sched.slot()).host_record())
                .and_then(|id| sched.zone().record(id).handback());
            if native_signals {
                let interrupted = reason == Some(carrick_sched_core::Handback::Signal)
                    && (user.interrupt_pending_wait() || interrupt());
                let timed_out = reason == Some(carrick_sched_core::Handback::Timeout)
                    && op.kind == IpcOpKind::EpollWait;
                if interrupted || timed_out {
                    if carrick_sched_core::spaces::mutant() != 4 { user.end_copy_turn(); }
                    finish(sched, token, &venue.region);
                    if timed_out {
                        set_result(frame, 0);
                    } else {
                        use carrick_signal_core::wait::{
                            RestartClass, TransferredBytes, WaitDecision, WaitProgress,
                            interrupted_wait,
                        };
                        let progress = usize::try_from(op.progress.written)
                            .ok()
                            .and_then(TransferredBytes::new)
                            .map_or(WaitProgress::Blocked, WaitProgress::Transferred);
                        // Settle retained progress here. RestartClass::Never
                        // defers SA_RESTART to arm_signal::restart_forwarded_frame
                        // and its shared is_native_restartable_syscall predicate,
                        // through the zero-progress marker below.
                        let result =
                            match interrupted_wait(RestartClass::Never, progress, Some(false)) {
                                WaitDecision::CompletePartial(bytes) => bytes.get() as u64,
                                _ => carrick_syscall_abi::LINUX_EINTR.guest_retval() as u64,
                            };
                        set_result(frame, result);
                        // The shared native signal checkpoint already owns
                        // SA_RESTART frame publication. Preserve arg0 in its
                        // existing mailbox marker, only before any progress.
                        if op.progress.written == 0 && op.kind != IpcOpKind::EpollWait {
                            let entry_word = sched.restart_entry_word(frame, op.orig_x0);
                            user.retain_zero_progress_restart(entry_word);
                            sched.mark_restart(frame, op.orig_x0);
                        }
                    }
                    return (IpcServed::Returned { switched: false }, false);
                }
            }
            if op.kind == IpcOpKind::EpollWait {
                return (
                    epoll::resume(sched, frame, venue, user, token, op, interrupt),
                    false,
                );
            }
            (token, op, true)
        }
        Ok(None) if matches!(nr, SYS_EPOLL_PWAIT | SYS_EPOLL_PWAIT2) => {
            return (epoll::serve(sched, frame, venue, user, interrupt), false);
        }
        Ok(None) if matches!(nr, linux::SYS_SPLICE | linux::SYS_TEE) => {
            match admit_splice(sched, frame, venue) {
                Admission::Admitted(token, op) => (token, op, false),
                Admission::Immediate(result) => {
                    set_result(frame, result as u64);
                    return (IpcServed::Returned { switched: false }, false);
                }
                _ => return (IpcServed::Forward, false),
            }
        }
        Ok(None) => match admit(sched, frame, venue, user) {
            Admission::Admitted(token, op) => (token, op, false),
            Admission::Immediate(result) => {
                set_result(frame, result as u64);
                return (IpcServed::Returned { switched: false }, false);
            }
            Admission::Forward => return (IpcServed::Forward, false),
            Admission::CopyInFault => {
                if user.has_copyin_refusal() {
                    // The native adapter retains this pre-effect argument
                    // request through its exact-MM owner. Do not apply this
                    // redispatch to an admitted transfer or delivered prefix.
                    return (IpcServed::Forward, false);
                }
                if native_signals {
                    set_result(
                        frame,
                        carrick_syscall_abi::LINUX_EFAULT.guest_retval() as u64,
                    );
                    return (IpcServed::Returned { switched: false }, false);
                }
                return (IpcServed::Forward, false);
            }
            Admission::Restart(token, op) => {
                if native_signals {
                    finish_native(sched, token, &venue.region);
                    return (IpcServed::Forward, false);
                }
                let served = handback(sched, frame, token, &op, IpcHandback::Restart, 0, venue);
                return (leave(sched, IpcLeave::Restart, served), false);
            }
        },
    };
    if op.kind.splices() {
        return splice::run(
            sched,
            frame,
            venue,
            user,
            token,
            op,
            resumed,
            native_signals,
            interrupt,
        );
    }
    run(
        sched,
        frame,
        venue,
        user,
        token,
        op,
        resumed,
        native_signals,
        interrupt,
    )
}

/// Take the operation record of a splice(2) or tee(2) before any descriptor
/// lookup, so a contended table or object has an owner to wait with. The
/// record keeps the call's own words (see [`IpcOpKind::PipeSplice`]) until
/// [`splice::run`] pins its two ends. Only the first rule needs no table:
/// unknown flag bits are EINVAL whatever the descriptors name.
#[inline(never)]
fn admit_splice<E: IpcExecution>(
    sched: &mut E,
    frame: &E::Frame,
    venue: &IpcVenue<'_>,
) -> Admission {
    use carrick_personality_linux::splice::{SpliceCheck, check_tee};
    let tee = ordinal(frame) == linux::SYS_TEE;
    let (destination, length) = if tee { (1, 2) } else { (2, 4) };
    let flags = argument_word(frame, length + 1);
    if matches!(check_tee(flags, true, false, 1), SpliceCheck::Errno(_)) {
        return Admission::Immediate(linux::EINVAL);
    }
    let task = sched.task();
    let offsets = if tee {
        0
    } else {
        u64::from(argument_word(frame, 1) != 0) | u64::from(argument_word(frame, 3) != 0) << 1
    };
    let op = IpcOperation {
        kind: if tee {
            IpcOpKind::PipeTee
        } else {
            IpcOpKind::PipeSplice
        },
        task: task_key(task),
        mm: mm_key(task),
        // Linux takes a descriptor as an int: the upper half is ignored.
        buf: IpcUserVa(u64::from(argument_word(frame, destination) as u32)),
        orig_x0: argument_word(frame, 0),
        nr: frame.native_number().raw() as u32,
        value: IpcEventValue(flags),
        park_seq: offsets,
        progress: WriteProgress::new(argument_word(frame, length)),
        ..IpcOperation::EMPTY
    };
    match venue.region.begin_operation(op) {
        Ok(token) => Admission::Admitted(token, op),
        Err(_) => refuse(sched, IpcLeave::NoOperationRecord),
    }
}

/// A readiness decision is final before output preparation. The native
/// copyout owner retains these bytes and this result through exact-MM waits.
pub(crate) enum PollOutput {
    Revents {
        address: IpcUserVa,
        pollfd: crate::file_table::PollFd,
        result: i64,
    },
    PollArray {
        address: IpcUserVa,
        revents: alloc::vec::Vec<i16>,
        result: i64,
    },
    Select {
        spans: alloc::vec::Vec<(carrick_guest_arch::UserVa, alloc::vec::Vec<u8>)>,
        result: i64,
    },
}

const SELECT_INTERESTS: [i16; 3] = [
    crate::file_table::LINUX_POLLIN,
    crate::file_table::LINUX_POLLOUT,
    crate::file_table::LINUX_POLLPRI,
];

/// The descriptors a select call names, decoded once at entry.
enum SelectInterest {
    /// No set names a descriptor: served as an empty readiness set.
    None,
    /// Exactly one descriptor: the single-description owner, unless it is a
    /// host descriptor (the readiness set serves that one, from the bitmaps).
    One(crate::file_table::PollFd, alloc::vec::Vec<u64>),
    /// Several descriptors: the read, write and except bitmaps, `words`
    /// each, bits at or above `nfds` cleared.
    Many(alloc::vec::Vec<u64>),
}

/// Which descriptors a caller's `select` or `pselect6` may name for the
/// ring's readiness owner to serve the call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SelectMembers {
    /// Every kind the venue's readiness set serves: zone objects, and host
    /// descriptors where the venue publishes ring records. A native owner's
    /// table (a fork child, the x86 root) is the ring's alone.
    Venue,
    /// Zone objects only (#3668): the ARM root's table is borrowed from
    /// the host, which holds its host descriptors but has no slot for a
    /// pipe, eventfd or stream end made in ring. A set naming only those is
    /// the ring's; any other set (a host descriptor, a number that is not
    /// open, an empty set) leaves on the caller's existing host route
    /// before any effect.
    ZoneOnly,
}

/// Whether every descriptor the three `words`-long bitmaps in `sets` name
/// is, in `table`, a zone object the readiness owner waits on. A snapshot,
/// taken before any effect: a number that is not open, a host descriptor
/// or an epoll answers `false`.
fn select_names_zone_members_only(
    region: &IpcRegion<'_>,
    table: TableId,
    words: usize,
    sets: &[u64],
) -> bool {
    use carrick_el1_abi::ipc::epoll::EpollMember;
    let authority = region.fd(EL1_WAIT);
    for index in 0..words {
        let mut any = SELECT_INTERESTS
            .iter()
            .enumerate()
            .fold(0, |any, (set, _)| any | sets[set * words + index]);
        while any != 0 {
            let fd = (index * 64 + any.trailing_zeros() as usize) as i32;
            any &= any - 1;
            let zone = authority
                .get(table, Fd(fd))
                .ok()
                .and_then(|description| IpcBacking::decode(description.backing))
                .and_then(EpollMember::of_backing)
                .is_some();
            if !zone {
                return false;
            }
        }
    }
    true
}

/// Whether a one-descriptor select names a host descriptor the readiness set
/// serves (#1051), of any kind: the single-description owner waits on zone
/// objects only.
fn one_host_descriptor(
    region: &IpcRegion<'_>,
    table: TableId,
    fd: i32,
    frame: &impl crate::dispatch::GuestDispatchFrame,
) -> bool {
    frame.accepts_ring_record()
        && region
            .fd(EL1_WAIT)
            .get(table, Fd(fd))
            .ok()
            .and_then(|description| IpcBacking::decode(description.backing))
            .is_some_and(|backing| matches!(backing, IpcBacking::Host(_)))
}

/// Effective `nfds` for `select`/`pselect6`: Linux caps `nfds` at the process
/// descriptor table's capacity, whose minimum granularity on 64-bit Linux is
/// one 64-bit word (64 descriptors, growing in multiples of 64). Carrick's
/// compact fd storage starts smaller (e.g. 4 or 8 slots), so clamping directly
/// to `backing_capacity` drops closed descriptors in `[backing_capacity, 64)`
/// instead of returning `EBADF`.
fn select_nfds(raw_arg0: u64, backing_capacity: usize) -> usize {
    let table_nfds = backing_capacity
        .max(64)
        .checked_next_multiple_of(64)
        .unwrap_or(backing_capacity);
    (raw_arg0 as i32 as usize).min(table_nfds)
}

fn read_select_interest(
    layout: &mut IpcSelectOutput,
    nfds: usize,
    user: &mut impl UserCopy,
) -> Result<SelectInterest, carrick_syscall_abi::LinuxErrno> {
    use carrick_syscall_abi::LINUX_EFAULT;

    layout.words = nfds.div_ceil(64) as u32;
    if layout.words == 0 || layout.sets.iter().all(|address| address.0 == 0) {
        return Ok(SelectInterest::None);
    }
    let words = layout.words as usize;
    let mut bytes = select_output_buffer(words * 8)?;
    let mut sets = alloc::vec::Vec::new();
    sets.try_reserve_exact(words * SELECT_INTERESTS.len())
        .map_err(|_| carrick_abi::LINUX_ENOMEM)?;
    let mut pollfd = crate::file_table::PollFd {
        fd: -1,
        events: 0,
        revents: 0,
    };
    let mut single = true;
    for address in layout.sets {
        if address.0 == 0 {
            sets.resize(sets.len() + words, 0);
            continue;
        }
        if !user.copy_in(&mut bytes, address.0) {
            return Err(LINUX_EFAULT);
        }
        for (index, word) in bytes.chunks_exact(8).enumerate() {
            let mut bits = u64::from_ne_bytes(word.try_into().unwrap_or_default());
            let remaining = nfds - index * 64;
            if remaining < 64 {
                bits &= (1_u64 << remaining) - 1;
            }
            sets.push(bits);
        }
    }
    for (set, interest) in sets.chunks_exact(words).zip(SELECT_INTERESTS) {
        for (index, &bits) in set.iter().enumerate() {
            if bits == 0 {
                continue;
            }
            let fd = (index * 64 + bits.trailing_zeros() as usize) as i32;
            if !bits.is_power_of_two() || (pollfd.fd >= 0 && pollfd.fd != fd) {
                single = false;
            }
            pollfd.fd = fd;
            pollfd.events |= interest;
        }
    }
    Ok(if pollfd.fd < 0 {
        SelectInterest::None
    } else if single {
        SelectInterest::One(pollfd, sets)
    } else {
        SelectInterest::Many(sets)
    })
}

/// Linux select readiness classes, including EOF as readable and a
/// pending pipe error as writable. Returns one bit per ready set.
pub fn select_ready(requested: i16, level: u32) -> i16 {
    use carrick_el1_abi::ipc::epoll::events;
    const LEVELS: [u32; 3] = [
        events::RDNORM | events::RDBAND | events::IN | events::HUP | events::ERR,
        events::WRNORM | events::WRBAND | events::OUT | events::ERR,
        events::PRI,
    ];
    SELECT_INTERESTS
        .into_iter()
        .zip(LEVELS)
        .filter(|&(_, level_mask)| level & level_mask != 0)
        .fold(0, |ready, (interest, _)| ready | (interest & requested))
}

pub fn poll_wait_lane(member: carrick_el1_abi::ipc::epoll::EpollMember, events: i16) -> WaitFor {
    use carrick_el1_abi::ipc::epoll::{EpollMember, events::WRITE_SIDE};

    match member {
        EpollMember::PipeWriter => WaitFor::Writable,
        EpollMember::EventFd if events as u16 as u32 & WRITE_SIDE != 0 => WaitFor::Writable,
        // Every change to a stream pair wakes both of its lanes.
        _ => WaitFor::Readable,
    }
}

/// One descriptor of a decided select answer: its number and the
/// readiness classes (`POLLIN`, `POLLOUT`, `POLLPRI`) it reports.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SelectReady {
    pub fd: i32,
    pub ready: i16,
}

/// One Linux select output in publication order. A set is entirely zero
/// except for the bits of the answer's descriptors, so even a large set can
/// be rendered one copy window at a time.
pub struct WaitCopy<'a> {
    pub address: IpcUserVa,
    pub len: usize,
    literal: Option<[u8; 16]>,
    ready: &'a [SelectReady],
    interest: i16,
}

impl WaitCopy<'static> {
    pub fn revents(address: IpcUserVa, revents: [u8; 2]) -> Self {
        let mut bytes = [0; 16];
        bytes[..revents.len()].copy_from_slice(&revents);
        Self {
            address,
            len: revents.len(),
            literal: Some(bytes),
            ready: &[],
            interest: 0,
        }
    }
}

impl WaitCopy<'_> {
    pub fn literal(&self) -> Option<&[u8]> {
        self.literal.as_ref().map(|bytes| &bytes[..self.len])
    }

    pub fn fill(&self, offset: usize, output: &mut [u8]) {
        if let Some(bytes) = &self.literal {
            output.copy_from_slice(&bytes[offset..offset + output.len()]);
            return;
        }
        output.fill(0);
        for entry in self.ready {
            let Ok(bit) = usize::try_from(entry.fd) else {
                continue;
            };
            if entry.ready & self.interest != 0
                && let Some(index) = (bit / 8).checked_sub(offset)
                && let Some(byte) = output.get_mut(index)
            {
                *byte |= 1 << (bit % 8);
            }
        }
    }
}

/// EINTR writes the remaining time and leaves every input set alone.
pub fn select_copies<'a>(
    output: IpcSelectOutput,
    timeout: IpcUserVa,
    remaining_ns: u64,
    ready: &'a [SelectReady],
    result: i64,
) -> impl Iterator<Item = WaitCopy<'a>> {
    let sets = output
        .sets
        .into_iter()
        .zip(SELECT_INTERESTS)
        .filter(move |(address, _)| result >= 0 && output.words > 0 && address.0 != 0)
        .map(move |(address, interest)| WaitCopy {
            address,
            len: output.words as usize * 8,
            literal: None,
            ready,
            interest,
        });
    let timeout = (timeout.0 != 0).then(|| {
        let seconds = (remaining_ns / 1_000_000_000) as i64;
        let mut fraction = (remaining_ns % 1_000_000_000) as i64;
        if output.timeval {
            fraction /= 1_000;
        }
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&seconds.to_ne_bytes());
        bytes[8..].copy_from_slice(&fraction.to_ne_bytes());
        WaitCopy {
            address: timeout,
            len: bytes.len(),
            literal: Some(bytes),
            ready: &[],
            interest: 0,
        }
    });
    sets.chain(timeout)
}

fn native_select_output<E: IpcExecution>(
    layout: IpcSelectOutput,
    timeout: IpcUserVa,
    sched: &E,
    ready: &[SelectReady],
    deadline: carrick_el1_abi::ipc::IpcCounterDeadline,
    result: i64,
) -> Result<PollOutput, carrick_syscall_abi::LinuxErrno> {
    use carrick_guest_arch::UserVa;
    let remaining_ns = deadline.get().map_or(0, |end| {
        let ticks = end.saturating_sub(sched.now()).saturating_sub(1);
        let frequency = sched.ticks(1_000_000_000).max(1);
        let ns = u128::from(ticks) * 1_000_000_000 / u128::from(frequency);
        u64::try_from(ns).unwrap_or(u64::MAX)
    });
    let mut spans = alloc::vec::Vec::new();
    spans
        .try_reserve_exact(4)
        .map_err(|_| carrick_abi::LINUX_ENOMEM)?;
    for copy in select_copies(layout, timeout, remaining_ns, ready, result) {
        let mut bytes = select_output_buffer(copy.len)?;
        copy.fill(0, &mut bytes);
        spans.push((UserVa::new(copy.address.0), bytes));
    }
    Ok(PollOutput::Select { spans, result })
}

fn select_output_buffer(
    len: usize,
) -> Result<alloc::vec::Vec<u8>, carrick_syscall_abi::LinuxErrno> {
    let mut bytes = alloc::vec::Vec::new();
    bytes
        .try_reserve_exact(len)
        .map_err(|_| carrick_abi::LINUX_ENOMEM)?;
    bytes.resize(len, 0);
    Ok(bytes)
}

fn poll_result(frame: &mut impl GuestDispatchFrame, value: i64) -> IpcServed {
    set_result(frame, value as u64);
    IpcServed::Returned { switched: false }
}

/// The `sigset_t` pselect6 takes through its `{ss, ss_len}` pair.
const SELECT_SIGSET_BYTES: u64 = 8;

/// Read pselect6's sixth argument, `{const sigset_t *ss; size_t ss_len}`.
/// `Ok(None)`: no pair, or a NULL `ss`, leaves the mask alone.
fn read_select_sigmask(
    pair_va: u64,
    user: &mut impl UserCopy,
) -> Result<Option<u64>, carrick_syscall_abi::LinuxErrno> {
    use carrick_syscall_abi::{LINUX_EFAULT, LINUX_EINVAL};

    if pair_va == 0 {
        return Ok(None);
    }
    let mut pair = [0u8; 16];
    if !user.copy_in(&mut pair, pair_va) {
        return Err(LINUX_EFAULT);
    }
    let set_va = u64::from_ne_bytes(pair[..8].try_into().unwrap_or_default());
    let set_len = u64::from_ne_bytes(pair[8..].try_into().unwrap_or_default());
    if set_va == 0 {
        return Ok(None);
    }
    if set_len != SELECT_SIGSET_BYTES {
        return Err(LINUX_EINVAL);
    }
    let mut set = [0u8; SELECT_SIGSET_BYTES as usize];
    if !user.copy_in(&mut set, set_va) {
        return Err(LINUX_EFAULT);
    }
    Ok(Some(u64::from_ne_bytes(set)))
}

/// Read ppoll's `{sigmask, sigsetsize}` arguments.
fn read_ppoll_sigmask(
    mask_va: u64,
    size: u64,
    user: &mut impl UserCopy,
) -> Result<Option<u64>, carrick_syscall_abi::LinuxErrno> {
    use carrick_syscall_abi::{LINUX_EFAULT, LINUX_EINVAL};

    if mask_va == 0 {
        return Ok(None);
    }
    if size != SELECT_SIGSET_BYTES {
        return Err(LINUX_EINVAL);
    }
    let mut set = [0u8; SELECT_SIGSET_BYTES as usize];
    if !user.copy_in(&mut set, mask_va) {
        return Err(LINUX_EFAULT);
    }
    Ok(Some(u64::from_ne_bytes(set)))
}

fn read_poll_entries(
    nfds: usize,
    limit: usize,
    fds_va: u64,
    user: &mut impl UserCopy,
) -> Result<alloc::vec::Vec<crate::file_table::PollFd>, carrick_syscall_abi::LinuxErrno> {
    use crate::file_table::PollFd;
    use carrick_syscall_abi::{LINUX_EFAULT, LINUX_EINVAL, LINUX_ENOMEM};

    if nfds > limit {
        return Err(LINUX_EINVAL);
    }
    let mut pollfds = alloc::vec::Vec::new();
    if nfds == 0 {
        return Ok(pollfds);
    }
    pollfds.try_reserve_exact(nfds).map_err(|_| LINUX_ENOMEM)?;
    pollfds.resize(nfds, PollFd::default());
    let byte_len = nfds
        .checked_mul(core::mem::size_of::<PollFd>())
        .ok_or(LINUX_EINVAL)?;
    let bytes =
        unsafe { core::slice::from_raw_parts_mut(pollfds.as_mut_ptr().cast::<u8>(), byte_len) };
    if !user.copy_in(bytes, fds_va) {
        return Err(LINUX_EFAULT);
    }
    Ok(pollfds)
}

fn select_input_error(
    frame: &mut impl GuestDispatchFrame,
    user: &impl UserCopy,
    errno: carrick_syscall_abi::LinuxErrno,
) -> IpcServed {
    if errno == carrick_syscall_abi::LINUX_EFAULT && user.has_copyin_refusal() {
        IpcServed::Forward
    } else {
        poll_result(frame, errno.guest_retval())
    }
}

/// Serve a single zone description for poll, ppoll, select and pselect6.
///
/// The shared dispatcher handles immediate, host and mixed sets. This owner
/// exists for the case the host cannot observe: an inherited zone object that
/// is not ready yet. It retains the exact pollfd bytes, description pin and
/// absolute deadline in the same operation arena as pipe and epoll waits.
///
/// A pselect6 sigmask follows the `epoll_pwait` protocol
/// (`kernel.el1.epoll-zone`): it is armed in the thread's control slot just
/// before parking, so the post-enrollment probe already sees it, and a call
/// that completes without parking never changes the mask. A parked wait (or an
/// operation-slot contention park) hands the armed mask to its continuation
/// without touching the thread's control slot after `park` succeeds. A caught
/// signal's EINTR leaves the mask armed for the signal checkpoint, which runs
/// the handler under the temporary mask and restores the persistent one; every
/// other non-parked exit disarms it here.
///
/// `members` says which descriptors a fresh `select` may name here
/// ([`SelectMembers`]); it does not narrow `poll` or `ppoll`.
pub(crate) fn serve_readiness<E: IpcExecution, M: UserCopy>(
    sched: &mut E,
    frame: &mut E::Frame,
    venue: &IpcVenue<'_>,
    user: &mut M,
    output: &mut Option<PollOutput>,
    members: SelectMembers,
) -> IpcServed {
    let mut keep_sigmask = false;
    let served = serve_zone_readiness(
        sched,
        frame,
        venue,
        user,
        output,
        &mut keep_sigmask,
        members,
    );
    if !keep_sigmask {
        user.disarm_wait_sigmask();
    }
    served
}

/// [`serve_readiness`] on a venue whose table is the ring's alone.
#[cfg(test)]
pub(crate) fn serve_single_zone_ppoll<E: IpcExecution, M: UserCopy>(
    sched: &mut E,
    frame: &mut E::Frame,
    venue: &IpcVenue<'_>,
    user: &mut M,
    output: &mut Option<PollOutput>,
) -> IpcServed {
    serve_readiness(sched, frame, venue, user, output, SelectMembers::Venue)
}

fn serve_zone_readiness<E: IpcExecution, M: UserCopy>(
    sched: &mut E,
    frame: &mut E::Frame,
    venue: &IpcVenue<'_>,
    user: &mut M,
    output: &mut Option<PollOutput>,
    keep_sigmask: &mut bool,
    members: SelectMembers,
) -> IpcServed {
    use crate::dispatch::PollTimeoutKind;
    use crate::file_table::{LINUX_POLLERR, LINUX_POLLHUP, PollFd};
    use carrick_el1_abi::ipc::epoll::EpollMember;

    const POLLFD_BYTES: usize = core::mem::size_of::<PollFd>();

    use carrick_syscall_abi::{LINUX_EBADF, LINUX_EFAULT, LINUX_EINTR, LINUX_EINVAL};

    let ordinal = frame.canonical_ordinal();
    let arg0 = argument_word(frame, 0);
    let mut select =
        carrick_personality_linux::dispatch::select_ordinal(ordinal).then(|| IpcSelectOutput {
            sets: core::array::from_fn(|i| IpcUserVa(argument_word(frame, i + 1))),
            timeval: ordinal.raw() == carrick_syscall_abi::CARRICK_PRIVATE_X86_SELECT,
            ..IpcSelectOutput::EMPTY
        });
    let poll_restart_deadline = (ordinal.raw() == carrick_syscall_abi::nr::RESTART_SYSCALL.raw())
        .then(|| user.take_poll_restart_deadline())
        .flatten();
    let timeout_kind = frame.poll_timeout_kind();
    let (timeout_arg, is_timeval, poll_nfds) = if let Some(layout) = &select {
        if (arg0 as i32) < 0 {
            return poll_result(frame, LINUX_EINVAL.guest_retval());
        }
        (argument_word(frame, 4), layout.timeval, 0)
    } else {
        let has_op = sched
            .zone()
            .slot(sched.slot())
            .current()
            .or_else(|| sched.zone().slot(sched.slot()).host_record())
            .is_some_and(|id| sched.zone().record(id).has_object_operation());
        if poll_restart_deadline.is_none() && !has_op && !frame.may_serve_poll() {
            return IpcServed::Forward;
        }
        (argument_word(frame, 2), false, argument_word(frame, 1))
    };
    let syscall_nr = frame.native_number().raw() as u32;
    let kind = if select.is_some() {
        IpcOpKind::SelectWait
    } else {
        IpcOpKind::PollWait
    };

    let region = &venue.region;
    let Some(raw_table) = venue.tables.table_of(sched.task()) else {
        return IpcServed::Forward;
    };
    let table = TableId::from_raw(raw_table);
    let authority = region.fd(EL1_WAIT);
    let taken = match sched.take_object_operation() {
        // The replay receipt of an operation-slot contention park owns no
        // arena slot: the native owner holds its accepted deadline and mask.
        Ok(Some(t)) if t.metadata_generation().is_some() => Ok(None),
        taken => taken,
    };
    let resumed = match taken {
        Err(_) => return IpcServed::Forward,
        Ok(Some(operation)) => {
            let Some(token) = from_sched_token(operation) else {
                return IpcServed::Forward;
            };
            let Ok(op) = region.operation(&token) else {
                return IpcServed::Forward;
            };
            if op.kind != kind
                || op.task != task_key(sched.task())
                || op.mm != mm_key(sched.task())
                || op.nr != syscall_nr
            {
                retain_native_operation(sched, token);
                crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding);
            }
            let raw = op.value.0.to_ne_bytes();
            let pollfd = PollFd {
                fd: i32::from_ne_bytes(raw[..4].try_into().unwrap_or_default()),
                events: i16::from_ne_bytes(raw[4..6].try_into().unwrap_or_default()),
                revents: 0,
            };
            if let Some(layout) = &mut select {
                *layout = op.select;
            }
            let reason = sched
                .zone()
                .slot(sched.slot())
                .current()
                .or_else(|| sched.zone().slot(sched.slot()).host_record())
                .and_then(|id| sched.zone().record(id).handback());
            if reason == Some(carrick_sched_core::Handback::Signal) && user.interrupt_pending_wait()
            {
                finish(sched, token, region);
                *keep_sigmask = true;
                // x86_64 `SYS_poll` shares canonical ordinal 73 (`nr::PPOLL`)
                // via `CARRICK_PRIVATE_X86_POLL`; distinguish it by timeout kind
                // (or `RESTART_SYSCALL` on a repeated stop).
                let poll_dl = (select.is_none()
                    && (timeout_kind == PollTimeoutKind::Milliseconds
                        || ordinal.raw() == carrick_syscall_abi::nr::RESTART_SYSCALL.raw()))
                .then_some(op.deadline.get().unwrap_or(0));
                let entry_word = sched.restart_entry_word(frame, op.orig_x0);
                user.retain_poll_restart(entry_word, poll_dl);
                let result = LINUX_EINTR.guest_retval();
                if let Some(layout) = &select {
                    match native_select_output(*layout, op.buf, sched, &[], op.deadline, result) {
                        Ok(answer) => *output = Some(answer),
                        Err(errno) => return poll_result(frame, errno.guest_retval()),
                    }
                }
                return poll_result(frame, result);
            }
            if op.select.hosts == carrick_el1_abi::ipc::SelectHosts::Owed {
                // The set's record never registered its carrier members (a
                // refusal before publication dropped it, or the exit that
                // would publish it replayed the call first). Retire the set
                // whole and rebuild it from this entry as an accepted
                // replay: the mask stays armed and the deadline is the
                // call's, never reread. The rebuilt set owes only what its
                // own build stages: a replacement naming no carrier member
                // must not inherit the retired set's debt.
                finish(sched, token, region);
                if let Some(layout) = &mut select {
                    layout.hosts = carrick_el1_abi::ipc::SelectHosts::None;
                }
                Some(Err(op.deadline))
            } else if readiness_set::names_set(region, &op) {
                return readiness_set::resume(
                    sched,
                    frame,
                    venue,
                    table,
                    user,
                    output,
                    keep_sigmask,
                    token,
                    op,
                );
            } else {
                Some(Ok((pollfd, op.deadline, token, op)))
            }
        }
        Ok(None) => None,
    };

    // A resumed or slot-wait-replayed call's mask is already armed; it never
    // reads sigmask or timeout from user memory again.
    let mut sigmask = None;
    let (resumed, rebuilt) = match resumed {
        Some(Ok(resumed)) => (Some(resumed), None),
        Some(Err(deadline)) => (None, Some(deadline)),
        None => (None, None),
    };
    let (mut pollfd, deadline, mut retained) = if let Some((pollfd, deadline, token, op)) = resumed
    {
        (pollfd, deadline, Some((token, op)))
    } else {
        // An owed set's rebuild is an accepted replay of its own deadline.
        let accepted = rebuilt
            .or_else(|| {
                poll_restart_deadline.map(|raw| {
                    if raw == 0 {
                        carrick_el1_abi::ipc::IpcCounterDeadline::NONE
                    } else {
                        carrick_el1_abi::ipc::IpcCounterDeadline::at(raw)
                    }
                })
            })
            .or_else(|| {
                user.take_accepted_epoll_wait().map(|accepted| {
                    accepted
                        .deadline
                        .map_or(carrick_el1_abi::ipc::IpcCounterDeadline::NONE, |tick| {
                            carrick_el1_abi::ipc::IpcCounterDeadline::at(tick.raw())
                        })
                })
            });
        let mut pollfd = PollFd::default();
        if let Some(deadline) = accepted {
            if user.interrupt_pending_wait() {
                *keep_sigmask = true;
                let poll_dl = (select.is_none()
                    && (timeout_kind == PollTimeoutKind::Milliseconds
                        || ordinal.raw() == carrick_syscall_abi::nr::RESTART_SYSCALL.raw()))
                .then_some(deadline.get().unwrap_or(0));
                let entry_word = sched.restart_entry_word(frame, arg0);
                user.retain_poll_restart(entry_word, poll_dl);
                let result = LINUX_EINTR.guest_retval();
                if let Some(layout) = &select {
                    match native_select_output(
                        *layout,
                        IpcUserVa(timeout_arg),
                        sched,
                        &[],
                        deadline,
                        result,
                    ) {
                        Ok(answer) => *output = Some(answer),
                        Err(errno) => return poll_result(frame, errno.guest_retval()),
                    }
                }
                return poll_result(frame, result);
            }
            if select.is_none() {
                let Ok(limit) = authority.limit(table) else {
                    return IpcServed::Forward;
                };
                let Ok(nfds) = usize::try_from(poll_nfds) else {
                    return poll_result(frame, LINUX_EINVAL.guest_retval());
                };
                let pollfds = match read_poll_entries(nfds, limit, arg0, user) {
                    Ok(pollfds) => pollfds,
                    Err(errno) => return select_input_error(frame, user, errno),
                };
                let single_zone = pollfds.len() == 1
                    && pollfds[0].fd >= 0
                    && !one_host_descriptor(region, table, pollfds[0].fd, frame);
                if single_zone {
                    pollfd = pollfds[0];
                } else {
                    let call = readiness_set::SetCall {
                        kind,
                        layout: IpcSelectOutput::EMPTY,
                        input: readiness_set::SetInput::Poll(pollfds),
                        timeout: IpcUserVa(0),
                        deadline,
                        sigmask: None,
                        arg0,
                        members: SelectMembers::Venue,
                    };
                    return readiness_set::serve(
                        sched,
                        frame,
                        venue,
                        user,
                        output,
                        keep_sigmask,
                        table,
                        call,
                    );
                }
            } else if let Some(layout) = &mut select {
                let Ok(capacity) = authority.backing_capacity(table) else {
                    return IpcServed::Forward;
                };
                let sets = match read_select_interest(layout, select_nfds(arg0, capacity), user) {
                    Ok(SelectInterest::One(decoded, sets)) => {
                        if one_host_descriptor(region, table, decoded.fd, frame) {
                            Some(sets)
                        } else {
                            pollfd = decoded;
                            None
                        }
                    }
                    Ok(SelectInterest::None) => Some(alloc::vec::Vec::new()),
                    Ok(SelectInterest::Many(sets)) => Some(sets),
                    Err(errno) => return select_input_error(frame, user, errno),
                };
                if let Some(sets) = sets {
                    let call = readiness_set::SetCall {
                        kind,
                        layout: *layout,
                        input: readiness_set::SetInput::Select(sets),
                        timeout: IpcUserVa(timeout_arg),
                        deadline,
                        sigmask: None,
                        arg0,
                        members,
                    };
                    return readiness_set::serve(
                        sched,
                        frame,
                        venue,
                        user,
                        output,
                        keep_sigmask,
                        table,
                        call,
                    );
                }
            }
            (pollfd, deadline, None)
        } else {
            // A zone-only caller's fresh select is decided here, before the
            // mask, the timeout or any pin: a set this owner may not serve
            // whole leaves exactly as it entered.
            if members == SelectMembers::ZoneOnly
                && let Some(layout) = &mut select
            {
                let Ok(capacity) = authority.backing_capacity(table) else {
                    return IpcServed::Forward;
                };
                // Linux caps `nfds` at its 64-bit-word-granular descriptor
                // table capacity (at least 64), matching the decode below.
                let nfds = select_nfds(arg0, capacity);
                let zone_only = match read_select_interest(layout, nfds, user) {
                    Ok(SelectInterest::One(_, sets) | SelectInterest::Many(sets)) => {
                        select_names_zone_members_only(region, table, layout.words as usize, &sets)
                    }
                    Ok(SelectInterest::None) | Err(_) => false,
                };
                if !zone_only {
                    return IpcServed::Forward;
                }
            }
            if let Some(layout) = &select {
                if !layout.timeval {
                    match read_select_sigmask(argument_word(frame, 5), user) {
                        Ok(mask) => sigmask = mask,
                        Err(errno) => return select_input_error(frame, user, errno),
                    }
                }
            } else if matches!(timeout_kind, PollTimeoutKind::Timespec) {
                match read_ppoll_sigmask(argument_word(frame, 3), argument_word(frame, 4), user) {
                    Ok(mask) => sigmask = mask,
                    Err(errno) => return select_input_error(frame, user, errno),
                }
            }
            let deadline = match timeout_kind {
                PollTimeoutKind::Milliseconds => {
                    let timeout_ms = timeout_arg as i32;
                    if timeout_ms < 0 {
                        carrick_el1_abi::ipc::IpcCounterDeadline::NONE
                    } else if timeout_ms == 0 {
                        carrick_el1_abi::ipc::IpcCounterDeadline::at(sched.now())
                    } else {
                        let duration = u64::try_from(timeout_ms)
                            .unwrap_or(0)
                            .saturating_mul(1_000_000);
                        carrick_el1_abi::ipc::IpcCounterDeadline::at(
                            sched
                                .now()
                                .saturating_add(sched.ticks(duration))
                                .saturating_add(1),
                        )
                    }
                }
                PollTimeoutKind::Timespec => {
                    if timeout_arg == 0 {
                        carrick_el1_abi::ipc::IpcCounterDeadline::NONE
                    } else {
                        let mut timeout = [0u8; 16];
                        if !user.copy_in(&mut timeout, timeout_arg) {
                            return select_input_error(frame, user, LINUX_EFAULT);
                        }
                        let seconds =
                            i64::from_ne_bytes(timeout[..8].try_into().unwrap_or_default());
                        let fraction =
                            i64::from_ne_bytes(timeout[8..].try_into().unwrap_or_default());
                        if seconds < 0 || fraction < 0 || (!is_timeval && fraction >= 1_000_000_000)
                        {
                            return poll_result(frame, LINUX_EINVAL.guest_retval());
                        }
                        let nanos =
                            (fraction as u64).saturating_mul(if is_timeval { 1_000 } else { 1 });
                        let duration = (seconds as u64)
                            .saturating_mul(1_000_000_000)
                            .saturating_add(nanos);
                        if duration == 0 {
                            carrick_el1_abi::ipc::IpcCounterDeadline::at(sched.now())
                        } else {
                            carrick_el1_abi::ipc::IpcCounterDeadline::at(
                                sched
                                    .now()
                                    .saturating_add(sched.ticks(duration))
                                    .saturating_add(1),
                            )
                        }
                    }
                }
            };
            if let Some(layout) = &mut select {
                let Ok(capacity) = authority.backing_capacity(table) else {
                    return IpcServed::Forward;
                };
                let sets = match read_select_interest(layout, select_nfds(arg0, capacity), user) {
                    Ok(SelectInterest::One(decoded, sets)) => {
                        if one_host_descriptor(region, table, decoded.fd, frame) {
                            Some(sets)
                        } else {
                            pollfd = decoded;
                            None
                        }
                    }
                    Ok(SelectInterest::None) => Some(alloc::vec::Vec::new()),
                    Ok(SelectInterest::Many(sets)) => Some(sets),
                    Err(errno) => return select_input_error(frame, user, errno),
                };
                if let Some(sets) = sets {
                    let call = readiness_set::SetCall {
                        kind,
                        layout: *layout,
                        input: readiness_set::SetInput::Select(sets),
                        timeout: IpcUserVa(timeout_arg),
                        deadline,
                        sigmask: sigmask.take(),
                        arg0,
                        members,
                    };
                    return readiness_set::serve(
                        sched,
                        frame,
                        venue,
                        user,
                        output,
                        keep_sigmask,
                        table,
                        call,
                    );
                }
            } else {
                let Ok(limit) = authority.limit(table) else {
                    return IpcServed::Forward;
                };
                let Ok(nfds) = usize::try_from(poll_nfds) else {
                    return poll_result(frame, LINUX_EINVAL.guest_retval());
                };
                let pollfds = match read_poll_entries(nfds, limit, arg0, user) {
                    Ok(pollfds) => pollfds,
                    Err(errno) => return select_input_error(frame, user, errno),
                };
                let single_zone = pollfds.len() == 1
                    && sigmask.is_none()
                    && pollfds[0].fd >= 0
                    && !one_host_descriptor(region, table, pollfds[0].fd, frame);
                if single_zone {
                    pollfd = pollfds[0];
                } else {
                    let call = readiness_set::SetCall {
                        kind,
                        layout: IpcSelectOutput::EMPTY,
                        input: readiness_set::SetInput::Poll(pollfds),
                        timeout: IpcUserVa(0),
                        deadline,
                        sigmask: sigmask.take(),
                        arg0,
                        members: SelectMembers::Venue,
                    };
                    return readiness_set::serve(
                        sched,
                        frame,
                        venue,
                        user,
                        output,
                        keep_sigmask,
                        table,
                        call,
                    );
                }
            }
            (pollfd, deadline, None)
        }
    };

    // Negative pollfds do not name an object. The shared poll body clears
    // revents and handles an all-negative set's timeout without taking a pin.
    if pollfd.fd < 0 {
        return IpcServed::Forward;
    }

    let fd = Fd(pollfd.fd);

    loop {
        let active = retained.take();
        let (mut active, fresh_pin, description) = if let Some((token, mut op)) = active {
            let pin = OfdPin::from_raw(op.pin);
            let description = match authority.pinned(&pin) {
                Ok(description) => description,
                Err(_) => {
                    let _ = pin.into_raw();
                    retain_native_operation(sched, token);
                    crate::dispatch::invalid_completion(
                        crate::dispatch::NativeInvariant::EntryBinding,
                    );
                }
            };
            op.pin = pin.into_raw();
            (Some((token, op)), None, description)
        } else {
            match authority.pin(table, fd) {
                Ok((pin, description)) => (None, Some(pin), description),
                Err(FdError::BadFd) => {
                    if select.is_some() {
                        return poll_result(frame, LINUX_EBADF.guest_retval());
                    }
                    pollfd.revents = crate::file_table::LINUX_POLLNVAL;
                    *output = Some(PollOutput::Revents {
                        address: IpcUserVa(arg0),
                        pollfd,
                        result: 1,
                    });
                    return poll_result(frame, 1);
                }
                Err(FdError::PinRaced(raw)) => {
                    let op = IpcOperation {
                        pin: raw,
                        task: task_key(sched.task()),
                        mm: mm_key(sched.task()),
                        ..IpcOperation::EMPTY
                    };
                    let Ok(token) = region.begin_operation(op) else {
                        return IpcServed::Forward;
                    };
                    finish_native(sched, token, region);
                    return IpcServed::Forward;
                }
                Err(_) => return IpcServed::Forward,
            }
        };
        let Some((object, member)) =
            IpcBacking::decode(description.backing).and_then(EpollMember::of_backing)
        else {
            if let Some((token, _)) = active.take() {
                finish(sched, token, region);
            } else if let Some(pin) = fresh_pin {
                release_pin(sched, pin, region);
            }
            return IpcServed::Forward;
        };
        // Subscribe to changes of the endpoint, including unconditional HUP
        // and ERR. A pipe writer cannot become readable: with IN|OUT its
        // progress depends on the writer lane, which a peer drain notifies.
        // An eventfd with both interests cannot have both levels clear; when
        // only output is requested its full counter waits for a read.
        let lane = poll_wait_lane(member, pollfd.events);
        let mut guard = match region.lock(object, &EL1_WAIT) {
            Ok(guard) => guard,
            Err(_) => {
                if let Some((token, _)) = active.take() {
                    retain_native_operation(sched, token);
                    crate::dispatch::invalid_completion(
                        crate::dispatch::NativeInvariant::EntryBinding,
                    );
                } else if let Some(pin) = fresh_pin {
                    release_pin(sched, pin, region);
                }
                return IpcServed::Forward;
            }
        };
        let Ok(level) = guard.member_level(member) else {
            drop(guard);
            if let Some((token, _)) = active.take() {
                retain_native_operation(sched, token);
                crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding);
            } else if let Some(pin) = fresh_pin {
                release_pin(sched, pin, region);
            }
            return IpcServed::Forward;
        };
        pollfd.revents = if select.is_some() {
            select_ready(pollfd.events, level)
        } else {
            level as i16 & (pollfd.events | LINUX_POLLERR | LINUX_POLLHUP)
        };
        if pollfd.revents != 0 || deadline.get().is_some_and(|end| sched.now() >= end) {
            drop(guard);
            let timeout = active
                .as_ref()
                .map_or(IpcUserVa(timeout_arg), |(_, op)| op.buf);
            if let Some((token, _)) = active.take() {
                finish(sched, token, region);
            } else if let Some(pin) = fresh_pin {
                release_pin(sched, pin, region);
            }
            let result = if let Some(layout) = &select {
                let result = i64::from(pollfd.revents.count_ones());
                let ready = [SelectReady {
                    fd: pollfd.fd,
                    ready: pollfd.revents,
                }];
                match native_select_output(*layout, timeout, sched, &ready, deadline, result) {
                    Ok(answer) => *output = Some(answer),
                    Err(errno) => return poll_result(frame, errno.guest_retval()),
                }
                result
            } else {
                let result = i64::from(pollfd.revents != 0);
                *output = Some(PollOutput::Revents {
                    address: IpcUserVa(arg0),
                    pollfd,
                    result,
                });
                result
            };
            return poll_result(frame, result);
        }
        let Some(snap) = snapshot(sched, object, lane) else {
            drop(guard);
            if let Some((token, _)) = active.take() {
                retain_native_operation(sched, token);
                crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding);
            } else if let Some(pin) = fresh_pin {
                release_pin(sched, pin, region);
            }
            return IpcServed::Forward;
        };
        drop(guard);
        // Armed once before admission/park so the post-enrollment probe
        // observes the temporary mask and `Parked::Retry` never double-arms.
        if let Some(mask) = sigmask.take()
            && !user.arm_wait_sigmask(mask)
        {
            if let Some((token, _)) = active.take() {
                finish(sched, token, region);
            } else if let Some(pin) = fresh_pin {
                release_pin(sched, pin, region);
            }
            return IpcServed::Forward;
        }
        let mut raw = [0u8; POLLFD_BYTES];
        raw[..4].copy_from_slice(&pollfd.fd.to_ne_bytes());
        raw[4..6].copy_from_slice(&pollfd.events.to_ne_bytes());
        let (token, op) = if let Some((token, mut op)) = active.take() {
            op.object = object.to_raw();
            op.value = carrick_el1_abi::ipc::IpcEventValue(u64::from_ne_bytes(raw));
            (token, op)
        } else {
            let Some(fresh_pin) = fresh_pin else {
                crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding);
            };
            let op = IpcOperation {
                kind,
                pin: fresh_pin.into_raw(),
                object: object.to_raw(),
                task: task_key(sched.task()),
                mm: mm_key(sched.task()),
                buf: IpcUserVa(if select.is_some() { timeout_arg } else { arg0 }),
                value: carrick_el1_abi::ipc::IpcEventValue(u64::from_ne_bytes(raw)),
                orig_x0: arg0,
                select: select.unwrap_or(IpcSelectOutput::EMPTY),
                nr: syscall_nr,
                deadline,
                ..IpcOperation::EMPTY
            };
            match begin_readiness_operation(sched, frame, region, user, op, keep_sigmask) {
                Begun::Operation(token) => (token, op),
                Begun::Served(served) => return served,
                Begun::Rerun => continue,
            }
        };
        match park(
            sched,
            frame,
            region,
            token,
            &op,
            object,
            lane,
            snap,
            deadline.get(),
            &mut || user.interrupt_pending_wait(),
        ) {
            Parked::Done(served) => {
                *keep_sigmask = true;
                return served;
            }
            Parked::Retry(token) => retained = Some((token, op)),
            Parked::Refused(token) => {
                finish(sched, token, region);
                return IpcServed::Forward;
            }
        }
    }
}

/// How [`begin_readiness_operation`] left a readiness wait's operation.
enum Begun {
    /// The arena admitted it: park on the readiness lane with this token.
    Operation(IpcOpToken),
    /// Served without a readiness park (forwarded, or parked on the arena's
    /// slot release keeping what the call accepted); the pin is released.
    Served(IpcServed),
    /// A slot was released before that park: the pin is released and the
    /// call builds its wait again.
    Rerun,
}

/// Admit a poll-family readiness wait into the operation arena. A full
/// arena is "not now": the caller parks on its slot release and reruns with
/// the deadline (and armed mask) it accepted, never forwarding. The
/// operation's pin is released on every path that does not admit it.
fn begin_readiness_operation<E: IpcExecution, M: UserCopy>(
    sched: &mut E,
    frame: &mut E::Frame,
    region: &IpcRegion<'_>,
    user: &mut M,
    op: IpcOperation,
    keep_sigmask: &mut bool,
) -> Begun {
    use carrick_core_abi::wait::AcceptedWait;
    use carrick_guest_arch::CounterTick;
    use carrick_sched_core::object_wait::OperationToken;
    use carrick_sched_core::refusal::Refusal;

    let (replay, key, observed) = match region.begin_operation(op) {
        Ok(token) => (None, None, Ok(token)),
        Err(IpcError::NoOperations) => {
            let zone = sched.zone();
            let slot = sched.slot();
            let completion =
                |owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, E::Context>| {
                    crate::sched::object_wait::deliver_completion(zone, slot, owned)
                };
            match admit_operation_wait(region, zone, op, &completion).result {
                Ok(token) => (None, None, Ok(token)),
                // SAFETY: the enrollment's key and pre-probe observation go
                // directly to this lane's scheduler park below; no guard crosses.
                Err(Refusal::Contended(ticket)) => {
                    let replay =
                        OperationToken::metadata_request(region.operation_slot_generation().get())
                            .unwrap_or_else(|| {
                                crate::dispatch::invalid_completion(
                                    crate::dispatch::NativeInvariant::EntryBinding,
                                )
                            });
                    let (replay, key, observed) = unsafe {
                        ticket.park_and_rerun(replay, |replay, enrollment| {
                            (replay, enrollment.key(), enrollment.observed())
                        })
                    };
                    (Some(replay), Some(key), Err(Some(observed)))
                }
                Err(Refusal::Invariant(_) | Refusal::Guest(_)) => (None, None, Err(None)),
            }
        }
        Err(_) => (None, None, Err(None)),
    };
    let observed = match observed {
        Ok(token) => return Begun::Operation(token),
        Err(None) => {
            release_pin(sched, OfdPin::from_raw(op.pin), region);
            return Begun::Served(IpcServed::Forward);
        }
        Err(Some(observed)) => observed,
    };
    release_pin(sched, OfdPin::from_raw(op.pin), region);
    let accepted = AcceptedWait {
        deadline: op.deadline.get().map(CounterTick::new),
    };
    if !user.retain_accepted_epoll_wait(accepted) {
        return Begun::Served(IpcServed::Forward);
    }
    let (Some(replay), Some(key)) = (replay, key) else {
        let _ = user.take_accepted_epoll_wait();
        return Begun::Served(IpcServed::Forward);
    };
    // SAFETY: observed before the arena probe that found no free slot.
    let snapshot = unsafe { ObjectStateSnapshot::before_object_probe(observed) };
    match sched.park(
        frame,
        key,
        snapshot,
        replay,
        None,
        Some(&mut || user.interrupt_pending_wait()),
    ) {
        Ok(served) => {
            count_wait(sched, IpcWait::Parked, 1);
            *keep_sigmask = true;
            Begun::Served(served)
        }
        Err((ObjectWaitError::Changed, _)) => {
            let _ = user.take_accepted_epoll_wait();
            Begun::Rerun
        }
        Err(_) => {
            let _ = user.take_accepted_epoll_wait();
            Begun::Served(IpcServed::Forward)
        }
    }
}

fn task_key(task: &CurrentTask) -> IpcTaskKey {
    IpcTaskKey(task.execution.task.load(Ordering::Relaxed))
}

fn mm_key(task: &CurrentTask) -> IpcMmKey {
    IpcMmKey(task.mm.key.load(Ordering::Relaxed))
}

enum Admission {
    Admitted(IpcOpToken, IpcOperation),
    Immediate(i64),
    Forward,
    /// Input was unavailable before any IPC effect. Host-owned callers leave
    /// through the existing first-touch venue; a native child has no host
    /// syscall venue, so a genuine refusal settles EFAULT in ring.
    CopyInFault,
    /// The pinned description is not one EL1 serves (the fd changed between
    /// the snapshot and the pin): the host drops the pin and runs the call.
    Restart(IpcOpToken, IpcOperation),
}

fn op_kind(
    backing: carrick_el1_abi::ipc::BackingToken,
    reading: bool,
) -> Option<(IpcOpKind, IpcObjectHandle)> {
    match IpcBacking::decode(backing)? {
        IpcBacking::Pipe { object, .. } if reading => Some((IpcOpKind::PipeRead, object)),
        IpcBacking::Pipe { object, .. } => Some((IpcOpKind::PipeWrite, object)),
        IpcBacking::EventFd { object } if reading => Some((IpcOpKind::EventFdRead, object)),
        IpcBacking::EventFd { object } => Some((IpcOpKind::EventFdWrite, object)),
        IpcBacking::Stream { object, end } => Some((IpcOpKind::stream(end, reading), object)),
        IpcBacking::Host(_) | IpcBacking::Epoll { .. } => None,
    }
}

/// Allocation result retains its input snapshot beside the typed outcome.
/// The token alone authorizes completion; refusal retains the release ticket.
#[must_use]
pub struct OperationAdmission<'a, C: carrick_el1_abi::EntryContext> {
    pub operation: IpcOperation,
    pub result:
        Result<IpcOpToken, carrick_sched_core::refusal::Refusal<'a, core::convert::Infallible, C>>,
}

/// Probe the arena through its attached release source. A miss observes the
/// source before one re-probe, producing the common typed contention ticket.
/// The retained poll owner must park or cancel it; it must never forward it.
/// Existing read/write admission is unchanged in this prerequisite slice.
pub fn admit_operation_wait<'a, C: carrick_el1_abi::EntryContext>(
    region: &IpcRegion<'_>,
    zone: &'a carrick_sched_core::ZoneTables<C>,
    operation: IpcOperation,
    completion: &dyn Fn(carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, C>),
) -> OperationAdmission<'a, C> {
    use carrick_sched_core::refusal::{
        Attempt, ContentionSource, InvariantKind, ReleaseCause, Settled,
    };
    let source =
        match zone.ipc_operation_slot_source(region.operation_slot_generation(), completion) {
            Ok(source) => source,
            Err(_) => {
                return OperationAdmission {
                    operation,
                    result: Err(carrick_sched_core::refusal::Refusal::Invariant(
                        InvariantKind {
                            domain: "ipc_operation_slot_source",
                            code: 1,
                        },
                    )),
                };
            }
        };
    OperationAdmission {
        operation,
        result: source.contend(|| match region.begin_operation(operation) {
            Ok(token) => Ok(token),
            Err(carrick_el1_abi::ipc::IpcError::NoOperations) => {
                Err(Attempt::Contended(ReleaseCause::Object))
            }
            Err(_) => Err(Attempt::Settled(Settled::Invariant(InvariantKind {
                domain: "ipc_operation_slots",
                code: 1,
            }))),
        }),
    }
}

/// Why a stream socket call is answered before admission.
enum StreamCallRefusal {
    /// Its flags or address arguments are refused (send(2), recv(2)).
    Errno(i64),
    /// Its address-length word is not readable yet: the existing owner
    /// resolves the page (or EFAULT) before any effect.
    CopyIn,
}

/// The per-call flags of `sendto`/`recvfrom` on a ring stream end, decided
/// before any effect. A connected stream takes no destination: one is
/// EISCONN (send(2)). Its peer is unnamed, so a requested source address
/// has length 0 (recv(2)); that length is written here, before the
/// transfer. The ring carries no out-of-band or ancillary data: flags
/// asking for them are EOPNOTSUPP.
fn stream_call<M: UserCopy>(
    frame: &impl GuestDispatchFrame,
    reading: bool,
    user: &mut M,
) -> Result<IpcCallFlags, StreamCallRefusal> {
    use carrick_abi::{
        LINUX_MSG_CMSG_CLOEXEC, LINUX_MSG_DONTWAIT, LINUX_MSG_MORE, LINUX_MSG_NOSIGNAL,
        LINUX_MSG_PEEK, LINUX_MSG_WAITALL,
    };
    let flags = argument_word(frame, 3) as u32 as i32;
    let address = argument_word(frame, 4);
    let length = argument_word(frame, 5);
    let allowed = if reading {
        LINUX_MSG_DONTWAIT | LINUX_MSG_PEEK | LINUX_MSG_WAITALL | LINUX_MSG_CMSG_CLOEXEC
    } else {
        LINUX_MSG_DONTWAIT | LINUX_MSG_NOSIGNAL | LINUX_MSG_MORE
    };
    if flags & !allowed != 0 {
        return Err(StreamCallRefusal::Errno(
            carrick_syscall_abi::LINUX_EOPNOTSUPP.guest_retval(),
        ));
    }
    let mut call = IpcCallFlags::NONE;
    for (bit, flag) in [
        (LINUX_MSG_DONTWAIT, IpcCallFlags::DONT_WAIT),
        (LINUX_MSG_NOSIGNAL, IpcCallFlags::NO_SIGNAL),
        (LINUX_MSG_PEEK, IpcCallFlags::PEEK),
        (LINUX_MSG_WAITALL, IpcCallFlags::WAIT_ALL),
    ] {
        if flags & bit != 0 {
            call = call.union(flag);
        }
    }
    if address == 0 {
        return Ok(call);
    }
    if !reading {
        // `addrlen` is an int: negative or past `sockaddr_storage` is
        // EINVAL; zero names no destination.
        return match length as u32 as i32 {
            0 => Ok(call),
            1..=128 => Err(StreamCallRefusal::Errno(
                carrick_abi::LINUX_EISCONN.guest_retval(),
            )),
            _ => Err(StreamCallRefusal::Errno(linux::EINVAL)),
        };
    }
    let mut word = [0u8; 4];
    if PrefixCopy::new(user).copy_in(&mut word, length) != word.len() {
        return Err(StreamCallRefusal::CopyIn);
    }
    if i32::from_ne_bytes(word) < 0 {
        return Err(StreamCallRefusal::Errno(linux::EINVAL));
    }
    if PrefixCopy::new(user).copy_out(length, &0u32.to_ne_bytes()) != word.len() {
        return Err(StreamCallRefusal::Errno(
            carrick_syscall_abi::LINUX_EFAULT.guest_retval(),
        ));
    }
    Ok(call)
}

/// Decode a fresh call and take ownership of it, before any effect.
fn admit<E: IpcExecution, M: UserCopy>(
    sched: &mut E,
    frame: &E::Frame,
    venue: &IpcVenue<'_>,
    user: &mut M,
) -> Admission {
    let task = sched.task();
    let region = &venue.region;
    let Some(table) = venue.tables.table_of(task) else {
        return refuse(sched, IpcLeave::NoTable);
    };
    let table = TableId::from_raw(table);
    let fd = Fd(argument_word(frame, 0) as i32);
    let reading = matches!(
        ordinal(frame),
        SYS_READ | linux::SYS_READV | linux::SYS_RECVFROM
    );
    let socket_call = matches!(ordinal(frame), linux::SYS_SENDTO | linux::SYS_RECVFROM);
    let fda = region.fd(EL1_WAIT);
    // A snapshot first (no retention): host-backed descriptions are never
    // pinned in EL1, so EL1 never holds a hold it could not release.
    match fda.get(table, fd) {
        // send/recv name a socket: a ring pipe, eventfd or epoll is none
        // (ENOTSOCK); a host description keeps its crossing.
        Ok(snapshot) if socket_call => match IpcBacking::decode(snapshot.backing) {
            Some(IpcBacking::Stream { .. }) => {}
            Some(IpcBacking::Host(_)) | None => return Admission::Forward,
            Some(_) => return Admission::Immediate(linux::ENOTSOCK),
        },
        Ok(snapshot) if op_kind(snapshot.backing, reading).is_some() => {}
        Ok(_) => return Admission::Forward,
        Err(FdError::BadFd) => return Admission::Immediate(linux::EBADF),
        Err(FdError::Contended) => return refuse(sched, IpcLeave::TableContended),
        Err(_) => return refuse(sched, IpcLeave::TableRefused),
    }
    let call = if socket_call {
        match stream_call(frame, reading, user) {
            Ok(call) => call,
            Err(StreamCallRefusal::Errno(errno)) => return Admission::Immediate(errno),
            Err(StreamCallRefusal::CopyIn) => {
                let _ = refuse(sched, IpcLeave::CopyInFault);
                return Admission::CopyInFault;
            }
        }
    } else {
        IpcCallFlags::NONE
    };
    let operation = |pin: RawOfdPin| IpcOperation {
        pin,
        task: task_key(task),
        mm: mm_key(task),
        buf: IpcUserVa(argument_word(frame, 1)),
        orig_x0: argument_word(frame, 0),
        nr: frame.native_number().raw() as u32,
        call,
        ..IpcOperation::EMPTY
    };
    let (pin, desc) = match fda.pin(table, fd) {
        Ok(found) => found,
        // Closed since the snapshot: the call ran after the close.
        Err(FdError::BadFd) => return Admission::Immediate(linux::EBADF),
        Err(FdError::Contended) => return refuse(sched, IpcLeave::PinContended),
        // The lock-free pin landed on a reused record the fd did not name:
        // the host drops that pin (possibly a final release of a host
        // resource EL1 cannot release) and runs the call afresh.
        Err(FdError::PinRaced(raw)) => {
            let op = operation(raw);
            return match region.begin_operation(op) {
                Ok(token) => Admission::Restart(token, op),
                Err(_) => {
                    release_pin(sched, OfdPin::from_raw(raw), region);
                    refuse(sched, IpcLeave::NoOperationRecord)
                }
            };
        }
        Err(_) => return refuse(sched, IpcLeave::PinRefused),
    };
    let mut op = operation(pin.into_raw());
    let Some((kind, object)) = op_kind(desc.backing, reading) else {
        // Replaced by a host-backed description since the snapshot: the
        // host owns its release.
        return match region.begin_operation(op) {
            Ok(token) => Admission::Restart(token, op),
            Err(_) => {
                release_pin(sched, OfdPin::from_raw(op.pin), region);
                refuse(sched, IpcLeave::NoOperationRecord)
            }
        };
    };
    let permitted = match desc.access {
        AccessMode::ReadWrite => true,
        AccessMode::ReadOnly => reading,
        AccessMode::WriteOnly => !reading,
        AccessMode::Path => false,
    };
    let vectored = matches!(ordinal(frame), linux::SYS_READV | linux::SYS_WRITEV);
    if vectored && !(kind.reads_bytes() || kind.writes_bytes()) {
        release_pin(sched, OfdPin::from_raw(op.pin), region);
        return Admission::Forward;
    }
    if vectored
        && permitted
        && argument_word(frame, 2) > carrick_el1_abi::ipc::IPC_MAX_IOVECS as u64
    {
        release_pin(sched, OfdPin::from_raw(op.pin), region);
        return Admission::Immediate(linux::EINVAL);
    }
    let count = if vectored {
        1
    } else {
        argument_word(frame, 2).min(linux::MAX_RW_COUNT)
    };
    let eventfd = matches!(kind, IpcOpKind::EventFdRead | IpcOpKind::EventFdWrite);
    // A zero-length pipe write or read is 0 at once; a stream end's
    // zero-length write still checks its socket's state (EPIPE after the
    // peer closed or a shutdown, send(2)), so it runs as a transfer.
    let stream_write = kind.writes_bytes() && kind.stream_end().is_some();
    let immediate = if !permitted {
        Some(linux::EBADF)
    } else if !eventfd && !stream_write && count == 0 {
        Some(0)
    } else if eventfd && count < linux::EVENTFD_WORD {
        Some(linux::EINVAL)
    } else {
        None
    };
    if let Some(result) = immediate {
        release_pin(sched, OfdPin::from_raw(op.pin), region);
        return Admission::Immediate(result);
    }
    // eventfd(2): a write copies its value once, before it can block.
    let mut value = [0u8; linux::EVENTFD_WORD as usize];
    if kind == IpcOpKind::EventFdWrite
        && PrefixCopy::new(user).copy_in(&mut value, argument_word(frame, 1)) != value.len()
    {
        // No effect yet: retain preparable input through the owner, or
        // complete a genuine bad address through explicit fault admission.
        release_pin(sched, OfdPin::from_raw(op.pin), region);
        let _ = refuse(sched, IpcLeave::CopyInFault);
        return Admission::CopyInFault;
    }
    op.kind = kind;
    op.object = object.to_raw();
    op.progress = WriteProgress::new(if eventfd { linux::EVENTFD_WORD } else { count });
    op.value = IpcEventValue(u64::from_ne_bytes(value));
    match region.begin_operation(op) {
        Ok(token) => {
            if vectored {
                let mut header_copy_refused = false;
                let imported = region.import_vectors(
                    &token,
                    argument_word(frame, 2) as usize,
                    |index, header| {
                        let copied = argument_word(frame, 1)
                            .checked_add(index as u64 * 16)
                            .is_some_and(|address| {
                                PrefixCopy::new(user).copy_in(header, address) == header.len()
                            });
                        header_copy_refused |= !copied;
                        copied
                    },
                );
                let total = match imported {
                    Ok(total) => total.min(linux::MAX_RW_COUNT),
                    Err(error) => {
                        finish(sched, token, region);
                        if header_copy_refused {
                            // As with EventFdWrite, a refused copy may need
                            // first-touch backing. No effect has occurred:
                            // let the existing fault owner resolve it.
                            let _ = refuse(sched, IpcLeave::CopyInFault);
                            return Admission::CopyInFault;
                        }
                        return Admission::Immediate(match error {
                            carrick_el1_abi::ipc::VectorImportError::Invalid => linux::EINVAL,
                            carrick_el1_abi::ipc::VectorImportError::Fault => {
                                carrick_syscall_abi::LINUX_EFAULT.guest_retval()
                            }
                            carrick_el1_abi::ipc::VectorImportError::NoMemory => {
                                carrick_syscall_abi::LINUX_ENOMEM.guest_retval()
                            }
                            carrick_el1_abi::ipc::VectorImportError::Storage(_) => {
                                crate::dispatch::invalid_completion(
                                    crate::dispatch::NativeInvariant::EntryBinding,
                                )
                            }
                        });
                    }
                };
                if total == 0 {
                    finish(sched, token, region);
                    return Admission::Immediate(0);
                }
                op.progress = WriteProgress::new(total);
                if region.update_operation(&token, op).is_err() {
                    finish(sched, token, region);
                    return Admission::Immediate(carrick_syscall_abi::LINUX_EFAULT.guest_retval());
                }
            }
            Admission::Admitted(token, op)
        }
        Err(_) => {
            release_pin(sched, OfdPin::from_raw(op.pin), region);
            refuse(sched, IpcLeave::NoOperationRecord)
        }
    }
}

/// Drop a description pin. A final release is performed here, waiting out
/// another party's short object-lock section, and wakes the peer lane (EOF
/// for readers, EPIPE for writers). Only IPC-backed descriptions are ever
/// pinned in EL1.
fn release_pin<E: IpcExecution>(sched: &mut E, pin: OfdPin, region: &IpcRegion<'_>) {
    let Ok(release) = unpin_in_ring(region, pin) else {
        return;
    };
    let description = match release {
        carrick_el1_abi::ipc::fd::DeferredRelease::None => return,
        carrick_el1_abi::ipc::fd::DeferredRelease::Deferred(_) => {
            let _ = settle_native_release(
                region,
                release,
                Some((sched.zone(), sched.slot())),
                sched.task(),
            );
            return;
        }
        carrick_el1_abi::ipc::fd::DeferredRelease::Now(description) => description,
    };
    let Ok(IpcReleased::Object { wake, freed }) =
        region.release_backing(description.backing, &Finish)
    else {
        return;
    };
    if wake.host_owed {
        sched.task().linux.mark_pending_host_work();
    }
    // A freed object has no waiters: each holds a pin on it.
    if !freed {
        let lanes = WakeSet {
            readers: wake.readers,
            writers: wake.writers,
        };
        for e in notify(sched, wake.object, lanes).into_iter().flatten() {
            sched.finish_object_wake(e);
        }
    }
    for e in notify_epolls(sched, &wake).into_iter().flatten() {
        sched.finish_object_wake(e);
    }
}

/// What one pass of an operation over its locked object did.
struct Pass {
    status: StepStatus,
    /// The lane a blocked call waits on, observed under the object lock.
    parking: Option<(WaitFor, Option<ObjectStateSnapshot>)>,
    wakes: [Option<WakeEffects>; 2],
    epoll_wakes: [Option<WakeEffects>; carrick_el1_abi::ipc::epoll::MAX_MEMBER_ITEMS],
    /// The output its copier refused, with the bytes still at their source.
    refused: Option<CopyoutRequest>,
}

impl Pass {
    /// Nothing moved, and the destination can never be written.
    const FAULT: Self = Self {
        status: StepStatus::Fault,
        parking: None,
        wakes: [None; 2],
        epoll_wakes: [None; carrick_el1_abi::ipc::epoll::MAX_MEMBER_ITEMS],
        refused: None,
    };
}

/// A pass that never reached its transfer.
enum PassRefusal {
    NoMemory,
    Leave(IpcLeave),
}

/// Lock the operation's object, transfer as far as it goes without waiting,
/// and publish what that owes. The object gives up only the bytes `copy`
/// delivered. The lock is released on return; the caller finishes the wakes.
/// `out` is the caller's one slot, so a held pass keeps no copy on its stack.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn pass<E: IpcExecution, U: UserCopy>(
    sched: &E,
    region: &IpcRegion<'_>,
    object: IpcObjectHandle,
    token: &IpcOpToken,
    op: &mut IpcOperation,
    user: &mut U,
    nonblock: bool,
    out: &mut Pass,
) -> Result<(), PassRefusal> {
    // Wait for an EL1 holder: its section never waits on another vCPU,
    // and one a host kick stopped mid-section is resumed to completion
    // on its vCPU (`should_resume_mid_el1`); giving up turned a transfer
    // that could complete into a host round trip. A host holder is
    // waited for only a bounded while: it may itself wait for this vCPU
    // to stop, which a kick landing in EL1 never does.
    let mut guard = region
        .lock(object, &ObjectLockWait { region, object })
        .map_err(|_| {
            PassRefusal::Leave(match region.lock_holder(object) {
                Some(IpcLockHolder::Host) => IpcLeave::ObjectBusyHost,
                Some(IpcLockHolder::El1 { .. }) => IpcLeave::ObjectBusyEl1,
                None => IpcLeave::ObjectBusy,
            })
        })?;
    let vectored_io = region.has_vectors(token).unwrap_or_else(|_| {
        crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding)
    });
    let buf = op.buf.0;
    let mut copy = PrefixCopy::new(user);
    let transferred = carrick_el1::substrate::ipc::transfer_with_io(
        &mut guard,
        op,
        &mut copy,
        |copy, at, dst| {
            if vectored_io {
                match region.copy_vector_input(token, at, dst, |bytes, address| {
                    copy.copy_in(bytes, address.0)
                }) {
                    Ok(copied) => copied,
                    Err(
                        carrick_el1_abi::ipc::VectorInputInvariant::Token(_)
                        | carrick_el1_abi::ipc::VectorInputInvariant::Custody(_)
                        | carrick_el1_abi::ipc::VectorInputInvariant::CorruptRange,
                    ) => crate::dispatch::invalid_completion(
                        crate::dispatch::NativeInvariant::EntryBinding,
                    ),
                }
            } else {
                copy.copy_in(dst, buf.wrapping_add(at))
            }
        },
        |copy, at, src| {
            if vectored_io {
                match region.copy_vector_output(token, at, src, |address, bytes| {
                    copy.copy_out(address.0, bytes)
                }) {
                    Ok(delivered) => delivered,
                    Err(
                        carrick_el1_abi::ipc::VectorInputInvariant::Token(_)
                        | carrick_el1_abi::ipc::VectorInputInvariant::Custody(_)
                        | carrick_el1_abi::ipc::VectorInputInvariant::CorruptRange,
                    ) => crate::dispatch::invalid_completion(
                        crate::dispatch::NativeInvariant::EntryBinding,
                    ),
                }
            } else {
                copy.copy_out(buf.wrapping_add(at), src)
            }
        },
    );
    let (status, wake) = transferred.map_err(|error| match error {
        IpcError::Fd(FdError::NoMemory) => PassRefusal::NoMemory,
        _ => PassRefusal::Leave(IpcLeave::TransferRefused),
    })?;
    let published = guard.publish(wake);
    if published.host_owed {
        sched.task().linux.mark_pending_host_work();
    }
    out.wakes = notify(sched, object, wake);
    out.epoll_wakes = notify_epolls(sched, &published);
    // A call that would block parks in the zone even with host work
    // pending (a kick, an owed host wake, possibly a signal for this
    // thread): `park` then leaves for the host at once, which settles the
    // parked thread there and interrupts it for a pending signal (Linux
    // checks for one before it sleeps). Moving the wait to the host
    // instead gives the object a host subscriber, whose owed wakes mark
    // pending host work on every later writer's vCPU.
    out.parking = match status {
        StepStatus::Blocked(lane) if !nonblock => Some((lane, snapshot(sched, object, lane))),
        _ => None,
    };
    drop(guard);
    out.status = status;
    out.refused = user.take_copyout_refusal();
    Ok(())
}

/// The destination a refused output needs held before its next pass can
/// deliver: the rest of the page its cursor stands on, whatever chunk the
/// object offers next, or an eventfd's whole value, which is all or nothing.
fn held_window(
    region: &IpcRegion<'_>,
    token: &IpcOpToken,
    op: &IpcOperation,
) -> Option<CopyoutRequest> {
    let window = |address: u64, len: u64| CopyoutRequest {
        address: carrick_guest_arch::UserVa::new(address),
        len: carrick_guest_arch::GuestLen::new(len),
    };
    if op.kind == IpcOpKind::EventFdRead {
        return Some(window(op.buf.0, linux::EVENTFD_WORD));
    }
    let granule = carrick_el1::substrate::ipc::USER_COPY_GRANULE;
    let remaining = op.progress.remaining().min(granule as usize);
    let mut next = None;
    if region.has_vectors(token).ok()? {
        region
            .visit_vector_output(token, op.progress.written, remaining, |address, len| {
                next.get_or_insert((address.0, len as u64));
            })
            .ok()?;
    } else {
        next = Some((op.buf.0.checked_add(op.progress.written)?, remaining as u64));
    }
    let (address, len) = next.filter(|(_, len)| *len != 0)?;
    Some(window(address, len.min(granule - address % granule)))
}

/// An operation's token as the scheduler and the memory's owner retain it.
fn owned_token(token: IpcOpToken) -> OperationToken {
    to_sched_token(token).unwrap_or_else(|_| {
        crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding)
    })
}

fn returned_token(operation: OperationToken) -> IpcOpToken {
    from_sched_token(operation).unwrap_or_else(|| {
        crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding)
    })
}

/// Out of line: its frame must not sit beneath an epoll wait's own chain.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn run<E: IpcExecution, M: UserCopy>(
    sched: &mut E,
    frame: &mut E::Frame,
    venue: &IpcVenue<'_>,
    user: &mut M,
    mut token: IpcOpToken,
    mut op: IpcOperation,
    resumed: bool,
    native_signals: bool,
    interrupt: &mut dyn FnMut() -> bool,
) -> (IpcServed, bool) {
    let region = &venue.region;
    let object = IpcObjectHandle::from_raw(op.object);
    // The destination the next pass runs under, once a direct copy to it was
    // refused. The page can be taken again whenever nobody holds it (a
    // sibling's fork write-protects it), so the owner runs the pass inside
    // the hold that made it writable instead of answering "ready" (#4374).
    //
    // An operation that parked on its owner with the next turn kept goes on
    // in that delivery: the turn ends with the hold it is for.
    let mut held = None;
    if resumed && user.retains_copy_turn() && carrick_sched_core::spaces::mutant() != 5 {
        held = held_window(region, &token, &op);
        if held.is_none() {
            user.end_copy_turn();
        }
    }
    loop {
        let nonblock = {
            let pin = OfdPin::from_raw(op.pin);
            let flags = region
                .fd(EL1_WAIT)
                .pinned(&pin)
                .map(|d| d.flags.nonblock || op.call.contains(IpcCallFlags::DONT_WAIT));
            op.pin = pin.into_raw();
            match flags {
                Ok(nonblock) => nonblock,
                Err(_) => {
                    if held.is_some() {
                        user.end_copy_turn();
                    }
                    return (
                        match bail(
                            sched,
                            frame,
                            token,
                            &op,
                            resumed,
                            venue,
                            IpcLeave::FlagsRefused,
                            user,
                            native_signals,
                        ) {
                            Ok(served) => served,
                            Err(retry) => {
                                token = retry;
                                continue;
                            }
                        },
                        false,
                    );
                }
            }
        };
        let window = held.take();
        let mut passed = Pass::FAULT;
        let ran = if let Some(window) = window {
            region.update_operation(&token, op).unwrap_or_else(|_| {
                crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding)
            });
            let mut ran = None;
            let delivery = user.deliver_copyout(window, owned_token(token), &mut |owned, dest| {
                ran = with_ipc_token(owned, |token| {
                    pass(
                        &*sched,
                        region,
                        object,
                        token,
                        &mut op,
                        dest,
                        nonblock,
                        &mut passed,
                    )
                });
            });
            match delivery {
                CopyoutDelivery::Delivered(operation) => {
                    token = returned_token(operation);
                    ran.unwrap_or_else(|| {
                        crate::dispatch::invalid_completion(
                            crate::dispatch::NativeInvariant::EntryBinding,
                        )
                    })
                }
                CopyoutDelivery::Wait { operation, wait } => {
                    if wait.handle().mm().raw() != mm_key(sched.task()).0 {
                        crate::dispatch::invalid_completion(
                            crate::dispatch::NativeInvariant::EntryBinding,
                        );
                    }
                    match park_result(sched.park_owner(frame, wait, operation)) {
                        Parked::Done(served) => return (served, false),
                        Parked::Retry(t) => {
                            token = t;
                            held = Some(window);
                            continue;
                        }
                        Parked::Refused(_) => crate::dispatch::invalid_completion(
                            crate::dispatch::NativeInvariant::EntryBinding,
                        ),
                    }
                }
                // No page of the window can be written: the call ends with
                // what it already delivered, or EFAULT.
                CopyoutDelivery::Fault(operation) => {
                    token = returned_token(operation);
                    passed = Pass::FAULT;
                    Ok(())
                }
                CopyoutDelivery::Busy(operation) => {
                    // Report an already-delivered prefix; before any bytes,
                    // yield the same operation through its CarrierWork owner.
                    let why = if op.progress.written > 0 {
                        IpcLeave::FaultFirst
                    } else {
                        IpcLeave::ObjectBusyHost
                    };
                    return (
                        match bail(
                            sched,
                            frame,
                            returned_token(operation),
                            &op,
                            resumed,
                            venue,
                            why,
                            user,
                            native_signals,
                        ) {
                            Ok(served) => served,
                            Err(retry) => {
                                token = retry;
                                held = Some(window);
                                continue;
                            }
                        },
                        false,
                    );
                }
                CopyoutDelivery::Unrouted(operation) => {
                    match undeliverable(
                        sched,
                        frame,
                        returned_token(operation),
                        &op,
                        resumed,
                        venue,
                        user,
                        native_signals,
                    ) {
                        Ok(served) => return (served, false),
                        Err(retry) => {
                            token = retry;
                            continue;
                        }
                    }
                }
                CopyoutDelivery::Suspended => return (IpcServed::Idle, false),
            }
        } else {
            pass(
                &*sched,
                region,
                object,
                &token,
                &mut op,
                user,
                nonblock,
                &mut passed,
            )
        };
        match ran {
            Ok(()) => {}
            Err(PassRefusal::NoMemory) => {
                let written = op.progress.written;
                finish_native(sched, token, region);
                let result = if written > 0 {
                    written
                } else {
                    carrick_syscall_abi::LINUX_ENOMEM.guest_retval() as u64
                };
                set_result(frame, result);
                return (IpcServed::Returned { switched: false }, false);
            }
            Err(PassRefusal::Leave(why)) => {
                return (
                    match bail(
                        sched,
                        frame,
                        token,
                        &op,
                        resumed,
                        venue,
                        why,
                        user,
                        native_signals,
                    ) {
                        Ok(served) => served,
                        Err(retry) => {
                            token = retry;
                            continue;
                        }
                    },
                    false,
                );
            }
        };
        let wakes = passed.wakes.iter().chain(&passed.epoll_wakes);
        for e in wakes.flatten() {
            sched.finish_object_wake(*e);
        }
        let owner_wait = user.take_owner_wait();
        if let Some(refused) = passed.refused {
            match window {
                // The owner lent this page writable and the copy still
                // refused it: no contention explains that.
                Some(window) if window.covers(refused.address) => match undeliverable(
                    sched,
                    frame,
                    token,
                    &op,
                    resumed,
                    venue,
                    user,
                    native_signals,
                ) {
                    Ok(served) => return (served, false),
                    Err(retry) => token = retry,
                },
                // The held page is full. What follows it is tried directly.
                Some(_) => {}
                None => {
                    held = Some(held_window(region, &token, &op).unwrap_or(refused));
                }
            }
            continue;
        }
        if let Some(wait) = owner_wait {
            if wait.handle().mm().raw() != mm_key(sched.task()).0 {
                crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding);
            }
            if region.update_operation(&token, op).is_err() {
                crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding);
            }
            match park_result(sched.park_owner(frame, wait, owned_token(token))) {
                Parked::Done(served) => return (served, false),
                Parked::Retry(t) => {
                    token = t;
                    continue;
                }
                Parked::Refused(_) => crate::dispatch::invalid_completion(
                    crate::dispatch::NativeInvariant::EntryBinding,
                ),
            }
        }
        let written = op.progress.written;
        let result = match passed.status {
            StepStatus::Complete => written as i64,
            StepStatus::EndOfFile => written as i64,
            StepStatus::Invalid => linux::EINVAL,
            // A reader may have committed a prefix before an owner wait.
            // If a peer drained the rest meanwhile, Linux returns that prefix
            // rather than parking again (and EOF must preserve it too).
            StepStatus::Blocked(_)
                if op.kind.reads_bytes()
                    && written > 0
                    && !op.call.contains(IpcCallFlags::WAIT_ALL) =>
            {
                written as i64
            }
            StepStatus::Blocked(_) if nonblock => {
                if written > 0 {
                    written as i64
                } else {
                    linux::EAGAIN
                }
            }
            StepStatus::Blocked(lane) => {
                let Some((_, Some(snap))) = passed.parking else {
                    return (
                        match bail(
                            sched,
                            frame,
                            token,
                            &op,
                            resumed,
                            venue,
                            IpcLeave::ParkRefused,
                            user,
                            native_signals,
                        ) {
                            Ok(served) => served,
                            Err(retry) => {
                                token = retry;
                                continue;
                            }
                        },
                        false,
                    );
                };
                match park(
                    sched,
                    frame,
                    region,
                    token,
                    &op,
                    object,
                    lane,
                    snap,
                    None,
                    &mut || user.interrupt_pending_wait() || interrupt(),
                ) {
                    Parked::Done(served) => return (served, false),
                    Parked::Retry(t) => {
                        token = t;
                        continue;
                    }
                    Parked::Refused(t) => {
                        return (
                            match bail(
                                sched,
                                frame,
                                t,
                                &op,
                                resumed,
                                venue,
                                IpcLeave::ParkRefused,
                                user,
                                native_signals,
                            ) {
                                Ok(served) => served,
                                Err(retry) => {
                                    token = retry;
                                    continue;
                                }
                            },
                            false,
                        );
                    }
                }
            }
            // MSG_NOSIGNAL: EPIPE (or the delivered prefix) and no signal,
            // in any venue.
            StepStatus::Broken if native_signals || op.call.contains(IpcCallFlags::NO_SIGNAL) => {
                let result = if written > 0 {
                    written as i64
                } else {
                    linux::EPIPE
                };
                finish(sched, token, region);
                set_result(frame, result as u64);
                return (
                    IpcServed::Returned { switched: false },
                    !op.call.contains(IpcCallFlags::NO_SIGNAL),
                );
            }
            StepStatus::Broken if written == 0 && !resumed => {
                // No effect yet: the host re-runs the call (EPIPE + SIGPIPE).
                finish(sched, token, region);
                return (
                    leave(sched, IpcLeave::BrokenFirst, IpcServed::Forward),
                    false,
                );
            }
            StepStatus::Broken => {
                let result = if written > 0 {
                    written as i64
                } else {
                    linux::EPIPE
                };
                let served = handback(
                    sched,
                    frame,
                    token,
                    &op,
                    IpcHandback::Sigpipe,
                    result,
                    venue,
                );
                return (leave(sched, IpcLeave::SigpipeHandback, served), false);
            }
            StepStatus::Fault if native_signals => {
                // Native owners cannot transfer this token to the host-only
                // handback ABI. Genuine faults settle here, including a
                // zero-byte read that already parked on readiness or memory.
                if written == 0 {
                    carrick_syscall_abi::LINUX_EFAULT.guest_retval()
                } else {
                    written as i64
                }
            }
            StepStatus::Fault if written == 0 && !resumed => {
                // The host resolves the fault (first touch or EFAULT).
                finish(sched, token, region);
                return (
                    leave(sched, IpcLeave::FaultFirst, IpcServed::Forward),
                    false,
                );
            }
            // Only a delivered prefix can complete short. A resumed read
            // with no progress still owns its byte and description; a copy
            // refusal must be resolved by that continuation, never as EOF.
            StepStatus::Fault if op.kind.reads_bytes() && written > 0 => written as i64,
            StepStatus::Fault => {
                return (
                    match bail(
                        sched,
                        frame,
                        token,
                        &op,
                        resumed,
                        venue,
                        IpcLeave::FaultFirst,
                        user,
                        native_signals,
                    ) {
                        Ok(served) => served,
                        Err(retry) => {
                            token = retry;
                            continue;
                        }
                    },
                    false,
                );
            }
        };
        finish(sched, token, region);
        set_result(frame, result as u64);
        return (IpcServed::Returned { switched: false }, false);
    }
}

/// A copy with no owner to deliver it, or one the owner's own hold did not
/// make possible. It supplies no valid execution authority: a native call
/// fails the run unless bytes were already delivered, and then reports
/// exactly those, leaving the refused rest at its source.
#[allow(clippy::too_many_arguments)]
fn undeliverable<E: IpcExecution, M: UserCopy>(
    sched: &mut E,
    frame: &mut E::Frame,
    token: IpcOpToken,
    op: &IpcOperation,
    resumed: bool,
    venue: &IpcVenue<'_>,
    user: &mut M,
    native: bool,
) -> Result<IpcServed, IpcOpToken> {
    if native {
        if op.progress.written == 0 {
            // Busy yields instead (`run`); stale or quarantined execution
            // keeps terminal custody.
            retain_native_operation(sched, token);
            crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding);
        }
        finish_native(sched, token, &venue.region);
        set_result(frame, op.progress.written);
        return Ok(IpcServed::Returned { switched: false });
    }
    bail(
        sched,
        frame,
        token,
        op,
        resumed,
        venue,
        IpcLeave::FaultFirst,
        user,
        native,
    )
}

/// Notify the waiters of every zone epoll a member's change queued items
/// on (their `Readable` lane), under the member's lock like the member's
/// own lanes (lock order: object state, then a queue).
fn notify_epolls<E: IpcExecution>(
    sched: &E,
    wake: &carrick_el1_abi::ipc::IpcWake,
) -> [Option<WakeEffects>; carrick_el1_abi::ipc::epoll::MAX_MEMBER_ITEMS] {
    let mut out = [None; carrick_el1_abi::ipc::epoll::MAX_MEMBER_ITEMS];
    for (slot, epoll) in out.iter_mut().zip(wake.epolls.iter()) {
        let lanes = WakeSet {
            readers: true,
            writers: false,
        };
        *slot = notify(sched, epoll, lanes)[0];
    }
    out
}

/// Notify both lanes' waiters the step owes, under the object lock.
fn notify<E: IpcExecution>(
    sched: &E,
    object: IpcObjectHandle,
    wake: WakeSet,
) -> [Option<WakeEffects>; 2] {
    let mut out = [None, None];
    for (i, (lane, due)) in [
        (WaitFor::Readable, wake.readers),
        (WaitFor::Writable, wake.writers),
    ]
    .into_iter()
    .enumerate()
    {
        let Some(key) = due.then(|| wait_key(object, lane)).flatten() else {
            continue;
        };
        // The queue lock is held only for enqueue/unlink by a running
        // party: finish the notification rather than lose a wake.
        loop {
            match sched.notify_object(key) {
                Ok((report, effects)) => {
                    count_wait(sched, IpcWait::WokeInRing, report.queued);
                    count_wait(sched, IpcWait::WokeDeferred, report.deferred);
                    if report.deferred != 0 {
                        sched.task().linux.mark_pending_host_work();
                    }
                    out[i] = Some(effects);
                    break;
                }
                Err(ObjectWaitError::Busy) => core::hint::spin_loop(),
                // Never bound: nobody ever waited on this incarnation.
                Err(ObjectWaitError::Stale) => break,
                Err(_) => {
                    sched.task().linux.mark_pending_host_work();
                    break;
                }
            }
        }
    }
    out
}

/// Sample the lane's wait epoch under the object lock (binding the queue to
/// this incarnation on first use).
fn snapshot<E: IpcExecution>(
    sched: &E,
    object: IpcObjectHandle,
    lane: WaitFor,
) -> Option<ObjectStateSnapshot> {
    let key = wait_key(object, lane)?;
    match sched.observe_object(key) {
        // SAFETY: run retains the IPC object guard across the blocked
        // predicate and this observation, so no release can pass the probe.
        Ok(snap) => Some(unsafe { ObjectStateSnapshot::taken_under_object_lock(snap) }),
        Err(ObjectWaitError::Stale) => {
            let _ = sched.zone().bind_object_wait(key, &EL1_WAIT, &|owned| {
                crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
            });
            // SAFETY: same retained IPC object guard as the first attempt.
            sched
                .observe_object(key)
                .ok()
                .map(|snap| unsafe { ObjectStateSnapshot::taken_under_object_lock(snap) })
        }
        Err(_) => None,
    }
}

enum Parked {
    Done(IpcServed),
    Retry(IpcOpToken),
    Refused(IpcOpToken),
}

#[allow(clippy::too_many_arguments)]
fn park<E: IpcExecution>(
    sched: &mut E,
    frame: &mut E::Frame,
    region: &IpcRegion<'_>,
    token: IpcOpToken,
    op: &IpcOperation,
    object: IpcObjectHandle,
    lane: WaitFor,
    snap: ObjectStateSnapshot,
    deadline: Option<u64>,
    interrupt: &mut dyn FnMut() -> bool,
) -> Parked {
    let Some(key) = wait_key(object, lane) else {
        return Parked::Refused(token);
    };
    park_key(
        sched,
        frame,
        region,
        token,
        op,
        key,
        snap,
        deadline,
        Some(interrupt),
    )
}

#[allow(clippy::too_many_arguments)]
fn park_key<E: IpcExecution>(
    sched: &mut E,
    frame: &mut E::Frame,
    region: &IpcRegion<'_>,
    token: IpcOpToken,
    op: &IpcOperation,
    key: carrick_sched_core::object_wait::ObjectWaitKey,
    snap: ObjectStateSnapshot,
    deadline: Option<u64>,
    interrupt: Option<&mut dyn FnMut() -> bool>,
) -> Parked {
    if region.update_operation(&token, *op).is_err() {
        return Parked::Refused(token);
    }
    let sched_token = match to_sched_token(token) {
        Ok(t) => t,
        Err(token) => return Parked::Refused(token),
    };
    let parked = sched.park(frame, key, snap, sched_token, deadline, interrupt);
    if parked.is_ok() {
        count_wait(sched, IpcWait::Parked, 1);
    }
    park_result(parked)
}

fn park_result(parked: Result<IpcServed, (ObjectWaitError, OperationToken)>) -> Parked {
    match parked {
        Ok(served) => Parked::Done(served),
        Err((error, t)) => {
            let Some(token) = from_sched_token(t) else {
                // Unreachable for a token this adapter converted.
                return Parked::Done(IpcServed::Idle);
            };
            if error == ObjectWaitError::Changed {
                Parked::Retry(token)
            } else {
                Parked::Refused(token)
            }
        }
    }
}

fn notify_operation_release<C: carrick_el1_abi::EntryContext>(
    region: &IpcRegion<'_>,
    zone: &carrick_sched_core::ZoneTables<C>,
    slot: carrick_el1_abi::SlotId,
) {
    zone.notify_ipc_operation_slot_release(
        region.operation_slot_generation(),
        carrick_sched_core::Waker::El1 { slot },
        &|owned| crate::sched::object_wait::deliver_completion(zone, slot, owned),
    );
}

/// Retire the operation record and drop its pin.
fn finish<E: IpcExecution>(sched: &mut E, token: IpcOpToken, region: &IpcRegion<'_>) {
    if let Ok(op) = region.finish_operation(token, || {
        notify_operation_release(region, sched.zone(), sched.slot())
    }) {
        release_pin(sched, OfdPin::from_raw(op.pin), region);
        // A splice's destination leaves with its source, whoever finishes it.
        if op.peer_pin.authority != 0 {
            release_pin(sched, OfdPin::from_raw(op.peer_pin), region);
        }
    }
}

/// Record that the carrier registered a readiness set's host members
/// (#1051): the operation its `ReadinessSetCtl` record published is no
/// longer owed, so the rerun that takes it harvests the whole set. Only an
/// operation this exact task admitted owed can be registered.
pub fn register_native_set_hosts(
    region: &IpcRegion<'_>,
    binding: carrick_el1_abi::ExecutionBinding,
    operation: carrick_sched_core::object_wait::OperationToken,
) -> Result<
    carrick_sched_core::object_wait::OperationToken,
    crate::native_process_runtime::NativeProcessError,
> {
    use crate::native_process_runtime::{NativeProcessError, NativeServiceQuarantine};
    let token = from_sched_token(operation).ok_or(NativeProcessError::ServiceQuarantined(
        NativeServiceQuarantine::IpcOperationToken,
    ))?;
    let mut op = region
        .operation(&token)
        .map_err(|_| NativeProcessError::Stale)?;
    if op.task.0 != binding.task.raw()
        || op.mm.0 != binding.mm.raw()
        || op.select.hosts != carrick_el1_abi::ipc::SelectHosts::Owed
    {
        return Err(NativeProcessError::ServiceQuarantined(
            NativeServiceQuarantine::IpcOperationBinding,
        ));
    }
    op.select.hosts = carrick_el1_abi::ipc::SelectHosts::Registered;
    region
        .update_operation(&token, op)
        .map_err(|_| NativeProcessError::Stale)?;
    to_sched_token(token).map_err(|_| {
        NativeProcessError::ServiceQuarantined(NativeServiceQuarantine::IpcOperationToken)
    })
}

/// Retire the same IPC operation after refused backing preparation. The
/// scheduler record authenticates its token; the arena authenticates its MM.
pub fn retire_native_operation<C: carrick_el1_abi::EntryContext>(
    region: &IpcRegion<'_>,
    zone: &carrick_sched_core::ZoneTables<C>,
    slot: carrick_el1_abi::SlotId,
    task: &CurrentTask,
    binding: carrick_el1_abi::ExecutionBinding,
    operation: carrick_sched_core::object_wait::OperationToken,
) -> Result<usize, crate::native_process_runtime::NativeProcessError> {
    use crate::native_process_runtime::{NativeProcessError, NativeServiceQuarantine};
    let token = from_sched_token(operation).ok_or(NativeProcessError::ServiceQuarantined(
        NativeServiceQuarantine::IpcOperationToken,
    ))?;
    let op = region
        .operation(&token)
        .map_err(|_| NativeProcessError::Stale)?;
    if op.task.0 != binding.task.raw() || op.mm.0 != binding.mm.raw() {
        return Err(NativeProcessError::ServiceQuarantined(
            NativeServiceQuarantine::IpcOperationBinding,
        ));
    }
    let op = region
        .finish_operation(token, || notify_operation_release(region, zone, slot))
        .map_err(|_| NativeProcessError::Stale)?;
    // A splice pins two descriptions, and none until its ends resolve.
    for pin in [op.pin, op.peer_pin] {
        if pin.authority == 0 && op.kind.splices() {
            continue;
        }
        let release = unpin_in_ring(region, OfdPin::from_raw(pin)).map_err(|_| {
            NativeProcessError::ServiceQuarantined(NativeServiceQuarantine::IpcOperationUnpin)
        })?;
        settle_native_release(region, release, Some((zone, slot)), task).map_err(|_| {
            NativeProcessError::ServiceQuarantined(NativeServiceQuarantine::IpcOperationRelease)
        })?;
        if !op.kind.splices() {
            break;
        }
    }
    usize::try_from(op.progress.written).map_err(|_| {
        NativeProcessError::ServiceQuarantined(NativeServiceQuarantine::IpcProgressOverflow)
    })
}

/// Count `n` of one ring wait cause (`Counters::ipc_waits`, #4118).
fn count_wait<E: IpcExecution>(sched: &E, cause: IpcWait, n: u32) {
    if n != 0 {
        sched.counters().ipc_waits[cause as usize].fetch_add(u64::from(n), Ordering::Relaxed);
    }
}

/// Count why a call leaves for the host (`Counters::ipc_leaves`).
fn note<E: IpcExecution>(sched: &E, why: IpcLeave) {
    sched.counters().ipc_leaves[why as usize].fetch_add(1, Ordering::Relaxed);
}

fn leave<E: IpcExecution>(sched: &E, why: IpcLeave, served: IpcServed) -> IpcServed {
    note(sched, why);
    served
}

fn refuse<E: IpcExecution>(sched: &E, why: IpcLeave) -> Admission {
    note(sched, why);
    Admission::Forward
}

/// The call cannot continue in EL1: before any effect of a never-parked
/// call, forward it unchanged; otherwise hand the owned operation back.
#[allow(clippy::too_many_arguments)]
fn bail<E: IpcExecution, M: UserCopy>(
    sched: &mut E,
    frame: &mut E::Frame,
    token: IpcOpToken,
    op: &IpcOperation,
    resumed: bool,
    venue: &IpcVenue<'_>,
    why: IpcLeave,
    user: &mut M,
    native: bool,
) -> Result<IpcServed, IpcOpToken> {
    note(sched, why);
    if native {
        if matches!(why, IpcLeave::ObjectBusyHost) {
            // The host holder can be waiting for this vCPU to leave. Yield
            // through the existing carrier boundary with the same operation.
            venue
                .region
                .update_operation(&token, *op)
                .unwrap_or_else(|_| {
                    crate::dispatch::invalid_completion(
                        crate::dispatch::NativeInvariant::EntryBinding,
                    )
                });
            let operation = to_sched_token(token).unwrap_or_else(|_| {
                crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding)
            });
            use carrick_core::mm::transaction::OwnedOperationYield;
            return match user.yield_owned_operation(operation) {
                OwnedOperationYield::Ready(operation) => Err(from_sched_token(operation)
                    .unwrap_or_else(|| {
                        crate::dispatch::invalid_completion(
                            crate::dispatch::NativeInvariant::EntryBinding,
                        )
                    })),
                OwnedOperationYield::Suspended => Ok(IpcServed::Idle),
                OwnedOperationYield::Complete(result) => {
                    set_result(frame, result as u64);
                    Ok(IpcServed::Returned { switched: false })
                }
                OwnedOperationYield::Unrouted(_) => crate::dispatch::invalid_completion(
                    crate::dispatch::NativeInvariant::EntryBinding,
                ),
            };
        }
        if op.progress.written > 0 && !matches!(why, IpcLeave::FaultFirst) {
            // A structural refusal has no authority to complete a partial
            // write. Preserve custody for terminal cleanup and fail the run.
            retain_native_operation(sched, token);
            crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding);
        }
        finish_native(sched, token, &venue.region);
        let result = if matches!(why, IpcLeave::FaultFirst) {
            if op.progress.written == 0 {
                carrick_syscall_abi::LINUX_EFAULT.guest_retval() as u64
            } else {
                op.progress.written
            }
        } else {
            sched.counters().record_refusal(
                carrick_guest_arch::NativeOrdinal::new(u64::from(op.nr)),
                user.service_origin(),
                carrick_el1_abi::RefusalVenue::Ring,
            );
            carrick_syscall_abi::LINUX_ENOSYS.guest_retval() as u64
        };
        set_result(frame, result);
        return Ok(IpcServed::Returned { switched: false });
    }
    if op.progress.written == 0 && !resumed {
        finish(sched, token, &venue.region);
        return Ok(IpcServed::Forward);
    }
    Ok(handback(
        sched,
        frame,
        token,
        op,
        IpcHandback::Continue,
        0,
        venue,
    ))
}

fn retain_native_operation<E: IpcExecution>(sched: &E, token: IpcOpToken) {
    let operation = to_sched_token(token).unwrap_or_else(|_| {
        crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding)
    });
    let record = sched
        .zone()
        .slot(sched.slot())
        .current()
        .or_else(|| sched.zone().slot(sched.slot()).host_record())
        .unwrap_or_else(|| {
            crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding)
        });
    carrick_core::wait::restore_object_operation(
        sched.zone(),
        sched.slot(),
        sched.zone().record(record).identity(),
        operation,
    )
    .unwrap_or_else(|_| {
        crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding)
    });
}

fn finish_native<E: IpcExecution>(sched: &mut E, token: IpcOpToken, region: &IpcRegion<'_>) {
    let op = region
        .finish_operation(token, || {
            notify_operation_release(region, sched.zone(), sched.slot())
        })
        .unwrap_or_else(|_| {
            crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding)
        });
    // A splice pins two descriptions, and none until its ends resolve.
    for pin in [op.pin, op.peer_pin] {
        if pin.authority == 0 && op.kind.splices() {
            continue;
        }
        let release = unpin_in_ring(region, OfdPin::from_raw(pin)).unwrap_or_else(|_| {
            crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding)
        });
        settle_native_release(
            region,
            release,
            Some((sched.zone(), sched.slot())),
            sched.task(),
        )
        .unwrap_or_else(|_| {
            crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding)
        });
        if !op.kind.splices() {
            break;
        }
    }
}

/// Hand the owned operation to the host: the record says what to do; the
/// frame carries only the token (`x0`) and [`IPC_HANDBACK_NR`] (`x8`).
fn handback<E: IpcExecution>(
    sched: &mut E,
    frame: &mut E::Frame,
    token: IpcOpToken,
    op: &IpcOperation,
    what: IpcHandback,
    result: i64,
    venue: &IpcVenue<'_>,
) -> IpcServed {
    let mut op = *op;
    op.handback = what;
    op.result = result;
    if op.nr == 0 {
        // A resumed operation: the re-executed SVC carries its registers.
        op.orig_x0 = argument_word(frame, 0);
        op.nr = frame.native_number().raw() as u32;
    }
    let _ = venue.region.update_operation(&token, op);
    sched.hand_back(frame, token.into_raw().pack());
    IpcServed::Handback
}

#[cfg(test)]
mod tests {
    //! VM-free bindings for kernel.el1.ipc-read-write: the Linux adapter over
    //! real shared IPC records, the real scheduler tables and a fake CPU.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    extern crate std;
    mod splice;

    use super::*;
    use carrick_el1::substrate::sched::{FakeCpu, HardwareUserWord};
    use carrick_el1_abi::ipc::fd::{Description, StatusFlags};
    use carrick_el1_abi::ipc::{End, EventMode, Extent, IpcDirectory, LockWait};
    use carrick_el1_abi::{Counters, El1TaskId, SlotId, ThreadCtx, ThreadIdentity, ZoneTables};
    use core::cell::{Cell, RefCell};
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::boxed::Box;
    use std::collections::HashMap;
    use std::vec::Vec;

    // ---- the entry tail (#3093) ----
    // A park owes its switch to the entry, which runs it once the serve has
    // returned. These shadow the adapter's entry points for every test here,
    // so each call stands in for `dispatch_entry` whole: none can serve
    // without the tail, and none sees a park's switch run beneath it.
    fn serve_ipc_with_signals<M: UserCopy>(
        sched: &mut Sched<'_, FakeCpu, HardwareUserWord>,
        frame: &mut TrapFrame,
        venue: &IpcVenue<'_>,
        user: &mut M,
        native_signals: bool,
        interrupt: &mut dyn FnMut() -> bool,
    ) -> (IpcServed, bool) {
        let (served, sigpipe) =
            super::serve_ipc_with_signals(sched, frame, venue, user, native_signals, interrupt);
        (at_entry(sched, frame, served), sigpipe)
    }
    fn serve_ipc<M: UserCopy>(
        sched: &mut Sched<'_, FakeCpu, HardwareUserWord>,
        frame: &mut TrapFrame,
        venue: &IpcVenue<'_>,
        user: &mut M,
    ) -> IpcServed {
        let served = super::serve_ipc(sched, frame, venue, user);
        at_entry(sched, frame, served)
    }
    fn serve_single_zone_ppoll<M: UserCopy>(
        sched: &mut Sched<'_, FakeCpu, HardwareUserWord>,
        frame: &mut TrapFrame,
        venue: &IpcVenue<'_>,
        user: &mut M,
        output: &mut Option<PollOutput>,
    ) -> IpcServed {
        let served = super::serve_single_zone_ppoll(sched, frame, venue, user, output);
        at_entry(sched, frame, served)
    }
    fn at_entry(
        sched: &mut Sched<'_, FakeCpu, HardwareUserWord>,
        frame: &mut TrapFrame,
        served: IpcServed,
    ) -> IpcServed {
        match crate::dispatch::run_owed_switch(sched, frame, served == IpcServed::Idle) {
            None => served,
            Some(switched) => switched.into(),
        }
    }

    // ---- allocation counter (this thread's heap allocations) ----
    struct Counting;
    std::thread_local! {
        static ALLOCS: Cell<usize> = const { Cell::new(0) };
        /// This thread's allocations of at least this many bytes fail, as a
        /// ring heap too small for the request would.
        static REFUSE_FROM: Cell<usize> = const { Cell::new(usize::MAX) };
    }
    /// Make this thread's allocations of `bytes` or more fail until dropped.
    struct RefuseAllocations(usize);
    impl RefuseAllocations {
        fn from(bytes: usize) -> Self {
            Self(REFUSE_FROM.with(|limit| limit.replace(bytes)))
        }
    }
    impl Drop for RefuseAllocations {
        fn drop(&mut self) {
            REFUSE_FROM.with(|limit| limit.set(self.0));
        }
    }
    // SAFETY: forwards to the system allocator; counts, and refuses only the
    // sizes a test asked this thread to refuse (a null return is allowed).
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if REFUSE_FROM
                .try_with(Cell::get)
                .is_ok_and(|from| layout.size() >= from)
            {
                return core::ptr::null_mut();
            }
            let _ = ALLOCS.try_with(|n| n.set(n.get() + 1));
            // SAFETY: the caller's contract.
            unsafe { System.alloc(layout) }
        }
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            if REFUSE_FROM
                .try_with(Cell::get)
                .is_ok_and(|from| layout.size() >= from)
            {
                return core::ptr::null_mut();
            }
            let _ = ALLOCS.try_with(|n| n.set(n.get() + 1));
            // SAFETY: the caller's contract. Keeps the directory mapping's
            // large reservation lazily committed.
            unsafe { System.alloc_zeroed(layout) }
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: the caller's contract.
            unsafe { System.dealloc(ptr, layout) }
        }
    }
    #[global_allocator]
    static COUNTING: Counting = Counting;
    fn allocations() -> usize {
        ALLOCS.with(|n| n.get())
    }

    struct HostWait;
    impl<C: carrick_el1_abi::EntryContext> LockWait<C> for HostWait {
        fn wait(&self, _attempt: u32) -> bool {
            core::hint::spin_loop();
            true
        }
    }

    const MM: u64 = 7;
    const OTHER_MM: u64 = 9;
    const SLOT: SlotId = SlotId::new(3);
    const IDLE_TTBR: u64 = 0x4000_0000;
    const TTBR_MM: u64 = (7 << 48) | 0x7000_0000;
    const TTBR_OTHER: u64 = (9 << 48) | 0x9000_0000;
    const PAGE: u64 = 4096;
    const A_SVC: u64 = 0xA000;
    const B_SVC: u64 = 0xB000;

    // ---- user memory: pages per (address space, page) ----
    type Pages = HashMap<(u64, u64), Box<[u8; 4096]>>;
    #[derive(Default)]
    struct Memory {
        pages: RefCell<Pages>,
    }
    impl Memory {
        fn map(&self, mm: u64, va: u64, len: u64) {
            let mut pages = self.pages.borrow_mut();
            let mut page = va & !(PAGE - 1);
            while page < va + len {
                pages
                    .entry((mm, page))
                    .or_insert_with(|| Box::new([0; 4096]));
                page += PAGE;
            }
        }
        fn write(&self, mm: u64, va: u64, bytes: &[u8]) {
            self.map(mm, va, bytes.len() as u64);
            let mut pages = self.pages.borrow_mut();
            for (i, b) in bytes.iter().enumerate() {
                let at = va + i as u64;
                pages.get_mut(&(mm, at & !(PAGE - 1))).unwrap()[(at % PAGE) as usize] = *b;
            }
        }
        fn read(&self, mm: u64, va: u64, len: usize) -> Vec<u8> {
            let pages = self.pages.borrow();
            (0..len as u64)
                .map(|i| {
                    let at = va + i;
                    pages[&(mm, at & !(PAGE - 1))][(at % PAGE) as usize]
                })
                .collect()
        }
    }
    /// The venue's user copy for the task running on the slot: refuses any
    /// range touching an unmapped page (EL1 forwards those to the host).
    struct User<'a> {
        task: &'a CurrentTask,
        mem: &'a Memory,
    }
    impl User<'_> {
        fn present(&self, va: u64, len: usize) -> bool {
            let mm = self.task.mm.key.load(Ordering::Relaxed);
            let pages = self.mem.pages.borrow();
            let mut page = va & !(PAGE - 1);
            while page < va + len as u64 {
                if !pages.contains_key(&(mm, page)) {
                    return false;
                }
                page += PAGE;
            }
            true
        }
    }
    impl UserCopy for User<'_> {
        fn copy_out(&mut self, dst_va: u64, src: &[u8]) -> bool {
            if !self.present(dst_va, src.len()) {
                return false;
            }
            self.mem
                .write(self.task.mm.key.load(Ordering::Relaxed), dst_va, src);
            true
        }
        fn copy_in(&mut self, dst: &mut [u8], src_va: u64) -> bool {
            if !self.present(src_va, dst.len()) {
                return false;
            }
            let mm = self.task.mm.key.load(Ordering::Relaxed);
            let pages = self.mem.pages.borrow();
            for (i, b) in dst.iter_mut().enumerate() {
                let at = src_va + i as u64;
                *b = pages[&(mm, at & !(PAGE - 1))][(at % PAGE) as usize];
            }
            true
        }
    }

    /// The file table a test thread runs with: A's is 5, every other
    /// thread's is its tid (one process each).
    fn file_table_of(tid: u64, a_tid: u64) -> u64 {
        if tid == a_tid { 5 } else { tid }
    }

    // ---- the world: region (host-initialized), zone, one slot, task A ----
    enum TestZone {
        Standalone(carrick_zeroed_pages::ZeroedBox<ZoneTables>),
        Carrier(Box<crate::mm_portal::test_support::Region>),
    }
    impl core::ops::Deref for TestZone {
        type Target = ZoneTables;
        fn deref(&self) -> &ZoneTables {
            match self {
                Self::Standalone(zone) => zone,
                Self::Carrier(region) => region.zone(),
            }
        }
    }

    struct World {
        region: &'static IpcRegion<'static>,
        /// Next free byte of the pool's ring area and descriptor area.
        zone: TestZone,
        task: CurrentTask,
        cpu: FakeCpu,
        counters: &'static Counters,
        mem: Memory,
        map: &'static IpcTableMap,
        tables: MapTables<'static>,
        a_tid: u64,
        /// The IPC directory, pool and table map behind the `'static` views
        /// above, which must not outlive the world. Unmapped last (#2822).
        _backing: (
            carrick_zeroed_pages::ZeroedPages,
            carrick_zeroed_pages::ZeroedPages,
            carrick_zeroed_pages::ZeroedBox<IpcTableMap>,
        ),
    }

    fn identity(tid: u64, mm: u64) -> ThreadIdentity {
        ThreadIdentity {
            tid,
            serial: tid + 1000,
            mm,
            file_table: tid,
            generation: 1,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 0,
            lifecycle_page: 0,
            control_slot: 0,
        }
    }

    fn world() -> World {
        // SAFETY: all-zero is a valid empty zone table.
        let zone = unsafe { carrick_zeroed_pages::ZeroedBox::new_zeroed() };
        world_with_zone(TestZone::Standalone(zone))
    }

    fn world_with_zone(zone: TestZone) -> World {
        // Committed only where touched, as the carrier's reservation is.
        let dir = carrick_zeroed_pages::ZeroedPages::new(carrick_el1_abi::ipc::IPC_DIRECTORY_BYTES);
        let pool = carrick_zeroed_pages::ZeroedPages::new(32 << 20);
        // SAFETY: the world owns `dir` and `pool` and drops them after its views.
        let region = unsafe {
            IpcRegion::initialize(
                dir.as_ptr().cast::<IpcDirectory>(),
                carrick_el1_abi::ipc::IPC_DIRECTORY_BYTES,
                pool.as_ptr(),
                pool.len(),
                42,
                carrick_el1_abi::ipc::IpcLimits::ZONE,
            )
        }
        .unwrap()
        // The EL1 venue's own sink, as this kernel crate builds it.
        .with_ceiling(&carrick_el1_abi::GUEST_DESCRIPTOR_CEILING);
        zone.bind_ipc_operation_slots(region.operation_slot_generation(), &HostWait, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        zone.spaces.set_idle_ttbr(IDLE_TTBR);
        for (mm, ttbr) in [(MM, TTBR_MM), (OTHER_MM, TTBR_OTHER)] {
            let index = zone.spaces.publish_closed(mm, ttbr, ttbr).unwrap();
            zone.spaces.open(index);
        }
        zone.drive(
            SLOT,
            u64::from(SLOT.raw()) + 1,
            &carrick_sched_core::OwedPasses::new(),
        );
        zone.publish_slot(SLOT, MM, None, 0, &carrick_sched_core::OwedPasses::new());
        let here = carrick_sched_core::ExecutionSlot::zone(SLOT);
        zone.occupancy.vacate_any(here);
        assert!(zone.occupancy.replace(here, 0, MM));
        zone.enter_guest(SLOT);
        let task = CurrentTask::new();
        task.set(
            El1TaskId::from_linux_tid(101),
            carrick_el1_abi::SnapshotGeneration::from_raw(1),
            5,
        );
        task.mm.key.store(MM, Ordering::Relaxed);
        task.mm.thread_generation.store(1101, Ordering::Relaxed);
        let a_tid = task.execution.task.load(Ordering::Relaxed);
        // SAFETY: all-zero is the empty table map.
        let map_backing = unsafe { carrick_zeroed_pages::ZeroedBox::<IpcTableMap>::new_zeroed() };
        // SAFETY: the world drops `map_backing` after every view of it.
        let map: &'static IpcTableMap = unsafe { &*core::ptr::from_ref(&*map_backing) };
        // The fake CPU records switches and SGIs in vectors: reserve them so
        // allocation accounting sees only the code under test.
        let mut cpu = FakeCpu::default();
        cpu.translations.reserve(4096);
        cpu.sgis.reserve(4096);
        cpu.asid_invalidations.reserve(4096);
        World {
            region: Box::leak(Box::new(region)),
            zone,
            task,
            cpu,
            counters: Box::leak(Box::new(Counters::default())),
            mem: Memory::default(),
            map,
            tables: MapTables(map),
            a_tid,
            _backing: (dir, pool, map_backing),
        }
    }

    impl World {
        /// A descriptor extent of `capacity` slots, in the descriptor area.
        fn descriptor_extent(&self, capacity: usize) -> Extent {
            self.region
                .provision_descriptors(capacity, &HostWait)
                .unwrap()
        }

        fn host(&self) -> carrick_el1_abi::ipc::IpcFdAuthority<'static, HostWait> {
            self.region.fd(HostWait)
        }
        /// The host venue's table for thread `tid` (a new process).
        fn table(&self, tid: u64) -> TableId {
            self.table_with_capacity(tid, 64)
        }
        /// Like [`Self::table`], with an explicit initial backing capacity
        /// (a fresh production root starts at 4/8 slots, not 64).
        fn table_with_capacity(&self, tid: u64, capacity: usize) -> TableId {
            let extent = self.descriptor_extent(capacity);
            let t = self.host().create_table(1024, &mut { extent }).unwrap();
            self.map
                .publish(file_table_of(tid, self.a_tid), t.to_raw())
                .unwrap();
            t
        }
        fn fork_table(&self, parent: TableId, tid: u64) -> TableId {
            let mut extent = self.descriptor_extent(64);
            let t = self.host().fork(parent, &mut extent).unwrap();
            self.map
                .publish(file_table_of(tid, self.a_tid), t.to_raw())
                .unwrap();
            t
        }
        /// A new pipe object before any write: no ring yet.
        fn unbacked_pipe_object(&self) -> IpcObjectHandle {
            self.region.create_pipe(65536, &HostWait).unwrap()
        }
        /// pipe(2) as the host venue performs it, after its first write.
        fn pipe(&self, t: TableId, flags: StatusFlags) -> (i32, i32, IpcObjectHandle) {
            let object = self.unbacked_pipe_object();
            // The ring the host's first write would provide.
            let mut storage = self
                .region
                .provision_pipe_storage(65536, 16, &HostWait)
                .unwrap();
            let mut guard = self.region.lock(object, &HostWait).unwrap();
            assert_eq!(guard.provide_pipe_storage(&mut storage), Ok(true));
            drop(guard);
            let open = |end, access| {
                self.host()
                    .open(
                        t,
                        Fd(0),
                        Description::new(IpcBacking::Pipe { object, end }.encode(), access, flags),
                        false,
                    )
                    .unwrap()
                    .0
            };
            (
                open(End::Reader, AccessMode::ReadOnly),
                open(End::Writer, AccessMode::WriteOnly),
                object,
            )
        }
        fn eventfd(&self, t: TableId, initial: u32, mode: EventMode, flags: StatusFlags) -> i32 {
            let object = self
                .region
                .create_eventfd(initial, mode, &HostWait)
                .unwrap();
            self.host()
                .open(
                    t,
                    Fd(0),
                    Description::new(
                        IpcBacking::EventFd { object }.encode(),
                        AccessMode::ReadWrite,
                        flags,
                    ),
                    false,
                )
                .unwrap()
                .0
        }
        /// close(2) as the host venue performs it, including notifying the
        /// peer lane of a released endpoint through the scheduler.
        fn host_close(&mut self, t: TableId, fd: i32) {
            if let Some(d) = self.host().close(t, Fd(fd)).unwrap()
                && let Ok(IpcReleased::Object { wake, freed: false }) =
                    self.region.release_backing(d.backing, &HostWait)
            {
                let zone: &ZoneTables = &self.zone;
                let sched = Sched {
                    handoff: None,
                    zone,
                    slot: SLOT,
                    task: &self.task,
                    cpu: &mut self.cpu,
                    user: &HardwareUserWord,
                    counters: self.counters,
                };
                for lane in [WaitFor::Readable, WaitFor::Writable] {
                    if let Some(key) = wait_key(wake.object, lane)
                        && let Ok((_, e)) = sched.notify_object(key)
                    {
                        assert!(e.sgi.iter().all(|w| *w == 0));
                    }
                }
            }
        }
        fn venue(&self) -> IpcVenue<'_> {
            IpcVenue {
                region: *self.region,
                tables: &self.tables,
            }
        }
        /// One trap into the adapter on the slot.
        fn call(&mut self, frame: &mut TrapFrame) -> IpcServed {
            self.call_with_owner(frame, false)
        }
        fn call_with_owner(&mut self, frame: &mut TrapFrame, native: bool) -> IpcServed {
            self.trap(frame, native, None)
        }
        /// One trap with `mask` standing in for the native signal owner.
        fn call_with_mask_owner(&mut self, frame: &mut TrapFrame, mask: &MaskState) -> IpcServed {
            self.trap(frame, true, Some(mask))
        }
        fn trap(
            &mut self,
            frame: &mut TrapFrame,
            native: bool,
            mask: Option<&MaskState>,
        ) -> IpcServed {
            let zone: &ZoneTables = &self.zone;
            let mut sched = Sched {
                handoff: None,
                zone,
                slot: SLOT,
                task: &self.task,
                cpu: &mut self.cpu,
                user: &HardwareUserWord,
                counters: self.counters,
            };
            let venue = IpcVenue {
                region: *self.region,
                tables: &self.tables,
            };
            let user = User {
                task: &self.task,
                mem: &self.mem,
            };
            match mask {
                None => {
                    let mut user = user;
                    serve_ipc_with_signals(
                        &mut sched,
                        frame,
                        &venue,
                        &mut user,
                        native,
                        &mut || false,
                    )
                    .0
                }
                Some(state) => {
                    let mut user = MaskOwner { inner: user, state };
                    serve_ipc_with_signals(
                        &mut sched,
                        frame,
                        &venue,
                        &mut user,
                        native,
                        &mut || false,
                    )
                    .0
                }
            }
        }
        /// Queue thread `tid` of `mm`, runnable on the slot, about to issue
        /// the syscall in `frame` (its SVC at `svc`).
        fn queue(&self, tid: u64, mm: u64, frame: &TrapFrame, svc: u64) {
            let uaddr = 0x5000 + tid;
            let guard = self
                .zone
                .lock(ZoneTables::bucket_of_with_context(mm, uaddr), &HostWait)
                .unwrap();
            let record = self.zone.alloc_record(identity(tid, mm)).unwrap();
            let mut ctx = ThreadCtx::ZERO;
            ctx.x = frame.x;
            ctx.pc = svc;
            // About to issue its SVC: the PC is its resume point (#2900).
            let saved = carrick_el1_abi::Aarch64ParkedContext::trapped(
                ctx,
                carrick_guest_arch::SavedSyscallPc::AtSyscall,
            );
            // SAFETY: freshly allocated and unpublished.
            unsafe {
                *self.zone.record(record).ctx_mut() =
                    carrick_el1_abi::Aarch64ParkedContext::admitted(
                        carrick_sched_core::Aarch64EntryContext::saved(&saved),
                        0,
                        mm,
                        1,
                    )
            };
            let seq = self.zone.next_seq(record);
            self.zone
                .enqueue(&guard, record, seq, mm, uaddr, u32::MAX, 0)
                .unwrap();
            self.zone.publish_park(record, seq);
            let mut placed = 0;
            let woken = self.zone.wake_host(
                guard,
                mm,
                uaddr,
                u32::MAX,
                1,
                true,
                &mut |_| panic!("the slot runs it"),
                &mut |_| placed += 1,
                &carrick_sched_core::OwedPasses::new(),
            );
            assert_eq!((woken, placed), (1, 1));
        }
    }

    /// The operation a handback frame names (its token is in `x0`).
    fn handed_back(w: &World, frame: &TrapFrame) -> IpcOperation {
        let raw = carrick_el1_abi::ipc::RawIpcOpToken::unpack(frame.x[0]);
        w.region.operation(&IpcOpToken::from_raw(raw)).unwrap()
    }

    fn syscall(nr: usize, fd: i32, buf: u64, len: u64, svc: u64) -> TrapFrame {
        let mut frame = TrapFrame {
            elr: svc + 4,
            spsr: 0,
            slot: u64::from(SLOT.raw()),
            ..TrapFrame::default()
        };
        carrick_test_support::assert_guest_args(&[buf]);
        frame.x[0] = fd as u64;
        frame.x[1] = buf;
        frame.x[2] = len;
        frame.x[8] = nr as u64;
        frame
    }
    /// A switched-in thread re-executes its SVC: the SVC hook's trap names
    /// the next PC and says it is after its SVC (#2900).
    fn reenter(frame: &mut TrapFrame, svc: u64) {
        assert_eq!(frame.elr, svc, "resumes at its SVC");
        frame.elr = svc + 4;
        frame.syscall_position = carrick_guest_arch::SavedSyscallPcWord::new(
            carrick_guest_arch::SavedSyscallPc::AfterSyscall,
        );
    }
    const NONBLOCK: StatusFlags = StatusFlags {
        append: false,
        nonblock: true,
        asynchronous: false,
        direct: false,
        noatime: false,
        dsync: false,
        sync: false,
        immutable: 0,
    };
    const BLOCK: StatusFlags = StatusFlags {
        nonblock: false,
        ..NONBLOCK
    };
    const RETURNED: IpcServed = IpcServed::Returned { switched: false };
    const SWITCHED: IpcServed = IpcServed::Returned { switched: true };

    fn host_calls(w: &World) -> u64 {
        w.counters
            .forwarded
            .iter()
            .map(|c| c.load(Ordering::Relaxed))
            .sum::<u64>()
            + w.zone
                .counters
                .host_service_placements
                .load(Ordering::Relaxed)
            + w.zone.counters.el1_service_exits.load(Ordering::Relaxed)
    }

    // ---- epoll_pwait on a zone epoll (kernel.el1.epoll-zone) ----

    const EPOLL_IN: u32 = carrick_el1_abi::ipc::epoll::events::IN;

    /// epoll_create1 + EPOLL_CTL_ADD of eventfd `member` (EPOLLIN, `data`),
    /// as the host venue performs them: the epoll's fd and object.
    fn zone_epoll(w: &World, t: TableId, member: i32, data: u64) -> (i32, IpcObjectHandle) {
        let object = w.region.create_epoll(&HostWait).unwrap();
        let fd = w
            .host()
            .open(
                t,
                Fd(0),
                Description::new(
                    IpcBacking::Epoll { object }.encode(),
                    AccessMode::ReadWrite,
                    StatusFlags::default(),
                ),
                false,
            )
            .unwrap()
            .0;
        let desc = w.host().get(t, Fd(member)).unwrap();
        let Some(IpcBacking::EventFd { object: eventfd }) = IpcBacking::decode(desc.backing) else {
            panic!("eventfd");
        };
        w.region
            .epoll_add(
                object,
                eventfd,
                carrick_el1_abi::ipc::epoll::EpollMember::EventFd,
                member,
                0x51,
                EPOLL_IN,
                carrick_abi::EpollUserData::from_guest(data),
                &HostWait,
            )
            .unwrap();
        (fd, object)
    }

    fn epoll_pwait(ep: i32, buf: u64, maxevents: u64, timeout: i32, svc: u64) -> TrapFrame {
        let mut frame = syscall(SYS_EPOLL_PWAIT, ep, buf, maxevents, svc);
        frame.x[3] = timeout as u32 as u64;
        frame
    }

    fn leaves(w: &World, why: IpcLeave) -> u64 {
        w.counters.ipc_leaves[why as usize].load(Ordering::Relaxed)
    }

    /// Exhaust the real arena, retain admission through the shared ticket,
    /// and wake through the production retirement adapter before retrying.
    #[test]
    fn ipc_operation_slot_busy_once_then_success() {
        use carrick_sched_core::object_wait::{OperationToken, OwnedObjectWakeEffects};
        let mut w = world();
        let mut held = Vec::new();
        for _ in 0..carrick_el1_abi::ipc::IPC_OPERATIONS {
            held.push(w.region.begin_operation(IpcOperation::EMPTY).unwrap());
        }
        let delivered = Cell::new(0);
        let completion =
            |owned: OwnedObjectWakeEffects<'_, carrick_el1_abi::Aarch64ParkedContext>| {
                let _ = owned.deliver_handbacks(&mut |_| panic!("slot is available"));
                delivered.set(delivered.get() + 1);
            };
        let operation = IpcOperation {
            orig_x0: 123,
            ..IpcOperation::EMPTY
        };
        let (operation, ticket) =
            match admit_operation_wait(w.region, &w.zone, operation, &completion) {
                OperationAdmission {
                    operation,
                    result: Err(carrick_sched_core::refusal::Refusal::Contended(ticket)),
                } => (operation, ticket),
                _ => panic!("full arena must retain a contention subscription"),
            };
        let record = w.zone.alloc_record(identity(909, MM)).unwrap();
        let retained = OperationToken::new(9001, 1).unwrap();
        // SAFETY: this adapter publishes the exact owned continuation on the
        // real scheduler queue; no guard survives enrollment.
        unsafe {
            ticket.park_and_rerun(retained, |retained, enrollment| {
                let queue = w
                    .zone
                    .object_wait_with_completion(
                        enrollment.key(),
                        &carrick_sched_core::BoundedSpin(0),
                        &completion,
                    )
                    .unwrap();
                queue.park(enrollment.observed(), record, retained).unwrap();
            })
        };
        assert_eq!(delivered.get(), 0);
        let mut sched = Sched {
            handoff: None,
            zone: &w.zone,
            slot: SLOT,
            task: &w.task,
            cpu: &mut w.cpu,
            user: &HardwareUserWord,
            counters: w.counters,
        };
        finish(&mut sched, held.pop().unwrap(), w.region);
        assert!(
            matches!(
                w.zone.record(record).claim(),
                carrick_sched_core::Claim::Queued { .. }
            ),
            "actual operation retirement must wake the enrolled waiter"
        );
        let resumed = match admit_operation_wait(w.region, &w.zone, operation, &completion) {
            OperationAdmission {
                result: Ok(token), ..
            } => token,
            _ => panic!("returned slot must admit the same operation"),
        };
        assert_eq!(w.region.operation(&resumed).unwrap().orig_x0, 123);
        finish(&mut sched, resumed, w.region);
        for token in held {
            finish(&mut sched, token, w.region);
        }
    }

    // Exhaust the remaining arena and enroll a real retained-admission owner.
    // Returning these tokens keeps all slots unavailable until the tested site
    // alone publishes its release.
    fn slot_release_waiter(w: &World) -> (Vec<IpcOpToken>, carrick_el1_abi::RecordId) {
        use carrick_sched_core::object_wait::OperationToken;
        let mut held = Vec::new();
        while let Ok(token) = w.region.begin_operation(IpcOperation::EMPTY) {
            held.push(token);
        }
        let completion = |owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            '_,
            carrick_el1_abi::Aarch64ParkedContext,
        >| {
            let _ = owned.into_parts();
        };
        let OperationAdmission {
            result: Err(carrick_sched_core::refusal::Refusal::Contended(ticket)),
            ..
        } = admit_operation_wait(w.region, &w.zone, IpcOperation::EMPTY, &completion)
        else {
            panic!("arena must be exhausted");
        };
        let record = w.zone.alloc_record(identity(909, MM)).unwrap();
        // SAFETY: enrollment publishes this exact owned continuation on the
        // real queue, with no retained queue or endpoint guard.
        unsafe {
            ticket.park_and_rerun(
                OperationToken::new(9001, 1).unwrap(),
                |operation, enrollment| {
                    w.zone
                        .object_wait_with_completion(enrollment.key(), &HostWait, &completion)
                        .unwrap()
                        .park(enrollment.observed(), record, operation)
                        .unwrap();
                },
            );
        }
        (held, record)
    }

    #[test]
    fn ipc_operation_slot_native_finish_and_retire_publish() {
        for retiring in [false, true] {
            let w = world();
            let table = w.table(w.a_tid);
            let fd = w.eventfd(table, 1, EventMode::Counter, BLOCK);
            let frame = syscall(SYS_READ, fd, 0x10000, 8, A_SVC);
            let venue = w.venue();
            let mut cpu = FakeCpu::default();
            let mut sched = Sched {
                handoff: None,
                zone: &w.zone,
                slot: SLOT,
                task: &w.task,
                cpu: &mut cpu,
                user: &HardwareUserWord,
                counters: w.counters,
            };
            let mut user = User {
                task: &w.task,
                mem: &w.mem,
            };
            let Admission::Admitted(token, _) = admit(&mut sched, &frame, &venue, &mut user) else {
                panic!("real endpoint operation");
            };
            let (_held, waiter) = slot_release_waiter(&w);
            if retiring {
                let binding = carrick_el1_abi::ExecutionBinding {
                    task: carrick_el1_abi::EntryTaskKey::from_raw(task_key(&w.task).0),
                    generation: carrick_el1_abi::SnapshotGeneration::from_raw(1),
                    mm: carrick_el1_abi::EntryMmKey::from_raw(MM),
                    thread_generation: carrick_el1_abi::EntryThreadGeneration::from_raw(1101),
                };
                retire_native_operation(
                    w.region,
                    &w.zone,
                    SLOT,
                    &w.task,
                    binding,
                    to_sched_token(token).unwrap(),
                )
                .unwrap();
            } else {
                finish_native(&mut sched, token, w.region);
            }
            assert!(
                matches!(
                    w.zone.record(waiter).claim(),
                    carrick_sched_core::Claim::Queued { .. }
                ),
                "site must publish: retiring={retiring}"
            );
            assert!(w.region.begin_operation(IpcOperation::EMPTY).is_ok());
        }
    }

    struct ReleaseDuringSave<'a> {
        cpu: FakeCpu,
        release: Option<Box<dyn FnOnce() + 'a>>,
    }
    impl ThreadCpu for ReleaseDuringSave<'_> {
        fn save(&mut self, frame: &TrapFrame, ctx: &mut carrick_el1_abi::Aarch64ParkedContext) {
            self.cpu.save(frame, ctx);
            if let Some(release) = self.release.take() {
                release();
            }
        }
        fn publish_user_sp(&mut self, sp: carrick_guest_arch::UserVa) {
            self.cpu.publish_user_sp(sp);
        }
        fn load(&mut self, f: &mut TrapFrame, c: &carrick_el1_abi::Aarch64ParkedContext) {
            self.cpu.load(f, c);
        }
        fn set_translation(&mut self, a: u64, b: u64) {
            self.cpu.set_translation(a, b);
        }
        fn live_ttbr0(&self) -> Option<u64> {
            self.cpu.live_ttbr0()
        }
        fn invalidate_asid(&mut self, a: u64) {
            self.cpu.invalidate_asid(a);
        }
        fn now(&self) -> u64 {
            self.cpu.now()
        }
        fn freq(&self) -> u64 {
            self.cpu.freq()
        }
        fn set_timer(&mut self, t: Option<u64>) {
            self.cpu.set_timer(t);
        }
        fn send_sgi(&mut self, s: u64) {
            self.cpu.send_sgi(s);
        }
        fn ack_irq(&mut self) -> u32 {
            self.cpu.ack_irq()
        }
        fn end_irq(&mut self, i: u32) {
            self.cpu.end_irq(i);
        }
        fn wait_for_interrupt(&mut self) {
            self.cpu.wait_for_interrupt();
        }
        fn spin(&mut self) {
            self.cpu.spin();
        }
        fn own_sgi_target(&self) -> u64 {
            self.cpu.own_sgi_target()
        }
    }

    #[test]
    fn ipc_operation_slot_epoll_retry_publishes() {
        let w = world();
        let table = w.table(w.a_tid);
        let fd = w.eventfd(table, 0, EventMode::Counter, NONBLOCK);
        let (ep, object) = zone_epoll(&w, table, fd, 9);
        let key = wait_key(object, WaitFor::Readable).unwrap();
        let complete = |owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            '_,
            carrick_el1_abi::Aarch64ParkedContext,
        >| {
            let _ = owned.into_parts();
        };
        w.zone
            .bind_object_wait_with_completion(key, &HostWait, &complete)
            .unwrap();
        let source = w
            .zone
            .admit_object_notification(key, &HostWait, &complete)
            .unwrap()
            .into_source();
        let slot_key = carrick_sched_core::object_wait::ObjectWaitKey::ipc_operation_slots(
            w.region.operation_slot_generation(),
        );
        let before = w.zone.object_queue_census(slot_key.index()).unwrap().epoch;
        let mut cpu = ReleaseDuringSave {
            cpu: FakeCpu::default(),
            release: Some(Box::new(|| {
                source
                    .reserve()
                    .publish(carrick_sched_core::Waker::El1 { slot: SLOT }, &complete);
                // The next admission parks and hands back without retiring:
                // only Retry can advance the operation-slot source epoch.
                w.task.linux.mark_pending_host_work();
            })),
        };
        let mut sched = Sched {
            handoff: None,
            zone: &w.zone,
            slot: SLOT,
            task: &w.task,
            cpu: &mut cpu,
            user: &HardwareUserWord,
            counters: w.counters,
        };
        let mut user = User {
            task: &w.task,
            mem: &w.mem,
        };
        let mut frame = epoll_pwait(ep, 0x20000, 8, -1, A_SVC);
        assert_eq!(
            epoll::serve(&mut sched, &mut frame, &w.venue(), &mut user, &mut || false),
            IpcServed::Idle
        );
        assert!(
            cpu.release.is_none(),
            "production park must reach the scheduled publication"
        );
        assert_eq!(
            w.zone.object_queue_census(slot_key.index()).unwrap().epoch,
            before + 1,
            "epoll Retry alone must publish exactly once"
        );
    }

    #[test]
    fn el1_epoll_zone_wait_reports_in_guest_and_forwards_the_rest() {
        let mut w = world();
        let t = w.table(w.a_tid);
        let e = w.eventfd(t, 0, EventMode::Counter, NONBLOCK);
        let (ep, object) = zone_epoll(&w, t, e, 0xfeed);
        let va = 0x20000;
        w.mem.map(MM, va, PAGE);
        let mut f = epoll_pwait(ep, va, 8, 0, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 0), "nothing ready");
        w.mem.write(MM, va + 0x100, &1u64.to_ne_bytes());
        let mut f = syscall(SYS_WRITE, e, va + 0x100, 8, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 8));
        // EINVAL in the guest: a mask whose size is not 8, no maxevents.
        let mut f = epoll_pwait(ep, va, 8, -1, A_SVC);
        f.x[4] = va;
        f.x[5] = 4;
        assert_eq!(
            (w.call(&mut f), f.x[0] as i64),
            (RETURNED, linux::EINVAL),
            "sigsetsize"
        );
        let mut f = epoll_pwait(ep, va, 0, -1, A_SVC);
        assert_eq!(
            (w.call(&mut f), f.x[0] as i64),
            (RETURNED, linux::EINVAL),
            "maxevents"
        );
        // Forwarded unchanged: a signal mask EL1 cannot read, host items, a
        // buffer that cannot take the report.
        let mut f = epoll_pwait(ep, va, 8, -1, A_SVC);
        f.x[4] = 0x30000;
        f.x[5] = 8;
        let regs = f.x;
        assert_eq!(w.call(&mut f), IpcServed::Forward);
        assert_eq!(f.x, regs);
        w.region.epoll_set_host_items(object, 1, &HostWait).unwrap();
        let mut f = epoll_pwait(ep, va, 8, -1, A_SVC);
        assert_eq!(w.call(&mut f), IpcServed::Forward);
        w.region.epoll_set_host_items(object, 0, &HostWait).unwrap();
        let mut f = epoll_pwait(ep, 0x9_0000, 8, -1, A_SVC);
        assert_eq!(w.call(&mut f), IpcServed::Forward);
        assert_eq!(
            [
                leaves(&w, IpcLeave::EpollSigmask),
                leaves(&w, IpcLeave::EpollHostItems),
                leaves(&w, IpcLeave::EpollCopyOut),
            ],
            [1, 1, 1]
        );
        // The level-triggered item is still reported, by the guest.
        let mut f = epoll_pwait(ep, va, 8, -1, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 1));
        let event = w.mem.read(MM, va, 16);
        assert_eq!(event[..4], EPOLL_IN.to_ne_bytes());
        assert_eq!(event[8..], 0xfeedu64.to_ne_bytes());
        // Drained: a zero timeout returns 0 in the guest (finite timeouts
        // are `el1_epoll_zone_finite_timeout_*`).
        let mut f = syscall(SYS_READ, e, va + 0x100, 8, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 8));
        let mut f = epoll_pwait(ep, va, 8, 0, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 0));
        // A bad descriptor is EBADF in the guest.
        let mut f = epoll_pwait(99, va, 8, -1, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0] as i64), (RETURNED, linux::EBADF));
        // Every pin was dropped: only the descriptor's own reference.
        assert_eq!(w.host().refcount(t, Fd(ep)), Ok(1));
    }

    /// #1671: a native caller's refused events copy-out stays in ring.
    /// Preparation is Busy once (the owned operation yields and returns
    /// Ready), then Ready; the call harvests again and reports the
    /// restored event once. Nothing leaves for the host.
    #[test]
    fn el1_epoll_native_copy_out_busy_once_then_prepared_never_forwards() {
        use crate::native_process_runtime::host_test_support::deliver_held;
        use carrick_core::mm::transaction::{CopyoutDelivery, CopyoutRequest, OwnedOperationYield};
        use carrick_el1::substrate::file::CopyoutSource;
        use carrick_sched_core::object_wait::OperationToken;
        struct Untouched<'a> {
            inner: User<'a>,
            /// The events page the owner has not yet supplied.
            page: u64,
            mapped: bool,
            request: Option<CopyoutRequest>,
            preparations: usize,
            yields: usize,
        }
        impl UserCopy for Untouched<'_> {
            fn copy_in(&mut self, dst: &mut [u8], src: u64) -> bool {
                self.inner.copy_in(dst, src)
            }
            fn copy_out(&mut self, at: u64, bytes: &[u8]) -> bool {
                if !self.mapped && at & !(PAGE - 1) == self.page {
                    self.request = Some(CopyoutRequest {
                        address: carrick_guest_arch::UserVa::new(at),
                        len: carrick_guest_arch::GuestLen::new(bytes.len() as u64),
                    });
                    return false;
                }
                self.inner.copy_out(at, bytes)
            }
            fn take_copyout_refusal(&mut self) -> Option<CopyoutRequest> {
                self.request.take()
            }
            fn deliver_copyout(
                &mut self,
                request: CopyoutRequest,
                operation: OperationToken,
                source: &mut CopyoutSource<'_>,
            ) -> CopyoutDelivery {
                self.preparations += 1;
                if self.preparations == 1 {
                    return CopyoutDelivery::Busy(operation);
                }
                self.inner.mem.map(MM, self.page, PAGE);
                self.mapped = true;
                deliver_held(request, operation, source, &mut |at, bytes| {
                    self.inner.copy_out(at, bytes)
                })
            }
            fn yield_owned_operation(&mut self, operation: OperationToken) -> OwnedOperationYield {
                self.yields += 1;
                OwnedOperationYield::Ready(operation)
            }
        }
        let mut w = world();
        let t = w.table(w.a_tid);
        let e = w.eventfd(t, 0, EventMode::Counter, NONBLOCK);
        let (ep, _) = zone_epoll(&w, t, e, 0xfeed);
        let va = 0x20000;
        w.mem.map(MM, va, PAGE);
        w.mem.write(MM, va + 0x100, &1u64.to_ne_bytes());
        let mut f = syscall(SYS_WRITE, e, va + 0x100, 8, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 8));
        let events = 0x40000;
        let mut frame = epoll_pwait(ep, events, 8, 0, A_SVC);
        let mut user = Untouched {
            inner: User {
                task: &w.task,
                mem: &w.mem,
            },
            page: events,
            mapped: false,
            request: None,
            preparations: 0,
            yields: 0,
        };
        let mut sched = Sched {
            handoff: None,
            zone: &w.zone,
            slot: SLOT,
            task: &w.task,
            cpu: &mut w.cpu,
            user: &HardwareUserWord,
            counters: w.counters,
        };
        let venue = IpcVenue {
            region: *w.region,
            tables: &w.tables,
        };
        assert_eq!(
            serve_ipc_with_signals(&mut sched, &mut frame, &venue, &mut user, true, &mut || {
                false
            })
            .0,
            RETURNED
        );
        assert_eq!((frame.x[0], user.preparations, user.yields), (1, 2, 1));
        let event = w.mem.read(MM, events, 16);
        assert_eq!(event[..4], EPOLL_IN.to_ne_bytes());
        assert_eq!(event[8..], 0xfeedu64.to_ne_bytes());
        assert_eq!(leaves(&w, IpcLeave::EpollCopyOut), 0);
        // The operation retired and dropped its pin.
        assert_eq!(w.host().refcount(t, Fd(ep)), Ok(1));
    }

    /// A native owner stand-in for a refused events copy-out: the page at
    /// `page` is refused until the owner supplies it. A delivery answers
    /// from `answers` (then supplies the page and holds it); an owned yield
    /// retains the operation on the record, as the native owner's
    /// `suspend_adapter_operation` does, and suspends. It records the
    /// temporary mask it armed and what each post-enrollment probe saw.
    struct NativeOwner<'a> {
        inner: User<'a>,
        zone: &'a ZoneTables,
        page: u64,
        mapped: bool,
        /// A sibling takes the page back whenever its owner does not hold it.
        taken_back: bool,
        request: Option<carrick_core::mm::transaction::CopyoutRequest>,
        answers: Vec<&'static str>,
        preparations: usize,
        yields: usize,
        on_yield: Option<Box<dyn FnOnce() + 'a>>,
        mask: &'a MaskState,
        probes: Vec<Option<u64>>,
        /// A signal the temporary mask does not block is pending.
        signal: bool,
        /// The thread's retained rerun answer.
        accepted: Option<carrick_core_abi::wait::AcceptedWait>,
        /// A delivery refused the editor keeps its turn at it across the park.
        keeps_turn: bool,
        /// The turn a refused delivery kept.
        turn: bool,
    }
    impl<'a> NativeOwner<'a> {
        fn new(w: &'a World, page: u64, mask: &'a MaskState) -> Self {
            Self {
                inner: User {
                    task: &w.task,
                    mem: &w.mem,
                },
                zone: &w.zone,
                page,
                mapped: false,
                taken_back: false,
                request: None,
                answers: Vec::new(),
                preparations: 0,
                yields: 0,
                on_yield: None,
                mask,
                probes: Vec::new(),
                signal: false,
                accepted: None,
                keeps_turn: false,
                turn: false,
            }
        }
    }
    impl UserCopy for NativeOwner<'_> {
        fn copy_in(&mut self, dst: &mut [u8], src: u64) -> bool {
            self.inner.copy_in(dst, src)
        }
        fn copy_out(&mut self, at: u64, bytes: &[u8]) -> bool {
            assert!(!self.turn, "a direct copy ran while the editor waits");
            if !self.mapped && at & !(PAGE - 1) == self.page {
                self.request = Some(carrick_core::mm::transaction::CopyoutRequest {
                    address: carrick_guest_arch::UserVa::new(at),
                    len: carrick_guest_arch::GuestLen::new(bytes.len() as u64),
                });
                return false;
            }
            self.inner.copy_out(at, bytes)
        }
        fn take_copyout_refusal(
            &mut self,
        ) -> Option<carrick_core::mm::transaction::CopyoutRequest> {
            self.request.take()
        }
        fn deliver_copyout(
            &mut self,
            request: carrick_core::mm::transaction::CopyoutRequest,
            operation: OperationToken,
            source: &mut carrick_el1::substrate::file::CopyoutSource<'_>,
        ) -> carrick_core::mm::transaction::CopyoutDelivery {
            use carrick_core::mm::transaction::CopyoutDelivery;
            self.preparations += 1;
            self.turn = false;
            match (!self.answers.is_empty()).then(|| self.answers.remove(0)) {
                Some("busy") => {
                    self.turn = self.keeps_turn;
                    return CopyoutDelivery::Busy(operation);
                }
                Some("fault") => return CopyoutDelivery::Fault(operation),
                _ => {}
            }
            self.inner.mem.map(MM, self.page, PAGE);
            // Held for this one call; `mapped` says whether it stays so.
            self.mapped = !self.taken_back;
            crate::native_process_runtime::host_test_support::deliver_held(
                request,
                operation,
                source,
                &mut |at, bytes| self.inner.copy_out(at, bytes),
            )
        }
        fn yield_owned_operation(
            &mut self,
            operation: OperationToken,
        ) -> carrick_core::mm::transaction::OwnedOperationYield {
            self.yields += 1;
            if let Some(hook) = self.on_yield.take() {
                hook();
            }
            let record = self.zone.slot(SLOT).current().unwrap();
            carrick_core::wait::restore_object_operation(
                self.zone,
                SLOT,
                self.zone.record(record).identity(),
                operation,
            )
            .unwrap();
            carrick_core::mm::transaction::OwnedOperationYield::Suspended
        }
        fn retains_copy_turn(&self) -> bool {
            self.turn
        }
        fn end_copy_turn(&mut self) {
            self.turn = false;
        }
        fn arm_wait_sigmask(&mut self, temporary: u64) -> bool {
            self.mask.arms.set(self.mask.arms.get() + 1);
            assert!(
                self.mask.armed.replace(Some(temporary)).is_none(),
                "armed twice"
            );
            true
        }
        fn disarm_wait_sigmask(&mut self) {
            self.mask.armed.set(None);
        }
        fn interrupt_pending_wait(&mut self) -> bool {
            self.probes.push(self.mask.armed.get());
            self.signal
        }
        fn retain_accepted_epoll_wait(
            &mut self,
            wait: carrick_core_abi::wait::AcceptedWait,
        ) -> bool {
            assert!(self.accepted.replace(wait).is_none(), "retained twice");
            true
        }
        fn take_accepted_epoll_wait(&mut self) -> Option<carrick_core_abi::wait::AcceptedWait> {
            self.accepted.take()
        }
    }

    /// #4374: a sibling's fork protects the events page again whenever its
    /// owner does not hold it, so no direct copy ever lands. The harvest
    /// runs inside the hold and each edge is reported once, in order, also
    /// when an event straddles two pages.
    #[test]
    fn el1_epoll_native_events_page_taken_back_whenever_released_still_reports() {
        use carrick_el1_abi::ipc::epoll::{EpollMember, events::ET};
        for events in [0x40000, 0x40000 + PAGE - 24] {
            let mut w = world();
            let t = w.table(w.a_tid);
            let first = w.eventfd(t, 1, EventMode::Counter, NONBLOCK);
            let (ep, epoll) = zone_epoll(&w, t, first, 0xfeed);
            let second = w.eventfd(t, 1, EventMode::Counter, NONBLOCK);
            let backing = w.host().get(t, Fd(second)).unwrap().backing;
            let Some(IpcBacking::EventFd { object }) = IpcBacking::decode(backing) else {
                panic!("eventfd");
            };
            w.region
                .epoll_add(
                    epoll,
                    object,
                    EpollMember::EventFd,
                    second,
                    0x52,
                    EPOLL_IN | ET,
                    carrick_abi::EpollUserData::from_guest(0xbeef),
                    &HostWait,
                )
                .unwrap();
            w.mem.map(MM, 0x40000 + PAGE, PAGE);
            let mask = accepting_mask();
            let mut cpu = core::mem::take(&mut w.cpu);
            let mut user = NativeOwner::new(&w, 0x40000, &mask);
            user.taken_back = true;
            let mut sched = Sched {
                handoff: None,
                zone: &w.zone,
                slot: SLOT,
                task: &w.task,
                cpu: &mut cpu,
                user: &HardwareUserWord,
                counters: w.counters,
            };
            let venue = IpcVenue {
                region: *w.region,
                tables: &w.tables,
            };
            // The level-triggered item stays ready; the edge does not.
            for (call, expected) in [&[0xfeedu64, 0xbeef][..], &[0xfeed]]
                .into_iter()
                .enumerate()
            {
                let mut frame = epoll_pwait(ep, events, 8, 0, A_SVC);
                let (served, _) = serve_ipc_with_signals(
                    &mut sched,
                    &mut frame,
                    &venue,
                    &mut user,
                    true,
                    &mut || false,
                );
                assert_eq!((served, frame.x[0]), (RETURNED, expected.len() as u64));
                for (index, data) in expected.iter().enumerate() {
                    let event = w.mem.read(MM, events + index as u64 * 16, 16);
                    assert_eq!(event[..4], EPOLL_IN.to_ne_bytes());
                    assert_eq!(event[8..], data.to_ne_bytes());
                }
                // One hold delivers a call's report.
                assert_eq!((user.preparations, user.yields), (call + 1, 0));
            }
            assert_eq!(leaves(&w, IpcLeave::EpollCopyOut), 0);
            assert_eq!(w.host().refcount(t, Fd(ep)), Ok(1), "the pin was dropped");
        }
    }

    /// #4374: a delivery the editor refused is next at it, and keeps that
    /// turn while its call is suspended. The woken call goes on in the same
    /// delivery, which spends the turn: a direct copy knows of none and would
    /// leave the MM reserved. A call that a signal or its timeout ends gives
    /// the turn up, and what it did not deliver stays at its source.
    #[test]
    fn el1_resumed_output_spends_or_ends_the_turn_it_kept() {
        use carrick_sched_core::Handback;
        const OUT: u64 = 0x40000;
        for (epoll, end) in [
            (false, None),
            (true, None),
            (false, Some(Handback::Signal)),
            (true, Some(Handback::Signal)),
            (true, Some(Handback::Timeout)),
        ] {
            let mut w = world();
            let t = w.table(w.a_tid);
            w.mem.map(MM, 0x10000, PAGE);
            w.mem.write(MM, 0x10000, &[9; 8]);
            let (read, write, _) = w.pipe(t, BLOCK);
            let mut frame = syscall(SYS_WRITE, write, 0x10000, 8, A_SVC);
            assert_eq!((w.call(&mut frame), frame.x[0]), (RETURNED, 8));
            let ready = w.eventfd(t, 1, EventMode::Counter, NONBLOCK);
            let (ep, _) = zone_epoll(&w, t, ready, 0xfeed);
            let mut frame = if epoll {
                epoll_pwait(ep, OUT, 8, -1, A_SVC)
            } else {
                syscall(SYS_READ, read, OUT, 8, A_SVC)
            };
            w.queue(w.a_tid, MM, &frame, A_SVC);
            let record = w
                .zone
                .switch_in(SLOT, &carrick_sched_core::OwedPasses::new())
                .unwrap();
            w.task.linux.file_table.store(w.a_tid, Ordering::Relaxed);
            w.map.publish(w.a_tid, t.to_raw()).unwrap();
            let mask = accepting_mask();
            let mut cpu = w.cpu.clone();
            let mut owner = NativeOwner::new(&w, OUT, &mask);
            owner.answers = vec!["busy"];
            owner.keeps_turn = true;
            assert_eq!(
                native_call(&w, &mut cpu, &mut frame, &mut owner),
                IpcServed::Idle,
                "suspended"
            );
            assert!(owner.turn);
            assert_eq!((owner.preparations, owner.yields), (1, 1));

            if let Some(end) = end {
                w.zone.record(record).end_park_for_test(end);
                owner.signal = end == Handback::Signal;
            }
            assert_eq!(
                native_call(&w, &mut cpu, &mut frame, &mut owner),
                RETURNED,
                "epoll {epoll}, {end:?}"
            );
            assert!(!owner.turn, "epoll {epoll}, {end:?}: the turn is over");
            assert!(!w.zone.record(record).has_object_operation());
            let delivered = end.is_none();
            assert_eq!(owner.preparations, 1 + usize::from(delivered));
            assert_eq!(
                frame.x[0] as i64,
                match end {
                    None if epoll => 1,
                    None => 8,
                    Some(Handback::Timeout) => 0,
                    Some(_) => carrick_syscall_abi::LINUX_EINTR.guest_retval(),
                }
            );
            if delivered {
                let (at, expected) = if epoll {
                    (OUT + 8, 0xfeedu64.to_ne_bytes())
                } else {
                    (OUT, [9; 8])
                };
                assert_eq!(w.mem.read(MM, at, 8), expected);
                continue;
            }
            // Nothing was consumed: the next call reports it once.
            owner.signal = false;
            let mut again = if epoll {
                epoll_pwait(ep, OUT, 8, 0, A_SVC)
            } else {
                syscall(SYS_READ, read, OUT, 8, A_SVC)
            };
            assert_eq!(
                (
                    native_call(&w, &mut cpu, &mut again, &mut owner),
                    again.x[0]
                ),
                (RETURNED, if epoll { 1 } else { 8 })
            );
        }
    }

    /// recv(2) MSG_PEEK whose second page is refused goes on from the bytes
    /// it already copied: the queue still holds them, so a second look from
    /// its head would repeat them. The bytes stay queued for the next read.
    #[test]
    fn el1_stream_peek_refused_midway_continues_where_it_stopped() {
        use carrick_el1_abi::ipc::StreamEnd;
        const LEN: u64 = 3 * PAGE - 100;
        let mut w = world();
        let t = w.table(w.a_tid);
        let object = w.region.create_stream(&HostWait).unwrap();
        let [first, second] = [StreamEnd::First, StreamEnd::Second].map(|end| {
            w.host()
                .open(
                    t,
                    Fd(0),
                    Description::new(
                        IpcBacking::Stream { object, end }.encode(),
                        AccessMode::ReadWrite,
                        BLOCK,
                    ),
                    false,
                )
                .unwrap()
                .0
        });
        let sent: Vec<u8> = (0..LEN).map(|i| (i % 251) as u8).collect();
        w.mem.write(MM, 0x10000, &sent);
        let mut frame = syscall(SYS_WRITE, first, 0x10000, LEN, A_SVC);
        assert_eq!((w.call(&mut frame), frame.x[0]), (RETURNED, LEN));
        w.mem.map(MM, 0x20000, 3 * PAGE);
        let mask = accepting_mask();
        let mut cpu = core::mem::take(&mut w.cpu);
        for flags in [carrick_abi::LINUX_MSG_PEEK as u64, 0] {
            w.mem.write(MM, 0x20000, &vec![0xee; LEN as usize]);
            let mut user = NativeOwner::new(&w, 0x20000 + PAGE, &mask);
            user.taken_back = true;
            let mut sched = Sched {
                handoff: None,
                zone: &w.zone,
                slot: SLOT,
                task: &w.task,
                cpu: &mut cpu,
                user: &HardwareUserWord,
                counters: w.counters,
            };
            let venue = IpcVenue {
                region: *w.region,
                tables: &w.tables,
            };
            let mut frame = syscall(linux::SYS_RECVFROM, second, 0x20000, LEN, A_SVC);
            (frame.x[3], frame.x[4], frame.x[5]) = (flags, 0, 0);
            let (served, _) = serve_ipc_with_signals(
                &mut sched,
                &mut frame,
                &venue,
                &mut user,
                true,
                &mut || false,
            );
            assert_eq!((served, frame.x[0]), (RETURNED, LEN), "flags {flags:#x}");
            let got = w.mem.read(MM, 0x20000, LEN as usize);
            assert_eq!(
                got.iter().zip(&sent).position(|(got, sent)| got != sent),
                None,
                "flags {flags:#x}"
            );
            assert_eq!(user.preparations, 1, "one page was refused");
        }
    }

    /// #1671 review P0-1: a refused events copy-out that meets a full
    /// operation arena is contention, "not now": the call parks on the
    /// arena's slot release with its pin dropped (Busy once), a retirement
    /// wakes it, and the replayed call prepares the buffer and reports the
    /// event once. Nothing leaves for the host.
    #[test]
    fn el1_epoll_native_copy_out_full_operation_arena_waits_for_a_slot_never_forwards() {
        let mut w = world();
        let a = w.table(w.a_tid);
        let e = w.eventfd(a, 1, EventMode::Counter, NONBLOCK);
        let (ep, _) = zone_epoll(&w, a, e, 0xfeed);
        let (r2, _w2, _) = w.pipe(a, BLOCK);
        w.fork_table(a, 202);
        let va = 0x20000;
        w.mem.map(MM, va, PAGE);
        w.mem.map(OTHER_MM, va, PAGE);
        // B runs once A waits: it blocks on an empty pipe, handing back A.
        let b_read = syscall(SYS_READ, r2, va, 16, B_SVC);
        w.queue(202, OTHER_MM, &b_read, B_SVC);
        let pins = w.host().refcount(a, Fd(ep)).unwrap();
        let mut held = Vec::new();
        while let Ok(token) = w.region.begin_operation(IpcOperation::EMPTY) {
            held.push(token);
        }
        assert_eq!(held.len(), carrick_el1_abi::ipc::IPC_OPERATIONS);
        let slots = carrick_sched_core::object_wait::ObjectWaitKey::ipc_operation_slots(
            w.region.operation_slot_generation(),
        )
        .index();
        let events = 0x40000;
        let mut frame = epoll_pwait(ep, events, 8, 0, A_SVC);
        let a_regs = frame.x;
        let mask = MaskState {
            armed: Default::default(),
            arms: Default::default(),
            accept: Cell::new(true),
        };
        let parks = w.zone.counters.el1_parks.load(Ordering::Relaxed);
        let mut cpu = core::mem::take(&mut w.cpu);
        let mut owner = NativeOwner::new(&w, events, &mask);
        let venue = IpcVenue {
            region: *w.region,
            tables: &w.tables,
        };
        let native = |frame: &mut TrapFrame, owner: &mut NativeOwner<'_>, cpu: &mut FakeCpu| {
            let mut sched = Sched {
                handoff: None,
                zone: &w.zone,
                slot: SLOT,
                task: &w.task,
                cpu,
                user: &HardwareUserWord,
                counters: w.counters,
            };
            serve_ipc_with_signals(&mut sched, frame, &venue, owner, true, &mut || false).0
        };
        // Busy once: the arena has no slot for the preparation's record.
        assert_eq!(
            native(&mut frame, &mut owner, &mut cpu),
            SWITCHED,
            "a full arena retains the call on its slot release"
        );
        assert_eq!(frame.elr, B_SVC, "A waits, B runs");
        assert_eq!(
            w.zone.object_queue_census(slots).unwrap().waiters,
            1,
            "A is enrolled on the operation-slot release"
        );
        assert_eq!(w.host().refcount(a, Fd(ep)), Ok(pins), "its pin dropped");
        assert_eq!(owner.preparations, 0);
        // A retirement returns a slot and wakes A.
        let mut sched = Sched {
            handoff: None,
            zone: &w.zone,
            slot: SLOT,
            task: &w.task,
            cpu: &mut cpu,
            user: &HardwareUserWord,
            counters: w.counters,
        };
        finish(&mut sched, held.pop().unwrap(), w.region);
        assert_eq!(w.zone.object_queue_census(slots).unwrap().waiters, 0);
        // A second slot for B's own wait, so the replay finds one free.
        finish(&mut sched, held.pop().unwrap(), w.region);
        // B blocks on the empty pipe: the vCPU goes back to A.
        let mut g = b_read;
        let mut user = User {
            task: &w.task,
            mem: &w.mem,
        };
        let mut sched = Sched {
            handoff: None,
            zone: &w.zone,
            slot: SLOT,
            task: &w.task,
            cpu: &mut cpu,
            user: &HardwareUserWord,
            counters: w.counters,
        };
        assert_eq!(serve_ipc(&mut sched, &mut g, &venue, &mut user), SWITCHED);
        assert_eq!(g.x, a_regs, "A replays its original call");
        reenter(&mut g, A_SVC);
        assert_eq!(native(&mut g, &mut owner, &mut cpu), RETURNED);
        assert_eq!((g.x[0], owner.preparations), (1, 1), "one report");
        let event = w.mem.read(MM, events, 32);
        assert_eq!(event[..4], EPOLL_IN.to_ne_bytes());
        assert_eq!(event[8..16], 0xfeedu64.to_ne_bytes());
        assert_eq!(event[16..], [0; 16], "no duplicate");
        assert_eq!(host_calls(&w), 0, "never forwarded");
        assert_eq!(
            [
                leaves(&w, IpcLeave::NoOperationRecord),
                leaves(&w, IpcLeave::EpollCopyOut),
            ],
            [0, 0]
        );
        assert_eq!(
            w.zone.counters.el1_parks.load(Ordering::Relaxed),
            parks + 2,
            "A's one slot wait and B's read"
        );
        assert_eq!(
            w.host().refcount(a, Fd(ep)),
            Ok(pins),
            "the final pin dropped"
        );
        assert_eq!(mask.arms.get(), 0, "no mask, none armed");
        let mut sched = Sched {
            handoff: None,
            zone: &w.zone,
            slot: SLOT,
            task: &w.task,
            cpu: &mut cpu,
            user: &HardwareUserWord,
            counters: w.counters,
        };
        for token in held {
            finish(&mut sched, token, w.region);
        }
    }

    /// #1051: a set naming a carrier member stages its `ReadinessSetCtl`
    /// record and keeps its operation for the rerun. When that record never
    /// reaches the carrier (a refusal before publication drops it), the
    /// operation is still owed: the rerun through the production entry
    /// retires the set whole and stages the record again, never harvesting
    /// or parking without the host member. Once the carrier registered the
    /// members, the rerun takes the operation and waits on the set.
    #[test]
    fn pselect6_owed_host_record_rebuilds_its_set_on_the_rerun() {
        use carrick_core_abi::host_file::{HostFileOp, HostFileRequestView};
        let mut w = world();
        let a = w.table(w.a_tid);
        let (r1, _w1, _) = w.pipe(a, BLOCK);
        let token = carrick_el1_abi::ipc::HostResourceToken::new(77).unwrap();
        let host = w
            .host()
            .open(
                a,
                Fd(0),
                Description::new(
                    IpcBacking::Host(token).encode(),
                    AccessMode::ReadWrite,
                    BLOCK,
                ),
                false,
            )
            .unwrap()
            .0;
        let va = 0x20000;
        w.mem.map(MM, va, PAGE);
        let bits = (1u64 << r1) | (1u64 << host);
        w.mem.write(MM, va, &bits.to_ne_bytes());
        let mut frame = TrapFrame {
            esr: 0x15 << 26,
            elr: A_SVC + 4,
            slot: u64::from(SLOT.raw()),
            ..Default::default()
        };
        frame.x[0] = (r1.max(host) as u64) + 1;
        frame.x[1] = va;
        frame.x[8] = 72; // pselect6, no timeout, no mask
        let mask = MaskState {
            armed: Default::default(),
            arms: Default::default(),
            accept: Cell::new(true),
        };
        let mut cpu = core::mem::take(&mut w.cpu);
        let mut owner = NativeOwner::new(&w, 0x90000, &mask);
        let venue = IpcVenue {
            region: *w.region,
            tables: &w.tables,
        };
        let pins = w.host().refcount(a, Fd(r1)).unwrap();
        let native = |frame: &mut TrapFrame, owner: &mut NativeOwner<'_>, cpu: &mut FakeCpu| {
            let mut sched = Sched {
                handoff: None,
                zone: &w.zone,
                slot: SLOT,
                task: &w.task,
                cpu,
                user: &HardwareUserWord,
                counters: w.counters,
            };
            serve_single_zone_ppoll(&mut sched, frame, &venue, owner, &mut None)
        };
        let staged = || {
            let mut record = crate::dispatch::test_ring_record::take()?;
            let view = HostFileRequestView::parse(&mut record).unwrap();
            let header = view.header();
            assert_eq!(header.op, HostFileOp::ReadinessSetCtl);
            assert_eq!(header.args[1], 1, "the one carrier member");
            Some(())
        };
        w.map.publish(w.a_tid, a.to_raw()).unwrap();
        w.task.linux.file_table.store(w.a_tid, Ordering::Relaxed);
        w.queue(w.a_tid, MM, &frame, A_SVC);
        let record = w
            .zone
            .switch_in(SLOT, &carrick_sched_core::OwedPasses::new())
            .unwrap();
        w.task.execution.task.store(w.a_tid, Ordering::Relaxed);
        w.task.mm.thread_generation.store(1101, Ordering::Relaxed);
        let retained = || w.zone.record(record).has_adapter_operation();

        crate::dispatch::test_ring_record::accept();
        let before = frame;
        assert_eq!(native(&mut frame, &mut owner, &mut cpu), IpcServed::Forward);
        assert!(staged().is_some(), "the set stages its carrier record");
        assert!(retained(), "and keeps its operation for the rerun");
        assert_eq!(frame.x, before.x);

        // The record is dropped before publication; the call reruns. Another
        // thread would take the vCPU if the set parked.
        w.queue(202, OTHER_MM, &syscall(SYS_READ, r1, va, 1, B_SVC), B_SVC);
        let second = native(&mut frame, &mut owner, &mut cpu);
        assert!(
            staged().is_some(),
            "an owed set must stage its carrier record again, not wait without it ({second:?})"
        );
        assert_eq!(second, IpcServed::Forward);
        assert!(retained(), "the rebuilt set keeps one operation");
        assert_eq!(
            w.host().refcount(a, Fd(r1)),
            Ok(pins),
            "the owed set's pins were released whole"
        );

        // The carrier registers the members: the rerun waits on the set.
        let identity = w.zone.record(record).identity();
        let operation = carrick_core::wait::take_object_operation(&w.zone, SLOT, identity)
            .unwrap()
            .unwrap();
        let operation = register_native_set_hosts(
            w.region,
            crate::common_entry::execution_binding(&w.task),
            operation,
        )
        .unwrap();
        carrick_core::wait::restore_object_operation(&w.zone, SLOT, identity, operation).unwrap();
        let third = native(&mut frame, &mut owner, &mut cpu);
        assert!(
            staged().is_none(),
            "a registered set publishes nothing again"
        );
        assert_eq!(third, SWITCHED, "it parks on the set");
        assert!(retained(), "with its one operation");
    }

    /// #3668, #2678: a zone-only caller (the ARM root, whose table is
    /// borrowed from the host) has its `pselect6` served here exactly when
    /// every descriptor it names is a zone object: the empty pipe's read
    /// end times out with 0, its write end is writable, two pipes in one
    /// set answer as one set. Any other set leaves as it entered, for the
    /// caller's host route: a host descriptor (alone, or beside the pipe,
    /// even where the venue would publish a carrier record), a number
    /// that is not open, an empty set. Nothing is staged, retained, pinned
    /// or armed, and the registers are untouched. The same sets on a
    /// venue-wide caller show the scope is what refuses them: the mixed
    /// set stages its record, the closed number is EBADF.
    #[test]
    fn zone_only_select_serves_zone_sets_and_leaves_every_other_set_untouched() {
        let mut w = world();
        let a = w.table(w.a_tid);
        let (r1, w1, _) = w.pipe(a, BLOCK);
        let (r2, _w2, _) = w.pipe(a, BLOCK);
        let token = carrick_el1_abi::ipc::HostResourceToken::new(77).unwrap();
        let host = w
            .host()
            .open(
                a,
                Fd(0),
                Description::new(
                    IpcBacking::Host(token).encode(),
                    AccessMode::ReadWrite,
                    BLOCK,
                ),
                false,
            )
            .unwrap()
            .0;
        // A number above every open one: not open.
        let closed = r1.max(w1).max(r2).max(host) + 9;
        assert!(closed < 64);
        let va = 0x20000;
        w.mem.map(MM, va, PAGE);
        // A zero timespec: every served call answers at once. And one no
        // call accepts (two seconds of nanoseconds, EINVAL).
        w.mem.write(MM, va + 0x40, &[0u8; 16]);
        let mut invalid = [0u8; 16];
        invalid[8..].copy_from_slice(&2_000_000_000i64.to_ne_bytes());
        w.mem.write(MM, va + 0x60, &invalid);
        let timeout = Cell::new(va + 0x40);
        // `nfds` past the highest named descriptor, when a row asks.
        let beyond = Cell::new(0u64);
        let mask = MaskState {
            armed: Default::default(),
            arms: Default::default(),
            accept: Cell::new(true),
        };
        let mut cpu = core::mem::take(&mut w.cpu);
        cpu.now = 1_000;
        cpu.freq = 1_000_000_000;
        let mut owner = NativeOwner::new(&w, 0x90000, &mask);
        let venue = IpcVenue {
            region: *w.region,
            tables: &w.tables,
        };
        w.map.publish(w.a_tid, a.to_raw()).unwrap();
        w.task.linux.file_table.store(w.a_tid, Ordering::Relaxed);
        let entry = TrapFrame {
            esr: 0x15 << 26,
            elr: A_SVC + 4,
            slot: u64::from(SLOT.raw()),
            ..Default::default()
        };
        w.queue(w.a_tid, MM, &entry, A_SVC);
        let record = w
            .zone
            .switch_in(SLOT, &carrick_sched_core::OwedPasses::new())
            .unwrap();
        w.task.execution.task.store(w.a_tid, Ordering::Relaxed);
        w.task.mm.thread_generation.store(1101, Ordering::Relaxed);
        crate::dispatch::test_ring_record::accept();

        // `pselect6(nfds, &read, &write, NULL, &{0, 0}, NULL)` over the
        // two bitmaps, as `members` scopes it.
        // With `past_entry`, the set owner alone is entered, as it is once
        // the entry's check has passed.
        let mut select_from = |past_entry: bool, members: SelectMembers, read: u64, write: u64| {
            w.mem.write(MM, va, &read.to_ne_bytes());
            w.mem.write(MM, va + 8, &write.to_ne_bytes());
            let mut frame = entry;
            frame.x[0] = 64 - u64::from((read | write | 1).leading_zeros()) + beyond.get();
            frame.x[1] = va;
            frame.x[2] = va + 8;
            frame.x[4] = timeout.get();
            frame.x[8] = 72;
            let before = frame;
            let mut out = None;
            let mut sched = Sched {
                handoff: None,
                zone: &w.zone,
                slot: SLOT,
                task: &w.task,
                cpu: &mut cpu,
                user: &HardwareUserWord,
                counters: w.counters,
            };
            let served = if past_entry {
                let call = readiness_set::SetCall {
                    kind: IpcOpKind::SelectWait,
                    layout: IpcSelectOutput {
                        sets: [IpcUserVa(va), IpcUserVa(va + 8), IpcUserVa(0)],
                        words: 1,
                        ..IpcSelectOutput::EMPTY
                    },
                    input: readiness_set::SetInput::Select(vec![read, write, 0]),
                    timeout: IpcUserVa(timeout.get()),
                    deadline: carrick_el1_abi::ipc::IpcCounterDeadline::at(1_000),
                    sigmask: None,
                    arg0: frame.x[0],
                    members,
                };
                readiness_set::serve(
                    &mut sched, &mut frame, &venue, &mut owner, &mut out, &mut false, a, call,
                )
            } else {
                serve_readiness(
                    &mut sched, &mut frame, &venue, &mut owner, &mut out, members,
                )
            };
            (served, frame, before, out)
        };
        let bit = |fd: i32| 1u64 << fd;
        let pins = |fd: i32| w.host().refcount(a, Fd(fd)).unwrap();
        let (r1_pins, r2_pins, host_pins) = (pins(r1), pins(r2), pins(host));
        let untouched = |what: &str| {
            assert!(
                crate::dispatch::test_ring_record::take().is_none(),
                "{what}: no carrier record is staged"
            );
            assert!(
                !w.zone.record(record).has_adapter_operation(),
                "{what}: no operation is retained"
            );
            assert_eq!(
                (pins(r1), pins(r2), pins(host)),
                (r1_pins, r2_pins, host_pins),
                "{what}: no pin is left"
            );
            assert_eq!(mask.arms.get(), 0, "{what}: no mask is armed");
        };

        // Served: zone objects only.
        for (what, read, write, result) in [
            ("an empty pipe's read end", bit(r1), 0, 0),
            ("an empty pipe's write end", 0, bit(w1), 1),
            ("two empty pipes in one set", bit(r1) | bit(r2), 0, 0),
            ("both ends of one pipe", bit(r1), bit(w1), 1),
        ] {
            let (served, frame, _, out) = select_from(false, SelectMembers::ZoneOnly, read, write);
            assert_eq!(served, RETURNED, "{what}");
            assert_eq!(frame.x[0] as i64, result, "{what}");
            let Some(PollOutput::Select { result: copied, .. }) = out else {
                panic!("{what}: a served select owns its output");
            };
            assert_eq!(copied, result, "{what}");
            untouched(what);
        }

        // Left exactly as entered: anything that is not a zone object.
        for (what, read, write) in [
            ("a host descriptor", bit(host), 0),
            ("a host descriptor beside the pipe", bit(r1) | bit(host), 0),
            ("a host descriptor in the write set", bit(r1), bit(host)),
            ("a number that is not open", bit(closed), 0),
            ("a closed number beside the pipe", bit(r1) | bit(closed), 0),
            ("an empty set", 0, 0),
        ] {
            let (served, frame, before, out) =
                select_from(false, SelectMembers::ZoneOnly, read, write);
            assert_eq!(served, IpcServed::Forward, "{what}");
            assert_eq!(frame.x, before.x, "{what}: the registers are the entry's");
            assert!(out.is_none(), "{what}: nothing is copied out");
            untouched(what);
        }

        // The entry decides before it reads the timeout: a host set's
        // invalid timeout is the host's to refuse, a zone set's is refused
        // here (EINVAL).
        timeout.set(va + 0x60);
        let (served, frame, before, out) =
            select_from(false, SelectMembers::ZoneOnly, bit(host), 0);
        assert_eq!(served, IpcServed::Forward, "a host set's invalid timeout");
        assert_eq!(frame.x, before.x);
        assert!(out.is_none());
        untouched("a host set's invalid timeout");
        let (served, frame, _, _) = select_from(false, SelectMembers::ZoneOnly, bit(r1), 0);
        assert_eq!(served, RETURNED, "a zone set's invalid timeout");
        assert_eq!(
            frame.x[0] as i64,
            carrick_syscall_abi::LINUX_EINVAL.guest_retval()
        );
        untouched("a zone set's invalid timeout");
        timeout.set(va + 0x40);

        // `nfds` past the table (a caller passing FD_SETSIZE): the bits
        // past it name nothing, as on Linux, and the pipe is still served.
        beyond.set(1 << 20);
        let (served, frame, _, _) = select_from(false, SelectMembers::ZoneOnly, 0, bit(w1));
        assert_eq!(served, RETURNED, "nfds past the table");
        assert_eq!(frame.x[0] as i64, 1, "nfds past the table");
        untouched("nfds past the table");
        beyond.set(0);

        // Past the entry's check (a host descriptor installed over a
        // checked number while the call builds its set), the set owner
        // itself never hands the carrier a zone-only caller's host member.
        let (served, frame, before, out) =
            select_from(true, SelectMembers::ZoneOnly, bit(r1) | bit(host), 0);
        assert_eq!(served, IpcServed::Forward);
        assert_eq!(frame.x, before.x);
        assert!(out.is_none());
        untouched("a host descriptor found by the set owner");

        // The scope, not the set, refused those: a venue-wide caller's
        // mixed set stages its carrier record and keeps its operation, and
        // its closed number is EBADF in ring.
        let (served, frame, _, _) = select_from(false, SelectMembers::Venue, bit(closed), 0);
        assert_eq!(served, RETURNED);
        assert_eq!(
            frame.x[0] as i64,
            carrick_syscall_abi::LINUX_EBADF.guest_retval()
        );
        let (served, ..) = select_from(false, SelectMembers::Venue, bit(r1) | bit(host), 0);
        assert_eq!(served, IpcServed::Forward);
        assert!(
            crate::dispatch::test_ring_record::take().is_some(),
            "a venue-wide mixed set stages its carrier record"
        );
        assert!(w.zone.record(record).has_adapter_operation());
    }

    /// #3668 review P0-1: a fresh process's compact descriptor table starts
    /// smaller than 64 slots (`backing_capacity == 8`). Clamping `nfds` to
    /// `backing_capacity` silently drops closed descriptors in
    /// `[backing_capacity, 64)` (e.g. fd 40 with `nfds = 41`), returning 0/1
    /// instead of EBADF on both `ZoneOnly` (ARM root) and `Venue` (x86 root,
    /// fork children, fresh and accepted-replay entries). Linux clamps to at
    /// least 64 (one word, growing in multiples of 64), so fd 40 is checked
    /// while `nfds = 1 << 20` on a one-page mapping still does not EFAULT.
    #[test]
    fn select_checks_closed_fds_above_backing_capacity_within_first_word() {
        let mut w = world();
        let a = w.table_with_capacity(w.a_tid, 8);
        let (r1, w1, _) = w.pipe(a, BLOCK);
        assert_eq!(
            w.host().backing_capacity(a).unwrap(),
            8,
            "compact table must start below 64 slots"
        );
        let closed = 40i32;
        assert!(closed as usize >= w.host().backing_capacity(a).unwrap() && closed < 64);

        let va = 0x20000;
        w.mem.map(MM, va, PAGE);
        w.mem.write(MM, va + 0x40, &[0u8; 16]);
        let mut ten_ms = [0u8; 16];
        ten_ms[8..].copy_from_slice(&10_000_000i64.to_ne_bytes());
        w.mem.write(MM, va + 0x50, &ten_ms);

        let mask = MaskState {
            armed: Default::default(),
            arms: Default::default(),
            accept: Cell::new(true),
        };
        let mut cpu = core::mem::take(&mut w.cpu);
        cpu.now = 1_000;
        cpu.freq = 1_000_000_000;
        let mut owner = NativeOwner::new(&w, 0x90000, &mask);
        let venue = IpcVenue {
            region: *w.region,
            tables: &w.tables,
        };
        w.map.publish(w.a_tid, a.to_raw()).unwrap();
        w.task.linux.file_table.store(w.a_tid, Ordering::Relaxed);
        let entry = TrapFrame {
            esr: 0x15 << 26,
            elr: A_SVC + 4,
            slot: u64::from(SLOT.raw()),
            ..Default::default()
        };
        w.queue(w.a_tid, MM, &entry, A_SVC);
        let record = w
            .zone
            .switch_in(SLOT, &carrick_sched_core::OwedPasses::new())
            .unwrap();
        w.task.execution.task.store(w.a_tid, Ordering::Relaxed);
        w.task.mm.thread_generation.store(1101, Ordering::Relaxed);
        crate::dispatch::test_ring_record::accept();

        let bit = |fd: i32| 1u64 << fd;
        let pins = |fd: i32| w.host().refcount(a, Fd(fd)).unwrap();
        let (r1_pins, w1_pins) = (pins(r1), pins(w1));

        let mut call_select =
            |members: SelectMembers,
             nfds: u64,
             read: u64,
             write: u64,
             timeout_va: u64,
             accepted: Option<carrick_core_abi::wait::AcceptedWait>| {
                owner.accepted = accepted;
                w.mem.write(MM, va, &read.to_ne_bytes());
                w.mem.write(MM, va + 8, &write.to_ne_bytes());
                let mut frame = entry;
                frame.x[0] = nfds;
                frame.x[1] = va;
                frame.x[2] = va + 8;
                frame.x[4] = timeout_va;
                frame.x[8] = 72;
                let before = frame;
                let mut out = None;
                let mut sched = Sched {
                    handoff: None,
                    zone: &w.zone,
                    slot: SLOT,
                    task: &w.task,
                    cpu: &mut cpu,
                    user: &HardwareUserWord,
                    counters: w.counters,
                };
                let served = serve_readiness(
                    &mut sched, &mut frame, &venue, &mut owner, &mut out, members,
                );
                (served, frame, before, out)
            };

        // ZoneOnly (ARM root): closed fd 40 above capacity=8 must leave
        // untouched on the host route (EBADF), never be dropped and served as 0.
        for (what, read, timeout_va) in [
            ("zone-only {pipe, 40} 0ms", bit(r1) | bit(closed), va + 0x40),
            (
                "zone-only {pipe, 40} 10ms",
                bit(r1) | bit(closed),
                va + 0x50,
            ),
            ("zone-only {40} 0ms", bit(closed), va + 0x40),
        ] {
            let (served, frame, before, out) = call_select(
                SelectMembers::ZoneOnly,
                closed as u64 + 1,
                read,
                0,
                timeout_va,
                None,
            );
            assert_eq!(served, IpcServed::Forward, "{what}");
            assert_eq!(frame.x, before.x, "{what}: registers untouched");
            assert!(out.is_none(), "{what}: nothing copied out");
            assert!(
                crate::dispatch::test_ring_record::take().is_none(),
                "{what}"
            );
            assert!(!w.zone.record(record).has_adapter_operation(), "{what}");
            assert_eq!((pins(r1), pins(w1)), (r1_pins, w1_pins), "{what}");
            assert_eq!(mask.arms.get(), 0, "{what}");
        }

        // Open pipe alone with nfds = 41 (and huge nfds = 1 << 20) is still served.
        let (served, frame, _, _) = call_select(
            SelectMembers::ZoneOnly,
            closed as u64 + 1,
            bit(r1),
            0,
            va + 0x40,
            None,
        );
        assert_eq!(served, RETURNED, "zone-only open pipe with nfds=41");
        assert_eq!(frame.x[0] as i64, 0);
        let (served, frame, _, _) = call_select(
            SelectMembers::ZoneOnly,
            1 << 20,
            0,
            bit(w1),
            va + 0x40,
            None,
        );
        assert_eq!(
            served, RETURNED,
            "zone-only huge nfds clamps to 64 without EFAULT"
        );
        assert_eq!(frame.x[0] as i64, 1);

        // Venue (x86 root, fork children): fresh entry returns EBADF for fd 40.
        for (what, read, timeout_va) in [
            (
                "venue fresh {pipe, 40} 0ms",
                bit(r1) | bit(closed),
                va + 0x40,
            ),
            (
                "venue fresh {pipe, 40} 10ms",
                bit(r1) | bit(closed),
                va + 0x50,
            ),
            ("venue fresh {40} 0ms", bit(closed), va + 0x40),
        ] {
            let (served, frame, _, out) = call_select(
                SelectMembers::Venue,
                closed as u64 + 1,
                read,
                0,
                timeout_va,
                None,
            );
            assert_eq!(served, RETURNED, "{what}");
            assert_eq!(
                frame.x[0] as i64,
                carrick_syscall_abi::LINUX_EBADF.guest_retval(),
                "{what}"
            );
            assert!(out.is_none(), "{what}: EBADF copies nothing out");
            assert_eq!((pins(r1), pins(w1)), (r1_pins, w1_pins), "{what}");
        }

        // Venue accepted-replay entry (the second decode site): also returns EBADF.
        for (what, read) in [
            ("venue replay {pipe, 40}", bit(r1) | bit(closed)),
            ("venue replay {40}", bit(closed)),
        ] {
            let (served, frame, _, out) = call_select(
                SelectMembers::Venue,
                closed as u64 + 1,
                read,
                0,
                va + 0x40,
                Some(carrick_core_abi::wait::AcceptedWait {
                    deadline: Some(carrick_guest_arch::CounterTick::new(1_000)),
                }),
            );
            assert_eq!(served, RETURNED, "{what}");
            assert_eq!(
                frame.x[0] as i64,
                carrick_syscall_abi::LINUX_EBADF.guest_retval(),
                "{what}"
            );
            assert!(out.is_none(), "{what}: EBADF copies nothing out");
            assert_eq!((pins(r1), pins(w1)), (r1_pins, w1_pins), "{what}");
        }
    }

    /// The shared setup of an owed set: `pselect6` over an in-zone pipe and
    /// a host descriptor whose first entry staged its carrier record and
    /// kept its operation, still owed (the record was never registered).
    /// `timeout` is the call's timespec address, or 0.
    fn owed_select(
        w: &World,
        timeout: u64,
    ) -> (TrapFrame, TableId, i32, u64, carrick_sched_core::RecordId) {
        let a = w.table(w.a_tid);
        let (r1, _w1, _) = w.pipe(a, BLOCK);
        let token = carrick_el1_abi::ipc::HostResourceToken::new(77).unwrap();
        let host = w
            .host()
            .open(
                a,
                Fd(0),
                Description::new(
                    IpcBacking::Host(token).encode(),
                    AccessMode::ReadWrite,
                    BLOCK,
                ),
                false,
            )
            .unwrap()
            .0;
        let va = 0x20000;
        w.mem.map(MM, va, PAGE);
        let bits = (1u64 << r1) | (1u64 << host);
        w.mem.write(MM, va, &bits.to_ne_bytes());
        let mut frame = TrapFrame {
            esr: 0x15 << 26,
            elr: A_SVC + 4,
            slot: u64::from(SLOT.raw()),
            ..Default::default()
        };
        frame.x[0] = (r1.max(host) as u64) + 1;
        frame.x[1] = va;
        frame.x[4] = timeout;
        frame.x[8] = 72; // pselect6, no mask
        w.map.publish(w.a_tid, a.to_raw()).unwrap();
        w.task.linux.file_table.store(w.a_tid, Ordering::Relaxed);
        w.queue(w.a_tid, MM, &frame, A_SVC);
        let record = w
            .zone
            .switch_in(SLOT, &carrick_sched_core::OwedPasses::new())
            .unwrap();
        w.task.execution.task.store(w.a_tid, Ordering::Relaxed);
        w.task.mm.thread_generation.store(1101, Ordering::Relaxed);
        (frame, a, r1, va, record)
    }

    /// #1051 (#3045 pre-review P0 2): an owed set's rebuild owes only what
    /// its own build stages. When the rerun's sets name only in-zone pipes,
    /// the replacement parks on them with nothing owed, and its wake
    /// harvests the set it accepted. Linux copies the sets once at entry:
    /// another thread rewriting them while the call is blocked changes
    /// nothing. A replacement that inherited the debt retired and rebuilt
    /// itself on the wake, rereading the rewritten sets.
    #[test]
    fn pselect6_owed_set_rebuilt_over_zone_pipes_harvests_what_it_accepted() {
        let mut w = world();
        let (mut frame, a, r1, va, _record) = owed_select(&w, 0);
        let (r2, w2, _) = w.pipe(a, BLOCK);
        // B shares A's descriptor table (a CLONE_FILES child).
        w.map.publish(202, a.to_raw()).unwrap();
        let b_va = 0x50000;
        w.mem.map(OTHER_MM, b_va, PAGE);
        w.mem.write(OTHER_MM, b_va, b"x");
        let mut cpu = core::mem::take(&mut w.cpu);
        let mask = MaskState {
            armed: Default::default(),
            arms: Default::default(),
            accept: Cell::new(true),
        };
        let mut owner = NativeOwner::new(&w, 0x90000, &mask);
        let venue = IpcVenue {
            region: *w.region,
            tables: &w.tables,
        };
        let native = |frame: &mut TrapFrame,
                      owner: &mut NativeOwner<'_>,
                      cpu: &mut FakeCpu,
                      out: &mut Option<PollOutput>| {
            let mut sched = Sched {
                handoff: None,
                zone: &w.zone,
                slot: SLOT,
                task: &w.task,
                cpu,
                user: &HardwareUserWord,
                counters: w.counters,
            };
            serve_single_zone_ppoll(&mut sched, frame, &venue, owner, out)
        };
        crate::dispatch::test_ring_record::accept();
        assert_eq!(
            native(&mut frame, &mut owner, &mut cpu, &mut None),
            IpcServed::Forward
        );
        assert!(crate::dispatch::test_ring_record::take().is_some());

        // The record is dropped; before the rerun the sets name two in-zone
        // pipes. B, which runs once A blocks, writes the second pipe.
        let bits = (1u64 << r1) | (1u64 << r2);
        w.mem.write(MM, va, &bits.to_ne_bytes());
        frame.x[0] = (r1.max(r2) as u64) + 1;
        let a_regs = frame.x;
        let b_write = syscall(SYS_WRITE, w2, b_va, 1, B_SVC);
        w.queue(202, OTHER_MM, &b_write, B_SVC);
        assert_eq!(
            native(&mut frame, &mut owner, &mut cpu, &mut None),
            SWITCHED,
            "A parks on the pipes and B runs"
        );
        assert!(
            crate::dispatch::test_ring_record::take().is_none(),
            "a set naming no carrier member stages no record"
        );
        // While A is blocked its sets are rewritten to the empty pipe only.
        w.mem.write(MM, va, &(1u64 << r1).to_ne_bytes());
        let mut user = User {
            task: &w.task,
            mem: &w.mem,
        };
        let mut sched = Sched {
            handoff: None,
            zone: &w.zone,
            slot: SLOT,
            task: &w.task,
            cpu: &mut cpu,
            user: &HardwareUserWord,
            counters: w.counters,
        };
        assert_eq!(frame.elr, B_SVC, "A waits, B runs");
        let mut b = b_write;
        assert_eq!(serve_ipc(&mut sched, &mut b, &venue, &mut user), RETURNED);
        assert_eq!(b.x[0], 1, "B's write wakes A");
        // B blocks on the empty pipe, handing the vCPU back to A.
        let mut g = syscall(SYS_READ, r1, b_va, 1, B_SVC);
        assert_eq!(serve_ipc(&mut sched, &mut g, &venue, &mut user), SWITCHED);
        assert_eq!(g.x, a_regs, "A replays its call");
        reenter(&mut g, A_SVC);
        let mut out = None;
        let resumed = native(&mut g, &mut owner, &mut cpu, &mut out);
        assert_eq!(
            (resumed, g.x[0]),
            (RETURNED, 1),
            "the woken set reports the pipe it accepted"
        );
        let Some(PollOutput::Select { spans, result: 1 }) = out else {
            panic!("expected the select's read set");
        };
        assert_eq!(
            u64::from_ne_bytes(spans[0].1[..8].try_into().unwrap()),
            1u64 << r2,
            "the accepted set, never the rewritten one"
        );
    }

    /// #1051 (#3045 pre-review P0 3): an owed set's rerun with a caught
    /// signal pending (a cancelled carrier record reruns this way) answers
    /// EINTR through the ring's interrupted-wait path: the remaining time is
    /// written to the call's timeout, the fd sets are left alone, nothing is
    /// staged again and the set is retired whole.
    #[test]
    fn pselect6_owed_set_interrupted_on_its_rerun_writes_its_remaining_timeout() {
        let mut w = world();
        let timeout = 0x30000;
        w.mem.map(MM, timeout, PAGE);
        let mut spec = [0u8; 16];
        spec[..8].copy_from_slice(&5i64.to_ne_bytes());
        w.mem.write(MM, timeout, &spec);
        let (mut frame, a, r1, _va, record) = owed_select(&w, timeout);
        let mut cpu = core::mem::take(&mut w.cpu);
        let pins = w.host().refcount(a, Fd(r1)).unwrap();
        let mask = MaskState {
            armed: Default::default(),
            arms: Default::default(),
            accept: Cell::new(true),
        };
        let mut owner = NativeOwner::new(&w, 0x90000, &mask);
        let venue = IpcVenue {
            region: *w.region,
            tables: &w.tables,
        };
        let mut native =
            |frame: &mut TrapFrame, owner: &mut NativeOwner<'_>, out: &mut Option<PollOutput>| {
                let mut sched = Sched {
                    handoff: None,
                    zone: &w.zone,
                    slot: SLOT,
                    task: &w.task,
                    cpu: &mut cpu,
                    user: &HardwareUserWord,
                    counters: w.counters,
                };
                serve_single_zone_ppoll(&mut sched, frame, &venue, owner, out)
            };
        crate::dispatch::test_ring_record::accept();
        assert_eq!(
            native(&mut frame, &mut owner, &mut None),
            IpcServed::Forward
        );
        assert!(crate::dispatch::test_ring_record::take().is_some());
        assert!(w.zone.record(record).has_adapter_operation());

        owner.signal = true;
        let mut out = None;
        assert_eq!(
            native(&mut frame, &mut owner, &mut out),
            IpcServed::Returned { switched: false }
        );
        let eintr = carrick_syscall_abi::LINUX_EINTR.guest_retval();
        assert_eq!(frame.x[0], eintr as u64);
        assert!(
            crate::dispatch::test_ring_record::take().is_none(),
            "an interrupted rerun stages nothing"
        );
        assert!(
            !w.zone.record(record).has_adapter_operation(),
            "the set is retired"
        );
        assert_eq!(w.host().refcount(a, Fd(r1)), Ok(pins), "its pins released");
        let Some(PollOutput::Select { spans, result }) = out else {
            panic!("an interrupted select writes its remaining timeout");
        };
        assert_eq!(result, eintr);
        assert_eq!(spans.len(), 1, "only the timeout, never the fd sets");
        assert_eq!(spans[0].0.raw(), timeout);
        let seconds = i64::from_ne_bytes(spans[0].1[..8].try_into().unwrap());
        assert!((0..=5).contains(&seconds), "remaining {seconds}s of 5s");
    }

    /// #2588: a native child's blocking `pselect6` on a zone pipe that meets
    /// a full operation arena is contention ("not now"), never Forward/ENOSYS:
    /// it drops its pin, keeps its armed temporary sigmask and original
    /// deadline, parks on the arena's slot release (Busy once), and on wake
    /// parks on the pipe and reports readiness once the pipe is written.
    #[test]
    fn pselect6_full_operation_arena_waits_for_a_slot_never_forwards() {
        let mut w = world();
        let a = w.table(w.a_tid);
        let (r1, w1, _) = w.pipe(a, BLOCK);
        let (r2, w2, _) = w.pipe(a, BLOCK);
        w.fork_table(a, 202);
        let va = 0x20000;
        w.mem.map(MM, va, PAGE);
        w.mem.map(OTHER_MM, va, PAGE);
        // B (202) runs once A waits on the arena: B blocks on r2, handing the vCPU back to A.
        let b_read = syscall(SYS_READ, r2, va, 16, B_SVC);
        w.queue(202, OTHER_MM, &b_read, B_SVC);
        let pins = w.host().refcount(a, Fd(r1)).unwrap();

        // Populate pselect6 inputs in A's mapped page:
        // va + 0x00: readfds (1 << r1)
        // va + 0x20: timespec {5, 0}
        // va + 0x40: sigset (1 << (10 - 1))
        // va + 0x50: sigset_argpack {va + 0x40, 8}
        let read_bit = (1u64 << r1).to_ne_bytes();
        w.mem.write(MM, va, &read_bit);
        let mut ts = [0u8; 16];
        ts[..8].copy_from_slice(&5i64.to_ne_bytes());
        w.mem.write(MM, va + 0x20, &ts);
        let sigusr1 = 1u64 << (10 - 1);
        w.mem.write(MM, va + 0x40, &sigusr1.to_ne_bytes());
        let mut pack = [0u8; 16];
        pack[..8].copy_from_slice(&(va + 0x40).to_ne_bytes());
        pack[8..].copy_from_slice(&8u64.to_ne_bytes());
        w.mem.write(MM, va + 0x50, &pack);

        let mut held = Vec::new();
        while let Ok(token) = w.region.begin_operation(IpcOperation::EMPTY) {
            held.push(token);
        }
        assert_eq!(held.len(), carrick_el1_abi::ipc::IPC_OPERATIONS);
        let slots = carrick_sched_core::object_wait::ObjectWaitKey::ipc_operation_slots(
            w.region.operation_slot_generation(),
        )
        .index();

        let mut frame = TrapFrame {
            esr: 0x15 << 26,
            elr: A_SVC + 4,
            ..Default::default()
        };
        frame.x[0] = (r1 as u64) + 1;
        frame.x[1] = va;
        frame.x[4] = va + 0x20;
        frame.x[5] = va + 0x50;
        frame.x[8] = 72; // pselect6
        let a_regs = frame.x;

        let mask = MaskState {
            armed: Default::default(),
            arms: Default::default(),
            accept: Cell::new(true),
        };
        let mut cpu = core::mem::take(&mut w.cpu);
        cpu.now = 1_000;
        cpu.freq = 1_000_000_000;
        let mut owner = NativeOwner::new(&w, 0x90000, &mask);
        let venue = IpcVenue {
            region: *w.region,
            tables: &w.tables,
        };
        let native = |frame: &mut TrapFrame,
                      owner: &mut NativeOwner<'_>,
                      cpu: &mut FakeCpu,
                      output: &mut Option<PollOutput>| {
            let mut sched = Sched {
                handoff: None,
                zone: &w.zone,
                slot: SLOT,
                task: &w.task,
                cpu,
                user: &HardwareUserWord,
                counters: w.counters,
            };
            serve_single_zone_ppoll(&mut sched, frame, &venue, owner, output)
        };

        // Step 1 (Busy once): full operation arena parks A on slot release, never Forwards.
        let mut out = None;
        assert_eq!(
            native(&mut frame, &mut owner, &mut cpu, &mut out),
            SWITCHED,
            "a full arena must park pselect6 on slot release instead of forwarding"
        );
        assert!(out.is_none());
        assert_eq!(frame.elr, B_SVC, "A yields execution capacity to B");
        assert_eq!(w.zone.object_queue_census(slots).unwrap().waiters, 1);
        assert_eq!(
            w.host().refcount(a, Fd(r1)),
            Ok(pins),
            "pin dropped during slot wait"
        );
        assert_eq!(mask.arms.get(), 1, "temporary sigmask armed once");
        assert_eq!(
            mask.armed.get(),
            Some(sigusr1),
            "temporary sigmask stays armed"
        );
        assert!(
            owner.accepted.is_some(),
            "accepted deadline retained across slot wait"
        );

        // Corrupt user timespec and sigmask in memory while A waits, proving the
        // replay uses the retained deadline and already-armed mask.
        w.mem.write(MM, va + 0x20, &[0xff; 16]);
        w.mem.write(MM, va + 0x40, &[0xff; 8]);
        w.mem.write(MM, va + 0x50, &[0xff; 16]);
        cpu.now = 2_000_000_000; // 2s elapsed of original 5s deadline

        // Free three arena slots (one for B's read park, one for A's replayed pselect6,
        // one for C's park when handing the vCPU back to A).
        {
            let mut sched = Sched {
                handoff: None,
                zone: &w.zone,
                slot: SLOT,
                task: &w.task,
                cpu: &mut cpu,
                user: &HardwareUserWord,
                counters: w.counters,
            };
            finish(&mut sched, held.pop().unwrap(), w.region);
            assert_eq!(w.zone.object_queue_census(slots).unwrap().waiters, 0);
            finish(&mut sched, held.pop().unwrap(), w.region);
            finish(&mut sched, held.pop().unwrap(), w.region);
            let mut g = b_read;
            let mut user = User {
                task: &w.task,
                mem: &w.mem,
            };
            assert_eq!(serve_ipc(&mut sched, &mut g, &venue, &mut user), SWITCHED);
            assert_eq!(g.x, a_regs, "A replays its original pselect6 registers");
            frame = g;
        }

        // Wake B (202) onto the runqueue by writing 1 byte to w2, so when A
        // parks on empty r1 below, B runs, drains r2, writes to w1, and parks again.
        w.mem.write(MM, va + 0x100, b"k");
        w.mem.write(OTHER_MM, va + 0x100, b"z");
        {
            let mut a_wake_b = syscall(SYS_WRITE, w2, va + 0x100, 1, A_SVC);
            let mut user = User {
                task: &w.task,
                mem: &w.mem,
            };
            let mut sched = Sched {
                handoff: None,
                zone: &w.zone,
                slot: SLOT,
                task: &w.task,
                cpu: &mut cpu,
                user: &HardwareUserWord,
                counters: w.counters,
            };
            assert_eq!(
                (
                    serve_ipc(&mut sched, &mut a_wake_b, &venue, &mut user),
                    a_wake_b.x[0]
                ),
                (RETURNED, 1)
            );
        }

        // Step 2: A replays pselect6, keeps the original deadline and armed mask
        // without re-arming, and parks on the empty pipe r1, switching to B.
        reenter(&mut frame, A_SVC);
        assert_eq!(
            native(&mut frame, &mut owner, &mut cpu, &mut out),
            SWITCHED,
            "replayed pselect6 parks on the pipe"
        );
        assert_eq!(
            mask.arms.get(),
            1,
            "replay must not double-arm the temporary mask"
        );
        assert_eq!(mask.armed.get(), Some(sigusr1));

        // Step 3: B finishes its resumed read on r2, writes 1 byte to w1 (waking A),
        // and blocks on empty r2 again so A runs.
        {
            let mut g = frame;
            reenter(&mut g, B_SVC);
            let mut user = User {
                task: &w.task,
                mem: &w.mem,
            };
            let mut sched = Sched {
                handoff: None,
                zone: &w.zone,
                slot: SLOT,
                task: &w.task,
                cpu: &mut cpu,
                user: &HardwareUserWord,
                counters: w.counters,
            };
            assert_eq!(
                (serve_ipc(&mut sched, &mut g, &venue, &mut user), g.x[0]),
                (RETURNED, 1)
            );
            let mut b_write = syscall(SYS_WRITE, w1, va + 0x100, 1, B_SVC);
            assert_eq!(
                (
                    serve_ipc(&mut sched, &mut b_write, &venue, &mut user),
                    b_write.x[0]
                ),
                (RETURNED, 1)
            );
            let mut b_park = syscall(SYS_READ, r2, va + 0x200, 1, B_SVC);
            assert_eq!(
                serve_ipc(&mut sched, &mut b_park, &venue, &mut user),
                SWITCHED
            );
            frame = b_park;
        }

        reenter(&mut frame, A_SVC);
        assert_eq!(
            native(&mut frame, &mut owner, &mut cpu, &mut out),
            RETURNED,
            "woken pselect6 completes in ring"
        );
        assert_eq!(frame.x[0], 1);
        assert_eq!(
            mask.armed.get(),
            None,
            "completed pselect6 disarms the temporary mask"
        );
        assert_eq!(w.host().refcount(a, Fd(r1)), Ok(pins), "pipe pin released");
        let Some(PollOutput::Select { spans, result: 1 }) = out else {
            panic!("expected Select output");
        };
        assert_eq!(spans[0].1, read_bit);
        let rem_sec = i64::from_ne_bytes(spans[1].1[..8].try_into().unwrap());
        assert!(
            (2..=3).contains(&rem_sec),
            "original 5s minus 2s elapsed, got {rem_sec}s"
        );

        let mut sched = Sched {
            handoff: None,
            zone: &w.zone,
            slot: SLOT,
            task: &w.task,
            cpu: &mut cpu,
            user: &HardwareUserWord,
            counters: w.counters,
        };
        for token in held {
            finish(&mut sched, token, w.region);
        }
    }

    /// #2588: when a native caller's `pselect6` input (`readfds`, `timeout`, or
    /// `sigmask`) hits a first-touch/COW refusal (`has_copyin_refusal()`), the
    /// ring must leave `frame.x[0]` (`nfds`) intact and return `Forward` so
    /// `dispatch.rs`'s `wait_guest_copy` supplies the page and replays the SVC
    /// with the original `nfds` instead of `-14`.
    #[test]
    fn pselect6_first_touch_copyin_preserves_nfds_register_for_replay() {
        struct FirstTouchCopy<'a> {
            inner: User<'a>,
            fault_va: u64,
            refused: bool,
        }
        impl UserCopy for FirstTouchCopy<'_> {
            fn copy_in(&mut self, dst: &mut [u8], src: u64) -> bool {
                if src == self.fault_va {
                    self.refused = true;
                    return false;
                }
                self.inner.copy_in(dst, src)
            }
            fn has_copyin_refusal(&self) -> bool {
                self.refused
            }
            fn copy_out(&mut self, at: u64, bytes: &[u8]) -> bool {
                self.inner.copy_out(at, bytes)
            }
        }

        let w = world();
        let a = w.table(w.a_tid);
        let (r1, _w1, _) = w.pipe(a, BLOCK);
        let va = 0x20000;
        w.mem.map(MM, va, PAGE);
        w.mem.write(MM, va, &(1u64 << r1).to_ne_bytes());
        w.mem.write(MM, va + 0x20, &[0u8; 16]);
        let mut pack = [0u8; 16];
        pack[..8].copy_from_slice(&(va + 0x40).to_ne_bytes());
        pack[8..].copy_from_slice(&8u64.to_ne_bytes());
        w.mem.write(MM, va + 0x50, &pack);

        let venue = IpcVenue {
            region: *w.region,
            tables: &w.tables,
        };
        let mut cpu = FakeCpu {
            now: 1_000,
            freq: 1_000_000_000,
            ..Default::default()
        };

        for fault_va in [va, va + 0x20, va + 0x50, va + 0x40] {
            let nfds = (r1 as u64) + 1;
            let mut frame = TrapFrame {
                esr: 0x15 << 26,
                elr: A_SVC,
                ..Default::default()
            };
            frame.x[0] = nfds;
            frame.x[1] = va;
            frame.x[4] = va + 0x20;
            frame.x[5] = if fault_va >= va + 0x40 { va + 0x50 } else { 0 };
            frame.x[8] = 72;
            let mut copy = FirstTouchCopy {
                inner: User {
                    task: &w.task,
                    mem: &w.mem,
                },
                fault_va,
                refused: false,
            };
            let mut sched = Sched {
                handoff: None,
                zone: &w.zone,
                slot: SLOT,
                task: &w.task,
                cpu: &mut cpu,
                user: &HardwareUserWord,
                counters: w.counters,
            };
            let mut out = None;
            let served =
                serve_single_zone_ppoll(&mut sched, &mut frame, &venue, &mut copy, &mut out);
            assert!(copy.refused, "must hit fault_va={fault_va:#x}");
            assert_eq!(
                served,
                IpcServed::Forward,
                "first-touch copy_in at {fault_va:#x} must hand off to wait_guest_copy"
            );
            assert_eq!(
                frame.x[0], nfds,
                "first-touch copy_in at {fault_va:#x} must not clobber x0 (nfds)"
            );
            assert!(out.is_none());
        }
    }

    /// #2848: ARM empty-set `pselect6` and `nfds=0` `ppoll` park in ring on a
    /// transient epoll with zero items, preserve sigmask and deadline semantics,
    /// and complete with 0 on deadline or -EINTR on a pending signal.
    #[test]
    fn arm_empty_set_pselect6_and_ppoll_sleep_and_interrupt() {
        let mut w = world();
        let a = w.table(w.a_tid);
        let (r2, w2, _) = w.pipe(a, BLOCK);
        w.fork_table(a, 202);
        let va = 0x20000;
        w.mem.map(MM, va, PAGE);
        w.mem.map(OTHER_MM, va, PAGE);

        let sigusr1 = 1u64 << (10 - 1);
        w.mem.write(MM, va + 0x40, &sigusr1.to_ne_bytes());
        let mut pack = [0u8; 16];
        pack[..8].copy_from_slice(&(va + 0x40).to_ne_bytes());
        pack[8..].copy_from_slice(&8u64.to_ne_bytes());
        w.mem.write(MM, va + 0x50, &pack);

        let mut cpu = core::mem::take(&mut w.cpu);
        cpu.now = 1_000;
        cpu.freq = 1_000_000_000;
        let mask = MaskState {
            armed: Default::default(),
            arms: Default::default(),
            accept: Cell::new(true),
        };
        let venue = IpcVenue {
            region: *w.region,
            tables: &w.tables,
        };
        let mut owner = NativeOwner::new(&w, 0x90000, &mask);

        // 1. Zero-timeout pselect6(0, NULL, NULL, NULL, {0, 0}, NULL) returns 0 immediately.
        w.mem.write(MM, va + 0x20, &[0u8; 16]);
        let mut frame = TrapFrame {
            esr: 0x15 << 26,
            elr: A_SVC + 4,
            ..Default::default()
        };
        frame.x[4] = va + 0x20;
        frame.x[8] = 72; // pselect6
        let mut out = None;
        {
            let mut sched = Sched {
                handoff: None,
                zone: &w.zone,
                slot: SLOT,
                task: &w.task,
                cpu: &mut cpu,
                user: &HardwareUserWord,
                counters: w.counters,
            };
            assert_eq!(
                serve_single_zone_ppoll(&mut sched, &mut frame, &venue, &mut owner, &mut out),
                RETURNED
            );
        }
        assert_eq!(frame.x[0], 0);
        assert!(matches!(out, Some(PollOutput::Select { result: 0, .. })));

        // 2. Finite-timeout pselect6(0, NULL, NULL, NULL, {0, 10ms}, &pack) parks,
        //    arms sigmask, keeps waiting before deadline, and returns 0 after deadline.
        let mut ts_10ms = [0u8; 16];
        ts_10ms[8..].copy_from_slice(&10_000_000i64.to_ne_bytes());
        w.mem.write(MM, va + 0x20, &ts_10ms);

        let b_read = syscall(SYS_READ, r2, va, 16, B_SVC);
        w.queue(202, OTHER_MM, &b_read, B_SVC);

        let mut frame = TrapFrame {
            esr: 0x15 << 26,
            elr: A_SVC + 4,
            ..Default::default()
        };
        frame.x[4] = va + 0x20;
        frame.x[5] = va + 0x50;
        frame.x[8] = 72; // pselect6
        out = None;
        {
            let mut sched = Sched {
                handoff: None,
                zone: &w.zone,
                slot: SLOT,
                task: &w.task,
                cpu: &mut cpu,
                user: &HardwareUserWord,
                counters: w.counters,
            };
            assert_eq!(
                serve_single_zone_ppoll(&mut sched, &mut frame, &venue, &mut owner, &mut out),
                SWITCHED
            );
        }
        assert_eq!(frame.elr, B_SVC, "A yields to B while parked");
        assert_eq!(mask.armed.get(), Some(sigusr1));

        // Let B block on empty pipe r2, handing vCPU back to A.
        let mut b_frame = frame;
        reenter(&mut b_frame, B_SVC);
        {
            let mut user = User {
                task: &w.task,
                mem: &w.mem,
            };
            let mut sched = Sched {
                handoff: None,
                zone: &w.zone,
                slot: SLOT,
                task: &w.task,
                cpu: &mut cpu,
                user: &HardwareUserWord,
                counters: w.counters,
            };
            assert_eq!(
                serve_ipc(&mut sched, &mut b_frame, &venue, &mut user),
                SWITCHED
            );
        }

        // Advance past the 10ms deadline and resume A.
        cpu.now = 20_000_000;
        frame = b_frame;
        reenter(&mut frame, A_SVC);
        out = None;
        {
            let mut sched = Sched {
                handoff: None,
                zone: &w.zone,
                slot: SLOT,
                task: &w.task,
                cpu: &mut cpu,
                user: &HardwareUserWord,
                counters: w.counters,
            };
            assert_eq!(
                serve_single_zone_ppoll(&mut sched, &mut frame, &venue, &mut owner, &mut out),
                RETURNED
            );
        }
        assert_eq!(frame.x[0], 0);
        assert_eq!(mask.armed.get(), None, "temporary mask disarmed on timeout");
        let Some(PollOutput::Select { spans, result: 0 }) = out else {
            panic!("expected Select output on pselect6 timeout");
        };
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].0.raw(), va + 0x20);
        assert_eq!(spans[0].1, [0u8; 16]);

        // 3. nfds=0 ppoll(NULL, 0, {0, 10ms}, sigusr1, 8) parks and returns 0 without
        //    touching the const timespec, and disarms sigmask.
        // Wake B onto the runqueue by writing 1 byte to w2 so when A parks in ppoll,
        // B runs, drains r2, and blocks on empty r2 again, handing the vCPU back to A.
        w.mem.write(MM, va + 0x100, b"k");
        w.mem.write(OTHER_MM, va + 0x100, b"z");
        {
            let mut a_wake_b = syscall(SYS_WRITE, w2, va + 0x100, 1, A_SVC);
            let mut user = User {
                task: &w.task,
                mem: &w.mem,
            };
            let mut sched = Sched {
                handoff: None,
                zone: &w.zone,
                slot: SLOT,
                task: &w.task,
                cpu: &mut cpu,
                user: &HardwareUserWord,
                counters: w.counters,
            };
            assert_eq!(
                (
                    serve_ipc(&mut sched, &mut a_wake_b, &venue, &mut user),
                    a_wake_b.x[0]
                ),
                (RETURNED, 1)
            );
        }
        w.mem.write(MM, va + 0x20, &ts_10ms);
        let mut frame = TrapFrame {
            esr: 0x15 << 26,
            elr: A_SVC + 4,
            ..Default::default()
        };
        frame.x[2] = va + 0x20;
        frame.x[3] = va + 0x40;
        frame.x[4] = 8;
        frame.x[8] = carrick_syscall_abi::nr::PPOLL.raw();
        out = None;
        {
            let mut sched = Sched {
                handoff: None,
                zone: &w.zone,
                slot: SLOT,
                task: &w.task,
                cpu: &mut cpu,
                user: &HardwareUserWord,
                counters: w.counters,
            };
            assert_eq!(
                serve_single_zone_ppoll(&mut sched, &mut frame, &venue, &mut owner, &mut out),
                SWITCHED
            );
        }
        assert_eq!(mask.armed.get(), Some(sigusr1));

        let mut g = frame;
        reenter(&mut g, B_SVC);
        {
            let mut user = User {
                task: &w.task,
                mem: &w.mem,
            };
            let mut sched = Sched {
                handoff: None,
                zone: &w.zone,
                slot: SLOT,
                task: &w.task,
                cpu: &mut cpu,
                user: &HardwareUserWord,
                counters: w.counters,
            };
            assert_eq!(
                (serve_ipc(&mut sched, &mut g, &venue, &mut user), g.x[0]),
                (RETURNED, 1)
            );
            let mut b_park = syscall(SYS_READ, r2, va + 0x200, 1, B_SVC);
            assert_eq!(
                serve_ipc(&mut sched, &mut b_park, &venue, &mut user),
                SWITCHED
            );
            frame = b_park;
        }

        cpu.now = 40_000_000;
        reenter(&mut frame, A_SVC);
        out = None;
        {
            let mut sched = Sched {
                handoff: None,
                zone: &w.zone,
                slot: SLOT,
                task: &w.task,
                cpu: &mut cpu,
                user: &HardwareUserWord,
                counters: w.counters,
            };
            assert_eq!(
                serve_single_zone_ppoll(&mut sched, &mut frame, &venue, &mut owner, &mut out),
                RETURNED
            );
        }
        assert_eq!(frame.x[0], 0);
        assert!(out.is_none(), "ppoll must not write back const timespec");
        assert_eq!(mask.armed.get(), None);

        // 4. Pending signal during empty-set pselect6(0, ..., {2s, 0}, &pack) parks,
        //    marks pending host work, and leaves the temporary sigmask armed for host
        //    signal settlement.
        let mut ts_2s = [0u8; 16];
        ts_2s[..8].copy_from_slice(&2i64.to_ne_bytes());
        w.mem.write(MM, va + 0x20, &ts_2s);
        owner.signal = true;
        let mut frame = TrapFrame {
            esr: 0x15 << 26,
            elr: A_SVC + 4,
            ..Default::default()
        };
        frame.x[4] = va + 0x20;
        frame.x[5] = va + 0x50;
        frame.x[8] = 72; // pselect6
        out = None;
        {
            let mut sched = Sched {
                handoff: None,
                zone: &w.zone,
                slot: SLOT,
                task: &w.task,
                cpu: &mut cpu,
                user: &HardwareUserWord,
                counters: w.counters,
            };
            assert_eq!(
                serve_single_zone_ppoll(&mut sched, &mut frame, &venue, &mut owner, &mut out),
                IpcServed::Idle
            );
        }
        assert!(
            w.task.linux.has_pending_host_work(),
            "pending signal marks host work after parking"
        );
        assert_eq!(
            mask.armed.get(),
            Some(sigusr1),
            "EINTR park keeps temporary mask armed for signal settlement"
        );
        assert!(out.is_none());
    }

    /// #1671 review P0-2: a fresh `epoll_pwait` with a sigmask whose events
    /// copy-out is refused keeps the accepted mask across the owner's
    /// suspended preparation. Readiness is lost meanwhile and the mask
    /// buffer is rewritten and unmapped; the production `epoll::resume`
    /// harvests nothing and parks under the accepted snapshot, and the
    /// completed call restores the mask.
    #[test]
    fn el1_epoll_native_suspended_copy_out_keeps_the_accepted_sigmask() {
        let mut w = world();
        let a = w.table(w.a_tid);
        let e = w.eventfd(a, 1, EventMode::Counter, NONBLOCK);
        let (ep, object) = zone_epoll(&w, a, e, 0xfeed);
        let e2 = w.eventfd(a, 0, EventMode::Counter, NONBLOCK);
        let desc = w.host().get(a, Fd(e2)).unwrap();
        let Some(IpcBacking::EventFd { object: second }) = IpcBacking::decode(desc.backing) else {
            panic!("eventfd");
        };
        w.region
            .epoll_add(
                object,
                second,
                carrick_el1_abi::ipc::epoll::EpollMember::EventFd,
                e2,
                0x52,
                EPOLL_IN,
                carrick_abi::EpollUserData::from_guest(0xbeef),
                &HostWait,
            )
            .unwrap();
        let (r2, _w2, _) = w.pipe(a, BLOCK);
        w.fork_table(a, 202);
        let va = 0x20000;
        w.mem.map(MM, va, PAGE);
        w.mem.map(OTHER_MM, va, PAGE);
        let sigprof = 1u64 << 26;
        let mask_va = 0x50000;
        w.mem.map(MM, mask_va, PAGE);
        w.mem.write(MM, mask_va, &sigprof.to_le_bytes());
        let events = 0x40000;
        let mut frame = epoll_pwait(ep, events, 8, -1, A_SVC);
        frame.x[4] = mask_va;
        frame.x[5] = 8;
        // A native thread runs on its own selected scheduler record, which
        // retains the suspended operation.
        w.queue(w.a_tid, MM, &frame, A_SVC);
        assert!(
            w.zone
                .switch_in(SLOT, &carrick_sched_core::OwedPasses::new())
                .is_some()
        );
        w.task.linux.file_table.store(w.a_tid, Ordering::Relaxed);
        w.map.publish(w.a_tid, a.to_raw()).unwrap();
        // B wakes A through the second member, then blocks on an empty pipe.
        w.mem.write(OTHER_MM, va, &1u64.to_ne_bytes());
        let b_write = syscall(SYS_WRITE, e2, va, 8, B_SVC);
        w.queue(202, OTHER_MM, &b_write, B_SVC);
        let a_regs = frame.x;
        let mask = MaskState {
            armed: Default::default(),
            arms: Default::default(),
            accept: Cell::new(true),
        };
        let mut cpu = core::mem::take(&mut w.cpu);
        let mut owner = NativeOwner::new(&w, events, &mask);
        owner.answers = vec!["busy"];
        // Another thread takes the first member's readiness while the
        // owner prepares.
        let region = *w.region;
        owner.on_yield = Some(Box::new(move || {
            region.epoll_delete(object, e, 0x51, &HostWait).unwrap();
        }));
        let venue = IpcVenue {
            region: *w.region,
            tables: &w.tables,
        };
        let native = |frame: &mut TrapFrame, owner: &mut NativeOwner<'_>, cpu: &mut FakeCpu| {
            let mut sched = Sched {
                handoff: None,
                zone: &w.zone,
                slot: SLOT,
                task: &w.task,
                cpu,
                user: &HardwareUserWord,
                counters: w.counters,
            };
            serve_ipc_with_signals(&mut sched, frame, &venue, owner, true, &mut || false).0
        };
        // Busy, then the owned yield suspends the retained operation.
        assert_eq!(native(&mut frame, &mut owner, &mut cpu), IpcServed::Idle);
        assert_eq!((owner.preparations, owner.yields), (1, 1));
        let current = w.zone.slot(SLOT).current().unwrap();
        assert!(w.zone.record(current).has_object_operation(), "suspended");
        // The mask buffer changes, then goes away, during the suspension.
        w.mem.write(MM, mask_va, &u64::MAX.to_le_bytes());
        w.mem.pages.borrow_mut().remove(&(MM, mask_va));
        // The service resumes it: nothing is ready, so it parks, and B runs.
        assert_eq!(native(&mut frame, &mut owner, &mut cpu), SWITCHED);
        assert_eq!(
            owner.probes,
            [Some(sigprof)],
            "the resumed empty harvest parks under the accepted sigmask"
        );
        assert_eq!(mask.arms.get(), 1, "the mask argument is read once");
        let mut user = User {
            task: &w.task,
            mem: &w.mem,
        };
        let mut sched = Sched {
            handoff: None,
            zone: &w.zone,
            slot: SLOT,
            task: &w.task,
            cpu: &mut cpu,
            user: &HardwareUserWord,
            counters: w.counters,
        };
        assert_eq!(frame.elr, B_SVC, "A parks, B runs");
        let mut f = b_write;
        assert_eq!(
            (serve_ipc(&mut sched, &mut f, &venue, &mut user), f.x[0]),
            (RETURNED, 8),
            "B writes"
        );
        let mut g = syscall(SYS_READ, r2, va + 0x100, 16, B_SVC);
        let mut sched = Sched {
            handoff: None,
            zone: &w.zone,
            slot: SLOT,
            task: &w.task,
            cpu: &mut cpu,
            user: &HardwareUserWord,
            counters: w.counters,
        };
        assert_eq!(serve_ipc(&mut sched, &mut g, &venue, &mut user), SWITCHED);
        assert_eq!(g.x, a_regs);
        reenter(&mut g, A_SVC);
        // Woken: the owner prepares the page and the report is copied once.
        assert_eq!(native(&mut g, &mut owner, &mut cpu), RETURNED);
        assert_eq!((g.x[0], owner.preparations), (1, 2));
        let event = w.mem.read(MM, events, 32);
        assert_eq!(event[..4], EPOLL_IN.to_ne_bytes());
        assert_eq!(event[8..16], 0xbeefu64.to_ne_bytes());
        assert_eq!(event[16..], [0; 16], "no duplicate");
        assert_eq!(mask.armed.get(), None, "completion restores the mask");
        assert_eq!(mask.arms.get(), 1);
        assert_eq!(host_calls(&w), 0, "never forwarded");
        assert_eq!(
            [
                leaves(&w, IpcLeave::EpollSigmask),
                leaves(&w, IpcLeave::EpollCopyOut),
            ],
            [0, 0]
        );
        let current = w.zone.slot(SLOT).current().unwrap();
        assert!(!w.zone.record(current).has_object_operation());
    }

    /// The slot-wait witnesses' accepted mask, its buffer, and A's events
    /// page (refused by the ring's copy until the native owner prepares it).
    const SIGPROF: u64 = 1 << 26;
    const MASK_VA: u64 = 0x50000;
    const EVENTS: u64 = 0x40000;
    const VA: u64 = 0x20000;

    /// #1671 round 4: A's ring epoll reports eventfd `e` (count 1) with data
    /// `0xfeed`; B (tid 202) is queued to run while A waits; every operation
    /// slot is held, so A's refused events copy-out waits for a slot.
    struct SlotWait {
        w: World,
        e: i32,
        ep: i32,
        r2: i32,
        held: Vec<IpcOpToken>,
    }

    fn slot_wait_world() -> SlotWait {
        let w = world();
        let a = w.table(w.a_tid);
        let e = w.eventfd(a, 1, EventMode::Counter, NONBLOCK);
        let (ep, _) = zone_epoll(&w, a, e, 0xfeed);
        let (r2, _w2, _) = w.pipe(a, BLOCK);
        w.fork_table(a, 202);
        w.mem.map(MM, VA, PAGE);
        w.mem.map(OTHER_MM, VA, PAGE);
        w.mem.map(MM, MASK_VA, PAGE);
        w.mem.write(MM, MASK_VA, &SIGPROF.to_le_bytes());
        w.queue(202, OTHER_MM, &syscall(SYS_READ, r2, VA, 16, B_SVC), B_SVC);
        let mut held = Vec::new();
        while let Ok(token) = w.region.begin_operation(IpcOperation::EMPTY) {
            held.push(token);
        }
        assert_eq!(held.len(), carrick_el1_abi::ipc::IPC_OPERATIONS);
        SlotWait { w, e, ep, r2, held }
    }

    /// A's `epoll_pwait(ep, EVENTS, 8, timeout, SIGPROF)`.
    fn masked_pwait(ep: i32, timeout: i32) -> TrapFrame {
        let mut frame = epoll_pwait(ep, EVENTS, 8, timeout, A_SVC);
        frame.x[4] = MASK_VA;
        frame.x[5] = 8;
        frame
    }

    fn slot_sched<'a>(w: &'a World, cpu: &'a mut FakeCpu) -> Sched<'a, FakeCpu, HardwareUserWord> {
        Sched {
            handoff: None,
            zone: &w.zone,
            slot: SLOT,
            task: &w.task,
            cpu,
            user: &HardwareUserWord,
            counters: w.counters,
        }
    }

    /// A call through the native adapter, as A's native owner makes it.
    fn native_call(
        w: &World,
        cpu: &mut FakeCpu,
        frame: &mut TrapFrame,
        owner: &mut NativeOwner<'_>,
    ) -> IpcServed {
        let venue = IpcVenue {
            region: *w.region,
            tables: &w.tables,
        };
        let mut sched = slot_sched(w, cpu);
        serve_ipc_with_signals(&mut sched, frame, &venue, owner, true, &mut || false).0
    }

    /// A call through the owner-less adapter (B's calls, and A's checks).
    fn plain_call(w: &World, cpu: &mut FakeCpu, frame: &mut TrapFrame) -> IpcServed {
        let venue = IpcVenue {
            region: *w.region,
            tables: &w.tables,
        };
        let mut user = User {
            task: &w.task,
            mem: &w.mem,
        };
        let mut sched = slot_sched(w, cpu);
        serve_ipc(&mut sched, frame, &venue, &mut user)
    }

    /// A's call meets the full arena: it waits on the slot release, B runs.
    fn wait_for_a_slot(
        w: &World,
        cpu: &mut FakeCpu,
        frame: &mut TrapFrame,
        owner: &mut NativeOwner<'_>,
    ) {
        let slots = carrick_sched_core::object_wait::ObjectWaitKey::ipc_operation_slots(
            w.region.operation_slot_generation(),
        )
        .index();
        assert_eq!(
            native_call(w, cpu, frame, owner),
            SWITCHED,
            "a full arena retains the call on its slot release"
        );
        assert_eq!(frame.elr, B_SVC, "A waits, B runs");
        assert_eq!(w.zone.object_queue_census(slots).unwrap().waiters, 1);
        assert_eq!(owner.preparations, 0);
    }

    /// Retirements return slots (the first wakes A). B, still running, can
    /// then consume eventfd `consume`'s readiness (its read takes a slot);
    /// it blocks on the empty pipe, so the vCPU goes back to A, which
    /// re-enters its call.
    fn return_to_a(
        w: &World,
        cpu: &mut FakeCpu,
        held: &mut Vec<IpcOpToken>,
        r2: i32,
        consume: Option<i32>,
        a_regs: [u64; 31],
    ) -> TrapFrame {
        let mut sched = slot_sched(w, cpu);
        for _ in 0..4 {
            finish(&mut sched, held.pop().unwrap(), w.region);
        }
        if let Some(e) = consume {
            let mut f = syscall(SYS_READ, e, VA, 8, B_SVC);
            assert_eq!(
                (plain_call(w, cpu, &mut f), f.x[0]),
                (RETURNED, 8),
                "B consumes the readiness"
            );
        }
        let mut g = syscall(SYS_READ, r2, VA, 16, B_SVC);
        assert_eq!(plain_call(w, cpu, &mut g), SWITCHED, "B blocks");
        assert_eq!(g.x, a_regs, "A re-enters its original call");
        reenter(&mut g, A_SVC);
        g
    }

    fn finish_held(w: &World, cpu: &mut FakeCpu, held: Vec<IpcOpToken>) {
        let mut sched = slot_sched(w, cpu);
        for token in held {
            finish(&mut sched, token, w.region);
        }
    }

    fn accepting_mask() -> MaskState {
        MaskState {
            armed: Default::default(),
            arms: Default::default(),
            accept: Cell::new(true),
        }
    }

    /// #1671 round-3 re-review P0: epoll_pwait(2) reads its mask once, at
    /// entry. A call that waits for an operation slot keeps the mask it
    /// accepted: its buffer is rewritten and then unmapped meanwhile, and the
    /// replayed call still reports the event in ring, never forwarding.
    #[test]
    fn el1_epoll_slot_wait_keeps_the_accepted_sigmask_when_its_buffer_goes_away() {
        let SlotWait {
            w,
            ep,
            r2,
            mut held,
            ..
        } = slot_wait_world();
        let mask = accepting_mask();
        let mut cpu = w.cpu.clone();
        let mut owner = NativeOwner::new(&w, EVENTS, &mask);
        let mut frame = masked_pwait(ep, -1);
        let a_regs = frame.x;
        wait_for_a_slot(&w, &mut cpu, &mut frame, &mut owner);
        w.mem.write(MM, MASK_VA, &u64::MAX.to_le_bytes());
        w.mem.pages.borrow_mut().remove(&(MM, MASK_VA));
        let mut g = return_to_a(&w, &mut cpu, &mut held, r2, None, a_regs);
        assert_eq!(
            native_call(&w, &mut cpu, &mut g, &mut owner),
            RETURNED,
            "the replay never rereads the mask argument"
        );
        assert_eq!((g.x[0], owner.preparations), (1, 1), "one report");
        let event = w.mem.read(MM, EVENTS, 32);
        assert_eq!(event[..4], EPOLL_IN.to_ne_bytes());
        assert_eq!(event[8..16], 0xfeedu64.to_ne_bytes());
        assert_eq!(event[16..], [0; 16], "no duplicate");
        assert_eq!(mask.arms.get(), 1, "the mask argument is accepted once");
        assert_eq!(mask.armed.get(), None, "completion restores the mask");
        assert!(owner.accepted.is_none(), "the rerun consumed its answer");
        assert_eq!(host_calls(&w), 0, "never forwarded");
        assert_eq!(
            [
                leaves(&w, IpcLeave::EpollSigmask),
                leaves(&w, IpcLeave::EpollCopyOut),
            ],
            [0, 0]
        );
        finish_held(&w, &mut cpu, held);
    }

    /// While A waits for an operation slot, another waiter consumes the
    /// readiness and A's mask buffer is rewritten. The replay harvests
    /// nothing and keeps waiting, parked under the mask it accepted: never
    /// 0 early, never forwarded.
    #[test]
    fn el1_epoll_slot_wait_that_loses_readiness_keeps_waiting_under_the_accepted_mask() {
        let SlotWait {
            w,
            e,
            ep,
            r2,
            mut held,
        } = slot_wait_world();
        let mask = accepting_mask();
        let mut cpu = w.cpu.clone();
        let mut owner = NativeOwner::new(&w, EVENTS, &mask);
        let mut frame = masked_pwait(ep, -1);
        let a_regs = frame.x;
        wait_for_a_slot(&w, &mut cpu, &mut frame, &mut owner);
        w.mem.write(MM, MASK_VA, &u64::MAX.to_le_bytes());
        let mut g = return_to_a(&w, &mut cpu, &mut held, r2, Some(e), a_regs);
        // Host work is pending, so a park leaves the vCPU at once.
        w.task.linux.mark_pending_host_work();
        let parks = w.zone.counters.el1_parks.load(Ordering::Relaxed);
        assert_eq!(
            native_call(&w, &mut cpu, &mut g, &mut owner),
            IpcServed::Idle,
            "the replay keeps waiting"
        );
        assert_eq!(
            w.zone.counters.el1_parks.load(Ordering::Relaxed),
            parks + 1,
            "parked on the epoll's readiness"
        );
        assert_eq!(
            owner.probes.last(),
            Some(&Some(SIGPROF)),
            "the replay parks under the accepted mask, not the rewritten one"
        );
        assert_eq!(mask.arms.get(), 1, "the mask argument is accepted once");
        assert_eq!(owner.preparations, 0);
        assert_eq!(host_calls(&w), 0, "never forwarded");
        finish_held(&w, &mut cpu, held);
    }

    /// A signal the accepted mask does not block arrives while A waits for
    /// an operation slot: the call ends with EINTR (whatever SA_RESTART),
    /// leaving the accepted mask for the signal checkpoint, which runs the
    /// handler under it and then restores the original. The report stays
    /// queued.
    #[test]
    fn el1_epoll_slot_wait_interrupted_by_a_signal_returns_eintr() {
        let SlotWait {
            w,
            ep,
            r2,
            mut held,
            ..
        } = slot_wait_world();
        let mask = accepting_mask();
        let mut cpu = w.cpu.clone();
        let mut owner = NativeOwner::new(&w, EVENTS, &mask);
        let mut frame = masked_pwait(ep, -1);
        let a_regs = frame.x;
        wait_for_a_slot(&w, &mut cpu, &mut frame, &mut owner);
        owner.signal = true;
        let mut g = return_to_a(&w, &mut cpu, &mut held, r2, None, a_regs);
        assert_eq!(native_call(&w, &mut cpu, &mut g, &mut owner), RETURNED);
        assert_eq!(
            g.x[0] as i64,
            carrick_syscall_abi::LINUX_EINTR.guest_retval(),
            "a signal ends the slot wait with EINTR"
        );
        assert_eq!(
            mask.armed.get(),
            Some(SIGPROF),
            "the checkpoint selects the handler under the accepted mask"
        );
        assert_eq!((mask.arms.get(), owner.preparations), (1, 0));
        // The checkpoint restores the original mask; the report is queued.
        owner.disarm_wait_sigmask();
        let mut f = epoll_pwait(ep, VA, 8, 0, A_SVC);
        assert_eq!((plain_call(&w, &mut cpu, &mut f), f.x[0]), (RETURNED, 1));
        assert_eq!(w.mem.read(MM, VA + 8, 8), 0xfeedu64.to_ne_bytes());
        assert_eq!(host_calls(&w), 0, "never forwarded");
        finish_held(&w, &mut cpu, held);
    }

    /// The owner faults A's events buffer once the slot wait ends: EFAULT
    /// in ring, its report still queued (as on Linux), under the mask A
    /// accepted even though the mask buffer went away meanwhile.
    #[test]
    fn el1_epoll_slot_wait_then_a_faulted_buffer_is_efault_with_the_report_queued() {
        let SlotWait {
            w,
            ep,
            r2,
            mut held,
            ..
        } = slot_wait_world();
        let mask = accepting_mask();
        let mut cpu = w.cpu.clone();
        let mut owner = NativeOwner::new(&w, EVENTS, &mask);
        owner.answers = vec!["fault"];
        let mut frame = masked_pwait(ep, -1);
        let a_regs = frame.x;
        wait_for_a_slot(&w, &mut cpu, &mut frame, &mut owner);
        w.mem.pages.borrow_mut().remove(&(MM, MASK_VA));
        let mut g = return_to_a(&w, &mut cpu, &mut held, r2, None, a_regs);
        assert_eq!(native_call(&w, &mut cpu, &mut g, &mut owner), RETURNED);
        assert_eq!(
            (g.x[0] as i64, owner.preparations),
            (carrick_syscall_abi::LINUX_EFAULT.guest_retval(), 1),
            "the owner's fault is EFAULT"
        );
        assert_eq!(mask.armed.get(), None, "the ended call restores the mask");
        assert_eq!(mask.arms.get(), 1);
        let mut f = epoll_pwait(ep, VA, 8, 0, A_SVC);
        assert_eq!(
            (plain_call(&w, &mut cpu, &mut f), f.x[0]),
            (RETURNED, 1),
            "the report refused by EFAULT is not lost"
        );
        assert_eq!(w.mem.read(MM, VA + 8, 8), 0xfeedu64.to_ne_bytes());
        assert_eq!(host_calls(&w), 0, "never forwarded");
        finish_held(&w, &mut cpu, held);
    }

    /// epoll_wait(2)'s timeout runs from the call's start. A 100 ms call
    /// waits 60 ms for an operation slot and loses its readiness meanwhile:
    /// the replay parks until the deadline the call accepted at entry and
    /// returns 0 there, not 100 ms after the replay.
    #[test]
    fn el1_epoll_slot_wait_keeps_the_absolute_deadline_accepted_at_entry() {
        let SlotWait {
            w,
            e,
            ep,
            r2,
            mut held,
        } = slot_wait_world();
        let mask = accepting_mask();
        let mut cpu = w.cpu.clone();
        let mut owner = NativeOwner::new(&w, EVENTS, &mask);
        let mut frame = epoll_pwait(ep, EVENTS, 8, 100, A_SVC);
        let a_regs = frame.x;
        // The deadline A accepts at entry: 100 ms, rounded up by one tick.
        let accepted = cpu.now + 100 * cpu.freq / 1000 + 1;
        wait_for_a_slot(&w, &mut cpu, &mut frame, &mut owner);
        cpu.now += 60 * cpu.freq / 1000;
        let mut g = return_to_a(&w, &mut cpu, &mut held, r2, Some(e), a_regs);
        // Nothing is ready: A parks timed, and with nothing else to run the
        // slot's timer switches it back in at its deadline.
        assert_eq!(native_call(&w, &mut cpu, &mut g, &mut owner), SWITCHED);
        assert!(cpu.now >= accepted, "never before the timeout");
        assert!(
            cpu.now < accepted + cpu.freq / 1000,
            "the timer fired at {}, not at the deadline accepted at entry ({accepted})",
            cpu.now
        );
        assert_eq!(g.x, a_regs);
        reenter(&mut g, A_SVC);
        assert_eq!(
            (native_call(&w, &mut cpu, &mut g, &mut owner), g.x[0]),
            (RETURNED, 0)
        );
        assert_eq!(owner.preparations, 0);
        assert_eq!(host_calls(&w), 0, "never forwarded");
        assert_eq!(leaves(&w, IpcLeave::EpollTimedWait), 0);
        finish_held(&w, &mut cpu, held);
    }

    /// What the native owner stand-in saw: the armed mask, and each arm.
    struct MaskState {
        armed: core::cell::Cell<Option<u64>>,
        arms: core::cell::Cell<u32>,
        accept: core::cell::Cell<bool>,
    }
    /// A native owner stand-in: records the mask the wait armed.
    struct MaskOwner<'a> {
        inner: User<'a>,
        state: &'a MaskState,
    }
    impl UserCopy for MaskOwner<'_> {
        fn copy_out(&mut self, dst_va: u64, src: &[u8]) -> bool {
            self.inner.copy_out(dst_va, src)
        }
        fn copy_in(&mut self, dst: &mut [u8], src_va: u64) -> bool {
            self.inner.copy_in(dst, src_va)
        }
        fn arm_wait_sigmask(&mut self, temporary: u64) -> bool {
            self.state.arms.set(self.state.arms.get() + 1);
            let accept = self.state.accept.get();
            if accept {
                assert!(
                    self.state.armed.replace(Some(temporary)).is_none(),
                    "armed twice"
                );
            }
            accept
        }
        fn disarm_wait_sigmask(&mut self) {
            self.state.armed.set(None);
        }
    }

    /// libuv's `epoll_pwait(.., sigmask)` on a ring epoll: served in ring.
    /// A call that returns without waiting never touches the mask; a parked
    /// wait arms it, and the re-entered call restores it before harvesting.
    /// A caller without a native signal owner still leaves for the host,
    /// which swaps the mask around its own wait.
    #[test]
    fn el1_epoll_zone_sigmask_wait_arms_while_parked_and_never_forwards_a_native_call() {
        let mut w = world();
        let a = w.table(w.a_tid);
        let e = w.eventfd(a, 0, EventMode::Counter, NONBLOCK);
        let (ep, _) = zone_epoll(&w, a, e, 7);
        let (r2, _w2, _) = w.pipe(a, BLOCK);
        w.fork_table(a, 202);
        let va = 0x20000;
        w.mem.map(MM, va, PAGE);
        w.mem.map(OTHER_MM, va, PAGE);
        let sigprof = 1u64 << 26;
        w.mem.write(MM, va + 0x200, &sigprof.to_le_bytes());
        let mask = MaskState {
            armed: Default::default(),
            arms: Default::default(),
            accept: core::cell::Cell::new(true),
        };
        let masked = |ready_timeout: i32| {
            let mut f = epoll_pwait(ep, va, 4, ready_timeout, A_SVC);
            f.x[4] = va + 0x200;
            f.x[5] = 8;
            f
        };
        // Nothing ready and a zero timeout: no wait, so no mask change.
        let mut f = masked(0);
        assert_eq!(w.call_with_mask_owner(&mut f, &mask), RETURNED);
        assert_eq!((f.x[0], mask.arms.get(), mask.armed.get()), (0, 0, None));
        // A caller the signal owner does not serve forwards the blocking call.
        let mut f = masked(-1);
        let regs = f.x;
        mask.accept.set(false);
        assert_eq!(w.call_with_mask_owner(&mut f, &mask), IpcServed::Forward);
        mask.accept.set(true);
        assert_eq!((f.x, mask.arms.get()), (regs, 1));
        assert_eq!(leaves(&w, IpcLeave::EpollSigmask), 1);
        // The native owner's wait parks with the mask armed.
        let b_write = syscall(SYS_WRITE, e, va, 8, B_SVC);
        w.mem.write(OTHER_MM, va, &1u64.to_ne_bytes());
        w.queue(202, OTHER_MM, &b_write, B_SVC);
        let mut f = masked(-1);
        let a_regs = f.x;
        assert_eq!(w.call_with_mask_owner(&mut f, &mask), SWITCHED);
        assert_eq!(mask.armed.get(), Some(sigprof));
        assert_eq!(leaves(&w, IpcLeave::EpollSigmask), 1, "no new forward");
        f = b_write;
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 8), "B writes");
        // B blocks on an empty pipe: the vCPU goes back to A.
        let mut g = syscall(SYS_READ, r2, va + 0x300, 16, B_SVC);
        assert_eq!(w.call_with_owner(&mut g, false), SWITCHED);
        assert_eq!(g.x, a_regs, "A's original arguments");
        reenter(&mut g, A_SVC);
        assert_eq!(w.call_with_mask_owner(&mut g, &mask), RETURNED);
        let f = g;
        assert_eq!(f.x[0], 1, "the event, in ring");
        assert_eq!(
            mask.armed.get(),
            None,
            "the re-entered call restored the mask"
        );
        assert_eq!(host_calls(&w), 0);
        assert_eq!(leaves(&w, IpcLeave::EpollSigmask), 1);
    }

    /// The ping-pong half: A blocks in epoll_pwait, B's eventfd write wakes
    /// it, and A re-enters and reports the event, all without the host.
    #[test]
    fn el1_epoll_zone_blocking_wait_parks_and_wakes_in_guest() {
        let mut w = world();
        let a = w.table(w.a_tid);
        let e = w.eventfd(a, 0, EventMode::Counter, NONBLOCK);
        let (ep, _) = zone_epoll(&w, a, e, 7);
        let (r2, _w2, _) = w.pipe(a, BLOCK);
        w.fork_table(a, 202);
        let va = 0x20000;
        w.mem.map(MM, va, PAGE);
        w.mem.write(OTHER_MM, va, &1u64.to_ne_bytes());
        let b_write = syscall(SYS_WRITE, e, va, 8, B_SVC);
        w.queue(202, OTHER_MM, &b_write, B_SVC);
        let mut f = epoll_pwait(ep, va, 4, -1, A_SVC);
        let a_regs = f.x;
        assert_eq!(w.call(&mut f), SWITCHED, "A parks, B runs");
        assert_eq!(f.elr, B_SVC);
        f = b_write;
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 8), "B writes");
        // B blocks on an empty pipe: the vCPU goes back to A.
        let mut g = syscall(SYS_READ, r2, va, 16, B_SVC);
        assert_eq!(w.call(&mut g), SWITCHED);
        assert_eq!(g.x, a_regs, "A's original arguments");
        reenter(&mut g, A_SVC);
        assert_eq!((w.call(&mut g), g.x[0]), (RETURNED, 1));
        assert_eq!(w.mem.read(MM, va + 8, 8), 7u64.to_ne_bytes());
        assert_eq!(host_calls(&w), 0, "no host exit");
        assert_eq!(w.zone.counters.el1_parks.load(Ordering::Relaxed), 2);
        let current = w.zone.slot(SLOT).current().unwrap();
        assert!(!w.zone.record(current).has_object_operation());
        assert_eq!(
            w.host().refcount(a, Fd(ep)),
            Ok(2),
            "A's and the forked B's descriptors; the wait's pin dropped"
        );
    }

    #[test]
    fn el1_epoll_host_socket_busy_once_then_harvests() {
        use carrick_el1_abi::ipc::epoll::EpollReport;
        use carrick_sched_core::object_wait::ipc_release::{IpcLockIndex, IpcLockReleaseVenue};
        let mut w = world();
        let a = w.table(w.a_tid);
        let eventfd = w.eventfd(a, 0, EventMode::Counter, NONBLOCK);
        let (ep, object) = zone_epoll(&w, a, eventfd, 0);
        let (pipe, _, _) = w.pipe(a, BLOCK);
        w.fork_table(a, 202);
        let buffer = 0x20_000;
        w.mem.map(MM, buffer, PAGE);
        w.mem.map(OTHER_MM, buffer, PAGE);
        let other = syscall(SYS_READ, pipe, buffer, 16, B_SVC);
        w.queue(202, OTHER_MM, &other, B_SVC);
        w.region
            .epoll_add_host_socket(
                object,
                Fd(9),
                0x2418,
                EpollReport {
                    events: EPOLL_IN,
                    data: carrick_abi::EpollUserData::from_guest(0x2418),
                    set_word: 0,
                },
                EPOLL_IN,
                &HostWait,
            )
            .unwrap();

        let index = IpcLockIndex::object(object.index() as usize).unwrap();
        let carrier = w.region.operation_slot_generation();
        struct ReleaseProbe {
            carrier: core::num::NonZeroU64,
            released: core::sync::atomic::AtomicBool,
        }
        impl carrick_sched_core::object_wait::ipc_release::IpcLockRelease for ReleaseProbe {
            fn carrier(&self) -> core::num::NonZeroU64 {
                self.carrier
            }
            fn released(&self, _: IpcLockIndex) {
                self.released.store(true, Ordering::Release);
            }
        }
        let probe = ReleaseProbe {
            carrier,
            released: core::sync::atomic::AtomicBool::new(false),
        };
        w.zone
            .bind_ipc_lock_release(index, carrier, &HostWait, &|owned| {
                crate::sched::object_wait::deliver_host_completion(&w.zone, owned)
            })
            .unwrap();
        let tracked = w.region.with_lock_release(&probe).unwrap();
        let held = tracked.lock(object, &HostWait).unwrap();

        // The ready item cannot be read while the carrier owns the lock.
        // Even timeout zero must transfer the operation, then report it.
        let mut wait = epoll_pwait(ep, buffer, 1, 0, A_SVC);
        assert_eq!(w.call(&mut wait), SWITCHED);
        assert_eq!(wait.elr, B_SVC);
        drop(held);
        assert!(probe.released.load(Ordering::Acquire));
        let venue = IpcLockReleaseVenue {
            zone: &*w.zone,
            carrier,
            waker: carrick_sched_core::Waker::Host,
            deliver: crate::sched::object_wait::deliver_host_completion,
        };
        carrick_sched_core::object_wait::ipc_release::IpcLockRelease::released(&venue, index);

        let mut other = other;
        assert_eq!(w.call(&mut other), SWITCHED);
        reenter(&mut other, A_SVC);
        assert_eq!((w.call(&mut other), other.x[0]), (RETURNED, 1));
        assert_eq!(w.mem.read(MM, buffer + 8, 8), 0x2418u64.to_ne_bytes());
        assert_eq!(leaves(&w, IpcLeave::ObjectBusy), 0);
    }

    /// A readiness set's carrier-socket item, as the carrier links it for a
    /// `ReadinessSetCtl` entry (#1051): edge-triggered, its data the set's
    /// word, published ready at `level`.
    fn set_host_socket(
        w: &World,
        epoll: IpcObjectHandle,
        fd: i32,
        interest: i16,
        level: u32,
    ) -> carrick_el1_abi::ipc::epoll::EpollItemRef {
        use carrick_el1_abi::ipc::epoll::{EpollReport, events};
        let word = readiness_set::SetWord {
            fd,
            interest,
            ready: 0,
        };
        let mut requested = events::ET;
        if interest & SELECT_INTERESTS[0] != 0 {
            requested |= events::IN;
        }
        if interest & SELECT_INTERESTS[1] != 0 {
            requested |= events::OUT;
        }
        w.region
            .epoll_add_host_socket(
                epoll,
                Fd(fd),
                0x1051_0000 + fd as u64,
                EpollReport {
                    events: requested,
                    data: carrick_abi::EpollUserData::ZERO,
                    set_word: word.to_raw(),
                },
                level,
                &HostWait,
            )
            .unwrap()
            .0
    }

    /// #1051 condition A: a set holding more ready carrier sockets than one
    /// harvest batch (32) is answered whole, every descriptor with its
    /// classes. On main the set's one scan stopped at the batch: 32 of 40.
    #[test]
    fn readiness_set_answers_forty_ready_carrier_sockets() {
        let w = world();
        let epoll = w.region.create_epoll(&HostWait).unwrap();
        for fd in 3..43 {
            set_host_socket(&w, epoll, fd, SELECT_INTERESTS[0], EPOLL_IN);
        }
        let mut ready = readiness_set::harvest_ready(w.region, epoll, &HostWait).unwrap();
        ready.sort_by_key(|entry| entry.fd);
        assert_eq!(ready.len(), 40, "every ready carrier socket answers");
        for (entry, fd) in ready.iter().zip(3..43) {
            assert_eq!((entry.fd, entry.ready), (fd, SELECT_INTERESTS[0]));
        }
    }

    /// #1051 condition A: an edge republished between two scans of one
    /// answer reports its item twice (each scan opens a new epoch); the
    /// answer keeps it one descriptor with the OR of its classes.
    #[test]
    fn readiness_set_merges_an_item_republished_between_scans() {
        use carrick_el1_abi::ipc::epoll::events;
        let w = world();
        let epoll = w.region.create_epoll(&HostWait).unwrap();
        let both = SELECT_INTERESTS[0] | SELECT_INTERESTS[1];
        let mut republished = None;
        for fd in 3..43 {
            let item = set_host_socket(&w, epoll, fd, both, EPOLL_IN);
            if fd == 5 {
                republished = Some(item);
            }
        }
        let item = republished.unwrap();
        let mut scans = 0;
        let mut ready = readiness_set::collect_ready(
            32,
            4,
            IpcOpKind::SelectWait,
            |reports, taken| -> Result<_, IpcError> {
                scans += 1;
                let harvest = w.region.epoll_harvest(epoll, reports, taken, &HostWait)?;
                if scans == 1 {
                    // fd 5 becomes writable too after the first scan took it.
                    w.region
                        .epoll_publish_host_socket(
                            epoll,
                            item,
                            events::IN | events::OUT,
                            true,
                            &HostWait,
                        )
                        .unwrap();
                }
                Ok(harvest)
            },
        )
        .unwrap();
        assert!(scans >= 2, "the 32-report window truncated the first scan");
        ready.sort_by_key(|entry| entry.fd);
        assert_eq!(ready.len(), 40, "one entry per descriptor");
        let five = ready.iter().find(|entry| entry.fd == 5).unwrap();
        assert_eq!(five.ready, both, "the republished classes are merged");
        assert!(
            ready
                .iter()
                .filter(|entry| entry.fd != 5)
                .all(|entry| entry.ready == SELECT_INTERESTS[0])
        );
    }

    /// #1051 P0 1: a decided answer is recorded per item, carrier sockets
    /// included, so a replay (a refused copy-out, or the host settlement
    /// entry) renders the same count and the socket's bits. On main the
    /// record skipped carrier items: the replay lost fd 3.
    #[test]
    fn readiness_set_replayed_answer_keeps_carrier_socket_bits() {
        let w = world();
        let epoll = w.region.create_transient_epoll(&HostWait).unwrap().object();
        set_host_socket(&w, epoll, 3, SELECT_INTERESTS[0], EPOLL_IN);
        // Selected for writing, but not writable: never in the answer.
        set_host_socket(&w, epoll, 4, SELECT_INTERESTS[1], EPOLL_IN);
        let answer = readiness_set::harvest_ready(w.region, epoll, &HostWait).unwrap();
        assert_eq!(
            answer,
            [SelectReady {
                fd: 3,
                ready: SELECT_INTERESTS[0]
            }]
        );
        readiness_set::record_answer(w.region, epoll, &answer, &HostWait).unwrap();
        let replayed = readiness_set::recorded_answer(w.region, epoll, &HostWait).unwrap();
        assert_eq!(
            replayed, answer,
            "the replay keeps the carrier socket's bits"
        );
    }

    /// A finite timeout with nothing ready parks in the guest; the slot's
    /// timer ends it at the deadline, and the re-entered call harvests once
    /// more and returns 0, never before the timeout, without the host.
    #[test]
    fn el1_epoll_zone_finite_timeout_expires_in_guest() {
        let mut w = world();
        let t = w.table(w.a_tid);
        let e = w.eventfd(t, 0, EventMode::Counter, NONBLOCK);
        let (ep, _) = zone_epoll(&w, t, e, 9);
        let va = 0x20000;
        w.mem.map(MM, va, PAGE);
        let start = w.cpu.now;
        let timeout_ticks = 5 * w.cpu.freq / 1000;
        let mut f = epoll_pwait(ep, va, 8, 5, A_SVC);
        let a_regs = f.x;
        assert_eq!(
            w.call(&mut f),
            SWITCHED,
            "parked; its timer switches it back in"
        );
        assert!(w.cpu.now >= start + timeout_ticks, "not before the timeout");
        assert_eq!(f.x, a_regs, "re-enters with its original arguments");
        reenter(&mut f, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 0));
        assert_eq!(w.zone.counters.el1_timeouts.load(Ordering::Relaxed), 1);
        assert_eq!(host_calls(&w), 0, "no host exit");
        let current = w.zone.slot(SLOT).current().unwrap();
        assert!(!w.zone.record(current).has_object_operation());
        assert_eq!(
            w.host().refcount(t, Fd(ep)),
            Ok(1),
            "the wait's pin dropped"
        );
        assert_eq!(leaves(&w, IpcLeave::EpollTimedWait), 0);
    }

    /// A thread EL1 switched in on this vCPU (not its loaded thread) may own
    /// the slot's timer too: its finite wait parks in the guest and expires
    /// there, with no host call. (Its deadline goes to the host only if the
    /// executor leaves EL1 first: `take_foreign_timer`.)
    #[test]
    fn el1_epoll_zone_switched_in_thread_times_its_wait_in_guest() {
        let mut w = world();
        let a = w.table(w.a_tid);
        let e = w.eventfd(a, 0, EventMode::Counter, NONBLOCK);
        let (ep, _) = zone_epoll(&w, a, e, 5);
        let (r, _wfd, _) = w.pipe(a, BLOCK);
        w.fork_table(a, 202);
        let va = 0x20000;
        w.mem.map(MM, va, PAGE);
        w.mem.map(OTHER_MM, va, PAGE);
        let b_wait = epoll_pwait(ep, va, 4, 5, B_SVC);
        w.queue(202, OTHER_MM, &b_wait, B_SVC);
        // A (the loaded thread) blocks untimed; B runs.
        let mut f = syscall(SYS_READ, r, va, 16, A_SVC);
        assert_eq!(w.call(&mut f), SWITCHED, "A parks, B runs");
        assert_eq!(f.elr, B_SVC);
        f = b_wait;
        let start = w.cpu.now;
        assert_eq!(
            w.call(&mut f),
            SWITCHED,
            "B parks timed; its timer switches it back in"
        );
        assert!(
            w.cpu.now >= start + 5 * w.cpu.freq / 1000,
            "not before the timeout"
        );
        assert_eq!(f.x, b_wait.x);
        reenter(&mut f, B_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 0));
        assert_eq!(w.zone.counters.el1_timeouts.load(Ordering::Relaxed), 1);
        assert_eq!(leaves(&w, IpcLeave::EpollTimedWait), 0);
        assert_eq!(host_calls(&w), 0, "no host exit");
    }

    /// A finite-timeout wait woken before its deadline reports the event in
    /// the guest; the stale timer never fires a second claim.
    #[test]
    fn el1_epoll_zone_finite_timeout_woken_before_its_deadline() {
        let mut w = world();
        let a = w.table(w.a_tid);
        let e = w.eventfd(a, 0, EventMode::Counter, NONBLOCK);
        let (ep, _) = zone_epoll(&w, a, e, 7);
        let (r2, _w2, _) = w.pipe(a, BLOCK);
        w.fork_table(a, 202);
        let va = 0x20000;
        w.mem.map(MM, va, PAGE);
        w.mem.write(OTHER_MM, va, &1u64.to_ne_bytes());
        let b_write = syscall(SYS_WRITE, e, va, 8, B_SVC);
        w.queue(202, OTHER_MM, &b_write, B_SVC);
        let start = w.cpu.now;
        let mut f = epoll_pwait(ep, va, 4, 5_000, A_SVC);
        let a_regs = f.x;
        assert_eq!(w.call(&mut f), SWITCHED, "A parks, B runs");
        f = b_write;
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 8), "B writes");
        let mut g = syscall(SYS_READ, r2, va, 16, B_SVC);
        assert_eq!(w.call(&mut g), SWITCHED);
        assert_eq!(g.x, a_regs);
        reenter(&mut g, A_SVC);
        assert_eq!((w.call(&mut g), g.x[0]), (RETURNED, 1));
        assert!(w.cpu.now < start + 5 * w.cpu.freq, "woken, not timed out");
        assert_eq!(w.zone.counters.el1_timeouts.load(Ordering::Relaxed), 0);
        assert_eq!(w.zone.timer_deadline(SLOT), None, "no timer left armed");
        assert_eq!(host_calls(&w), 0);
    }

    #[test]
    fn el1_ipc_io_access_and_size_errors_are_decoded_in_guest() {
        let mut w = world();
        let t = w.table(w.a_tid);
        let (r, wfd, _) = w.pipe(t, BLOCK);
        let e = w.eventfd(t, 0, EventMode::Counter, NONBLOCK);
        w.mem.map(MM, 0x10000, PAGE);
        for (nr, fd, len, expected) in [
            (SYS_READ, wfd, 4, linux::EBADF),
            (SYS_WRITE, r, 4, linux::EBADF),
            (SYS_READ, 99, 4, linux::EBADF),
            (SYS_READ, r, 0, 0),
            (SYS_WRITE, wfd, 0, 0),
            (SYS_READ, e, 7, linux::EINVAL),
            (SYS_WRITE, e, 4, linux::EINVAL),
        ] {
            let mut f = syscall(nr, fd, 0x10000, len, A_SVC);
            assert_eq!(w.call(&mut f), RETURNED, "{nr} {fd} {len}");
            assert_eq!(f.x[0] as i64, expected, "{nr} {fd} {len}");
        }
        w.mem.write(MM, 0x10000, &u64::MAX.to_ne_bytes());
        let mut f = syscall(SYS_WRITE, e, 0x10000, 8, A_SVC);
        assert_eq!(w.call(&mut f), RETURNED);
        assert_eq!(f.x[0] as i64, linux::EINVAL, "all-ones counter write");
        assert_eq!(host_calls(&w), 0);
    }

    #[test]
    fn el1_ipc_io_roundtrip_eof_and_nonblocking_eagain() {
        let mut w = world();
        let t = w.table(w.a_tid);
        let (r, wfd, _) = w.pipe(t, NONBLOCK);
        w.mem.write(MM, 0x10000, b"hello");
        w.mem.map(MM, 0x20000, PAGE);
        let mut f = syscall(SYS_WRITE, wfd, 0x10000, 5, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 5));
        let mut f = syscall(SYS_READ, r, 0x20000, 64, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 5));
        assert_eq!(w.mem.read(MM, 0x20000, 5), b"hello");
        let mut f = syscall(SYS_READ, r, 0x20000, 64, A_SVC);
        assert_eq!(w.call(&mut f), RETURNED);
        assert_eq!(f.x[0] as i64, linux::EAGAIN);
        w.host_close(t, wfd);
        let mut f = syscall(SYS_READ, r, 0x20000, 64, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 0), "EOF");
        assert_eq!(host_calls(&w), 0);
    }

    #[test]
    fn el1_ipc_io_nonblocking_saturation_and_atomic_small_writes() {
        let mut w = world();
        let t = w.table(w.a_tid);
        let (r, wfd, _) = w.pipe(t, NONBLOCK);
        w.mem.write(MM, 0x100000, &[7; 65536 + 16384]);
        let mut f = syscall(SYS_WRITE, wfd, 0x100000, 65535, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 65535));
        for len in [2, 4096, 5000] {
            let mut f = syscall(SYS_WRITE, wfd, 0x100000, len, A_SVC);
            assert_eq!(w.call(&mut f), RETURNED);
            assert_eq!(f.x[0] as i64, linux::EAGAIN, "no prefix of {len} bytes");
        }
        w.mem.map(MM, 0x200000, PAGE);
        let mut f = syscall(SYS_READ, r, 0x200000, 4096, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 4096));
        // Above PIPE_BUF a nonblocking write may be partial.
        let mut f = syscall(SYS_WRITE, wfd, 0x100000, 10000, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 4096));
        assert_eq!(host_calls(&w), 0);
    }

    #[test]
    fn el1_ipc_readv_scatter_fault_preserves_undelivered_pipe_bytes() {
        let mut w = world();
        let t = w.table(w.a_tid);
        let (reader, writer, _) = w.pipe(t, NONBLOCK);
        w.mem.write(MM, 0x100000, b"abcd");
        let mut f = syscall(SYS_WRITE, writer, 0x100000, 4, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 4));
        w.mem.map(MM, 0x200000, PAGE);
        let headers = [0x200000u64, 1, u64::MAX, 0, 0x200080, 1, 0x300000, 2]
            .into_iter()
            .flat_map(u64::to_ne_bytes)
            .collect::<Vec<_>>();
        w.mem.write(MM, 0x100000, &headers);
        let baseline = w.region.descriptor_allocations();
        let mut f = syscall(65, reader, 0x100000, 4, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 2));
        assert_eq!(w.mem.read(MM, 0x200000, 1), b"a");
        assert_eq!(w.mem.read(MM, 0x200080, 1), b"b");
        assert_eq!(w.region.descriptor_allocations(), baseline);
        let mut f = syscall(SYS_READ, reader, 0x200100, 4, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 2));
        assert_eq!(w.mem.read(MM, 0x200100, 2), b"cd");
        assert_eq!(host_calls(&w), 0);
    }

    #[test]
    fn el1_ipc_writev_preserves_vector_order_on_a_pipe() {
        let mut w = world();
        let t = w.table(w.a_tid);
        let (r, writer, _) = w.pipe(t, NONBLOCK);
        w.mem.map(MM, 0x100000, PAGE);
        w.mem.write(MM, 0x100100, b"1");
        w.mem.write(MM, 0x100200, b"\n2\n3\n");
        let headers = [0x100100u64, 1, 0x100200, 5]
            .into_iter()
            .flat_map(u64::to_ne_bytes)
            .collect::<Vec<_>>();
        w.mem.write(MM, 0x100000, &headers);
        let mut f = syscall(66, writer, 0x100000, 2, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 6));
        let mut f = syscall(SYS_READ, r, 0x100300, 6, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 6));
        assert_eq!(w.mem.read(MM, 0x100300, 6), b"1\n2\n3\n");
        assert_eq!(host_calls(&w), 0);
    }

    #[test]
    fn el1_ipc_writev_invalid_payload_range_has_no_pipe_effects() {
        let mut w = world();
        let t = w.table(w.a_tid);
        let (reader, writer, _) = w.pipe(t, NONBLOCK);
        w.mem.write(MM, 0x100000, b"a");
        let baseline = w.region.descriptor_allocations();
        for (base, len) in [
            (1 << 48, 1),
            (u64::MAX, 2),
            ((1 << 48) - 1, 2),
            (carrick_el1_abi::EL1_REGION_BASE, 1),
        ] {
            let headers = [0x100000u64, 1, base, len]
                .into_iter()
                .flat_map(u64::to_ne_bytes)
                .collect::<Vec<_>>();
            w.mem.write(MM, 0x90000, &headers);
            let mut f = syscall(66, writer, 0x90000, 2, A_SVC);
            assert_eq!((w.call(&mut f), f.x[0] as i64), (RETURNED, -14));
            assert_eq!(w.region.descriptor_allocations(), baseline);
            let mut f = syscall(SYS_READ, reader, 0x100100, 1, A_SVC);
            assert_eq!((w.call(&mut f), f.x[0] as i64), (RETURNED, linux::EAGAIN));
        }
        // Empty segments ignore even an invalid base.
        let headers = [0x100000u64, 1, u64::MAX, 0]
            .into_iter()
            .flat_map(u64::to_ne_bytes)
            .collect::<Vec<_>>();
        w.mem.write(MM, 0x90000, &headers);
        let mut f = syscall(66, writer, 0x90000, 2, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 1));
        let mut f = syscall(SYS_READ, reader, 0x100100, 1, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 1));
        assert_eq!(w.mem.read(MM, 0x100100, 1), b"a");
        assert_eq!(w.region.descriptor_allocations(), baseline);
        assert_eq!(host_calls(&w), 0);
    }

    #[test]
    fn el1_ipc_writev_atomic_admission_and_import_failure_reclaim_storage() {
        let mut w = world();
        let t = w.table(w.a_tid);
        let (reader, writer, _) = w.pipe(t, NONBLOCK);
        w.mem.write(MM, 0x100000, &[7; 65535]);
        let mut fill = syscall(SYS_WRITE, writer, 0x100000, 65535, A_SVC);
        assert_eq!((w.call(&mut fill), fill.x[0]), (RETURNED, 65535));
        let baseline = w.region.descriptor_allocations();
        // Linux checks descriptor write access before importing the array:
        // EBADF (9) on a read end wins over invalid iovcnt (EINVAL, 22).
        let mut denied = syscall(66, reader, 0xdead0000, 1025, A_SVC);
        assert_eq!((w.call(&mut denied), denied.x[0] as i64), (RETURNED, -9));
        let headers = [0x100000u64, 1, 0x100000, 1]
            .into_iter()
            .flat_map(u64::to_ne_bytes)
            .collect::<Vec<_>>();
        w.mem.write(MM, 0x90000, &headers);
        let mut vector = syscall(66, writer, 0x90000, 2, A_SVC);
        assert_eq!(
            (w.call(&mut vector), vector.x[0] as i64),
            (RETURNED, linux::EAGAIN)
        );
        assert_eq!(w.region.descriptor_allocations(), baseline);
        // The aggregate two-byte write cannot publish a one-byte prefix.
        w.mem.map(MM, 0x200000, 65536);
        let mut read = syscall(SYS_READ, reader, 0x200000, 65536, A_SVC);
        assert_eq!((w.call(&mut read), read.x[0]), (RETURNED, 65535));
        w.mem.write(MM, 0x90ff0, &headers[..16]);
        for (address, count, errno) in [
            (0xdead0000, 1, -14),
            (0x90ff0, 2, -14),
            (0x90000, 1025, -22),
        ] {
            let mut f = syscall(66, writer, address, count, A_SVC);
            if count <= 1024 {
                assert_eq!(
                    (w.call(&mut f), f.x[0]),
                    (IpcServed::Forward, writer as u64)
                );
            } else {
                assert_eq!((w.call(&mut f), f.x[0] as i64), (RETURNED, errno));
            }
            assert_eq!(w.region.descriptor_allocations(), baseline);
        }
        let invalid_length = [0u64, 1u64 << 63]
            .into_iter()
            .flat_map(u64::to_ne_bytes)
            .collect::<Vec<_>>();
        w.mem.write(MM, 0x90000, &invalid_length);
        let mut f = syscall(66, writer, 0x90000, 1, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0] as i64), (RETURNED, -22));
        assert_eq!(w.region.descriptor_allocations(), baseline);
        let overflow = [0u64, i64::MAX as u64, 0, 1]
            .into_iter()
            .flat_map(u64::to_ne_bytes)
            .collect::<Vec<_>>();
        w.mem.write(MM, 0x90000, &overflow);
        let mut f = syscall(66, writer, 0x90000, 2, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0] as i64), (RETURNED, -14));
        assert_eq!(w.region.descriptor_allocations(), baseline);
        w.host_close(t, writer);
        let mut f = syscall(SYS_READ, reader, 0x200000, 1, A_SVC);
        assert_eq!(
            (w.call(&mut f), f.x[0]),
            (RETURNED, 0),
            "no leaked pin keeps the writer alive"
        );
    }

    #[test]
    fn el1_ipc_io_eventfd_counter_semaphore_and_saturation() {
        let mut w = world();
        let t = w.table(w.a_tid);
        let c = w.eventfd(t, 0, EventMode::Counter, NONBLOCK);
        let s = w.eventfd(t, 2, EventMode::Semaphore, NONBLOCK);
        w.mem.map(MM, 0x10000, PAGE);
        let rw = |w: &mut World, nr, fd, value: Option<u64>| {
            if let Some(v) = value {
                w.mem.write(MM, 0x10000, &v.to_ne_bytes());
            }
            let mut f = syscall(nr, fd, 0x10000, 16, A_SVC);
            assert_eq!(w.call(&mut f), RETURNED);
            f.x[0] as i64
        };
        assert_eq!(rw(&mut w, SYS_READ, c, None), linux::EAGAIN);
        assert_eq!(rw(&mut w, SYS_WRITE, c, Some(3)), 8);
        assert_eq!(rw(&mut w, SYS_WRITE, c, Some(4)), 8);
        assert_eq!(rw(&mut w, SYS_READ, c, None), 8);
        assert_eq!(w.mem.read(MM, 0x10000, 8), 7u64.to_ne_bytes());
        assert_eq!(rw(&mut w, SYS_READ, s, None), 8);
        assert_eq!(w.mem.read(MM, 0x10000, 8), 1u64.to_ne_bytes());
        assert_eq!(rw(&mut w, SYS_WRITE, c, Some(u64::MAX - 1)), 8);
        assert_eq!(rw(&mut w, SYS_WRITE, c, Some(1)), linux::EAGAIN);
        assert_eq!(host_calls(&w), 0);
    }

    /// A pipe gets its ring at its first write (Linux allocates pipe pages
    /// on demand). EL1 never provisions: a write to an unbacked pipe
    /// forwards unchanged before any effect, so the host provides the ring
    /// and performs the write; reads and EOF need no ring.
    #[test]
    fn el1_ipc_io_first_write_supplies_shared_storage_or_returns_enomem() {
        let mut w = world();
        let t = w.table(w.a_tid);
        let object = w.unbacked_pipe_object();
        let open = |w: &World, end, access| {
            w.host()
                .open(
                    t,
                    Fd(0),
                    Description::new(IpcBacking::Pipe { object, end }.encode(), access, NONBLOCK),
                    false,
                )
                .unwrap()
                .0
        };
        let r = open(&w, End::Reader, AccessMode::ReadOnly);
        let wfd = open(&w, End::Writer, AccessMode::WriteOnly);
        w.mem.map(MM, 0x10000, PAGE);
        w.mem.write(MM, 0x10000, b"ping");
        // Empty idle pipes need no backing. The first write supplies it in
        // ring even with no stocked extent, through the shared allocator.
        let mut f = syscall(SYS_READ, r, 0x10000, 4, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0] as i64), (RETURNED, linux::EAGAIN));
        assert_eq!(w.region.pipe_allocations(), 0);
        let mut f = syscall(SYS_WRITE, wfd, 0x10000, 4, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 4));
        let mut f = syscall(SYS_READ, r, 0x10000, 4, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 4));
        let mut held = Vec::new();
        loop {
            match w.region.provision_pipe_storage(65536, 16, &HostWait) {
                Ok(storage) => held.push(storage),
                Err(IpcError::Fd(FdError::NoMemory)) => break,
                error => panic!("unexpected allocation result: {error:?}"),
            }
        }
        let empty = w.unbacked_pipe_object();
        let write = w
            .host()
            .open(
                t,
                Fd(0),
                Description::new(
                    IpcBacking::Pipe {
                        object: empty,
                        end: End::Writer,
                    }
                    .encode(),
                    AccessMode::WriteOnly,
                    NONBLOCK,
                ),
                false,
            )
            .unwrap()
            .0;
        let mut f = syscall(SYS_WRITE, write, 0x10000, 4, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0] as i64), (RETURNED, -12));
        for mut storage in held {
            w.region
                .reclaim_pipe_storage(&mut storage, &HostWait)
                .unwrap();
        }
    }

    /// With stocked rings (the host keeps them provisioned), the first write
    /// of a fresh pipe is served in EL1: it takes a ring from the stock under
    /// the object lock, with no host exit. The stock only shrinks by that.
    #[test]
    fn el1_ipc_io_first_write_takes_a_stocked_ring_without_forwarding() {
        let mut w = world();
        let t = w.table(w.a_tid);
        for _ in 0..2 {
            let ring = w
                .region
                .provision_pipe_storage(65536, 16, &HostWait)
                .unwrap();
            assert_eq!(w.region.stock_ring(ring), Ok(()));
        }
        let object = w.unbacked_pipe_object();
        let open = |w: &World, end, access| {
            w.host()
                .open(
                    t,
                    Fd(0),
                    Description::new(IpcBacking::Pipe { object, end }.encode(), access, NONBLOCK),
                    false,
                )
                .unwrap()
                .0
        };
        let r = open(&w, End::Reader, AccessMode::ReadOnly);
        let wfd = open(&w, End::Writer, AccessMode::WriteOnly);
        w.mem.map(MM, 0x10000, PAGE);
        w.mem.write(MM, 0x10000, b"ping");
        let mut f = syscall(SYS_WRITE, wfd, 0x10000, 4, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 4), "served in EL1");
        let mut f = syscall(SYS_READ, r, 0x10000, 4, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 4));
        assert_eq!(host_calls(&w), 0);
        let mut g = w.region.lock(object, &HostWait).unwrap();
        assert!(g.pipe().unwrap().is_backed());
        drop(g);
        // One stocked ring is left; a third pipe takes it, a fourth forwards.
        let mut backed = 0;
        for _ in 0..2 {
            let other = w.unbacked_pipe_object();
            let mut g = w.region.lock(other, &HostWait).unwrap();
            backed += usize::from(g.provide_ring_from_stock().unwrap());
        }
        assert_eq!(backed, 1);
    }

    /// An EL1 holder's object section never waits on another vCPU, and the
    /// host resumes it to completion when a kick lands mid-section. So EL1
    /// waits for such a holder instead of turning a transfer that can
    /// complete into a host round trip (`object_busy_el1` in
    /// el1_ipc_pairs_blocking, n=8).
    #[test]
    fn el1_ipc_io_contended_object_lock_waits_for_its_holder_instead_of_forwarding() {
        let mut w = world();
        let t = w.table(w.a_tid);
        let (_r, wfd, object) = w.pipe(t, NONBLOCK);
        w.mem.map(MM, 0x10000, PAGE);
        w.mem.write(MM, 0x10000, b"ping");
        let region = w.region;
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let calling = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            let calling = &calling;
            s.spawn(move || {
                // EL1 on another vCPU, stopped far longer than any bounded
                // spin (a host kick mid-section): it releases only well after
                // the call started waiting (the green result waits for it
                // whatever the timing).
                let other_vcpu = region.for_el1_slot(5);
                let guard = other_vcpu.lock(object, &HostWait).unwrap();
                held_tx.send(()).unwrap();
                while !calling.load(Ordering::Acquire) {
                    core::hint::spin_loop();
                }
                for _ in 0..50_000_000u64 {
                    core::hint::spin_loop();
                }
                drop(guard);
            });
            held_rx.recv().unwrap();
            calling.store(true, Ordering::Release);
            assert_eq!(
                region.lock_holder(object),
                Some(carrick_el1_abi::ipc::IpcLockHolder::El1 { slot: 5 })
            );
            let mut f = syscall(SYS_WRITE, wfd, 0x10000, 4, A_SVC);
            assert_eq!(
                (w.call(&mut f), f.x[0]),
                (RETURNED, 4),
                "served once the holder releases"
            );
        });
        assert_eq!(host_calls(&w), 0);
        assert!(
            w.counters
                .ipc_leaves
                .iter()
                .all(|n| n.load(Ordering::Relaxed) == 0)
        );
    }

    /// A host thread may hold an object lock while it waits for this very
    /// vCPU to stop (a host copy into guest memory that needs every vCPU of
    /// the address space out), and a kick landing in EL1 is resumed there:
    /// waiting for a host holder past the bound deadlocks (an EL1 panic on
    /// the wait counter in `pipelargewrite`). EL1 leaves before any effect.
    #[test]
    fn el1_ipc_io_host_held_object_lock_forwards_instead_of_waiting_for_the_host() {
        let mut w = world();
        let t = w.table(w.a_tid);
        let (_r, wfd, object) = w.pipe(t, NONBLOCK);
        w.mem.map(MM, 0x10000, PAGE);
        w.mem.write(MM, 0x10000, b"ping");
        let region = w.region;
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let returned = std::sync::atomic::AtomicBool::new(false);
        let gave_up = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            let (returned, gave_up) = (&returned, &gave_up);
            s.spawn(move || {
                // Holds until EL1 leaves (as a host holder waiting for this
                // vCPU would); a bounded fallback keeps a red test finite.
                let guard = region.lock(object, &HostWait).unwrap();
                held_tx.send(()).unwrap();
                let mut spins = 0u64;
                while !returned.load(Ordering::Acquire) {
                    spins += 1;
                    if spins > 400_000_000 {
                        gave_up.store(true, Ordering::Release);
                        break;
                    }
                    core::hint::spin_loop();
                }
                drop(guard);
            });
            held_rx.recv().unwrap();
            let mut f = syscall(SYS_WRITE, wfd, 0x10000, 4, A_SVC);
            let before = f;
            let served = w.call(&mut f);
            returned.store(true, Ordering::Release);
            assert!(
                !gave_up.load(Ordering::Acquire),
                "EL1 waited for a host holder that waits for it"
            );
            assert_eq!(served, IpcServed::Forward);
            assert_eq!((f.x, f.elr), (before.x, before.elr), "no effect");
        });
        assert_eq!(
            w.counters.ipc_leaves[IpcLeave::ObjectBusyHost as usize].load(Ordering::Relaxed),
            1
        );
    }

    #[test]
    fn two_live_process_pipe_owner_wait_retains_exact_bytes_and_cursor() {
        pipe_owner_wait_with_peer(false);
    }

    #[test]
    fn two_live_process_pipe_owner_wait_returns_delivered_prefix_if_peer_drains() {
        pipe_owner_wait_with_peer(true);
    }

    fn pipe_owner_wait_with_peer(peer_drains: bool) {
        use crate::mm_portal::test_support::{IPA, Region, Tables, VA, nodes, residency};
        use crate::mm_portal::{GuestVa, MmError, MmPortal, TransferIntent};
        use carrick_core_abi::{
            PortalOwnerWait, ReservationMm, ReservationProtection, ReservationRange,
        };
        use core::num::NonZeroU64;
        let mut w = world_with_zone(TestZone::Carrier(Box::<Region>::default()));
        let a = w.table(w.a_tid);
        let (read, write, object) = w.pipe(a, BLOCK);
        let (sleep_read, _, _) = w.pipe(a, BLOCK);
        w.fork_table(a, 202);
        let pattern: Vec<u8> = (0..8192).map(|n| (n % 251) as u8).collect();
        w.mem.write(MM, 0x10000, &pattern);
        let mut send = syscall(SYS_WRITE, write, 0x10000, 8192, A_SVC);
        assert_eq!((w.call(&mut send), send.x[0]), (RETURNED, 8192));
        w.mem.map(MM, VA, 8192);
        w.mem.write(OTHER_MM, VA, &[0x99; 8192]);
        let other = syscall(SYS_READ, sleep_read, 0x10000, 1, B_SVC);
        w.queue(202, OTHER_MM, &other, B_SVC);

        // Attach a real reservation root to the already running MM, then use
        // its production transfer selector and real Gate notification source.
        let TestZone::Carrier(region) = &w.zone else {
            unreachable!()
        };
        let mm = ReservationMm::new(MM).unwrap();
        let index = w.zone.spaces.find(MM).unwrap();
        region
            .table()
            .publish(
                index.index(),
                mm,
                carrick_el1::memory::reservations::Layout {
                    heap: ReservationRange::new(4096, VA).unwrap(),
                    arena: ReservationRange::new(VA, VA + 0x1000_0000).unwrap(),
                    brk: 4096,
                    address_limit: u64::MAX,
                    data_limit: u64::MAX,
                    external_address_bytes: 0,
                    external_data_bytes: 0,
                },
            )
            .unwrap();
        let view = nodes(region);
        {
            let mut root = region
                .table()
                .lock_el1_resolved(index.index(), mm, &view, 0)
                .unwrap();
            root.import(
                ReservationRange::new(VA, VA + 8192).unwrap(),
                ReservationProtection::READ_WRITE,
                true,
            )
            .unwrap();
            root.finish_import().unwrap();
        }
        let portal = MmPortal::new(NonZeroU64::MIN, region.table(), &w.zone.spaces, &view);
        let handle = portal.admitted_handle(mm, 0).unwrap();
        w.zone
            .space_entry(NonZeroU64::new(MM).unwrap())
            .unwrap()
            .admit_notifications(handle.incarnation(), &HostWait, &|effects| {
                let _ = effects.defer_handbacks();
            })
            .unwrap();
        let portal = portal.with_zone(&w.zone).unwrap();
        let tables = Tables::new(
            TTBR_MM & carrick_sched_core::AARCH64_ROOT_ADDRESS_MASK,
            IPA,
            2,
        );
        let physical = residency();
        let mut raised = false;
        struct GatedUser<'a> {
            inner: User<'a>,
            check: &'a mut dyn FnMut(u64, usize) -> Result<(), PortalOwnerWait>,
            wait: Option<PortalOwnerWait>,
        }
        impl UserCopy for GatedUser<'_> {
            fn copy_in(&mut self, bytes: &mut [u8], at: u64) -> bool {
                self.inner.copy_in(bytes, at)
            }
            fn copy_out(&mut self, at: u64, bytes: &[u8]) -> bool {
                match (self.check)(at, bytes.len()) {
                    Ok(()) => self.inner.copy_out(at, bytes),
                    Err(wait) => {
                        self.wait = Some(wait);
                        false
                    }
                }
            }
            fn take_owner_wait(&mut self) -> Option<PortalOwnerWait> {
                self.wait.take()
            }
        }
        let mut frame = syscall(SYS_READ, read, VA, 8192, A_SVC);
        {
            let mut check = |at, len| {
                if at == VA + 4096 && !raised {
                    carrick_el1::substrate::sched::object_wait::space_access(&w.zone, SLOT)
                        .raise(index);
                    raised = true;
                }
                let mut phase = "begin";
                let result = portal
                    .begin(
                        handle,
                        GuestVa::new(at),
                        len as u64,
                        TransferIntent::UserWrite,
                        u32::from(SLOT.raw()),
                    )
                    .and_then(|transfer| {
                        phase = "select";
                        portal.select(
                            &transfer,
                            &tables.live(
                                &carrick_mmu_core::aarch64::descriptor_txn::CallerInvalidatesAsid,
                            ),
                            carrick_core::mm::transaction::SelectionVenues {
                                prepared: &mut carrick_el1::fault::NoopPreparedResolver,
                                cow: &mut carrick_el1::fault::NoopCowResolver,
                                residency: &physical,
                                slot: u32::from(SLOT.raw()),
                            },
                        )
                    });
                match result {
                    Ok(carrick_core::mm::transaction::TransferStep::Selected(_)) => Ok(()),
                    Err(MmError::Wait(wait)) => Err(wait),
                    other => panic!(
                        "{phase} at {at:#x}: expected selected bytes or exact owner dependency: {other:?}"
                    ),
                }
            };
            let mut user = GatedUser {
                inner: User {
                    task: &w.task,
                    mem: &w.mem,
                },
                check: &mut check,
                wait: None,
            };
            let mut sched = Sched {
                handoff: None,
                zone: &w.zone,
                slot: SLOT,
                task: &w.task,
                cpu: &mut w.cpu,
                user: &HardwareUserWord,
                counters: w.counters,
            };
            let venue = IpcVenue {
                region: *w.region,
                tables: &w.tables,
            };
            assert_eq!(
                serve_ipc(&mut sched, &mut frame, &venue, &mut user),
                SWITCHED,
                "an owner refusal after a delivered page must park with its cursor"
            );
        }
        drop(view);
        assert_eq!(w.mem.read(MM, VA, 4096), pattern[..4096]);
        assert_eq!(
            w.region
                .lock(object, &HostWait)
                .unwrap()
                .pipe()
                .unwrap()
                .unread_bytes(),
            4096
        );
        // The second live process releases the MM dependency; its own mapping
        // at the same VA must remain untouched. It then parks so A can resume.
        if peer_drains {
            w.mem.map(OTHER_MM, 0x12000, 4096);
            let mut peer_read = syscall(SYS_READ, read, 0x12000, 4096, B_SVC);
            assert_eq!((w.call(&mut peer_read), peer_read.x[0]), (RETURNED, 4096));
            assert_eq!(w.mem.read(OTHER_MM, 0x12000, 4096), pattern[4096..]);
        }
        carrick_el1::substrate::sched::object_wait::space_access(&w.zone, SLOT).lower(index);
        frame = other;
        assert_eq!(w.call(&mut frame), SWITCHED);
        reenter(&mut frame, A_SVC);
        let delivered = if peer_drains { 4096 } else { 8192 };
        assert_eq!((w.call(&mut frame), frame.x[0]), (RETURNED, delivered));
        assert_eq!(
            w.mem.read(MM, VA, delivered as usize),
            pattern[..delivered as usize]
        );
        if peer_drains {
            assert_eq!(w.mem.read(MM, VA + 4096, 4096), [0; 4096]);
        }
        assert_eq!(w.mem.read(OTHER_MM, VA, 8192), [0x99; 8192]);
        assert_eq!(
            w.region
                .lock(object, &HostWait)
                .unwrap()
                .pipe()
                .unwrap()
                .unread_bytes(),
            0
        );
    }

    #[test]
    fn resumed_pipe_read_copy_refusal_preserves_the_byte_and_operation() {
        let mut w = world();
        let a = w.table(w.a_tid);
        let (read, write, object) = w.pipe(a, BLOCK);
        let (other_read, _, _) = w.pipe(a, BLOCK);
        w.fork_table(a, 202);
        let address = 0x300000; // Destination cannot be authorized on resumption.
        w.mem.write(OTHER_MM, 0x10000, &[7]);
        let b_write = syscall(SYS_WRITE, write, 0x10000, 1, B_SVC);
        w.queue(202, OTHER_MM, &b_write, B_SVC);
        let mut frame = syscall(SYS_READ, read, address, 1, A_SVC);
        assert_eq!(w.call(&mut frame), SWITCHED, "A parks on the empty pipe");
        frame = b_write;
        assert_eq!((w.call(&mut frame), frame.x[0]), (RETURNED, 1));
        let mut resume = syscall(SYS_READ, other_read, 0x10000, 1, B_SVC);
        assert_eq!(w.call(&mut resume), SWITCHED, "B parks; A resumes");
        reenter(&mut resume, A_SVC);
        assert_eq!(
            w.call(&mut resume),
            IpcServed::Handback,
            "a copy refusal is not EOF; retain the exact resumed operation"
        );
        let operation = handed_back(&w, &resume);
        assert_eq!(operation.handback, IpcHandback::Continue);
        assert_eq!(operation.progress.written, 0);
        assert_eq!(operation.orig_x0, read as u64);
        assert_eq!(operation.nr, SYS_READ as u32);
        assert_eq!(
            w.region
                .lock(object, &HostWait)
                .unwrap()
                .pipe()
                .unwrap()
                .unread_bytes(),
            1,
            "undelivered byte remains available to the retained read"
        );
    }

    #[test]
    fn poll_readiness_uses_ipc_objects_and_exact_file_table() {
        use crate::file_table::{
            LINUX_POLLHUP, LINUX_POLLIN, LINUX_POLLNVAL, LINUX_POLLOUT, PollFd, resolve_poll,
        };
        let mut w = world();
        let a = w.table(w.a_tid);
        let (read, write, _) = w.pipe(a, BLOCK);
        let event = w.eventfd(a, 5, EventMode::Counter, BLOCK);
        let (epoll, _) = zone_epoll(&w, a, event, 7);
        let b = w.fork_table(a, 202);
        let mut fds = [
            PollFd {
                fd: read,
                events: LINUX_POLLIN,
                revents: -1,
            },
            PollFd {
                fd: event,
                events: LINUX_POLLIN | LINUX_POLLOUT,
                revents: -1,
            },
            PollFd {
                fd: -1,
                events: LINUX_POLLIN,
                revents: -1,
            },
            PollFd {
                fd: epoll,
                events: crate::file_table::LINUX_POLLRDNORM,
                revents: -1,
            },
            PollFd {
                fd: 60,
                events: 0,
                revents: -1,
            },
        ];
        let table = w.task.linux.file_table.load(Ordering::Acquire);
        assert_eq!(
            resolve_poll(&[], &[], &[], Some(&w.venue()), table, &mut fds),
            Some(3)
        );
        assert_eq!(
            fds.map(|fd| fd.revents),
            [
                0,
                LINUX_POLLIN | LINUX_POLLOUT,
                0,
                crate::file_table::LINUX_POLLRDNORM,
                LINUX_POLLNVAL
            ]
        );
        w.host_close(a, write);
        w.host_close(b, write);
        fds[0].events = 0;
        assert_eq!(
            resolve_poll(&[], &[], &[], Some(&w.venue()), table, &mut fds),
            Some(4)
        );
        assert_eq!(fds[0].revents, LINUX_POLLHUP);
        assert_eq!(
            resolve_poll(&[], &[], &[], Some(&w.venue()), 9999, &mut fds),
            Some(4)
        );
        assert_eq!(
            fds[0].revents, LINUX_POLLNVAL,
            "another file table cannot borrow this mapping"
        );
    }

    #[test]
    fn native_resumed_eventfd_fault_keeps_counter_and_releases_pin() {
        let mut w = world();
        let a = w.table(w.a_tid);
        let event = w.eventfd(a, 0, EventMode::Counter, BLOCK);
        let (other_read, _, _) = w.pipe(a, BLOCK);
        let b = w.fork_table(a, 202);
        let backing = w.host().get(a, Fd(event)).unwrap().backing;
        let Some(IpcBacking::EventFd { object }) = IpcBacking::decode(backing) else {
            unreachable!()
        };
        w.mem.write(OTHER_MM, 0x10000, &7u64.to_ne_bytes());
        let b_write = syscall(SYS_WRITE, event, 0x10000, 8, B_SVC);
        w.queue(202, OTHER_MM, &b_write, B_SVC);
        let mut frame = syscall(SYS_READ, event, 0x300000, 8, A_SVC);
        assert_eq!(w.call_with_owner(&mut frame, true), SWITCHED);
        frame = b_write;
        assert_eq!((w.call(&mut frame), frame.x[0]), (RETURNED, 8));
        frame = syscall(SYS_READ, other_read, 0x10000, 1, B_SVC);
        assert_eq!(w.call(&mut frame), SWITCHED);
        reenter(&mut frame, A_SVC);
        assert_eq!(w.call_with_owner(&mut frame, true), RETURNED);
        assert_eq!(frame.x[0] as i64, -14);
        assert_eq!(frame.x[8], SYS_READ as u64);
        assert_eq!(
            w.region
                .lock(object, &HostWait)
                .unwrap()
                .eventfd()
                .unwrap()
                .value(),
            7
        );
        w.host_close(a, event);
        w.host_close(b, event);
        assert!(
            w.region.lock(object, &HostWait).is_err(),
            "no operation pin retains the closed eventfd"
        );
    }

    /// Inject physical refusal through the production native classifier, or
    /// a held page whose hardware copy still refuses. Drive the real loop.
    fn refused_preparation_read(
        prefix: usize,
        error: Option<crate::native_process_runtime::NativeProcessError>,
    ) {
        use crate::native_process_runtime::host_test_support::{
            deliver_copyout_with_error, deliver_held,
        };
        use carrick_core::mm::transaction::{CopyoutDelivery, CopyoutRequest};
        use carrick_el1::substrate::file::CopyoutSource;
        use carrick_sched_core::object_wait::OperationToken;
        let mut w = world();
        let table = w.table(w.a_tid);
        let (read, write, object) = w.pipe(table, BLOCK);
        let pattern: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
        w.mem.write(MM, 0x10000, &pattern);
        let mut frame = syscall(SYS_WRITE, write, 0x10000, 8192, A_SVC);
        assert_eq!((w.call(&mut frame), frame.x[0]), (RETURNED, 8192));
        w.mem.map(MM, 0x20000, 8192);
        struct Refused<'a> {
            inner: User<'a>,
            boundary: u64,
            request: Option<CopyoutRequest>,
            error: Option<crate::native_process_runtime::NativeProcessError>,
            preparations: usize,
        }
        impl UserCopy for Refused<'_> {
            fn copy_in(&mut self, dst: &mut [u8], src: u64) -> bool {
                self.inner.copy_in(dst, src)
            }
            fn copy_out(&mut self, at: u64, bytes: &[u8]) -> bool {
                if at < self.boundary {
                    return self.inner.copy_out(at, bytes);
                }
                self.request = Some(CopyoutRequest {
                    address: carrick_guest_arch::UserVa::new(at),
                    len: carrick_guest_arch::GuestLen::new(bytes.len() as u64),
                });
                false
            }
            fn take_copyout_refusal(&mut self) -> Option<CopyoutRequest> {
                self.request.take()
            }
            fn deliver_copyout(
                &mut self,
                request: CopyoutRequest,
                operation: OperationToken,
                source: &mut CopyoutSource<'_>,
            ) -> CopyoutDelivery {
                self.preparations += 1;
                assert_eq!(self.preparations, 1, "delivery repeated without progress");
                match self.error {
                    None => deliver_held(request, operation, source, &mut |_, _| false),
                    Some(error) => deliver_copyout_with_error(request, operation, error),
                }
            }
        }
        frame = syscall(SYS_READ, read, 0x20000, 8192, A_SVC);
        if prefix == 0 {
            // Terminal custody needs a real selected scheduler record, just
            // as it does for a native process in production.
            w.queue(w.a_tid, MM, &frame, A_SVC);
            assert!(
                w.zone
                    .switch_in(SLOT, &carrick_sched_core::OwedPasses::new())
                    .is_some()
            );
            // switch_in_full selects the record; the executor normally
            // publishes its identity into CurrentTask before dispatch.
            w.task.linux.file_table.store(w.a_tid, Ordering::Relaxed);
            w.map.publish(w.a_tid, table.to_raw()).unwrap();
        }
        {
            let mut user = Refused {
                inner: User {
                    task: &w.task,
                    mem: &w.mem,
                },
                boundary: 0x20000 + prefix as u64,
                request: None,
                error,
                preparations: 0,
            };
            let mut sched = Sched {
                handoff: None,
                zone: &w.zone,
                slot: SLOT,
                task: &w.task,
                cpu: &mut w.cpu,
                user: &HardwareUserWord,
                counters: w.counters,
            };
            let venue = IpcVenue {
                region: *w.region,
                tables: &w.tables,
            };
            assert_eq!(
                serve_ipc_with_signals(
                    &mut sched,
                    &mut frame,
                    &venue,
                    &mut user,
                    true,
                    &mut || false,
                )
                .0,
                RETURNED
            );
            assert_eq!(user.preparations, 1);
        }
        assert_eq!(frame.x[0] as i64, prefix as i64, "delivered prefix lost");
        assert_eq!(w.mem.read(MM, 0x20000, prefix), pattern[..prefix]);
        assert_eq!(
            w.region
                .lock(object, &HostWait)
                .unwrap()
                .pipe()
                .unwrap()
                .unread_bytes(),
            (8192 - prefix)
        );
        frame = syscall(SYS_READ, read, 0x20000, (8192 - prefix) as u64, A_SVC);
        assert_eq!(
            (w.call_with_owner(&mut frame, true), frame.x[0]),
            (RETURNED, (8192 - prefix) as u64)
        );
        assert_eq!(w.mem.read(MM, 0x20000, 8192 - prefix), pattern[prefix..]);
        w.host_close(table, read);
        w.host_close(table, write);
        assert!(
            w.region.lock(object, &HostWait).is_err(),
            "operation pin leaked"
        );
    }

    #[test]
    fn native_pipe_second_granule_busy_returns_prefix_and_preserves_suffix() {
        refused_preparation_read(
            4096,
            Some(crate::native_process_runtime::NativeProcessError::Busy),
        );
    }

    #[test]
    fn native_pipe_refusal_inside_the_hold_returns_prefix() {
        refused_preparation_read(4096, None);
    }

    /// What stands between a read's first copy and its bytes.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Contention {
        /// The owner answers the delivery Busy.
        Busy,
        /// The page is held, but a host borrow holds the object.
        HeldThenHostBusy,
        /// A sibling's fork write-protects the page again whenever its owner
        /// does not hold it, so no direct copy ever lands (#4374).
        TakenBackWheneverReleased,
    }

    /// One refused output, an owned yield, then the same operation completes.
    /// A hold that met host contention also requires a fresh delivery.
    fn zero_progress_read_recovers(event: bool, contention: Contention) {
        use crate::native_process_runtime::host_test_support::{
            deliver_copyout_with_error, deliver_held,
        };
        use carrick_core::mm::transaction::{CopyoutDelivery, CopyoutRequest};
        use carrick_el1::substrate::file::CopyoutSource;
        use carrick_sched_core::object_wait::OperationToken;
        let mut w = world();
        let table = w.table(w.a_tid);
        let (read, write, object, bytes) = if event {
            let fd = w.eventfd(table, 7, EventMode::Counter, BLOCK);
            let backing = w.host().get(table, Fd(fd)).unwrap().backing;
            let Some(IpcBacking::EventFd { object }) = IpcBacking::decode(backing) else {
                unreachable!()
            };
            (fd, None, object, 7u64.to_ne_bytes().to_vec())
        } else {
            let (read, write, object) = w.pipe(table, BLOCK);
            let bytes: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
            w.mem.write(MM, 0x10000, &bytes);
            let mut frame = syscall(SYS_WRITE, write, 0x10000, 8192, A_SVC);
            assert_eq!((w.call(&mut frame), frame.x[0]), (RETURNED, 8192));
            (read, Some(write), object, bytes)
        };
        w.mem.map(MM, 0x20000, bytes.len() as u64);
        let mut frame = syscall(SYS_READ, read, 0x20000, bytes.len() as u64, A_SVC);
        w.queue(w.a_tid, MM, &frame, A_SVC);
        assert!(
            w.zone
                .switch_in(SLOT, &carrick_sched_core::OwedPasses::new())
                .is_some()
        );
        w.task.linux.file_table.store(w.a_tid, Ordering::Relaxed);
        w.map.publish(w.a_tid, table.to_raw()).unwrap();
        struct Contended<'a> {
            inner: User<'a>,
            region: IpcRegion<'a>,
            object: IpcObjectHandle,
            request: Option<CopyoutRequest>,
            held: Option<carrick_el1_abi::ipc::IpcObjectGuard<'a>>,
            contention: Contention,
            allowed: bool,
            preparations: usize,
            yields: usize,
        }
        impl UserCopy for Contended<'_> {
            fn copy_in(&mut self, dst: &mut [u8], at: u64) -> bool {
                self.inner.copy_in(dst, at)
            }
            fn copy_out(&mut self, at: u64, bytes: &[u8]) -> bool {
                if self.allowed {
                    return self.inner.copy_out(at, bytes);
                }
                self.request = Some(CopyoutRequest {
                    address: carrick_guest_arch::UserVa::new(at),
                    len: carrick_guest_arch::GuestLen::new(bytes.len() as u64),
                });
                false
            }
            fn take_copyout_refusal(&mut self) -> Option<CopyoutRequest> {
                self.request.take()
            }
            fn deliver_copyout(
                &mut self,
                request: CopyoutRequest,
                operation: OperationToken,
                source: &mut CopyoutSource<'_>,
            ) -> CopyoutDelivery {
                assert!(self.region.lock_holder(self.object).is_none());
                self.preparations += 1;
                if self.contention == Contention::Busy && self.preparations == 1 {
                    return deliver_copyout_with_error(
                        request,
                        operation,
                        crate::native_process_runtime::NativeProcessError::Busy,
                    );
                }
                if self.contention == Contention::HeldThenHostBusy && self.preparations == 1 {
                    self.held = Some(self.region.lock(self.object, &HostWait).unwrap());
                }
                assert!(
                    self.preparations <= 3,
                    "delivery repeated without a new dependency"
                );
                deliver_held(request, operation, source, &mut |at, bytes| {
                    self.inner.copy_out(at, bytes)
                })
            }
            fn yield_owned_operation(
                &mut self,
                operation: OperationToken,
            ) -> carrick_core::mm::transaction::OwnedOperationYield {
                self.yields += 1;
                assert_eq!(self.yields, 1, "contention must cross the owned yield once");
                drop(self.held.take());
                assert!(self.region.lock_holder(self.object).is_none());
                let token = from_sched_token(operation).unwrap();
                let op = self.region.operation(&token).unwrap();
                assert_eq!(op.progress.written, 0);
                let mut guard = self.region.lock(self.object, &HostWait).unwrap();
                if op.kind == IpcOpKind::EventFdRead {
                    assert_eq!(guard.eventfd().unwrap().value(), 7);
                } else {
                    assert_eq!(guard.pipe().unwrap().unread_bytes(), 8192);
                }
                drop(guard);
                self.allowed = self.contention != Contention::HeldThenHostBusy;
                carrick_core::mm::transaction::OwnedOperationYield::Ready(
                    to_sched_token(token).unwrap(),
                )
            }
        }
        {
            let mut user = Contended {
                inner: User {
                    task: &w.task,
                    mem: &w.mem,
                },
                region: *w.region,
                object,
                request: None,
                held: None,
                contention,
                allowed: false,
                preparations: 0,
                yields: 0,
            };
            let mut sched = Sched {
                handoff: None,
                zone: &w.zone,
                slot: SLOT,
                task: &w.task,
                cpu: &mut w.cpu,
                user: &HardwareUserWord,
                counters: w.counters,
            };
            let venue = IpcVenue {
                region: *w.region,
                tables: &w.tables,
            };
            assert_eq!(
                serve_ipc_with_signals(
                    &mut sched,
                    &mut frame,
                    &venue,
                    &mut user,
                    true,
                    &mut || false,
                )
                .0,
                RETURNED
            );
            let (yields, deliveries) = match contention {
                // The rerun delivers through the hold it was refused.
                Contention::Busy => (1, 2),
                Contention::HeldThenHostBusy => (1, 3),
                // One hold for each page of output.
                Contention::TakenBackWheneverReleased => (0, if event { 1 } else { 2 }),
            };
            assert_eq!((user.yields, user.preparations), (yields, deliveries));
        }
        assert_eq!(frame.x[0], bytes.len() as u64);
        assert_eq!(w.mem.read(MM, 0x20000, bytes.len()), bytes);
        let mut guard = w.region.lock(object, &HostWait).unwrap();
        if event {
            assert_eq!(guard.eventfd().unwrap().value(), 0);
        } else {
            assert_eq!(guard.pipe().unwrap().unread_bytes(), 0);
        }
        drop(guard);
        let current = w.zone.slot(SLOT).current().unwrap();
        assert!(!w.zone.record(current).has_object_operation());
        w.host_close(table, read);
        if let Some(write) = write {
            w.host_close(table, write);
        }
        assert!(
            w.region.lock(object, &HostWait).is_err(),
            "operation pin leaked"
        );
    }

    mod serial_host {
        use super::*;

        // Isolate the fatal sink and bound every child, including recovery
        // controls: a regression must fail instead of hanging the test runner.
        fn preparation_child(test: &str, fatal: bool, run: fn()) {
            use wait_timeout::ChildExt;
            const CHILD: &str = "CARRICK_IPC_PREPARATION_FATAL_CHILD";
            if std::env::var(CHILD).ok().as_deref() == Some(test) {
                carrick_fatal::set_hook(|domain, _| {
                    assert_eq!(domain, "el1::entry_completion");
                    std::process::exit(86);
                });
                run();
                return;
            }
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", test, "--nocapture"])
                .env(CHILD, test)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let timed_out = child
                .wait_timeout(std::time::Duration::from_secs(10))
                .unwrap()
                .is_none();
            if timed_out {
                child.kill().unwrap();
            }
            let output = child.wait_with_output().unwrap();
            assert!(
                !timed_out,
                "copyout preparation child exceeded 10 seconds and was killed"
            );
            assert_eq!(
                output.status.code(),
                Some(if fatal { 86 } else { 0 }),
                "{}",
                std::string::String::from_utf8_lossy(&output.stderr)
            );
            if fatal {
                assert!(
                    std::string::String::from_utf8_lossy(&output.stderr).contains("EntryBinding")
                );
            }
        }

        #[test]
        fn native_pipe_zero_progress_busy_yields_then_delivers_all_bytes() {
            preparation_child(
                "ipc::tests::serial_host::native_pipe_zero_progress_busy_yields_then_delivers_all_bytes",
                false,
                || zero_progress_read_recovers(false, Contention::Busy),
            );
        }
        #[test]
        fn native_eventfd_zero_progress_busy_yields_then_delivers_counter() {
            preparation_child(
                "ipc::tests::serial_host::native_eventfd_zero_progress_busy_yields_then_delivers_counter",
                false,
                || zero_progress_read_recovers(true, Contention::Busy),
            );
        }
        #[test]
        fn native_copyout_host_yield_delivers_through_a_fresh_hold() {
            preparation_child(
                "ipc::tests::serial_host::native_copyout_host_yield_delivers_through_a_fresh_hold",
                false,
                || zero_progress_read_recovers(false, Contention::HeldThenHostBusy),
            );
        }
        /// #4374: two threads, one reading and one forking, reach this
        /// ordinarily, so it cannot end the run.
        #[test]
        fn native_pipe_page_protected_again_after_its_preparation_still_delivers() {
            preparation_child(
                "ipc::tests::serial_host::native_pipe_page_protected_again_after_its_preparation_still_delivers",
                false,
                || zero_progress_read_recovers(false, Contention::TakenBackWheneverReleased),
            );
        }
        #[test]
        fn native_eventfd_page_protected_again_after_its_preparation_still_delivers() {
            preparation_child(
                "ipc::tests::serial_host::native_eventfd_page_protected_again_after_its_preparation_still_delivers",
                false,
                || zero_progress_read_recovers(true, Contention::TakenBackWheneverReleased),
            );
        }
        #[test]
        fn native_pipe_refusal_inside_the_hold_fails_closed() {
            preparation_child(
                "ipc::tests::serial_host::native_pipe_refusal_inside_the_hold_fails_closed",
                true,
                || refused_preparation_read(0, None),
            );
        }
        #[test]
        fn native_pipe_zero_progress_stale_fails_closed() {
            preparation_child(
                "ipc::tests::serial_host::native_pipe_zero_progress_stale_fails_closed",
                true,
                || {
                    refused_preparation_read(
                        0,
                        Some(crate::native_process_runtime::NativeProcessError::Stale),
                    )
                },
            );
        }
        #[test]
        fn native_pipe_zero_progress_quarantined_fails_closed() {
            preparation_child(
                "ipc::tests::serial_host::native_pipe_zero_progress_quarantined_fails_closed",
                true,
                || {
                    refused_preparation_read(
                        0,
                        Some(crate::native_process_runtime::NativeProcessError::Quarantined),
                    )
                },
            );
        }
    }

    #[test]
    fn native_structural_refusals_retire_without_host_handback() {
        use carrick_core_abi::service::ServiceOrigin;
        struct Caller<'a> {
            inner: User<'a>,
            origin: ServiceOrigin,
        }
        impl UserCopy for Caller<'_> {
            fn service_origin(&self) -> ServiceOrigin {
                self.origin
            }
            fn copy_in(&mut self, dst: &mut [u8], va: u64) -> bool {
                self.inner.copy_in(dst, va)
            }
            fn copy_out(&mut self, va: u64, src: &[u8]) -> bool {
                self.inner.copy_out(va, src)
            }
        }
        for origin in [ServiceOrigin::Initial, ServiceOrigin::Descendant] {
            for why in [
                IpcLeave::FlagsRefused,
                IpcLeave::TransferRefused,
                IpcLeave::ObjectBusy,
                IpcLeave::ParkRefused,
            ] {
                let mut w = world();
                let table = w.table(w.a_tid);
                let fd = w.eventfd(table, 7, EventMode::Counter, BLOCK);
                let backing = w.host().get(table, Fd(fd)).unwrap().backing;
                let Some(IpcBacking::EventFd { object }) = IpcBacking::decode(backing) else {
                    unreachable!()
                };
                let mut frame = syscall(SYS_READ, fd, 0x10000, 8, A_SVC);
                let venue = IpcVenue {
                    region: *w.region,
                    tables: &w.tables,
                };
                {
                    let mut sched = Sched {
                        handoff: None,
                        zone: &w.zone,
                        slot: SLOT,
                        task: &w.task,
                        cpu: &mut w.cpu,
                        user: &HardwareUserWord,
                        counters: w.counters,
                    };
                    let mut user = Caller {
                        inner: User {
                            task: &w.task,
                            mem: &w.mem,
                        },
                        origin,
                    };
                    let Admission::Admitted(token, op) =
                        admit(&mut sched, &frame, &venue, &mut user)
                    else {
                        panic!("the eventfd read must own an operation")
                    };
                    assert!(matches!(
                        bail(
                            &mut sched, &mut frame, token, &op, true, &venue, why, &mut user, true
                        ),
                        Ok(RETURNED)
                    ));
                    assert_eq!(frame.x[8], SYS_READ as u64);
                    assert_eq!(frame.x[0] as i64, -38);
                    assert_eq!(w.counters.refused[SYS_READ].load(Ordering::Relaxed), 1);
                    assert_eq!(
                        w.counters.refused_child[SYS_READ].load(Ordering::Relaxed),
                        u64::from(origin == ServiceOrigin::Descendant)
                    );
                    assert_eq!(
                        w.counters.venue_refused[SYS_READ].load(Ordering::Relaxed),
                        0
                    );
                }
                w.host_close(table, fd);
                assert!(
                    w.region.lock(object, &HostWait).is_err(),
                    "the operation pin leaked"
                );
            }
        }
    }

    #[test]
    fn native_resumed_read_fault_retires_operation_and_endpoint_pin() {
        let mut w = world();
        let a = w.table(w.a_tid);
        let (read, write, object) = w.pipe(a, BLOCK);
        let (other_read, _, _) = w.pipe(a, BLOCK);
        let b = w.fork_table(a, 202);
        w.mem.write(OTHER_MM, 0x10000, &[7]);
        let b_write = syscall(SYS_WRITE, write, 0x10000, 1, B_SVC);
        w.queue(202, OTHER_MM, &b_write, B_SVC);
        let mut frame = syscall(SYS_READ, read, 0x300000, 1, A_SVC);
        assert_eq!(w.call_with_owner(&mut frame, true), SWITCHED);
        frame = b_write;
        assert_eq!((w.call(&mut frame), frame.x[0]), (RETURNED, 1));
        frame = syscall(SYS_READ, other_read, 0x10000, 1, B_SVC);
        assert_eq!(w.call(&mut frame), SWITCHED);
        reenter(&mut frame, A_SVC);
        assert_eq!(w.call_with_owner(&mut frame, true), RETURNED);
        assert_eq!(frame.x[0] as i64, -14);
        assert_eq!(frame.x[8], SYS_READ as u64);
        assert_eq!(
            w.region
                .lock(object, &HostWait)
                .unwrap()
                .pipe()
                .unwrap()
                .unread_bytes(),
            1
        );
        let current = w.zone.slot(SLOT).current().unwrap();
        assert!(!w.zone.record(current).has_object_operation());
        // Closing every numeric reader must retire the endpoint. A leaked
        // operation pin would keep it alive and incorrectly accept this write.
        w.host_close(a, read);
        w.host_close(b, read);
        w.mem.write(MM, 0x10000, &[9]);
        frame = syscall(SYS_WRITE, write, 0x10000, 1, A_SVC);
        assert_eq!(w.call_with_owner(&mut frame, true), RETURNED);
        assert_eq!(frame.x[0] as i64, -32);
    }

    #[test]
    fn el1_ipc_io_copy_faults_forward_before_effects_and_keep_prefixes() {
        let mut w = world();
        let t = w.table(w.a_tid);
        let (r, wfd, object) = w.pipe(t, BLOCK);
        let e = w.eventfd(t, 5, EventMode::Counter, NONBLOCK);
        let unread = |w: &World| {
            let mut g = w.region.lock(object, &HostWait).unwrap();
            g.pipe().unwrap().unread_bytes()
        };
        // Write from an unmapped buffer: forwarded unchanged, nothing staged.
        let mut f = syscall(SYS_WRITE, wfd, 0x300000, 100, A_SVC);
        let before = f;
        assert_eq!(w.call(&mut f), IpcServed::Forward);
        assert_eq!((f.x, f.elr), (before.x, before.elr));
        assert_eq!(unread(&w), 0);
        w.mem.write(MM, 0x100000, &[1; 8192]);
        let mut f = syscall(SYS_WRITE, wfd, 0x100000, 8192, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 8192));
        // Read into an unmapped buffer: forwarded, the pipe keeps its bytes.
        let mut f = syscall(SYS_READ, r, 0x300000, 8192, A_SVC);
        assert_eq!(w.call(&mut f), IpcServed::Forward);
        assert_eq!(unread(&w), 8192);
        // Read whose second page is unmapped: the delivered prefix only.
        w.mem.map(MM, 0x400000, PAGE);
        let mut f = syscall(SYS_READ, r, 0x400000, 8192, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 4096));
        assert_eq!(unread(&w), 4096);
        // An eventfd read whose copyout faults drains nothing.
        let mut f = syscall(SYS_READ, e, 0x300000, 8, A_SVC);
        assert_eq!(w.call(&mut f), IpcServed::Forward);
        let mut f = syscall(SYS_READ, e, 0x400000, 8, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 8));
        assert_eq!(w.mem.read(MM, 0x400000, 8), 5u64.to_ne_bytes());
        // A blocking write faulting after progress hands its continuation
        // to the host: the published prefix stays, nothing is replayed.
        let mut f = syscall(SYS_READ, r, 0x400000, 4096, A_SVC);
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 4096));
        w.mem.write(MM, 0x500000, &[9; 4096]);
        let mut f = syscall(SYS_WRITE, wfd, 0x500000, 8192, A_SVC);
        let before = f;
        assert_eq!(w.call(&mut f), IpcServed::Handback);
        assert_eq!(f.x[8], IPC_HANDBACK_NR);
        assert_eq!(
            f.x[1..8],
            before.x[1..8],
            "only x0 and x8 carry the handback"
        );
        let op = handed_back(&w, &f);
        assert_eq!(
            (op.kind, op.progress.written, op.progress.len, op.handback),
            (IpcOpKind::PipeWrite, 4096, 8192, IpcHandback::Continue)
        );
        assert_eq!((op.orig_x0, op.nr), (before.x[0], SYS_WRITE as u32));
        assert_eq!(unread(&w), 4096);
        assert_eq!(
            w.counters
                .forwarded
                .iter()
                .map(|c| c.load(Ordering::Relaxed))
                .sum::<u64>(),
            0
        );
    }

    #[test]
    fn el1_ipc_io_host_backed_descriptions_forward_unchanged() {
        let mut w = world();
        let t = w.table(w.a_tid);
        let token = carrick_el1_abi::ipc::HostResourceToken::new(77).unwrap();
        let fd = w
            .host()
            .open(
                t,
                Fd(0),
                Description::new(
                    IpcBacking::Host(token).encode(),
                    AccessMode::ReadWrite,
                    BLOCK,
                ),
                false,
            )
            .unwrap();
        let mut f = syscall(SYS_READ, fd.0, 0x10000, 4, A_SVC);
        let before = f;
        assert_eq!(w.call(&mut f), IpcServed::Forward);
        assert_eq!(f.x, before.x);
        // A task with no published table is not served at all.
        w.map.withdraw(5);
        assert_eq!(w.call(&mut f), IpcServed::Forward);
    }

    /// A blocks reading, B (another process, same user VA) runs in the
    /// guest, the host closes A's fd and reuses its number, B writes and
    /// blocks; A resumes through its operation token, not its fd number.
    #[test]
    fn el1_ipc_io_blocked_read_resumes_by_token_after_fd_reuse() {
        let mut w = world();
        let a = w.table(w.a_tid);
        let (r, wfd, _) = w.pipe(a, BLOCK);
        let (r2, _w2, _) = w.pipe(a, BLOCK);
        w.fork_table(a, 202);
        let va = 0x7000;
        w.mem.map(MM, va, PAGE);
        w.mem.write(OTHER_MM, va, b"data");
        let b_write = syscall(SYS_WRITE, wfd, va, 4, B_SVC);
        w.queue(202, OTHER_MM, &b_write, B_SVC);
        // Harness statics allocate on first lock (macOS); not kernel work.
        carrick_test_support::guest_user::warm();
        let allocs = allocations();
        let mut f = syscall(SYS_READ, r, va, 16, A_SVC);
        let a_regs = f.x;
        assert_eq!(w.call(&mut f), SWITCHED, "A parks, B runs");
        assert_eq!(w.task.mm.key.load(Ordering::Relaxed), OTHER_MM);
        // The host closes A's fd and the number is reused.
        assert_eq!(w.host().close(a, Fd(r)), Ok(None), "A's pin keeps it");
        let reused = w.eventfd(a, 42, EventMode::Counter, BLOCK);
        assert_eq!(reused, r);
        // B returns from the futex wait it was queued from, then writes.
        assert_eq!(f.elr, B_SVC);
        f = b_write;
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 4), "B writes");
        // B blocks on another empty pipe: the vCPU goes back to A.
        let mut g = syscall(SYS_READ, r2, va, 16, B_SVC);
        assert_eq!(w.call(&mut g), SWITCHED);
        assert_eq!(g.x, a_regs, "A's original arguments");
        reenter(&mut g, A_SVC);
        let served = w.call(&mut g);
        let allocated = allocations() - allocs;
        assert_eq!((served, g.x[0]), (RETURNED, 4));
        assert_eq!(w.mem.read(MM, va, 4), b"data");
        assert_eq!(w.task.mm.key.load(Ordering::Relaxed), MM);
        assert_eq!(allocated, 0, "no allocation for admitted I/O");
        assert_eq!(host_calls(&w), 0, "no host exit or adapter call");
        assert_eq!(w.zone.counters.el1_parks.load(Ordering::Relaxed), 2);
        assert_eq!(g.elr, A_SVC + 4, "completed read returns past its SVC");
        let current = w.zone.slot(SLOT).current().unwrap();
        assert!(!w.zone.record(current).has_object_operation());
        // The next call at the same libc SVC must resolve the reused number,
        // not replay the finished pipe operation or return its old count.
        let mut next = syscall(SYS_READ, reused, va, 8, A_SVC);
        assert_eq!((w.call(&mut next), next.x[0]), (RETURNED, 8));
        assert_eq!(w.mem.read(MM, va, 8), 42u64.to_ne_bytes());
        assert_eq!(next.elr, A_SVC + 4);
        assert!(!w.zone.record(current).has_object_operation());
    }

    /// A blocking write larger than the pipe suspends with its progress and
    /// resumes from it: B reads every byte exactly once, all in the guest.
    #[test]
    fn el1_ipc_io_large_write_suspends_without_replay() {
        large_pipe_write(false);
    }

    #[test]
    fn el1_ipc_writev_park_retains_imported_headers_and_exact_progress() {
        large_pipe_write(true);
    }

    fn large_pipe_write(vectored: bool) {
        let mut w = world();
        let a = w.table(w.a_tid);
        let (r, wfd, _) = w.pipe(a, BLOCK);
        let (r2, _, _) = w.pipe(a, BLOCK);
        w.fork_table(a, 202);
        let total = 2 * 65536 + 7;
        let source: Vec<u8> = (0..total).map(|n| (n % 251) as u8).collect();
        w.mem.write(MM, 0x100000, &source);
        w.mem.map(OTHER_MM, 0x100000, 65536);
        let b_read = syscall(SYS_READ, r, 0x100000, 65536, B_SVC);
        w.queue(202, OTHER_MM, &b_read, B_SVC);
        let mut received = Vec::with_capacity(total);
        let mut chunk = [0u8; 65536];
        // Harness statics allocate on first lock (macOS); not kernel work.
        carrick_test_support::guest_user::warm();
        let allocs = allocations();
        let baseline_storage = w.region.descriptor_allocations();
        let mut f = if vectored {
            let headers = [0x100000u64, 65537, 0, 0, 0x110001, total as u64 - 65537]
                .into_iter()
                .flat_map(u64::to_ne_bytes)
                .collect::<Vec<_>>();
            w.mem.write(MM, 0x90000, &headers);
            syscall(66, wfd, 0x90000, 3, A_SVC)
        } else {
            syscall(SYS_WRITE, wfd, 0x100000, total as u64, A_SVC)
        };
        assert_eq!(w.call(&mut f), SWITCHED, "A writes 64 KiB and parks");
        if vectored {
            assert_eq!(w.region.descriptor_allocations(), baseline_storage + 1);
            // A sibling can mutate the user array while the writer is asleep.
            // The retained operation must never import this replacement.
            w.mem.write(MM, 0x90000, &[0; 48]);
        }
        assert_eq!(f.elr, B_SVC);
        f = b_read;
        let mut a_result = None;
        let mut b_turns = 0;
        loop {
            // B: read until the pipe is empty, then park.
            if w.task.mm.key.load(Ordering::Relaxed) == OTHER_MM {
                match w.call(&mut f) {
                    RETURNED => {
                        let n = f.x[0] as usize;
                        {
                            let pages = w.mem.pages.borrow();
                            for (i, b) in chunk[..n].iter_mut().enumerate() {
                                let at = 0x100000 + i as u64;
                                *b = pages[&(OTHER_MM, at & !(PAGE - 1))][(at % PAGE) as usize];
                            }
                        }
                        received.extend_from_slice(&chunk[..n]);
                        b_turns += 1;
                        if received.len() == total {
                            break;
                        }
                        f = syscall(SYS_READ, r, 0x100000, 65536, B_SVC);
                    }
                    SWITCHED => reenter(&mut f, A_SVC),
                    other => panic!("B: {other:?}"),
                }
            } else {
                // A: its one write, re-entered; once done it blocks.
                match w.call(&mut f) {
                    RETURNED => {
                        a_result = Some(f.x[0]);
                        f = syscall(SYS_READ, r2, 0x100000, 1, A_SVC);
                    }
                    SWITCHED => reenter(&mut f, B_SVC),
                    other => panic!("A: {other:?}"),
                }
            }
        }
        assert_eq!(w.region.descriptor_allocations(), baseline_storage);
        assert_eq!(received, source, "no byte replayed or lost");
        assert_eq!(a_result, Some(total as u64), "write returns its full count");
        assert!(b_turns >= 3);
        if !vectored {
            assert_eq!(allocations() - allocs, 0);
        }
        assert_eq!(host_calls(&w), 0);
    }

    /// The reader goes away while a large blocking write is suspended with
    /// progress: the write returns its count and asks for SIGPIPE.
    #[test]
    fn el1_ipc_io_epipe_after_progress_returns_count_and_requests_sigpipe() {
        let mut w = world();
        let a = w.table(w.a_tid);
        let (r, wfd, _) = w.pipe(a, BLOCK);
        let (r2, _, _) = w.pipe(a, BLOCK);
        w.fork_table(a, 202);
        w.mem.write(MM, 0x100000, &[3; 65536 + 100]);
        w.mem.map(OTHER_MM, 0x100000, PAGE);
        let b_block = syscall(SYS_READ, r2, 0x100000, 1, B_SVC);
        w.queue(202, OTHER_MM, &b_block, B_SVC);
        let mut f = syscall(SYS_WRITE, wfd, 0x100000, 65536 + 100, A_SVC);
        assert_eq!(w.call(&mut f), SWITCHED);
        // Every read end closes (A's table and B's forked copy).
        w.host_close(a, r);
        let b = TableId::from_raw(w.map.lookup(202).unwrap());
        w.host_close(b, r);
        assert_eq!(f.elr, B_SVC);
        f = b_block;
        assert_eq!(w.call(&mut f), SWITCHED, "B blocks; A was woken");
        reenter(&mut f, A_SVC);
        assert_eq!(w.call(&mut f), IpcServed::Handback);
        assert_eq!(f.x[8], IPC_HANDBACK_NR);
        let op = handed_back(&w, &f);
        assert_eq!((op.handback, op.result), (IpcHandback::Sigpipe, 65536));
        assert_eq!(op.nr, SYS_WRITE as u32);
        // Without progress, EPIPE is the host's to raise: forward unchanged.
        let mut f = syscall(SYS_WRITE, wfd, 0x100000, 10, A_SVC);
        assert_eq!(w.call(&mut f), IpcServed::Forward);
    }

    /// A blocked eventfd write uses the value it copied before blocking,
    /// even if the user buffer changes while it waits (eventfd(2)).
    #[test]
    fn el1_ipc_io_blocked_eventfd_write_keeps_its_value() {
        let mut w = world();
        let a = w.table(w.a_tid);
        let e = w.eventfd(a, 0, EventMode::Counter, BLOCK);
        let (r2, _, _) = w.pipe(a, BLOCK);
        w.fork_table(a, 202);
        let object = {
            let d = w.host().get(a, Fd(e)).unwrap();
            match IpcBacking::decode(d.backing) {
                Some(IpcBacking::EventFd { object }) => object,
                other => panic!("{other:?}"),
            }
        };
        w.region
            .lock(object, &HostWait)
            .unwrap()
            .eventfd()
            .unwrap()
            .try_write(u64::MAX - 1)
            .result
            .unwrap();
        w.mem.write(MM, 0x10000, &5u64.to_ne_bytes());
        w.mem.map(OTHER_MM, 0x10000, PAGE);
        let b_read = syscall(SYS_READ, e, 0x10000, 8, B_SVC);
        w.queue(202, OTHER_MM, &b_read, B_SVC);
        let mut f = syscall(SYS_WRITE, e, 0x10000, 8, A_SVC);
        assert_eq!(w.call(&mut f), SWITCHED, "A's write would overflow: parks");
        // The writer's buffer changes while it is blocked.
        w.mem.write(MM, 0x10000, &9u64.to_ne_bytes());
        f = b_read;
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 8), "B drains");
        let mut g = syscall(SYS_READ, r2, 0x10000, 1, B_SVC);
        assert_eq!(w.call(&mut g), SWITCHED);
        reenter(&mut g, A_SVC);
        assert_eq!((w.call(&mut g), g.x[0]), (RETURNED, 8));
        let value = w
            .region
            .lock(object, &HostWait)
            .unwrap()
            .eventfd()
            .unwrap()
            .value();
        assert_eq!(value, 5, "the value copied before blocking");
    }

    /// Dispatch maps the adapter onto actions and counters: a served write
    /// counts as served, never forwarded.
    #[test]
    fn el1_ipc_io_dispatch_serves_ipc_without_the_host() {
        let w = world();
        let t = w.table(w.a_tid);
        let (_r, wfd, _) = w.pipe(t, BLOCK);
        let tasks: Vec<CurrentTask> = (0..=SLOT.raw() as usize)
            .map(|_| CurrentTask::new())
            .collect();
        let task = &tasks[SLOT.raw() as usize];
        task.set(
            El1TaskId::from_linux_tid(101),
            carrick_el1_abi::SnapshotGeneration::from_raw(1),
            5,
        );
        task.mm.key.store(MM, Ordering::Relaxed);
        let venue = w.venue();
        // SAFETY: all-zero is a valid empty name cache.
        let names: &carrick_el1_abi::InotifyNameCache = unsafe {
            &*std::alloc::alloc_zeroed(Layout::new::<carrick_el1_abi::InotifyNameCache>()).cast()
        };
        let mut cpu = FakeCpu::default();
        // The dispatcher copies through EL1's validated user copy, which in a
        // host test reads process memory directly at a guest user VA.
        let byte = carrick_test_support::GuestUserBuffer::from_bytes(b"x");
        let mut frame = syscall(SYS_WRITE, wfd, byte.arg(), 1, A_SVC);
        let action = {
            let completed = crate::dispatch::dispatch_syscall_with_ipc(
                &mut frame,
                w.counters,
                &tasks,
                &[],
                &[],
                &[],
                &[],
                names,
                Some(crate::dispatch::Zone {
                    tables: &w.zone,
                    cpu: &mut cpu,
                    user: &HardwareUserWord,
                }),
                Some(&venue),
                |_| core::ptr::null_mut(),
            );
            // The entry runs the switch a park owed it (#3093).
            crate::dispatch::run_owed_entry_switch(
                &mut frame,
                w.counters,
                &tasks,
                crate::dispatch::Zone {
                    tables: &w.zone,
                    cpu: &mut cpu,
                    user: &HardwareUserWord,
                },
                completed,
            )
        };
        assert_eq!(action, carrick_el1_abi::Action::Served);
        assert_eq!(frame.x[0], 1);
        assert_eq!(w.counters.served[SYS_WRITE].load(Ordering::Relaxed), 1);
        assert_eq!(host_calls(&w), 0);
    }

    #[test]
    fn el1_ipc_writev_header_first_touch_retries_through_dispatch() {
        let w = world();
        let t = w.table(w.a_tid);
        let (_r, wfd, object) = w.pipe(t, BLOCK);
        let baseline = w.region.descriptor_allocations();
        let tasks: Vec<CurrentTask> = (0..=SLOT.raw() as usize)
            .map(|_| CurrentTask::new())
            .collect();
        let task = &tasks[SLOT.raw() as usize];
        task.set(
            El1TaskId::from_linux_tid(101),
            carrick_el1_abi::SnapshotGeneration::from_raw(1),
            5,
        );
        task.mm.key.store(MM, Ordering::Relaxed);
        let venue = w.venue();
        // SAFETY: all-zero is a valid empty name cache.
        let names: &carrick_el1_abi::InotifyNameCache = unsafe {
            &*std::alloc::alloc_zeroed(Layout::new::<carrick_el1_abi::InotifyNameCache>()).cast()
        };
        let mut cpu = FakeCpu::default();
        // The dispatcher copies through EL1's validated user copy, which in a
        // host test reads process memory directly at a guest user VA.
        let byte = carrick_test_support::GuestUserBuffer::from_bytes(b"x");
        let headers = carrick_test_support::GuestUserBuffer::from_values(&[byte.arg(), 1u64]);
        let mut frame = syscall(66, wfd, headers.arg(), 1, A_SVC);
        crate::file::SIMULATE_COPY_FAULT.with(|fault| fault.store(true, Ordering::Relaxed));
        let action = {
            let completed = crate::dispatch::dispatch_syscall_with_ipc(
                &mut frame,
                w.counters,
                &tasks,
                &[],
                &[],
                &[],
                &[],
                names,
                Some(crate::dispatch::Zone {
                    tables: &w.zone,
                    cpu: &mut cpu,
                    user: &HardwareUserWord,
                }),
                Some(&venue),
                |_| core::ptr::null_mut(),
            );
            // The entry runs the switch a park owed it (#3093).
            crate::dispatch::run_owed_entry_switch(
                &mut frame,
                w.counters,
                &tasks,
                crate::dispatch::Zone {
                    tables: &w.zone,
                    cpu: &mut cpu,
                    user: &HardwareUserWord,
                },
                completed,
            )
        };
        crate::file::SIMULATE_COPY_FAULT.with(|fault| fault.store(false, Ordering::Relaxed));
        assert_eq!(action, carrick_el1_abi::Action::Forward);
        assert_eq!(frame.x[0], wfd as u64);
        assert_eq!(w.region.descriptor_allocations(), baseline);
        assert_eq!(
            w.region
                .lock(object, &HostWait)
                .unwrap()
                .pipe()
                .unwrap()
                .unread_bytes(),
            0
        );
        let action = {
            let completed = crate::dispatch::dispatch_syscall_with_ipc(
                &mut frame,
                w.counters,
                &tasks,
                &[],
                &[],
                &[],
                &[],
                names,
                Some(crate::dispatch::Zone {
                    tables: &w.zone,
                    cpu: &mut cpu,
                    user: &HardwareUserWord,
                }),
                Some(&venue),
                |_| core::ptr::null_mut(),
            );
            // The entry runs the switch a park owed it (#3093).
            crate::dispatch::run_owed_entry_switch(
                &mut frame,
                w.counters,
                &tasks,
                crate::dispatch::Zone {
                    tables: &w.zone,
                    cpu: &mut cpu,
                    user: &HardwareUserWord,
                },
                completed,
            )
        };
        assert_eq!(action, carrick_el1_abi::Action::Served);
        assert_eq!(frame.x[0], 1);
        assert_eq!(w.counters.served[66].load(Ordering::Relaxed), 1);
        assert_eq!(w.region.descriptor_allocations(), baseline);
        assert_eq!(w.counters.forwarded[66].load(Ordering::Relaxed), 1);
        assert_eq!(
            host_calls(&w),
            1,
            "only the refused first-touch call forwards"
        );
    }

    #[test]
    fn native_pipe_writev_bad_header_settles_efault_without_forwarding() {
        let mut w = world();
        let table = w.table(w.a_tid);
        let (_read, write, object) = w.pipe(table, BLOCK);
        let baseline = w.region.descriptor_allocations();
        let mut frame = syscall(66, write, 0x6000_0000, 1, A_SVC);
        crate::file::SIMULATE_COPY_FAULT.with(|fault| fault.store(true, Ordering::Relaxed));
        let served = w.call_with_owner(&mut frame, true);
        crate::file::SIMULATE_COPY_FAULT.with(|fault| fault.store(false, Ordering::Relaxed));
        assert_eq!(served, IpcServed::Returned { switched: false });
        assert_eq!(frame.x[0] as i64, -14);
        assert_eq!(w.region.descriptor_allocations(), baseline);
        assert_eq!(
            w.region
                .lock(object, &HostWait)
                .unwrap()
                .pipe()
                .unwrap()
                .unread_bytes(),
            0
        );
    }

    /// The slot's task table as EL1 publishes it for the thread `w.task`
    /// names, with host work pending (a kick, an owed wake or a signal).
    fn slot_tasks_with_host_work(w: &World) -> Vec<CurrentTask> {
        let tasks: Vec<CurrentTask> = (0..=SLOT.raw() as usize)
            .map(|_| CurrentTask::new())
            .collect();
        let task = &tasks[SLOT.raw() as usize];
        for (to, from) in [
            (&task.execution.task, &w.task.execution.task),
            (&task.mm.thread_generation, &w.task.mm.thread_generation),
            (&task.linux.file_table, &w.task.linux.file_table),
            (&task.mm.key, &w.task.mm.key),
        ] {
            to.store(from.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        task.execution.generation.store(
            w.task.execution.generation.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        task.linux.mark_pending_host_work();
        tasks
    }

    /// One trap through the EL1 syscall dispatcher on the slot.
    fn dispatch(
        w: &World,
        frame: &mut TrapFrame,
        tasks: &[CurrentTask],
    ) -> carrick_el1_abi::Action {
        let venue = w.venue();
        // SAFETY: all-zero is a valid empty name cache.
        let names: &carrick_el1_abi::InotifyNameCache = unsafe {
            &*std::alloc::alloc_zeroed(Layout::new::<carrick_el1_abi::InotifyNameCache>()).cast()
        };
        let mut cpu = FakeCpu::default();
        {
            let completed = crate::dispatch::dispatch_syscall_with_ipc(
                frame,
                w.counters,
                tasks,
                &[],
                &[],
                &[],
                &[],
                names,
                Some(crate::dispatch::Zone {
                    tables: &w.zone,
                    cpu: &mut cpu,
                    user: &HardwareUserWord,
                }),
                Some(&venue),
                |_| core::ptr::null_mut(),
            );
            // The entry runs the switch a park owed it (#3093).
            crate::dispatch::run_owed_entry_switch(
                frame,
                w.counters,
                tasks,
                crate::dispatch::Zone {
                    tables: &w.zone,
                    cpu: &mut cpu,
                    user: &HardwareUserWord,
                },
                completed,
            )
        }
    }

    /// A woken thread re-issues its SVC to resume the operation its record
    /// owns. Pending host work on the slot must not forward that SVC before
    /// the operation is taken: the host would run the call afresh (consuming
    /// the value) while the record kept the operation, and the thread's next
    /// read or write would resume the stale one instead (a write turned into
    /// a second read: both sides of a ping-pong parked reading, every write
    /// consumed; el1_ipc_two_processes_blocking under guest admission).
    #[test]
    fn el1_ipc_io_pending_host_work_cannot_orphan_a_resumed_operation() {
        let mut w = world();
        let a = w.table(w.a_tid);
        let e = w.eventfd(a, 0, EventMode::Counter, BLOCK);
        let (r2, _, _) = w.pipe(a, BLOCK);
        w.fork_table(a, 202);
        // A's buffer is real memory: the dispatcher's validated copy writes it.
        let value = carrick_test_support::GuestUserBuffer::zeroed(8);
        let buf = value.arg();
        w.mem.map(MM, buf, 8);
        w.mem.write(OTHER_MM, 0x10000, &7u64.to_ne_bytes());
        let b_write = syscall(SYS_WRITE, e, 0x10000, 8, B_SVC);
        w.queue(202, OTHER_MM, &b_write, B_SVC);
        let mut f = syscall(SYS_READ, e, buf, 8, A_SVC);
        assert_eq!(w.call(&mut f), SWITCHED, "A reads nothing and parks");
        f = b_write;
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 8), "B writes, A woken");
        let mut g = syscall(SYS_READ, r2, 0x10000, 1, B_SVC);
        assert_eq!(w.call(&mut g), SWITCHED, "B parks: the vCPU runs A");
        reenter(&mut g, A_SVC);
        let current = w.zone.slot(SLOT).current().unwrap();
        assert!(w.zone.record(current).has_object_operation());
        // The slot's task as EL1 published it for A, with host work pending.
        let tasks = slot_tasks_with_host_work(&w);
        let task = &tasks[SLOT.raw() as usize];
        let action = dispatch(&w, &mut g, &tasks);
        assert_eq!(
            (action, g.x[0]),
            (carrick_el1_abi::Action::ServedWithWork, 8),
            "the owned read completes and leaves with its result"
        );
        assert_eq!(value.read::<u64>(0), 7);
        assert!(!w.zone.record(current).has_object_operation());
        assert_eq!(task.linux.served_word(), 1);
    }

    /// Host work pending at entry (the host kicked the vCPU, or a write
    /// owed a host-parked peer a wake) must not send a pipe read that
    /// completes right now to the host: EL1 serves it and leaves with the
    /// work (el1_ipc_two_processes_blocking lost one served read per fork,
    /// 511 of 512). Linux runs a signal pending at entry after the call
    /// returns, which is what the host does with the work on the way out.
    #[test]
    fn el1_ipc_io_pending_host_work_serves_a_completing_transfer() {
        let w = world();
        let t = w.table(w.a_tid);
        let (r, wfd, _) = w.pipe(t, BLOCK);
        let tasks = slot_tasks_with_host_work(&w);
        let task = &tasks[SLOT.raw() as usize];
        let out = carrick_test_support::GuestUserBuffer::from_bytes(b"ab");
        let mut f = syscall(SYS_WRITE, wfd, out.arg(), 2, A_SVC);
        assert_eq!(
            (dispatch(&w, &mut f, &tasks), f.x[0]),
            (carrick_el1_abi::Action::ServedWithWork, 2),
            "a write with room completes in EL1"
        );
        let buf = carrick_test_support::GuestUserBuffer::zeroed(2);
        let mut f = syscall(SYS_READ, r, buf.arg(), 2, A_SVC);
        assert_eq!(
            (dispatch(&w, &mut f, &tasks), f.x[0]),
            (carrick_el1_abi::Action::ServedWithWork, 2),
            "a read with data completes in EL1"
        );
        assert_eq!(buf.as_bytes(), b"ab");
        assert_eq!(task.linux.orig_arg0.load(Ordering::Relaxed), r as u64);
        assert!(
            task.linux.has_pending_host_work(),
            "the host still sees its work"
        );
        assert_eq!(task.linux.served_word(), 1);
        assert_eq!(w.counters.served[SYS_READ].load(Ordering::Relaxed), 1);
        assert_eq!(w.counters.served[SYS_WRITE].load(Ordering::Relaxed), 1);
        assert_eq!(host_calls(&w), 0);
    }

    /// A read that would block while host work is pending (a kick of this
    /// vCPU, an owed host wake, possibly a signal) parks in the zone and the
    /// vCPU leaves for the host at once, running nothing else here: the host
    /// settles the parked thread at this boundary, and its enrollment samples
    /// pending signals, so a signal still interrupts the wait (Linux checks
    /// for one before it sleeps). Forwarding the read instead moved the wait
    /// to the host, and its host subscription owed every later peer write a
    /// host wake, marking more slots: under 64 concurrent pairs whole-run
    /// witnesses lost served reads (el1_ipc_pairs_blocking, 18687/18688).
    #[test]
    fn el1_ipc_io_pending_host_work_parks_a_fresh_read_that_would_block() {
        let w = world();
        let t = w.table(w.a_tid);
        let (r, _wfd, _) = w.pipe(t, BLOCK);
        // Another thread is runnable here: a park would switch to it.
        w.mem.write(OTHER_MM, 0x10000, &[0; 8]);
        w.fork_table(t, 202);
        let b = syscall(SYS_READ, r, 0x10000, 1, B_SVC);
        w.queue(202, OTHER_MM, &b, B_SVC);
        let tasks = slot_tasks_with_host_work(&w);
        let task = &tasks[SLOT.raw() as usize];
        let buf = carrick_test_support::GuestUserBuffer::zeroed(1);
        let mut f = syscall(SYS_READ, r, buf.arg(), 1, A_SVC);
        assert_eq!(
            dispatch(&w, &mut f, &tasks),
            carrick_el1_abi::Action::Idle,
            "parked in the zone; the vCPU leaves for the host"
        );
        assert_eq!(w.zone.counters.el1_parks.load(Ordering::Relaxed), 1);
        assert_eq!(
            w.zone.slot(SLOT).current(),
            None,
            "nothing else was switched in"
        );
        assert!(
            task.linux.has_pending_host_work(),
            "the host still sees its work"
        );
        assert_eq!(task.linux.served_word(), 0);
        assert_eq!(w.counters.forwarded[SYS_READ].load(Ordering::Relaxed), 0);
        assert_eq!(host_calls(&w), 0);
    }

    /// #4118: the ring wait census counts each cause where it happens. A
    /// read on an empty pipe enrols on the pipe's wait queue and parks
    /// (`IpcWait::Parked`); the peer's write wakes it in the ring
    /// (`IpcWait::WokeInRing`). Nothing is deferred to the host, and no call
    /// leaves the ring (`ipc_leaves`, the host-pipe counter, stays zero).
    #[test]
    fn el1_ipc_ring_wait_census_counts_the_park_and_the_in_ring_wake() {
        let mut w = world();
        let a = w.table(w.a_tid);
        let (r, wfd, _) = w.pipe(a, BLOCK);
        w.fork_table(a, 202);
        let buf = carrick_test_support::GuestUserBuffer::zeroed(1);
        let a_buf = buf.arg();
        w.mem.map(MM, a_buf, 1);
        w.mem.write(OTHER_MM, 0x10000, b"z");
        let b_write = syscall(SYS_WRITE, wfd, 0x10000, 1, B_SVC);
        w.queue(202, OTHER_MM, &b_write, B_SVC);
        let counters = w.counters;
        let waits = |cause: carrick_el1_abi::IpcWait| {
            counters.ipc_waits[cause as usize].load(Ordering::Relaxed)
        };
        let leaves = || {
            counters
                .ipc_leaves
                .iter()
                .map(|count| count.load(Ordering::Relaxed))
                .sum::<u64>()
        };
        let mut f = syscall(SYS_READ, r, a_buf, 1, A_SVC);
        assert_eq!(w.call(&mut f), SWITCHED, "A reads nothing and parks");
        assert_eq!(
            (
                waits(carrick_el1_abi::IpcWait::Parked),
                waits(carrick_el1_abi::IpcWait::WokeInRing)
            ),
            (1, 0),
            "A enrolled and parked; nobody woke it yet"
        );
        f = b_write;
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 1), "B writes, A woken");
        assert_eq!(
            waits(carrick_el1_abi::IpcWait::WokeInRing),
            1,
            "B's write queued A in the ring"
        );
        assert_eq!(waits(carrick_el1_abi::IpcWait::WokeDeferred), 0);
        assert_eq!(waits(carrick_el1_abi::IpcWait::Parked), 1);
        assert_eq!(leaves(), 0, "no call left the ring");
        assert_eq!(w.counters.forwarded[SYS_READ].load(Ordering::Relaxed), 0);
        assert_eq!(host_calls(&w), 0);
    }

    /// A woken read re-enters to resume its owned operation and finds the
    /// pipe empty again while host work is pending: it parks again in the
    /// zone with its operation and leaves for the host, which settles it (a
    /// pending signal interrupts it there). No handback moves the wait to
    /// the host.
    #[test]
    fn el1_ipc_io_pending_host_work_reparks_a_resumed_read_that_would_block() {
        let mut w = world();
        let a = w.table(w.a_tid);
        let (r, wfd, _) = w.pipe(a, BLOCK);
        w.fork_table(a, 202);
        let buf = carrick_test_support::GuestUserBuffer::zeroed(1);
        let a_buf = buf.arg();
        w.mem.map(MM, a_buf, 1);
        w.mem.write(OTHER_MM, 0x10000, b"z");
        let b_write = syscall(SYS_WRITE, wfd, 0x10000, 1, B_SVC);
        w.queue(202, OTHER_MM, &b_write, B_SVC);
        let mut f = syscall(SYS_READ, r, a_buf, 1, A_SVC);
        assert_eq!(w.call(&mut f), SWITCHED, "A reads nothing and parks");
        f = b_write;
        assert_eq!((w.call(&mut f), f.x[0]), (RETURNED, 1), "B writes, A woken");
        let mut g = syscall(SYS_READ, r, 0x10000, 1, B_SVC);
        assert_eq!((w.call(&mut g), g.x[0]), (RETURNED, 1), "B takes the byte");
        let mut g = syscall(SYS_READ, r, 0x10000, 1, B_SVC);
        assert_eq!(w.call(&mut g), SWITCHED, "B parks: the vCPU runs A");
        reenter(&mut g, A_SVC);
        let current = w.zone.slot(SLOT).current().unwrap();
        assert!(w.zone.record(current).has_object_operation());
        let parks = w.zone.counters.el1_parks.load(Ordering::Relaxed);
        let tasks = slot_tasks_with_host_work(&w);
        let task = &tasks[SLOT.raw() as usize];
        assert_eq!(
            dispatch(&w, &mut g, &tasks),
            carrick_el1_abi::Action::Idle,
            "parked again with its operation; the vCPU leaves"
        );
        assert_ne!(g.x[8], IPC_HANDBACK_NR, "nothing is handed back");
        assert!(
            w.zone.record(current).has_object_operation(),
            "the parked record still owns the read"
        );
        assert_eq!(w.zone.counters.el1_parks.load(Ordering::Relaxed), parks + 1);
        assert!(
            task.linux.has_pending_host_work(),
            "the host still sees its work"
        );
        assert_eq!(task.linux.served_word(), 0);
    }

    /// N communicating pairs of processes, pipes both ways plus an eventfd,
    /// after setup: exact payloads, zero allocations, zero host calls, and
    /// exactly twice the copy work for twice the rounds.
    fn pairs(n: usize, rounds: usize) -> (usize, usize, u64) {
        let mut w = world();
        struct Pair {
            a: u64,
            b: u64,
            ab: (i32, i32),
            ba: (i32, i32),
            ev: i32,
        }
        let mut all = Vec::new();
        for p in 0..n as u64 {
            let (a, b) = (1000 + 2 * p, 1001 + 2 * p);
            let ta = w.table(a);
            let ab = w.pipe(ta, BLOCK);
            let ba = w.pipe(ta, BLOCK);
            let ev = w.eventfd(ta, 0, EventMode::Semaphore, BLOCK);
            w.fork_table(ta, b);
            all.push(Pair {
                a,
                b,
                ab: (ab.0, ab.1),
                ba: (ba.0, ba.1),
                ev,
            });
        }
        // Both processes use the same user VAs in their own spaces; here
        // one space per role stands for them.
        w.mem.write(MM, 0x10000, &[0x5a; 64]);
        w.mem.map(MM, 0x20000, PAGE);
        w.mem.write(MM, 0x30000, &1u64.to_ne_bytes());
        let copied = Cell::new(0usize);
        // Harness statics allocate on first lock (macOS); not kernel work.
        carrick_test_support::guest_user::warm();
        let allocs = allocations();
        for _ in 0..rounds {
            for p in &all {
                let mut io = |tid: u64, nr, fd, buf, len| {
                    w.task.execution.task.store(tid, Ordering::Relaxed);
                    w.task.linux.file_table.store(tid, Ordering::Relaxed);
                    let mut f = syscall(nr, fd, buf, len, A_SVC);
                    assert_eq!(w.call(&mut f), RETURNED);
                    copied.set(copied.get() + f.x[0] as usize);
                    f.x[0]
                };
                assert_eq!(io(p.a, SYS_WRITE, p.ab.1, 0x10000, 64), 64);
                assert_eq!(io(p.b, SYS_READ, p.ab.0, 0x20000, 64), 64);
                assert_eq!(io(p.b, SYS_WRITE, p.ba.1, 0x20000, 64), 64);
                assert_eq!(io(p.a, SYS_READ, p.ba.0, 0x20000, 64), 64);
                assert_eq!(io(p.b, SYS_WRITE, p.ev, 0x30000, 8), 8);
                assert_eq!(io(p.a, SYS_READ, p.ev, 0x20000, 8), 8);
            }
        }
        let allocated = allocations() - allocs;
        assert_eq!(w.mem.read(MM, 0x20000, 8), 1u64.to_ne_bytes());
        (copied.get(), allocated, host_calls(&w))
    }

    #[test]
    fn el1_ipc_io_steady_state_scales_without_host_calls_or_allocation() {
        // Positive control: the counter sees this thread's allocations.
        let before = allocations();
        let probe = std::hint::black_box(Vec::<u8>::with_capacity(8));
        assert!(allocations() > before);
        drop(probe);
        for n in [1, 8, 64] {
            let (bytes, allocs, host) = pairs(n, 8);
            assert_eq!(bytes, n * 8 * (4 * 64 + 2 * 8), "N={n}");
            assert_eq!((allocs, host), (0, 0), "N={n}");
            let (bytes2, allocs2, host2) = pairs(n, 16);
            assert_eq!(bytes2, 2 * bytes, "round-count scaling at N={n}");
            assert_eq!((allocs2, host2), (0, 0));
        }
    }

    // ---- poll/ppoll through the production dispatcher (#894) ----

    use crate::file_table::{LINUX_POLLIN, LINUX_POLLNVAL, LINUX_POLLOUT, PollFd};
    use carrick_personality_linux::dispatch::CompletionRoute;
    use carrick_test_support::GuestUserBuffer;

    /// Host-test frame with the production x86 CPL0 poll contract: native
    /// `poll` (7) or `ppoll` (271) decoded to canonical `ppoll`, the x86
    /// crossing set and the carrier readiness crossing, which records each
    /// query and reports every queried entry writable.
    struct X86PollFrame {
        frame: TrapFrame,
        canonical: carrick_syscall_abi::CanonicalNr,
        native: u64,
        queries: Vec<(usize, i32)>,
        during_wait: Option<Box<dyn FnOnce()>>,
    }
    impl X86PollFrame {
        fn new(native: u64, args: [u64; 5]) -> Self {
            let mut frame = TrapFrame {
                elr: A_SVC,
                ..Default::default()
            };
            frame.x[..5].copy_from_slice(&args);
            Self {
                frame,
                canonical: carrick_syscall_abi::nr::PPOLL,
                native,
                queries: Vec::new(),
                during_wait: None,
            }
        }
        fn close(slot: SlotId, fd: i32) -> Self {
            let mut frame = TrapFrame {
                slot: u64::from(slot.raw()),
                elr: B_SVC,
                ..Default::default()
            };
            frame.x[0] = fd as u64;
            Self {
                frame,
                canonical: carrick_personality_linux::crossing::nr::CLOSE,
                native: 3,
                queries: Vec::new(),
                during_wait: None,
            }
        }
    }
    impl carrick_personality_linux::dispatch::SyscallFrame for X86PollFrame {
        fn canonical_ordinal(&self) -> carrick_syscall_abi::CanonicalNr {
            self.canonical
        }
        fn argument(&self, index: usize) -> Option<u64> {
            carrick_personality_linux::dispatch::SyscallFrame::argument(&self.frame, index)
        }
        fn result(&self) -> carrick_guest_arch::NativeReturnWord {
            carrick_personality_linux::dispatch::SyscallFrame::result(&self.frame)
        }
        fn set_result(&mut self, result: carrick_guest_arch::NativeReturnWord) {
            carrick_personality_linux::dispatch::SyscallFrame::set_result(&mut self.frame, result);
        }
        fn slot(&self) -> Option<carrick_guest_arch::SlotId> {
            carrick_personality_linux::dispatch::SyscallFrame::slot(&self.frame)
        }
        fn task_index(&self) -> usize {
            if self.slot().is_some() { 0 } else { usize::MAX }
        }
        fn user_sp(&self) -> Option<carrick_guest_arch::UserVa> {
            carrick_personality_linux::dispatch::SyscallFrame::user_sp(&self.frame)
        }
    }
    impl crate::dispatch::GuestDispatchFrame for X86PollFrame {
        fn native_number(&self) -> carrick_guest_arch::NativeOrdinal {
            carrick_guest_arch::NativeOrdinal::new(self.native)
        }
        fn crossing_set(&self) -> carrick_personality_linux::crossing::HostCrossingSet {
            carrick_personality_linux::crossing::HostCrossingSet::X86
        }
        fn settles_owed_work_at_continuation_boundary(&self) -> bool {
            true
        }
        fn may_serve_descriptor(&self) -> bool {
            self.canonical == carrick_personality_linux::crossing::nr::CLOSE
        }
        fn may_serve_poll(&self) -> bool {
            self.canonical == carrick_syscall_abi::nr::PPOLL
        }
        fn operation_resume_pc(
            &self,
        ) -> Option<carrick_el1::substrate::sched::object_wait::OperationResumePc> {
            carrick_el1::substrate::sched::object_wait::OperationResumePc::from_raw(
                self.frame.elr.wrapping_sub(2),
            )
        }
        fn poll_timeout_kind(&self) -> crate::dispatch::PollTimeoutKind {
            if self.native == carrick_syscall_abi::syscall_x86_64::X86_POLL.raw() {
                crate::dispatch::PollTimeoutKind::Milliseconds
            } else {
                crate::dispatch::PollTimeoutKind::Timespec
            }
        }
        fn query_host_readiness(
            &mut self,
            entries: &mut [carrick_el1_abi::HostReadinessEntry],
            timeout_ms: i32,
            _: crate::dispatch::PollSignalMask,
        ) -> Option<i64> {
            self.queries.push((entries.len(), timeout_ms));
            if let Some(mutation) = self.during_wait.take() {
                mutation();
            }
            for entry in entries.iter_mut() {
                entry.revents = entry.events & LINUX_POLLOUT;
            }
            Some(entries.len() as i64)
        }
        fn arm_frame(&mut self) -> Option<&mut TrapFrame> {
            None
        }
        fn arm_frame_ref(&self) -> Option<&TrapFrame> {
            None
        }
        fn arm_scheduler(&self) -> bool {
            false
        }
        fn robust_publications(&self) -> Option<&core::sync::atomic::AtomicU64> {
            None
        }
    }

    /// The delegated tables a venue without a ring descriptor table uses.
    struct Delegated {
        fd_map: Box<[carrick_el1_abi::FdMapSlot]>,
        opens: Box<[carrick_el1_abi::DelegatedOpenFile]>,
        objects: Box<[carrick_el1_abi::DelegatedFile]>,
        names: Box<carrick_el1_abi::InotifyNameCache>,
    }
    fn delegated() -> Delegated {
        Delegated {
            fd_map: (0..carrick_el1_abi::FD_MAP_CAPACITY)
                .map(|_| carrick_el1_abi::FdMapSlot::new())
                .collect(),
            opens: (0..carrick_el1_abi::MAX_ZONE_OPEN_FILES)
                .map(|_| carrick_el1_abi::DelegatedOpenFile::new())
                .collect(),
            objects: (0..64)
                .map(|_| carrick_el1_abi::DelegatedFile::new())
                .collect(),
            names: Box::new(carrick_el1_abi::InotifyNameCache::new()),
        }
    }

    /// One poll-family entry through `dispatch_syscall_with_native`, the
    /// entry both ISAs' carriers call, for the world's task.
    fn dispatch_poll<G: crate::dispatch::GuestDispatchFrame>(
        w: &World,
        frame: &mut G,
        ipc: Option<&IpcVenue<'_>>,
        tables: &Delegated,
    ) -> CompletionRoute {
        let args: [u64; 6] = core::array::from_fn(|index| {
            carrick_personality_linux::dispatch::SyscallFrame::argument(frame, index).unwrap_or(0)
        });
        carrick_test_support::assert_guest_args(&args);
        crate::dispatch::dispatch_syscall_with_native::<
            _,
            FakeCpu,
            HardwareUserWord,
            _,
            carrick_sched_core::Aarch64ParkedContext,
        >(
            frame,
            w.counters,
            core::slice::from_ref(&w.task),
            &tables.fd_map,
            &tables.objects,
            &tables.opens,
            &[],
            &tables.names,
            None,
            ipc,
            None,
            None,
            None,
            None,
            |_| core::ptr::null_mut(),
        )
    }

    /// Production entry, including the scheduler venue required to retain a
    /// not-ready zone wait. Test buffers are real guarded user allocations.
    fn dispatch_zone_poll(w: &mut World, frame: &mut TrapFrame) -> CompletionRoute {
        dispatch_zone_poll_as(w, frame, None::<&mut ArmRootProcess<'_>>)
    }

    /// The ARM production dispatch entry over the world's zone, for a caller
    /// with `process` as its ring process owner.
    fn dispatch_zone_poll_as<P>(
        w: &mut World,
        frame: &mut TrapFrame,
        process: Option<&mut P>,
    ) -> CompletionRoute
    where
        P: for<'ipc> carrick_personality_linux::lifecycle::ProcessNative<
                'ipc,
                carrick_sched_core::Aarch64ParkedContext,
            >,
    {
        let tables = delegated();
        let venue = IpcVenue {
            region: *w.region,
            tables: &w.tables,
        };
        // The real trap frame indexes the carrier's whole per-slot array.
        let tasks: [_; 4] = core::array::from_fn(|_| CurrentTask::new());
        let task = &tasks[SLOT.index()];
        task.set(
            El1TaskId::from_linux_tid(101),
            carrick_el1_abi::SnapshotGeneration::from_raw(1),
            w.task.linux.file_table.load(Ordering::Acquire),
        );
        task.mm.key.store(MM, Ordering::Relaxed);
        task.mm.thread_generation.store(1101, Ordering::Relaxed);
        let completed = crate::dispatch::dispatch_syscall_with_native::<
            _,
            FakeCpu,
            HardwareUserWord,
            _,
            carrick_sched_core::Aarch64ParkedContext,
        >(
            frame,
            w.counters,
            &tasks,
            &tables.fd_map,
            &tables.objects,
            &tables.opens,
            &[],
            &tables.names,
            Some(crate::dispatch::Zone {
                tables: &w.zone,
                cpu: &mut w.cpu,
                user: &HardwareUserWord,
            }),
            Some(&venue),
            None,
            process.map(|process| {
                process
                    as &mut dyn carrick_personality_linux::lifecycle::ProcessNative<
                        '_,
                        carrick_sched_core::Aarch64ParkedContext,
                    >
            }),
            None,
            None,
            |_| core::ptr::null_mut(),
        );
        // The entry runs the switch a park owed it (#3093).
        crate::dispatch::run_owed_entry_route(
            frame,
            w.counters,
            &tasks,
            crate::dispatch::Zone {
                tables: &w.zone,
                cpu: &mut w.cpu,
                user: &HardwareUserWord,
            },
            completed,
        )
    }

    fn zone_ppoll(fds: &GuestUserBuffer, timeout: Option<&GuestUserBuffer>) -> TrapFrame {
        let mut frame = syscall(73, 0, 0, 0, A_SVC);
        frame.x[0] = fds.arg();
        frame.x[1] = 1;
        frame.x[2] = timeout.map_or(0, GuestUserBuffer::arg);
        frame
    }

    #[test]
    fn production_zone_ppoll_ignores_negative_fd() {
        let mut w = world();
        let _table = w.table(w.a_tid);
        let fds = GuestUserBuffer::from_value(PollFd {
            fd: -1,
            events: LINUX_POLLIN,
            revents: 0x7777,
        });
        let timeout = zero_timespec();
        let mut frame = zone_ppoll(&fds, Some(&timeout));
        assert_eq!(
            dispatch_zone_poll(&mut w, &mut frame),
            CompletionRoute::Served
        );
        assert_eq!(frame.x[0], 0);
        assert_eq!(revents(&fds, 0), 0);
    }

    /// A root process owner stand-in for the ARM dispatch entry: it is the
    /// graph's root, its table is borrowed (it owns no descriptor
    /// namespace), and it completes a select's value-result spans in the
    /// caller's memory.
    struct ArmRootProcess<'a> {
        task: &'a CurrentTask,
    }
    impl
        carrick_personality_linux::lifecycle::ProcessNative<
            '_,
            carrick_sched_core::Aarch64ParkedContext,
        > for ArmRootProcess<'_>
    {
        fn is_root_process(&self) -> bool {
            true
        }
        fn binding(&self) -> carrick_el1_abi::ExecutionBinding {
            crate::common_entry::execution_binding(self.task)
        }
        fn complete_copyout_spans(
            &mut self,
            spans: Vec<(carrick_guest_arch::UserVa, Vec<u8>)>,
            result: carrick_personality_linux::abi::entry::SyscallResult,
        ) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
            let mut copy = crate::file::ValidatedCopy {
                task: self.task,
                validator: &crate::file::HardwareValidator,
            };
            let copied = spans.iter().all(|(address, bytes)| {
                crate::file::UserCopy::copy_out(&mut copy, address.raw(), bytes)
            });
            carrick_personality_linux::lifecycle::LifecycleOutcome::Returned {
                result: if copied {
                    result
                } else {
                    carrick_personality_linux::abi::entry::SyscallResult::new(
                        carrick_syscall_abi::LINUX_EFAULT.guest_retval(),
                    )
                },
                work: false,
            }
        }
        fn wait_guest_copy(
            &mut self,
            _: carrick_core::user_copy::GuestCopyRequest,
        ) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
            panic!("unexpected copy wait")
        }
        fn fork(
            &mut self,
            _: carrick_personality_linux::lifecycle::ProcessForkChildTid,
        ) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
            panic!("unexpected fork")
        }
        fn wait4(
            &mut self,
            _: carrick_personality_linux::lifecycle::ProcessWaitPid,
            _: carrick_guest_arch::UserVa,
            _: carrick_personality_linux::lifecycle::LinuxWaitOptions,
            _: carrick_guest_arch::UserVa,
        ) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
            panic!("unexpected wait4")
        }
        fn exit_group(&mut self, _: u8) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
            panic!("unexpected exit_group")
        }
    }

    /// #3668, #2678 (ARM production dispatch entry): the root's `pselect6`
    /// over a pipe made in ring is the ring's. The host has no slot for
    /// that pipe, so the call's old host route answered EBADF. An empty
    /// pipe's read end answers 0 with its set cleared; its write end
    /// answers 1 with its bit kept. A number that is not open, and a caller
    /// with no process owner, keep the host route with their registers
    /// untouched: the host still answers a truly bad descriptor's EBADF.
    #[test]
    fn arm_root_pselect6_over_a_zone_pipe_is_served_in_ring() {
        let mut w = world();
        let table = w.table_with_capacity(w.a_tid, 8);
        let (read, write, _) = w.pipe(table, BLOCK);
        let token = carrick_el1_abi::ipc::HostResourceToken::new(77).unwrap();
        let host = w
            .host()
            .open(
                table,
                Fd(0),
                Description::new(
                    IpcBacking::Host(token).encode(),
                    AccessMode::ReadWrite,
                    BLOCK,
                ),
                false,
            )
            .unwrap()
            .0;
        assert_eq!(
            w.host().backing_capacity(table).unwrap(),
            8,
            "compact root table must start below 64 slots"
        );
        let closed_in_cap = read.max(write).max(host) + 2;
        assert!((closed_in_cap as usize) < 8);
        let closed_above_cap = 40i32;
        w.map.publish(w.a_tid, table.to_raw()).unwrap();
        w.task.linux.file_table.store(w.a_tid, Ordering::Relaxed);
        let zero = carrick_test_support::GuestUserBuffer::zeroed(16);
        let mut ten_ms_bytes = [0u8; 16];
        ten_ms_bytes[8..].copy_from_slice(&10_000_000i64.to_ne_bytes());
        let ten_ms = carrick_test_support::GuestUserBuffer::from_bytes(&ten_ms_bytes);
        // `pselect6(nfds, &set, NULL, NULL, timeout, NULL)`, or with the
        // set as the write set.
        let call = |set: &carrick_test_support::GuestUserBuffer,
                    fd: i32,
                    writing: bool,
                    timeout: &carrick_test_support::GuestUserBuffer| {
            let mut frame = syscall(72, 0, 0, 0, A_SVC);
            frame.x[0] = fd as u64 + 1;
            frame.x[if writing { 2 } else { 1 }] = set.arg();
            frame.x[4] = timeout.arg();
            frame
        };
        w.queue(w.a_tid, MM, &call(&zero, read, false, &zero), A_SVC);
        w.zone
            .switch_in(SLOT, &carrick_sched_core::OwedPasses::new())
            .unwrap();
        let root_task = CurrentTask::new();
        root_task.set(
            El1TaskId::from_linux_tid(101),
            carrick_el1_abi::SnapshotGeneration::from_raw(1),
            w.a_tid,
        );
        root_task.mm.key.store(MM, Ordering::Relaxed);
        root_task
            .mm
            .thread_generation
            .store(1101, Ordering::Relaxed);
        let mut root = ArmRootProcess { task: &root_task };

        // The empty pipe's read end: 0, and the read set is cleared.
        let set = carrick_test_support::GuestUserBuffer::from_value(1u64 << read);
        let mut frame = call(&set, read, false, &zero);
        // Served, or served with the slot's owed host work to settle: both
        // carry the ring's answer, never a host replay of the call.
        let served = |route| matches!(route, CompletionRoute::Served | CompletionRoute::WithWork);
        assert!(
            served(dispatch_zone_poll_as(&mut w, &mut frame, Some(&mut root))),
            "the root's select over a zone pipe is served in ring"
        );
        assert_eq!(frame.x[0] as i64, 0);
        assert_eq!(set.get::<u64>(0), 0, "a timed-out select clears its set");

        // Its write end: writable, the bit kept.
        let set = carrick_test_support::GuestUserBuffer::from_value(1u64 << write);
        let mut frame = call(&set, write, true, &zero);
        assert!(served(dispatch_zone_poll_as(
            &mut w,
            &mut frame,
            Some(&mut root)
        )));
        assert_eq!(frame.x[0] as i64, 1);
        assert_eq!(set.get::<u64>(0), 1u64 << write);

        // A number that is not open (within backing_capacity) keeps the host route, untouched.
        let set = carrick_test_support::GuestUserBuffer::from_value(1u64 << closed_in_cap);
        let mut frame = call(&set, closed_in_cap, false, &zero);
        let entry = frame.x;
        assert_eq!(
            dispatch_zone_poll_as(&mut w, &mut frame, Some(&mut root)),
            CompletionRoute::Forward,
            "a bad descriptor is the host's to answer (EBADF)"
        );
        assert_eq!(frame.x, entry);
        assert_eq!(set.get::<u64>(0), 1u64 << closed_in_cap);

        // #3668 review P0-1: a closed descriptor above backing_capacity (fd 40
        // with capacity 8, nfds 41) beside the open pipe keeps the host route
        // untouched, both with zero timeout and with a 10 ms timeout.
        for (what, timeout) in [("0ms", &zero), ("10ms", &ten_ms)] {
            let bits = (1u64 << read) | (1u64 << closed_above_cap);
            let set = carrick_test_support::GuestUserBuffer::from_value(bits);
            let mut frame = call(&set, closed_above_cap, false, timeout);
            let entry = frame.x;
            assert_eq!(
                dispatch_zone_poll_as(&mut w, &mut frame, Some(&mut root)),
                CompletionRoute::Forward,
                "closed fd above backing_capacity ({what}) must keep the host route"
            );
            assert_eq!(frame.x, entry);
            assert_eq!(set.get::<u64>(0), bits);
        }

        // #3668 review P1: a mixed set {pipe, host_fd} at the dispatch entry
        // keeps the host route untouched and stages zero carrier record.
        crate::dispatch::test_ring_record::accept();
        let mixed_bits = (1u64 << read) | (1u64 << host);
        let set = carrick_test_support::GuestUserBuffer::from_value(mixed_bits);
        let mut frame = call(&set, read.max(host), false, &zero);
        let entry = frame.x;
        assert_eq!(
            dispatch_zone_poll_as(&mut w, &mut frame, Some(&mut root)),
            CompletionRoute::Forward,
            "a mixed set on the ARM root must keep the host route"
        );
        assert_eq!(frame.x, entry);
        assert_eq!(set.get::<u64>(0), mixed_bits);
        assert!(
            crate::dispatch::test_ring_record::take().is_none(),
            "a mixed set on the ARM root must stage zero carrier record"
        );

        // So does a caller the ring holds no process owner for.
        let set = carrick_test_support::GuestUserBuffer::from_value(1u64 << read);
        let mut frame = call(&set, read, false, &zero);
        let entry = frame.x;
        assert_eq!(
            dispatch_zone_poll_as(&mut w, &mut frame, None::<&mut ArmRootProcess<'_>>),
            CompletionRoute::Forward
        );
        assert_eq!(frame.x, entry);
        assert_eq!(set.get::<u64>(0), 1u64 << read);
    }

    #[test]
    fn production_zone_ppoll_events_zero_parks_until_writer_close() {
        let mut w = world();
        let table = w.table(w.a_tid);
        let (read, write, _) = w.pipe(table, BLOCK);
        let mut fds = GuestUserBuffer::from_value(PollFd {
            fd: read,
            events: 0,
            revents: 0x7777,
        });
        let mut frame = zone_ppoll(&fds, None);
        w.map.publish(w.a_tid, table.to_raw()).unwrap();
        w.task.linux.file_table.store(w.a_tid, Ordering::Relaxed);
        w.queue(w.a_tid, MM, &frame, A_SVC);
        let record = w
            .zone
            .switch_in(SLOT, &carrick_sched_core::OwedPasses::new())
            .unwrap();
        w.queue(
            202,
            MM,
            &syscall(SYS_READ, read, 0x30000, 65536, B_SVC),
            B_SVC,
        );
        assert!(matches!(
            dispatch_zone_poll(&mut w, &mut frame),
            CompletionRoute::Served | CompletionRoute::WithWork
        ));
        assert!(w.zone.record(record).has_object_operation());
        assert_eq!(revents(&fds, 0), 0x7777);
        fds.write(0, 12345i32);
        fds.write(4, 0x1234i16);
        w.host_close(table, write);
        w.zone.clear_current(SLOT);
        assert!(
            w.zone
                .switch_in(SLOT, &carrick_sched_core::OwedPasses::new())
                .is_some()
        );
        w.task.execution.task.store(w.a_tid, Ordering::Relaxed);
        w.task.mm.thread_generation.store(1101, Ordering::Relaxed);
        w.task.linux.file_table.store(w.a_tid, Ordering::Relaxed);
        frame = zone_ppoll(&fds, None);
        assert_eq!(
            dispatch_zone_poll(&mut w, &mut frame),
            CompletionRoute::Served
        );
        assert_eq!(frame.x[0], 1);
        assert_eq!(
            fds.get::<PollFd>(0).fd,
            12345,
            "poll completion overwrote fd input"
        );
        assert_eq!(
            fds.get::<PollFd>(0).events,
            0x1234,
            "poll completion overwrote events input"
        );
        assert_ne!(
            revents(&fds, 0) & super::super::file_table::LINUX_POLLHUP,
            0
        );
    }

    /// #2018 / #3555 (ARM production entry): multi-fd `ppoll` over zone pipes
    /// parks through the transient-epoll readiness set, wakes when the second
    /// pipe receives data, and deduplicates > `MAX_MEMBER_ITEMS` dup'd
    /// descriptors pointing to the same pipe.
    #[test]
    fn production_zone_ppoll_multi_fd_parks_and_dedups_dups() {
        let mut w = world();
        let table = w.table(w.a_tid);
        let (r1, w1, _) = w.pipe(table, BLOCK);
        let (r2, w2, _) = w.pipe(table, BLOCK);
        // 5 distinct fds all aliasing r1 (> MAX_MEMBER_ITEMS = 4), plus r2.
        let mut entries = [PollFd::default(); 6];
        entries[0] = PollFd {
            fd: r1,
            events: LINUX_POLLIN,
            revents: 0x7777,
        };
        for slot in &mut entries[1..5] {
            let dup = w.host().dup(table, Fd(r1)).expect("dup r1").0;
            *slot = PollFd {
                fd: dup,
                events: LINUX_POLLIN,
                revents: 0x7777,
            };
        }
        entries[5] = PollFd {
            fd: r2,
            events: LINUX_POLLIN,
            revents: 0x7777,
        };
        let fds = GuestUserBuffer::from_values(&entries);
        let mut frame = syscall(73, 0, 0, 0, A_SVC);
        frame.x[0] = fds.arg();
        frame.x[1] = entries.len() as u64;
        frame.x[2] = 0;
        w.map.publish(w.a_tid, table.to_raw()).unwrap();
        w.task.linux.file_table.store(w.a_tid, Ordering::Relaxed);
        w.queue(w.a_tid, MM, &frame, A_SVC);
        let record = w
            .zone
            .switch_in(SLOT, &carrick_sched_core::OwedPasses::new())
            .unwrap();
        w.queue(
            202,
            MM,
            &syscall(SYS_READ, r1, 0x30000, 65536, B_SVC),
            B_SVC,
        );
        assert!(matches!(
            dispatch_zone_poll(&mut w, &mut frame),
            CompletionRoute::Served | CompletionRoute::WithWork
        ));
        assert!(
            w.zone.record(record).has_object_operation(),
            "multi-fd zone ppoll with 5 dup'd fds must park in ring, never return ENOSYS"
        );
        // Write 1 byte to w2 through the production ring write path -> wakes
        // the transient epoll and our parked multi-fd ppoll with POLLIN.
        w.mem.map(MM, 0x40000, PAGE);
        w.mem.write(MM, 0x40000, b"x");
        w.fork_table(table, 202);
        let b_ft = file_table_of(202, w.a_tid);
        let mut write_frame = syscall(SYS_WRITE, w2, 0x40000, 1, B_SVC);
        w.task.execution.task.store(202, Ordering::Relaxed);
        w.task.mm.thread_generation.store(1202, Ordering::Relaxed);
        w.task.linux.file_table.store(b_ft, Ordering::Relaxed);
        let written = w.call(&mut write_frame);
        assert_eq!(written, RETURNED);
        assert_eq!(write_frame.x[0], 1);
        w.zone.clear_current(SLOT);
        assert!(
            w.zone
                .switch_in(SLOT, &carrick_sched_core::OwedPasses::new())
                .is_some()
        );
        w.task.execution.task.store(w.a_tid, Ordering::Relaxed);
        w.task.mm.thread_generation.store(1101, Ordering::Relaxed);
        w.task.linux.file_table.store(w.a_tid, Ordering::Relaxed);
        frame = syscall(73, 0, 0, 0, A_SVC);
        frame.x[0] = fds.arg();
        frame.x[1] = entries.len() as u64;
        frame.x[2] = 0;
        assert_eq!(
            dispatch_zone_poll(&mut w, &mut frame),
            CompletionRoute::Served
        );
        assert_eq!(frame.x[0], 1, "only r2 should report readiness");
        for i in 0..5 {
            assert_eq!(revents(&fds, i), 0, "unready dup slot {i} must be 0");
        }
        assert_ne!(
            revents(&fds, 5) & LINUX_POLLIN,
            0,
            "second pipe slot must report POLLIN"
        );
        // Now write 1 byte to w1: all 5 dup'd slots must report POLLIN immediately.
        let mut write_frame = syscall(SYS_WRITE, w1, 0x40000, 1, A_SVC);
        let written = w.call(&mut write_frame);
        assert_eq!(written, RETURNED);
        assert_eq!(write_frame.x[0], 1);
        frame = syscall(73, 0, 0, 0, A_SVC);
        frame.x[0] = fds.arg();
        frame.x[1] = 5;
        frame.x[2] = 0;
        assert_eq!(
            dispatch_zone_poll(&mut w, &mut frame),
            CompletionRoute::Served
        );
        assert_eq!(frame.x[0], 5, "all 5 dup'd slots must report POLLIN");
        for i in 0..5 {
            assert_ne!(
                revents(&fds, i) & LINUX_POLLIN,
                0,
                "dup slot {i} must report POLLIN"
            );
        }
    }

    /// #3555 (ARM production entry): a single host-backed descriptor (such as
    /// a loopback TCP socket) in `ppoll` routes through the transient-epoll
    /// readiness set and stages a `ReadinessSetCtl` record on a native venue.
    #[test]
    fn production_zone_ppoll_host_descriptor_stages_readiness_set_ctl() {
        use carrick_core_abi::host_file::{HostFileOp, HostFileRequestView};
        let mut w = world();
        let table = w.table(w.a_tid);
        let token = carrick_el1_abi::ipc::HostResourceToken::new(91).unwrap();
        let host_fd = w
            .host()
            .open(
                table,
                Fd(0),
                Description::new(
                    IpcBacking::Host(token).encode(),
                    AccessMode::ReadWrite,
                    BLOCK,
                ),
                false,
            )
            .unwrap()
            .0;
        let fds = GuestUserBuffer::from_value(PollFd {
            fd: host_fd,
            events: LINUX_POLLIN,
            revents: 0,
        });
        let mut frame = zone_ppoll(&fds, None);
        w.map.publish(w.a_tid, table.to_raw()).unwrap();
        w.task.linux.file_table.store(w.a_tid, Ordering::Relaxed);
        w.queue(w.a_tid, MM, &frame, A_SVC);
        let record = w
            .zone
            .switch_in(SLOT, &carrick_sched_core::OwedPasses::new())
            .unwrap();
        crate::dispatch::test_ring_record::accept();
        let _ = dispatch_zone_poll(&mut w, &mut frame);
        let mut staged = crate::dispatch::test_ring_record::take()
            .expect("host-backed ppoll must stage ReadinessSetCtl");
        let view = HostFileRequestView::parse(&mut staged).expect("valid host file record");
        assert_eq!(view.header().op, HostFileOp::ReadinessSetCtl);
        assert!(
            w.zone.record(record).has_object_operation(),
            "ReadinessSetCtl must retain the PollWait operation for the rerun"
        );
    }

    /// #3599 (ARM production entry): a host-record slot (`slot.current() == None`,
    /// `slot.host_record() == Some(record)`) entering `dispatch_syscall_with_native`
    /// with a host-backed descriptor in `ppoll` exercises:
    /// 1. `retain_native_operation` falling back to `slot.host_record()` (`ipc.rs:3137`);
    /// 2. `serve_zone_readiness` taking the retained `PollWait` and reading `handback()`
    ///    through `slot.host_record()` (`ipc.rs:1213`) on an owed-set rebuild;
    /// 3. `gather_poll` returning `Forward` when `has_staged_ring_record()` is true
    ///    (`dispatch.rs:7331`) instead of rereading the mutated `timespec` (`-1`)
    ///    and overwriting the frame with `EINVAL` while leaving `PollWait` orphaned.
    #[test]
    fn production_zone_ppoll_host_record_slot_stages_and_rebuilds_readiness_set_ctl() {
        use carrick_core_abi::host_file::{HostFileOp, HostFileRequestView};
        let mut w = world();
        let table = w.table(w.a_tid);
        let token = carrick_el1_abi::ipc::HostResourceToken::new(91).unwrap();
        let host_fd = w
            .host()
            .open(
                table,
                Fd(0),
                Description::new(
                    IpcBacking::Host(token).encode(),
                    AccessMode::ReadWrite,
                    BLOCK,
                ),
                false,
            )
            .unwrap()
            .0;
        let fds = GuestUserBuffer::from_value(PollFd {
            fd: host_fd,
            events: LINUX_POLLIN,
            revents: 0,
        });
        let mut timeout = GuestUserBuffer::from_value([1i64, 0i64]);
        w.cpu.freq = 1_000_000;
        w.cpu.now = 100;
        w.map.publish(w.a_tid, table.to_raw()).unwrap();
        w.task.linux.file_table.store(w.a_tid, Ordering::Relaxed);
        // Install MM and a host-owned root record without switching it in:
        // slot.current() is None, slot.host_record() is Some(record).
        assert!(
            w.zone.install_space(SLOT, MM).is_some(),
            "host-loaded slot must install MM"
        );
        let record = w
            .zone
            .current_or_new(SLOT, identity(w.a_tid, MM))
            .expect("host_record slot must allocate");
        assert_eq!(w.zone.slot(SLOT).current(), None);
        assert_eq!(w.zone.slot(SLOT).host_record(), Some(record));

        // 1. Initial ppoll stages ReadinessSetCtl and retains PollWait on host_record().
        let mut frame = zone_ppoll(&fds, Some(&timeout));
        crate::dispatch::test_ring_record::accept();
        let route = dispatch_zone_poll(&mut w, &mut frame);
        assert_eq!(route, CompletionRoute::Forward);
        assert_eq!(frame.x[0], fds.arg());
        let mut staged = crate::dispatch::test_ring_record::take()
            .expect("host-record ppoll must stage ReadinessSetCtl");
        let view = HostFileRequestView::parse(&mut staged).expect("valid host file record");
        assert_eq!(view.header().op, HostFileOp::ReadinessSetCtl);
        assert!(
            w.zone.record(record).has_object_operation(),
            "ReadinessSetCtl must retain PollWait on host_record()"
        );

        // 2. Owed-set rebuild with an invalid guest timespec: serve_zone_readiness
        // takes the retained PollWait from host_record(), reuses the latched
        // op.deadline without rereading timespec, stages a fresh ReadinessSetCtl,
        // and gather_poll MUST return Forward via has_staged_ring_record() instead
        // of falling through to ppoll_timeout_ms(-1, 0) -> EINVAL.
        timeout.write::<[i64; 2]>(0, [-1, 0]);
        let mut frame = zone_ppoll(&fds, Some(&timeout));
        crate::dispatch::test_ring_record::accept();
        let route = dispatch_zone_poll(&mut w, &mut frame);
        assert_eq!(
            route,
            CompletionRoute::Forward,
            "gather_poll must return Forward when ReadinessSetCtl is already staged (x0={:#x})",
            frame.x[0],
        );
        assert_eq!(
            frame.x[0],
            fds.arg(),
            "gather_poll must not overwrite frame.x[0] with EINVAL on a staged record"
        );
        let mut rebuilt = crate::dispatch::test_ring_record::take()
            .expect("owed rebuild must stage a fresh ReadinessSetCtl");
        let view = HostFileRequestView::parse(&mut rebuilt).expect("valid rebuilt record");
        assert_eq!(view.header().op, HostFileOp::ReadinessSetCtl);
        assert!(w.zone.record(record).has_object_operation());
    }

    /// #3555 / PR #3569 P0-1 (ARM production entry): zone-alias dedup must not
    /// widen interest across slots. Covers `[{r1, 0}, {dup(r1), POLLIN}]`,
    /// `[{r1, POLLOUT}, {dup(r1), POLLIN}]`, `[{w1, 0}, {dup(w1), POLLOUT}]`,
    /// and a parked wake on `[{r1, 0}, {dup(r1), POLLIN}]`.
    #[test]
    fn production_zone_ppoll_alias_does_not_widen_interest() {
        let mut w = world();
        let table = w.table(w.a_tid);
        let (r1, w1, _) = w.pipe(table, BLOCK);
        let r1_dup = w.host().dup(table, Fd(r1)).expect("dup r1").0;
        let w1_dup = w.host().dup(table, Fd(w1)).expect("dup w1").0;
        w.map.publish(w.a_tid, table.to_raw()).unwrap();
        w.task.linux.file_table.store(w.a_tid, Ordering::Relaxed);
        w.mem.map(MM, 0x40000, PAGE);
        w.mem.write(MM, 0x40000, b"x");

        // Case 1: parked wake on [{r1, events: 0}, {dup(r1), POLLIN}].
        let parked_fds = GuestUserBuffer::from_values(&[
            PollFd {
                fd: r1,
                events: 0,
                revents: 0x5a5a,
            },
            PollFd {
                fd: r1_dup,
                events: LINUX_POLLIN,
                revents: 0x5a5a,
            },
        ]);
        let mut frame = syscall(73, 0, 0, 0, A_SVC);
        frame.x[0] = parked_fds.arg();
        frame.x[1] = 2;
        frame.x[2] = 0;
        w.queue(w.a_tid, MM, &frame, A_SVC);
        let record = w
            .zone
            .switch_in(SLOT, &carrick_sched_core::OwedPasses::new())
            .unwrap();
        w.queue(
            202,
            MM,
            &syscall(SYS_READ, r1, 0x30000, 65536, B_SVC),
            B_SVC,
        );
        assert!(matches!(
            dispatch_zone_poll(&mut w, &mut frame),
            CompletionRoute::Served | CompletionRoute::WithWork
        ));
        assert!(
            w.zone.record(record).has_object_operation(),
            "unready aliased ppoll must park"
        );
        // Write 1 byte to w1 from peer task 202 to wake the parked ppoll.
        w.fork_table(table, 202);
        let b_ft = file_table_of(202, w.a_tid);
        let mut write_frame = syscall(SYS_WRITE, w1, 0x40000, 1, B_SVC);
        w.task.execution.task.store(202, Ordering::Relaxed);
        w.task.mm.thread_generation.store(1202, Ordering::Relaxed);
        w.task.linux.file_table.store(b_ft, Ordering::Relaxed);
        assert_eq!(w.call(&mut write_frame), RETURNED);
        assert_eq!(write_frame.x[0], 1);
        w.zone.clear_current(SLOT);
        assert!(
            w.zone
                .switch_in(SLOT, &carrick_sched_core::OwedPasses::new())
                .is_some()
        );
        w.task.execution.task.store(w.a_tid, Ordering::Relaxed);
        w.task.mm.thread_generation.store(1101, Ordering::Relaxed);
        w.task.linux.file_table.store(w.a_tid, Ordering::Relaxed);
        frame = syscall(73, 0, 0, 0, A_SVC);
        frame.x[0] = parked_fds.arg();
        frame.x[1] = 2;
        frame.x[2] = 0;
        assert_eq!(
            dispatch_zone_poll(&mut w, &mut frame),
            CompletionRoute::Served
        );
        assert_eq!(
            (frame.x[0], revents(&parked_fds, 0), revents(&parked_fds, 1)),
            (1, 0, LINUX_POLLIN),
            "parked wake must not widen slot 0 (events=0) with slot 1's POLLIN"
        );

        // Case 2: already-readable [{r1, events: 0}, {dup(r1), POLLIN}].
        let fds_zero_in = GuestUserBuffer::from_values(&[
            PollFd {
                fd: r1,
                events: 0,
                revents: 0x7777,
            },
            PollFd {
                fd: r1_dup,
                events: LINUX_POLLIN,
                revents: 0x7777,
            },
        ]);
        frame = syscall(73, 0, 0, 0, A_SVC);
        frame.x[0] = fds_zero_in.arg();
        frame.x[1] = 2;
        frame.x[2] = 0;
        assert_eq!(
            dispatch_zone_poll(&mut w, &mut frame),
            CompletionRoute::Served
        );
        assert_eq!(
            (
                frame.x[0],
                revents(&fds_zero_in, 0),
                revents(&fds_zero_in, 1)
            ),
            (1, 0, LINUX_POLLIN),
            "slot 0 (events=0) must remain 0 when aliased with POLLIN"
        );

        // Case 3: POLLOUT-only alias on readable pipe [{r1, POLLOUT}, {dup(r1), POLLIN}].
        let fds_out_in = GuestUserBuffer::from_values(&[
            PollFd {
                fd: r1,
                events: LINUX_POLLOUT,
                revents: 0x7777,
            },
            PollFd {
                fd: r1_dup,
                events: LINUX_POLLIN,
                revents: 0x7777,
            },
        ]);
        frame = syscall(73, 0, 0, 0, A_SVC);
        frame.x[0] = fds_out_in.arg();
        frame.x[1] = 2;
        frame.x[2] = 0;
        assert_eq!(
            dispatch_zone_poll(&mut w, &mut frame),
            CompletionRoute::Served
        );
        assert_eq!(
            (frame.x[0], revents(&fds_out_in, 0), revents(&fds_out_in, 1)),
            (1, 0, LINUX_POLLIN),
            "POLLOUT-only alias on readable pipe must report 0"
        );

        // Case 4: POLLOUT-only alias on writable pipe [{w1, events: 0}, {dup(w1), POLLOUT}].
        let fds_zero_out = GuestUserBuffer::from_values(&[
            PollFd {
                fd: w1,
                events: 0,
                revents: 0x7777,
            },
            PollFd {
                fd: w1_dup,
                events: LINUX_POLLOUT,
                revents: 0x7777,
            },
        ]);
        frame = syscall(73, 0, 0, 0, A_SVC);
        frame.x[0] = fds_zero_out.arg();
        frame.x[1] = 2;
        frame.x[2] = 0;
        assert_eq!(
            dispatch_zone_poll(&mut w, &mut frame),
            CompletionRoute::Served
        );
        assert_eq!(
            (
                frame.x[0],
                revents(&fds_zero_out, 0),
                revents(&fds_zero_out, 1)
            ),
            (1, 0, LINUX_POLLOUT),
            "slot 0 (events=0) on writable pipe must remain 0 when aliased with POLLOUT"
        );
    }

    #[test]
    fn production_zone_ppoll_alias_preserves_pollnval_and_clears_negative_fd() {
        let mut w = world();
        let table = w.table(w.a_tid);
        let (r1, w1, _) = w.pipe(table, BLOCK);
        let r1_dup = w.host().dup(table, Fd(r1)).expect("dup r1").0;
        w.map.publish(w.a_tid, table.to_raw()).unwrap();
        w.task.linux.file_table.store(w.a_tid, Ordering::Relaxed);
        w.mem.map(MM, 0x40000, PAGE);
        w.mem.write(MM, 0x40000, b"x");

        // Make r1 readable via production write.
        let mut write_frame = syscall(SYS_WRITE, w1, 0x40000, 1, A_SVC);
        assert_eq!(w.call(&mut write_frame), RETURNED);
        assert_eq!(write_frame.x[0], 1);

        // Case 1: exact repro [{r1, POLLIN}, {dup(r1), POLLIN}, {900, POLLIN}]
        // -> (3, POLLIN, POLLIN, POLLNVAL).
        let fds_nval = GuestUserBuffer::from_values(&[
            PollFd {
                fd: r1,
                events: LINUX_POLLIN,
                revents: 0x5a5a,
            },
            PollFd {
                fd: r1_dup,
                events: LINUX_POLLIN,
                revents: 0x5a5a,
            },
            PollFd {
                fd: 900,
                events: LINUX_POLLIN,
                revents: 0x5a5a,
            },
        ]);
        let mut frame = syscall(73, 0, 0, 0, A_SVC);
        frame.x[0] = fds_nval.arg();
        frame.x[1] = 3;
        frame.x[2] = 0;
        assert_eq!(
            dispatch_zone_poll(&mut w, &mut frame),
            CompletionRoute::Served
        );
        assert_eq!(
            (
                frame.x[0],
                revents(&fds_nval, 0),
                revents(&fds_nval, 1),
                revents(&fds_nval, 2),
            ),
            (3, LINUX_POLLIN, LINUX_POLLIN, LINUX_POLLNVAL),
            "closed fd 900 mixed with aliased pipe fds must report POLLNVAL"
        );

        // Case 2: negative fd mixed with aliases and a closed fd
        // [{r1, POLLIN}, {-1, POLLIN}, {dup(r1), POLLIN}, {900, POLLIN}]
        // -> (3, POLLIN, 0, POLLIN, POLLNVAL).
        let fds_neg_and_nval = GuestUserBuffer::from_values(&[
            PollFd {
                fd: r1,
                events: LINUX_POLLIN,
                revents: 0x5a5a,
            },
            PollFd {
                fd: -1,
                events: LINUX_POLLIN,
                revents: 0x5a5a,
            },
            PollFd {
                fd: r1_dup,
                events: LINUX_POLLIN,
                revents: 0x5a5a,
            },
            PollFd {
                fd: 900,
                events: LINUX_POLLIN,
                revents: 0x5a5a,
            },
        ]);
        frame = syscall(73, 0, 0, 0, A_SVC);
        frame.x[0] = fds_neg_and_nval.arg();
        frame.x[1] = 4;
        frame.x[2] = 0;
        assert_eq!(
            dispatch_zone_poll(&mut w, &mut frame),
            CompletionRoute::Served
        );
        assert_eq!(
            (
                frame.x[0],
                revents(&fds_neg_and_nval, 0),
                revents(&fds_neg_and_nval, 1),
                revents(&fds_neg_and_nval, 2),
                revents(&fds_neg_and_nval, 3),
            ),
            (3, LINUX_POLLIN, 0, LINUX_POLLIN, LINUX_POLLNVAL),
            "negative fd mixed with aliases must yield revents 0 while closed fd keeps POLLNVAL"
        );

        // Case 3: negative fd mixed with mixed-events aliases (no closed fd)
        // [{r1, 0}, {-7, POLLIN}, {dup(r1), POLLIN}] -> (1, 0, 0, POLLIN).
        let fds_neg_alias = GuestUserBuffer::from_values(&[
            PollFd {
                fd: r1,
                events: 0,
                revents: 0x5a5a,
            },
            PollFd {
                fd: -7,
                events: LINUX_POLLIN,
                revents: 0x5a5a,
            },
            PollFd {
                fd: r1_dup,
                events: LINUX_POLLIN,
                revents: 0x5a5a,
            },
        ]);
        frame = syscall(73, 0, 0, 0, A_SVC);
        frame.x[0] = fds_neg_alias.arg();
        frame.x[1] = 3;
        frame.x[2] = 0;
        assert_eq!(
            dispatch_zone_poll(&mut w, &mut frame),
            CompletionRoute::Served
        );
        assert_eq!(
            (
                frame.x[0],
                revents(&fds_neg_alias, 0),
                revents(&fds_neg_alias, 1),
                revents(&fds_neg_alias, 2),
            ),
            (1, 0, 0, LINUX_POLLIN),
            "negative fd mixed with aliases must yield revents 0 without widening slot 0"
        );
    }

    /// The x86 CPL0 process owner of one born-in-zone task.
    struct X86PollProcess<'a> {
        task: &'a CurrentTask,
        binding: carrick_el1_abi::ExecutionBinding,
        handoff:
            Option<carrick_el1_abi::EntryHandoffReceipt<carrick_sched_core::ParkedContextWords>>,
    }
    impl
        carrick_personality_linux::lifecycle::ProcessNative<
            '_,
            carrick_sched_core::ParkedContextWords,
        > for X86PollProcess<'_>
    {
        fn is_root_process(&self) -> bool {
            true
        }
        fn binding(&self) -> carrick_el1_abi::ExecutionBinding {
            self.binding
        }
        fn complete_copyout(
            &mut self,
            address: carrick_guest_arch::UserVa,
            bytes: Vec<u8>,
            result: carrick_personality_linux::abi::entry::SyscallResult,
        ) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
            let mut copy = crate::file::ValidatedCopy {
                task: self.task,
                validator: &crate::file::HardwareValidator,
            };
            let result = if crate::file::UserCopy::copy_out(&mut copy, address.raw(), &bytes) {
                result
            } else {
                carrick_personality_linux::abi::entry::SyscallResult::new(
                    carrick_syscall_abi::LINUX_EFAULT.guest_retval(),
                )
            };
            carrick_personality_linux::lifecycle::LifecycleOutcome::Returned {
                result,
                work: false,
            }
        }
        fn take_handoff_receipt(
            &mut self,
        ) -> Option<carrick_el1_abi::EntryHandoffReceipt<carrick_sched_core::ParkedContextWords>>
        {
            self.handoff.take()
        }
        fn store_handoff_receipt(
            &mut self,
            receipt: carrick_el1_abi::EntryHandoffReceipt<carrick_sched_core::ParkedContextWords>,
        ) {
            self.handoff = Some(receipt);
        }
        fn wait_guest_copy(
            &mut self,
            _: carrick_core::user_copy::GuestCopyRequest,
        ) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
            panic!("unexpected copy wait")
        }
        fn fork(
            &mut self,
            _: carrick_personality_linux::lifecycle::ProcessForkChildTid,
        ) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
            panic!("unexpected fork")
        }
        fn wait4(
            &mut self,
            _: carrick_personality_linux::lifecycle::ProcessWaitPid,
            _: carrick_guest_arch::UserVa,
            _: carrick_personality_linux::lifecycle::LinuxWaitOptions,
            _: carrick_guest_arch::UserVa,
        ) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
            panic!("unexpected wait4")
        }
        fn exit_group(&mut self, _: u8) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
            panic!("unexpected exit_group")
        }
    }

    #[test]
    fn x86_cpl0_zone_poll_parks_until_last_writer_closes() {
        for (native, timeout) in [
            (carrick_syscall_abi::syscall_x86_64::X86_PPOLL.raw(), 0u64),
            (
                carrick_syscall_abi::syscall_x86_64::X86_POLL.raw(),
                (-1i32 as u32) as u64,
            ),
        ] {
            let w = world();
            let layout = Layout::new::<
                carrick_sched_core::ZoneTables<carrick_sched_core::ParkedContextWords>,
            >();
            // SAFETY: all-zero is a valid empty zone table.
            let x86_zone: &carrick_sched_core::ZoneTables<carrick_sched_core::ParkedContextWords> = unsafe {
                &*std::alloc::alloc_zeroed(layout)
                    .cast::<carrick_sched_core::ZoneTables<carrick_sched_core::ParkedContextWords>>(
                    )
            };
            x86_zone
                .bind_ipc_operation_slots(
                    w.region.operation_slot_generation(),
                    &HostWait,
                    &|owned| {
                        let _ = owned.into_parts();
                    },
                )
                .unwrap();
            x86_zone.spaces.set_idle_ttbr(IDLE_TTBR);
            let mm_index = x86_zone
                .spaces
                .publish_closed(MM, TTBR_MM, TTBR_MM)
                .unwrap();
            x86_zone.spaces.open(mm_index);
            let peer_slot = SlotId::new(1);
            let affinity = (1u64 << SLOT.raw()) | (1u64 << peer_slot.raw());
            for (slot, tid, serial) in [(SLOT, w.a_tid, 1101u64), (peer_slot, 202u64, 1202u64)] {
                x86_zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
                x86_zone.publish_slot(
                    slot,
                    MM,
                    Some(u32::from(slot.raw())),
                    affinity,
                    &carrick_sched_core::OwedPasses::new(),
                );
                let here = carrick_sched_core::ExecutionSlot::zone(slot);
                x86_zone.occupancy.vacate_any(here);
                assert!(x86_zone.occupancy.replace(here, 0, MM));
                x86_zone.enter_guest(slot);
                let rec = x86_zone
                    .alloc_record(carrick_el1_abi::ThreadIdentity {
                        tid,
                        serial,
                        mm: MM,
                        file_table: tid,
                        generation: 1,
                        affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                        affinity,
                        lifecycle_page: 0,
                        control_slot: 0,
                    })
                    .unwrap();
                assert!(x86_zone.mark_native_owned(rec));
                assert!(
                    x86_zone
                        .requeue_preempted(slot, rec, &carrick_sched_core::OwedPasses::new())
                        .is_queued()
                );
            }
            let parent_record = x86_zone
                .switch_in(SLOT, &carrick_sched_core::OwedPasses::new())
                .unwrap();
            let _child_record = x86_zone
                .switch_in(peer_slot, &carrick_sched_core::OwedPasses::new())
                .unwrap();

            let parent_table = w
                .host()
                .create_table(1024, &mut w.descriptor_extent(64))
                .unwrap();
            let (read, write, _) = w.pipe(parent_table, BLOCK);
            let child_table = w
                .host()
                .fork(parent_table, &mut w.descriptor_extent(64))
                .unwrap();
            w.map.publish_owned(w.a_tid, parent_table.to_raw()).unwrap();
            w.map.publish_owned(202, child_table.to_raw()).unwrap();

            let tables = delegated();
            let venue = IpcVenue {
                region: *w.region,
                tables: &w.tables,
            };
            let dispatch_x86 = |slot: SlotId, tid: u64, serial: u64, frame: &mut X86PollFrame| {
                let task = CurrentTask::new();
                task.set(
                    El1TaskId::from_linux_tid(tid as i32),
                    carrick_el1_abi::SnapshotGeneration::from_raw(1),
                    tid,
                );
                task.mm.key.store(MM, Ordering::Relaxed);
                task.mm.thread_generation.store(serial, Ordering::Relaxed);
                let mut process = X86PollProcess {
                    task: &task,
                    binding: crate::common_entry::execution_binding(&task),
                    handoff: None,
                };
                if x86_zone.slot(slot).state().is_idle() {
                    x86_zone.leave_idle(slot);
                }
                let route = crate::dispatch::dispatch_syscall_with_native::<
                    _,
                    FakeCpu,
                    HardwareUserWord,
                    _,
                    carrick_sched_core::ParkedContextWords,
                >(
                    frame,
                    w.counters,
                    core::slice::from_ref(&task),
                    &tables.fd_map,
                    &tables.objects,
                    &tables.opens,
                    &[],
                    &tables.names,
                    None,
                    Some(&venue),
                    None,
                    Some(&mut process),
                    Some(carrick_el1_abi::BornInZoneSource {
                        zone: x86_zone,
                        slot,
                    }),
                    None,
                    |_| core::ptr::null_mut(),
                );
                if route == CompletionRoute::Suspended && x86_zone.slot(slot).current().is_none() {
                    x86_zone.enter_idle(slot, true, &carrick_sched_core::OwedPasses::new());
                }
                route
            };

            // Parent closes its own write end; child still holds one writer.
            let mut parent_close = X86PollFrame::close(SLOT, write);
            assert_eq!(
                dispatch_x86(SLOT, w.a_tid, 1101, &mut parent_close),
                CompletionRoute::Served
            );
            assert_eq!(parent_close.frame.x[0], 0);

            let mut fds = GuestUserBuffer::from_value(PollFd {
                fd: read,
                events: LINUX_POLLIN,
                revents: 0x5a5a,
            });
            let mut poll_frame = X86PollFrame::new(native, [fds.arg(), 1, timeout, 0, 8]);
            assert_eq!(
                dispatch_x86(SLOT, w.a_tid, 1101, &mut poll_frame),
                CompletionRoute::Suspended,
                "native {native}: x86 zone poll must park when writer is still open"
            );
            assert!(x86_zone.record(parent_record).has_object_operation());
            assert_eq!(revents(&fds, 0), 0x5a5a);
            fds.write(0, 12345i32);
            fds.write(4, 0x1234i16);

            // Child closes the last writer on peer_slot; parent must wake on SLOT.
            let mut child_close = X86PollFrame::close(peer_slot, write);
            assert_eq!(
                dispatch_x86(peer_slot, 202, 1202, &mut child_close),
                CompletionRoute::Served
            );
            assert_eq!(child_close.frame.x[0], 0);
            assert_eq!(
                x86_zone.switch_in(SLOT, &carrick_sched_core::OwedPasses::new()),
                Some(parent_record),
                "native {native}: last writer close on x86 must wake the parked poll record"
            );

            let mut resume_frame = X86PollFrame::new(native, [fds.arg(), 1, timeout, 0, 8]);
            assert_eq!(
                dispatch_x86(SLOT, w.a_tid, 1101, &mut resume_frame),
                CompletionRoute::Served
            );
            assert_eq!(resume_frame.frame.x[0], 1);
            assert_eq!(fds.get::<PollFd>(0).fd, 12345);
            assert_eq!(fds.get::<PollFd>(0).events, 0x1234);
            assert_eq!(revents(&fds, 0), super::super::file_table::LINUX_POLLHUP);
        }
    }

    #[test]
    fn production_zone_ppoll_full_writer_with_both_interests_wakes_on_drain() {
        let mut w = world();
        let table = w.table(w.a_tid);
        let (read, write, _) = w.pipe(table, BLOCK);
        w.mem.write(MM, 0x10000, &std::vec![1; 65536]);
        let mut write_frame = syscall(SYS_WRITE, write, 0x10000, 65536, A_SVC);
        assert_eq!(
            (w.call(&mut write_frame), write_frame.x[0]),
            (RETURNED, 65536)
        );
        let fds = GuestUserBuffer::from_value(PollFd {
            fd: write,
            events: LINUX_POLLIN | LINUX_POLLOUT,
            revents: 0x7777,
        });
        let mut frame = zone_ppoll(&fds, None);
        w.map.publish(w.a_tid, table.to_raw()).unwrap();
        w.task.linux.file_table.store(w.a_tid, Ordering::Relaxed);
        w.queue(w.a_tid, MM, &frame, A_SVC);
        let record = w
            .zone
            .switch_in(SLOT, &carrick_sched_core::OwedPasses::new())
            .unwrap();
        w.queue(
            202,
            MM,
            &syscall(SYS_READ, read, 0x30000, 65536, B_SVC),
            B_SVC,
        );
        assert!(matches!(
            dispatch_zone_poll(&mut w, &mut frame),
            CompletionRoute::Served | CompletionRoute::WithWork
        ));
        assert!(w.zone.record(record).has_object_operation());
        w.map.publish(202, table.to_raw()).unwrap();
        w.task.execution.task.store(202, Ordering::Relaxed);
        w.task.mm.thread_generation.store(1202, Ordering::Relaxed);
        w.task.linux.file_table.store(202, Ordering::Relaxed);
        w.mem.map(MM, 0x30000, 65536);
        let mut drain = syscall(SYS_READ, read, 0x30000, 65536, B_SVC);
        assert_eq!((w.call(&mut drain), drain.x[0]), (RETURNED, 65536));
        // Remove the peer's running claim before selecting the notified waiter.
        w.zone.clear_current(SLOT);
        assert!(
            w.zone
                .switch_in(SLOT, &carrick_sched_core::OwedPasses::new())
                .is_some(),
            "drain must wake the writer lane"
        );
        w.task.execution.task.store(w.a_tid, Ordering::Relaxed);
        w.task.mm.thread_generation.store(1101, Ordering::Relaxed);
        w.task.linux.file_table.store(w.a_tid, Ordering::Relaxed);
        frame = zone_ppoll(&fds, None);
        assert_eq!(
            dispatch_zone_poll(&mut w, &mut frame),
            CompletionRoute::Served
        );
        assert_eq!(frame.x[0], 1);
        assert_ne!(revents(&fds, 0) & LINUX_POLLOUT, 0);
    }

    /// A ppoll set: one ready eventfd first, then negative (ignored) entries.
    fn eventfd_set(event: i32, nfds: usize) -> GuestUserBuffer {
        let mut fds = std::vec![
            PollFd {
                fd: -1,
                events: LINUX_POLLIN,
                revents: 0x7777,
            };
            nfds
        ];
        if let Some(first) = fds.first_mut() {
            first.fd = event;
        }
        GuestUserBuffer::from_values(&fds)
    }

    /// A zero `struct timespec` in guest user memory.
    fn zero_timespec() -> GuestUserBuffer {
        GuestUserBuffer::from_values(&ZERO_TIMESPEC)
    }

    fn revents(fds: &GuestUserBuffer, index: usize) -> i16 {
        fds.get::<PollFd>(index).revents
    }

    const ZERO_TIMESPEC: [i64; 2] = [0, 0];
    const UNMAPPED: u64 = 0xffff_ffff_ffff_f000;

    #[test]
    fn x86_shared_poll_preserves_fields_changed_during_host_wait() {
        let w = world();
        let tables = delegated();
        let file_table = w.task.linux.file_table.load(Ordering::Acquire).max(1);
        let mut pipe = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
        crate::file_table::admit_host_fd(
            &tables.fd_map,
            &tables.opens,
            &tables.objects,
            file_table,
            4,
            pipe[1],
            0,
        )
        .unwrap();
        let fds = GuestUserBuffer::from_value(PollFd {
            fd: 4,
            events: LINUX_POLLOUT,
            revents: 0,
        });
        let address = fds.arg();
        let mut frame = X86PollFrame::new(
            carrick_syscall_abi::syscall_x86_64::X86_POLL.raw(),
            [address, 1, 1000, 0, 0],
        );
        frame.during_wait = Some(Box::new(move || {
            // SAFETY: the live guest buffer contains this pollfd throughout dispatch.
            unsafe {
                (address as *mut i32).write_unaligned(-1);
                ((address + 4) as *mut i16).write_unaligned(LINUX_POLLIN);
            }
        }));
        let route = dispatch_poll(&w, &mut frame, None, &tables);
        let published = fds.get::<PollFd>(0);
        unsafe {
            libc::close(pipe[0]);
            libc::close(pipe[1]);
        }
        assert_eq!(route, CompletionRoute::Served);
        assert_eq!(frame.queries, [(1, 1000)]);
        assert_eq!(frame.frame.x[0] as i64, 1);
        assert_eq!(published.fd, -1);
        assert_eq!(published.events, LINUX_POLLIN);
        assert_eq!(published.revents, LINUX_POLLOUT);
    }

    #[test]
    fn arm_immediate_poll_writes_only_the_writable_revents_page() {
        let w = world();
        let tables = delegated();
        let mut fds = GuestUserBuffer::zeroed(4104);
        let record_offset = 4096 - 6;
        fds.write(
            record_offset,
            PollFd {
                fd: -1,
                events: LINUX_POLLIN,
                revents: 0x7777,
            },
        );
        let record = fds.arg_at(record_offset);
        let boundary = fds.arg_at(4096);
        carrick_el1::substrate::file::TEST_USER_ACCESS.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |address, len, access| {
                access != carrick_guest_arch::Access::Write
                    || address.raw() >= boundary
                    || address.raw() + len.raw() <= record
            }));
        });
        let timeout = zero_timespec();
        let mut frame = TrapFrame::default();
        frame.x[..5].copy_from_slice(&[record, 1, timeout.arg(), 0, 0]);
        frame.x[8] = carrick_syscall_abi::nr::PPOLL.raw();
        let route = dispatch_poll(&w, &mut frame, None, &tables);
        carrick_el1::substrate::file::TEST_USER_ACCESS.with(|hook| {
            *hook.borrow_mut() = None;
        });
        let published: PollFd = fds.read(record_offset);
        assert_eq!(route, CompletionRoute::Served);
        assert_eq!(frame.x[0] as i64, 0);
        assert_eq!(published.fd, -1);
        assert_eq!(published.events, LINUX_POLLIN);
        assert_eq!(published.revents, 0);
    }

    #[test]
    fn immediate_poll_copyout_scales_as_one_revents_field_per_entry() {
        let w = world();
        let tables = delegated();
        let timeout = zero_timespec();
        for count in [1, 8, 64] {
            for x86 in [false, true] {
                let fds = GuestUserBuffer::from_values(&vec![
                    PollFd {
                        fd: -1,
                        events: LINUX_POLLIN,
                        revents: 0x7777,
                    };
                    count
                ]);
                let writes = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
                let observed = writes.clone();
                carrick_el1::substrate::file::TEST_USER_ACCESS.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(move |address, len, access| {
                        if access == carrick_guest_arch::Access::Write {
                            observed.borrow_mut().push((address.raw(), len.raw()));
                        }
                        true
                    }));
                });
                let route = if x86 {
                    let mut frame = X86PollFrame::new(
                        carrick_syscall_abi::syscall_x86_64::X86_POLL.raw(),
                        [fds.arg(), count as u64, 0, 0, 0],
                    );
                    dispatch_poll(&w, &mut frame, None, &tables)
                } else {
                    let mut frame = TrapFrame::default();
                    frame.x[..5].copy_from_slice(&[fds.arg(), count as u64, timeout.arg(), 0, 0]);
                    frame.x[8] = carrick_syscall_abi::nr::PPOLL.raw();
                    dispatch_poll(&w, &mut frame, None, &tables)
                };
                carrick_el1::substrate::file::TEST_USER_ACCESS.with(|hook| {
                    *hook.borrow_mut() = None;
                });
                assert_eq!(route, CompletionRoute::Served);
                let expected: Vec<_> = (0..count)
                    .map(|index| (fds.arg() + (index * 8 + 6) as u64, 2))
                    .collect();
                assert_eq!(*writes.borrow(), expected, "x86={x86}, count={count}");
                assert!((0..count).all(|index| revents(&fds, index) == 0));
            }
        }
    }

    /// ppoll(2)/poll(2): nfds above the caller's soft RLIMIT_NOFILE is
    /// EINVAL; at the limit the set is served. Linux reads the timespec and
    /// then the signal mask before it compares nfds, so their EFAULTs win.
    #[test]
    fn ppoll_nfds_is_bounded_by_the_tables_soft_rlimit_nofile() {
        let w = world();
        let a = w.table(w.a_tid);
        let event = w.eventfd(a, 5, EventMode::Counter, BLOCK);
        let venue = w.venue();
        let tables = delegated();
        for limit in [64usize, 2048] {
            w.host().set_limit(a, limit).unwrap();
            for native in [
                carrick_syscall_abi::nr::PPOLL.raw(),
                carrick_syscall_abi::syscall_x86_64::X86_PPOLL.raw(),
            ] {
                let call = |fds: &GuestUserBuffer, nfds: usize, timespec: u64| {
                    let args = [fds.arg(), nfds as u64, timespec, 0, 0];
                    if native == carrick_syscall_abi::nr::PPOLL.raw() {
                        let mut frame = TrapFrame::default();
                        frame.x[..5].copy_from_slice(&args);
                        frame.x[8] = native;
                        let route = dispatch_poll(&w, &mut frame, Some(&venue), &tables);
                        (route, frame.x[0] as i64)
                    } else {
                        let mut frame = X86PollFrame::new(native, args);
                        let route = dispatch_poll(&w, &mut frame, Some(&venue), &tables);
                        assert!(frame.queries.is_empty(), "an in-zone set never crosses");
                        (route, frame.frame.x[0] as i64)
                    }
                };
                let zero = zero_timespec();
                let timespec = zero.arg();
                let fds = eventfd_set(event, limit + 1);
                assert_eq!(
                    call(&fds, limit + 1, timespec),
                    (CompletionRoute::Served, -22),
                    "limit {limit}, native {native}: nfds = limit + 1"
                );
                assert_eq!(revents(&fds, 0), 0x7777, "EINVAL publishes no revents");
                assert_eq!(
                    call(&fds, limit + 1, UNMAPPED),
                    (CompletionRoute::Served, -14),
                    "the timespec is read before nfds is compared"
                );
                assert_eq!(
                    call(&fds, limit, timespec),
                    (CompletionRoute::Served, 1),
                    "limit {limit}, native {native}: nfds = limit"
                );
                assert_eq!(revents(&fds, 0), LINUX_POLLIN);
                assert!((1..limit).all(|index| revents(&fds, index) == 0));
                assert_eq!(revents(&fds, limit), 0x7777, "past nfds stays untouched");
            }
        }
        // ppoll's sigsetsize is checked before nfds: EINVAL either way, but a
        // valid size with an unreadable mask is EFAULT, not nfds' EINVAL.
        let fds = eventfd_set(event, 1);
        let zero = zero_timespec();
        let mut frame = TrapFrame::default();
        frame.x[..5].copy_from_slice(&[fds.arg(), 2049, zero.arg(), UNMAPPED, 8]);
        frame.x[8] = carrick_syscall_abi::nr::PPOLL.raw();
        assert_eq!(
            dispatch_poll(&w, &mut frame, Some(&venue), &tables),
            CompletionRoute::Served
        );
        assert_eq!(frame.x[0] as i64, -14);
    }

    /// A set within RLIMIT_NOFILE that the ring cannot allocate is ENOMEM
    /// (poll(2): "Unable to allocate memory for kernel data structures"),
    /// never an aborting allocation, and it reads and writes no user memory.
    #[test]
    fn ppoll_set_the_ring_cannot_allocate_is_enomem() {
        let w = world();
        let a = w.table(w.a_tid);
        let event = w.eventfd(a, 5, EventMode::Counter, BLOCK);
        w.host().set_limit(a, 2048).unwrap();
        let venue = w.venue();
        let tables = delegated();
        // x86 CPL0's delegated namespace, at its 1024 cap.
        let fds = eventfd_set(9, 1024);
        let mut frame = X86PollFrame::new(
            carrick_syscall_abi::syscall_x86_64::X86_POLL.raw(),
            [fds.arg(), 1024, 0, 0, 0],
        );
        let route = {
            let _refuse = RefuseAllocations::from(1024 * core::mem::size_of::<PollFd>());
            dispatch_poll(&w, &mut frame, None, &tables)
        };
        assert_eq!(
            (route, frame.frame.x[0] as i64),
            (CompletionRoute::Served, -12)
        );
        assert!(frame.queries.is_empty(), "nothing crosses");
        assert_eq!(revents(&fds, 0), 0x7777, "ENOMEM publishes no revents");
        // The pollfd array fits but the host-entry array for the readiness
        // crossing does not: still ENOMEM, nothing crosses, no revents.
        let entry_bytes = 1024 * core::mem::size_of::<carrick_el1_abi::HostReadinessEntry>();
        assert!(entry_bytes > 1024 * core::mem::size_of::<PollFd>());
        let file_table = w.task.linux.file_table.load(Ordering::Acquire).max(1);
        let mut pipe = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
        crate::file_table::admit_host_fd(
            &tables.fd_map,
            &tables.opens,
            &tables.objects,
            file_table,
            4,
            pipe[1],
            0,
        )
        .unwrap();
        let fds = GuestUserBuffer::from_values(
            &[PollFd {
                fd: 4,
                events: LINUX_POLLOUT,
                revents: 0x7777,
            }; 1024],
        );
        let mut frame = X86PollFrame::new(
            carrick_syscall_abi::syscall_x86_64::X86_POLL.raw(),
            [fds.arg(), 1024, 0, 0, 0],
        );
        let route = {
            let _refuse = RefuseAllocations::from(entry_bytes);
            dispatch_poll(&w, &mut frame, None, &tables)
        };
        assert_eq!(
            (route, frame.frame.x[0] as i64),
            (CompletionRoute::Served, -12)
        );
        assert!(frame.queries.is_empty(), "nothing crosses");
        assert!(
            (0..1024).all(|index| revents(&fds, index) == 0x7777),
            "no revents"
        );
        unsafe {
            libc::close(pipe[0]);
            libc::close(pipe[1]);
        }
        // A ring table whose soft limit admits the set.
        let fds = eventfd_set(event, 2048);
        let zero = zero_timespec();
        for native in [
            carrick_syscall_abi::nr::PPOLL.raw(),
            carrick_syscall_abi::syscall_x86_64::X86_PPOLL.raw(),
        ] {
            let args = [fds.arg(), 2048, zero.arg(), 0, 0];
            let result = {
                let _refuse = RefuseAllocations::from(2048 * core::mem::size_of::<PollFd>());
                if native == carrick_syscall_abi::nr::PPOLL.raw() {
                    let mut frame = TrapFrame::default();
                    frame.x[..5].copy_from_slice(&args);
                    frame.x[8] = native;
                    let route = dispatch_poll(&w, &mut frame, Some(&venue), &tables);
                    (route, frame.x[0] as i64)
                } else {
                    let mut frame = X86PollFrame::new(native, args);
                    let route = dispatch_poll(&w, &mut frame, Some(&venue), &tables);
                    (route, frame.frame.x[0] as i64)
                }
            };
            assert_eq!(result, (CompletionRoute::Served, -12), "native {native}");
            assert_eq!(revents(&fds, 0), 0x7777, "ENOMEM publishes no revents");
        }
    }

    /// x86 CPL0's native `poll`/`ppoll` reach the one shared poll body.
    /// Production x86 has no ring descriptor table yet (#1040), so its sets
    /// resolve through the delegated fd map: an absent descriptor is a
    /// ready POLLNVAL served in ring, host-bound entries and an empty set
    /// take the carrier readiness crossing with the caller's timeout, and
    /// the delegated cap stays 1024. With a ring table, the same frame is
    /// served from in-zone levels without crossing.
    #[test]
    fn x86_cpl0_poll_is_served_by_the_shared_body() {
        let w = world();
        let tables = delegated();
        let file_table = w.task.linux.file_table.load(Ordering::Acquire).max(1);
        let mut pipe = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
        crate::file_table::admit_host_fd(
            &tables.fd_map,
            &tables.opens,
            &tables.objects,
            file_table,
            4,
            pipe[1],
            0,
        )
        .unwrap();
        let call = |native: u64, args: [u64; 5], ipc: Option<&IpcVenue<'_>>| {
            let mut frame = X86PollFrame::new(native, args);
            let route = dispatch_poll(&w, &mut frame, ipc, &tables);
            assert_eq!(route, CompletionRoute::Served);
            (frame.frame.x[0] as i64, frame.queries)
        };
        let poll = carrick_syscall_abi::syscall_x86_64::X86_POLL.raw();
        let ppoll = carrick_syscall_abi::syscall_x86_64::X86_PPOLL.raw();
        let set = |fds: &GuestUserBuffer, timeout: u64| {
            let nfds = fds.len() / core::mem::size_of::<PollFd>();
            [fds.arg(), nfds as u64, timeout, 0, 0]
        };
        // In-ring ready set: an absent descriptor is POLLNVAL and never crosses.
        let absent = PollFd {
            fd: 9,
            events: LINUX_POLLIN,
            revents: 0,
        };
        let fds = GuestUserBuffer::from_value(absent);
        assert_eq!(call(poll, set(&fds, 1000), None), (1, Vec::new()));
        assert_eq!(revents(&fds, 0), LINUX_POLLNVAL);
        let fds = GuestUserBuffer::from_value(absent);
        let zero_timespec = zero_timespec();
        let zero = zero_timespec.arg();
        assert_eq!(call(ppoll, set(&fds, zero), None), (1, Vec::new()));
        assert_eq!(revents(&fds, 0), LINUX_POLLNVAL);
        // A host-bound entry crosses once with the caller's timeout.
        let fds = GuestUserBuffer::from_values(&[
            PollFd {
                fd: 4,
                events: LINUX_POLLOUT,
                revents: 0,
            },
            PollFd {
                fd: -1,
                events: LINUX_POLLIN,
                revents: 0x7777,
            },
        ]);
        assert_eq!(call(poll, set(&fds, 1000), None), (1, std::vec![(1, 1000)]));
        assert_eq!((revents(&fds, 0), revents(&fds, 1)), (LINUX_POLLOUT, 0));
        // Zero-timeout empty set: the carrier answers it with a zero wait.
        assert_eq!(
            call(ppoll, [0, 0, zero, 0, 0], None),
            (0, std::vec![(0, 0)])
        );
        assert_eq!(call(poll, [0, 0, 0, 0, 0], None), (0, std::vec![(0, 0)]));
        // An empty set carries a finite or NULL timeout through the same crossing.
        assert_eq!(
            call(poll, [0, 0, 250, 0, 0], None),
            (0, std::vec![(0, 250)])
        );
        assert_eq!(call(ppoll, [0, 0, 0, 0, 0], None), (0, std::vec![(0, -1)]));
        // The delegated namespace has no soft limit in ring: its cap stays
        // 1024 descriptors. A bad array is EFAULT.
        assert_eq!(call(poll, [0x1000, 1025, 0, 0, 0], None).0, -22);
        assert_eq!(call(poll, [UNMAPPED, 1, 0, 0, 0], None).0, -14);
        // With a ring table the same x86 frame is served from in-zone
        // levels, including a set larger than the delegated cap.
        let a = w.table(w.a_tid);
        let event = w.eventfd(a, 5, EventMode::Counter, BLOCK);
        w.host().set_limit(a, 2048).unwrap();
        let venue = w.venue();
        let mut fds = eventfd_set(event, 1100);
        let mut first = fds.get::<PollFd>(0);
        first.events = LINUX_POLLIN | LINUX_POLLOUT;
        fds.set(0, first);
        assert_eq!(call(ppoll, set(&fds, zero), Some(&venue)), (1, Vec::new()));
        assert_eq!(revents(&fds, 0), LINUX_POLLIN | LINUX_POLLOUT);
        // The carrier crossing samples host-bound entries with one host poll,
        // bounded at 1024 independently of the guest's soft limit. A larger
        // host-bound set stays unrouted before any effect: no crossing and
        // no revents.
        let token = carrick_el1_abi::ipc::HostResourceToken::new(77).unwrap();
        let host = w
            .host()
            .open(
                a,
                Fd(4),
                Description::new(
                    IpcBacking::Host(token).encode(),
                    AccessMode::ReadWrite,
                    BLOCK,
                ),
                false,
            )
            .unwrap();
        assert_eq!(host, Fd(4), "the ring table and fd map name one descriptor");
        let host_set = |count: usize| {
            GuestUserBuffer::from_values(&std::vec![
                PollFd {
                    fd: 4,
                    events: LINUX_POLLOUT,
                    revents: 0x7777,
                };
                count
            ])
        };
        let fds = host_set(1024);
        assert_eq!(
            call(ppoll, set(&fds, zero), Some(&venue)),
            (1024, std::vec![(1024, 0)]),
            "at the crossing bound the set crosses once"
        );
        assert!((0..1024).all(|index| revents(&fds, index) == LINUX_POLLOUT));
        let fds = host_set(1025);
        let mut frame = X86PollFrame::new(ppoll, set(&fds, zero));
        let route = dispatch_poll(&w, &mut frame, Some(&venue), &tables);
        assert!(frame.queries.is_empty(), "no host readiness crossing");
        assert!(
            (0..1025).all(|index| revents(&fds, index) == 0x7777),
            "no revents"
        );
        assert_eq!(
            (route, frame.frame.x[0] as i64),
            (CompletionRoute::Served, -38),
            "unrouted: the x86 crossing refuses ppoll as a counted ENOSYS"
        );
        unsafe {
            libc::close(pipe[0]);
            libc::close(pipe[1]);
        }
    }

    /// A fork child's `fexecve` resolves its descriptor table while another
    /// table's map entry is mid-update on the same probe chain (#1530). The
    /// fail-forward lookup reads that as "no table", which the exec service
    /// answers ENOSYS; the owned authority still names the child's table,
    /// both while the unrelated writer is busy and after it publishes.
    #[test]
    fn native_exec_table_survives_an_unrelated_table_map_update() {
        use carrick_el1_abi::ipc_tables::{IPC_TABLE_MAP_ENTRIES, IpcTableMapEntry};
        use core::mem::size_of;
        use core::sync::atomic::AtomicU64;
        // SAFETY: all-zero is the empty table map.
        let map: &'static IpcTableMap = unsafe {
            &*std::alloc::alloc_zeroed(Layout::new::<IpcTableMap>()).cast::<IpcTableMap>()
        };
        // The map's open-addressing home slot (`ipc_tables::home`).
        let home = |key: u64| {
            (key.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32) as usize % IPC_TABLE_MAP_ENTRIES
        };
        let keys: Vec<u64> = (1..u64::MAX)
            .filter(|key| home(*key) == home(1))
            .take(2)
            .collect();
        let (other, child) = (keys[0], keys[1]);
        let raw = |n: u64| RawTableId {
            authority: 7,
            index: n,
            generation: n + 100,
        };
        map.publish(other, raw(1)).unwrap();
        map.publish_owned(child, raw(2)).unwrap();
        let task = CurrentTask::new();
        task.linux.file_table.store(child, Ordering::Relaxed);
        let tables = MapTables(map);
        let expected = Some([7, 2, 102]);
        assert_eq!(native_exec_table(&tables, &task), expected);

        // The unrelated entry, at the head of the child's probe chain, through
        // the map's repr(C) layout: its sequence word is the entry's first.
        let header =
            size_of::<IpcTableMap>() - IPC_TABLE_MAP_ENTRIES * size_of::<IpcTableMapEntry>();
        // SAFETY: in bounds of the leaked map; entries are 64-byte aligned
        // records whose first word is the `AtomicU64` sequence.
        let (seq, key) = unsafe {
            let entry = (map as *const IpcTableMap)
                .cast::<u8>()
                .add(header + home(other) * size_of::<IpcTableMapEntry>());
            (
                &*entry.cast::<AtomicU64>(),
                &*entry.add(8).cast::<AtomicU64>(),
            )
        };
        assert_eq!(
            key.load(Ordering::Relaxed),
            other,
            "layout: the other entry"
        );

        // Busy: the unrelated writer is mid-update.
        seq.fetch_add(1, Ordering::Release);
        assert_eq!(
            tables.table_for_file_table(child),
            None,
            "precondition: the arbitrary-key lookup reads the update as no table"
        );
        assert_eq!(
            native_exec_table(&tables, &task),
            expected,
            "an unrelated update must not make fexecve ENOSYS"
        );
        assert_eq!(
            tables.table_of(&task),
            Some(raw(2)),
            "current-task custody survives the same update"
        );
        // Then success: the writer publishes.
        seq.fetch_add(1, Ordering::Release);
        assert_eq!(tables.table_of(&task), Some(raw(2)));
        assert_eq!(native_exec_table(&tables, &task), expected);
    }
}
