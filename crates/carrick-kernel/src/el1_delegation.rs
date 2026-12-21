//! EL1 delegated regular files: host-side ownership.
//!
//! Controls whole-object delegation of eligible host regular files to the
//! in-guest EL1 kernel and recall back to the host. The ownership model and
//! its lock order are documented at the top of the ownership section below.

mod owned_recall;
pub use owned_recall::{OwnedRecallReady, OwnedRecallRequest, begin as begin_owned_recall};
mod writeback;
use writeback::InodeWriteback;

use parking_lot::Mutex;
use std::sync::atomic::Ordering;

use carrick_abi::*;
use carrick_core_abi::{OpenReferenceKey, OpenRelease};
use carrick_el1_abi::*;
use carrick_fatal::carrick_fatal;

use crate::dispatch::fd_table::{OpenDescription, OpenFile};
use crate::dispatch::fs::FsState;
use crate::kernel::objects::FileDescription;
use crate::kernel::{FileTableId, RlimitSet};

pub use carrick_el1_abi::{
    El1TaskId, get_el1_region_host_ptr, get_orig_arg0, mark_pending_host_work,
    mark_pending_host_work_all, mark_pending_host_work_for_file_tables,
    mark_pending_host_work_for_task, record_el1_region_host_ptr,
    update_current_task_file_table_for_task,
};

impl From<crate::kernel::ids::LinuxTid> for El1TaskId {
    fn from(tid: crate::kernel::ids::LinuxTid) -> Self {
        El1TaskId::from_linux_tid(tid.raw())
    }
}

/// Settle the EL1 boundary flags of the vCPU at `slot` as the host takes
/// it back: consume whether its last syscall was served in EL1 with host
/// work owed (the return value) and its pending-host-work flag, and deliver
/// the wakes they stand for. This is the only way the host consumes those
/// flags: EL1 announces an owed host IPC wake (a pipe/eventfd change with
/// host subscribers) solely by marking its slot's pending host work, so a
/// boundary that cleared the flag without draining this kernel's owed-wake
/// index would leave a host waiter asleep until an unrelated boundary.
/// Clear first, then drain: a publication after the drain marks pending
/// host work again for the next boundary.
pub fn settle_el1_boundary(
    slot: usize,
    kernel: &crate::kernel::Kernel,
) -> Option<carrick_el1_abi::ServedBoundary> {
    kernel.settle_thread_ledger();
    let boundary = carrick_el1_abi::take_served_boundary(slot);
    let served = boundary.is_some();
    let doorbell = carrick_el1_abi::take_host_work_doorbell(slot);
    deliver_boundary_wakes(kernel, served, doorbell);
    boundary
}

/// Service host work after the source boundary consumes its task's flags.
/// Ledger publication precedes IPC, recall and inotify wake delivery. An
/// owner that publishes more work while this runs marks a later boundary.
pub fn settle_host_work_boundary(
    kernel: &crate::kernel::Kernel,
    served: bool,
    doorbell: Option<carrick_el1_abi::HostWorkDoorbell>,
) {
    kernel.settle_thread_ledger();
    deliver_boundary_wakes(kernel, served, doorbell);
}

/// The host half of a native member's `CarrierWork` request, shared by every
/// carrier that serves one (the ARM `finish_native_service` today). It
/// settles the owed host work and decides the request's own demand from the
/// exact requester, returning the typed answer the carrier acknowledges.
///
/// A [`CarrierDemand::ThreadStock`] request is a ring clone by `requester`
/// waiting on its empty unmanaged pool (#1974). The demand rides the
/// request, so no other boundary can consume it. Its process is stocked
/// after the ledger settles, and the answer is `Stocked` iff that page then
/// holds claimable stock; otherwise `Unstockable` (no standing depth,
/// `RLIMIT_NPROC`, exhaustion, a closed gate, or a requester no longer exact
/// in `zone`), and the clone's rerun takes the host's own answer.
///
/// [`CarrierDemand::ThreadStock`]: carrick_core_abi::service::CarrierDemand::ThreadStock
pub fn settle_carrier_work(
    kernel: &crate::kernel::Kernel,
    zone: Option<&ZoneTables>,
    request: &carrick_core_abi::service::ServiceRequest,
    doorbell: Option<carrick_el1_abi::HostWorkDoorbell>,
) -> carrick_core_abi::service::CarrierWorkReply {
    use carrick_core_abi::service::{CarrierDemand, CarrierWorkReply, ServiceOperation};
    kernel.settle_thread_ledger();
    settle_requester_guest_cow(request);
    let reply = match request.operation {
        ServiceOperation::CarrierWork {
            demand: CarrierDemand::ThreadStock,
            ..
        } => {
            let requester = request.identity.birth.record;
            match zone.filter(|zone| zone.record_ref(requester.id) == requester) {
                Some(zone) => {
                    kernel.stock_thread_births_on_demand(&zone.record(requester.id).identity())
                }
                None => CarrierWorkReply::Unstockable,
            }
        }
        _ => CarrierWorkReply::Delivered,
    };
    deliver_boundary_wakes(kernel, true, doorbell);
    reply
}

/// Settle the requesting member's MM's guest COW completions before a
/// `CarrierWork` answer. A retained operation that found them unsettled (a
/// fork arming its parent, #2947) reruns only after this acknowledgement,
/// and nothing else promises that the carrier will exclude that MM's editor
/// first, so the request settles them itself, under its own exclusion of
/// the editor. It never waits for an admitted editor: the answer goes back
/// at once, and the fork's rerun parks on that editor's release. One
/// completed after this is a later round, which settles the same way, so
/// the rerun makes progress.
fn settle_requester_guest_cow(request: &carrick_core_abi::service::ServiceRequest) {
    if let Some(mm) = crate::kernel::MmId::from_raw_u64(request.identity.birth.mm.mm().raw()) {
        let _ = crate::kernel::mm_occupancy::settle_unsettled_guest_cow(
            carrick_el1_abi::cow_grant_pool_host(),
            mm,
        );
    }
}

/// Publish wakes after the stopped carrier has consumed its exact task's
/// completed-work and pending-work flags. Both ARM mailboxes and x86 CPL0
/// work doorbells use this host side of the in-zone completion boundary.
/// The only consumer of a [`carrick_el1_abi::HostWorkDoorbell`]: the work
/// it announces is settled here before the token is.
fn deliver_boundary_wakes(
    kernel: &crate::kernel::Kernel,
    served: bool,
    doorbell: Option<carrick_el1_abi::HostWorkDoorbell>,
) {
    let pending = doorbell.is_some();
    if let Some(slot) = doorbell
        .as_ref()
        .and_then(|work| work.native_terminal_slot())
        && let Some(zone) = zone_tables()
        && let Some(identity) = zone.terminal_identity(slot)
    {
        kernel.notify_native_terminal_wait(zone, identity);
    }
    if doorbell
        .as_ref()
        .is_some_and(carrick_el1_abi::HostWorkDoorbell::native_signal_wake)
    {
        kernel.notify_native_owner_waits();
    }
    if served {
        crate::el1_inotify::deliver_owed_wakes();
    }
    if served || pending {
        kernel.deliver_ipc_host_wakes();
        // The same doorbell stands for a carrier zone's deferred
        // completions (x86 CPL0, which has no process-global zone): settle
        // that chain too, or its records stay `Transferring` (#2928).
        kernel.hand_back_carrier_completions();
        // The CPL0 carrier zone's EL1 wakes and births ring this doorbell
        // the same way: recompute demand on THIS kernel's scheduler too
        // (#4142 review P0-2).
        if zone_tables().is_none() && kernel.carrier_zone_has_queued() {
            kernel.notify_zone_demand_changed();
        }
        if let Some(zone) = zone_tables() {
            // EL1 defers an object-wait completion it could not place to the
            // carrier chain and rings only this doorbell: consuming the
            // doorbell without settling the chain strands the record
            // `Transferring` while every vCPU idles (#641).
            crate::el1_zone::hand_back_completions_in(zone);
            owned_recall::notify(zone, carrick_sched_core::Waker::Host);
            // An EL1 wake or thread birth on a host-loaded slot (`queued_own`)
            // rings the host-work doorbell without arming the slot's virtual
            // timer: recompute fairness demand at this boundary (#4141).
            if zone.has_queued() {
                crate::el1_zone::notify_zone_demand_changed();
            }
        }
    }
    if let Some(doorbell) = doorbell {
        doorbell.settled();
    }
}

/// [`settle_el1_boundary`] for the kernel `dispatcher` serves.
pub fn settle_el1_boundary_for(
    slot: usize,
    dispatcher: &crate::dispatch::SyscallDispatcher,
) -> Option<carrick_el1_abi::ServedBoundary> {
    let kernel = std::sync::Arc::clone(dispatcher.kernel_binding.read().kernel());
    settle_el1_boundary(slot, &kernel)
}

/// Service a pending host-work doorbell without taking the syscall's
/// `ServedBoundary`. The ordinary forwarded syscall path still needs that
/// receipt to distinguish a completed EL1 call from a host commit owed.
pub fn settle_pending_host_work_for(slot: usize, dispatcher: &crate::dispatch::SyscallDispatcher) {
    let kernel = std::sync::Arc::clone(dispatcher.kernel_binding.read().kernel());
    if let Some(doorbell) = carrick_el1_abi::take_host_work_doorbell(slot) {
        settle_host_work_boundary(&kernel, false, Some(doorbell));
    }
}

/// Clear the recorded host virtual address of the EL1 kernel aperture.
pub fn clear_el1_region_host_ptr() {
    recall_all_delegated();
    owned_recall::clear_aperture();
}

/// Publish the current task binding for an executor vCPU mailbox slot into the EL1 aperture.
pub fn publish_current_task(
    slot: usize,
    task_id: El1TaskId,
    generation: carrick_el1_abi::SnapshotGeneration,
    file_table: u64,
    visible_pid: u32,
    ptrace_traced: bool,
    root_generation: carrick_el1_abi::ContextGeneration,
) {
    if file_table == 0 {
        TABLELESS_PUBLISHES.fetch_add(1, Ordering::Relaxed);
    }
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 || slot >= 256 {
        return;
    }
    let offset = EL1_CURRENT_TASKS_OFFSET as usize + slot * core::mem::size_of::<CurrentTask>();
    let current_task = unsafe { &*((ptr + offset) as *const CurrentTask) };
    // Binding never erases the host-work doorbell: it may announce a
    // deferred zone completion or owed wake that only a settling boundary
    // drains; the new task's next boundary settles it (#641).
    current_task.linux.retire_served_boundary();
    current_task
        .execution
        .task
        .store(task_id.raw(), Ordering::Relaxed);
    current_task
        .linux
        .file_table
        .store(file_table, Ordering::Relaxed);
    current_task.publish_host_loaded(visible_pid, root_generation);
    current_task.publish_ptrace_traced(ptrace_traced);
    current_task
        .execution
        .generation
        .store(generation, Ordering::Release);
}

/// The record for `slot` is a cache of the loaded thread's identity; every
/// host syscall boundary knows the true value and restores it here. Returns
/// true (and counts it) when the record was wrong. A record names the thread
/// loaded on the vCPU leasing `slot` or nobody (it begins and ends empty with
/// the slot's lease), so a path that forgot to publish costs at most one
/// forwarded syscall, and the count shows it. A record naming ANOTHER thread
/// would let EL1 serve this thread's fds from that thread's file table; the
/// `el1-task-record-stale` probe reports each one.
pub fn revalidate_current_task(slot: usize, task_id: El1TaskId, file_table: u64) -> bool {
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 || slot >= 256 {
        return false;
    }
    let offset = EL1_CURRENT_TASKS_OFFSET as usize + slot * core::mem::size_of::<CurrentTask>();
    // SAFETY: the record lives in the EL1 region; only atomics are touched.
    let current_task = unsafe { &*((ptr + offset) as *const CurrentTask) };
    let recorded_tid = current_task.execution.task.load(Ordering::Acquire);
    let recorded_table = current_task.linux.file_table.load(Ordering::Acquire);
    if recorded_tid == task_id.raw() && recorded_table == file_table {
        return false;
    }
    carrick_observability::probes::el1_task_record_stale(
        slot as u64,
        recorded_tid,
        recorded_table,
        task_id.raw(),
        file_table,
    );
    current_task
        .execution
        .task
        .store(task_id.raw(), Ordering::Relaxed);
    current_task
        .linux
        .file_table
        .store(file_table, Ordering::Release);
    REVALIDATED_RECORDS.fetch_add(1, Ordering::Relaxed);
    true
}

/// Clear the current task binding for an executor vCPU mailbox slot.
pub fn clear_current_task(slot: usize) {
    carrick_el1_abi::clear_current_task_record(slot);
}
// ---------------------------------------------------------------------------
// Host-side ownership model
// ---------------------------------------------------------------------------
//
// Every host regular file that an open description refers to has exactly one
// `Owner` record, keyed by the file's exact host identity (st_dev, st_ino),
// captured once from the open object (never from a path). The record counts
// the live open descriptions of that inode and holds the single ownership
// state: `Host`, `Delegating`, `Guest` or `Recalling`. There is no other
// registry.
//
// The zone models Linux's split (open(2): a new open file description has its
// own offset and flags; every description of an inode shares its bytes): one
// in-zone inode record (`DelegatedFile`: size, pages, dirty state, marks) and
// one open-file record per member description (`DelegatedOpenFile`: offset,
// access flags). A description's delegation handle names its open-file
// record; the fd map points EL1 at the same record.
//
// Entry: a description enters the zone at open, and only there
// (`enter_zone_at_open`, called by the open handlers). An inode enters
// through its only open description; a description constructed while its
// inode is in the zone starts as `JOIN_PENDING` and joins at open with its
// own open-file record. Each description has one entry attempt
// (`DescriptionCommon::take_zone_entry`): a refused, rolled-back or demoted
// description stays on the host path for its whole life, and only a new
// open(2) may put the file back in the zone. Any host access through a
// description that has not joined recalls the inode first, so no description
// ever reads or writes around the zone's copy.
//
// Exit: recalling an inode needs no description guard. It writes the zone's
// size and pages back through a writable member's host fd, withdraws every
// member from the fd map and ends the inode record; each surviving member
// detaches on its own next host access (restoring its host offset under its
// own guard). Closing one of several members only withdraws that member.
//
// Lock order, never violated:
//   description guard (OpenDescription RwLock)
//     -> OWNERS (map + owner state)
//       -> EL1 inode lock word (which also guards its open-file records)
//         -> FD_MAP (host index of the EL1 fd map)
// No dentry-cache or namespace lock is ever held while any of these is
// acquired, and nothing here is called from inside the VFS: recall happens at
// dispatch level. Recall never takes a description guard.
//
// Delegation is one transaction: `Host -> Delegating` under OWNERS, fill the
// EL1 cache with no OWNERS lock held, then publish (EL1 records, fd-map slot,
// description handle, `Guest`) under OWNERS in one step. A recall that meets
// `Delegating` sets `recall_requested` and waits; the delegator then rolls
// back instead of publishing. Nothing is ever visible as "registered but not
// recallable".

use std::collections::HashMap;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Weak};

use carrick_vfs::InodeIdentity;
use parking_lot::Condvar;

static NEXT_INCARNATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
static ALLOCATED_HANDLES: Mutex<[bool; MAX_DELEGATED_FILES]> =
    Mutex::new([false; MAX_DELEGATED_FILES]);
struct OpenSlot {
    allocated: bool,
    description: Option<Weak<FileDescription>>,
    cleanup: OpenCleanup,
}
enum OpenCleanup {
    Unreleased,
    Closing(crate::kernel::objects::FileDescriptionFdLease),
    Settling,
}
impl OpenSlot {
    const fn new() -> Self {
        Self {
            allocated: false,
            description: None,
            cleanup: OpenCleanup::Unreleased,
        }
    }
}
static ALLOCATED_OPEN_FILES: Mutex<[OpenSlot; MAX_ZONE_OPEN_FILES]> =
    Mutex::new([const { OpenSlot::new() }; MAX_ZONE_OPEN_FILES]);

static OWNERS: Mutex<Option<HashMap<InodeIdentity, Owner>>> = Mutex::new(None);
static OWNERS_CHANGED: Condvar = Condvar::new();
/// Number of owners not in `Host`: the lock-free negative fast path.
static ACTIVE_DELEGATIONS: AtomicUsize = AtomicUsize::new(0);

/// Host-side index of the EL1 fd map, the only writer of it. Keyed by
/// `(file table, fd)`, so the file table can forget an fd number the moment it
/// stops referring to the object (close, dup2 over it, close_range, exec)
/// without scanning the map. Tied to the region it indexes.
struct FdMapIndex {
    region: usize,
    /// (table, fd) -> (slot, the description it was published for).
    by_fd: HashMap<(u64, u32), (usize, crate::kernel::FileDescriptionId)>,
    by_handle: HashMap<u32, Vec<usize>>,
    free: Vec<usize>,
}

static FD_MAP: Mutex<Option<FdMapIndex>> = Mutex::new(None);
/// Published slots: the lock-free negative fast path for fd-table mutations.
static FD_MAP_PUBLISHED: AtomicUsize = AtomicUsize::new(0);

fn fd_map_slots(region_ptr: usize) -> &'static [FdMapSlot] {
    // SAFETY: the fd map lives in the EL1 region, mapped for the carrier's
    // lifetime, with FD_MAP_CAPACITY slots accessed only through atomics.
    unsafe {
        std::slice::from_raw_parts(
            (region_ptr + EL1_FD_MAP_OFFSET as usize) as *const FdMapSlot,
            FD_MAP_CAPACITY,
        )
    }
}

fn with_fd_map<R>(
    region_ptr: usize,
    f: impl FnOnce(&mut FdMapIndex, &'static [FdMapSlot]) -> R,
) -> R {
    let mut guard = FD_MAP.lock();
    if guard
        .as_ref()
        .is_none_or(|index| index.region != region_ptr)
    {
        let stale = guard.as_ref().map_or(0, |index| index.by_fd.len());
        FD_MAP_PUBLISHED.fetch_sub(stale, Ordering::AcqRel);
        *guard = Some(FdMapIndex {
            region: region_ptr,
            by_fd: HashMap::new(),
            by_handle: HashMap::new(),
            free: (0..FD_MAP_CAPACITY).rev().collect(),
        });
    }
    let index = guard
        .as_mut()
        .unwrap_or_else(|| unreachable!("installed above"));
    f(index, fd_map_slots(region_ptr))
}

fn fd_map_release(index: &mut FdMapIndex, slots: &[FdMapSlot], slot: usize) {
    slots[slot].clear();
    index.free.push(slot);
    FD_MAP_PUBLISHED.fetch_sub(1, Ordering::AcqRel);
}

/// Publish `(file table, fd) -> handle` for EL1, replacing any earlier entry
/// for that fd number. The incarnation is written last (Release) so EL1,
/// which reads it first, never sees a torn slot. False when the map is full.
pub(crate) fn fd_map_publish(
    region_ptr: usize,
    table: u64,
    fd: i32,
    description: crate::kernel::FileDescriptionId,
    handle_word: u32,
    incarnation: u64,
) -> bool {
    with_fd_map(region_ptr, |index, slots| {
        let key = (table, fd as u32);
        if let Some((old, _)) = index.by_fd.remove(&key) {
            let old_handle = slots[old].handle.load(Ordering::Relaxed);
            if let Some(list) = index.by_handle.get_mut(&old_handle) {
                list.retain(|slot| *slot != old);
            }
            fd_map_release(index, slots, old);
        }
        let Some(position) = index.free.iter().position(|slot| slots[*slot].try_claim()) else {
            return false;
        };
        let slot = index.free.swap_remove(position);
        slots[slot].set_with_flags(
            table,
            fd as u32,
            handle_word,
            incarnation,
            FdMapSlot::HOST_VIEW,
        );
        index.by_fd.insert(key, (slot, description));
        index.by_handle.entry(handle_word).or_default().push(slot);
        FD_MAP_PUBLISHED.fetch_add(1, Ordering::AcqRel);
        true
    })
}

/// Remove every fd-map entry for `handle_word`; returns the file tables that
/// could reach it (their vCPUs must stop at their next EL0 boundary).
pub(crate) fn fd_map_clear_handle(region_ptr: usize, handle_word: u32) -> Vec<u64> {
    with_fd_map(region_ptr, |index, slots| {
        let mut tables = Vec::new();
        for slot in index.by_handle.remove(&handle_word).unwrap_or_default() {
            let table = slots[slot].file_table.load(Ordering::Relaxed);
            let fd = slots[slot].fd.load(Ordering::Relaxed);
            index.by_fd.remove(&(table, fd));
            if table != 0 && !tables.contains(&table) {
                tables.push(table);
            }
            fd_map_release(index, slots, slot);
        }
        tables
    })
}

/// The file tables whose fd map can reach `handle_word`.
pub(crate) fn fd_map_tables_for(region_ptr: usize, handle_word: u32) -> Vec<u64> {
    with_fd_map(region_ptr, |index, slots| {
        let mut tables = Vec::new();
        for slot in index.by_handle.get(&handle_word).into_iter().flatten() {
            let table = slots[*slot].file_table.load(Ordering::Relaxed);
            if table != 0 && !tables.contains(&table) {
                tables.push(table);
            }
        }
        tables
    })
}

/// The file table mutated these fd numbers; each entry carries the
/// description the number refers to now (`None`: closed). EL1 stops serving
/// a number that no longer refers to the description it was published for;
/// a flag update or re-insert of the same description keeps the entry. One
/// atomic load when nothing is published.
pub(crate) fn fd_map_forget(
    table: FileTableId,
    changes: &[(i32, Option<crate::kernel::FileDescriptionId>)],
) {
    if FD_MAP_PUBLISHED.load(Ordering::Acquire) == 0 || changes.is_empty() {
        return;
    }
    let region_ptr = get_el1_region_host_ptr();
    if region_ptr == 0 {
        return;
    }
    with_fd_map(region_ptr, |index, slots| {
        for (fd, now) in changes {
            let key = (table.raw(), *fd as u32);
            let Some((slot, published)) = index.by_fd.get(&key).copied() else {
                continue;
            };
            if *now == Some(published) {
                continue;
            }
            index.by_fd.remove(&key);
            let handle_word = slots[slot].handle.load(Ordering::Relaxed);
            if let Some(list) = index.by_handle.get_mut(&handle_word) {
                list.retain(|s| *s != slot);
            }
            fd_map_release(index, slots, slot);
        }
    });
}

/// A description's delegation handle while its inode is in the zone but the
/// description has not joined it (it was constructed while the inode was in
/// the zone and has no open-file record yet). Any host access through it
/// recalls the inode, so it never reads or writes around the zone's copy.
pub(crate) const JOIN_PENDING: u32 = u32::MAX;

struct Owner {
    /// Live open descriptions of this inode.
    open_count: usize,
    state: OwnerState,
}

enum OwnerState {
    Host,
    Delegating { recall_requested: bool },
    Guest(GuestBinding),
    Recalling(Arc<owned_recall::RecallJob>),
}

/// One description that has joined an in-zone inode.
struct Member {
    open_file: u32,
    description: Weak<FileDescription>,
}

struct GuestBinding {
    /// The inode record's handle.
    inode: u32,
    members: Vec<Member>,
    /// A writable member's host fd. Write-back goes through it whichever
    /// description triggers it (that one may be read-only); the reference
    /// keeps the fd open until the inode leaves the zone.
    writeback: Option<crate::dispatch::fd_table::HostFdRef>,
    rootfs: Weak<carrick_vfs::RootFsVfs>,
    sparse: crate::dispatch::fs::HostSparseExtentsRegistry,
    /// Where the file's in-guest watches go if it leaves the zone.
    registry: crate::inotify::InotifyRegistry,
    path: String,
}

impl GuestBinding {
    /// The file tables whose fd map can reach any member.
    fn tables(&self, region_ptr: usize) -> Vec<u64> {
        let mut tables = Vec::new();
        for member in &self.members {
            for table in fd_map_tables_for(region_ptr, member.open_file) {
                if !tables.contains(&table) {
                    tables.push(table);
                }
            }
        }
        tables
    }

    fn live_members(&self) -> Vec<Arc<FileDescription>> {
        self.members
            .iter()
            .filter_map(|member| member.description.upgrade())
            .collect()
    }
}

impl OwnerState {
    fn is_host(&self) -> bool {
        matches!(self, OwnerState::Host)
    }
}

/// Keeps one open description counted against its inode's owner record.
/// Retained by the shared physical lifetime, including inherited IPC OFDs.
#[derive(::core::fmt::Debug)]
pub(crate) struct InodeOpenRegistration {
    identity: InodeIdentity,
    join_pending: bool,
}

impl InodeOpenRegistration {
    pub(crate) fn identity(&self) -> InodeIdentity {
        self.identity
    }

    /// Whether the inode was in the zone when this description was counted:
    /// the description must join (or recall the inode) before any host I/O.
    pub(crate) fn join_pending(&self) -> bool {
        self.join_pending
    }
}

impl Drop for InodeOpenRegistration {
    fn drop(&mut self) {
        let mut owners = OWNERS.lock();
        let Some(map) = owners.as_mut() else {
            return;
        };
        let remove = match map.get_mut(&self.identity) {
            Some(owner) => {
                owner.open_count = owner.open_count.saturating_sub(1);
                if owner.open_count == 0 && !owner.state.is_host() {
                    // The last description is gone while its inode is still
                    // in the zone: the final close and the last mapping drop
                    // recall first, so reaching this means dirty guest bytes
                    // are about to be lost.
                    carrick_fatal!(
                        "el1_delegation",
                        "last open description of inode dev={} ino={} dropped while delegated",
                        self.identity.dev,
                        self.identity.ino
                    );
                }
                owner.open_count == 0
            }
            None => false,
        };
        if remove {
            map.remove(&self.identity);
        }
    }
}

/// Count a newly constructed open description against its inode. A
/// description of an inode that is in the zone starts `JOIN_PENDING`
/// (see [`InodeOpenRegistration::join_pending`]).
pub(crate) fn register_open(identity: InodeIdentity) -> InodeOpenRegistration {
    let mut owners = OWNERS.lock();
    loop {
        let map = owners.get_or_insert_with(HashMap::new);
        let owner = map.entry(identity).or_insert(Owner {
            open_count: 0,
            state: OwnerState::Host,
        });
        let join_pending = match &mut owner.state {
            OwnerState::Recalling(_) => {
                OWNERS_CHANGED.wait(&mut owners);
                continue;
            }
            OwnerState::Host => false,
            OwnerState::Delegating { recall_requested } => {
                // A second description exists before the first is published:
                // the delegation rolls back.
                *recall_requested = true;
                false
            }
            OwnerState::Guest(_) => true,
        };
        owner.open_count += 1;
        return InodeOpenRegistration {
            identity,
            join_pending,
        };
    }
}

#[cfg(feature = "test-support")]
pub(crate) fn registered_opens(identity: InodeIdentity) -> usize {
    OWNERS
        .lock()
        .as_ref()
        .and_then(|owners| owners.get(&identity))
        .map_or(0, |owner| owner.open_count)
}

/// True when no object is delegated anywhere in the carrier.
#[inline]
pub(crate) fn no_active_delegations() -> bool {
    ACTIVE_DELEGATIONS.load(Ordering::Acquire) == 0
}

/// Take `identity` out of the zone, if it is in it; returns true when an
/// inode was recalled or a delegation rolled back. Needs no description
/// guard, so it may be called from any dispatch-level path that reaches an
/// inode (stat, truncate, a watch by path) or from a member holding its own
/// guard. Must be called with no VFS lock held.
#[track_caller]
pub(crate) fn recall_inode(identity: InodeIdentity) -> bool {
    if no_active_delegations() {
        return false;
    }
    let mut owners = OWNERS.lock();
    let mut acted = false;
    loop {
        let Some(owner) = owners.as_mut().and_then(|map| map.get_mut(&identity)) else {
            return acted;
        };
        match &mut owner.state {
            OwnerState::Host => return acted,
            OwnerState::Delegating { recall_requested } => {
                *recall_requested = true;
                acted = true;
                OWNERS_CHANGED.wait(&mut owners);
            }
            OwnerState::Recalling(job) => {
                job.require_full();
                let job = Arc::clone(job);
                drop(owners);
                job.wait();
                return true;
            }
            OwnerState::Guest(_) => {
                let OwnerState::Guest(binding) =
                    std::mem::replace(&mut owner.state, OwnerState::Host)
                else {
                    unreachable!("matched Guest above");
                };
                let job = owned_recall::elect(identity, binding);
                owner.state = OwnerState::Recalling(Arc::clone(&job));
                drop(owners);
                owned_recall::start(&job);
                job.wait();
                return true;
            }
        }
    }
}

/// The inode recall proper: `binding` was taken out of its owner, which is
/// `Recalling`. Writes the zone's size and pages back, turns in-guest watches
/// into host watches, withdraws every member from the fd map and ends the
/// inode record; members detach on their next host access.
#[track_caller]
fn execute_recall(
    identity: InodeIdentity,
    binding: GuestBinding,
    mut file_guard: DelegatedFileGuard<'_, carrick_el1_abi::Aarch64ParkedContext>,
) -> Vec<Arc<FileDescription>> {
    let region_ptr = get_el1_region_host_ptr();
    if region_ptr == 0 {
        carrick_fatal!(
            "el1_delegation",
            "recall called with null EL1 region pointer (inode handle={})",
            binding.inode
        );
    }
    let handle = binding.inode;
    // Stop every vCPU that can reach this inode at its next EL0 boundary.
    mark_pending_host_work_for_file_tables(&binding.tables(region_ptr));
    RECALLS.fetch_add(1, Ordering::Relaxed);
    note_recall_trigger();

    let live = binding.live_members();
    let file = delegated_file_object(region_ptr, handle);
    file.state
        .store(DELEGATED_STATE_RECALLING, Ordering::Release);
    // In-guest watches on this file become host watches on its path: the
    // instances stay in the zone, and the host write path now produces their
    // events into the same zone queue.
    let mut marks = Vec::new();
    file.for_each_mark(|mark| {
        if mark.inotify_handle != 0 {
            marks.push((mark.inotify_handle, mark.wd, mark.mask));
        }
    });
    file.clear_marks();
    let writeback = InodeWriteback::capture(&file_guard, handle);
    file.zero_filled_mask.store(0, Ordering::Release);
    for member in &binding.members {
        fd_map_clear_handle(region_ptr, member.open_file);
        if member.description.strong_count() == 0 {
            retire_open_file(region_ptr, member.open_file);
        }
    }
    // Withdraw guest mutation before releasing exclusion. The inode owner stays
    // Recalling and retains this allocation until owned bytes finish storage.
    file.state.store(DELEGATED_STATE_DEAD, Ordering::Release);
    file_guard.retire_notifications();
    drop(file_guard);

    for (instance, wd, mask) in marks {
        if let Some(state) = crate::el1_inotify::state_for_handle(instance)
            && state.is_watch_live(wd)
        {
            binding.registry.register(&binding.path, &state, wd, mask);
        }
    }
    crate::el1_inotify::invalidate_name_cache_file(handle);
    let rootfs = binding.rootfs.upgrade();
    let target = WriteBackTarget::of(&binding);
    if let Err(err) = writeback.apply(handle, identity, &target, rootfs.as_deref()) {
        for member in &live {
            member.common().record_writeback_error(err);
        }
    }
    drop(target);
    drop(binding);
    live
}

/// Recall whatever delegation covers the rootfs file at `path`, if any;
/// returns true when one was recalled. Resolves the path's exact host identity
/// first, with no delegation lock held.
#[track_caller]
pub(crate) fn recall_path(fs: &FsState, path: &str) -> bool {
    if no_active_delegations() {
        return false;
    }
    match fs.rootfs_vfs.path_inode_identity(path) {
        Some(identity) => recall_inode(identity),
        None => false,
    }
}

/// Recall whatever delegation covers the host inode named by a mounted VFS
/// path, if any; returns true when one was recalled (#2975 r34 P0 #4).
#[track_caller]
pub(crate) fn recall_vfs_path(vfs: &dyn carrick_vfs::Vfs, full_path: &str) -> bool {
    if no_active_delegations() {
        return false;
    }
    match vfs.host_inode_identity(full_path) {
        Some(identity) => recall_inode(identity),
        None => false,
    }
}

/// Write back the zone's copy of `identity` when the zone owns it, so a host
/// read of the inode's metadata (a path stat) sees every in-zone write. The
/// file stays in the zone. True when the zone owned the inode: the caller's
/// cached metadata for it is stale and must be read again.
pub(crate) fn sync_inode(identity: InodeIdentity) -> bool {
    if no_active_delegations() {
        return false;
    }
    sync_owner(identity).is_some()
}

/// [`sync_inode`] for the inode at an absolute `path`.
pub(crate) fn sync_path(fs: &FsState, path: &str) -> bool {
    if no_active_delegations() {
        return false;
    }
    match fs.rootfs_vfs.path_inode_identity(path) {
        Some(identity) => sync_inode(identity),
        None => false,
    }
}

/// Write back the in-zone inode `identity` without recalling it. `None` when
/// the inode is not in the zone; otherwise the write-back result and the
/// size the zone holds.
fn sync_owner(identity: InodeIdentity) -> Option<(Result<(), carrick_abi::LinuxErrno>, u64)> {
    let (handle, generation, snapshot) = {
        let owners = OWNERS.lock();
        match owners.as_ref().and_then(|map| map.get(&identity)) {
            Some(Owner {
                state: OwnerState::Guest(binding),
                ..
            }) => (
                binding.inode,
                delegated_file_object(get_el1_region_host_ptr(), binding.inode)
                    .generation
                    .load(Ordering::Acquire),
                WriteBackTarget::of(binding),
            ),
            _ => return None,
        }
    };
    let region_ptr = get_el1_region_host_ptr();
    if region_ptr == 0 {
        return None;
    }
    let file = delegated_file_object(region_ptr, handle);
    let file_guard = lock_delegated_file(file, handle);
    let outcome = if file.state.load(Ordering::Acquire) == DELEGATED_STATE_GUEST
        && file.generation.load(Ordering::Acquire) == generation
    {
        let rootfs = snapshot.rootfs.upgrade();
        let result = InodeWriteback::capture(&file_guard, handle).apply(
            handle,
            identity,
            &snapshot,
            rootfs.as_deref(),
        );
        Some((result, file.size.load(Ordering::Acquire)))
    } else {
        None
    };
    drop(file_guard);
    if let Some((Err(err), _)) = &outcome {
        for member in &snapshot.members {
            member.common().record_writeback_error(*err);
        }
    }
    outcome
}

/// A watch or mark was just added at `path`: recall what it covers. A watch on
/// a delegated regular file recalls exactly that file; any other watch (a
/// directory covers its children) recalls every active delegation.
#[track_caller]
pub(crate) fn recall_watched_path(fs: &FsState, path: &str) {
    if no_active_delegations() {
        return;
    }
    if !recall_path(fs, path) {
        recall_all_delegated();
    }
}

/// Recall every in-zone inode in the carrier, and make every in-flight
/// delegation roll back. Used when a carrier-wide policy changes (seccomp,
/// rlimits) and at pool shutdown. Write-back errors stay sticky on the
/// affected descriptions; they are never returned to the triggering syscall.
#[track_caller]
pub fn recall_all_delegated() {
    if no_active_delegations() {
        return;
    }
    loop {
        let identities: Vec<InodeIdentity> = {
            let owners = OWNERS.lock();
            owners
                .as_ref()
                .map(|map| {
                    map.iter()
                        .filter(|(_, owner)| !owner.state.is_host())
                        .map(|(identity, _)| *identity)
                        .collect()
                })
                .unwrap_or_default()
        };
        if identities.is_empty() {
            return;
        }
        for identity in identities {
            recall_inode(identity);
        }
    }
}

fn allocate_handle() -> Option<u32> {
    let mut handles = ALLOCATED_HANDLES.lock();
    let index = handles.iter().position(|in_use| !*in_use)?;
    handles[index] = true;
    Some((index + 1) as u32)
}

fn free_handle(handle: u32) {
    if handle >= 1 && (handle as usize) <= MAX_DELEGATED_FILES {
        ALLOCATED_HANDLES.lock()[handle as usize - 1] = false;
    }
}

fn allocate_open_file() -> Option<u32> {
    let mut handles = ALLOCATED_OPEN_FILES.lock();
    let index = handles.iter().position(|slot| !slot.allocated)?;
    handles[index].allocated = true;
    Some((index + 1) as u32)
}

/// End an open-file record and free its handle. Its fd-map entries are gone
/// (or never existed); EL1 and the host check the record's state under its
/// inode's lock, which the caller holds when the inode is live.
fn retire_open_file(region_ptr: usize, handle: u32) {
    if handle == 0 || handle as usize > MAX_ZONE_OPEN_FILES {
        return;
    }
    let mut slots = ALLOCATED_OPEN_FILES.lock();
    retire_open_file_locked(region_ptr, handle, &mut slots[handle as usize - 1]);
}

fn retire_open_file_locked(region_ptr: usize, handle: u32, slot: &mut OpenSlot) {
    let record = open_file_object(region_ptr, handle);
    let key = OpenReferenceKey {
        handle,
        incarnation: record.generation.load(Ordering::Acquire),
    };
    // A recalled open may still have live host/ring references. Keep its host
    // binding and incarnation; only its zone-byte authority was withdrawn.
    record.inode_handle.store(0, Ordering::Release);
    // Terminal publication does not discharge retained cleanup custody. A
    // namespace recall can overtake the indexed terminal handoff.
    if !matches!(slot.cleanup, OpenCleanup::Unreleased)
        || (slot.description.is_some() && !record.lifetime.is_terminal(key.incarnation))
    {
        return;
    }
    if record.lifetime.ring_references(key.incarnation).is_some()
        && !record.lifetime.is_terminal(key.incarnation)
    {
        // SAFETY: an unregistered slot never published a reference; live
        // registered records returned above and cannot enter this rollback.
        unsafe { record.lifetime.abort_admission(key.incarnation) };
    }
    record.state.store(DELEGATED_STATE_DEAD, Ordering::Release);
    record.clear_host_fd();
    unsafe { pending_at(region_ptr) }.clear(handle);
    *slot = OpenSlot::new();
}

/// A fresh carrier-wide incarnation for a delegated object (files and inotify
/// instances share the counter so fd-map revalidation never aliases).
pub(crate) fn next_incarnation() -> u64 {
    NEXT_INCARNATION.fetch_add(1, Ordering::Relaxed)
}

/// The handle of the in-zone inode record for `identity`, if it is in the zone.
pub(crate) fn delegated_inode_handle(identity: InodeIdentity) -> Option<u32> {
    if no_active_delegations() {
        return None;
    }
    let owners = OWNERS.lock();
    match &owners.as_ref()?.get(&identity)?.state {
        OwnerState::Guest(binding) => Some(binding.inode),
        _ => None,
    }
}

/// Recall every in-zone inode that carries a mark of inotify instance
/// `inotify_handle` (used when that instance leaves the zone): each recall
/// turns the file's in-guest watches into host watches on its path.
pub(crate) fn recall_files_marked_by(inotify_handle: u32) {
    let region_ptr = get_el1_region_host_ptr();
    if region_ptr == 0 || no_active_delegations() {
        return;
    }
    let identities: Vec<InodeIdentity> = {
        let owners = OWNERS.lock();
        owners
            .as_ref()
            .map(|map| {
                map.iter()
                    .filter_map(|(identity, owner)| match &owner.state {
                        OwnerState::Guest(binding) => {
                            let file = delegated_file_object(region_ptr, binding.inode);
                            let mut marked = false;
                            let file_guard = lock_delegated_file(file, binding.inode);
                            file.for_each_mark(|mark| {
                                marked |= mark.inotify_handle == inotify_handle
                            });
                            drop(file_guard);
                            marked.then_some(*identity)
                        }
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    for identity in identities {
        recall_inode(identity);
    }
}

/// Detach every mark of inotify instance `inotify_handle` from every delegated
/// file. `held_file_handle` names a file whose EL1 lock the caller already
/// holds (lock order: file, then instance).
pub(crate) fn remove_inotify_marks_from_all_files(
    inotify_handle: u32,
    held_file_handle: Option<u32>,
) {
    let region_ptr = get_el1_region_host_ptr();
    if region_ptr == 0 {
        return;
    }
    let allocated: Vec<u32> = ALLOCATED_HANDLES
        .lock()
        .iter()
        .enumerate()
        .filter_map(|(index, in_use)| in_use.then_some((index + 1) as u32))
        .collect();
    for handle in allocated {
        let file = delegated_file_object(region_ptr, handle);
        if Some(handle) == held_file_handle {
            file.remove_marks_for_inotify(inotify_handle);
        } else {
            let file_guard = lock_delegated_file(file, handle);
            file.remove_marks_for_inotify(inotify_handle);
            drop(file_guard);
        }
    }
}

/// Attach watch `wd` of in-zone instance `inotify_handle` to delegated file
/// `file_handle` (file lock, then instance lock). False when either table is
/// full; the caller then keeps the watch on the host path.
pub(crate) fn attach_zone_watch(
    file_handle: u32,
    inotify_handle: u32,
    instance: &DelegatedInotify,
    wd: i32,
    mask: u32,
) -> bool {
    let region_ptr = get_el1_region_host_ptr();
    if region_ptr == 0 || file_handle == 0 || file_handle as usize > MAX_DELEGATED_FILES {
        return false;
    }
    let file = delegated_file_object(region_ptr, file_handle);
    let file_guard = lock_delegated_file(file, file_handle);
    if file.state.load(Ordering::Acquire) != DELEGATED_STATE_GUEST {
        drop(file_guard);
        return false;
    }
    let marked = file.add_mark(DelegatedMark {
        inotify_handle,
        wd,
        mask,
        _pad: 0,
    });
    let attached = marked && {
        let _lock = crate::el1_inotify::InstanceLock::acquire(instance);
        instance.attach_watch_file(wd, file_handle, mask)
    };
    if marked && !attached {
        let _ = file.remove_mark(inotify_handle, wd);
    }
    drop(file_guard);
    attached
}

/// Detach watch `wd` of instance `inotify_handle` from delegated file
/// `file_handle` (lock order: file, then instance; the caller holds neither).
pub(crate) fn remove_mark(file_handle: u32, inotify_handle: u32, wd: i32) {
    let region_ptr = get_el1_region_host_ptr();
    if region_ptr == 0 || file_handle == 0 || file_handle as usize > MAX_DELEGATED_FILES {
        return;
    }
    let file = delegated_file_object(region_ptr, file_handle);
    let file_guard = lock_delegated_file(file, file_handle);
    let _ = file.remove_mark(inotify_handle, wd);
    drop(file_guard);
}

fn delegated_file_object(region_ptr: usize, handle: u32) -> &'static DelegatedFile {
    let file_ptr = (region_ptr
        + EL1_OBJECT_TABLE_OFFSET as usize
        + (handle as usize - 1) * core::mem::size_of::<DelegatedFile>())
        as *const DelegatedFile;
    // SAFETY: the EL1 region is mapped for the carrier's lifetime and the
    // object table holds MAX_DELEGATED_FILES entries; `handle` is in range.
    // Only atomics are accessed through this shared reference.
    unsafe { &*file_ptr }
}

fn open_file_object(region_ptr: usize, handle: u32) -> &'static DelegatedOpenFile {
    let record_ptr = (region_ptr
        + EL1_OPEN_FILE_TABLE_OFFSET as usize
        + (handle as usize - 1) * core::mem::size_of::<DelegatedOpenFile>())
        as *const DelegatedOpenFile;
    // SAFETY: the EL1 region is mapped for the carrier's lifetime and the
    // open-file table holds MAX_ZONE_OPEN_FILES records; `handle` is in range.
    // Only atomics are accessed through this shared reference.
    unsafe { &*record_ptr }
}

fn delegated_cache(region_ptr: usize, handle: u32) -> *mut u8 {
    (region_ptr
        + EL1_CACHE_OFFSET as usize
        + (handle as usize - 1) * DELEGATED_FILE_MAX_SIZE as usize) as *mut u8
}

/// AArch64 canonical syscall numbers served at EL1 on delegated regular files.
pub const DELEGATED_SYSCALL_NUMBERS: &[u64] = &[62, 63, 64, 67, 68, 80];

/// Snapshot of active security and observability policies during delegation eligibility checks.
#[derive(::core::default::Default, ::core::clone::Clone, ::core::marker::Copy)]
pub(crate) struct DelegationPolicy<'a> {
    pub seccomp: Option<&'a crate::seccomp::SeccompState>,
    pub observers: Option<&'a crate::observe::ObserverChain>,
    pub interceptors_active: bool,
}

/// Reasons why a file description cannot be delegated to EL1.
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
#[repr(usize)]
pub enum NotEligible {
    Disabled,
    NoRegion,
    NotRegularFile,
    NotRootfs,
    Watched,
    UnsupportedFlags,
    FileTooLarge,
    MultipleReferences,
    Shared,
    Unregistered,
    FsizeLimited,
    Mapped,
    RecordLocks,
    TableFull,
    AlreadyDelegated,
    RecallRequested,
    IoError,
    Sealed,
    SeccompFiltered,
    Observed,
    /// The description already had its one entry attempt, at open.
    EntryUsed,
    /// An owned host operation already has this description's cursor.
    CursorOwned,
}

impl NotEligible {
    /// Every reason, in discriminant order.
    pub const ALL: [NotEligible; 22] = [
        NotEligible::Disabled,
        NotEligible::NoRegion,
        NotEligible::NotRegularFile,
        NotEligible::NotRootfs,
        NotEligible::Watched,
        NotEligible::UnsupportedFlags,
        NotEligible::FileTooLarge,
        NotEligible::MultipleReferences,
        NotEligible::Shared,
        NotEligible::Unregistered,
        NotEligible::FsizeLimited,
        NotEligible::Mapped,
        NotEligible::RecordLocks,
        NotEligible::TableFull,
        NotEligible::AlreadyDelegated,
        NotEligible::RecallRequested,
        NotEligible::IoError,
        NotEligible::Sealed,
        NotEligible::SeccompFiltered,
        NotEligible::Observed,
        NotEligible::EntryUsed,
        NotEligible::CursorOwned,
    ];
}

/// Carrier-wide count of delegation refusals per reason, and of successful
/// delegations and recalls: the population a delegation contract binds to.
static REFUSALS: [AtomicUsize; NotEligible::ALL.len()] =
    [const { AtomicUsize::new(0) }; NotEligible::ALL.len()];
static DELEGATIONS: AtomicUsize = AtomicUsize::new(0);
static RECALLS: AtomicUsize = AtomicUsize::new(0);
/// vCPU task records published without a file table: EL1 serves nothing for
/// such a thread, so this must stay zero for any thread that has fds.
static TABLELESS_PUBLISHES: AtomicUsize = AtomicUsize::new(0);
/// vCPU task records a host syscall boundary found wrong and restored.
static REVALIDATED_RECORDS: AtomicUsize = AtomicUsize::new(0);
/// Recalls per triggering call site (recall is a slow path; the population
/// names which host path pulled a delegated object back).
static RECALL_TRIGGERS: Mutex<Vec<(&'static std::panic::Location<'static>, usize)>> =
    Mutex::new(Vec::new());

/// Snapshot of the delegation population counters.
#[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::default::Default)]
pub struct DelegationCounts {
    pub delegations: usize,
    pub recalls: usize,
    pub host_served: usize,
    pub tableless_publishes: usize,
    pub revalidated_records: usize,
    pub refusals: Vec<(NotEligible, usize)>,
    pub recall_triggers: Vec<(String, usize)>,
}

/// Read the delegation population counters (nonzero refusal reasons only).
pub fn delegation_counts() -> DelegationCounts {
    DelegationCounts {
        delegations: DELEGATIONS.load(Ordering::Relaxed),
        recalls: RECALLS.load(Ordering::Relaxed),
        host_served: HOST_SERVED.load(Ordering::Relaxed),
        tableless_publishes: TABLELESS_PUBLISHES.load(Ordering::Relaxed),
        revalidated_records: REVALIDATED_RECORDS.load(Ordering::Relaxed),
        refusals: NotEligible::ALL
            .iter()
            .map(|reason| (*reason, REFUSALS[*reason as usize].load(Ordering::Relaxed)))
            .filter(|(_, count)| *count > 0)
            .collect(),
        recall_triggers: RECALL_TRIGGERS
            .lock()
            .iter()
            .map(|(location, count)| (format!("{}:{}", location.file(), location.line()), *count))
            .collect(),
    }
}

/// Reset the delegation population counters (test harnesses only reset
/// between runs; production never reads them for decisions).
pub fn reset_delegation_counts() {
    DELEGATIONS.store(0, Ordering::Relaxed);
    RECALLS.store(0, Ordering::Relaxed);
    HOST_SERVED.store(0, Ordering::Relaxed);
    TABLELESS_PUBLISHES.store(0, Ordering::Relaxed);
    REVALIDATED_RECORDS.store(0, Ordering::Relaxed);
    for counter in &REFUSALS {
        counter.store(0, Ordering::Relaxed);
    }
    RECALL_TRIGGERS.lock().clear();
}

#[track_caller]
fn note_recall_trigger() {
    let location = std::panic::Location::caller();
    let mut triggers = RECALL_TRIGGERS.lock();
    match triggers
        .iter_mut()
        .find(|(seen, _)| std::ptr::eq(*seen, location))
    {
        Some((_, count)) => *count += 1,
        None => triggers.push((location, 1)),
    }
}

#[cfg(test)]
pub(crate) static YIELD_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Take a delegated object's host/guest lock word from the host.
///
/// The guest holds this lock only for short EL1 critical sections that the
/// mid-EL1 resume rule guarantees complete, so a wait is a scheduling delay:
/// spin briefly, then yield between bursts. The long bound is evidence of a
/// bug, never a scheduling budget.
#[track_caller]
fn lock_delegated_file(
    file: &DelegatedFile,
    handle: u32,
) -> DelegatedFileGuard<'_, carrick_el1_abi::Aarch64ParkedContext> {
    let authority = delegated_file_authority(file, handle);
    let start = std::time::Instant::now();
    let timeout = std::time::Duration::from_secs(30);
    while !file.host_lock_bounded(64) {
        if start.elapsed() >= timeout {
            let state = file.state.load(Ordering::Relaxed);
            let generation = file.generation.load(Ordering::Relaxed);
            let word = file.lock.load(Ordering::Relaxed);
            let (site, thread) = last_host_holder(handle);
            carrick_fatal!(
                "el1_delegation",
                "DelegatedFile::host_lock timed out spinning for handle={}, state={}, generation={}, lock_word={} (1=guest, 2=host), last host holder={} on host thread {:#x}, waiter={}",
                handle,
                state,
                generation,
                word,
                site,
                thread,
                std::panic::Location::caller()
            );
        }
        #[cfg(test)]
        YIELD_COUNT.fetch_add(1, Ordering::Relaxed);
        std::thread::yield_now();
    }
    note_host_holder(handle);
    // SAFETY: the successful host lock acquisition owns this authenticated
    // inode. The returned guard becomes its sole unlock authority.
    unsafe { authority.from_locked() }.unwrap_or_else(|_| {
        carrick_fatal!(
            "el1_delegation",
            "lost delegated inode notification custody"
        )
    })
}

fn delegated_file_authority(
    file: &DelegatedFile,
    handle: u32,
) -> DelegatedFileAuthority<'_, carrick_el1_abi::Aarch64ParkedContext> {
    use carrick_sched_core::object_wait::{DelegatedFileWaitIndex, DelegatedReleaseVenue};
    let zone = zone_tables()
        .unwrap_or_else(|| carrick_fatal!("el1_delegation", "delegated inode has no carrier zone"));
    let index = handle
        .checked_sub(1)
        .and_then(|index| DelegatedFileWaitIndex::from_index(index as usize))
        .unwrap_or_else(|| carrick_fatal!("el1_delegation", "invalid delegated inode handle"));
    fn deliver(
        zone: &carrick_el1_abi::ZoneTables,
        _: carrick_sched_core::Waker,
        effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            '_,
            carrick_el1_abi::Aarch64ParkedContext,
        >,
    ) {
        carrick_sched_core::LockWait::complete_object_wake(
            &crate::el1_zone::HostLockWait,
            zone,
            effects,
        );
    }
    DelegatedFileAuthority::new(
        file,
        index,
        DelegatedReleaseVenue {
            zone,
            waker: carrick_sched_core::Waker::Host,
            deliver,
            owner_ready: owned_recall::notify,
        },
    )
    .unwrap_or_else(|_| {
        carrick_fatal!(
            "el1_delegation",
            "delegated inode belongs to another carrier"
        )
    })
}

/// The call site and host thread of the last host acquisition of each inode
/// lock. While the lock word says the host holds it, that acquisition is the
/// holder (host acquisitions are exclusive); a lock timeout names it.
static HOST_HOLDER_SITES: [std::sync::atomic::AtomicPtr<std::panic::Location<'static>>;
    MAX_DELEGATED_FILES] =
    [const { std::sync::atomic::AtomicPtr::new(std::ptr::null_mut()) }; MAX_DELEGATED_FILES];
static HOST_HOLDER_THREADS: [std::sync::atomic::AtomicU64; MAX_DELEGATED_FILES] =
    [const { std::sync::atomic::AtomicU64::new(0) }; MAX_DELEGATED_FILES];

#[track_caller]
fn note_host_holder(handle: u32) {
    let Some(index) = (handle as usize).checked_sub(1) else {
        return;
    };
    if index >= MAX_DELEGATED_FILES {
        return;
    }
    let site = std::panic::Location::caller() as *const std::panic::Location<'static>;
    HOST_HOLDER_SITES[index].store(site.cast_mut(), Ordering::Relaxed);
    // SAFETY: pthread_self has no preconditions.
    let thread = unsafe { libc::pthread_self() } as u64;
    HOST_HOLDER_THREADS[index].store(thread, Ordering::Relaxed);
}

fn last_host_holder(handle: u32) -> (String, u64) {
    let Some(index) = (handle as usize).checked_sub(1) else {
        return ("none".to_owned(), 0);
    };
    if index >= MAX_DELEGATED_FILES {
        return ("none".to_owned(), 0);
    }
    let site = HOST_HOLDER_SITES[index].load(Ordering::Relaxed);
    let thread = HOST_HOLDER_THREADS[index].load(Ordering::Relaxed);
    if site.is_null() {
        return ("none".to_owned(), thread);
    }
    // SAFETY: only `&'static Location` values are ever stored.
    (unsafe { &*site }.to_string(), thread)
}

/// Put a just-opened description in the zone, if it fits: the ONLY entry.
///
/// Called once per open by the open handlers, right after the new
/// description is installed at `fd`. The description's single entry attempt
/// is consumed here whatever the outcome, so a later call (the fd number
/// reused for an older description by a racing dup2) is refused with
/// `EntryUsed`, and a description that is refused, rolled back or later
/// demoted never re-enters: it is a host file for the rest of its life.
pub(crate) fn enter_zone_at_open(
    open_file: &OpenFile,
    file_table: FileTableId,
    fd: i32,
    fs: &FsState,
    rlimits: Option<&RlimitSet>,
    policy: Option<DelegationPolicy<'_>>,
) -> Result<u32, NotEligible> {
    let Some(d) = open_file.description.open_description() else {
        return Err(NotEligible::NotRegularFile);
    };
    let result = if open_file.description.common().take_zone_entry() {
        // Entry shares the owned host cursor's admission. Taking the one-shot
        // token alone cannot authorize publication over a host operation that
        // has already recalled this description and retained its offset.
        match open_file.description.try_reserve_cursor() {
            Ok(_cursor) => {
                let mut open = d.write();
                delegate_transaction(open_file, &mut open, file_table, fd, fs, rlimits, policy)
                // `open` is released before `_cursor` can notify a successor.
            }
            Err(wait) => {
                // Delegation is optional and one-shot. Cancel even if this
                // ticket was concurrently granted; never wait or retry entry.
                drop(wait);
                Err(NotEligible::CursorOwned)
            }
        }
    } else {
        Err(NotEligible::EntryUsed)
    };
    match result {
        Ok(_) => DELEGATIONS.fetch_add(1, Ordering::Relaxed),
        Err(reason) => REFUSALS[reason as usize].fetch_add(1, Ordering::Relaxed),
    };
    result
}

fn delegate_transaction(
    open_file: &OpenFile,
    open: &mut OpenDescription,
    file_table: FileTableId,
    fd: i32,
    fs: &FsState,
    rlimits: Option<&RlimitSet>,
    policy: Option<DelegationPolicy<'_>>,
) -> Result<u32, NotEligible> {
    if !carrick_mem::memory::el1_kernel_enabled() {
        return Err(NotEligible::Disabled);
    }
    let region_ptr = get_el1_region_host_ptr();
    if region_ptr == 0 {
        return Err(NotEligible::NoRegion);
    }
    let description = &open_file.description;
    let joining = description.delegation_handle() == JOIN_PENDING;
    if description.delegation_handle() != 0 && !joining {
        return Err(NotEligible::AlreadyDelegated);
    }
    if description.common().fd_refs() != 1 {
        return Err(NotEligible::MultipleReferences);
    }
    if description.has_active_mappings() {
        return Err(NotEligible::Mapped);
    }
    // A shared file window maps this inode through another description: an
    // in-zone copy's writeback would rewrite the window's pages from older
    // bytes (#1338 A1).
    if let OpenDescription::HostFile { host_fd, .. } = &*open
        && host_fd
            .inode_identity()
            .is_some_and(carrick_vfs::host_size::maps)
    {
        return Err(NotEligible::Mapped);
    }
    let Some(identity) = description.el1_identity() else {
        return Err(NotEligible::Unregistered);
    };
    let fallback_rlimits;
    let effective_rlimits = match rlimits {
        Some(limits) => Some(limits),
        None => {
            fallback_rlimits = crate::dispatch::resources::rlimits();
            fallback_rlimits.as_ref()
        }
    };
    match effective_rlimits {
        Some(limits) if limits.get(LinuxResource::Fsize).rlim_cur == LINUX_RLIM_INFINITY => {}
        _ => return Err(NotEligible::FsizeLimited),
    }
    if let Some(pol) = policy {
        if pol.seccomp.is_some_and(|s| s.is_active()) {
            return Err(NotEligible::SeccompFiltered);
        }
        if pol.interceptors_active
            || pol
                .observers
                .is_some_and(|o| o.observes_any_syscall(DELEGATED_SYSCALL_NUMBERS))
        {
            return Err(NotEligible::Observed);
        }
    }
    if !fs.classic_record_locks.is_empty() {
        return Err(NotEligible::RecordLocks);
    }
    if !fs.fanotify_registry.is_empty() {
        return Err(NotEligible::Watched);
    }
    if description.common().seals().is_some() {
        // memfd seals are never delegated; memfds are in-memory anyway.
        return Err(NotEligible::Sealed);
    }

    let status = description.common().status_flags();
    if LinuxOpenFlags::from_bits_truncate(status).intersects(
        LinuxOpenFlags::APPEND
            | LinuxOpenFlags::DIRECT
            | LinuxOpenFlags::SYNC
            | LinuxOpenFlags::DSYNC
            | LinuxOpenFlags::PATH,
    ) {
        return Err(NotEligible::UnsupportedFlags);
    }
    // An inode with other host descriptions cannot enter the zone (they would
    // read and write around it); it enters only through its only description,
    // and later descriptions join. Checked before the host syscalls below
    // (the transaction re-checks under the lock).
    if !joining {
        let shared = OWNERS
            .lock()
            .as_ref()
            .and_then(|map| map.get(&identity))
            .is_none_or(|owner| owner.open_count != 1);
        if shared {
            return Err(NotEligible::Shared);
        }
    }

    let acc = status & LINUX_O_ACCMODE;
    let readable = acc == LINUX_O_RDONLY || acc == LINUX_O_RDWR;
    let writable_flag = acc == LINUX_O_WRONLY || acc == LINUX_O_RDWR;

    // Only host regular files are delegated: the shipped rootfs backend is the
    // host passthrough, and in-memory descriptions (memfd, O_TMPFILE) keep
    // their single host-side path.
    let OpenDescription::HostFile {
        host_fd,
        metadata,
        writable,
        ..
    } = &*open
    else {
        return Err(NotEligible::NotRegularFile);
    };
    let path = metadata.path.to_str().unwrap_or("");
    let offset = unsafe { libc::lseek(host_fd.raw(), 0, libc::SEEK_CUR) };
    if offset < 0 {
        return Err(NotEligible::IoError);
    }
    let offset = offset as u64;
    let writable = *writable && writable_flag;
    let mut flags = 0;
    if readable {
        flags |= DELEGATED_FLAG_READABLE;
    }
    if writable {
        flags |= DELEGATED_FLAG_WRITABLE;
    }
    if joining {
        return join_transaction(
            open_file, host_fd, file_table, fd, identity, offset, flags, writable,
        );
    }
    if fs.vfs_mounts.resolve(path).is_some() {
        return Err(NotEligible::NotRootfs);
    }
    // A file already watched when it would enter the zone stays on the host:
    // delegation does not turn host watches into in-zone marks, and a
    // directory watch needs named child events the zone does not produce. A
    // watch added after delegation attaches an in-zone mark instead
    // (`attach_zone_watch`).
    if !fs.inotify_registry.is_empty()
        && fs
            .inotify_registry
            .watches_covering_require_recall(path, |_state, _wd, _mask| false)
    {
        return Err(NotEligible::Watched);
    }
    let mut st: libc::stat = unsafe { core::mem::zeroed() };
    if unsafe { libc::fstat(host_fd.raw(), &mut st) } != 0 {
        return Err(NotEligible::IoError);
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(NotEligible::NotRegularFile);
    }
    if st.st_size < 0 || (st.st_size as u64) > DELEGATED_FILE_MAX_SIZE {
        return Err(NotEligible::FileTooLarge);
    }
    let size = st.st_size as u64;

    // Transaction step 1: claim the inode.
    {
        let mut owners = OWNERS.lock();
        let Some(owner) = owners.as_mut().and_then(|map| map.get_mut(&identity)) else {
            return Err(NotEligible::Unregistered);
        };
        if owner.open_count != 1 {
            return Err(NotEligible::Shared);
        }
        if !owner.state.is_host() {
            return Err(NotEligible::AlreadyDelegated);
        }
        owner.state = OwnerState::Delegating {
            recall_requested: false,
        };
        ACTIVE_DELEGATIONS.fetch_add(1, Ordering::AcqRel);
    }
    let rollback =
        |handles: (Option<u32>, Option<u32>), reason: NotEligible| -> Result<u32, NotEligible> {
            if let Some(handle) = handles.0 {
                free_handle(handle);
            }
            if let Some(open_handle) = handles.1 {
                retire_open_file(region_ptr, open_handle);
            }
            let mut owners = OWNERS.lock();
            if let Some(owner) = owners.as_mut().and_then(|map| map.get_mut(&identity)) {
                owner.state = OwnerState::Host;
            }
            ACTIVE_DELEGATIONS.fetch_sub(1, Ordering::AcqRel);
            OWNERS_CHANGED.notify_all();
            Err(reason)
        };

    // Step 2: fill the cache with no OWNERS lock held. Only the file's bytes
    // are copied: EL1 zero-fills any gap it creates when a write extends the
    // file, and reads stop at the size, so a reused slot's old bytes are
    // never observable.
    let Some(handle) = allocate_handle() else {
        return rollback((None, None), NotEligible::TableFull);
    };
    let Some(open_handle) = allocate_open_file() else {
        return rollback((Some(handle), None), NotEligible::TableFull);
    };
    let cache = delegated_cache(region_ptr, handle);
    if size > 0 {
        let n = unsafe { libc::pread(host_fd.raw(), cache as *mut libc::c_void, size as usize, 0) };
        if n < 0 || n as u64 != size {
            return rollback((Some(handle), Some(open_handle)), NotEligible::IoError);
        }
    }

    #[cfg(test)]
    tests::pause_between_fill_and_publish();

    // Step 3: publish, or roll back if a recall arrived meanwhile.
    let mut owners = OWNERS.lock();
    let Some(owner) = owners.as_mut().and_then(|map| map.get_mut(&identity)) else {
        drop(owners);
        return rollback((Some(handle), Some(open_handle)), NotEligible::Unregistered);
    };
    let recall_requested = matches!(
        owner.state,
        OwnerState::Delegating {
            recall_requested: true
        }
    );
    if recall_requested || owner.open_count != 1 {
        drop(owners);
        return rollback(
            (Some(handle), Some(open_handle)),
            NotEligible::RecallRequested,
        );
    }
    let file = delegated_file_object(region_ptr, handle);
    let record = open_file_object(region_ptr, open_handle);
    let inode_generation = NEXT_INCARNATION.fetch_add(1, Ordering::Relaxed);
    let open_generation = NEXT_INCARNATION.fetch_add(1, Ordering::Relaxed);
    let mut file_guard = lock_delegated_file(file, handle);
    let incarnation = std::num::NonZeroU64::new(inode_generation).unwrap_or_else(|| {
        carrick_fatal!("el1_delegation", "delegated inode generation exhausted")
    });
    if file_guard.admit_notifications(incarnation).is_err() {
        drop(file_guard);
        drop(owners);
        return rollback((Some(handle), Some(open_handle)), NotEligible::TableFull);
    }
    file.generation.store(inode_generation, Ordering::Relaxed);
    file.size.store(size, Ordering::Relaxed);
    file.dirty_mask.store(0, Ordering::Relaxed);
    file.zero_filled_mask.store(0, Ordering::Relaxed);
    file.inode.set(identity.dev, identity.ino);
    file.clear_marks();
    init_open_file(
        record,
        handle,
        inode_generation,
        open_generation,
        offset,
        flags,
    );
    file.state.store(DELEGATED_STATE_GUEST, Ordering::Release);
    drop(file_guard);
    record.bind_host_fd(
        HostBoundFd::new(host_fd.raw()).unwrap_or_else(|| unreachable!("retained host fd")),
    );
    let published = description.publish_open_reference(|| {
        // SAFETY: `region_ptr` is the retained EL1 region of this carrier.
        let admitted = unsafe {
            admit_open_file_in_region(region_ptr, open_handle as usize - 1, open_generation, true)
        }?;
        if !fd_map_publish(
            region_ptr,
            file_table.raw(),
            fd,
            description.id(),
            open_handle,
            open_generation,
        ) {
            return None;
        }
        ALLOCATED_OPEN_FILES.lock()[open_handle as usize - 1].description =
            Some(Arc::downgrade(description));
        description.set_delegation_handle(open_handle);
        Some(admitted)
    });
    if !published {
        let mut file_guard = lock_delegated_file(file, handle);
        file.state.store(DELEGATED_STATE_DEAD, Ordering::Release);
        file_guard.retire_notifications();
        drop(file_guard);
        drop(owners);
        return rollback((Some(handle), Some(open_handle)), NotEligible::TableFull);
    }
    description.set_delegation_handle(open_handle);
    owner.state = OwnerState::Guest(GuestBinding {
        inode: handle,
        members: vec![Member {
            open_file: open_handle,
            description: Arc::downgrade(&open_file.description),
        }],
        writeback: writable.then(|| host_fd.clone()),
        rootfs: Arc::downgrade(&fs.rootfs_vfs),
        sparse: fs.host_sparse_extents_registry().clone(),
        registry: fs.inotify_registry.clone(),
        path: path.to_owned(),
    });
    OWNERS_CHANGED.notify_all();
    Ok(handle)
}

/// Write a fresh open-file record. The caller holds the inode's lock.
fn init_open_file(
    record: &DelegatedOpenFile,
    inode: u32,
    inode_generation: u64,
    generation: u64,
    offset: u64,
    flags: u32,
) {
    record.inode_handle.store(inode, Ordering::Relaxed);
    record
        .inode_generation
        .store(inode_generation, Ordering::Relaxed);
    record.generation.store(generation, Ordering::Relaxed);
    record.offset.store(offset, Ordering::Relaxed);
    record.flags.store(flags, Ordering::Relaxed);
    record.state.store(DELEGATED_STATE_GUEST, Ordering::Release);
}

/// A `JOIN_PENDING` description joins its in-zone inode with its own
/// open-file record. The description's write guard is held; the inode stays
/// in the zone throughout (OWNERS is held while the record is published).
#[allow(clippy::too_many_arguments)]
fn join_transaction(
    open_file: &OpenFile,
    host_fd: &crate::dispatch::fd_table::HostFdRef,
    file_table: FileTableId,
    fd: i32,
    identity: InodeIdentity,
    offset: u64,
    flags: u32,
    writable: bool,
) -> Result<u32, NotEligible> {
    let region_ptr = get_el1_region_host_ptr();
    let description = &open_file.description;
    let mut owners = OWNERS.lock();
    let Some(Owner {
        state: OwnerState::Guest(binding),
        ..
    }) = owners.as_mut().and_then(|map| map.get_mut(&identity))
    else {
        // The inode left the zone: the pending description's first host
        // access clears the marker.
        return Err(NotEligible::RecallRequested);
    };
    let Some(open_handle) = allocate_open_file() else {
        return Err(NotEligible::TableFull);
    };
    let handle = binding.inode;
    let file = delegated_file_object(region_ptr, handle);
    let record = open_file_object(region_ptr, open_handle);
    let generation = NEXT_INCARNATION.fetch_add(1, Ordering::Relaxed);
    let file_guard = lock_delegated_file(file, handle);
    let inode_generation = file.generation.load(Ordering::Acquire);
    init_open_file(record, handle, inode_generation, generation, offset, flags);
    drop(file_guard);
    record.bind_host_fd(
        HostBoundFd::new(host_fd.raw()).unwrap_or_else(|| unreachable!("retained host fd")),
    );
    if !description.publish_open_reference(|| {
        // SAFETY: `region_ptr` is the retained EL1 region of this carrier.
        let admitted = unsafe {
            admit_open_file_in_region(region_ptr, open_handle as usize - 1, generation, true)
        }?;
        if !fd_map_publish(
            region_ptr,
            file_table.raw(),
            fd,
            description.id(),
            open_handle,
            generation,
        ) {
            return None;
        }
        ALLOCATED_OPEN_FILES.lock()[open_handle as usize - 1].description =
            Some(Arc::downgrade(description));
        description.set_delegation_handle(open_handle);
        Some(admitted)
    }) {
        let file_guard = lock_delegated_file(file, handle);
        retire_open_file(region_ptr, open_handle);
        drop(file_guard);
        return Err(NotEligible::TableFull);
    }
    description.set_delegation_handle(open_handle);
    binding.members.push(Member {
        open_file: open_handle,
        description: Arc::downgrade(&open_file.description),
    });
    if writable && binding.writeback.is_none() {
        binding.writeback = Some(host_fd.clone());
    }
    Ok(handle)
}

/// Host implementation of the shared file operations' user copy: through the
/// current guest address space. A failed copy makes the host fall back to the
/// ordinary path (recall, then the host syscall with its exact EFAULT rules).
/// The host's user copies for an operation it serves with an inode locked.
///
/// A copy OUT is only validated under the lock and lands after the unlock
/// ([`Self::finish`]): writing guest memory may materialize a page or break a
/// frame COW, which pauses every executor of the address space, and a
/// sibling that recalls this inode (a rename, a stat) waits for the inode
/// lock where the pause cannot reach it. Holding the inode lock across the
/// pause deadlocked the two (a host `pread` under the lock, a `rename`
/// spinning on it, the pause waiting for both).
struct HostUserCopy<'m, M: carrick_guest_mem::CurrentMmMemory> {
    memory: &'m mut M,
    pending: Vec<(u64, Vec<u8>)>,
    owner_wait: Option<carrick_el1_abi::PortalOwnerWait>,
}

impl<M: carrick_guest_mem::CurrentMmMemory> HostUserCopy<'_, M> {
    /// Land the copies out, with no lock held. False: the guest unmapped or
    /// protected a destination since it was validated (the operation then
    /// fails with `EFAULT`, as a concurrent unmap mid-copy does on Linux).
    fn finish(self) -> bool {
        let mut landed = true;
        for (dst_va, bytes) in self.pending {
            landed &= self.memory.write_bytes(dst_va, &bytes).is_ok();
        }
        landed
    }
}

impl<M: carrick_guest_mem::CurrentMmMemory> carrick_el1::substrate::file::UserCopy
    for HostUserCopy<'_, M>
{
    fn copy_out(&mut self, dst_va: u64, src: &[u8]) -> bool {
        if src.is_empty() {
            return true;
        }
        match self.memory.guest_range_is_writable(dst_va, src.len()) {
            Ok(true) => {}
            Ok(false) => return false,
            Err(wait) => {
                self.owner_wait.get_or_insert(wait);
                return false;
            }
        }
        self.pending.push((dst_va, src.to_vec()));
        true
    }

    fn copy_in(&mut self, dst: &mut [u8], src_va: u64) -> bool {
        match self.memory.read_bytes(src_va, dst.len()) {
            Ok(bytes) if bytes.len() == dst.len() => {
                dst.copy_from_slice(&bytes);
                true
            }
            _ => false,
        }
    }
}

/// One already-admitted owner read span. The zone file copies from its cache
/// under the inode lock; commit lands those same bytes after the lock drops
/// without another potentially suspending memory lookup.
struct HostPreparedRead {
    destination: u64,
    capacity: usize,
    pending: Option<Vec<u8>>,
}

impl carrick_el1::substrate::file::UserCopy for HostPreparedRead {
    fn copy_out(&mut self, destination: u64, source: &[u8]) -> bool {
        if destination != self.destination || source.len() > self.capacity || self.pending.is_some()
        {
            return false;
        }
        self.pending = Some(source.to_vec());
        true
    }

    fn copy_in(&mut self, _destination: &mut [u8], _source: u64) -> bool {
        false
    }
}

pub(crate) fn owner_prepare_refusal(
    error: carrick_guest_mem::MemoryPrepareError,
) -> crate::dispatch::DispatchOutcome {
    owner_prepare_refusal_after(error, 0)
}

pub(crate) fn owner_prepare_refusal_after(
    error: carrick_guest_mem::MemoryPrepareError,
    committed: u64,
) -> crate::dispatch::DispatchOutcome {
    use carrick_guest_mem::MemoryPrepareError;
    if let MemoryPrepareError::Fault(fault) = &error {
        let (address, length) = match fault {
            carrick_guest_mem::MemoryError::OutOfBounds { address, length } => {
                (*address, *length as u64)
            }
            _ => (0, 0),
        };
        carrick_observability::probes::guest_internal_write_fault(
            address,
            length,
            27,
            &format!("owner copyout after {committed} bytes: {fault}"),
        );
    }
    match error {
        MemoryPrepareError::OwnerWait(wait) => {
            crate::dispatch::DispatchOutcome::OwnerMemoryWait { wait, committed }
        }
        MemoryPrepareError::Physical(wait) => {
            crate::dispatch::DispatchOutcome::OwnerPhysicalWait { wait, committed }
        }
        MemoryPrepareError::Supply(carrick_guest_mem::MemorySupplyRequest::Metadata {
            observed,
            ..
        }) => crate::dispatch::DispatchOutcome::OwnerMemoryWait {
            wait: observed,
            committed,
        },
        MemoryPrepareError::Supply(request) => {
            crate::dispatch::DispatchOutcome::OwnerMemorySupply { request, committed }
        }
        MemoryPrepareError::Fault(_) if committed > 0 => {
            crate::dispatch::DispatchOutcome::Returned {
                value: committed as i64,
            }
        }
        MemoryPrepareError::Fault(_) => {
            crate::dispatch::DispatchOutcome::errno(carrick_abi::LINUX_EFAULT)
        }
        MemoryPrepareError::Limit(limit) => carrick_fatal!(
            "el1_delegation",
            "bounded owner copyout exceeded permit: {limit:?}"
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn serve_prepared_owner_read<M: carrick_guest_mem::CurrentMmMemory>(
    context: &crate::kernel::KernelContext,
    description: &FileDescription,
    nr: usize,
    args: [u64; 3],
    memory: &mut M,
    region_ptr: usize,
    record: &DelegatedOpenFile,
    file: &DelegatedFile,
    handle: u32,
    open_handle: u32,
) -> Option<crate::dispatch::DispatchOutcome> {
    // SAFETY: the inotify table lives in this retained EL1 region.
    let inotify_table = unsafe {
        std::slice::from_raw_parts(
            (region_ptr + EL1_INOTIFY_TABLE_OFFSET as usize) as *const DelegatedInotify,
            MAX_DELEGATED_INOTIFY,
        )
    };
    let zone_file = carrick_el1::substrate::file::ZoneFile {
        inode: file,
        open: record,
    };
    let mut delivered = 0u64;
    while delivered < args[1] {
        let Some(destination) = args[0].checked_add(delivered) else {
            return Some(if delivered > 0 {
                crate::dispatch::DispatchOutcome::Returned {
                    value: delivered as i64,
                }
            } else {
                crate::dispatch::DispatchOutcome::errno(carrick_abi::LINUX_EFAULT)
            });
        };
        let chunk =
            (args[1] - delivered).min((4096 - (destination as usize & 4095)) as u64) as usize;
        let Some(range) = carrick_guest_mem::GuestWriteRange::new(
            carrick_guest_mem::GuestVa::new(destination),
            chunk,
        ) else {
            return Some(if delivered > 0 {
                crate::dispatch::DispatchOutcome::Returned {
                    value: delivered as i64,
                }
            } else {
                crate::dispatch::DispatchOutcome::errno(carrick_abi::LINUX_EFAULT)
            });
        };
        let permit = match memory.prepare_write(&[range]) {
            Ok(permit) => permit,
            Err(error) => return Some(owner_prepare_refusal_after(error, delivered)),
        };
        let effect = match crate::dispatch::copyout::admit_effect(context) {
            Ok(effect) => effect,
            Err(refusal) => return Some(refusal.into_outcome()),
        };
        let file_guard = lock_delegated_file(file, handle);
        if !record.is_bound_to(file)
            || record.inode_handle.load(Ordering::Acquire) != handle
            || description.delegation_handle() != open_handle
        {
            drop(file_guard);
            return if delivered > 0 {
                Some(crate::dispatch::DispatchOutcome::Returned {
                    value: delivered as i64,
                })
            } else {
                None
            };
        }
        let mut user = HostPreparedRead {
            destination,
            capacity: chunk,
            pending: None,
        };
        let mut bounded_args = args;
        bounded_args[0] = destination;
        bounded_args[1] = chunk as u64;
        if nr == 67 {
            let Some(offset) = args[2].checked_add(delivered) else {
                return Some(if delivered > 0 {
                    crate::dispatch::DispatchOutcome::Returned {
                        value: delivered as i64,
                    }
                } else {
                    crate::dispatch::DispatchOutcome::errno(carrick_abi::LINUX_EINVAL)
                });
            };
            bounded_args[2] = offset;
        }
        // SAFETY: the inode is locked and live; the cache pointer is its slot.
        let result = unsafe {
            carrick_el1_linux::dispatch::serve_locked_file_op(
                &zone_file,
                inotify_table,
                nr,
                bounded_args,
                delegated_cache(region_ptr, handle),
                &mut user,
                &HostInstanceLock,
            )
        };
        drop(file_guard);
        let value = match result {
            Ok(value) => value,
            Err(_) if delivered > 0 => {
                return Some(crate::dispatch::DispatchOutcome::Returned {
                    value: delivered as i64,
                });
            }
            Err(_) => return None,
        };
        if let Some(errno) = carrick_abi::LinuxErrno::from_guest_retval(value) {
            return Some(if delivered > 0 {
                crate::dispatch::DispatchOutcome::Returned {
                    value: delivered as i64,
                }
            } else {
                crate::dispatch::DispatchOutcome::errno(errno)
            });
        }
        if let Some(bytes) = user.pending {
            permit.commit(&[&bytes]);
        }
        delivered += value as u64;
        drop(effect);
        crate::el1_inotify::deliver_owed_wakes();
        if value == 0 {
            break;
        }
    }
    HOST_SERVED.fetch_add(1, Ordering::Relaxed);
    Some(crate::dispatch::DispatchOutcome::Returned {
        value: delivered as i64,
    })
}

/// The host waits for a marking inotify instance (lock order: file, then
/// instance); it has nowhere else to send the operation.
struct HostInstanceLock;

impl carrick_el1::substrate::file::InstanceLockPolicy for HostInstanceLock {
    fn acquire(&self, instance: &DelegatedInotify) -> bool {
        let start = std::time::Instant::now();
        while !instance.host_lock_bounded(64) {
            if start.elapsed() >= std::time::Duration::from_secs(30) {
                carrick_fatal!(
                    "el1_delegation",
                    "DelegatedInotify::host_lock timed out while serving a delegated file write"
                );
            }
            std::thread::yield_now();
        }
        true
    }
}

static HOST_SERVED: AtomicUsize = AtomicUsize::new(0);

/// Serve a forwarded read, write, lseek, pread64 or pwrite64 on a member of an
/// in-zone inode on the host, against the zone's records, with the same code
/// EL1 runs. A forwarded operation (EL1 lost a lock race, took a kick, or saw
/// an unmapped buffer) is not an ownership change. `None` means it could not
/// be served here exactly and the caller takes the ordinary path, whose guard
/// accessor recalls first.
pub(crate) fn serve_on_host<M: carrick_guest_mem::CurrentMmMemory>(
    context: &crate::kernel::KernelContext,
    description: &FileDescription,
    nr: usize,
    args: [u64; 3],
    memory: &mut M,
) -> Option<crate::dispatch::DispatchOutcome> {
    let open_handle = description.delegation_handle();
    if open_handle == 0 || open_handle == JOIN_PENDING {
        return None;
    }
    let region_ptr = get_el1_region_host_ptr();
    if region_ptr == 0 {
        return None;
    }
    let record = open_file_object(region_ptr, open_handle);
    let handle = record.inode_handle.load(Ordering::Acquire);
    if handle == 0 || handle as usize > MAX_DELEGATED_FILES {
        return None;
    }
    let file = delegated_file_object(region_ptr, handle);
    if matches!(nr, 63 | 67)
        && args[1] != 0
        && memory.user_memory_venue() == carrick_guest_mem::UserMemoryVenue::Owner
    {
        return serve_prepared_owner_read(
            context,
            description,
            nr,
            args,
            memory,
            region_ptr,
            record,
            file,
            handle,
            open_handle,
        );
    }
    let file_guard = lock_delegated_file(file, handle);
    if !record.is_bound_to(file)
        || record.inode_handle.load(Ordering::Acquire) != handle
        || description.delegation_handle() != open_handle
    {
        drop(file_guard);
        return None;
    }
    // SAFETY: the inotify table lives in the EL1 region with
    // MAX_DELEGATED_INOTIFY entries; only atomics and their own locks are used.
    let inotify_table = unsafe {
        std::slice::from_raw_parts(
            (region_ptr + EL1_INOTIFY_TABLE_OFFSET as usize) as *const DelegatedInotify,
            MAX_DELEGATED_INOTIFY,
        )
    };
    let zone_file = carrick_el1::substrate::file::ZoneFile {
        inode: file,
        open: record,
    };
    let mut user = HostUserCopy {
        memory,
        pending: Vec::new(),
        owner_wait: None,
    };
    // SAFETY: the inode is locked and live; the cache pointer is its slot.
    let result = unsafe {
        carrick_el1_linux::dispatch::serve_locked_file_op(
            &zone_file,
            inotify_table,
            nr,
            args,
            delegated_cache(region_ptr, handle),
            &mut user,
            &HostInstanceLock,
        )
    };
    drop(file_guard);
    if let Some(wait) = user.owner_wait {
        // `copy_out` returned false before advancing file offset or mutating
        // the inode; drop any unlanded pending buffer and park on the root.
        crate::el1_inotify::deliver_owed_wakes();
        return Some(crate::dispatch::DispatchOutcome::OwnerMemoryWait { wait, committed: 0 });
    }
    let landed = user.finish();
    // The host is already at its boundary: deliver what a write owed now.
    crate::el1_inotify::deliver_owed_wakes();
    let value = result.ok()?;
    if !landed {
        HOST_SERVED.fetch_add(1, Ordering::Relaxed);
        return Some(crate::dispatch::DispatchOutcome::errno(
            carrick_abi::LINUX_EFAULT,
        ));
    }
    HOST_SERVED.fetch_add(1, Ordering::Relaxed);
    Some(match carrick_abi::LinuxErrno::from_guest_retval(value) {
        Some(errno) => crate::dispatch::DispatchOutcome::errno(errno),
        None => crate::dispatch::DispatchOutcome::Returned { value },
    })
}

/// Take a member's inode out of the zone and detach the member. Must be
/// called with no guard of this description held.
#[track_caller]
pub(crate) fn recall(description: &FileDescription) -> Result<(), carrick_abi::LinuxErrno> {
    if description.delegation_handle() == 0 {
        return Ok(());
    }
    let Some(identity) = description.el1_identity() else {
        carrick_fatal!(
            "el1_delegation",
            "delegated description has no inode registration"
        );
    };
    recall_inode(identity);
    let Some(d) = description.open_description() else {
        return Ok(());
    };
    let _guard = d.write();
    let handle = description.delegation_handle();
    if handle == 0 {
        return Ok(());
    }
    if handle == JOIN_PENDING {
        description.set_delegation_handle(0);
        return Ok(());
    }
    // Actual members are restored by the owned job before its terminal
    // publication; keeping a second host-storage detachment path would race it.
    carrick_fatal!(
        "el1_delegation",
        "terminal recall left a live member handle={handle}"
    )
}

/// Recall a file description's inode if the description is a member (or a
/// pending member) of the zone. Write-back errors stay sticky on the
/// description.
#[track_caller]
pub(crate) fn recall_if_delegated(description: &FileDescription) {
    if description.delegation_handle() != 0 {
        let _ = recall(description);
    }
}

/// Restore one terminal member without a description guard across host I/O.
/// The inode remains Recalling, so every competing I/O access joins that owner.
fn detach_recalled_member(description: &FileDescription) {
    let handle = description.delegation_handle();
    if handle == 0 {
        return;
    }
    if handle == JOIN_PENDING {
        description.set_delegation_handle(0);
        return;
    }
    let region = get_el1_region_host_ptr();
    let record = open_file_object(region, handle);
    let offset = record.offset.load(Ordering::Acquire);
    let fd = description.inspect().and_then(|open| match &*open {
        OpenDescription::HostFile { host_fd, .. } => Some(host_fd.clone()),
        _ => None,
    });
    let mut size = None;
    if let Some(fd) = fd {
        if unsafe { libc::lseek(fd.raw(), offset as libc::off_t, libc::SEEK_SET) } < 0 {
            description
                .common()
                .record_writeback_error(crate::host_to_linux_errno(
                    std::io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(libc::EIO),
                ));
        }
        let mut st: libc::stat = unsafe { core::mem::zeroed() };
        if unsafe { libc::fstat(fd.raw(), &mut st) } == 0 {
            size = Some(st.st_size.max(0) as usize);
        }
    }
    if let Some(d) = description.open_description() {
        let mut open = d.write();
        if let (Some(size), OpenDescription::HostFile { metadata, .. }) = (size, &mut *open) {
            metadata.size = size;
        }
        retire_open_file(region, handle);
        description.set_delegation_handle(0);
    }
}

pub(crate) fn handoff_last_reference(lease: crate::kernel::objects::FileDescriptionFdLease) {
    // A cleared key needs no aperture borrow (including teardown's own drops).
    if lease.description().open_reference().is_none() {
        drop(owned_recall::handoff(lease, false));
        return;
    }
    // A terminal open may release another file description while settling.
    // Its last-reference destructor can enter this same aperture gate, so the
    // receipt leaves the gate before it is dropped.
    drop(owned_recall::with_open_aperture(|| {
        handoff_open_reference(lease)
    }));
}

fn handoff_open_reference(
    lease: crate::kernel::objects::FileDescriptionFdLease,
) -> Option<OpenReleaseAfterAperture> {
    // Revalidate after taking the aperture gate: teardown may have won first.
    let Some(key) = lease.description().open_reference() else {
        return Some(owned_recall::handoff(lease, false));
    };
    let region = get_el1_region_host_ptr();
    assert_ne!(region, 0, "shared open lifetime retains its aperture");
    let record = open_file_object(region, key.handle);
    // Custody publication and host-group release share the slot gate. A ring
    // terminal edge may arrive concurrently, but cannot consume an absent lease.
    let terminal = {
        let mut slots = ALLOCATED_OPEN_FILES.lock();
        let slot = &mut slots[key.handle as usize - 1];
        assert!(slot.allocated && matches!(slot.cleanup, OpenCleanup::Unreleased));
        slot.cleanup = OpenCleanup::Closing(lease);
        match record.lifetime.release_host(key.incarnation) {
            OpenRelease::Terminal => true,
            OpenRelease::Live => false,
            OpenRelease::Stale => unreachable!("host group released exactly once"),
        }
    };
    // Withdraw only host-published views, preserving counted ring duplicates.
    fd_map_clear_handle(region, key.handle);
    if terminal {
        settle_open_release(region, key.handle)
    } else {
        owned_recall::arm_open_releases();
        None
    }
}

/// A completed job can release a different description's final reference.
/// The returned custody is dropped only after APERTURE_DRAIN is unlocked.
type OpenReleaseAfterAperture =
    Result<Arc<owned_recall::RecallJob>, crate::kernel::objects::FileDescriptionFdLease>;

fn settle_open_release(region: usize, handle: u32) -> Option<OpenReleaseAfterAperture> {
    let record = open_file_object(region, handle);
    let key = OpenReferenceKey {
        handle,
        incarnation: record.generation.load(Ordering::Acquire),
    };
    let lease = {
        let mut slots = ALLOCATED_OPEN_FILES.lock();
        let slot = &mut slots[handle as usize - 1];
        if !slot.allocated || !record.lifetime.is_terminal(key.incarnation) {
            return None;
        }
        if !matches!(slot.cleanup, OpenCleanup::Closing(_)) {
            return None;
        }
        match std::mem::replace(&mut slot.cleanup, OpenCleanup::Settling) {
            OpenCleanup::Closing(lease) => lease,
            _ => unreachable!("slot gate owns terminal cleanup"),
        }
    };
    #[cfg(test)]
    if let Some(hook) = owned_recall::SETTLE_HOOK.lock().take() {
        hook();
    }
    assert_eq!(
        lease.description().open_reference(),
        Some(key),
        "terminal open release must retire its own admitted incarnation"
    );
    lease.description().retire_open_reference(key);
    let retired = if lease.description().delegation_handle() != 0 {
        owned_recall::handoff(lease, false)
    } else {
        Err(lease)
    };
    // Retain the exact slot through key retirement and recall admission. A
    // concurrent recall may already have demoted it, but cannot recycle it.
    let mut slots = ALLOCATED_OPEN_FILES.lock();
    let slot = &mut slots[handle as usize - 1];
    assert!(matches!(slot.cleanup, OpenCleanup::Settling));
    slot.cleanup = OpenCleanup::Unreleased;
    if record.inode_handle.load(Ordering::Acquire) == 0 {
        retire_open_file_locked(region, handle, slot);
    }
    drop(slots);
    let _owners = OWNERS.lock();
    OWNERS_CHANGED.notify_all();
    Some(retired)
}

fn clear_open_lifetimes(region: usize) -> Vec<crate::kernel::objects::FileDescriptionFdLease> {
    let custody: Vec<_> = {
        let mut slots = ALLOCATED_OPEN_FILES.lock();
        slots
            .iter_mut()
            .enumerate()
            .filter_map(|(index, slot)| {
                if !slot.allocated {
                    return None;
                }
                let record = open_file_object(region, (index + 1) as u32);
                let key = OpenReferenceKey {
                    handle: (index + 1) as u32,
                    incarnation: record.generation.load(Ordering::Acquire),
                };
                let description = slot.description.as_ref().and_then(Weak::upgrade);
                let closing = match std::mem::replace(&mut slot.cleanup, OpenCleanup::Unreleased) {
                    OpenCleanup::Closing(lease) => Some(lease),
                    OpenCleanup::Unreleased => None,
                    OpenCleanup::Settling => unreachable!("aperture gate excludes settlement"),
                };
                *slot = OpenSlot::new();
                record.state.store(DELEGATED_STATE_DEAD, Ordering::Release);
                unsafe { pending_at(region) }.clear(key.handle);
                Some((key, description, closing))
            })
            .collect()
    };
    let mut retired = Vec::new();
    for (key, description, closing) in custody {
        if let Some(description) = description {
            description.retire_open_reference(key);
        }
        retired.extend(closing);
    }
    retired
}

/// What a write-back needs from an owner, captured under OWNERS so the
/// write-back itself runs without it.
struct WriteBackTarget {
    writeback: Option<crate::dispatch::fd_table::HostFdRef>,
    rootfs: Weak<carrick_vfs::RootFsVfs>,
    sparse: crate::dispatch::fs::HostSparseExtentsRegistry,
    members: Vec<Arc<FileDescription>>,
}

impl WriteBackTarget {
    fn of(binding: &GuestBinding) -> Self {
        Self {
            writeback: binding.writeback.clone(),
            rootfs: binding.rootfs.clone(),
            sparse: binding.sparse.clone(),
            members: binding.live_members(),
        }
    }
}

/// Bring an in-zone inode's host backing up to date without recalling it, so
/// a host operation that reads the backing through `description` (fstat's
/// size and times) sees every in-zone write. A no-op when the description is
/// not a member.
pub(crate) fn sync_to_host(description: &FileDescription) -> Result<(), carrick_abi::LinuxErrno> {
    let handle = description.delegation_handle();
    if handle == 0 || handle == JOIN_PENDING {
        return Ok(());
    }
    let Some(identity) = description.el1_identity() else {
        carrick_fatal!(
            "el1_delegation",
            "delegated description (handle={handle}) has no inode registration"
        );
    };
    let Some((result, size)) = sync_owner(identity) else {
        return Ok(());
    };
    if let Some(d) = description.open_description()
        && let OpenDescription::HostFile { metadata, .. } = &mut *d.write()
    {
        metadata.size = size as usize;
    }
    result
}

/// Production-entry recall witness support for VFS implementations that live
/// above the kernel crate. Only test builds can call this entry.
#[cfg(feature = "test-support")]
#[allow(clippy::unwrap_used)] // Assertions in this test-only production-entry witness.
pub mod host_fd_recall_test_support {
    use super::*;
    use crate::compat::{CompatReporter, SyscallArgs};
    use crate::dispatch::fd_table::{HostFdRef, OpenDescriptionBase};
    use crate::dispatch::{DispatchOutcome, SyscallRequest, ThreadCtx};
    use carrick_guest_mem::GuestMemory;
    use carrick_vfs::rootfs::{RootFsEntryKind, RootFsMetadata};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::sync::Arc;

    /// Caller owns the live test EL1 region and supplies the real mounted VFS.
    pub fn mounted_truncate_after_delegated_write(
        host_path: &Path,
        mounted_vfs: Box<dyn carrick_vfs::Vfs>,
        guest_path: &str,
    ) -> Vec<u8> {
        let path = std::ffi::CString::new(host_path.as_os_str().as_bytes()).unwrap();
        // SAFETY: the path is NUL-terminated and the file lives through recall.
        let raw = unsafe { libc::open(path.as_ptr(), libc::O_RDWR) };
        assert!(raw >= 0);
        let size = std::fs::metadata(host_path).unwrap().len() as usize;
        let description = OpenDescription::HostFile {
            base: OpenDescriptionBase::new(LINUX_O_RDWR),
            host_fd: HostFdRef::new(raw),
            metadata: RootFsMetadata {
                path: host_path.to_path_buf(),
                kind: RootFsEntryKind::File,
                mode: 0o644,
                size,
            },
            writable: true,
        };
        let file = crate::dispatch::fd_table::kernel_file_description(
            Arc::new(parking_lot::RwLock::new(description)),
            LINUX_O_RDWR,
        );
        file.common().retain_fd_ref();
        let open = OpenFile::new(file, 0);
        let fs = FsState::new_with_host_resolver(None, None);
        enter_zone_at_open(
            &open,
            FileTableId::from_raw_u64(1).unwrap(),
            3,
            &fs,
            Some(&RlimitSet::carrick_defaults()),
            None,
        )
        .unwrap();

        let mut dispatcher = crate::dispatch::SyscallDispatcher::new();
        dispatcher.register_mount("/mount", mounted_vfs);
        let ctx = dispatcher.capture_one_task_context().unwrap();
        let mut mem = crate::dispatch::outcome::LinearMemory::new(0x1000, vec![0; 4096]);
        mem.write_bytes_raw(0x1000, b"DIRTY!").unwrap();
        let mut path_bytes = guest_path.as_bytes().to_vec();
        path_bytes.push(0);
        mem.write_bytes_raw(0x1100, &path_bytes).unwrap();
        assert_eq!(
            serve_on_host(&ctx, &open.description, 64, [0x1000, 6, 0], &mut mem),
            Some(DispatchOutcome::Returned { value: 6 })
        );
        assert_eq!(std::fs::read(host_path).unwrap(), b"abcdef");

        let tid = crate::thread::ThreadId::from_guest_supplied_tid(1);
        let reg = crate::thread::ThreadRegistry::new(tid);
        let futex = crate::thread::FutexTable::new();
        let outcome = dispatcher
            .dispatch_threaded(
                &ctx,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::TRUNCATE.raw(),
                    SyscallArgs::from([0x1100, 2, 0, 0, 0, 0]),
                ),
                &mut mem,
                &CompatReporter::default(),
                ThreadCtx::new(tid, &reg, &futex),
            )
            .unwrap();
        assert_eq!(outcome, DispatchOutcome::Returned { value: 0 });
        recall(&open.description).unwrap();
        let bytes = std::fs::read(host_path).unwrap();
        open.description.release_fd_ref();
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatch::fd_table::{FileContents, HostFdRef, OpenDescriptionBase};
    use carrick_vfs::rootfs::RootFsMetadata;
    use std::io::{Read, Seek, SeekFrom, Write};
    use tempfile::NamedTempFile;

    /// A scoped hook that runs inside `enter_zone_at_open` between the cache fill
    /// and the publish step. Installed only by the rollback test.
    static PAUSE_HOOK: parking_lot::Mutex<Option<Box<dyn Fn() + Send>>> =
        parking_lot::Mutex::new(None);

    pub(super) fn pause_between_fill_and_publish() {
        let hook = PAUSE_HOOK.lock().take();
        if let Some(hook) = hook {
            hook();
        }
    }

    static WRITEBACK_HOOK: parking_lot::Mutex<Option<Box<dyn FnOnce() + Send>>> =
        parking_lot::Mutex::new(None);

    pub(super) fn observe_writeback_admission() {
        let hook = WRITEBACK_HOOK.lock().take();
        if let Some(hook) = hook {
            hook();
        }
    }

    mod serial_host {
        use super::*;
        use carrick_guest_mem::GuestMemory;

        static TEST_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

        /// A private EL1 region for one test; tests that touch the
        /// process-global delegation state run serially.
        struct Region {
            _lock: parking_lot::MutexGuard<'static, ()>,
            _buffer: carrick_test_support::ZeroedBox<carrick_test_support::TestEl1Region>,
        }

        impl Region {
            fn new() -> Self {
                let lock = TEST_LOCK.lock();
                let buffer = carrick_test_support::TestEl1Region::zeroed();
                record_el1_region_host_ptr(buffer.as_ptr() as usize);
                Self {
                    _lock: lock,
                    _buffer: buffer,
                }
            }
        }

        impl Drop for Region {
            fn drop(&mut self) {
                recall_all_delegated();
                clear_el1_region_host_ptr();
            }
        }

        fn table() -> FileTableId {
            FileTableId::from_raw_u64(1).unwrap()
        }

        fn metadata(path: &std::path::Path, size: usize) -> RootFsMetadata {
            RootFsMetadata {
                path: path.to_path_buf(),
                kind: carrick_vfs::rootfs::RootFsEntryKind::File,
                mode: 0o644,
                size,
            }
        }

        /// A new host-file description of `tmp`'s inode, counted against it.
        fn open_host(tmp: &NamedTempFile) -> OpenFile {
            let raw = unsafe {
                libc::open(
                    std::ffi::CString::new(tmp.path().as_os_str().as_encoded_bytes())
                        .unwrap()
                        .as_ptr(),
                    libc::O_RDWR,
                )
            };
            assert!(raw >= 0);
            let size = tmp.as_file().metadata().unwrap().len() as usize;
            let desc = OpenDescription::HostFile {
                base: OpenDescriptionBase::new(LINUX_O_RDWR),
                host_fd: HostFdRef::new(raw),
                metadata: metadata(tmp.path(), size),
                writable: true,
            };
            let file = crate::dispatch::fd_table::kernel_file_description(
                Arc::new(parking_lot::RwLock::new(desc)),
                LINUX_O_RDWR,
            );
            file.common().retain_fd_ref();
            OpenFile::new(file, 0)
        }

        fn temp_with(bytes: &[u8]) -> NamedTempFile {
            let mut tmp = NamedTempFile::new().unwrap();
            tmp.write_all(bytes).unwrap();
            tmp.flush().unwrap();
            tmp
        }

        fn delegate_default(open: &OpenFile, fd: i32) -> Result<u32, NotEligible> {
            let fs = FsState::new_with_host_resolver(None, None);
            enter_zone_at_open(
                open,
                table(),
                fd,
                &fs,
                Some(&RlimitSet::carrick_defaults()),
                None,
            )
        }

        struct RealHostReference {
            open: OpenFile,
            closed: std::cell::Cell<bool>,
        }
        impl std::ops::Deref for RealHostReference {
            type Target = OpenFile;
            fn deref(&self) -> &OpenFile {
                &self.open
            }
        }
        impl RealHostReference {
            fn close_host(&self) {
                assert!(!self.closed.replace(true));
                self.open.description.release_fd_ref();
            }
        }
        impl Drop for RealHostReference {
            fn drop(&mut self) {
                if !self.closed.get() {
                    self.open.description.release_fd_ref();
                }
            }
        }
        fn seam_open(
            scratch: &std::path::Path,
            path: &str,
            fd: i32,
        ) -> (FsState, RealHostReference) {
            seam_open_in_table(scratch, path, fd, table())
        }
        fn seam_open_in_table(
            scratch: &std::path::Path,
            path: &str,
            fd: i32,
            file_table: FileTableId,
        ) -> (FsState, RealHostReference) {
            let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch).unwrap();
            let mut root = carrick_vfs::RootFsVfs::new();
            drop(root.set_overlay(Box::new(backend)));
            root.create_file(path).unwrap();
            let carrick_vfs::vfs::rootfs::OpenDispatchResult::HostFile {
                host_fd,
                metadata,
                writable,
                ..
            } = root
                .open_for_dispatch(path, false, false, false, true)
                .unwrap()
            else {
                panic!("the fixture must use the real host VFS backend");
            };
            let mut fs = FsState::new_with_host_resolver(None, None);
            fs.rootfs_vfs = Arc::new(root);
            let desc = OpenDescription::HostFile {
                base: OpenDescriptionBase::new(LINUX_O_RDWR),
                host_fd: HostFdRef::new(host_fd),
                metadata,
                writable,
            };
            let description = crate::dispatch::fd_table::kernel_file_description(
                Arc::new(parking_lot::RwLock::new(desc)),
                LINUX_O_RDWR,
            );
            description.retain_fd_ref();
            let open = OpenFile::new(description, 0);
            enter_zone_at_open(
                &open,
                file_table,
                fd,
                &fs,
                Some(&RlimitSet::carrick_defaults()),
                None,
            )
            .unwrap();
            (
                fs,
                RealHostReference {
                    open,
                    closed: std::cell::Cell::new(false),
                },
            )
        }
        fn seam_table(region: &Region) -> &[DelegatedOpenFile] {
            // SAFETY: Region retains aligned production ABI storage through each test.
            unsafe {
                std::slice::from_raw_parts(
                    (region._buffer.as_ptr() as usize + EL1_OPEN_FILE_TABLE_OFFSET as usize)
                        as *const DelegatedOpenFile,
                    MAX_ZONE_OPEN_FILES,
                )
            }
        }
        fn assert_seam_live(identity: InodeIdentity) {
            assert!(
                OWNERS
                    .lock()
                    .as_ref()
                    .and_then(|map| map.get(&identity))
                    .is_some_and(|owner| matches!(owner.state, OwnerState::Guest(_))),
                "last host reference admitted recall while a real ring duplicate is live"
            );
        }
        #[test]
        fn file_seam_ring_duplicate_survives_last_host_reference() {
            let region = Region::new();
            let scratch = tempfile::tempdir().unwrap();
            let (_fs, open) = seam_open(scratch.path(), "/data", 3);
            seam_fork(&region, |_child| {
                open.close_host();
                assert_seam_live(open.description.el1_identity().unwrap());
            });
            owned_recall::test_drain_external();
            assert!(owned_recall::wait_for_cleanup_bounded(
                open.description.el1_identity().unwrap()
            ));
        }

        #[test]
        fn file_seam_settlement_custody_survives_concurrent_recall_and_admission() {
            let region = Region::new();
            let scratch = tempfile::tempdir().unwrap();
            let (_fs, open) = seam_open(scratch.path(), "/data", 3);
            let address = get_el1_region_host_ptr();
            let handle = open.description.delegation_handle();
            let admitted = Arc::new(Mutex::new(None));
            seam_fork(&region, |child| {
                open.close_host();
                let description = open.description.clone();
                let path = scratch.path().to_path_buf();
                let observed = admitted.clone();
                *owned_recall::SETTLE_HOOK.lock() = Some(Box::new(move || {
                    recall(&description).unwrap();
                    assert!(ALLOCATED_OPEN_FILES.lock()[handle as usize - 1].allocated);
                    let (fs, next) = seam_open(&path, "/next", 4);
                    assert_ne!(next.description.delegation_handle(), handle);
                    *observed.lock() = Some((fs, next));
                }));
                assert_eq!(seam_call(&region, child, 57, 3).1, 0);
                owned_recall::test_drain_external();
                assert!(owned_recall::wait_for_open_retirement(handle));
            });
            let (_next_fs, next) = admitted.lock().take().unwrap();
            assert!(next.description.open_reference().is_some());
            assert!(
                open_file_object(address, next.description.delegation_handle())
                    .inode_handle
                    .load(Ordering::Acquire)
                    != 0
            );
            next.close_host();
        }

        #[test]
        fn file_seam_recall_cannot_recycle_terminal_cleanup_custody() {
            let region = Region::new();
            let scratch = tempfile::tempdir().unwrap();
            let (_fs, open) = seam_open(scratch.path(), "/data", 3);
            let address = get_el1_region_host_ptr();
            let handle = open.description.delegation_handle();
            seam_fork(&region, |child| {
                let child_table = child.linux.file_table.load(Ordering::Acquire);
                let description = open.description.clone();
                *owned_recall::ARM_HOOK.lock() = Some(Box::new(move || {
                    let records = unsafe {
                        std::slice::from_raw_parts(
                            (address + EL1_OPEN_FILE_TABLE_OFFSET as usize)
                                as *const DelegatedOpenFile,
                            MAX_ZONE_OPEN_FILES,
                        )
                    };
                    carrick_el1_linux::file_table::close_host_binding(
                        fd_map_slots(address),
                        records,
                        child_table,
                        3,
                    )
                    .unwrap();
                    recall(&description).unwrap();
                    assert!(ALLOCATED_OPEN_FILES.lock()[handle as usize - 1].allocated);
                    assert!(records[handle as usize - 1].host_object().is_some());
                    assert!(description.open_reference().is_some());
                }));
                open.close_host();
                assert!(owned_recall::wait_for_open_retirement(handle));
            });
            assert!(open.description.open_reference().is_none());
        }

        #[test]
        fn file_seam_aperture_clear_waits_for_host_group_handoff() {
            let _region = Region::new();
            let scratch = tempfile::tempdir().unwrap();
            let (_fs, open) = seam_open(scratch.path(), "/data", 3);
            let description = open.description.clone();
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            *owned_recall::HANDOFF_HOOK.lock() = Some(Box::new(move || {
                entered_tx.send(()).unwrap();
                release_rx
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap();
            }));
            open.closed.set(true);
            let handoff = std::thread::spawn(move || description.release_fd_ref());
            entered_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            let (cleared_tx, cleared_rx) = std::sync::mpsc::channel();
            let clear = std::thread::spawn(move || {
                clear_el1_region_host_ptr();
                cleared_tx.send(()).unwrap();
            });
            let retired_during_handoff = cleared_rx
                .recv_timeout(std::time::Duration::from_millis(100))
                .is_ok();
            release_tx.send(()).unwrap();
            handoff.join().unwrap();
            clear.join().unwrap();
            assert!(
                !retired_during_handoff,
                "aperture retired during host-group handoff"
            );
            assert!(open.description.open_reference().is_none());
            assert_eq!(get_el1_region_host_ptr(), 0);
        }

        #[test]
        fn file_seam_first_use_terminal_edge_before_driver_admission_is_not_lost() {
            let region = Region::new();
            let scratch = tempfile::tempdir().unwrap();
            let (_fs, open) = seam_open(scratch.path(), "/data", 3);
            let handle = open.description.delegation_handle();
            let address = get_el1_region_host_ptr();
            seam_fork(&region, |child| {
                let child_table = child.linux.file_table.load(Ordering::Acquire);
                *owned_recall::ARM_HOOK.lock() = Some(Box::new(move || {
                    let records = unsafe {
                        std::slice::from_raw_parts(
                            (address + EL1_OPEN_FILE_TABLE_OFFSET as usize)
                                as *const DelegatedOpenFile,
                            MAX_ZONE_OPEN_FILES,
                        )
                    };
                    assert!(
                        carrick_el1_linux::file_table::close_host_binding(
                            fd_map_slots(address),
                            records,
                            child_table,
                            3
                        )
                        .unwrap()
                        .release
                        .is_some()
                    );
                    owned_recall::notify(zone_tables().unwrap(), carrick_sched_core::Waker::Host);
                }));
                open.close_host();
                let completed = owned_recall::wait_for_open_retirement(handle);
                owned_recall::test_drain_external();
                assert!(owned_recall::wait_for_cleanup_bounded(
                    open.description.el1_identity().unwrap()
                ));
                assert!(
                    completed,
                    "terminal edge queued before driver admission was lost"
                );
            });
        }

        #[test]
        fn file_seam_final_ring_release_has_one_terminal_handoff_at_each_population() {
            use carrick_el1_linux::file_table::{close_host_binding_observed, dup2_host_binding};
            for population in [1, 16, 512] {
                let region = Region::new();
                let scratch = tempfile::tempdir().unwrap();
                let (_fs, open) = seam_open(scratch.path(), "/data", 3);
                let address = get_el1_region_host_ptr();
                let records = seam_table(&region);
                let handle = open.description.delegation_handle();
                let generation = records[handle as usize - 1]
                    .generation
                    .load(Ordering::Acquire);
                let identity = open.description.el1_identity().unwrap();
                seam_fork(&region, |child| {
                    let child_table = child.linux.file_table.load(Ordering::Acquire);
                    open.close_host();
                    assert_seam_live(identity);
                    for n in 1..population {
                        dup2_host_binding(
                            fd_map_slots(address),
                            records,
                            child_table,
                            3,
                            4 + n,
                            false,
                        )
                        .unwrap();
                    }
                    assert_eq!(
                        records[handle as usize - 1]
                            .lifetime
                            .ring_references(generation),
                        Some(population as u32)
                    );
                    for n in 0..population {
                        let fd = if n == 0 { 3 } else { 4 + n };
                        let mut work = None;
                        let release = close_host_binding_observed(
                            fd_map_slots(address),
                            records,
                            child_table,
                            fd,
                            |steps| work = Some(steps),
                        )
                        .unwrap()
                        .release;
                        assert_eq!(release.is_some(), n == population - 1);
                        assert_eq!(work.unwrap().cas_attempts, 1);
                    }
                    owned_recall::test_drain_external();
                    assert!(owned_recall::wait_for_cleanup_bounded(identity));
                    assert!(!ALLOCATED_OPEN_FILES.lock()[handle as usize - 1].allocated);
                    assert!(
                        close_host_binding_observed(
                            fd_map_slots(address),
                            records,
                            child_table,
                            3,
                            |_| {}
                        )
                        .is_none()
                    );
                    let (_next_fs, next) = seam_open(scratch.path(), "/next", 4);
                    assert_eq!(next.description.delegation_handle(), handle);
                    assert_eq!(
                        records[handle as usize - 1].lifetime.release(generation),
                        OpenRelease::Stale
                    );
                    next.close_host();
                });
            }
        }

        #[test]
        fn file_seam_failed_dup_rollback_publishes_terminal_host_work() {
            use carrick_el1_linux::file_table::{
                RETAINED_HOOK, dup_host_binding, dup2_host_binding,
            };
            // Primitive rollback safety: borrowed host views are not ARM dup's
            // production source; real native child descriptors are covered below.
            for dup2 in [false, true] {
                let region = Region::new();
                let scratch = tempfile::tempdir().unwrap();
                let (_fs, open) = seam_open(scratch.path(), "/data", 3);
                let address = get_el1_region_host_ptr();
                let task = unsafe {
                    &*((address + carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize)
                        as *const carrick_el1_abi::CurrentTask)
                };
                task.set(
                    carrick_el1_abi::El1TaskId::from_linux_tid(41),
                    carrick_el1_abi::SnapshotGeneration::from_raw(11),
                    table().raw(),
                );
                let description = open.description.clone();
                open.closed.set(true);
                *RETAINED_HOOK.lock() = Some(Box::new(move || {
                    description.release_fd_ref();
                    // Concurrent slot admission wins after retain, before claim.
                    for slot in fd_map_slots(address) {
                        slot.try_claim();
                    }
                }));
                let result = if dup2 {
                    dup2_host_binding(
                        fd_map_slots(address),
                        seam_table(&region),
                        table().raw(),
                        3,
                        5,
                        false,
                    )
                } else {
                    dup_host_binding(
                        fd_map_slots(address),
                        seam_table(&region),
                        table().raw(),
                        3,
                        5,
                        1024,
                        false,
                    )
                };
                assert!(result.is_none());
                let owed = task.linux.has_pending_host_work();
                for slot in fd_map_slots(address) {
                    slot.clear();
                }
                owned_recall::test_drain_external();
                assert!(owned_recall::wait_for_cleanup_bounded(
                    open.description.el1_identity().unwrap()
                ));
                assert!(owed, "terminal dup rollback did not mark pending host work");
            }
        }

        #[test]
        fn file_seam_native_fork_survives_host_close_during_snapshot() {
            let region = Region::new();
            let scratch = tempfile::tempdir().unwrap();
            let (_fs, open) = seam_open(scratch.path(), "/data", 3);
            let description = open.description.clone();
            open.closed.set(true);
            *carrick_el1_linux::file_table::SNAPSHOT_HOOK.lock() = Some(Box::new(move || {
                description.release_fd_ref();
            }));
            let address = get_el1_region_host_ptr();
            carrick_el1_linux::aarch64_process_tests::with_native_file_fork(
                fd_map_slots(address),
                seam_table(&region),
                table().raw(),
                |child| {
                    let child_table = child.linux.file_table.load(Ordering::Acquire);
                    assert!(fd_map_lookup(fd_map_slots(address), child_table, 3).is_none());
                },
            );
            assert!(owned_recall::wait_for_cleanup_bounded(
                open.description.el1_identity().unwrap()
            ));
        }

        fn seam_fork(region: &Region, witness: impl FnOnce(&carrick_el1_abi::CurrentTask)) {
            carrick_el1_linux::aarch64_process_tests::with_native_file_fork(
                fd_map_slots(get_el1_region_host_ptr()),
                seam_table(region),
                table().raw(),
                witness,
            );
        }

        // Actual ARM descriptor routing, with the same tables used by admission.
        fn seam_call(
            region: &Region,
            task: &carrick_el1_abi::CurrentTask,
            nr: u64,
            fd: i32,
        ) -> (carrick_el1_abi::Action, i64) {
            let address = get_el1_region_host_ptr();
            let objects = unsafe {
                std::slice::from_raw_parts(
                    (address + EL1_OBJECT_TABLE_OFFSET as usize) as *const DelegatedFile,
                    MAX_DELEGATED_FILES,
                )
            };
            let mut frame = carrick_el1_abi::TrapFrame::default();
            frame.x[8] = nr;
            frame.x[0] = fd as u64;
            let action = carrick_el1_linux::dispatch::dispatch_syscall_with_regions::<
                _,
                carrick_el1::substrate::sched::FakeCpu,
                carrick_el1::substrate::sched::HardwareUserWord,
            >(
                &mut frame,
                &carrick_el1_abi::Counters::default(),
                std::slice::from_ref(task),
                fd_map_slots(address),
                objects,
                seam_table(region),
                &[],
                &carrick_el1_abi::InotifyNameCache::new(),
                None,
                |handle| delegated_cache(address, handle),
            );
            (action, frame.x[0] as i64)
        }

        #[test]
        fn file_seam_native_child_close_cannot_leave_a_shadow_slot() {
            let region = Region::new();
            let scratch = tempfile::tempdir().unwrap();
            let (_fs, open) = seam_open(scratch.path(), "/data", 3);
            let address = get_el1_region_host_ptr();
            carrick_el1_linux::aarch64_process_tests::with_native_file_fork(
                fd_map_slots(address),
                seam_table(&region),
                table().raw(),
                |child| {
                    let child_table = child.linux.file_table.load(Ordering::Acquire);
                    assert!(fd_map_lookup(fd_map_slots(address), child_table, 3).is_some());
                    let (dup_route, dup_fd) = seam_call(&region, child, 23, 3);
                    assert_ne!(dup_route, carrick_el1_abi::Action::Forward);
                    assert_eq!(dup_fd, 0);
                    assert_eq!(
                        fd_map_lookup(fd_map_slots(address), child_table, 0)
                            .unwrap()
                            .0,
                        open.description.delegation_handle()
                    );
                    let (route, result) = seam_call(&region, child, 57, 3);
                    assert_ne!(
                        route,
                        carrick_el1_abi::Action::Forward,
                        "native child's close was forwarded with no host table"
                    );
                    assert_eq!(result, 0);
                    assert!(
                        fd_map_lookup(fd_map_slots(address), child_table, 3).is_none(),
                        "closed child descriptor shadows fd reuse"
                    );
                    let (_next_fs, next) = seam_open_in_table(
                        scratch.path(),
                        "/next",
                        3,
                        FileTableId::from_raw_u64(child_table).unwrap(),
                    );
                    assert_eq!(
                        fd_map_lookup(fd_map_slots(address), child_table, 3)
                            .unwrap()
                            .0,
                        next.description.delegation_handle()
                    );
                    next.close_host();
                    open.close_host();
                    assert_seam_live(open.description.el1_identity().unwrap());
                    let (route, result) = seam_call(&region, child, 57, 0);
                    assert_ne!(route, carrick_el1_abi::Action::Forward);
                    assert_eq!(result, 0);
                    owned_recall::test_drain_external();
                    assert!(
                        owned_recall::wait_for_cleanup_bounded(
                            open.description.el1_identity().unwrap()
                        ),
                        "child close deferred terminal cleanup until exit"
                    );
                },
            );
            assert!(owned_recall::wait_for_cleanup_bounded(
                open.description.el1_identity().unwrap()
            ));
        }

        #[test]
        fn file_seam_native_child_exit_preserves_parent_and_terminal_custody() {
            for parent_closes_first in [false, true] {
                let region = Region::new();
                let scratch = tempfile::tempdir().unwrap();
                let (_fs, open) = seam_open(scratch.path(), "/data", 3);
                let identity = open.description.el1_identity().unwrap();
                let address = get_el1_region_host_ptr();
                carrick_el1_linux::aarch64_process_tests::with_native_file_fork(
                    fd_map_slots(address),
                    seam_table(&region),
                    table().raw(),
                    |_child| {
                        if parent_closes_first {
                            open.close_host();
                        }
                        assert_seam_live(identity);
                        if parent_closes_first {
                            let handle = open.description.open_reference().unwrap().handle;
                            recall(&open.description).unwrap();
                            assert!(ALLOCATED_OPEN_FILES.lock()[handle as usize - 1].allocated);
                            assert!(
                                seam_table(&region)[handle as usize - 1]
                                    .host_object()
                                    .is_some()
                            );
                        }
                    },
                );
                if !parent_closes_first {
                    assert_seam_live(identity);
                    open.close_host();
                }
                owned_recall::test_drain_external();
                assert!(owned_recall::wait_for_cleanup_bounded(identity));
                assert!(open.description.open_reference().is_none());
            }
        }

        /// Simulate EL1 serving a write: bytes into the cache, size, offset and
        /// the dirty mask, exactly as carrick-el1 records them.
        fn guest_write(handle: u32, at: u64, bytes: &[u8]) {
            let region = get_el1_region_host_ptr();
            let file = delegated_file_object(region, handle);
            let cache = delegated_cache(region, handle);
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), cache.add(at as usize), bytes.len());
            }
            let end = at + bytes.len() as u64;
            if end > file.size.load(Ordering::Relaxed) {
                file.size.store(end, Ordering::Relaxed);
            }
            // Every member of the inode is at `end` (tests write through
            // their only member).
            let allocated: Vec<_> = ALLOCATED_OPEN_FILES
                .lock()
                .iter()
                .map(|slot| slot.allocated)
                .collect();
            for (index, in_use) in allocated.iter().enumerate() {
                let record = open_file_object(region, (index + 1) as u32);
                if *in_use && record.inode_handle.load(Ordering::Relaxed) == handle {
                    record.offset.store(end, Ordering::Relaxed);
                }
            }
            let first = at / DELEGATED_PAGE_SIZE;
            let last = (end - 1) / DELEGATED_PAGE_SIZE;
            for page in first..=last {
                file.dirty_mask.fetch_or(1 << page, Ordering::Relaxed);
            }
        }

        /// The inode record a member description's open file is bound to.
        fn inode_of(open: &OpenFile) -> u32 {
            let handle = open.description.delegation_handle();
            assert!(handle != 0 && handle != JOIN_PENDING, "not a member");
            open_file_object(get_el1_region_host_ptr(), handle)
                .inode_handle
                .load(Ordering::Relaxed)
        }

        fn host_bytes(tmp: &NamedTempFile) -> Vec<u8> {
            let mut out = Vec::new();
            let mut f = std::fs::File::open(tmp.path()).unwrap();
            f.seek(SeekFrom::Start(0)).unwrap();
            f.read_to_end(&mut out).unwrap();
            out
        }

        #[test]
        fn canceled_recall_request_keeps_cleanup_and_later_open_sees_bytes() {
            let _region = Region::new();
            let tmp = temp_with(b"before");
            let open = open_host(&tmp);
            delegate_default(&open, 3).unwrap();
            let inode = inode_of(&open);
            guest_write(inode, 0, b"after!");
            let file = delegated_file_object(get_el1_region_host_ptr(), inode);
            let held = lock_delegated_file(file, inode);
            let cursor = open.description.try_reserve_cursor().unwrap();
            let before = RECALLS.load(Ordering::Acquire);
            let request = begin_owned_recall(cursor).unwrap();
            assert!(!request.is_complete());
            assert!(request.wait_queue().is_some());
            drop(request); // cancellation drops requester cursor/result interest
            open.description.release_fd_ref(); // close the original numeric fd
            drop(held);
            recall_all_delegated();
            let later = open_host(&tmp);
            let guard = crate::kernel::FileDescription::read_for_io(&later.description).unwrap();
            let OpenDescription::HostFile { host_fd, .. } = &*guard else {
                panic!("host file");
            };
            let mut bytes = [0u8; 6];
            assert_eq!(
                unsafe { libc::read(host_fd.raw(), bytes.as_mut_ptr().cast(), bytes.len()) },
                6
            );
            assert_eq!(&bytes, b"after!");
            assert_eq!(RECALLS.load(Ordering::Acquire) - before, 1);
        }

        #[test]
        fn readiness_during_storage_never_requeues_a_terminal_recall() {
            let _region = Region::new();
            let tmp = temp_with(b"data");
            let open = open_host(&tmp);
            delegate_default(&open, 3).unwrap();
            let inode = inode_of(&open);
            let held = lock_delegated_file(
                delegated_file_object(get_el1_region_host_ptr(), inode),
                inode,
            );
            let cursor = open.description.try_reserve_cursor().unwrap();
            let request = begin_owned_recall(cursor).unwrap();
            let before = owned_recall::TERMINAL_ENQUEUES.load(Ordering::Acquire);
            *WRITEBACK_HOOK.lock() = Some(owned_recall::requeue_while_running(&request));
            let finished = owned_recall::observe_run_finished(&request);
            drop(held);
            finished
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            assert!(request.is_complete());
            assert_eq!(
                owned_recall::TERMINAL_ENQUEUES.load(Ordering::Acquire),
                before,
                "terminal recall consumed ready capacity after its inode was retired"
            );
        }

        #[test]
        fn inode_waits_do_not_occupy_the_bounded_recall_storage_workers() {
            let _region = Region::new();
            let mut temporaries = Vec::new();
            let mut opens = Vec::new();
            let mut held = Vec::new();
            let mut requests = Vec::new();
            // More unresolved inode waits than the two storage workers.
            for fd in 3..6 {
                temporaries.push(temp_with(b"held"));
                let open = open_host(temporaries.last().unwrap());
                delegate_default(&open, fd).unwrap();
                let inode = inode_of(&open);
                held.push(lock_delegated_file(
                    delegated_file_object(get_el1_region_host_ptr(), inode),
                    inode,
                ));
                let cursor = open.description.try_reserve_cursor().unwrap();
                requests.push(begin_owned_recall(cursor).unwrap());
                opens.push(open);
            }
            let ready_tmp = temp_with(b"ready");
            let ready_open = open_host(&ready_tmp);
            delegate_default(&ready_open, 6).unwrap();
            let description = Arc::clone(&ready_open.description);
            let (tx, rx) = std::sync::mpsc::channel();
            let ready = std::thread::spawn(move || {
                let _ = tx.send(recall(&description));
            });
            let progressed = rx.recv_timeout(std::time::Duration::from_secs(1)).is_ok();
            drop(held);
            ready.join().unwrap();
            recall_all_delegated();
            assert!(
                progressed,
                "inode waits occupied all recall storage workers"
            );
            assert!(requests.iter().all(OwnedRecallRequest::is_complete));
            drop(opens);
        }

        #[test]
        fn terminal_recall_request_cannot_requeue_after_slot_retirement() {
            let _region = Region::new();
            let tmp = temp_with(b"data");
            let open = open_host(&tmp);
            delegate_default(&open, 3).unwrap();
            let cursor = open.description.try_reserve_cursor().unwrap();
            let request = begin_owned_recall(cursor).unwrap();
            recall_all_delegated();
            assert!(owned_recall::completed_schedule_is_ignored(&request));
            assert!(request.is_complete());
        }

        #[test]
        fn aperture_clear_waits_for_the_entire_indexed_recall_drain() {
            let _region = Region::new();
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            *owned_recall::DRAIN_HOOK.lock() = Some(Box::new(move || {
                entered_tx.send(()).unwrap();
                release_rx
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap();
            }));
            let drain = std::thread::spawn(owned_recall::test_drain_external);
            entered_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            let (cleared_tx, cleared_rx) = std::sync::mpsc::channel();
            let clear = std::thread::spawn(move || {
                clear_el1_region_host_ptr();
                cleared_tx.send(()).unwrap();
            });
            let cleared_while_borrowed = cleared_rx
                .recv_timeout(std::time::Duration::from_millis(100))
                .is_ok();
            release_tx.send(()).unwrap();
            drain.join().unwrap();
            clear.join().unwrap();
            assert!(
                !cleared_while_borrowed,
                "aperture retired during an indexed drain borrow"
            );
            assert_eq!(get_el1_region_host_ptr(), 0);
        }

        #[test]
        fn last_functional_reference_hands_recall_off_without_waiting_for_inode() {
            let _region = Region::new();
            let tmp = temp_with(b"before");
            let open = open_host(&tmp);
            delegate_default(&open, 3).expect("eligible");
            let inode = inode_of(&open);
            guest_write(inode, 0, b"after!");
            let file = delegated_file_object(get_el1_region_host_ptr(), inode);
            let held = lock_delegated_file(file, inode);
            let description = Arc::clone(&open.description);
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                started_tx.send(()).unwrap();
                description.release_fd_ref();
                done_tx.send(()).unwrap();
            });
            started_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            let returned_before_release = done_rx
                .recv_timeout(std::time::Duration::from_secs(1))
                .is_ok();
            drop(held);
            worker.join().unwrap();
            recall_all_delegated();
            assert_eq!(host_bytes(&tmp), b"after!");
            assert!(
                returned_before_release,
                "last fd reference parked its releasing worker on the inode"
            );
        }

        #[test]
        fn recall_releases_inode_and_description_before_storage() {
            let _region = Region::new();
            let tmp = temp_with(b"before");
            let open = open_host(&tmp);
            delegate_default(&open, 3).expect("eligible");
            let inode = inode_of(&open);
            guest_write(inode, 0, b"after!");
            let observations = Arc::new(std::sync::atomic::AtomicU32::new(0));
            let observed = Arc::clone(&observations);
            let description = Arc::clone(&open.description);
            *WRITEBACK_HOOK.lock() = Some(Box::new(move || {
                let file = delegated_file_object(get_el1_region_host_ptr(), inode);
                let unlocked = file.lock.load(Ordering::Acquire) == 0;
                let description_free = description
                    .open_description()
                    .unwrap()
                    .try_write()
                    .is_some();
                observed.store(
                    1 | (u32::from(unlocked) << 1) | (u32::from(description_free) << 2),
                    Ordering::Release,
                );
            }));
            recall(&open.description).expect("recall");
            let observed = observations.load(Ordering::Acquire);
            assert_eq!(host_bytes(&tmp), b"after!");
            assert_eq!(
                observed, 7,
                "storage retained inode or description exclusion"
            );
        }

        #[test]
        fn recall_writes_back_bytes_size_and_offset() {
            let _region = Region::new();
            let tmp = temp_with(b"hello");
            let open = open_host(&tmp);
            let handle = delegate_default(&open, 3).expect("eligible");
            assert!(!no_active_delegations());
            guest_write(handle, 5, b" world");
            recall(&open.description).expect("recall");
            assert_eq!(open.description.delegation_handle(), 0);
            assert!(no_active_delegations());
            assert_eq!(host_bytes(&tmp), b"hello world");
            let guard = crate::kernel::FileDescription::read_for_io(&open.description).unwrap();
            let OpenDescription::HostFile {
                host_fd, metadata, ..
            } = &*guard
            else {
                panic!("host file");
            };
            assert_eq!(metadata.size, 11);
            assert_eq!(unsafe { libc::lseek(host_fd.raw(), 0, libc::SEEK_CUR) }, 11);
        }

        #[test]
        fn sync_writes_back_in_zone_bytes_without_recalling() {
            let _region = Region::new();
            let tmp = temp_with(b"hello");
            let open = open_host(&tmp);
            let handle = delegate_default(&open, 3).expect("eligible");
            guest_write(handle, 5, b" world");
            sync_to_host(&open.description).expect("sync");
            // The backing has every in-zone write; the zone still owns the file.
            assert_eq!(host_bytes(&tmp), b"hello world");
            assert_eq!(inode_of(&open), handle);
            let file = delegated_file_object(get_el1_region_host_ptr(), handle);
            assert_eq!(file.dirty_mask.load(Ordering::Relaxed), 0);
            assert_eq!(file.state.load(Ordering::Relaxed), DELEGATED_STATE_GUEST);
            let size = open
                .description
                .inspect_kind(|open| match open {
                    OpenDescription::HostFile { metadata, .. } => metadata.size,
                    _ => panic!("host file"),
                })
                .unwrap();
            assert_eq!(size, 11);
            // Later in-zone writes still reach the backing at recall.
            guest_write(handle, 11, b"!");
            recall(&open.description).expect("recall");
            assert_eq!(host_bytes(&tmp), b"hello world!");
        }

        #[test]
        fn sync_by_inode_writes_back_only_what_the_zone_owns() {
            let _region = Region::new();
            let tmp = temp_with(b"ab");
            let open = open_host(&tmp);
            let identity = open.description.el1_identity().expect("registered");
            // Not in the zone yet: nothing to write back.
            assert!(!sync_inode(identity));
            let handle = delegate_default(&open, 3).expect("eligible");
            guest_write(handle, 2, b"cd");
            assert!(sync_inode(identity));
            assert_eq!(host_bytes(&tmp), b"abcd");
            assert_eq!(inode_of(&open), handle);
            recall(&open.description).expect("recall");
            assert!(!sync_inode(identity));
        }

        #[test]
        fn accessor_on_a_delegated_description_recalls_it_first() {
            let _region = Region::new();
            let tmp = temp_with(b"abc");
            let open = open_host(&tmp);
            let handle = delegate_default(&open, 3).unwrap();
            guest_write(handle, 3, b"def");
            // Host access through a recalling accessor pulls the object back.
            drop(crate::kernel::FileDescription::read_for_io(&open.description).unwrap());
            assert_eq!(open.description.delegation_handle(), 0);
            assert_eq!(host_bytes(&tmp), b"abcdef");
        }

        #[test]
        fn inspecting_a_delegated_description_leaves_it_in_the_zone() {
            let _region = Region::new();
            let tmp = temp_with(b"abc");
            let open = open_host(&tmp);
            let handle = delegate_default(&open, 3).unwrap();
            guest_write(handle, 3, b"def");
            // Every non-recalling form: guard, non-blocking guard, closure.
            {
                let guard = crate::kernel::FileDescription::inspect(&open.description).unwrap();
                assert!(matches!(&*guard, OpenDescription::HostFile { .. }));
            }
            drop(crate::kernel::FileDescription::try_inspect(&open.description).unwrap());
            assert_eq!(
                open.description
                    .inspect_kind(|d| matches!(d, OpenDescription::HostFile { .. })),
                Some(true)
            );
            // Still in the zone, and nothing was written back.
            assert_ne!(open.description.delegation_handle(), 0);
            assert_eq!(host_bytes(&tmp), b"abc");
            recall(&open.description).expect("recall");
            assert_eq!(host_bytes(&tmp), b"abcdef");
        }

        #[test]
        fn a_second_open_joins_the_zone_with_its_own_offset() {
            let _region = Region::new();
            let tmp = temp_with(b"one");
            let first = open_host(&tmp);
            let handle = delegate_default(&first, 3).unwrap();
            guest_write(handle, 3, b"two");
            // A description constructed while the inode is in the zone is
            // pending; it joins at open with its own open-file record.
            let second = open_host(&tmp);
            assert_eq!(second.description.delegation_handle(), JOIN_PENDING);
            assert_eq!(inode_of(&first), handle);
            assert_eq!(delegate_default(&second, 4), Ok(handle));
            assert_eq!(inode_of(&second), handle);
            let region = get_el1_region_host_ptr();
            let first_record = open_file_object(region, first.description.delegation_handle());
            let second_record = open_file_object(region, second.description.delegation_handle());
            assert_eq!(first_record.offset.load(Ordering::Relaxed), 6);
            assert_eq!(second_record.offset.load(Ordering::Relaxed), 0);
            // The inode leaves the zone once; both members then detach, each
            // with its own offset.
            recall(&first.description).unwrap();
            assert_eq!(host_bytes(&tmp), b"onetwo");
            drop(crate::kernel::FileDescription::read_for_io(
                &second.description,
            ));
            assert_eq!(second.description.delegation_handle(), 0);
            let raw = |open: &OpenFile| match &*crate::kernel::FileDescription::read_for_io(
                &open.description,
            )
            .unwrap()
            {
                OpenDescription::HostFile { host_fd, .. } => host_fd.raw(),
                _ => panic!("host file"),
            };
            assert_eq!(unsafe { libc::lseek(raw(&first), 0, libc::SEEK_CUR) }, 6);
            assert_eq!(unsafe { libc::lseek(raw(&second), 0, libc::SEEK_CUR) }, 0);
        }

        #[test]
        fn a_pending_description_recalls_on_host_access() {
            let _region = Region::new();
            let tmp = temp_with(b"one");
            let first = open_host(&tmp);
            let handle = delegate_default(&first, 3).unwrap();
            guest_write(handle, 3, b"two");
            let second = open_host(&tmp);
            // Host I/O through a description that has not joined takes the
            // inode out of the zone first, so it sees every in-zone byte.
            drop(crate::kernel::FileDescription::read_for_io(
                &second.description,
            ));
            assert_eq!(second.description.delegation_handle(), 0);
            assert_eq!(host_bytes(&tmp), b"onetwo");
            drop(crate::kernel::FileDescription::read_for_io(
                &first.description,
            ));
            assert_eq!(first.description.delegation_handle(), 0);
        }

        #[test]
        fn closing_one_member_keeps_the_inode_in_the_zone() {
            let _region = Region::new();
            let tmp = temp_with(b"one");
            let first = open_host(&tmp);
            let handle = delegate_default(&first, 3).unwrap();
            let second = open_host(&tmp);
            delegate_default(&second, 4).unwrap();
            guest_write(handle, 3, b"two");
            second.description.release_fd_ref();
            owned_recall::wait_for_cleanup(second.description.el1_identity().unwrap());
            assert_eq!(second.description.delegation_handle(), 0);
            assert_eq!(inode_of(&first), handle);
            assert!(!no_active_delegations());
            recall(&first.description).unwrap();
            assert_eq!(host_bytes(&tmp), b"onetwo");
        }

        #[test]
        fn actual_inode_release_advances_its_exact_notification() {
            use carrick_sched_core::object_wait::{DelegatedFileWaitIndex, ObjectWaitKey};
            let _region = Region::new();
            let tmp = temp_with(b"release");
            let open = open_host(&tmp);
            let handle = delegate_default(&open, 3).unwrap();
            let file = delegated_file_object(get_el1_region_host_ptr(), handle);
            let index = DelegatedFileWaitIndex::from_index((handle - 1) as usize).unwrap();
            let generation =
                std::num::NonZeroU64::new(file.generation.load(Ordering::Acquire)).unwrap();
            let key = ObjectWaitKey::delegated_file(index, generation);
            let zone = zone_tables().unwrap();
            let before = zone.object_queue_census(key.index()).unwrap().epoch;
            let guard = lock_delegated_file(file, handle);
            assert!(!file.host_lock_bounded(1), "competing recall must suspend");
            drop(guard);
            let after = zone.object_queue_census(key.index()).unwrap().epoch;
            let unlocked = !file.is_locked();
            recall(&open.description).unwrap();
            assert!(unlocked, "release must unlock the actual inode");
            assert_ne!(
                before, after,
                "actual inode unlock lost its completion edge"
            );
        }

        #[test]
        fn initial_entry_cannot_publish_over_an_owned_host_cursor() {
            let _region = Region::new();
            let tmp = temp_with(b"cursor");
            let open = open_host(&tmp);
            let cursor = open.description.try_reserve_cursor().unwrap();
            let entered = delegate_default(&open, 3);
            // Keep the failing baseline's real delegation cleanup intact so
            // the semantic assertion, not last-reference teardown, is the red.
            if entered.is_ok() {
                recall(&open.description).unwrap();
            }
            assert!(
                entered.is_err(),
                "initial delegation published while host cursor authority was owned"
            );
            assert_eq!(open.description.delegation_handle(), 0);
            assert!(no_active_delegations());
            drop(cursor);
            assert_eq!(delegate_default(&open, 3), Err(NotEligible::EntryUsed));
            assert!(open.description.try_reserve_cursor().is_ok());
        }

        #[test]
        fn initial_entry_owns_cursor_until_publication_finishes() {
            let _region = Region::new();
            let tmp = temp_with(b"cursor");
            let open = open_host(&tmp);
            let description = open.description.clone();
            let excluded = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let observed = excluded.clone();
            *PAUSE_HOOK.lock() = Some(Box::new(move || {
                observed.store(description.try_reserve_cursor().is_err(), Ordering::Release);
            }));
            delegate_default(&open, 3).unwrap();
            recall(&open.description).unwrap();
            assert!(
                excluded.load(Ordering::Acquire),
                "host cursor entered while initial delegation was publishing"
            );
            assert!(open.description.try_reserve_cursor().is_ok());
        }

        #[test]
        fn recall_during_delegation_rolls_the_delegation_back() {
            let _region = Region::new();
            let tmp = temp_with(b"x");
            let open = open_host(&tmp);
            let identity = open.description.el1_identity().unwrap();
            let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            *PAUSE_HOOK.lock() = Some(Box::new(move || {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            }));
            let recaller = std::thread::spawn(move || {
                entered_rx.recv().unwrap();
                // The delegator is between fill and publish: this recall must
                // make it roll back, and must not return before it has.
                let releaser = std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    release_tx.send(()).unwrap();
                });
                let acted = recall_inode(identity);
                releaser.join().unwrap();
                acted
            });
            let result = delegate_default(&open, 3);
            assert!(
                recaller.join().unwrap(),
                "recall saw the in-flight delegation"
            );
            assert_eq!(result, Err(NotEligible::RecallRequested));
            assert_eq!(open.description.delegation_handle(), 0);
            assert!(no_active_delegations());
            // The rollback left the inode in Host. This description used its
            // one entry; a fresh open of the inode may enter.
            assert_eq!(delegate_default(&open, 3), Err(NotEligible::EntryUsed));
            drop(open);
            let reopened = open_host(&tmp);
            delegate_default(&reopened, 3).expect("a fresh open enters");
            recall(&reopened.description).unwrap();
        }

        /// Contract `kernel.el1.zone-entry-at-open` (VM-free layer): a
        /// description enters the zone once, at open. After a demotion it
        /// stays out however many forwarded operations follow; a fresh open
        /// of the inode enters again.
        #[test]
        fn a_demoted_description_never_reenters_the_zone() {
            let _region = Region::new();
            let tmp = temp_with(b"abc");
            let open = open_host(&tmp);
            let handle = delegate_default(&open, 3).expect("enters at open");
            guest_write(handle, 3, b"def");
            // Demotion: a shared mapping takes the inode out of the zone.
            drop(
                open.description
                    .retain_mapping(crate::kernel::objects::MappingAdmission::Descriptor)
                    .expect("fd owns backing"),
            );
            assert_eq!(open.description.delegation_handle(), 0);
            assert_eq!(host_bytes(&tmp), b"abcdef");
            for attempt in 0..1024 {
                let entered = delegate_default(&open, 3);
                if entered.is_ok() {
                    // Leave the zone before failing: a description must not
                    // drop while its inode is in it.
                    recall(&open.description).unwrap();
                    panic!("the demoted description re-entered at attempt {attempt}");
                }
                assert_eq!(entered, Err(NotEligible::EntryUsed));
                assert_eq!(open.description.delegation_handle(), 0);
            }
            assert!(no_active_delegations());
            // Closing the demoted description lets a fresh open enter again.
            drop(open);
            let reopened = open_host(&tmp);
            let handle = delegate_default(&reopened, 3).expect("a fresh open enters");
            assert_eq!(inode_of(&reopened), handle);
            recall(&reopened.description).unwrap();
        }

        #[test]
        fn published_private_source_fault_joins_late_delegation_recall() {
            use carrick_el1_abi::ipc::fd;
            use carrick_hal::fork_stock::HostBackingRead;
            let _region = Region::new();
            let tmp = temp_with(b"before");
            let open = open_host(&tmp);
            let dispatcher = crate::dispatch::SyscallDispatcher::default();
            let context = dispatcher.capture_one_task_context().unwrap();
            let owner = context.kernel().ipc().unwrap();
            let table = crate::el1_ipc::HostTable::create(Arc::clone(&owner), 64, 4).unwrap();
            let slot = crate::kernel::objects::FileSlot::new(Arc::clone(&open.description), 0);
            table.replace_slot(fd::Fd(3), &slot).unwrap();
            let (mapped_tx, mapped_rx) = std::sync::mpsc::channel();
            let table_id = table.id();
            // Mapping admission can race an already eligible initial entry.
            // Pause that real entry before its handle is published; retain the
            // exact IPC projection while both views still observe zero.
            *PAUSE_HOOK.lock() = Some(Box::new(move || {
                let reference = owner
                    .with_pinned_host_resource(table_id, fd::Fd(3), |resource| {
                        resource
                            .downcast_ref::<crate::kernel::objects::IpcPhysicalHold>()
                            .unwrap()
                            .retain_mapping()
                            .unwrap()
                    })
                    .unwrap();
                mapped_tx.send(reference).unwrap();
            }));
            let handle = delegate_default(&open, 3).unwrap();
            let reference = mapped_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            let (source, _) = dispatcher
                .mem()
                .retain_native_private_source(reference, "/late-entry".into())
                .unwrap();
            guest_write(handle, 0, b"after!");
            assert_eq!(host_bytes(&tmp), b"before");
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            *WRITEBACK_HOOK.lock() = Some(Box::new(move || {
                entered_tx.send(()).unwrap();
                release_rx
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap();
            }));
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let reader = std::thread::spawn(move || {
                let bytes = source.read(HostBackingRead::new(source.identity(), 4096).unwrap());
                done_tx.send(()).unwrap();
                bytes.unwrap()
            });
            let entered = entered_rx.recv_timeout(std::time::Duration::from_secs(5));
            let completed_early = done_rx.try_recv().is_ok();
            let _ = release_tx.send(());
            let bytes = reader.join().unwrap();
            // Clean up even the old zero-handle projection, which returns stale
            // host bytes without ever entering the recall hook.
            *WRITEBACK_HOOK.lock() = None;
            recall(&open.description).unwrap();
            assert!(
                entered.is_ok(),
                "the in-flight source fault must join recall"
            );
            assert!(
                !completed_early,
                "no bytes may be supplied before writeback"
            );
            assert_eq!(&bytes[..6], b"after!");
            assert!(bytes[6..].iter().all(|byte| *byte == 0));
        }

        #[test]
        fn published_private_mapping_waits_for_recall_before_source_read() {
            use carrick_core_abi::host_file::{
                self, HostFileHeader, HostFileOp, MapSourceObjectReply,
            };
            use carrick_el1_abi::ipc::fd;
            use carrick_hal::fork_stock::HostBackingRead;
            let _region = Region::new();
            let tmp = temp_with(b"before");
            let open = open_host(&tmp);
            let handle = delegate_default(&open, 3).unwrap();
            guest_write(handle, 0, b"after!");
            assert_eq!(host_bytes(&tmp), b"before", "dirty bytes are still in ring");

            let dispatcher = crate::dispatch::SyscallDispatcher::default();
            let context = dispatcher.capture_one_task_context().unwrap();
            let owner = context.kernel().ipc().unwrap();
            let table = crate::el1_ipc::HostTable::create(Arc::clone(&owner), 64, 4).unwrap();
            let slot = crate::kernel::objects::FileSlot::new(Arc::clone(&open.description), 0);
            table.replace_slot(fd::Fd(3), &slot).unwrap();
            let raw = table.id().to_raw();
            let mut record =
                vec![0; host_file::record_len(0, MapSourceObjectReply::BYTES).unwrap()];
            host_file::encode(
                &mut record,
                HostFileHeader {
                    op: HostFileOp::MapPrivate,
                    table: [raw.authority, raw.index, raw.generation],
                    fd: 3,
                    flags: 0,
                    args: [0; 4],
                },
                &[],
                MapSourceObjectReply::BYTES,
            )
            .unwrap();
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            *WRITEBACK_HOOK.lock() = Some(Box::new(move || {
                entered_tx.send(()).unwrap();
                release_rx
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap();
            }));
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                let served = dispatcher.serve_native_host_file(&mut record, None);
                done_tx.send(()).unwrap();
                served.unwrap().retained_source.unwrap()
            });
            let entered = entered_rx.recv_timeout(std::time::Duration::from_secs(5));
            let completed_before_writeback = done_rx.try_recv().is_ok();
            // Always release the worker before asserting, including a bad
            // implementation that skipped recall and never entered the hook.
            let _ = release_tx.send(());
            let source = worker.join().unwrap();
            assert!(
                entered.is_ok(),
                "mapping admission must recall its original description"
            );
            assert!(
                !completed_before_writeback,
                "no source reply before recall completes"
            );
            assert_eq!(open.description.delegation_handle(), 0);
            let bytes = source
                .read(HostBackingRead::new(source.identity(), 4096).unwrap())
                .unwrap();
            assert_eq!(&bytes[..6], b"after!");
            assert!(bytes[6..].iter().all(|byte| *byte == 0));
            assert!(open.description.has_active_mappings());
            assert_eq!(host_bytes(&tmp), b"after!");
        }

        #[test]
        fn mapping_recalls_and_blocks_delegation() {
            let _region = Region::new();
            let tmp = temp_with(b"map");
            let open = open_host(&tmp);
            let handle = delegate_default(&open, 3).unwrap();
            guest_write(handle, 3, b"ped");
            let mapping = open
                .description
                .retain_mapping(crate::kernel::objects::MappingAdmission::Descriptor)
                .expect("fd owns backing");
            assert_eq!(open.description.delegation_handle(), 0);
            assert_eq!(host_bytes(&tmp), b"mapped");
            drop(mapping);
            drop(open);
            // A description mapped before its entry runs (a sibling thread
            // mapped the new fd first) stays on the host.
            let mapped = open_host(&tmp);
            let mapping = mapped
                .description
                .retain_mapping(crate::kernel::objects::MappingAdmission::Descriptor)
                .expect("fd owns backing");
            assert_eq!(delegate_default(&mapped, 3), Err(NotEligible::Mapped));
            drop(mapping);
        }

        #[test]
        fn in_memory_files_are_never_delegated() {
            let _region = Region::new();
            let desc = OpenDescription::File {
                base: OpenDescriptionBase::new(LINUX_O_RDWR),
                path: "/memfd:test".to_string(),
                metadata: metadata(std::path::Path::new("/memfd:test"), 1),
                contents: FileContents::dense(b"m".to_vec()),
                offset: 0,
                writable: true,
            };
            let file = crate::dispatch::fd_table::kernel_file_description(
                Arc::new(parking_lot::RwLock::new(desc)),
                LINUX_O_RDWR,
            );
            file.common().retain_fd_ref();
            let open = OpenFile::new(file, 0);
            assert_eq!(delegate_default(&open, 3), Err(NotEligible::Unregistered));
        }

        #[test]
        fn recall_path_by_identity_recalls_only_that_inode() {
            let _region = Region::new();
            let a = temp_with(b"a");
            let b = temp_with(b"b");
            let open_a = open_host(&a);
            let open_b = open_host(&b);
            delegate_default(&open_a, 3).unwrap();
            delegate_default(&open_b, 4).unwrap();
            assert!(recall_inode(open_a.description.el1_identity().unwrap()));
            // The member detaches on its next host access.
            drop(crate::kernel::FileDescription::read_for_io(
                &open_a.description,
            ));
            assert_eq!(open_a.description.delegation_handle(), 0);
            assert_ne!(open_b.description.delegation_handle(), 0);
            assert!(!recall_inode(open_a.description.el1_identity().unwrap()));
            recall(&open_b.description).unwrap();
        }

        #[test]
        fn forwarded_operations_are_served_on_the_host_without_recall() {
            let _region = Region::new();
            let tmp = temp_with(b"abc");
            let open = open_host(&tmp);
            let handle = delegate_default(&open, 3).unwrap();
            let mut memory =
                crate::dispatch::outcome::LinearMemory::new(0x1000, b"XYZ\0\0\0".to_vec());
            let returned = |outcome: Option<crate::dispatch::DispatchOutcome>| match outcome {
                Some(crate::dispatch::DispatchOutcome::Returned { value }) => value,
                other => panic!("expected a served return, got {other:?}"),
            };
            // write(fd, 0x1000, 3) at the delegated offset 0.
            assert_eq!(
                returned(serve_on_host(
                    &crate::dispatch::SyscallDispatcher::new()
                        .capture_one_task_context()
                        .unwrap(),
                    &open.description,
                    64,
                    [0x1000, 3, 0],
                    &mut memory
                )),
                3
            );
            // lseek(fd, 0, SEEK_SET).
            assert_eq!(
                returned(serve_on_host(
                    &crate::dispatch::SyscallDispatcher::new()
                        .capture_one_task_context()
                        .unwrap(),
                    &open.description,
                    62,
                    [0, 0, 0],
                    &mut memory
                )),
                0
            );
            // read(fd, 0x1003, 3) reads back what the write stored.
            assert_eq!(
                returned(serve_on_host(
                    &crate::dispatch::SyscallDispatcher::new()
                        .capture_one_task_context()
                        .unwrap(),
                    &open.description,
                    63,
                    [0x1003, 3, 0],
                    &mut memory
                )),
                3
            );
            assert_eq!(memory.read_bytes(0x1003, 3).unwrap(), b"XYZ");
            // Still delegated: a forwarded operation is not an ownership change.
            assert_eq!(inode_of(&open), handle);
            recall(&open.description).unwrap();
            assert_eq!(host_bytes(&tmp), b"XYZ");
        }

        #[test]
        fn a_user_copy_failure_falls_back_instead_of_serving() {
            let _region = Region::new();
            let tmp = temp_with(b"abc");
            let open = open_host(&tmp);
            delegate_default(&open, 3).unwrap();
            let mut memory = crate::dispatch::outcome::LinearMemory::new(0x1000, vec![0; 4]);
            // The buffer is outside guest memory: the host path must take over.
            assert!(
                serve_on_host(
                    &crate::dispatch::SyscallDispatcher::new()
                        .capture_one_task_context()
                        .unwrap(),
                    &open.description,
                    63,
                    [0x9000, 3, 0],
                    &mut memory
                )
                .is_none()
            );
            // A root Busy refusal from `guest_range_is_writable` must return
            // `OwnerMemoryWait` without advancing the delegated file offset.
            struct BusyOnceProbe {
                wait: carrick_el1_abi::PortalOwnerWait,
                busy_once: std::cell::Cell<bool>,
                inner: crate::dispatch::outcome::LinearMemory,
            }
            impl carrick_guest_mem::GuestMemory for BusyOnceProbe {
                fn guest_range_is_writable(
                    &self,
                    address: u64,
                    length: usize,
                ) -> Result<bool, carrick_el1_abi::PortalOwnerWait> {
                    if self.busy_once.replace(false) {
                        return Err(self.wait);
                    }
                    self.inner.guest_range_is_writable(address, length)
                }
                fn read_bytes_raw(
                    &self,
                    address: u64,
                    length: usize,
                ) -> Result<Vec<u8>, carrick_guest_mem::MemoryError> {
                    self.inner.read_bytes_raw(address, length)
                }
                fn write_bytes_raw(
                    &mut self,
                    address: u64,
                    bytes: &[u8],
                ) -> Result<(), carrick_guest_mem::MemoryError> {
                    self.inner.write_bytes_raw(address, bytes)
                }
            }
            impl carrick_guest_mem::CurrentMmMemory for BusyOnceProbe {}
            let ctx = crate::dispatch::SyscallDispatcher::new()
                .capture_one_task_context()
                .unwrap();
            let wait = crate::dispatch::copyout::owner_fixture::editor_wait();
            let mut busy_mem = BusyOnceProbe {
                wait,
                busy_once: std::cell::Cell::new(true),
                inner: crate::dispatch::outcome::LinearMemory::new(0x1000, vec![0; 16]),
            };
            assert_eq!(
                serve_on_host(&ctx, &open.description, 63, [0x1000, 3, 0], &mut busy_mem),
                Some(crate::dispatch::DispatchOutcome::OwnerMemoryWait { wait, committed: 0 })
            );
            assert_eq!(
                serve_on_host(&ctx, &open.description, 63, [0x1000, 3, 0], &mut busy_mem),
                Some(crate::dispatch::DispatchOutcome::Returned { value: 3 })
            );
            assert_eq!(busy_mem.read_bytes(0x1000, 3).unwrap(), b"abc");
            recall(&open.description).unwrap();
        }

        #[test]
        fn an_fd_number_the_table_reassigns_is_forgotten_by_el1() {
            let _region = Region::new();
            let region = get_el1_region_host_ptr();
            let table = table();
            let d = |raw: u64| crate::kernel::ids::restore_file_description_id(raw).unwrap();
            assert!(fd_map_publish(region, table.raw(), 5, d(100), 7, 11));
            assert!(fd_map_publish(region, table.raw(), 6, d(100), 7, 11));
            assert!(fd_map_publish(region, table.raw(), 9, d(200), 8, 12));
            let slots = fd_map_slots(region);
            let live = |fd: u32| {
                slots.iter().any(|slot| {
                    slot.incarnation.load(Ordering::Acquire) != 0
                        && slot.file_table.load(Ordering::Relaxed) == table.raw()
                        && slot.fd.load(Ordering::Relaxed) == fd
                })
            };
            // A flag update or re-insert of the same description keeps fd 5.
            fd_map_forget(table, &[(5, Some(d(100)))]);
            assert!(live(5));
            // close(5) or dup2(x, 5): EL1 must stop serving fd 5 only.
            fd_map_forget(table, &[(5, None)]);
            assert!(!live(5) && live(6) && live(9));
            fd_map_forget(table, &[(6, Some(d(300)))]);
            assert!(!live(6));
            // Clearing a handle removes its remaining fds and reports the table.
            assert!(fd_map_publish(region, table.raw(), 6, d(100), 7, 11));
            assert_eq!(fd_map_clear_handle(region, 7), vec![table.raw()]);
            assert!(!live(6) && live(9));
            // Re-publishing an fd number replaces, never duplicates.
            assert!(fd_map_publish(region, table.raw(), 9, d(200), 8, 13));
            assert_eq!(
                slots
                    .iter()
                    .filter(|slot| slot.incarnation.load(Ordering::Acquire) != 0)
                    .count(),
                1
            );
            fd_map_clear_handle(region, 8);
        }

        #[test]
        fn bind_truncate_and_open_trunc_recall_delegated_inode_before_host_mutation() {
            use crate::compat::CompatReporter;
            use crate::dispatch::{SyscallArgs, SyscallRequest, ThreadCtx};
            use carrick_guest_mem::GuestMemory;

            let _region = Region::new();
            let bind_dir = tempfile::tempdir().unwrap();
            let mut tmp = tempfile::NamedTempFile::new_in(bind_dir.path()).unwrap();
            tmp.write_all(b"abcdef").unwrap();
            tmp.flush().unwrap();
            let open = open_host(&tmp);
            delegate_default(&open, 3).unwrap();

            let mut dispatcher = crate::dispatch::SyscallDispatcher::new();
            dispatcher.register_mount(
                "/bind",
                Box::new(carrick_vfs::BindVfs::new("/bind", bind_dir.path(), false)),
            );
            let ctx = dispatcher.capture_one_task_context().unwrap();
            let name = tmp.path().file_name().unwrap().to_str().unwrap();
            let guest_path = format!("/bind/{name}\0");
            let mut mem = crate::dispatch::outcome::LinearMemory::new(0x1000, vec![0; 4096]);
            mem.write_bytes_raw(0x1000, b"DIRTY!").unwrap();
            mem.write_bytes_raw(0x1100, guest_path.as_bytes()).unwrap();
            assert_eq!(
                serve_on_host(&ctx, &open.description, 64, [0x1000, 6, 0], &mut mem),
                Some(crate::dispatch::DispatchOutcome::Returned { value: 6 })
            );
            assert_eq!(host_bytes(&tmp), b"abcdef");

            let tid = crate::thread::ThreadId::from_guest_supplied_tid(1);
            let reg = crate::thread::ThreadRegistry::new(tid);
            let futex = crate::thread::FutexTable::new();
            let trunc_out = dispatcher
                .dispatch_threaded(
                    &ctx,
                    SyscallRequest::new(
                        carrick_abi::syscall::nr::TRUNCATE.raw(),
                        SyscallArgs::from([0x1100, 2, 0, 0, 0, 0]),
                    ),
                    &mut mem,
                    &CompatReporter::default(),
                    ThreadCtx::new(tid, &reg, &futex),
                )
                .unwrap();
            assert_eq!(
                trunc_out,
                crate::dispatch::DispatchOutcome::Returned { value: 0 }
            );
            recall(&open.description).unwrap();
            assert_eq!(
                host_bytes(&tmp),
                b"DI",
                "bind truncate must recall delegated inode first so writeback cannot overwrite truncation"
            );
            open.description.release_fd_ref();
            drop(open);

            let open2 = open_host(&tmp);
            delegate_default(&open2, 4).unwrap();
            mem.write_bytes_raw(0x1000, b"SECOND").unwrap();
            assert_eq!(
                serve_on_host(&ctx, &open2.description, 64, [0x1000, 6, 0], &mut mem),
                Some(crate::dispatch::DispatchOutcome::Returned { value: 6 })
            );
            let open_out = dispatcher
                .dispatch_threaded(
                    &ctx,
                    SyscallRequest::new(
                        carrick_abi::syscall::nr::OPENAT.raw(),
                        SyscallArgs::from([
                            (-100_i64) as u64,
                            0x1100,
                            (crate::linux_abi::LINUX_O_RDWR | crate::linux_abi::LINUX_O_TRUNC)
                                as u64,
                            0,
                            0,
                            0,
                        ]),
                    ),
                    &mut mem,
                    &CompatReporter::default(),
                    ThreadCtx::new(tid, &reg, &futex),
                )
                .unwrap();
            assert!(
                matches!(open_out, crate::dispatch::DispatchOutcome::Returned { value } if value >= 0)
            );
            recall(&open2.description).unwrap();
            open2.description.release_fd_ref();
            drop(open2);
            assert_eq!(
                host_bytes(&tmp),
                b"",
                "bind open(O_TRUNC) must recall delegated inode first so writeback cannot overwrite O_TRUNC"
            );
        }

        #[test]
        fn contended_host_lock_yields_until_the_holder_releases() {
            let _region = Region::new();
            let file = delegated_file_object(get_el1_region_host_ptr(), 1);
            assert!(file.try_lock());
            let before = YIELD_COUNT.load(Ordering::Relaxed);
            let holder = file;
            let releaser = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(50));
                holder.unlock();
            });
            let file_guard = lock_delegated_file(file, 1);
            releaser.join().unwrap();
            drop(file_guard);
            assert!(
                YIELD_COUNT.load(Ordering::Relaxed) > before,
                "never yielded"
            );
        }

        /// #1958 through the host's real load publication. The host loads
        /// thread 8 of process 7 on a reused slot (`publish_current_task`,
        /// after binding A of another process), while the group's leader
        /// (thread 7) stays parked live in the zone. EL1 preempts thread 8
        /// into the slot's home record and runs a record whose owner
        /// overwrites the live namespace PID and root incarnation; switching
        /// the home record back in through `Sched::load` must restore
        /// binding B exactly: thread 8's identity with the group's PID 7.
        #[test]
        fn host_loaded_thread_home_resume_restores_the_published_binding() {
            use carrick_el1::substrate::sched::{FakeCpu, FakeRegs, Sched, Served};
            use carrick_el1_abi::{
                Aarch64ParkedContext, Claim, ContextGeneration, Counters, SlotId, ThreadCtx,
                ThreadIdentity, TrapFrame, ZoneTables,
            };
            use carrick_el1_linux::sched::{
                FUTEX_WAKE_PRIVATE, HardwareUserWord, LinuxSchedEntry, SYS_FUTEX,
            };
            use carrick_sched_core::LockWait;
            use std::num::NonZeroU64;

            const MM: u64 = 7;
            const TTBR_MM: u64 = (7 << 48) | 0x7000_0000;
            const SLOT: SlotId = SlotId::new(3);
            const GROUP_PID: u32 = 7;
            const THREAD: i32 = 8;
            struct Spin;
            impl LockWait<Aarch64ParkedContext> for Spin {
                fn wait(&self, _attempt: u32) -> bool {
                    core::hint::spin_loop();
                    true
                }
            }
            let identity = |tid: u64| ThreadIdentity {
                tid,
                serial: tid + 1000,
                mm: MM,
                file_table: 5,
                generation: 1,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 0,
                lifecycle_page: 0,
                control_slot: 0,
            };
            let thread_ctx = |tag: u64, uaddr: u64| {
                let mut ctx = ThreadCtx::ZERO;
                for (i, x) in ctx.x.iter_mut().enumerate() {
                    *x = tag << 8 | i as u64;
                }
                ctx.x[0] = uaddr;
                ctx.x[8] = SYS_FUTEX as u64;
                ctx.pc = tag << 12;
                ctx.pstate = 0x3c0;
                ctx.sp_el0 = tag << 16;
                ctx
            };
            let zone: Box<ZoneTables> = unsafe {
                // SAFETY: all-zero is the valid empty zone.
                let layout = std::alloc::Layout::new::<ZoneTables>();
                let ptr = std::alloc::alloc_zeroed(layout).cast::<ZoneTables>();
                assert!(!ptr.is_null());
                Box::from_raw(ptr)
            };
            // Park `tid` on `uaddr` the way the host parks a forwarded wait.
            let park = |tid: u64, uaddr: u64| {
                let guard = zone
                    .lock(ZoneTables::bucket_of_with_context(MM, uaddr), &Spin)
                    .unwrap();
                let record = zone.alloc_record(identity(tid)).unwrap();
                // SAFETY: freshly allocated and unpublished.
                unsafe {
                    *zone.record(record).ctx_mut() =
                        Aarch64ParkedContext::from_register(thread_ctx(tid, uaddr), TTBR_MM, MM, 1)
                };
                let seq = zone.next_seq(record);
                zone.enqueue(&guard, record, seq, MM, uaddr, u32::MAX, 0)
                    .unwrap();
                zone.publish_park(record, seq);
                record
            };

            let _region = Region::new();
            // SAFETY: the region holds 256 current-task slots.
            let task = unsafe {
                &*((get_el1_region_host_ptr()
                    + carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
                    + usize::from(SLOT.raw()) * core::mem::size_of::<CurrentTask>())
                    as *const CurrentTask)
            };
            let generation = |raw| ContextGeneration::new(NonZeroU64::new(raw).unwrap());
            // Binding A: an earlier occupant of this slot, another process.
            publish_current_task(
                usize::from(SLOT.raw()),
                El1TaskId::from_linux_tid(41),
                carrick_el1_abi::SnapshotGeneration::from_raw(1),
                5,
                41,
                false,
                generation(301),
            );
            // Binding B: the host loads thread 8, whose process is PID 7.
            publish_current_task(
                usize::from(SLOT.raw()),
                El1TaskId::from_linux_tid(THREAD),
                carrick_el1_abi::SnapshotGeneration::from_raw(1),
                5,
                GROUP_PID,
                false,
                generation(707),
            );
            task.mm.key.store(MM, Ordering::Relaxed);
            task.mm.thread_generation.store(1008, Ordering::Relaxed);
            let thread_task = task.execution.task.load(Ordering::Relaxed);
            assert_eq!(
                thread_task,
                El1TaskId::from_linux_tid(THREAD).raw(),
                "binding B is the loaded thread"
            );
            assert_eq!(task.visible_pid(), Some(GROUP_PID));

            // The group's leader stays live, parked in the zone on its own word.
            let leader_word = std::sync::atomic::AtomicU32::new(0);
            let leader = park(u64::from(GROUP_PID), leader_word.as_ptr() as u64);
            // Another record waits on `word`; thread 8 wakes it.
            let word = std::sync::atomic::AtomicU32::new(0);
            let uaddr = word.as_ptr() as u64;
            let other = park(202, uaddr);
            zone.drive(
                SLOT,
                u64::from(SLOT.raw()) + 1,
                &carrick_sched_core::OwedPasses::new(),
            );
            zone.publish_slot(SLOT, MM, None, 0, &carrick_sched_core::OwedPasses::new());
            let here = carrick_sched_core::ExecutionSlot::zone(SLOT);
            zone.occupancy.vacate_any(here);
            assert!(zone.occupancy.replace(here, 0, MM));

            let ctx = thread_ctx(0xA, uaddr);
            let mut frame = TrapFrame {
                x: ctx.x,
                elr: ctx.pc,
                spsr: ctx.pstate,
                slot: u64::from(SLOT.raw()),
                ..TrapFrame::default()
            };
            frame.x[1] = FUTEX_WAKE_PRIVATE;
            frame.x[2] = 1;
            frame.x[3] = 0;
            let mut cpu = FakeCpu {
                regs: FakeRegs {
                    sp_el0: ctx.sp_el0,
                    ..FakeRegs::default()
                },
                ..FakeCpu::default()
            };
            let counters = Box::leak(Box::new(Counters::default()));
            let sched = |frame: &mut TrapFrame, cpu: &mut FakeCpu, wake: bool| {
                let mut sched = Sched {
                    handoff: None,
                    zone: &zone,
                    slot: SLOT,
                    task,
                    cpu,
                    user: &HardwareUserWord,
                    counters,
                };
                if wake {
                    assert_eq!(
                        sched.serve_futex(frame),
                        Some(Served::Returned { switched: false })
                    );
                } else {
                    assert_eq!(sched.serve_irq(frame), carrick_el1_abi::Action::Served);
                }
            };
            sched(&mut frame, &mut cpu, true);
            assert_eq!(frame.x[0], 1, "thread 8 woke the waiter");
            let slice = cpu.freq / 1000 * 2;

            // The slice ends: EL1 parks thread 8 in its home record and runs
            // the other record, whose owner publishes a foreign binding.
            cpu.now += slice;
            sched(&mut frame, &mut cpu, false);
            assert_eq!(zone.slot(SLOT).current(), Some(other));
            let home = zone.slot(SLOT).host_record().unwrap();
            task.publish_visible_pid(41);
            task.publish_root_generation(generation(301));

            // The next slice end switches the home record back in.
            cpu.now += slice;
            sched(&mut frame, &mut cpu, false);
            assert_eq!(zone.slot(SLOT).current(), Some(home));
            assert_eq!(task.execution.task.load(Ordering::Relaxed), thread_task);
            assert_eq!(
                (task.visible_pid(), task.root_generation()),
                (Some(GROUP_PID), Some(generation(707))),
                "the home switch-in restores the host's published binding B"
            );
            assert!(
                matches!(zone.record(leader).claim(), Claim::Parked { .. }),
                "the group's leader is retained, still parked"
            );
        }
    }
}
