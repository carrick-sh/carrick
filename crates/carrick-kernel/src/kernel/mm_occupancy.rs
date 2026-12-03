//! Which vCPUs run which address space: the host's side of the one
//! authority (`carrick_sched_core::occupancy`) every "who may be executing
//! MM `Y`" question reads.
//!
//! A vCPU slot ([`ExecutionSlot`]: the zone slot of the vCPU's mailbox lease,
//! or a host-only slot for a vCPU without one) is occupied by an address
//! space for as long as an executor has a task of that MM loaded on the vCPU
//! (running its guest code or stopped at an exit of it): from the start of
//! each resident stretch to the unload, less any blocking host wait (the
//! thread cannot run guest code meanwhile). The readers:
//!
//! - a stage-1 page-table pause raises the MM's fence (its
//!   [`carrick_thread::fork_quiesce::PtQuiesce`]), then kicks every occupied
//!   slot in guest and waits for each to leave ([`MmResidents`]); a sole
//!   editor is simply a pause whose drain found no other occupant;
//! - the frame-COW and foreign-MM editors take the same pause;
//! - process fork and crash capture kick every slot running the MM, whatever
//!   thread its executor loaded ([`kick_running`]);
//! - ASID retirement requires the MM to run nowhere ([`is_running_anywhere`]).
//!
//! None of them asks which thread or process an executor loaded, so a vCPU
//! whose address space changes without the host loading a task (EL1
//! switching between processes) keeps every reader true by changing its
//! slot's word.
//!
//! # Where the words live (EL1 increment 2, step 2)
//!
//! While the carrier schedules threads in the guest, a zone slot's word is in
//! the shared EL1 region (`ZoneTables::occupancy`): guest EL1 switches a vCPU
//! to another process's thread itself, publishing the new address space in
//! the word and then reading that space's gate, the copy of the MM's fence
//! the host raises in the region ([`AddressSpacePublication`]). A host-only
//! slot's word, and every word when the zone is off, is in a host table.
//!
//! A slot's port is how a pause reaches its vCPU: the loaded thread's
//! registration while an executor has a task loaded (EL1 switches address
//! spaces only on such a vCPU; one in the idle entry runs no thread). In the
//! host table a port also names the MM and fence it was installed with,
//! which scopes a scan to one kernel graph (VM-free tests run several
//! kernels in one process); the zone's table belongs to the one carrier,
//! whose MM ids are carrier-unique, so its words need no scope, and EL1 may
//! have changed them since the port was installed.
//!
//! # Ordering
//!
//! Installer: [`MmOccupancy::install`] publishes the slot's word (under its
//! port lock, so a scanner that sees the word finds the port); later, before
//! each guest entry, the executor stores its in-guest flag and then reads the
//! MM's fence (`quiesce::enter_hvpatch_guest_or_service_invalidation`). A
//! pauser raises the fence, then [`residents`] scans the words and reads each
//! occupant's flag. All four accesses are `SeqCst`: if the installer read the
//! fence before it was raised, its word and flag stores precede the raise and
//! therefore the scan, which sees and drains it; otherwise it sees the fence
//! and does not enter. A slot is vacated only out of guest.
//!
//! The table is process-global, as the HVF VM and its mailbox slots are (one
//! VM per process). The word is the MM id; the port also names the MM's fence
//! object, and a scan matches both, so kernels of different tests in one
//! process never count each other's executors.

use std::cell::Cell;
use std::sync::{Arc, Weak};

use carrick_fatal::carrick_fatal;
use carrick_sched_core::{AddressSpaceKey, AddressSpaces, EXECUTION_SLOTS, Occupancy, SpaceIndex};
pub use carrick_sched_core::{ExecutionSlot, SlotId as ZoneSlotId};
use parking_lot::Mutex;

use super::MmId;
use super::objects::ThreadKey;

/// Host-only slots, and every slot while the zone is off.
static HOST_TABLE: Occupancy = Occupancy::new();

static PORTS: [Mutex<SlotPort>; EXECUTION_SLOTS] =
    [const { Mutex::new(SlotPort::new()) }; EXECUTION_SLOTS];

fn key(mm: MmId) -> AddressSpaceKey {
    AddressSpaceKey::new(mm.nonzero())
}

/// The occupancy table in the shared EL1 region, while the carrier
/// schedules threads in the guest.
fn zone_table() -> Option<&'static Occupancy> {
    crate::el1_zone::zone().map(|zone| &zone.occupancy)
}

/// The table `slot`'s word lives in.
fn table_for(slot: ExecutionSlot) -> &'static Occupancy {
    match (slot.as_zone(), zone_table()) {
        (Some(_), Some(zone)) => zone,
        _ => &HOST_TABLE,
    }
}

fn is_host_table(table: &Occupancy) -> bool {
    std::ptr::eq(table, &HOST_TABLE)
}

/// How a pause reaches the executor on a slot: kick its vCPU, read and watch
/// its in-guest flag.
#[derive(Clone)]
pub(crate) enum PauseEndpoint {
    /// A vCPU registered in its process's registry under the loaded thread.
    Registered {
        registry: Arc<dyn carrick_hal::VcpuRegistry>,
        tid: carrick_hal::ThreadId,
    },
    /// A native (VM-free) executor's running flag.
    Native(Arc<crate::dispatch::native_execution::NativeExecutorState>),
}

impl PauseEndpoint {
    fn tid(&self) -> carrick_hal::ThreadId {
        match self {
            Self::Registered { tid, .. } => *tid,
            Self::Native(state) => state.tid(),
        }
    }

    fn is_in_guest(&self) -> bool {
        match self {
            Self::Registered { registry, tid } => registry.is_in_guest(*tid),
            Self::Native(state) => state.is_running(),
        }
    }

    fn watch_leave(&self, wake: &Arc<carrick_hal::GuestLeaveWake>) -> carrick_hal::GuestLeaveWatch {
        match self {
            Self::Registered { registry, tid } => registry.watch_leave_guest(*tid, wake),
            Self::Native(state) => state.watch_running(wake),
        }
    }

    fn kick_if_in_guest(&self) {
        match self {
            Self::Registered { registry, tid } => {
                let _ = registry.kick_if_in_guest(*tid);
            }
            Self::Native(state) => {
                if state.is_running() {
                    state.request_memory_pause();
                }
            }
        }
    }

    fn kick(&self) {
        match self {
            Self::Registered { registry, tid } => registry.kick(*tid),
            Self::Native(state) => state.request_memory_pause(),
        }
    }
}

impl std::fmt::Debug for PauseEndpoint {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PauseEndpoint")
            .field("tid", &self.tid())
            .finish()
    }
}

/// The MM's fence: the page-table pause barrier its CLONE_VM dispatchers
/// share. It also scopes a scan to one kernel graph.
pub(crate) type MmFence = Arc<carrick_thread::fork_quiesce::PtQuiesce>;

struct Port {
    /// The MM and fence the loaded task installed. Scopes host-table scans;
    /// a zone word may have moved on (EL1 switched the vCPU).
    mm: MmId,
    fence: MmFence,
    endpoint: PauseEndpoint,
}

type SlotWake = dyn Fn() + Send + Sync + 'static;

/// The port and its release waiters share one lock. A subscriber either sees
/// the vacant slot or is enrolled before the owner's drop takes the waiters.
struct SlotPort {
    running: Option<Port>,
    waiters: Vec<Weak<SlotWake>>,
}

impl SlotPort {
    const fn new() -> Self {
        Self {
            running: None,
            waiters: Vec::new(),
        }
    }
}

/// A parked installer keeps its callback live until it retries or retires.
pub struct SlotVacancySubscription {
    _callback: Arc<SlotWake>,
}

pub enum SlotVacancyEnrollment {
    Vacant,
    Waiting(SlotVacancySubscription),
}

/// Enroll after a refused install. The shared port lock closes the gap
/// between observing the previous owner and arming its release wake.
pub fn subscribe_slot_vacancy(
    slot: ExecutionSlot,
    callback: Arc<SlotWake>,
) -> SlotVacancyEnrollment {
    let mut state = PORTS[slot.index()].lock();
    if state.running.is_none() {
        return SlotVacancyEnrollment::Vacant;
    }
    state.waiters.retain(|waiter| waiter.strong_count() != 0);
    state.waiters.push(Arc::downgrade(&callback));
    SlotVacancyEnrollment::Waiting(SlotVacancySubscription {
        _callback: callback,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum MmOccupancyError {
    #[error(
        "vCPU slot {slot:?} already runs address space {running} (host admission still owns slot)"
    )]
    SlotBusy { slot: ExecutionSlot, running: u64 },
    /// The word is ring-owned ([`ZoneSlotOccupant::Ring`]) on a vCPU out of
    /// the guest: an EL1 exit left it behind (#1100). A broken invariant.
    #[error(
        "vCPU slot {slot:?} records address space {running} without a host owner while installing address space {requested} (a ring-owned word left out of the guest)"
    )]
    SlotWordWithoutOwner {
        slot: ExecutionSlot,
        running: u64,
        requested: u64,
    },
    #[error("every host-only execution slot is allocated")]
    HostSlotsExhausted,
    #[error("thread {thread:?} already owns crash safe-point participation")]
    CrashParticipationAlreadyActive { thread: ThreadKey },
    #[error("thread {thread:?} exhausted crash safe-point participation identities")]
    CrashParticipationIdentityExhausted { thread: ThreadKey },
}

/// [`retire_exited_zone_space`] refused: the slot is not in the state a root
/// exit crossing on an idle vCPU leaves. Each is a broken invariant.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ExitedSpaceRefusal {
    #[error("slot {slot:?} has a host owner of address space {running}")]
    HostOwned { slot: ZoneSlotId, running: u64 },
    #[error("slot {slot:?} runs address space {running}, not the exiting one")]
    Foreign { slot: ZoneSlotId, running: u64 },
    #[error("no zone tables to retire slot {slot:?}'s exiting space")]
    NoZone { slot: ZoneSlotId },
}

/// The host, with `slot`'s vCPU out of the guest and switched to the
/// maintenance root, after the in-ring owner crossed `space`'s root exit
/// there. EL1 published that word with no host port and the crossing
/// abandoned its stack, so EL1 never ran its own `release_space`. Under the
/// slot's port lock (the lock every installer takes before publishing a
/// word) the slot is proved to have no host owner, and only then is exactly
/// `space` retired, so no installer can race the retirement.
pub fn retire_exited_zone_space(
    slot: ZoneSlotId,
    space: AddressSpaceKey,
) -> Result<(), ExitedSpaceRefusal> {
    let execution = ExecutionSlot::zone(slot);
    let state = PORTS[execution.index()].lock();
    if let Some(port) = state.running.as_ref() {
        return Err(ExitedSpaceRefusal::HostOwned {
            slot,
            running: port.mm.raw(),
        });
    }
    let zone = crate::el1_zone::zone().ok_or(ExitedSpaceRefusal::NoZone { slot })?;
    zone.retire_exited_space(slot, space)
        .map_err(|foreign| ExitedSpaceRefusal::Foreign {
            slot,
            running: foreign.running,
        })
}

/// Who owns a zone slot's occupancy word: the word, decoded by whether a
/// host installer's port is attached. One word stays the authority; the
/// port only says which party wrote it (#1100).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ZoneSlotOccupant {
    Vacant,
    /// A host task is loaded on the slot (its [`MmOccupancy`] holds the
    /// port). EL1 may have switched the word since the install; whatever it
    /// holds ends with that occupancy.
    Host {
        word: u64,
    },
    /// EL1 installed `space` with no host task loaded. Valid only while the
    /// vCPU is in the guest: every EL1 exit to the host either vacates it
    /// (an idle exit, a native-service park) or hands it to a typed
    /// crossing (a root exit, retired by [`retire_exited_zone_space`]). A
    /// stopped vCPU whose slot still holds one is a broken invariant.
    Ring {
        space: u64,
    },
}

/// Decode `slot`'s occupancy word in `zone` under the slot's port lock, the
/// lock every host installer holds while it publishes a word.
pub fn zone_slot_occupant_in(
    zone: &carrick_el1_abi::ZoneTables,
    slot: ZoneSlotId,
) -> ZoneSlotOccupant {
    let state = PORTS[ExecutionSlot::zone(slot).index()].lock();
    let word = zone.installed_space(slot);
    match (state.running.is_some(), word) {
        (true, word) => ZoneSlotOccupant::Host { word },
        (false, 0) => ZoneSlotOccupant::Vacant,
        (false, space) => ZoneSlotOccupant::Ring { space },
    }
}

/// A host-only execution slot, for a vCPU (or a native executor) without a
/// mailbox lease; freed on drop.
#[derive(Debug)]
pub struct HostExecutionSlot(ExecutionSlot);

impl HostExecutionSlot {
    pub fn allocate() -> Result<Self, MmOccupancyError> {
        HOST_TABLE
            .alloc_host_slot()
            .map(Self)
            .ok_or(MmOccupancyError::HostSlotsExhausted)
    }

    pub fn slot(&self) -> ExecutionSlot {
        self.0
    }

    /// Free the slot if it is vacant; otherwise give it back. For owners
    /// (test fixtures) that cannot order every occupancy before the slot.
    pub fn try_release(self) -> Result<(), Self> {
        if HOST_TABLE.running(self.0).is_some() {
            return Err(self);
        }
        drop(self);
        Ok(())
    }
}

impl Drop for HostExecutionSlot {
    fn drop(&mut self) {
        if !HOST_TABLE.free_host_slot(self.0) {
            carrick_fatal!(
                "kernel::mm_occupancy",
                "host execution slot {:?} freed while occupied",
                self.0
            );
        }
    }
}

/// A thread's own host-only slot. Freed at thread exit when vacant; one
/// still occupied then (an occupancy owned by an object that outlives the
/// thread's locals) stays allocated rather than being handed to another vCPU.
struct ThreadHostSlot(Option<HostExecutionSlot>);

impl Drop for ThreadHostSlot {
    fn drop(&mut self) {
        if let Some(slot) = self.0.take()
            && let Err(occupied) = slot.try_release()
        {
            std::mem::forget(occupied);
        }
    }
}

thread_local! {
    static THREAD_HOST_SLOT: std::cell::RefCell<ThreadHostSlot> =
        const { std::cell::RefCell::new(ThreadHostSlot(None)) };
}

/// The execution slot of the calling executor thread's vCPU: its zone slot
/// when it holds a mailbox lease, otherwise a host-only slot this thread
/// keeps for its life (a vCPU is bound to the thread that runs it).
pub fn execution_slot_for_current_thread(
    mailbox_slot: Option<usize>,
) -> Result<ExecutionSlot, MmOccupancyError> {
    if let Some(zone) = mailbox_slot.and_then(ZoneSlotId::from_index) {
        return Ok(ExecutionSlot::zone(zone));
    }
    THREAD_HOST_SLOT.with(|cell| {
        let mut cell = cell.borrow_mut();
        if let Some(slot) = cell.0.as_ref() {
            return Ok(slot.slot());
        }
        let slot = HostExecutionSlot::allocate()?;
        let id = slot.slot();
        cell.0 = Some(slot);
        Ok(id)
    })
}

/// One slot occupied by one MM, for as long as this lives. Vacated on every
/// exit path (unload, suspension, host wait, error, unwind): an abandoned
/// occupancy would make every later pause of the MM wait for a vCPU that
/// never runs it, and refuse the next task loaded on the vCPU.
pub struct MmOccupancy {
    slot: ExecutionSlot,
    mm: MmId,
    table: &'static Occupancy,
    _not_sync: std::marker::PhantomData<Cell<()>>,
}

impl MmOccupancy {
    /// Publish that `slot`'s vCPU runs `mm`. The slot must be vacant: a
    /// rejected install leaves the running occupant and its endpoint intact.
    pub(crate) fn install(
        slot: ExecutionSlot,
        mm: MmId,
        fence: &MmFence,
        endpoint: PauseEndpoint,
    ) -> Result<Self, MmOccupancyError> {
        let table = table_for(slot);
        Self::install_in(table, slot, mm, fence, endpoint)
    }

    fn install_in(
        table: &'static Occupancy,
        slot: ExecutionSlot,
        mm: MmId,
        fence: &MmFence,
        endpoint: PauseEndpoint,
    ) -> Result<Self, MmOccupancyError> {
        let mut state = PORTS[slot.index()].lock();
        if let Some(running) = state.running.as_ref() {
            crate::event_ring::rec_mm_occupancy_refused(slot.index(), running.mm.raw(), mm.raw());
            carrick_observability::probes::mm_slot_busy(
                u32::try_from(slot.index()).unwrap_or(u32::MAX),
                running.mm.raw(),
                mm.raw(),
                endpoint.tid().raw(),
                running.endpoint.tid().raw(),
            );
            return Err(MmOccupancyError::SlotBusy {
                slot,
                running: running.mm.raw(),
            });
        }
        table.install(slot, key(mm)).map_err(|busy| {
            crate::event_ring::rec_mm_occupancy_refused(slot.index(), busy.running.raw(), mm.raw());
            MmOccupancyError::SlotWordWithoutOwner {
                slot,
                running: busy.running.raw(),
                requested: mm.raw(),
            }
        })?;
        state.running = Some(Port {
            mm,
            fence: Arc::clone(fence),
            endpoint,
        });
        Ok(Self {
            slot,
            mm,
            table,
            _not_sync: std::marker::PhantomData,
        })
    }

    pub fn slot(&self) -> ExecutionSlot {
        self.slot
    }

    pub fn mm(&self) -> MmId {
        self.mm
    }

    /// Switch this slot's vCPU to `mm` without the host loading a task, the
    /// way an in-guest address-space switch will. The caller follows `mm`'s
    /// fence exactly as an install does.
    #[cfg(any(test, feature = "test-support"))]
    pub fn switch_for_test(&mut self, mm: MmId, fence: &MmFence) {
        let mut state = PORTS[self.slot.index()].lock();
        let Some(port) = state.running.as_mut() else {
            carrick_fatal!("kernel::mm_occupancy", "switched a vacant slot");
        };
        if !self.table.switch(self.slot, key(self.mm), key(mm)) {
            carrick_fatal!(
                "kernel::mm_occupancy",
                "switched a slot from an MM it did not run"
            );
        }
        port.mm = mm;
        port.fence = Arc::clone(fence);
        self.mm = mm;
    }

    /// Occupy `slot` for a test executor whose vCPU is registered in
    /// `registry` under `tid`.
    #[cfg(any(test, feature = "test-support"))]
    pub fn install_registered_for_test(
        slot: ExecutionSlot,
        mm: MmId,
        fence: &MmFence,
        registry: Arc<dyn carrick_hal::VcpuRegistry>,
        tid: carrick_hal::ThreadId,
    ) -> Result<Self, MmOccupancyError> {
        Self::install(slot, mm, fence, PauseEndpoint::Registered { registry, tid })
    }
}

impl Drop for MmOccupancy {
    fn drop(&mut self) {
        let mut state = PORTS[self.slot.index()].lock();
        let own_port = state
            .running
            .as_ref()
            .is_some_and(|port| port.mm == self.mm);
        // The vCPU is out of the guest. In the zone's table EL1 may have
        // switched the word to another address space, or emptied it, since
        // the task was loaded; whatever it holds now ends with this stretch.
        let vacated = if is_host_table(self.table) {
            self.table.vacate(self.slot, key(self.mm))
        } else {
            self.table.vacate_any(self.slot);
            true
        };
        if !own_port || !vacated {
            carrick_fatal!(
                "kernel::mm_occupancy",
                "vacated slot {:?} did not run MM {:?}",
                self.slot,
                self.mm
            );
        }
        state.running = None;
        let waiters = std::mem::take(&mut state.waiters);
        drop(state);
        for waiter in waiters {
            if let Some(wake) = waiter.upgrade() {
                wake();
            }
        }
    }
}

/// The occupants of one MM at one instant, excluding the caller's own slot.
/// Taken after the MM's fence is raised: an executor that installs later
/// sees the fence before it can enter the guest (module docs), so this set
/// is everything a drain must wait for.
pub(crate) struct MmResidents {
    members: Vec<Resident>,
}

/// One vCPU a pause found running the MM.
struct Resident {
    endpoint: PauseEndpoint,
    /// For a zone slot: its shared word and the MM's key. Guest EL1 may move
    /// the vCPU off the MM without leaving the guest (to the maintenance
    /// root, or another space), and the executor behind the port may enter
    /// the guest again for other work (an idle wait, another task); with the
    /// MM's gate raised EL1 cannot put the MM back, so the vCPU runs the MM
    /// only while it is in the guest AND its word still names the MM.
    zone_word: Option<(&'static Occupancy, ExecutionSlot, u64)>,
}

impl Resident {
    fn host(endpoint: PauseEndpoint) -> Self {
        Self {
            endpoint,
            zone_word: None,
        }
    }

    fn zone(
        table: &'static Occupancy,
        slot: ExecutionSlot,
        mm: MmId,
        endpoint: PauseEndpoint,
    ) -> Self {
        Self {
            endpoint,
            zone_word: Some((table, slot, mm.raw())),
        }
    }

    fn runs_mm_in_guest(&self) -> bool {
        self.endpoint.is_in_guest()
            && self
                .zone_word
                .is_none_or(|(table, slot, mm)| table.running_raw(slot) == mm)
    }
}

/// Snapshot the occupants of `mm` under `fence`, except `except`: every
/// zone slot whose shared word names `mm` (whatever its executor loaded, or
/// none), and every host-table slot installed with exactly this MM and
/// fence.
pub(crate) fn residents(mm: MmId, fence: &MmFence, except: Option<ExecutionSlot>) -> MmResidents {
    let mut members = Vec::new();
    if let Some(zone) = zone_table() {
        zone.for_each_running(key(mm), |slot| {
            if Some(slot) == except {
                return;
            }
            if let Some(port) = PORTS[slot.index()].lock().running.as_ref() {
                members.push(Resident::zone(zone, slot, mm, port.endpoint.clone()));
            }
        });
    }
    HOST_TABLE.for_each_running(key(mm), |slot| {
        if Some(slot) == except {
            return;
        }
        if let Some(port) = PORTS[slot.index()].lock().running.as_ref()
            && port.mm == mm
            && Arc::ptr_eq(&port.fence, fence)
        {
            members.push(Resident::host(port.endpoint.clone()));
        }
    });
    MmResidents { members }
}

impl MmResidents {
    pub(crate) fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    pub(crate) fn len(&self) -> usize {
        self.members.len()
    }

    fn endpoints(&self) -> impl Iterator<Item = &PauseEndpoint> {
        self.members.iter().map(|resident| &resident.endpoint)
    }

    fn running_in_guest(&self) -> impl Iterator<Item = &PauseEndpoint> {
        self.members
            .iter()
            .filter(|resident| resident.runs_mm_in_guest())
            .map(|resident| &resident.endpoint)
    }

    #[cfg(test)]
    pub(crate) fn tids(&self) -> Vec<carrick_hal::ThreadId> {
        self.endpoints().map(PauseEndpoint::tid).collect()
    }

    pub(crate) fn any_in_guest(&self) -> bool {
        self.running_in_guest().next().is_some()
    }

    pub(crate) fn first_in_guest_tid(&self) -> Option<carrick_hal::ThreadId> {
        self.running_in_guest().next().map(PauseEndpoint::tid)
    }

    pub(crate) fn in_guest_tids(&self) -> Vec<carrick_hal::ThreadId> {
        self.running_in_guest().map(PauseEndpoint::tid).collect()
    }

    /// Watch every member for its leave-guest acknowledgement. All members,
    /// not only those in guest now: a member can enter transiently, see the
    /// fence and withdraw, and that withdrawal must wake a drain that read
    /// it in guest. A member may also (re-)register its vCPU during the
    /// drain; its registry then wakes the drain, which takes fresh watches.
    pub(crate) fn watch_leaves(
        &self,
        wake: &Arc<carrick_hal::GuestLeaveWake>,
    ) -> Vec<carrick_hal::GuestLeaveWatch> {
        self.endpoints()
            .map(|endpoint| endpoint.watch_leave(wake))
            .collect()
    }

    pub(crate) fn kick_all_in_guest(&self) {
        for endpoint in self.running_in_guest() {
            endpoint.kick_if_in_guest();
        }
    }
}

/// EL1 switches vCPUs between published address spaces itself; with
/// `CARRICK_EL1_MM_SWITCH=0` nothing is published, so a thread of another
/// process reaches a vCPU through that vCPU's executor, as in plan 1d.
fn switching_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var("CARRICK_EL1_MM_SWITCH").map_or(true, |value| value.trim() != "0")
    })
}

/// Serializes publication and freeing of address-space entries (the only
/// mutations of the table; EL1 only reads it).
static SPACES_LOCK: Mutex<()> = Mutex::new(());

/// One retained carrier's publication and cleanup venue. References returned
/// here must remain backed for the lifetime of this owner; a retired carrier
/// returns None. Physical providers supply this, never a host process registry.
///
/// # Safety
/// Every successful `region` call must name the same initialized allocations.
/// They must remain allocated until this owner is dropped, including after
/// `region` starts refusing a retired carrier. Shared mutation uses the ABI's
/// atomic/lock protocol. Publication mirrors retain this owner with their views.
pub unsafe trait AddressSpaceBacking: Send + Sync {
    fn region(&self) -> Option<AddressSpaceRegion<'_>>;
    fn settlement(&self) -> Option<Arc<dyn carrick_el1_abi::CowGrantSettlement>>;
}

pub struct AddressSpaceRegion<'a> {
    pub carrier: std::num::NonZeroU64,
    pub zone: &'a carrick_el1_abi::ZoneTables,
    pub reservations: &'a carrick_el1::memory::reservations::SharedReservations,
}

#[derive(Clone)]
struct SpaceTables {
    spaces: &'static AddressSpaces,
    occupancy: &'static Occupancy,
    zone: Option<&'static carrick_el1_abi::ZoneTables>,
    backing: Option<Arc<dyn AddressSpaceBacking>>,
}

impl SpaceTables {
    fn retained(backing: Arc<dyn AddressSpaceBacking>) -> Option<Self> {
        let region = backing.region()?;
        let zone = region.zone as *const carrick_el1_abi::ZoneTables;
        // SAFETY: every private SpaceTables clone retains backing, including
        // fence mirrors and publications. No table reference is exported.
        let zone = unsafe { &*zone };
        Some(Self {
            spaces: &zone.spaces,
            occupancy: &zone.occupancy,
            zone: Some(zone),
            backing: Some(backing),
        })
    }
    fn reservations(&self) -> Option<&carrick_el1::memory::reservations::SharedReservations> {
        match &self.backing {
            Some(backing) => backing.region().map(|region| region.reservations),
            None => carrick_el1::memory::reservations::shared_host(),
        }
    }
    fn settlement(&self) -> Option<Arc<dyn carrick_el1_abi::CowGrantSettlement>> {
        match &self.backing {
            Some(backing) => backing.settlement(),
            None => guest_cow_settlement(),
        }
    }

    fn release_venue(
        &self,
    ) -> Option<
        carrick_sched_core::spaces::notification::SpaceReleaseVenue<
            'static,
            carrick_el1_abi::Aarch64ParkedContext,
        >,
    > {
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
        self.zone.map(
            |zone| carrick_sched_core::spaces::notification::SpaceReleaseVenue {
                zone,
                waker: carrick_sched_core::Waker::Host,
                deliver: carrick_sched_core::spaces::notification::SpaceWakeDelivery::Function(
                    deliver,
                ),
            },
        )
    }
    fn free(&self, index: SpaceIndex) {
        if let Some(zone) = self.zone {
            let mm = core::num::NonZeroU64::new(self.spaces.key(index)).unwrap_or_else(|| {
                carrick_fatal!("kernel::mm_occupancy", "missing live retirement key")
            });
            zone.space_entry(mm)
                .unwrap_or_else(|| {
                    carrick_fatal!("kernel::mm_occupancy", "missing retiring entry membership")
                })
                .retire_entry(self.release_venue().unwrap_or_else(|| {
                    carrick_fatal!("kernel::mm_occupancy", "retirement requires release venue")
                }));
        } else {
            self.spaces.free(index);
        }
    }
    fn lower(&self, index: SpaceIndex) {
        if let Some(venue) = self.release_venue() {
            carrick_sched_core::spaces::notification::SpaceAccess::notified(venue).lower(index);
        } else {
            self.spaces.lower(index);
        }
    }
    fn open(&self, index: SpaceIndex) {
        if let Some(venue) = self.release_venue() {
            carrick_sched_core::spaces::notification::SpaceAccess::notified(venue).open(index);
        } else {
            self.spaces.open(index);
        }
    }
    /// Whether the tables are still there: a publication can outlive the VM
    /// whose EL1 region held the zone.
    fn live(&self) -> bool {
        if let Some(backing) = &self.backing {
            return backing
                .region()
                .is_some_and(|region| std::ptr::eq(&region.zone.spaces, self.spaces));
        }
        self.zone.is_none()
            || crate::el1_zone::zone().is_some_and(|zone| std::ptr::eq(&zone.spaces, self.spaces))
    }
}

/// The carrier's settlement of guest EL1 COW completions
/// ([`carrick_el1_abi::CowGrantSettlement`]). Installed once the carrier
/// maps its EL1 region; every host exclusion of a published MM's EL1 editor
/// in the zone runs it before the host touches that MM's translations or
/// frames, and the retirement of a published MM releases its pool records.
static GUEST_COW_SETTLEMENT: parking_lot::RwLock<
    Option<Arc<dyn carrick_el1_abi::CowGrantSettlement>>,
> = parking_lot::RwLock::new(None);

/// Install the carrier's guest COW settlement (replacing a previous one),
/// as row 7 of its carrier record decides: only a `GuestGrant` carrier
/// installs it. An unstamped or `HostOnly` record clears the global
/// fallback, so no host exclusion runs a settlement the carrier never
/// advertised. Returns whether the settlement is installed.
pub fn install_guest_cow_settlement(
    record: Option<carrick_core_abi::carrier_capabilities::CarrierCapabilities>,
    settlement: Arc<dyn carrick_el1_abi::CowGrantSettlement>,
) -> bool {
    let granted = record.is_some_and(|record| {
        record.cow_supply() == carrick_core_abi::carrier_capabilities::CowSupply::GuestGrant
    });
    *GUEST_COW_SETTLEMENT.write() = granted.then_some(settlement);
    granted
}

fn guest_cow_settlement() -> Option<Arc<dyn carrick_el1_abi::CowGrantSettlement>> {
    GUEST_COW_SETTLEMENT.read().clone()
}

/// Run right after the host excluded an MM's EL1 editor in `tables`: fold
/// every guest COW EL1 completed for the MM into the host authorities while
/// no EL1 editor can add another.
fn settle_excluded(tables: &SpaceTables, excluded: &carrick_sched_core::ExcludedEditor<'_>) {
    // Private (VM-free test) tables have no EL1 region; their tests install
    // a recording settlement to observe exactly when this runs.
    if tables.zone.is_none() && !cfg!(test) {
        return;
    }
    if let Some(settlement) = tables.settlement() {
        settlement.settle(excluded);
    }
}

/// An MM's fence copied into its published address space's gate.
struct SpaceGate {
    tables: SpaceTables,
    index: SpaceIndex,
}

impl carrick_thread::fork_quiesce::FenceMirror for SpaceGate {
    fn raise(&self) {
        if self.tables.live() {
            let excluded = self
                .tables
                .spaces
                .raise_and_wait_for_editor(self.index, core::hint::spin_loop);
            settle_excluded(&self.tables, &excluded);
        }
    }

    fn lower(&self) {
        if self.tables.live() {
            self.tables.lower(self.index);
        }
    }
}

/// Host stage-1 edit exclusion against guest EL1's editor of one MM. Guest
/// EL1 publishes, protects and retires leaves in the live tables under the
/// entry's editor token; a host edit racing it replays a stale descriptor
/// over the guest's store (a fork re-armed a freshly granted leaf back to
/// its retired shape). Raising the gate refuses new EL1 editors and waits for
/// an admitted one; EL1 then forwards the fault or syscall to the host.
pub struct El1EditorExclusion {
    excluded: carrick_sched_core::ExcludedEditor<'static>,
    tables: SpaceTables,
    index: SpaceIndex,
    key: u64,
    /// This thread's witness registration (`carrick_hal::el1_editor_exclusion`):
    /// while it is held, engine code on this thread may store to the MM's
    /// live descriptors itself. Released before the gate is lowered.
    held: Option<carrick_hal::el1_editor_exclusion::HeldEl1EditorExclusion>,
}

impl El1EditorExclusion {
    /// The typed proof this guard holds, for host work that must run
    /// without a concurrent EL1 editor of the MM.
    pub fn excluded(&self) -> &carrick_sched_core::ExcludedEditor<'_> {
        &self.excluded
    }
}

impl std::fmt::Debug for El1EditorExclusion {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("El1EditorExclusion")
            .field("key", &self.key)
            .field("index", &self.index)
            .finish()
    }
}

/// Exclude the guest EL1 editor of `mm` for the lifetime of the returned
/// guard. `None` when `mm` has no published address space (EL1 never edits
/// it).
pub fn exclude_el1_editor(mm: MmId) -> Option<El1EditorExclusion> {
    let zone = crate::el1_zone::zone()?;
    exclude_el1_editor_in(
        SpaceTables {
            spaces: &zone.spaces,
            occupancy: &zone.occupancy,
            zone: Some(zone),
            backing: None,
        },
        mm,
    )
}

fn exclude_el1_editor_in(tables: SpaceTables, mm: MmId) -> Option<El1EditorExclusion> {
    let key = mm.raw();
    let index = tables.spaces.find(key)?;
    let excluded = tables
        .spaces
        .raise_and_wait_for_editor(index, core::hint::spin_loop);
    settle_excluded(&tables, &excluded);
    let held = Some(carrick_hal::el1_editor_exclusion::HeldEl1EditorExclusion::register(&excluded));
    Some(El1EditorExclusion {
        excluded,
        tables,
        index,
        key,
        held,
    })
}

/// What [`settle_unsettled_guest_cow`] did for an MM.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuestCowSettlement {
    /// No completion was owed, or no published space names the MM.
    Nothing,
    /// The MM's completions were settled under this call's own exclusion.
    Settled,
    /// An admitted EL1 editor holds the MM: nothing was settled, and the
    /// gate this call raised is lowered again. The retained operation waits
    /// for that editor's release, which it observed before it asked.
    EditorHeld,
}

/// Settle `mm`'s guest COW completions now if `pool` holds any: exclude the
/// MM's EL1 editor, which settles them under the exclusion, and release it.
/// An answer to carrier work runs this for its requester's MM, so an
/// operation retained until its MM is settled (a fork arming its parent,
/// #2947) reruns after a settlement rather than after a bare
/// acknowledgement. It never waits for an admitted editor: the carrier
/// would spin in the answer for as long as a sibling held it. The fork
/// parks on that editor's release instead ([`GuestCowSettlement::EditorHeld`]).
pub fn settle_unsettled_guest_cow(
    pool: Option<&carrick_el1_abi::CowGrantPool>,
    mm: MmId,
) -> GuestCowSettlement {
    let Some(zone) = crate::el1_zone::zone() else {
        return GuestCowSettlement::Nothing;
    };
    settle_unsettled_guest_cow_in(
        SpaceTables {
            spaces: &zone.spaces,
            occupancy: &zone.occupancy,
            zone: Some(zone),
            backing: None,
        },
        pool,
        mm,
    )
}

fn settle_unsettled_guest_cow_in(
    tables: SpaceTables,
    pool: Option<&carrick_el1_abi::CowGrantPool>,
    mm: MmId,
) -> GuestCowSettlement {
    if !pool.is_some_and(|pool| pool.has_completions_for(mm.raw())) {
        return GuestCowSettlement::Nothing;
    }
    let key = mm.raw();
    let Some(index) = tables.spaces.find(key) else {
        return GuestCowSettlement::Nothing;
    };
    tables.spaces.raise(index);
    let Some(excluded) = tables.spaces.excluded_without_editor(index) else {
        carrick_thread::fork_quiesce::FenceMirror::lower(&SpaceGate { tables, index });
        return GuestCowSettlement::EditorHeld;
    };
    settle_excluded(&tables, &excluded);
    let held = Some(carrick_hal::el1_editor_exclusion::HeldEl1EditorExclusion::register(&excluded));
    drop(El1EditorExclusion {
        excluded,
        tables,
        index,
        key,
        held,
    });
    GuestCowSettlement::Settled
}

/// Run `f` under a proof that no EL1 editor of `mm` runs: `held` (the
/// caller's own exclusion), else the proof that no published space names
/// `mm`, else a fresh exclusion held for `f`'s duration. `None`: no proof
/// could be minted (`mm` has no key).
pub(crate) fn with_excluded_el1_editor<R>(
    mm: MmId,
    held: Option<&carrick_sched_core::ExcludedEditor<'_>>,
    f: impl FnOnce(&carrick_sched_core::ExcludedEditor<'_>) -> R,
) -> Option<R> {
    if let Some(excluded) = held {
        return Some(f(excluded));
    }
    let Some(zone) = crate::el1_zone::zone() else {
        // No EL1 zone, so no EL1 editor of any MM: an empty table proves
        // `mm` unpublished. Only VM-free hosts reach this.
        let spaces = Box::new(AddressSpaces::new());
        return spaces.unpublished(mm.raw()).map(|excluded| f(&excluded));
    };
    if let Some(excluded) = zone.spaces.unpublished(mm.raw()) {
        return Some(f(&excluded));
    }
    exclude_el1_editor(mm).map(|exclusion| f(exclusion.excluded()))
}

/// The exclusion core capture reads a paused MM under
/// ([`carrick_hal::core_read`]): the MM's published EL1 editor is excluded,
/// or no published space names the MM so no EL1 editor of it can exist.
pub enum CoreCaptureExclusion<'s> {
    /// The MM's gate is raised by this guard and no admitted editor remains.
    Published(El1EditorExclusion),
    /// No published space names the MM.
    Unpublished(carrick_sched_core::ExcludedEditor<'s>),
}

impl CoreCaptureExclusion<'_> {
    /// The typed proof a core read demands.
    pub fn excluded(&self) -> &carrick_sched_core::ExcludedEditor<'_> {
        match self {
            Self::Published(exclusion) => exclusion.excluded(),
            Self::Unpublished(excluded) => excluded,
        }
    }
}

/// Exclude `mm`'s EL1 editor for a core capture that already holds the MM's
/// page-table pause. The guard's gate raise nests inside the pause's (gates
/// are counted) and is lowered before it, so it never reopens the MM early.
/// A carrier without an EL1 zone publishes no space at all; the caller's
/// empty `no_zone` table then answers that no space names the MM. `None`
/// only for the null MM or a space published concurrently.
pub fn exclude_el1_editor_for_core_capture(
    mm: MmId,
    no_zone: &AddressSpaces,
) -> Option<CoreCaptureExclusion<'_>> {
    if let Some(exclusion) = exclude_el1_editor(mm) {
        return Some(CoreCaptureExclusion::Published(exclusion));
    }
    match crate::el1_zone::zone() {
        Some(zone) => zone.spaces.unpublished(mm.raw()),
        None => no_zone.unpublished(mm.raw()),
    }
    .map(CoreCaptureExclusion::Unpublished)
}

/// Test: mirror `fence` into the gate of `mm`'s space already published in
/// the calling thread's test zone, exactly as production publication binds
/// it, so a page-table pause of `mm` raises that gate. `false` when the zone
/// has no such space or the fence already has a mirror.
#[cfg(feature = "test-support")]
pub fn bind_test_zone_space_gate(mm: MmId, fence: &MmFence) -> bool {
    let Some(zone) = crate::el1_zone::zone() else {
        return false;
    };
    let Some(index) = zone.spaces.find(mm.raw()) else {
        return false;
    };
    fence.bind_mirror(Arc::new(SpaceGate {
        tables: SpaceTables {
            spaces: &zone.spaces,
            occupancy: &zone.occupancy,
            zone: Some(zone),
            backing: None,
        },
        index,
    }))
}

impl Drop for El1EditorExclusion {
    fn drop(&mut self) {
        drop(self.held.take());
        if self.tables.live() {
            self.tables.lower(self.index);
        }
    }
}

/// An address space guest EL1 may install on a vCPU itself (EL1 increment
/// 2, step 2), for as long as this lives and is not closed. Its gate in the
/// shared region follows the MM's fence ([`carrick_thread::fork_quiesce::PtQuiesce::bind_mirror`]),
/// so a page-table pause of the MM keeps EL1 from installing it exactly as
/// it keeps the MM's executors from entering, and the pause's occupancy scan
/// drains every vCPU EL1 installed it on before.
///
/// Dropping it (the MM's ASID retires) closes the gate for good, waits until
/// no vCPU in the guest has the space installed, and frees the entry: only
/// then may the ASID be invalidated for reuse, or a vCPU could still walk
/// the space's tables and cache translations under that ASID.
pub struct AddressSpacePublication {
    tables: SpaceTables,
    index: SpaceIndex,
    mm: MmId,
    fence: MmFence,
    reservation_provider:
        Option<Arc<dyn crate::dispatch::mem::el1_reservations::HostReservationProvider>>,
}

/// The initial MM's imported root while EL1 installation remains closed.
/// BIND authenticates this root before its owner venue is published; no EL1
/// executor can install it until one of these typed opening methods consumes
/// the publication.
pub struct UnpublishedInitialAddressSpace(AddressSpacePublication);
impl UnpublishedInitialAddressSpace {
    pub(crate) fn from_closed(publication: AddressSpacePublication) -> Self {
        Self(publication)
    }

    pub fn bind_token(
        &self,
        carrier: std::num::NonZeroU64,
    ) -> Option<carrick_el1_abi::PortalClosedRootBind> {
        let ttbr0 = self
            .0
            .tables
            .spaces
            .closed_root_identity(self.0.index, self.0.mm.raw())?;
        let mm = carrick_el1_abi::ReservationMm::new(self.0.mm.raw())?;
        // SAFETY: this value owns the unpublished slot above, and the exact
        // key/root/gate are rechecked immediately before minting the token.
        Some(unsafe {
            carrick_el1_abi::PortalClosedRootBind::from_unpublished_owner(carrier, mm, ttbr0)
        })
    }

    pub fn open_admitted(
        self,
        guard: &carrick_guest_mem::UserMemoryAdmissionGuard<'_>,
    ) -> Result<AddressSpacePublication, Self> {
        if guard
            .selection_handle()
            .is_none_or(|handle| handle.mm().raw() != self.0.mm.raw())
        {
            return Err(self);
        }
        self.0.tables.open(self.0.index);
        Ok(self.0)
    }

    /// A root refused by the owner selector retains the distinct legacy
    /// venue; its exact root facts were released before this opening.
    pub fn open_legacy(self) -> AddressSpacePublication {
        self.0.tables.open(self.0.index);
        self.0
    }
}

/// An exec successor has backing and a closed reservation root, but no
/// permission to enter EL0 or use the initial host BIND service. Its eventual
/// adoption belongs to the process owner; dropping it rolls back this root.
pub struct UnpublishedExecAddressSpace(AddressSpacePublication);
impl UnpublishedExecAddressSpace {
    pub fn mm(&self) -> MmId {
        self.0.mm
    }

    /// Import the prepared image's reservation facts into this closed MM.
    /// The caller retains physical backing separately; this does not install
    /// mappings or grant an execution lane permission to adopt the successor.
    pub fn import_image(
        self,
        layout: carrick_personality_linux::mm::LinuxReservationLayout,
        rows: impl IntoIterator<Item = carrick_core::mm::reservation::ImportedMapping>,
    ) -> Result<PreparedExecAddressSpace, (carrick_el1::memory::reservations::Refusal, Self)> {
        use carrick_el1::memory::reservations::{Refusal, RootReleaseVenue};
        let import = || {
            let backing = self.0.tables.backing.as_ref().ok_or(Refusal::Stale)?;
            let region = backing.region().ok_or(Refusal::Stale)?;
            let mm = carrick_el1_abi::ReservationMm::new(self.0.mm.raw()).ok_or(Refusal::Stale)?;
            let seal = |model: &mut carrick_el1::memory::reservations::Reservations<'_>| {
                if model.mm() != mm {
                    return Err(Refusal::Stale);
                }
                model.import_image(layout, rows, |_| {
                    Ok((layout.external_address_bytes, layout.external_data_bytes))
                })?;
                let incarnation =
                    std::num::NonZeroU64::new(model.incarnation().raw()).ok_or(Refusal::Stale)?;
                // SAFETY: this publication retains the exact closed root,
                // successfully admitted by the shared import above.
                Ok(unsafe {
                    carrick_el1_abi::El1MmHandle::from_admitted_owner(
                        region.carrier,
                        mm,
                        incarnation,
                    )
                })
            };
            match &self.0.reservation_provider {
                Some(provider) => {
                    let view = provider.prepare()?;
                    seal(&mut view.lock(mm, &carrick_el1::memory::reservations::NoRootWait)?)
                }
                None => {
                    let venue = RootReleaseVenue::new(
                        region.reservations,
                        self.0.tables.release_venue().ok_or(Refusal::Stale)?,
                    )?;
                    seal(&mut venue.lock(
                        self.0.index.index(),
                        mm,
                        &carrick_el1::memory::reservations::NoRootWait,
                    )?)
                }
            }
        };
        match import() {
            Ok(handle) => Ok(PreparedExecAddressSpace {
                publication: self,
                handle,
            }),
            Err(error) => Err((error, self)),
        }
    }
}

/// Imported reservation authority, still closed and unpublished to execution.
/// Only a future consuming process-owner exec proof may open this successor.
pub struct PreparedExecAddressSpace {
    publication: UnpublishedExecAddressSpace,
    handle: carrick_el1_abi::El1MmHandle,
}
impl PreparedExecAddressSpace {
    pub fn handle(&self) -> carrick_el1_abi::El1MmHandle {
        self.handle
    }
    pub fn mm(&self) -> MmId {
        self.publication.mm()
    }
}

/// A fork root exists for owner construction but is not installable by EL1.
/// Dropping this proof uses normal exact-MM publication retirement.
pub struct UnpublishedForkAddressSpace(AddressSpacePublication);
impl UnpublishedForkAddressSpace {
    pub fn mm(&self) -> MmId {
        self.0.mm
    }
    /// Consume only an exact admitted owner child; a stale result retains the
    /// closed publication for rollback and cannot make the child runnable.
    pub fn into_admitted_publication(
        self,
        child: carrick_el1_abi::El1MmHandle,
    ) -> Result<AddressSpacePublication, Self> {
        if child.mm().raw() != self.0.mm.raw() {
            return Err(self);
        }
        let Some(roots) = self.0.tables.reservations() else {
            return Err(self);
        };
        if self.0.tables.backing.as_ref().is_some_and(|backing| {
            backing
                .region()
                .is_none_or(|region| region.carrier != child.carrier())
        }) || !roots.admitted(self.0.index.index(), child.mm())
        {
            return Err(self);
        }
        let valid = self
            .0
            .tables
            .release_venue()
            .ok_or(carrick_el1::memory::reservations::Refusal::Stale)
            .and_then(|venue| {
                carrick_el1::memory::reservations::RootReleaseVenue::new(roots, venue)
            })
            .and_then(|venue| {
                venue.lock(
                    self.0.index.index(),
                    child.mm(),
                    &carrick_el1::memory::reservations::NoRootWait,
                )
            })
            .is_ok_and(|mut root| root.authenticate_fork_handle(child) && !root.fork_pending());
        if !valid {
            return Err(self);
        }
        self.0.tables.open(self.0.index);
        Ok(self.0)
    }
}

#[derive(Clone, Copy)]
enum PublicationAdmission {
    Open,
    OwnerForkClosed,
}

impl std::fmt::Debug for AddressSpacePublication {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AddressSpacePublication")
            .field("mm", &self.mm)
            .field("index", &self.index)
            .finish()
    }
}

/// `RLIMIT_AS` (capped by the container memory budget) and `RLIMIT_DATA`
/// soft limits in bytes, `u64::MAX` for infinity, as a reservation root
/// compares its whole mm against them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReservationLimits {
    pub address: u64,
    pub data: u64,
}

impl ReservationLimits {
    /// The soft limits, the address limit capped by `task`'s container budget.
    pub fn new(address_soft: u64, data_soft: u64, task: Option<&crate::kernel::TaskRef>) -> Self {
        let budget = task
            .and_then(|task| task.container().budget().cloned())
            .and_then(|budget| budget.max_memory_limit());
        Self {
            address: budget.map_or(address_soft, |max| address_soft.min(max)),
            data: data_soft,
        }
    }

    pub fn of_task(
        rlimits: &crate::kernel::RlimitSet,
        task: Option<&crate::kernel::TaskRef>,
    ) -> Self {
        Self::new(
            rlimits.get(carrick_abi::LinuxResource::As).rlim_cur,
            rlimits.get(carrick_abi::LinuxResource::Data).rlim_cur,
            task,
        )
    }
}

/// Whether `mm` has a published address space in this carrier's zone.
pub fn is_address_space_published(mm: MmId) -> bool {
    crate::el1_zone::zone().is_some_and(|zone| zone.spaces.find(mm.raw()).is_some())
}

/// Root admission and final settlement share this exact carrier authority.
pub struct ReservationRootPublication {
    pub limits: ReservationLimits,
    pub provider: Option<Arc<dyn crate::dispatch::mem::el1_reservations::HostReservationProvider>>,
}

/// Holds the existing publication owner from physical preparation through
/// normal root admission. The lock is never reacquired by its publication.
pub struct PreAdmissionGuard {
    tables: SpaceTables,
    mm: MmId,
    _serial: parking_lot::MutexGuard<'static, ()>,
}
// SAFETY: every publication of these tables takes SPACES_LOCK. This guard
// retains it through preparation, publication, admission and refusal cleanup.
unsafe impl carrick_hal::PreAdmissionOwner for PreAdmissionGuard {
    fn mm(&self) -> std::num::NonZeroU64 {
        std::num::NonZeroU64::new(self.mm.raw()).unwrap_or_else(|| {
            carrick_fatal!(
                "kernel::mm_occupancy",
                "pre-admission owner lost nonzero MM"
            )
        })
    }
    fn unpublished(&self) -> bool {
        self.tables.spaces.find(self.mm.raw()).is_none()
    }
}
impl PreAdmissionGuard {
    pub(crate) fn acquire_for_provider(
        mm: MmId,
        provider: Option<&Arc<dyn crate::dispatch::mem::el1_reservations::HostReservationProvider>>,
    ) -> Option<Self> {
        if !switching_enabled() {
            return None;
        }
        match provider {
            Some(provider) => Self::acquire_in(
                SpaceTables::retained(provider.address_space_backing()?)?,
                mm,
            ),
            None => Self::acquire(mm),
        }
    }
    pub(crate) fn acquire(mm: MmId) -> Option<Self> {
        if !switching_enabled() {
            return None;
        }
        let zone = crate::el1_zone::zone()?;
        Self::acquire_in(
            SpaceTables {
                spaces: &zone.spaces,
                occupancy: &zone.occupancy,
                zone: Some(zone),
                backing: None,
            },
            mm,
        )
    }
    fn acquire_in(tables: SpaceTables, mm: MmId) -> Option<Self> {
        let serial = SPACES_LOCK.lock();
        if mm.raw() == 0 || tables.spaces.find(mm.raw()).is_some() {
            return None;
        }
        Some(Self {
            tables,
            mm,
            _serial: serial,
        })
    }
    #[cfg(test)]
    pub(crate) fn for_test(
        spaces: &'static AddressSpaces,
        occupancy: &'static Occupancy,
        mm: MmId,
    ) -> Option<Self> {
        Self::acquire_in(
            SpaceTables {
                spaces,
                occupancy,
                zone: None,
                backing: None,
            },
            mm,
        )
    }
    pub fn permit(&self) -> Option<carrick_hal::PreAdmissionPermit<'_>> {
        carrick_hal::PreAdmissionPermit::new(self)
    }
    pub(crate) fn publish(
        &self,
        fence: &MmFence,
        ttbr0: u64,
        ttbr1: u64,
        brk_current: u64,
        mmap_next: u64,
        root: ReservationRootPublication,
    ) -> Option<AddressSpacePublication> {
        publish_in_held(
            self,
            fence,
            ttbr0,
            ttbr1,
            Anchors {
                brk_current,
                mmap_next,
                limits: root.limits,
                reservation_provider: root.provider,
            },
            PublicationAdmission::Open,
        )
    }
    pub(crate) fn publish_closed(
        &self,
        fence: &MmFence,
        ttbr0: u64,
        ttbr1: u64,
        brk_current: u64,
        mmap_next: u64,
        root: ReservationRootPublication,
    ) -> Option<AddressSpacePublication> {
        let publication = publish_in_held(
            self,
            fence,
            ttbr0,
            ttbr1,
            Anchors {
                brk_current,
                mmap_next,
                limits: root.limits,
                reservation_provider: root.provider,
            },
            PublicationAdmission::OwnerForkClosed,
        )?;
        if !self.tables.spaces.mark_initial_bindable(publication.index) {
            self.refuse(publication);
            return None;
        }
        Some(publication)
    }
    /// Refused admission removes the exact root while its original owner is
    /// still held. Suppress Drop's separate lock acquisition, then settle.
    pub(crate) fn refuse(&self, publication: AddressSpacePublication) {
        assert_eq!(publication.mm, self.mm);
        assert!(core::ptr::eq(publication.tables.spaces, self.tables.spaces));
        let _ = publication.fence.unbind_mirror();
        let publication = core::mem::ManuallyDrop::new(publication);
        publication.retire_reservations();
        self.tables.free(publication.index);
        // SAFETY: the remaining owned fields are released once; the custom
        // destructor's root cleanup was performed under this held guard.
        unsafe {
            drop(core::ptr::read(&publication.fence));
            drop(core::ptr::read(&publication.reservation_provider));
            drop(core::ptr::read(&publication.tables));
        }
    }
}

/// Publish an empty child root while keeping its installation gate closed.
/// Geometry and physical roots are bootstrap inputs; owner Fork supplies all
/// inherited reservations, protections, backing identities and real anchors.
#[allow(clippy::too_many_arguments)]
pub fn publish_closed_fork_address_space(
    mm: MmId,
    fence: &MmFence,
    ttbr0: u64,
    ttbr1: u64,
    brk_current: u64,
    mmap_next: u64,
    root: ReservationRootPublication,
) -> Option<UnpublishedForkAddressSpace> {
    let guard = PreAdmissionGuard::acquire_for_provider(mm, root.provider.as_ref())?;
    publish_in_held(
        &guard,
        fence,
        ttbr0,
        ttbr1,
        Anchors {
            brk_current,
            mmap_next,
            limits: root.limits,
            reservation_provider: root.provider,
        },
        PublicationAdmission::OwnerForkClosed,
    )
    .map(UnpublishedForkAddressSpace)
}

/// Publish a successor into an explicitly retained carrier, with neither
/// execution admission nor the initial BIND permission. Image preparation and
/// file I/O must finish before entering this short publication reservation.
#[allow(clippy::too_many_arguments)]
pub fn publish_closed_address_space_in(
    backing: Arc<dyn AddressSpaceBacking>,
    mm: MmId,
    fence: &MmFence,
    ttbr0: u64,
    ttbr1: u64,
    brk_current: u64,
    mmap_next: u64,
    root: ReservationRootPublication,
) -> Option<UnpublishedExecAddressSpace> {
    let guard = PreAdmissionGuard::acquire_in(SpaceTables::retained(backing)?, mm)?;
    publish_in_held(
        &guard,
        fence,
        ttbr0,
        ttbr1,
        Anchors {
            brk_current,
            mmap_next,
            limits: root.limits,
            reservation_provider: root.provider,
        },
        PublicationAdmission::OwnerForkClosed,
    )
    .map(UnpublishedExecAddressSpace)
}

/// Publish `mm`, whose translation roots are `ttbr0`/`ttbr1`, with initial
/// `brk_current` and `mmap_next` layout anchors for guest EL1 to install and
/// the publishing process's `limits` for its reservation root.
pub fn publish_address_space_with_layout(
    mm: MmId,
    fence: &MmFence,
    ttbr0: u64,
    ttbr1: u64,
    brk_current: u64,
    mmap_next: u64,
    root: ReservationRootPublication,
) -> Option<AddressSpacePublication> {
    let guard = PreAdmissionGuard::acquire_for_provider(mm, root.provider.as_ref())?;
    publish_in_held(
        &guard,
        fence,
        ttbr0,
        ttbr1,
        Anchors {
            brk_current,
            mmap_next,
            limits: root.limits,
            reservation_provider: root.provider,
        },
        PublicationAdmission::Open,
    )
}

#[cfg_attr(not(test), allow(dead_code))]
fn publish_in(
    tables: SpaceTables,
    mm: MmId,
    fence: &MmFence,
    ttbr0: u64,
    ttbr1: u64,
) -> Option<AddressSpacePublication> {
    publish_in_with_layout(
        tables,
        mm,
        fence,
        ttbr0,
        ttbr1,
        Anchors {
            brk_current: 0,
            mmap_next: 0,
            limits: ReservationLimits {
                address: u64::MAX,
                data: u64::MAX,
            },
            reservation_provider: None,
        },
    )
}

/// Initial layout anchors and limits a publication installs.
struct Anchors {
    brk_current: u64,
    mmap_next: u64,
    limits: ReservationLimits,
    reservation_provider:
        Option<Arc<dyn crate::dispatch::mem::el1_reservations::HostReservationProvider>>,
}

fn publish_in_with_layout(
    tables: SpaceTables,
    mm: MmId,
    fence: &MmFence,
    ttbr0: u64,
    ttbr1: u64,
    anchors: Anchors,
) -> Option<AddressSpacePublication> {
    let guard = PreAdmissionGuard::acquire_in(tables, mm)?;
    publish_in_held(
        &guard,
        fence,
        ttbr0,
        ttbr1,
        anchors,
        PublicationAdmission::Open,
    )
}

fn publish_in_held(
    guard: &PreAdmissionGuard,
    fence: &MmFence,
    ttbr0: u64,
    ttbr1: u64,
    anchors: Anchors,
    admission: PublicationAdmission,
) -> Option<AddressSpacePublication> {
    let tables = guard.tables.clone();
    let mm = guard.mm;
    let Anchors {
        brk_current,
        mmap_next,
        limits,
        reservation_provider,
    } = anchors;
    if let (Some(backing), Some(provider)) = (&tables.backing, &reservation_provider) {
        let expected = backing.region()?;
        let selected = provider.address_space_backing()?;
        let selected = selected.region()?;
        if expected.carrier != selected.carrier
            || !std::ptr::eq(expected.zone, selected.zone)
            || !std::ptr::eq(expected.reservations, selected.reservations)
        {
            return None;
        }
    }
    let spaces = tables.spaces;
    if spaces.find(mm.raw()).is_some() {
        crate::probes::hvpatch_el1_root_prepublish(mm.raw(), 5);
        return None;
    }
    let index = spaces
        .publish_closed_with_layout(mm.raw(), ttbr0, ttbr1, brk_current, mmap_next)
        .or_else(|| {
            crate::probes::hvpatch_el1_root_prepublish(mm.raw(), 6);
            None
        })?;
    // Install the relocatable reservation root in this same slot while the MM
    // gate is closed. The dispatcher imports exact VMAs/limits before T2 opts
    // into reservation decisions; an unimported root refuses guest service.
    if tables.zone.is_some() {
        use carrick_el1::memory::reservations::Layout;
        use carrick_el1_abi::{ReservationMm, ReservationRange};
        let installed = (|| {
            let heap_base = carrick_mem::memory::LINUX_HEAP_BASE;
            let arena_base = carrick_mem::memory::LINUX_MMAP_BASE;
            tables
                .reservations()?
                .publish(
                    index.index(),
                    ReservationMm::new(mm.raw())?,
                    Layout {
                        heap: ReservationRange::new(
                            heap_base,
                            heap_base + carrick_mem::memory::LINUX_HEAP_SIZE,
                        )?,
                        arena: ReservationRange::new(
                            arena_base,
                            arena_base + carrick_mem::memory::LINUX_MMAP_SIZE_MAX,
                        )?,
                        brk: if brk_current == 0 {
                            heap_base
                        } else {
                            brk_current
                        },
                        address_limit: limits.address,
                        data_limit: limits.data,
                        external_address_bytes: 0,
                        external_data_bytes: 0,
                    },
                )
                .ok()
        })();
        if installed.is_none() {
            crate::probes::hvpatch_el1_root_prepublish(mm.raw(), 7);
            tables.free(index);
            return None;
        }
    }
    // Bound while closed: a pause in force now raises the gate before it
    // opens, and every later pause raises it before its occupancy scan.
    if !fence.bind_mirror(Arc::new(SpaceGate {
        tables: tables.clone(),
        index,
    })) {
        crate::probes::hvpatch_el1_root_prepublish(mm.raw(), 8);
        retire_reservation_root(&tables, index, mm, reservation_provider.as_ref());
        tables.free(index);
        return None;
    }
    if matches!(admission, PublicationAdmission::Open) {
        tables.open(index);
    }
    crate::probes::hvpatch_el1_root_prepublish(mm.raw(), 9);
    Some(AddressSpacePublication {
        tables,
        index,
        mm,
        fence: Arc::clone(fence),
        reservation_provider,
    })
}

impl carrick_core::mm::retirement::AddressPublication for AddressSpacePublication {
    fn retire_reservations(&self) {
        AddressSpacePublication::retire_reservations(self);
    }
}

impl AddressSpacePublication {
    /// Final-MM settlement, after closing/draining the published address space.
    /// Idempotent so publication rollback and the final Drop use the same path.
    pub fn retire_reservations(&self) {
        if !self.tables.live() {
            return;
        }
        self.close();
        drain_space(self.tables.occupancy, self.mm);
        retire_reservation_root(
            &self.tables,
            self.index,
            self.mm,
            self.reservation_provider.as_ref(),
        );
    }
    /// The owed returns this host-served root leaves behind when it retires
    /// ([`retire_reservation_root`]): its slots stay owed until the host
    /// venue released the MM's frames. Take it before the publication drops.
    pub fn retired_returns(&self) -> Option<RetiredHostReturns> {
        self.tables.zone.is_some().then(|| RetiredHostReturns {
            tables: self.tables.clone(),
            mm: self.mm,
        })
    }
    /// No EL1 install of the space from now on (its ASID starts retiring).
    pub fn close(&self) {
        if self.tables.live() {
            self.tables
                .spaces
                .close_and_wait_for_editor(self.index, core::hint::spin_loop);
        }
    }

    pub fn mm(&self) -> MmId {
        self.mm
    }
}

/// [`publish_address_space_with_layout`] into private tables (VM-free tests).
#[cfg(test)]
fn publish_for_test(
    spaces: &'static AddressSpaces,
    occupancy: &'static Occupancy,
    mm: MmId,
    fence: &MmFence,
    ttbr: u64,
) -> Option<AddressSpacePublication> {
    publish_in(
        SpaceTables {
            spaces,
            occupancy,
            zone: None,
            backing: None,
        },
        mm,
        fence,
        ttbr,
        ttbr,
    )
}

impl Drop for AddressSpacePublication {
    fn drop(&mut self) {
        let _ = self.fence.unbind_mirror();
        if !self.tables.live() {
            return;
        }
        let excluded = self
            .tables
            .spaces
            .close_and_wait_for_editor(self.index, core::hint::spin_loop);
        // The MM is gone: its guest COW grants and unsettled completions
        // retire with its inventory; only their pool records remain to free.
        if self.tables.zone.is_some()
            && let Some(settlement) = self.tables.settlement()
        {
            settlement.release(&excluded);
        }
        drain_space(self.tables.occupancy, self.mm);
        retire_reservation_root(
            &self.tables,
            self.index,
            self.mm,
            self.reservation_provider.as_ref(),
        );
        let _serial = SPACES_LOCK.lock();
        self.tables.free(self.index);
    }
}

/// The owed returns a retired host-served root left in its shared table,
/// keyed by its never-reused MM. The host venue's release of the MM's frames
/// (its whole-MM inventory retirement, at exit or exec) is the only thing
/// that frees them ([`Self::settle`]).
pub struct RetiredHostReturns {
    tables: SpaceTables,
    mm: MmId,
}

impl std::fmt::Debug for RetiredHostReturns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RetiredHostReturns")
            .field("mm", &self.mm)
            .finish_non_exhaustive()
    }
}

impl RetiredHostReturns {
    /// After the publication dropped (no entry names the MM) and the host
    /// venue's release of the MM's frames finished with `released`: mint
    /// the MM's release receipt and free every return its retired root still
    /// owes. A failed release mints nothing (`Busy`): the returns stay owed
    /// for a later successful release.
    pub fn settle(&self, released: bool) -> Result<usize, carrick_el1_abi::Refusal> {
        use carrick_el1_abi::{MmReleaseReceipt, Refusal, RetiredReturns};
        let table = self.tables.reservations().ok_or(Refusal::Stale)?;
        let absent = self
            .tables
            .spaces
            .unpublished(self.mm.raw())
            .ok_or(Refusal::Busy)?;
        let receipt = MmReleaseReceipt::released(&absent, |_| released).ok_or(Refusal::Busy)?;
        table.settle_whole_mm(receipt)
    }
}

fn retire_reservation_root(
    tables: &SpaceTables,
    index: carrick_sched_core::SpaceIndex,
    mm: MmId,
    provider: Option<&Arc<dyn crate::dispatch::mem::el1_reservations::HostReservationProvider>>,
) {
    if tables.zone.is_none() {
        return;
    }
    use carrick_el1::memory::reservations::Refusal;
    let Some(table) = tables.reservations() else {
        return;
    };
    let Some(key) = carrick_el1_abi::ReservationMm::new(mm.raw()) else {
        return;
    };
    // The space is closed and drained: EL1 journals no return again. The
    // owed extents stay owed under the retired key until the MM's frames
    // retire with its own inventory ([`RetiredHostReturns::settle`]).
    let settled = match provider {
        Some(provider) => provider.prepare().and_then(|view| {
            view.lock(key, &carrick_el1::memory::reservations::NoRootWait)?
                .retire_final()
        }),
        None => tables
            .release_venue()
            .ok_or(Refusal::Stale)
            .and_then(|venue| {
                carrick_el1::memory::reservations::RootReleaseVenue::new(table, venue)
            })
            .and_then(|venue| {
                venue.lock(
                    index.index(),
                    key,
                    &carrick_el1::memory::reservations::NoRootWait,
                )
            })
            .and_then(|root| root.retire_final()),
    };
    match settled {
        Ok(_) | Err(Refusal::Stale) => {}
        Err(_) => carrick_fatal!(
            "kernel::mm_occupancy",
            "reservation authority remains busy at final MM settlement"
        ),
    }
}

/// After closing `mm`'s gate: wait until no vCPU in the guest has `mm`
/// installed in the zone's table, kicking each that does. A vCPU EL1 put on
/// `mm` before the close is in the scan (it published its word before it
/// read the gate); one out of the guest installs another root before it
/// runs again.
fn drain_space(occupancy: &'static Occupancy, mm: MmId) {
    loop {
        let mut members = Vec::new();
        occupancy.for_each_running(key(mm), |slot| {
            if let Some(port) = PORTS[slot.index()].lock().running.as_ref() {
                members.push(Resident::zone(occupancy, slot, mm, port.endpoint.clone()));
            }
        });
        let residents = MmResidents { members };
        if !residents.any_in_guest() {
            return;
        }
        let wake = carrick_hal::GuestLeaveWake::new();
        let seen = wake.generation();
        let _watches = residents.watch_leaves(&wake);
        if !residents.any_in_guest() {
            return;
        }
        residents.kick_all_in_guest();
        wake.wait_past(seen);
    }
}

/// A foreign COW changed `mm`'s translations while it was paused: the next
/// EL1 install of its address space invalidates its ASID first (the host's
/// own entries service the publication separately).
pub fn note_foreign_cow(mm: MmId) {
    if let Some(zone) = crate::el1_zone::zone()
        && let Some(index) = zone.spaces.find(mm.raw())
    {
        zone.spaces.note_cow(index);
    }
}

/// Publish the carrier's maintenance root, the translation root a vCPU runs
/// with no address space installed; EL1 switches between address spaces
/// through it.
pub fn publish_idle_root(ttbr: u64) {
    if let Some(zone) = crate::el1_zone::zone()
        && zone.spaces.idle_ttbr() != ttbr
    {
        zone.spaces.set_idle_ttbr(ttbr);
    }
}

/// Kick every vCPU running `mm` (under `fence`) except `except`, whatever
/// thread its executor loaded: a thread EL1 switched onto another process's
/// vCPU is reached through the vCPU it runs on. Returns how many were kicked.
pub fn kick_running(mm: MmId, fence: &MmFence, except: Option<ExecutionSlot>) -> usize {
    let residents = residents(mm, fence, except);
    for endpoint in residents.endpoints() {
        endpoint.kick();
    }
    residents.len()
}

/// Whether any vCPU runs `mm` (under `fence`).
pub fn is_running_anywhere(mm: MmId, fence: &MmFence) -> bool {
    !residents(mm, fence, None).is_empty()
}

/// Occupied slots of `mm` under `fence`, for the fixed-width probe ABI and
/// tests.
#[cfg(any(test, feature = "test-support"))]
pub fn occupant_count_for_probe(mm: MmId, fence: &MmFence) -> i32 {
    i32::try_from(residents(mm, fence, None).len()).unwrap_or(i32::MAX)
}

#[cfg(test)]
mod tests;
