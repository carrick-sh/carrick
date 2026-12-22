//! Production single-process runner over [`SoftAarch64Engine`] and
//! [`carrick_kernel::dispatch::SyscallDispatcher`].
//!
//! Loads an AArch64 static or dynamic ELF into an [`AddressSpace`], brings up
//! [`SoftAarch64Vmm`] (`Aarch64EngineCore<SoftAarch64Vmm>`), binds the EL1
//! kernel and IPC descriptor-table windows for slot 0, and serves every
//! forwarded `HVC #2` syscall through production `SyscallDispatcher` and
//! `carrick-personality-linux` without fixture syscall replies.

use std::borrow::Cow;
use std::num::NonZeroU64;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use carrick_aarch64::{Aarch64Vcpu as _, Aarch64Vmm as _};
use carrick_el1_abi::{
    Counters, CurrentTask, EL1_CURRENT_TASKS_OFFSET, EL1_MM_PORTAL_OFFSET, El1TaskId, HomeRest,
    HomeRetention, IpcWindow, MmPortalSlots, RetainedHome, SignalFrameCustody, SlotId,
    SnapshotGeneration, clear_current_task_record, get_el1_region_host_ptr, ipc_table_map_host,
    record_el1_region_host_ptr, record_ipc_window_host,
};
use carrick_guest_arch::ContextGeneration;
use carrick_guest_mem::GuestMemory;
use carrick_hal::{InGuestFlag, ThreadedEngine, TrapError, VcpuRegistry};
use carrick_kernel::compat::CompatReporter;
use carrick_kernel::dispatch::carrier_lifecycle::CarrierLifecycleMappings;
use carrick_kernel::dispatch::carrier_loop::{
    LoadedThread, PendingNativeFault, ResidentSlotLoaded, ResidentSlotThread,
    SingleCarrierHandbackWait, StoppedSlotBackend, StoppedSlotLoad, StoppedSlotRefusal,
    SynchronousFaultDelivery, ZoneExitSettlement, ZoneSlotDriver, ZoneStopCause, check_exit_space,
    classify_synchronous_fault, deliver_synchronous_fault_to_owner,
    enter_mm_executor_then_register, publish_leased_first_address_space,
    publish_resident_zone_slot, publish_stopped_zone_slot,
    resolve_host_first_touch_with_owner_wait, run_guest, settle_pending_native_synchronous_fault,
    settle_zone_exit, take_settled_native_fault_verdict,
};
use carrick_kernel::dispatch::mem::el1_reservations::CarrierReservations;
use carrick_kernel::dispatch::{
    CarrierBridges, MmExecutorParticipation, SyscallDispatcher, boot_private_file_backings,
};
use carrick_kernel::el1_delegation::{
    clear_el1_region_host_ptr, publish_current_task, recall_all_delegated, revalidate_current_task,
    settle_el1_boundary_for,
};
use carrick_kernel::el1_zone::{
    GuestSchedulerScope, SharedFutexZoneScope, SlotKickerRegistration, register_handback_publisher,
    register_slot_kicker,
};
use carrick_kernel::kernel::continuation::ipc::{host_window_backing, publish_file_table};
use carrick_kernel::kernel::exec_transaction::{
    core_file_mappings_from_address_space, proc_maps_from_address_space,
};
use carrick_kernel::kernel::identity_page::stamp_identity_page;
use carrick_kernel::kernel::{
    FrameInventorySnapshot, Kernel, VmaSummary, execution_slot_for_current_thread,
    is_default_ignore_signal, is_default_stop_signal, publish_idle_root,
};
use carrick_mem::linux_abi::{
    LINUX_AT_HWCAP2, LINUX_AT_NULL, LinuxAarch64Hwcap, syscall::lookup_aarch64,
};
use carrick_mem::memory::{AddressSpace, El1IrqMode, LINUX_EL1_KERNEL_BASE, LINUX_EL1_KERNEL_SIZE};
use carrick_softcpu_aarch64::GUEST_CPU_PROFILE;
use carrick_softcpu_aarch64::dispatch::SpawnExecutor;
use carrick_vfs::rootfs::RootFs;

use crate::HostBlockRunner;
use crate::facade::{GUEST_PAGE_BYTES, SoftAarch64Engine, SoftAarch64Vmm, SoftRetainedMetadata};

/// Host signal glue for the soft AArch64 runner: binds `carrick-signal-linux`
/// pending sets and pump wakeups without installing a host kick signal handler
/// (the soft runner kicks via `SoftKickHandle`).
pub struct SoftSignalGlue;

impl carrick_signal_linux::HostSignalGlue for SoftSignalGlue {
    fn kick_signal() -> i32 {
        #[cfg(target_os = "linux")]
        {
            libc::SIGRTMIN()
        }
        #[cfg(not(target_os = "linux"))]
        {
            30
        }
    }

    fn host_to_linux(host_signum: i32) -> i32 {
        host_signum
    }

    fn linux_to_host(linux_signum: i32) -> i32 {
        linux_signum
    }

    fn is_claimed(linux_signum: i32) -> bool {
        matches!(
            linux_signum,
            carrick_abi::LINUX_SIGHUP
                | carrick_abi::LINUX_SIGINT
                | carrick_abi::LINUX_SIGQUIT
                | carrick_abi::LINUX_SIGTERM
                | carrick_abi::LINUX_SIGCHLD
                | carrick_abi::LINUX_SIGPIPE
        ) || linux_signum == Self::kick_signal()
            || linux_signum == Self::nudge_signum()
    }

    fn poke() {
        #[cfg(not(target_os = "macos"))]
        carrick_hal::signal_pump::poke();
    }

    fn install_kick_handler() {}
}

/// The soft carrier's dispatcher bridges: the soft signal glue, and the
/// timer bridge every product carrier hands its dispatchers
/// ([`carrick_hal::KickerGuestTimers`], as `carrick_runtime::platform_bridges`
/// does), so an interval or POSIX timer arms and fires on soft A64 as it
/// does on KVM and soft x86 (#3631 L2b-2).
pub(crate) fn soft_bridges() -> CarrierBridges {
    CarrierBridges {
        host_signal: Arc::new(carrick_hal::host_signal_bridge::GenericHostSignalBridge::<
            SoftSignalGlue,
        >::new()),
        timers: Arc::new(carrick_hal::KickerGuestTimers::default()),
    }
}

/// Parameters for launching one single-process AArch64 guest through the
/// production kernel dispatcher.
pub struct SoftSingleProcessConfig<'a> {
    pub elf_bytes: &'a [u8],
    pub executable_path: &'a str,
    pub argv: Vec<Vec<u8>>,
    pub envp: Vec<Vec<u8>>,
    pub rootfs_dir: Option<&'a Path>,
    /// A writable host directory layered over `rootfs_dir` as the upper;
    /// `None` keeps the upper in memory.
    pub upper_dir: Option<&'a Path>,
    pub workdir: Option<&'a str>,
    pub el1_elf_override: Option<&'a [u8]>,
    pub max_syscalls: usize,
    /// Stdio routing for [`boot_soft_root`] (`carrick debug soft-run` uses
    /// [`carrick_kernel::dispatch::StdioMode::Inherit`] to stream stdout/stderr
    /// live; tests default to `Captured`). Ignored by
    /// [`boot_soft_root_with_dispatcher`], which keeps the prepared
    /// dispatcher's stdio sink.
    pub stdio: carrick_kernel::dispatch::StdioMode,
}

impl<'a> SoftSingleProcessConfig<'a> {
    #[must_use]
    pub fn new(elf_bytes: &'a [u8], executable_path: &'a str) -> Self {
        Self {
            elf_bytes,
            executable_path,
            argv: vec![executable_path.as_bytes().to_vec()],
            envp: Vec::new(),
            rootfs_dir: None,
            upper_dir: None,
            workdir: None,
            el1_elf_override: None,
            max_syscalls: 4096,
            stdio: carrick_kernel::dispatch::StdioMode::Captured,
        }
    }

    fn stack_argv(&self) -> Cow<'_, [Vec<u8>]> {
        if self.argv.is_empty() {
            Cow::Owned(vec![self.executable_path.as_bytes().to_vec()])
        } else {
            Cow::Borrowed(&self.argv)
        }
    }
}

/// Per-reply census of forwarded `HVC #2` syscall completions, recorded at the
/// completion boundary by whichever production responder answered the mailbox.
/// The runner has no fixture responder: every reply is one of these sources.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Hvc2ReplyCensus {
    /// Served in ring by the EL1 image and completed at the boundary.
    pub ring_completed: u64,
    /// Answered by the production `SyscallDispatcher`.
    pub kernel_dispatched: u64,
    /// Refused by this runner with counted `ENOSYS`; also in `counted_enosys`.
    pub runner_refused: u64,
}

impl Hvc2ReplyCensus {
    /// Every reply the runner completed, whatever its source.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.ring_completed + self.kernel_dispatched + self.runner_refused
    }
}

/// Terminal synchronous EL0 fault lowered to Linux default signal death when
/// neither first-touch nor stale-stage-1 fault resolution applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoftFaultTermination {
    pub signum: i32,
    pub si_code: i32,
    pub fault_addr: u64,
    /// The faulting PC, when the host took the exception itself.
    pub elr: Option<u64>,
    /// The exception's syndrome, when the host took it itself.
    pub syndrome: Option<u64>,
}

impl SoftFaultTermination {
    /// The fault whose default action the ring's signal owner took for the
    /// thread of `control`, taken off the slot the owner left it in.
    pub fn settled_in_ring(control: &carrick_el1_abi::ThreadControlSlot) -> Option<Self> {
        take_settled_native_fault_verdict(control).map(|(signum, si_code, fault_addr)| Self {
            signum,
            si_code,
            fault_addr,
            elr: None,
            syndrome: None,
        })
    }
}

/// Namespace IDs attached to the launched soft root task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoftRootNamespaces {
    pub net: carrick_kernel::namespace::NsId,
    pub uts: carrick_kernel::namespace::NsId,
    pub pid: Option<carrick_kernel::namespace::NsId>,
}

/// Outcome and post-exit inspection handle for the soft A64 executor pool.
pub struct SoftProcessRun<X = HostBlockRunner>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub syscalls_dispatched: u64,
    pub reply_census: Hvc2ReplyCensus,
    pub terminating_fault: Option<SoftFaultTermination>,
    /// The authenticated owner whose settled terminal ended this run.
    pub terminal_owner: Option<SoftTerminalOwner>,
    /// `(aarch64_nr, syscall_name, count)` refused with `ENOSYS` in EL1 ring or host dispatch.
    pub counted_enosys: Vec<(u64, &'static str, u64)>,
    pub vmas: Vec<VmaSummary>,
    pub frame_inventory: FrameInventorySnapshot,
    pub root_namespaces: SoftRootNamespaces,
    pub engine: SoftAarch64Engine<X>,
}

static SOFT_CARRIER_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Returned when a second soft AArch64 single-process carrier attempts to run
/// concurrently in the same host process while the process-global EL1 aperture
/// and IPC window are already bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoftCarrierActiveError;

impl core::fmt::Display for SoftCarrierActiveError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a soft AArch64 single-process carrier is already active in this host process")
    }
}

impl std::error::Error for SoftCarrierActiveError {}

struct SoftCarrierLease;

impl SoftCarrierLease {
    fn try_acquire() -> Result<Self, SoftCarrierActiveError> {
        SOFT_CARRIER_ACTIVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Self)
            .map_err(|_| SoftCarrierActiveError)
    }
}

impl Drop for SoftCarrierLease {
    fn drop(&mut self) {
        SOFT_CARRIER_ACTIVE.store(false, Ordering::Release);
    }
}

struct El1ApertureScope {
    el1_host_ptr: usize,
    /// The root's retained lifecycle mappings. They retire after slot 0's
    /// publication clears and before the aperture is unpublished.
    lifecycle: Option<CarrierLifecycleMappings<SoftRetainedMetadata>>,
    _lease: SoftCarrierLease,
}

impl Drop for El1ApertureScope {
    fn drop(&mut self) {
        if self.el1_host_ptr != 0 {
            if get_el1_region_host_ptr() == self.el1_host_ptr {
                recall_all_delegated();
                clear_current_task_record(0);
                record_ipc_window_host(None);
            }
            drop(self.lifecycle.take());
            // The ABI compare-clear only withdraws the pointer. The kernel
            // retirement also releases every open-lifetime key before a new
            // soft carrier can publish its own region. Otherwise a late
            // recall worker uses the successor's open-file table.
            if get_el1_region_host_ptr() == self.el1_host_ptr {
                clear_el1_region_host_ptr();
            }
        }
    }
}

/// The soft carrier's one execution slot: mailbox slot 0, its single vCPU.
const SOFT_ZONE_SLOT: SlotId = SlotId::new(0);
/// The zone driver identity of the soft carrier's only executor.
const SOFT_ZONE_DRIVER: ZoneSlotDriver = ZoneSlotDriver::new(NonZeroU64::MIN);

/// The soft carrier's in-guest zone for one run, set up the way an HVF
/// executor sets up its first load: the guest scheduler on, the slot kicker
/// registered, the root executor admitted and registered, its vCPU slot
/// occupied and published, and the root's address space BOUND for EL1 to
/// install itself. Everything is carrier-scoped and leaves with this value.
pub struct SoftZone {
    /// The root's address space, open for EL1. Dropped first: it waits for
    /// no vCPU to have the space installed, then retires its entry.
    publication: Option<carrick_kernel::kernel::AddressSpacePublication>,
    participation: Option<MmExecutorParticipation>,
    registry: Arc<dyn VcpuRegistry>,
    tid: carrick_hal::ThreadId,
    mm: carrick_kernel::kernel::MmId,
    /// The root address space's `TTBR0_EL1` (stage-1 root GPA + the root's ASID),
    /// retained so host first-touch fault supply can edit the root page tables
    /// even when EL1 left the idle vCPU on the maintenance root.
    lease_ttbr0: u64,
    /// Guest CPU this slot is currently bound to (`Some(0)` by default on the
    /// single-seat soft carrier; updated by `SoftA64Seat::note_bound_cpu`
    /// before each load and idle entry so `ZoneTables::queued_on_cpu` sees
    /// slot 0's queue demand, #4141).
    bound_cpu: Option<carrick_hal::GuestCpuId>,
    in_guest: InGuestFlag,
    /// The zone was closed: its slot left, its space retired.
    closed: bool,
    /// Global guest COW settlement installed for this carrier while the zone is
    /// live, cleared on close after `publication` retirement releases the root.
    cow_settlement: Option<Arc<dyn carrick_el1_abi::CowGrantSettlement>>,
    _kicker: SlotKickerRegistration,
    _scheduler: GuestSchedulerScope,
    _shared_futex_zone: SharedFutexZoneScope,
    /// The run root's thread, and who schedules it.
    root: carrick_kernel::kernel::ThreadKey,
    root_home: SoftRootHome,
    /// The root is the thread loaded on the slot.
    root_loaded: bool,
}

/// Who schedules the run root (#4258): what its next load on the seat passes
/// the slot publication, read off the slot at each of the root's exits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoftRootHome {
    /// No process entry has registered the root yet.
    Unregistered,
    /// The ring, on this record: every load switches it in.
    Registered(carrick_el1_abi::RecordRef),
    /// The host: the root's admission committed no ring thread stock.
    HostScheduled,
    /// Nobody: the root thread exited in ring, and its process lives on.
    Retired,
}

impl SoftRootHome {
    /// What the root's next load publishes. `None`: the host schedules it.
    const fn retention(self) -> Option<HomeRetention> {
        match self {
            Self::Unregistered => Some(HomeRetention::FirstRegistration),
            Self::Registered(record) => Some(HomeRetention::Registered(record)),
            Self::HostScheduled | Self::Retired => None,
        }
    }

    /// The root's home after an exit that left `retained` on the slot it was
    /// loaded on.
    const fn after_exit(self, retained: RetainedHome) -> Self {
        match (retained, self) {
            (RetainedHome::Record(record), _) => Self::Registered(record),
            (RetainedHome::AwaitingRegistration, _) => Self::Unregistered,
            (RetainedHome::None, Self::Unregistered) => Self::HostScheduled,
            (RetainedHome::None, Self::Registered(_)) => Self::Retired,
            (RetainedHome::None, settled) => settled,
        }
    }

    /// Whether the ring schedules the root while it is loaded, so the ring
    /// retires it too: a group's exit takes a registered root at its next
    /// selection, and one that already left has nothing for the host to end.
    const fn retires_in_ring(self) -> bool {
        match self {
            Self::Registered(_) | Self::Retired => true,
            Self::Unregistered | Self::HostScheduled => false,
        }
    }
}

/// Whose exit a settled soft vCPU exit is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoftZoneExit {
    /// The loaded thread's own: a syscall, fault or kick of its thread.
    Root,
    /// EL1's idle exit, with the loaded thread parked in the zone on its
    /// record `own`: the exit carries no call of the thread's.
    Parked { own: carrick_el1_abi::RecordId },
    /// EL1's idle exit after the loaded root left its living process by a raw
    /// `exit` served in ring: no thread is loaded any more.
    Retired,
    /// EL1 requeued the loaded thread on `own` (e.g. a host-work doorbell or
    /// preemption interrupted it before or during a call).
    Requeued { own: carrick_el1_abi::RecordId },
    /// EL1 switched another thread `current` onto slot 0 while the loaded
    /// thread parked on `own`, and `current` exited to the host.
    Switched {
        current: carrick_el1_abi::RecordId,
        own: Option<carrick_el1_abi::RecordId>,
    },
}

fn stopped_slot_refused(at: &str, refusal: StoppedSlotRefusal<String>) -> String {
    match refusal {
        StoppedSlotRefusal::Backend(error) => error,
        StoppedSlotRefusal::Held(held) => {
            format!("soft zone slot 0 still held threads at {at}: {held}")
        }
        StoppedSlotRefusal::RetainedHome(retention, refusal) => {
            format!("soft zone slot 0 refused home retention {retention:?} at {at}: {refusal:?}")
        }
    }
}

/// The soft mechanics of the stopped-slot publication: its vCPU's own SGI
/// target (affinity 0) and the one executor's driver role.
struct SoftStoppedSlot;

impl StoppedSlotBackend for SoftStoppedSlot {
    type Error = String;

    fn reschedule_target(&mut self) -> Result<u64, String> {
        Ok(carrick_guest_arch::sgi_target_of(0))
    }

    /// The soft carrier's one executor drives only slot 0: there is no
    /// slot it drove before to leave.
    fn prepare_driver(&mut self, _slot: SlotId, _driver: ZoneSlotDriver) -> Result<(), String> {
        Ok(())
    }
}

impl SoftZone {
    /// The EL1 zone slot this zone's one vCPU leases: the slot whose guest
    /// scheduler holds the root's records while the zone schedules it.
    pub const fn slot(&self) -> SlotId {
        SOFT_ZONE_SLOT
    }

    /// The root process's `TTBR0_EL1` value (stage-1 base GPA + the root's ASID).
    pub const fn root_ttbr0(&self) -> u64 {
        self.lease_ttbr0
    }

    /// Update the guest CPU published on slot 0 at the next load or idle entry
    /// (mirrors `HvpatchPersistentExecutor::note_bound_cpu`, #4141).
    pub fn set_bound_cpu(&mut self, cpu: Option<carrick_hal::GuestCpuId>) {
        self.bound_cpu = cpu;
    }

    /// Start the zone for the booted `root` on `engine`'s one slot.
    pub fn start<X>(
        engine: &mut SoftAarch64Engine<X>,
        dispatcher: &SyscallDispatcher,
        root: &carrick_kernel::kernel::KernelContext,
    ) -> Result<Self, String>
    where
        X: SpawnExecutor + Send + 'static,
        X::Error: core::fmt::Debug,
    {
        // The root runs under its own ASID, so EL1 can switch this vCPU
        // between the root's space and the maintenance root (ASID 0). It
        // comes from the carrier's one allocator, which the fork stock hands
        // every child's ASID from, so no child ever shares the root's.
        let root_asid = {
            use carrick_aarch64::Aarch64Vmm as _;
            engine
                .vm()
                .carrier_asid_allocator()
                .ok_or_else(|| "the soft carrier has no ASID allocator".to_owned())?
                .allocate()
                .map_err(|e| format!("allocate the soft root's ASID: {e:?}"))?
        };
        engine
            .configure_process_asid(root_asid.raw())
            .map_err(|e| format!("configure the soft root's ASID: {e}"))?;
        let lease_ttbr0 = engine
            .vcpu()
            .get_sys_reg(carrick_hal::SysReg::Ttbr0)
            .map_err(|e| format!("read the soft root's TTBR0: {e}"))?;
        // The soft vCPU has a GIC CPU interface and an EL1 virtual timer,
        // the interrupts the in-guest scheduler needs.
        let scheduler = GuestSchedulerScope::enable(true);
        let shared_futex_zone = SharedFutexZoneScope::enable(true);
        let kick = engine.kick_handle();
        let kicker = register_slot_kicker(Box::new(move |slot, wake| {
            use carrick_kernel::el1_zone::SlotWake;
            if slot == SOFT_ZONE_SLOT {
                match wake {
                    SlotWake::HostWork => carrick_hal::VcpuKick::kick(&kick),
                    SlotWake::Reschedule => kick.reschedule(),
                }
            }
        }));
        let carrier_root = engine
            .vm()
            .carrier_maintenance_root()
            .map_err(|e| format!("soft carrier maintenance root: {e}"))?;
        publish_idle_root(carrier_root.raw());

        let registry = engine.vm().fresh_fork_kicker();
        let tid = root.thread().registry_id();
        let in_guest = InGuestFlag::for_guest_thread();
        let slot = execution_slot_for_current_thread(Some(SOFT_ZONE_SLOT.index()))
            .map_err(|e| format!("soft root execution slot: {e}"))?;
        let (mut participation, enrollment) = enter_mm_executor_then_register(
            dispatcher,
            Some(Arc::clone(root.thread())),
            Arc::clone(&registry),
            tid,
            slot,
            || {
                registry.subscribe_register(
                    tid,
                    Box::new(engine.kick_handle()),
                    &in_guest,
                    Arc::new(|| {}),
                )
            },
        )
        .map_err(|e| format!("admit the soft root executor: {e}"))?;
        let mm = root.shared().mm().id();
        let mut zone = Self {
            publication: None,
            participation: None,
            registry,
            tid,
            mm,
            lease_ttbr0,
            bound_cpu: Some(carrick_hal::GuestCpuId::new(0)),
            in_guest,
            closed: false,
            cow_settlement: None,
            _kicker: kicker,
            _scheduler: scheduler,
            _shared_futex_zone: shared_futex_zone,
            root: root.thread().key(),
            root_home: SoftRootHome::Unregistered,
            root_loaded: false,
        };
        if let Ok(retained) = engine.vm().retained_metadata()
            && let Some(settlement) =
                carrick_kernel::dispatch::mem::el1_reservations::CarrierReservationAccess::guest_cow_settlement(
                    &retained,
                )
            && carrick_kernel::kernel::mm_occupancy::install_guest_cow_settlement(
                carrick_el1_abi::zone_tables()
                    .and_then(carrick_el1_abi::ZoneTables::carrier_capabilities),
                Arc::clone(&settlement),
            )
        {
            zone.cow_settlement = Some(settlement);
        }
        // The soft carrier runs one thread: nothing can freeze its
        // registration.
        if !matches!(
            enrollment,
            carrick_hal::VcpuRegistrationEnrollment::Registered
        ) {
            return Err("the soft root's vCPU registration is frozen".to_owned());
        }
        participation
            .occupy_slot(slot)
            .map_err(|e| format!("occupy the soft root's slot: {e}"))?;
        // The host schedules this load: the seat's own load of the root opts
        // in to residency.
        publish_stopped_zone_slot(
            StoppedSlotLoad {
                slot: SOFT_ZONE_SLOT,
                driver: SOFT_ZONE_DRIVER,
                mm,
                serial: root.thread().key().serial,
                bound_cpu: zone.bound_cpu,
                affinity: root.thread().control_slot().affinity_source(),
            },
            &mut SoftStoppedSlot,
        )
        .map_err(|refusal| stopped_slot_refused("the zone's start", refusal))?;
        zone.publication =
            publish_leased_first_address_space(dispatcher, &mut participation, engine, lease_ttbr0)
                .map_err(|e| format!("BIND the soft root's address space: {e}"))?;
        zone.participation = Some(participation);
        if zone.publication.is_none() {
            return Err("the soft root's address space was not BOUND".to_owned());
        }
        Ok(zone)
    }

    /// Run the root's vCPU in the zone: the slot is in the guest, and the
    /// root's executor registration reads in-guest, for exactly the run.
    pub fn run_guest<R>(
        &self,
        thread: &carrick_kernel::kernel::Thread,
        run: impl FnOnce() -> R,
    ) -> R {
        let zone = carrick_kernel::el1_zone::zone().map(|zone| (zone, SOFT_ZONE_SLOT));
        self.in_guest.enter_guest();
        let result = run_guest(Some(thread), zone, run);
        self.in_guest.leave_guest();
        result
    }

    /// Settle slot 0 at a vCPU exit, as an HVF executor does
    /// ([`settle_zone_exit`]).
    pub fn settle_exit(&mut self) -> Result<SoftZoneExit, String> {
        self.settle_exit_for_stop(ZoneStopCause::Running)
    }

    /// Settle slot 0 at a vCPU exit that stopped for `cause`, and check that
    /// the slot holds the exiting thread's address space
    /// ([`check_exit_space`]).
    pub fn settle_exit_for_stop(&mut self, cause: ZoneStopCause) -> Result<SoftZoneExit, String> {
        let Some(zone) = carrick_kernel::el1_zone::zone() else {
            return Err("the soft carrier's zone turned off under its run".to_owned());
        };
        let settlement = settle_zone_exit(zone, SOFT_ZONE_SLOT);
        if self.root_loaded {
            self.root_home = self
                .root_home
                .after_exit(zone.slot(SOFT_ZONE_SLOT).retained_home());
        }
        let mm = self.mm.raw();
        let loaded = if self.loaded_root_retired() {
            LoadedThread::RetiredInRing { mm }
        } else {
            LoadedThread::Live { mm }
        };
        check_exit_space(zone, SOFT_ZONE_SLOT, settlement, loaded, cause)
            .map_err(|foreign| foreign.to_string())?;
        Ok(match settlement {
            // The root exited in ring under its own load and nothing else is on
            // the vCPU: EL1 is idle, as it is with the root parked.
            ZoneExitSettlement::Held {
                current: None,
                own: None,
            } if self.loaded_root_retired() => SoftZoneExit::Retired,
            ZoneExitSettlement::Released
            | ZoneExitSettlement::Resident
            | ZoneExitSettlement::Held {
                current: None,
                own: None,
            } => SoftZoneExit::Root,
            ZoneExitSettlement::Held {
                current: None,
                own: Some(own),
            } => SoftZoneExit::Parked { own },
            ZoneExitSettlement::Requeued { own } => SoftZoneExit::Requeued { own },
            ZoneExitSettlement::Held {
                current: Some(current),
                own,
            } => SoftZoneExit::Switched { current, own },
        })
    }

    /// The loaded thread is the run root, and it left its living process by a
    /// raw `exit` served in ring: the slot runs only the members it left.
    pub fn loaded_root_retired(&self) -> bool {
        self.root_loaded && self.root_home == SoftRootHome::Retired
    }

    /// The loaded thread is the run root, and the ring ends it: its closing
    /// group's exit request is not the host's to serve.
    fn loaded_retires_in_ring(&self) -> bool {
        self.root_loaded && self.root_home.retires_in_ring()
    }

    /// Serve an idle exit EL1 took with the root parked in the zone: settle
    /// the host work it left for, then return the vCPU to the idle entry.
    /// EL1 keeps the root's wait (and its deadline on this slot's timer) and
    /// runs the root again when the wait ends; the root's next exit is an
    /// ordinary one.
    pub fn serve_idle_exit<X>(
        &self,
        engine: &mut SoftAarch64Engine<X>,
        dispatcher: &SyscallDispatcher,
    ) -> Result<(), String>
    where
        X: SpawnExecutor + Send + 'static,
        X::Error: core::fmt::Debug,
    {
        self.settle_idle_host_work(dispatcher);
        let Some(zone) = carrick_kernel::el1_zone::zone() else {
            return Err("the soft carrier's zone turned off under its idle entry".to_owned());
        };
        if let Some(current) = zone.slot(SOFT_ZONE_SLOT).current() {
            return Err(format!(
                "refusing to return the soft vCPU to idle with {current:?} still on slot 0"
            ));
        }
        if zone.installed_space(SOFT_ZONE_SLOT) != 0 {
            use carrick_aarch64::{Aarch64Vcpu as _, Aarch64Vmm as _};
            // Mirror `carrick-el1::sched::leave_space` (#1100): move the vCPU
            // to the maintenance root before releasing the slot's occupancy
            // word so the next switch-in never sees a kept word over the
            // maintenance root (`SwitchInStaleRoot`).
            let idle = engine
                .vm()
                .carrier_maintenance_root()
                .map_err(|e| format!("read the soft maintenance root: {e}"))?
                .raw();
            engine
                .vcpu_mut()
                .set_sys_reg(carrick_hal::SysReg::Ttbr0, idle)
                .map_err(|e| format!("switch soft TTBR0 to maintenance root: {e}"))?;
            engine
                .vcpu_mut()
                .set_sys_reg(carrick_hal::SysReg::Ttbr1, idle)
                .map_err(|e| format!("switch soft TTBR1 to maintenance root: {e}"))?;
            // Whichever space left, open or retiring, nothing on ARM waits
            // for this absence: a retired space drains at the next exec, fork
            // or exit (`RETIRED_SPACES`).
            let _ = zone.release_space(SOFT_ZONE_SLOT);
        }
        let frame = carrick_el1_abi::prepare_idle_frame(SOFT_ZONE_SLOT.index())
            .ok_or("the soft idle entry has no EL1 region")?;
        engine
            .enter_idle_entry(frame)
            .map_err(|e| format!("return the soft vCPU to the idle entry: {e}"))
    }

    /// Settle the EL1 boundary and host work EL1 left its idle loop for on the
    /// zone's slot, consuming any stale `ServedBoundary` from an earlier
    /// ring-served syscall (mirroring HVF `zone.rs`).
    pub fn settle_idle_host_work(&self, dispatcher: &SyscallDispatcher) {
        let _ = settle_el1_boundary_for(SOFT_ZONE_SLOT.index(), dispatcher);
    }

    /// Wait in EL1's idle loop on the zone's slot while the executor holds
    /// no task: the pool's idle peer, as an HVF executor waits in the guest.
    /// A wake of a thread the guest schedules is a service record in EL1's
    /// run queue, never a host queue row; only a vCPU in the idle loop sees
    /// it (EL1 leaves the loop for the host) and only the slot's kick
    /// reaches it. The slot keeps its task record (the soft carrier runs
    /// one root, which the next load restores in full); only the frame is
    /// the idle entry's. `run` enters the vCPU through the executor's armed
    /// kick.
    pub fn run_idle<X, R>(
        &self,
        engine: &mut SoftAarch64Engine<X>,
        run: impl FnOnce(&mut SoftAarch64Engine<X>) -> R,
    ) -> Result<R, String>
    where
        X: SpawnExecutor + Send + 'static,
        X::Error: core::fmt::Debug,
    {
        let Some(zone) = carrick_kernel::el1_zone::zone() else {
            return Err("the soft carrier's zone turned off under its idle wait".to_owned());
        };
        let installed = zone.installed_space(SOFT_ZONE_SLOT);
        if installed != 0 {
            return Err(format!(
                "refusing to enter the soft idle loop with space {installed:#x} still installed on slot 0"
            ));
        }
        self.publish_idle_slot(zone);
        let frame = carrick_el1_abi::prepare_idle_frame(SOFT_ZONE_SLOT.index())
            .ok_or("the soft idle entry has no EL1 region")?;
        engine
            .enter_idle_entry(frame)
            .map_err(|e| format!("enter the soft vCPU's idle entry: {e}"))?;
        self.in_guest.enter_guest();
        let result = run_guest(None, Some((zone, SOFT_ZONE_SLOT)), || run(engine));
        self.in_guest.leave_guest();
        Ok(result)
    }

    /// Settle slot 0 after an idle wait ([`Self::run_idle`]): returns `Ok(None)`
    /// when the slot stayed idle with no space installed, or `Ok(Some(switched))`
    /// when EL1 switched a runnable thread onto the idle slot and that thread
    /// exited to the host (the caller hands it back via shared
    /// `zone::handback_switched_current` for adoption).
    pub fn settle_idle_exit(&self) -> Result<Option<carrick_el1_abi::RecordId>, String> {
        let Some(zone) = carrick_kernel::el1_zone::zone() else {
            return Err("the soft carrier's zone turned off under its idle wait".to_owned());
        };
        let installed = zone.installed_space(SOFT_ZONE_SLOT);
        match settle_zone_exit(zone, SOFT_ZONE_SLOT) {
            ZoneExitSettlement::Released | ZoneExitSettlement::Held { current: None, .. }
                if installed == 0 =>
            {
                Ok(None)
            }
            ZoneExitSettlement::Held {
                current: Some(switched),
                own: None,
            } => Ok(Some(switched)),
            other => Err(format!(
                "the soft idle slot settled into {other:?} with space {installed:#x} installed"
            )),
        }
    }

    /// Settle the loaded `thread`, which EL1 parked on its record `own`,
    /// into a host zone wait: the record stops being slot 0's home, so the
    /// slot is free for another thread's load, and a deadline the slot's
    /// timer kept for the park is the host's to keep (`until` converts the
    /// virtual count to what is left of it). Returns the record, the park's
    /// sequence and its remaining time (`None`: untimed).
    pub fn settle_parked(
        &self,
        thread: &carrick_kernel::kernel::Thread,
        own: carrick_el1_abi::RecordId,
        until: impl FnOnce(u64) -> Option<std::time::Duration>,
    ) -> Result<(u32, Option<std::time::Duration>), String> {
        let Some(zone) = carrick_kernel::el1_zone::zone() else {
            return Err("the soft carrier's zone turned off under a parked thread".to_owned());
        };
        let affinity = thread.affinity().words()[0];
        Ok(match zone.unhome(SOFT_ZONE_SLOT, own, affinity) {
            Some((seq, deadline)) => (
                seq,
                Some(until(deadline).ok_or_else(|| {
                    format!(
                        "the parked thread's deadline {deadline:#x} is outside the soft counter"
                    )
                })?),
            ),
            None => (0, None),
        })
    }

    /// Close the zone in order: the root's address space retires, its
    /// executor leaves its slot and registry, and slot 0 is left undriven.
    /// The root's executor participation in its address space, the one
    /// every dispatch on the root's slot goes through.
    pub fn participation_mut(&mut self) -> Option<&mut MmExecutorParticipation> {
        self.participation.as_mut()
    }

    /// Publish slot 0 as carrying no loaded host task (`mm = 0`), mirroring
    /// `HvpatchPersistentExecutor::wait_in_guest`: any queued host-owned record
    /// on slot 0 is then recognized as needing its executor (`needs_executor`)
    /// so `probe_zone_runnable` takes and adopts it instead of looping in EL1's
    /// idle entry.
    fn publish_idle_slot(&self, zone: &carrick_el1_abi::ZoneTables) {
        let passes = carrick_el1_abi::OwedPasses::new();
        zone.publish_slot(
            SOFT_ZONE_SLOT,
            0,
            self.bound_cpu.map(carrick_hal::GuestCpuId::as_u32),
            0,
            &passes,
        );
        passes.deliver(carrick_kernel::el1_zone::resched_slot);
        carrick_el1_abi::publish_zone_identity(SOFT_ZONE_SLOT.index(), 0, 0);
    }

    /// The shared carrier unloaded the stopped task from this seat. Keep its
    /// MM admission, release slot 0's occupancy, bring a resident root to
    /// rest (the answer), and publish `mm = 0` so queued host-owned siblings
    /// are adopted before the idle peer enters.
    pub fn vacate_task_slot(&mut self) -> HomeRest {
        if let Some(participation) = self.participation.as_mut() {
            participation.vacate_slot();
        }
        self.root_loaded = false;
        let Some(zone) = carrick_kernel::el1_zone::zone() else {
            return HomeRest::None;
        };
        let rest = zone.rest_home(SOFT_ZONE_SLOT);
        self.publish_idle_slot(zone);
        rest
    }

    /// The shared carrier is loading `thread` after the idle peer vacated the
    /// slot. Re-occupy and republish it before guest entry: the run root as
    /// the ring's own thread ([`SoftRootHome`]), any other as the host's.
    pub fn occupy_task_slot(
        &mut self,
        thread: &carrick_kernel::kernel::Thread,
        generation: carrick_kernel::kernel::objects::ExecutionGeneration,
        file_table: u64,
    ) -> Result<ResidentSlotLoaded, String> {
        let slot = execution_slot_for_current_thread(Some(SOFT_ZONE_SLOT.index()))
            .map_err(|error| format!("soft root reload slot: {error}"))?;
        let participation = self
            .participation
            .as_mut()
            .ok_or("the soft zone lost its MM executor participation")?;
        participation
            .occupy_slot(slot)
            .map_err(|error| format!("reoccupy the soft root's slot: {error}"))?;
        self.root_loaded = thread.key() == self.root;
        let lifecycle = thread.control_lease().lifecycle();
        let load = StoppedSlotLoad {
            slot: SOFT_ZONE_SLOT,
            driver: SOFT_ZONE_DRIVER,
            mm: self.mm,
            serial: thread.key().serial,
            bound_cpu: self.bound_cpu,
            affinity: thread.control_slot().affinity_source(),
        };
        let retention = self
            .root_loaded
            .then(|| self.root_home.retention())
            .flatten();
        match retention {
            Some(retention) => publish_resident_zone_slot(
                load,
                ResidentSlotThread {
                    retention,
                    tid: El1TaskId::from_linux_tid(thread.key().tid.raw()),
                    generation,
                    file_table,
                    lifecycle_page: &lifecycle,
                },
                &mut SoftStoppedSlot,
            ),
            None => publish_stopped_zone_slot(load, &mut SoftStoppedSlot)
                .map(|()| ResidentSlotLoaded::Runs),
        }
        .map_err(|refusal| stopped_slot_refused("a task load", refusal))
    }

    pub fn close(&mut self) -> Result<(), String> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        drop(self.publication.take());
        drop(self.participation.take());
        if let Some(settlement) = self.cow_settlement.take() {
            carrick_kernel::kernel::mm_occupancy::install_guest_cow_settlement(None, settlement);
        }
        self.registry.unregister(self.tid);
        carrick_kernel::el1_zone::leave_slot(SOFT_ZONE_SLOT, SOFT_ZONE_DRIVER.raw(), None)
            .map_err(|refused| format!("soft zone slot 0 refused to leave: {refused}"))
    }
}

impl Drop for SoftZone {
    fn drop(&mut self) {
        // An unwinding or failed run: the refusal has no one to report to.
        let _ = self.close();
    }
}

/// Patch `AT_HWCAP2` in the initial stack region to match [`GUEST_CPU_PROFILE`]
/// (`AT_HWCAP` is masked up front via [`AddressSpace::without_auxv_hwcap`]),
/// returning the serialized auxv bytes.
fn patch_stack_auxv_hwcap2(image: &mut AddressSpace) -> Result<Vec<u8>, String> {
    let Some(sp) = image.initial_stack_pointer() else {
        return Ok(image.linux_auxv_image().to_vec());
    };
    let stack_idx = image
        .regions()
        .iter()
        .position(|r| sp >= r.start && sp < r.end)
        .ok_or_else(|| format!("initial SP {sp:#x} outside AddressSpace regions"))?;
    let region_start = image.regions()[stack_idx].start;
    let bytes = image
        .region_bytes_mut(stack_idx)
        .ok_or_else(|| "missing stack region bytes".to_owned())?;

    let sp_off =
        usize::try_from(sp - region_start).map_err(|_| "initial SP offset overflow".to_owned())?;
    let read_u64_at = |buf: &[u8], off: usize| -> Result<u64, String> {
        let slice = buf
            .get(off..off.saturating_add(8))
            .ok_or_else(|| format!("initial stack auxv truncated at offset {off:#x}"))?;
        let mut word = [0u8; 8];
        word.copy_from_slice(slice);
        Ok(u64::from_le_bytes(word))
    };

    let argc = usize::try_from(read_u64_at(bytes, sp_off)?)
        .map_err(|_| "initial stack argc overflow".to_owned())?;
    // Skip argc + argv[0..argc] + NULL.
    let mut cursor = sp_off
        .checked_add((1usize.saturating_add(argc).saturating_add(1)).saturating_mul(8))
        .ok_or_else(|| "initial stack argv cursor overflow".to_owned())?;
    // Skip envp until NULL.
    loop {
        let env_ptr = read_u64_at(bytes, cursor)?;
        cursor = cursor
            .checked_add(8)
            .ok_or_else(|| "initial stack envp cursor overflow".to_owned())?;
        if env_ptr == 0 {
            break;
        }
    }

    let auxv_start = cursor;
    let hwcap2 = GUEST_CPU_PROFILE.hwcap2().bits();
    loop {
        let tag = read_u64_at(bytes, cursor)?;
        let val_off = cursor
            .checked_add(8)
            .ok_or_else(|| "initial stack auxv val offset overflow".to_owned())?;
        if tag == LINUX_AT_HWCAP2 {
            bytes[val_off..val_off + 8].copy_from_slice(&hwcap2.to_le_bytes());
        }
        cursor = cursor
            .checked_add(16)
            .ok_or_else(|| "initial stack auxv cursor overflow".to_owned())?;
        if tag == LINUX_AT_NULL {
            break;
        }
    }
    Ok(bytes[auxv_start..cursor].to_vec())
}

/// One per-ordinal EL1 counter slice from [`Counters`], sampled through typed
/// `&AtomicU64` loads (never raw `read_gpa` byte copies).
fn sample_el1_counter_slice<X>(
    engine: &SoftAarch64Engine<X>,
    select: impl FnOnce(&Counters) -> &[core::sync::atomic::AtomicU64],
) -> Option<Vec<u64>>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    engine.backend().with_el1_counters(|counters| {
        select(counters)
            .iter()
            .map(|word| word.load(Ordering::Relaxed))
            .collect()
    })
}

/// The nonzero `(aarch64_nr, syscall_name, count)` entries of `counts`.
fn named_counts(counts: impl Iterator<Item = u64>) -> Vec<(u64, &'static str, u64)> {
    counts
        .enumerate()
        .filter(|&(_, count)| count != 0)
        .map(|(nr, count)| {
            let nr = nr as u64;
            (
                nr,
                lookup_aarch64(nr).map_or("unknown", |call| call.name),
                count,
            )
        })
        .collect()
}

/// Sample counted `ENOSYS` refusals from `EL1_COUNTERS_BASE` (`refused` + `venue_refused`).
pub fn sample_el1_counted_enosys<X>(engine: &SoftAarch64Engine<X>) -> Vec<(u64, &'static str, u64)>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    let (Some(ring), Some(venue)) = (
        sample_el1_counter_slice(engine, |counters| &counters.refused[..512]),
        sample_el1_counter_slice(engine, |counters| &counters.venue_refused[..512]),
    ) else {
        return Vec::new();
    };
    named_counts(
        ring.into_iter()
            .zip(venue)
            .map(|(ring, venue)| ring.saturating_add(venue)),
    )
}

/// Sample the nonzero EL1 lifecycle decline and refusal counts
/// (`Counters::lifecycle_declines`), such as a thread clone refused for want
/// of an executor (#3352).
pub fn sample_el1_lifecycle_declines<X>(
    engine: &SoftAarch64Engine<X>,
) -> Vec<(carrick_el1_abi::LifecycleDecline, u64)>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    use carrick_el1_abi::LifecycleDecline;

    let Some(counts) = sample_el1_counter_slice(engine, |counters| &counters.lifecycle_declines)
    else {
        return Vec::new();
    };
    LifecycleDecline::ALL
        .into_iter()
        .zip(counts)
        .filter(|&(_, count)| count != 0)
        .collect()
}

/// The soft carrier's census of a stalled run, read from the host's mapping
/// of the EL1 region without stopping the vCPU: what slot 0 of the zone
/// holds, the zone's event counters, and EL1's served and forwarded counts
/// of the thread calls with its lifecycle declines. Every word is an
/// atomic. The caller holds the carrier, so the region is mapped; with no
/// region recorded the census is empty.
pub fn soft_stall_census() -> String {
    use std::fmt::Write as _;
    use std::sync::atomic::Ordering::Relaxed;

    let mut census = String::new();
    let _ = writeln!(
        census,
        "host_uptime_ns: {}",
        carrick_host::clock::host_clock_uptime_ns(),
    );
    if let Some(zone) = carrick_el1_abi::zone_tables() {
        let slot = zone.slot(SOFT_ZONE_SLOT);
        let _ = writeln!(
            census,
            "slot 0: current {:?}, host record {:?}, runnable head {:?}, queued {}, timer_cval {}, queued_since {}, installed space {:#x}, pending host work {}",
            slot.current(),
            slot.host_record(),
            zone.runnable_head(SOFT_ZONE_SLOT),
            slot.queued(),
            slot.timer_cval(),
            slot.queued_since(),
            zone.installed_space(SOFT_ZONE_SLOT),
            carrick_el1_abi::peek_pending_host_work(SOFT_ZONE_SLOT),
        );
        let _ = zone.write_census(&mut census);
        if let Some(region) =
            carrick_el1_abi::ipc_window_host().and_then(|window| window.attach().ok())
        {
            let _ = carrick_el1_abi::ipc::write_ipc_wait_census(zone, &region, &mut census);
            let _ = region.write_host_wake_census(&mut census);
        }
        let _ = carrick_el1_abi::write_current_task_census(&mut census);
        let records: Vec<_> = (1u32..=8)
            .filter_map(carrick_el1_abi::RecordId::from_raw)
            .map(|id| {
                let rec = zone.record(id);
                let ident = rec.identity();
                let claim = rec.claim();
                let ctx_pc = if matches!(
                    claim,
                    carrick_el1_abi::Claim::Queued { .. }
                        | carrick_el1_abi::Claim::Parked { .. }
                        | carrick_el1_abi::Claim::Host { .. }
                ) {
                    // SAFETY: record is not OnCpu or Free; read-only diagnostic snapshot of EL0 registers.
                    let ctx = unsafe { rec.ctx_mut() };
                    Some(format!(
                        "pc={:#x} lr={:#x} sp={:#x} pstate={:#x} tpidr={:#x} x0={:#x} x1={:#x} x8={} x28={:#x} pos={:?}",
                        ctx.native.pc,
                        ctx.native.x[30],
                        ctx.native.sp_el0,
                        ctx.native.pstate,
                        ctx.native.tpidr_el0,
                        ctx.native.x[0],
                        ctx.native.x[1],
                        ctx.native.x[8],
                        ctx.native.x[28],
                        ctx.saved_syscall_pc(),
                    ))
                } else {
                    None
                };
                (
                    id.raw(),
                    claim,
                    ident.tid,
                    ident.serial,
                    rec.holds_custody(),
                    ctx_pc,
                    rec.handback(),
                    rec.result() as i64,
                )
            })
            .collect();
        let _ = writeln!(
            census,
            "records 1..=8 (id, claim, tid, serial, custody, ctx, handback, result): {records:?}"
        );
        let c = &zone.counters;
        let claims: Vec<u64> = c.host_claims.iter().map(|n| n.load(Relaxed)).collect();
        let _ = writeln!(
            census,
            "zone: el1_parks {} host_parks {} el1_switches {} el1_preemptions {} el1_wakes {} host_wakes {} host_claims {claims:?} \
             idle_entries {} wfi {} idle_exits {} service_exits {} host_service_placements {} \
             host_ready_placements {} service_adoptions {} exit_adoptions {} host_handbacks {} \
             lost_adoptions {} stale_services {} host_queue_claims {} host_executor_parks {} el1_timeouts {}",
            c.el1_parks.load(Relaxed),
            c.host_parks.load(Relaxed),
            c.el1_switches.load(Relaxed),
            c.el1_preemptions.load(Relaxed),
            c.el1_wakes.load(Relaxed),
            c.host_wakes.load(Relaxed),
            c.el1_idle_entries.load(Relaxed),
            c.el1_wfi_entries.load(Relaxed),
            c.el1_idle_exits.load(Relaxed),
            c.el1_service_exits.load(Relaxed),
            c.host_service_placements.load(Relaxed),
            c.host_ready_placements.load(Relaxed),
            c.service_adoptions.load(Relaxed),
            c.exit_adoptions.load(Relaxed),
            c.host_handbacks.load(Relaxed),
            c.lost_adoptions.load(Relaxed),
            c.stale_services.load(Relaxed),
            c.host_queue_claims.load(Relaxed),
            c.host_executor_parks.load(Relaxed),
            c.el1_timeouts.load(Relaxed),
        );
    }
    let region = carrick_el1_abi::get_el1_region_host_ptr();
    if region != 0 {
        // SAFETY: the region is mapped while its pointer is recorded and
        // the caller holds the carrier; the counters are atomics at their
        // fixed offset in it.
        let counters = unsafe {
            &*((region + carrick_el1_abi::EL1_COUNTERS_OFFSET as usize) as *const Counters)
        };
        let calls: Vec<(usize, u64, u64)> = (0..512)
            .map(|nr| {
                (
                    nr,
                    counters.served[nr].load(Relaxed),
                    counters.forwarded[nr].load(Relaxed),
                )
            })
            .filter(|&(nr, s, f)| {
                s != 0 || f != 0 || matches!(nr, 220 | 98 | 93 | 94 | 115 | 101 | 124)
            })
            .collect();
        let refused: Vec<(usize, u64, u64)> = (0..513)
            .map(|nr| {
                (
                    nr,
                    counters.refused[nr].load(Relaxed),
                    counters.venue_refused[nr].load(Relaxed),
                )
            })
            .filter(|&(_, r, v)| r != 0 || v != 0)
            .collect();
        let declines: Vec<u64> = counters
            .lifecycle_declines
            .iter()
            .map(|n| n.load(Relaxed))
            .collect();
        let irqs: Vec<(usize, u64)> = [
            carrick_el1_abi::GIC_RESCHED_INTID as usize,
            carrick_el1_abi::GIC_KICK_INTID as usize,
            carrick_el1_abi::GIC_VTIMER_INTID as usize,
        ]
        .into_iter()
        .map(|id| (id, counters.irq_taken[id].load(Relaxed)))
        .collect();
        let exits: Vec<(usize, u64)> = counters
            .exit_reasons
            .iter()
            .enumerate()
            .map(|(i, n)| (i, n.load(Relaxed)))
            .filter(|&(_, count)| count != 0)
            .collect();
        let _ = writeln!(
            census,
            "EL1 (nr, served, forwarded): {calls:?}; faults {}; refused {refused:?}; irqs {irqs:?}; exits {exits:?}; lifecycle declines {declines:?}",
            counters.fault_taken.load(Relaxed),
        );
    }
    census
}

/// Sample the syscalls the EL1 ring completed without leaving the guest
/// (`Counters::served`), per native ordinal.
pub fn sample_el1_served<X>(engine: &SoftAarch64Engine<X>) -> Vec<(u64, &'static str, u64)>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    sample_el1_counter_slice(engine, |counters| &counters.served)
        .map_or_else(Vec::new, |served| named_counts(served.into_iter()))
}

/// Sample the guest kernel's per-site process-entry census
/// (`Counters::process_entries`, indexed by [`carrick_el1_abi::ProcessEntrySite`]).
pub fn sample_el1_process_entries<X>(
    engine: &SoftAarch64Engine<X>,
) -> [u64; carrick_el1_abi::ProcessEntrySite::COUNT]
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    use carrick_el1_abi::ProcessEntrySite;

    let mut out = [0u64; ProcessEntrySite::COUNT];
    engine.backend().with_el1_counters(|counters| {
        for (slot, word) in out.iter_mut().zip(&counters.process_entries) {
            *slot = word.load(Ordering::Relaxed);
        }
    });
    out
}

/// Syscalls the EL1 ring routed, summed over every native ordinal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct El1RouteCensus {
    /// Completed at EL1 without leaving the guest (`Counters::served`).
    pub served: u64,
    /// Forwarded to the host through `HVC #2` (`Counters::forwarded`).
    pub forwarded: u64,
}

/// Sample the EL1 ring's served and forwarded totals from `EL1_COUNTERS_BASE`.
pub fn sample_el1_routes<X>(engine: &SoftAarch64Engine<X>) -> Option<El1RouteCensus>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    engine
        .backend()
        .with_el1_counters(|counters| El1RouteCensus {
            served: counters
                .served
                .iter()
                .map(|word| word.load(Ordering::Relaxed))
                .fold(0u64, u64::saturating_add),
            forwarded: counters
                .forwarded
                .iter()
                .map(|word| word.load(Ordering::Relaxed))
                .fold(0u64, u64::saturating_add),
        })
}

/// What the host published for the root task on mailbox slot 0, read from
/// the carrier's EL1 region and, for the lifecycle records, through the
/// guest's own stage-2 view of the dynamic metadata aperture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoftRootPublication {
    /// `CurrentTask[0]`'s loaded task (its kernel TID, 0: none).
    pub task_tid: u64,
    /// `CurrentTask[0]`'s MM key: the root's kernel `MmId` (0: none).
    pub mm_key: u64,
    /// `CurrentTask[0]`'s published lifecycle page (guest address, 0: none).
    pub lifecycle_page: u64,
    /// `CurrentTask[0]`'s published control slot (guest address, 0: none).
    pub control_slot: u64,
    /// Both records lie inside the EL1 dynamic metadata aperture.
    pub in_metadata_aperture: bool,
    /// The namespace TID the mapped control slot carries.
    pub control_visible_tid: Option<u32>,
    /// The mapped lifecycle page lets EL1 serve thread or sigmask calls.
    pub page_serves_ring: bool,
    /// The carrier the MM portal at `EL1_MM_PORTAL_BASE` is bound to.
    pub portal_carrier: Option<NonZeroU64>,
    /// The carrier's own identity, the one its stage-2 core was minted
    /// with. The portal must be bound to exactly this.
    pub carrier: NonZeroU64,
    /// The published owner-memory wait venue is this region's zone and portal.
    pub portal_is_owner_wait_venue: bool,
    /// The root MM's reservation root is admitted in this carrier's shared
    /// reservation table, read through its reservation provider's view.
    pub reservation_root_admitted: bool,
}

impl SoftRootPublication {
    /// Whether the root's lifecycle, control and MM portal are what the EL1
    /// ring reads on its first entry.
    #[must_use]
    pub fn ring_ready(&self) -> bool {
        self.in_metadata_aperture
            && self.control_visible_tid.is_some()
            && self.page_serves_ring
            && self.portal_carrier == Some(self.carrier)
            && self.portal_is_owner_wait_venue
    }
}

/// Sample [`SoftRootPublication`] from a brought-up soft carrier.
pub fn sample_root_publication<X>(
    engine: &SoftAarch64Engine<X>,
) -> Result<SoftRootPublication, String>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    use carrick_el1_abi::{
        EL1_DYNAMIC_METADATA_BASE, EL1_DYNAMIC_METADATA_SIZE, EL1_REGION_BASE, EL1_REGION_SIZE,
        ThreadControlSlot, ThreadLifecyclePage,
    };
    use carrick_hal::GuestVmBackend as _;

    let backend = engine.backend();
    let region = backend
        .host_ptr(EL1_REGION_BASE, EL1_REGION_SIZE as usize)
        .ok_or_else(|| "soft carrier EL1 region is not mapped".to_owned())?;
    // SAFETY: the carrier maps the whole fixed EL1 region; `CurrentTask` and
    // `MmPortalSlots` are aligned ABI records inside it.
    let (task, portal) = unsafe {
        (
            &*region
                .add(EL1_CURRENT_TASKS_OFFSET as usize)
                .cast::<CurrentTask>(),
            &*region
                .add(EL1_MM_PORTAL_OFFSET as usize)
                .cast::<MmPortalSlots>(),
        )
    };
    let task_tid = task.execution.task.load(Ordering::Acquire);
    let mm_key = task.mm.key.load(Ordering::Acquire);
    let lifecycle_page = task.metadata.lifecycle_page.load(Ordering::Acquire);
    let control_slot = task.metadata.control_slot.load(Ordering::Acquire);
    let inside = |gpa: u64, len: usize| {
        gpa >= EL1_DYNAMIC_METADATA_BASE
            && gpa
                .checked_add(len as u64)
                .is_some_and(|end| end <= EL1_DYNAMIC_METADATA_BASE + EL1_DYNAMIC_METADATA_SIZE)
    };
    let page_len = size_of::<ThreadLifecyclePage>();
    let control_len = size_of::<ThreadControlSlot>();
    let in_metadata_aperture =
        inside(lifecycle_page, page_len) && inside(control_slot, control_len);
    let mapped = |gpa: u64, len: usize| {
        in_metadata_aperture
            .then(|| backend.host_ptr(gpa, len))
            .flatten()
    };
    // SAFETY: a mapped, aligned retained control slot.
    let control_visible_tid = mapped(control_slot, control_len)
        .and_then(|ptr| unsafe { &*ptr.cast::<ThreadControlSlot>() }.visible_tid());
    let page_serves_ring = mapped(lifecycle_page, page_len).is_some_and(|ptr| {
        // SAFETY: a mapped, aligned retained lifecycle page.
        let page = unsafe { &*ptr.cast::<ThreadLifecyclePage>() };
        page.serves_threads() || page.serves_sigmask()
    });
    let portal_is_owner_wait_venue = get_el1_region_host_ptr() == region as usize
        && carrick_kernel::dispatch::carrier_loop::OwnerWaitVenue::published().is_ok();
    let reservation_root_admitted = {
        use carrick_kernel::dispatch::mem::el1_reservations::HostReservationProvider as _;
        let provider = backend
            .retained_metadata()
            .ok()
            .map(CarrierReservations::new);
        let backing = provider
            .as_ref()
            .and_then(|provider| provider.address_space_backing());
        let space = backing.as_ref().and_then(|backing| backing.region());
        space.is_some_and(|space| {
            let index = space.zone.spaces.find(mm_key).map(|entry| entry.index());
            let mm = carrick_el1_abi::ReservationMm::new(mm_key);
            matches!((index, mm), (Some(index), Some(mm)) if space.reservations.admitted(index, mm))
        })
    };
    Ok(SoftRootPublication {
        task_tid,
        mm_key,
        lifecycle_page,
        control_slot,
        in_metadata_aperture,
        control_visible_tid,
        page_serves_ring,
        portal_carrier: portal.carrier(),
        carrier: backend.carrier().raw(),
        portal_is_owner_wait_venue,
        reservation_root_admitted,
    })
}

/// Finish a loaded root image with the soft carrier's EL1 surfaces: the EL0
/// entry trampoline, the EL1 vectors, syscall mailbox and clock, the identity
/// page, the mailbox arena and the HVPatch stage-1 tables.
///
/// This is what seeds a soft root's first register file
/// ([`carrick_aarch64::staged_cpu::StagedCpu::initial_root`] reads VBAR_EL1,
/// MAIR_EL1 and SCTLR_EL1.M from it), so an engine brought up from its result
/// satisfies the destination invariant that every task load checks
/// (`restore_aarch64_task_state`). Every soft root goes through here: the
/// production single-process runner, and any seat that loads a task image.
pub fn finalize_soft_root_image(image: AddressSpace) -> Result<AddressSpace, String> {
    image
        .with_el0_trampoline()
        .and_then(|img| img.with_el1_vectors_mailbox_clock(true, true, El1IrqMode::Gic))
        .and_then(AddressSpace::with_identity_page)
        .and_then(AddressSpace::with_syscall_mailbox_arena)
        .and_then(AddressSpace::with_hvpatch_stage1_page_tables)
        .map_err(|e| format!("finalize soft AArch64 AddressSpace: {e}"))
}

/// The soft carrier's root, booted and not yet run: the one root boot every
/// soft A64 run takes (#3631 L2b-2), whether the legacy single-process loop
/// or the shared `CarrierExecutor` pool drives it. It holds the root's
/// engine, its dispatcher and context, and the carrier's custody: the
/// process-global EL1 aperture and IPC window, the root's lifecycle
/// mappings. The selected driver starts the in-guest zone after taking the
/// boot apart.
pub struct SoftRootBoot<X>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    // Fields drop in order: the dispatcher leaves before the aperture, and
    // the engine, which maps the EL1 region the aperture's retirement
    // writes, leaves last.
    dispatcher: SyscallDispatcher,
    root: carrick_kernel::kernel::KernelContext,
    wake_slot: Arc<SingleCarrierHandbackWait>,
    scope: El1ApertureScope,
    engine: SoftAarch64Engine<X>,
}

/// One step of a soft root carrier's retirement, in the one order
/// [`SoftSeatCarrier`] takes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoftRetirementStep {
    /// The root's zone closed: its space retired and its slot left.
    Zone,
    /// The seat's reference to the root thread left.
    RootThread,
    /// The root's kernel context left.
    RootContext,
    /// The carrier's dispatcher handle left, and it was the last one: the
    /// dispatcher's file table withdrew its IPC binding here.
    Dispatcher,
    /// The carrier's dispatcher handle left while someone else still held
    /// the dispatcher: its IPC binding outlives the aperture. The carrier's
    /// driver broke its contract; a retirement reports it.
    DispatcherStillShared,
    /// The carrier's kernel handle left.
    Kernel,
    /// The EL1 aperture, the lifecycle mappings and the carrier lease
    /// retired.
    Aperture,
    /// The engine, which maps the EL1 region, was dropped by the carrier
    /// (a retired carrier hands its engine to the caller instead).
    Engine,
}

/// The retirement steps of this host process's booted carriers, as each
/// one happened. One booted carrier lives at a time (the carrier lease), so
/// the record since the last take is one carrier's. A bare engine has no
/// order to witness and records nothing.
#[cfg(any(test, feature = "test-support"))]
static RETIREMENT_TRACE: std::sync::Mutex<Vec<SoftRetirementStep>> =
    std::sync::Mutex::new(Vec::new());

/// Take the steps recorded since the last take.
#[cfg(any(test, feature = "test-support"))]
pub fn take_soft_retirement_trace() -> Vec<SoftRetirementStep> {
    std::mem::take(
        &mut *RETIREMENT_TRACE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

/// Drop `part`, if the carrier still holds it, as retirement step `step`
/// of a `booted` carrier.
fn retire_part<T>(booted: bool, step: SoftRetirementStep, part: Option<T>) {
    if let Some(part) = part {
        drop(part);
        #[cfg(any(test, feature = "test-support"))]
        if booted {
            RETIREMENT_TRACE
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(step);
        }
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = (booted, step);
    }
}

/// The one owner of a soft carrier (#3631 L2b-2): its engine and, for a
/// booted root, the root's zone, thread, kernel context, dispatcher and the
/// carrier custody (the EL1 aperture, the lifecycle mappings, the carrier
/// lease). A shared-executor seat drives it and hands it back whole.
///
/// The teardown order is this type's, not its holder's. Its one release
/// path is the private `release`: `Drop` and [`Self::retire`] both take it.
/// Whoever lets go of a carrier, on whichever thread, by a return, a `?` or
/// an unwind, the zone and the kernel graph leave first, the aperture
/// retires next and the engine, which maps the EL1 region the others
/// write, leaves last. [`Self::retire`] is the only way to take the engine
/// out, and it runs the same release first.
///
/// The parts cannot be taken apart outside this crate:
///
/// ```compile_fail,E0451
/// use carrick_softcpu_aarch64_host::{HostBlockRunner, SoftSeatCarrier};
/// fn engine_first(carrier: SoftSeatCarrier<HostBlockRunner>) {
///     let SoftSeatCarrier { engine, .. } = carrier;
///     drop(engine);
/// }
/// ```
///
/// ```compile_fail,E0616
/// use carrick_softcpu_aarch64_host::{HostBlockRunner, SoftSeatCarrier};
/// fn zone_after_custody(carrier: &mut SoftSeatCarrier<HostBlockRunner>) {
///     let _ = carrier.zone.take();
/// }
/// ```
///
/// ```compile_fail,E0616
/// use carrick_softcpu_aarch64_host::{HostBlockRunner, SoftSeatCarrier};
/// fn custody_first(carrier: &mut SoftSeatCarrier<HostBlockRunner>) {
///     drop(carrier.custody.take());
/// }
/// ```
///
/// The seat's view lends the zone; it cannot move it out:
///
/// ```compile_fail,E0507
/// use carrick_softcpu_aarch64_host::{HostBlockRunner, SoftSeatCarrier, SoftZone};
/// fn steal(carrier: &mut SoftSeatCarrier<HostBlockRunner>) -> Option<SoftZone> {
///     carrier.seat()?.zone.map(|zone| *zone)
/// }
/// ```
pub struct SoftSeatCarrier<X>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    // Declared in retirement order. `release` is what enforces it.
    zone: Option<SoftZone>,
    root: Option<Arc<carrick_kernel::kernel::Thread>>,
    context: Option<carrick_kernel::kernel::KernelContext>,
    dispatcher: Option<Arc<std::sync::Mutex<SyscallDispatcher>>>,
    kernel: Option<Arc<carrick_kernel::kernel::Kernel>>,
    custody: Option<SoftRootCustody>,
    /// `Some` until the carrier retires.
    engine: Option<SoftAarch64Engine<X>>,
    /// A booted root's carrier (it had a custody), not a bare engine.
    booted: bool,
}

/// What a seat borrows from its carrier to run, load and serve the root.
pub struct SoftSeatView<'a, X>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    pub engine: &'a mut SoftAarch64Engine<X>,
    pub zone: Option<&'a mut SoftZone>,
    pub root: Option<&'a Arc<carrick_kernel::kernel::Thread>>,
    pub context: Option<&'a carrick_kernel::kernel::KernelContext>,
}

/// What a booted root's driver borrows from its carrier to assemble the
/// root's pool and to sample its summary.
pub struct SoftRootView<'a, X>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    pub engine: &'a mut SoftAarch64Engine<X>,
    pub context: &'a carrick_kernel::kernel::KernelContext,
    pub dispatcher: &'a Arc<std::sync::Mutex<SyscallDispatcher>>,
    pub kernel: &'a Arc<carrick_kernel::kernel::Kernel>,
}

impl<X> SoftSeatCarrier<X>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    /// A bare engine with no root, zone or custody.
    pub fn bare(engine: SoftAarch64Engine<X>) -> Self {
        Self {
            zone: None,
            root: None,
            context: None,
            dispatcher: None,
            kernel: None,
            custody: None,
            engine: Some(engine),
            booted: false,
        }
    }

    /// The carrier's engine (`None` only while it retires).
    pub fn engine(&self) -> Option<&SoftAarch64Engine<X>> {
        self.engine.as_ref()
    }

    /// Resolve the owning host process `TaskKey` (`TaskId` + `TaskSerial`) for
    /// a stopped zone record's `lifecycle_page` guest VA from this carrier's
    /// retained lifecycle mappings (#4118).
    pub fn owner_of_lifecycle_page(
        &self,
        guest_page: u64,
    ) -> Option<carrick_kernel::kernel::TaskKey> {
        self.custody
            .as_ref()?
            .scope
            .lifecycle
            .as_ref()?
            .owner_of_guest_page(guest_page)
    }

    /// Validate the stamp on this engine's own mapping before dispatch.
    /// Bare images use the policy that bring-up stamps on zoned images.
    pub fn dispatch_capabilities(
        &self,
        max_syscalls: usize,
    ) -> Result<carrick_guest_arch::carrier_capabilities::CarrierCapabilities, String> {
        let engine = self.engine().ok_or("soft carrier already retired")?;
        let zone_ptr = carrick_hal::GuestVmBackend::host_ptr(
            engine.backend(),
            carrick_el1_abi::EL1_ZONE_BASE,
            std::mem::size_of::<carrick_el1_abi::ZoneTables>(),
        );
        let capabilities = match zone_ptr {
            Some(ptr) => {
                // SAFETY: this engine retains its mapped zone for the entire
                // drive; the address and length are checked by host_ptr.
                let zone = unsafe { ptr.cast::<carrick_el1_abi::ZoneTables>().as_ref() }
                    .ok_or_else(|| "soft carrier capability zone pointer is null".to_owned())?;
                zone.carrier_capabilities().ok_or_else(|| {
                    "soft carrier capabilities missing before syscall dispatch".to_owned()
                })?
            }
            // Bare images have no EL1 zone to stamp. Use the same backend-owned
            // policy source that bring_up_with_executor uses for zoned images.
            None => crate::facade::soft_carrier_capabilities()
                .map_err(|error| format!("soft bare carrier capabilities: {error}"))?,
        };

        if max_syscalls == 0 {
            return Err(
                "single-process syscall budget (0) exhausted after 0 dispatches".to_owned(),
            );
        }
        Ok(capabilities)
    }

    /// Whether the root runs in a zone.
    #[must_use]
    pub fn has_zone(&self) -> bool {
        self.zone.is_some()
    }

    /// The EL1 zone slot the root's zone leases, if it runs in one.
    pub fn zone_slot(&self) -> Option<SlotId> {
        self.zone.as_ref().map(SoftZone::slot)
    }

    /// Whether the ring, not the host, retires the thread loaded on the seat
    /// when its closing group asks it to exit.
    pub fn loaded_retires_in_ring(&self) -> bool {
        self.zone
            .as_ref()
            .is_some_and(SoftZone::loaded_retires_in_ring)
    }

    /// The seat's borrow (`None` only while the carrier retires).
    pub fn seat(&mut self) -> Option<SoftSeatView<'_, X>> {
        Some(SoftSeatView {
            engine: self.engine.as_mut()?,
            zone: self.zone.as_mut(),
            root: self.root.as_ref(),
            context: self.context.as_ref(),
        })
    }

    /// The booted root's kernel context (`None`: a bare engine).
    pub fn root_context(&self) -> Option<&carrick_kernel::kernel::KernelContext> {
        self.context.as_ref()
    }

    /// The booted root's borrow (`None`: a bare engine).
    pub fn root_view(&mut self) -> Option<SoftRootView<'_, X>> {
        Some(SoftRootView {
            engine: self.engine.as_mut()?,
            context: self.context.as_ref()?,
            dispatcher: self.dispatcher.as_ref()?,
            kernel: self.kernel.as_ref()?,
        })
    }

    /// Start the booted root's zone, when the carrier published an EL1
    /// aperture (then the root runs in a zone). A bare engine, a carrier
    /// without an aperture and a started zone are left as they are.
    pub fn start_zone(&mut self) -> Result<(), String> {
        let (Some(engine), Some(custody), Some(context), Some(dispatcher)) = (
            self.engine.as_mut(),
            self.custody.as_ref(),
            self.context.as_ref(),
            self.dispatcher.as_ref(),
        ) else {
            return Ok(());
        };
        if self.zone.is_some() || custody.scope.el1_host_ptr == 0 {
            return Ok(());
        }
        let dispatcher = dispatcher
            .lock()
            .map_err(|_| "soft A64 dispatcher poisoned".to_owned())?;
        self.zone = Some(SoftZone::start(engine, &dispatcher, context)?);
        Ok(())
    }

    /// Record the guest CPU bound to this carrier's zone slot for the next
    /// load or idle publication (#4141).
    pub fn set_bound_cpu(&mut self, cpu: Option<carrick_hal::GuestCpuId>) {
        if let Some(zone) = self.zone.as_mut() {
            zone.set_bound_cpu(cpu);
        }
    }

    /// Publish `thread` as the task loaded on slot 0: its `CurrentTask`
    /// identity, its thread serial on `current_task.mm.thread_generation`,
    /// its lifecycle page and control slot (plus any newly stocked birth
    /// controls) in the dynamic metadata aperture, its engine guest thread
    /// id, and the stopped-zone slot occupancy. Mirrors
    /// `HvpatchPersistentExecutor::load` so EL1 sees the loaded sibling's
    /// exact identity rather than the root's.
    pub fn publish_loaded_thread(
        &mut self,
        thread: &Arc<carrick_kernel::kernel::Thread>,
        generation: carrick_kernel::kernel::objects::ExecutionGeneration,
        asid_generation: u64,
        file_table_id: u64,
        visible_pid: u32,
        ptrace_traced: bool,
    ) -> Result<ResidentSlotLoaded, String> {
        let engine = self
            .engine
            .as_mut()
            .ok_or_else(|| "the soft A64 carrier has retired".to_owned())?;
        let control = thread.control_lease();
        let visible_tid = match control.visible_tid() {
            Some(tid) => tid,
            None => {
                let tid = carrick_kernel::namespace::pid::ns_visible_thread_tid(thread)
                    .ok_or_else(|| "loaded soft A64 thread has no namespace identity".to_owned())?;
                if !control.publish_visible_tid(tid) {
                    return Err("loaded soft A64 thread changed lifecycle identity".to_owned());
                }
                tid
            }
        };
        engine
            .set_guest_thread_id(((visible_pid as u64) << 32) | (visible_tid as u64))
            .map_err(|e| format!("stamp soft guest thread id: {e}"))?;
        if let Some(custody) = self.custody.as_ref()
            && custody.scope.el1_host_ptr != 0
        {
            let root_generation = ContextGeneration::new(
                NonZeroU64::new(asid_generation)
                    .ok_or_else(|| "loaded soft A64 task has zero root generation".to_owned())?,
            );
            publish_current_task(
                SOFT_ZONE_SLOT.index(),
                El1TaskId::from_linux_tid(thread.key().tid.raw()),
                SnapshotGeneration::from_raw(generation.raw()),
                file_table_id,
                visible_pid,
                ptrace_traced,
                root_generation,
            );
            // SAFETY: `el1_host_ptr` points to the live EL1 region owned by
            // `custody`, and slot 0's `CurrentTask` sits at this fixed offset.
            let current_task = unsafe {
                &*((custody.scope.el1_host_ptr + EL1_CURRENT_TASKS_OFFSET as usize)
                    as *const CurrentTask)
            };
            current_task
                .mm
                .thread_generation
                .store(thread.key().serial.raw(), Ordering::Release);
            if let Some(lifecycle) = custody.scope.lifecycle.as_ref() {
                lifecycle
                    .publish(SOFT_ZONE_SLOT.index(), control)
                    .map_err(|error| format!("soft lifecycle publication failed: {error:?}"))?;
            }
        }
        match self.zone.as_mut() {
            Some(zone) => zone.occupy_task_slot(thread, generation, file_table_id),
            None => Ok(ResidentSlotLoaded::Runs),
        }
    }

    /// Re-publish `thread`'s lifecycle mappings on slot 0 (mapping any newly
    /// stocked `birth_controls()` into the dynamic metadata aperture and
    /// binding their guest control addresses). Called right after serving
    /// `CarrierWork { ThreadStock }` while `thread` stays loaded.
    pub fn publish_thread_lifecycle(
        &self,
        thread: &carrick_kernel::kernel::Thread,
    ) -> Result<(), String> {
        if let Some(lifecycle) = self
            .custody
            .as_ref()
            .and_then(|custody| custody.scope.lifecycle.as_ref())
        {
            lifecycle
                .publish(SOFT_ZONE_SLOT.index(), thread.control_lease())
                .map_err(|error| format!("soft lifecycle publication failed: {error:?}"))?;
        }
        Ok(())
    }

    /// Take and claim any pending native-service notice posted by EL1 on
    /// stopped slot 0 (`CarrierWork`, `Entropy`), through the shared ARM
    /// [`carrick_aarch64::persistent::RetainedNativeService`].
    pub fn take_native_service(&self) -> Result<Option<SoftNativeService>, TrapError> {
        use carrick_hal::retained_metadata::RetainedMetadataMapper as _;
        if self.zone.is_none() {
            return Ok(None);
        }
        let Some(engine) = self.engine.as_ref() else {
            return Ok(None);
        };
        let metadata = engine.backend().retained_metadata()?;
        let guard = engine.backend().retained_metadata()?;
        let region = metadata.region().map_err(|error| {
            TrapError::Hypervisor(format!("soft native service region unavailable: {error:?}"))
        })?;
        let carrier = engine.backend().carrier().raw();
        // SAFETY: `region` points to this carrier's initialized EL1 region,
        // retained by `guard`, and slot 0's vCPU is stopped on the host.
        unsafe {
            carrick_aarch64::persistent::RetainedNativeService::take(
                region,
                guard,
                carrier,
                SOFT_ZONE_SLOT,
                carrick_kernel::el1_zone::complete_host_object_wake,
                |address, len, alignment| {
                    metadata
                        .pin_metadata_range(address, len, alignment)
                        .map_err(|error| {
                            TrapError::Hypervisor(format!(
                                "soft native service pin {address:#x}..+{len}: {error:?}"
                            ))
                        })
                },
            )
        }
    }

    /// Retire everything but the engine, in order: the zone closes (the
    /// root's space retires and its executor leaves slot 0) while the
    /// aperture is published; the root thread, its context, the dispatcher
    /// and the kernel leave (the file table withdraws its IPC binding from
    /// the mapped region); then the aperture, the lifecycle mappings and
    /// the carrier lease retire. The engine still maps the EL1 region
    /// throughout.
    fn release(&mut self) -> Result<(), String> {
        // Stop the carrier's guest timers and join its one timer thread
        // (#3833) before the zone closes and the kernel graph retires.
        if let Some(kernel) = self.kernel.as_ref() {
            kernel.shutdown_timers();
        }
        let closed = self.zone.as_mut().map_or(Ok(()), SoftZone::close);
        retire_part(self.booted, SoftRetirementStep::Zone, self.zone.take());
        retire_part(
            self.booted,
            SoftRetirementStep::RootThread,
            self.root.take(),
        );
        retire_part(
            self.booted,
            SoftRetirementStep::RootContext,
            self.context.take(),
        );
        // Someone else still holding the dispatcher would withdraw its IPC
        // binding after the aperture left. Report it; the order of this
        // carrier's own handles holds regardless.
        let shared = self
            .dispatcher
            .as_ref()
            .is_some_and(|dispatcher| Arc::strong_count(dispatcher) != 1);
        let dispatcher_step = if shared {
            SoftRetirementStep::DispatcherStillShared
        } else {
            SoftRetirementStep::Dispatcher
        };
        retire_part(self.booted, dispatcher_step, self.dispatcher.take());
        retire_part(self.booted, SoftRetirementStep::Kernel, self.kernel.take());
        retire_part(
            self.booted,
            SoftRetirementStep::Aperture,
            self.custody.take(),
        );
        closed?;
        if shared {
            return Err("the soft A64 dispatcher outlived its carrier".to_owned());
        }
        Ok(())
    }

    /// Retire the carrier and hand back its engine: the one way an engine
    /// leaves its carrier, after the same release every drop takes. A
    /// refused zone close or a dispatcher still held elsewhere is reported
    /// after the whole order ran; the engine is then dropped last, here.
    pub fn retire(mut self) -> Result<SoftAarch64Engine<X>, String> {
        self.release()?;
        self.engine
            .take()
            .ok_or_else(|| "the soft A64 carrier had already retired".to_owned())
    }
}

impl<X> Drop for SoftSeatCarrier<X>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    fn drop(&mut self) {
        // An unwinding or failed run: the refusal has no one to report to.
        let _ = self.release();
        retire_part(self.booted, SoftRetirementStep::Engine, self.engine.take());
    }
}

/// A native-service ticket taken from a stopped soft A64 carrier slot.
pub type SoftNativeService = carrick_aarch64::persistent::RetainedNativeService<
    crate::facade::SoftMetadataPin,
    SoftRetainedMetadata,
>;

/// What a soft run's exit services tallied, for its summary.
#[derive(Clone, Debug, Default)]
pub struct SoftRunTally {
    pub reply_census: Hvc2ReplyCensus,
    /// `(native nr, count)` the capability profile refused with ENOSYS.
    pub refused_by_runner: std::collections::BTreeMap<u64, u64>,
    /// The synchronous fault whose default action ended the run.
    pub terminating_fault: Option<SoftFaultTermination>,
    /// The lane that settled the run's root exit, set only once it has.
    pub terminal_owner: Option<SoftTerminalOwner>,
}

/// The authenticated terminal source observed by the soft AArch64 carrier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoftTerminalOwner {
    /// A root exit crossed on the idle lane, whose root was off the seat (it
    /// was blocked on the host), and settled through `IdleRootExit`.
    IdleRootExit,
    /// A root exit crossed on the lane the run's root is loaded on, whichever
    /// of the process's threads EL1 had switched in there.
    LoadedRootExit,
}

impl SoftTerminalOwner {
    pub const fn name(self) -> &'static str {
        match self {
            Self::IdleRootExit => "idle_root_exit",
            Self::LoadedRootExit => "loaded_root_exit",
        }
    }
}

/// The booted carrier's custody: the aperture, the root's lifecycle
/// mappings and the carrier lease. Only [`SoftSeatCarrier`] holds one, and
/// retires it after the zone closed and the kernel graph left.
struct SoftRootCustody {
    _wake_slot: Arc<SingleCarrierHandbackWait>,
    scope: El1ApertureScope,
}

impl<X> SoftRootBoot<X>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    /// The booted root's namespaces.
    pub fn root_namespaces(&self) -> SoftRootNamespaces {
        SoftRootNamespaces {
            net: self.root.task().net_ns().id(),
            uts: self.root.task().uts_ns().id(),
            pid: self.root.task().pid_ns_region().map(|r| r.ns_id()),
        }
    }

    /// Hand the root to its pool driver as the one owner of its teardown.
    pub fn into_carrier(self) -> SoftSeatCarrier<X> {
        let Self {
            dispatcher,
            root,
            wake_slot,
            scope,
            engine,
        } = self;
        SoftSeatCarrier {
            zone: None,
            root: Some(Arc::clone(root.thread())),
            kernel: Some(Arc::clone(root.kernel())),
            context: Some(root),
            dispatcher: Some(Arc::new(std::sync::Mutex::new(dispatcher))),
            custody: Some(SoftRootCustody {
                _wake_slot: wake_slot,
                scope,
            }),
            engine: Some(engine),
            booted: true,
        }
    }
}

/// Boot one soft A64 root from `config` over `executor`: its PID namespace
/// and rootfs, the loaded ELF and initial stack, the engine, and the
/// carrier's EL1 publication (aperture, IPC window, current task, MM portal,
/// lifecycle, reservation provider and birth source). The root does not run.
pub fn boot_soft_root<X>(
    config: &SoftSingleProcessConfig<'_>,
    executor: X,
) -> Result<SoftRootBoot<X>, String>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    let stdio_sink = match config.stdio {
        carrick_kernel::dispatch::StdioMode::Captured => {
            carrick_kernel::dispatch::StdioSink::Captured
        }
        carrick_kernel::dispatch::StdioMode::Inherit => {
            carrick_kernel::dispatch::StdioSink::Inherit
        }
        carrick_kernel::dispatch::StdioMode::Piped => {
            return Err(
                "StdioMode::Piped requires a caller-owned StdioSink via boot_soft_root_with_dispatcher"
                    .to_owned(),
            );
        }
    };
    // Acquire the process-global soft carrier lease BEFORE creating any
    // container or PID namespace, so a concurrent soft carrier is refused
    // immediately with `SoftCarrierActiveError`.
    let carrier_lease = SoftCarrierLease::try_acquire().map_err(|e| e.to_string())?;
    // The root boots in its own PID namespace, as a `carrick run` root does
    // by default (`PidMode::Private`), so it is PID 1 there (#3339).
    let container = Arc::new(carrick_kernel::kernel::Container::new(
        carrick_kernel::kernel::LaunchContext::unmanaged(carrick_kernel::kernel::RunId::new(
            "soft-single-process",
        )),
    ));
    container
        .install_private_pid_ns()
        .map_err(|e| format!("soft root PID namespace: {e}"))?;
    let mut dispatcher = SyscallDispatcher::with_bridges_in_container(soft_bridges(), container)
        .map_err(|e| format!("soft root bootstrap: {e}"))?;
    dispatcher.set_stdio_sink(stdio_sink);
    if let Some(root_dir) = config.rootfs_dir {
        let rootfs = RootFs::from_immutable_host_dir(root_dir).map_err(|e| {
            format!(
                "RootFs::from_immutable_host_dir({}): {e}",
                root_dir.display()
            )
        })?;
        dispatcher.set_rootfs_layer(rootfs);
    }
    if let Some(upper) = config.upper_dir {
        let host = carrick_vfs::fs_backend::HostFsBackend::from_path(upper)
            .map_err(|e| format!("HostFsBackend::from_path({}): {e}", upper.display()))?;
        dispatcher.set_fs_backend(Box::new(host));
    }
    if let Some(workdir) = config.workdir {
        dispatcher
            .try_set_cwd(workdir)
            .map_err(|e| format!("set initial workdir {workdir:?}: errno {}", e.get()))?;
    }
    let proc_argv = config
        .stack_argv()
        .iter()
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect();
    dispatcher.set_executable_identity(config.executable_path, proc_argv, config.envp.clone());

    boot_soft_root_with_dispatcher_and_lease(dispatcher, carrier_lease, config, executor).map_err(
        |error| match error {
            carrick_kernel::run_result::RuntimeError::CarrierFailed(message) => message,
            other => other.to_string(),
        },
    )
}

/// Boot one soft A64 root onto an already-prepared `SyscallDispatcher`
/// (`Runtime::prepare`'s OCI rootfs, bind mounts, credentials, seccomp,
/// stdio sink, container namespaces, and executable identity). The prepared
/// dispatcher supplies cwd and filesystem state. The config describes the
/// loaded image and stack. Preserves
/// [`carrick_mem::memory::AddressSpaceError`] on ELF/interpreter load failure
/// so `carrick run` classifies 126/127 identically to HVF and x86 CPL0
/// (#3953 L8a).
pub fn boot_soft_root_with_dispatcher<X>(
    dispatcher: SyscallDispatcher,
    config: &SoftSingleProcessConfig<'_>,
    executor: X,
) -> Result<SoftRootBoot<X>, carrick_kernel::run_result::RuntimeError>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    let carrier_lease = SoftCarrierLease::try_acquire()
        .map_err(|e| carrick_kernel::run_result::RuntimeError::CarrierFailed(e.to_string()))?;
    boot_soft_root_with_dispatcher_and_lease(dispatcher, carrier_lease, config, executor)
}

fn boot_soft_root_with_dispatcher_and_lease<X>(
    mut dispatcher: SyscallDispatcher,
    carrier_lease: SoftCarrierLease,
    config: &SoftSingleProcessConfig<'_>,
    executor: X,
) -> Result<SoftRootBoot<X>, carrick_kernel::run_result::RuntimeError>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    use carrick_kernel::run_result::RuntimeError;
    let carrier_failed = |msg: String| RuntimeError::CarrierFailed(msg);

    let topology = carrick_hal::carrier::carrier_topology(&crate::facade::SoftArmCarrier);
    let cpu_count = usize::from(topology.cpu_count().get().get());

    let argv = config.stack_argv();

    let root_ctx = dispatcher
        .capture_one_task_context()
        .map_err(|e| carrier_failed(format!("capture root KernelContext: {e}")))?;
    let mut image = dispatcher
        .with_kernel_credentials(&root_ctx, || {
            AddressSpace::load_elf_bytes_with_reader(config.elf_bytes, &|interp_path| {
                dispatcher.read_exec_file(interp_path)
            })
        })?
        .with_vdso_auxv(false)
        .without_auxv_hwcap(LinuxAarch64Hwcap::all() - GUEST_CPU_PROFILE.hwcap())
        .with_main_file_path(config.executable_path)
        .with_linux_initial_stack_execfn_page_size(
            argv.iter(),
            &config.envp,
            config.executable_path.as_bytes(),
            GUEST_PAGE_BYTES,
        )?;

    let auxv_bytes = patch_stack_auxv_hwcap2(&mut image).map_err(carrier_failed)?;
    let image = finalize_soft_root_image(image).map_err(carrier_failed)?;

    // Bind the carrier kernel's shared per-process timer delivery to the soft
    // root's dispatcher, so POSIX and interval timers armed through it fire
    // from the carrier's one `TimerOwner` onto `root_ctx.task()` (#3833).
    dispatcher.bind_process_timer_delivery(&root_ctx);
    // Publish the soft carrier's CPU count on ITS kernel before the guest
    // runs, so the root's affinity, /proc/cpuinfo, /sys/devices/system/cpu and
    // EL1's ZoneTables::carrier_cpu_count() all agree on one topology truth
    // (#3627, #3657). The kernel owns it, so another carrier in this process
    // may publish a different count (#3635). The root was born before its
    // kernel had a count, so it takes the published one here.
    root_ctx.kernel().publish_guest_cpu_count(cpu_count);
    root_ctx
        .thread()
        .set_affinity(carrick_kernel::kernel::scheduler::CpuAffinity::all(
            root_ctx.kernel().guest_cpu_count(),
        ));
    dispatcher
        .publish_initial_image_state(
            proc_maps_from_address_space(&image),
            auxv_bytes,
            core_file_mappings_from_address_space(&image),
            boot_private_file_backings(&image),
        )
        .map_err(|e| carrier_failed(format!("publish initial image state: {e}")))?;

    let ipc = host_window_backing(&dispatcher);
    let mut engine = SoftAarch64Vmm::bring_up_with_executor_and_topology(
        &image,
        config.el1_elf_override,
        ipc.clone(),
        executor,
        &topology,
    )
    .map_err(|e| carrier_failed(format!("SoftAarch64Vmm bring-up: {e}")))?;
    engine
        .vm_mut()
        .set_frame_cow_authority(dispatcher.single_carrier_first_touch_authority());
    // The carrier's native fork stock, installed once before the guest runs
    // through the same hook HVF's runtime drives (#4102 L6a-2): its table
    // arenas are the first stage-1 table pool slots, and its frames are
    // accounted in this carrier kernel's physical inventory.
    {
        use carrick_aarch64::Aarch64Vmm as _;
        let tables =
            crate::facade::SoftForkTables::first_pool_slots(engine.vm().native_fork_table_arenas())
                .map_err(|e| carrier_failed(format!("soft fork-stock tables: {e}")))?;
        engine
            .vm()
            .install_native_fork_stock(carrick_hal::fork_stock::NativeForkStockResources {
                tables,
                inventory: root_ctx.kernel().physical_frame_inventory(),
            })
            .map_err(|e| carrier_failed(format!("install the soft fork stock: {e}")))?;
        let capability = carrick_kernel::dispatch::exec_files::native_exec_capability(&root_ctx);
        let root_seed =
            carrick_kernel::dispatch::resources::WeakHostRootForkSeed::capture(&root_ctx);
        let root_executable = dispatcher.root_executable_seed();
        engine
            .vm()
            .install_root_fork_seed(capability, move |record| {
                let served = root_seed.seed_fork(record);
                (served, served.then(|| root_executable.clone()).flatten())
            });
        engine
            .vm()
            .install_root_host_backing_retainer(dispatcher.root_host_backing_retainer());
    }
    // Relocate the root's bootstrap stage-1 page tables into the stage-1 table
    // pool (after the fork-stock arenas) and map `AARCH64_STAGE1_TABLES_ALIAS_BASE`
    // to that pool slot, as HVF's initial root bring-up does. EL1's
    // `fork_table_window` requires the parent's published root to lie in this pool.
    {
        let table_source = engine.vm().table_arena_source();
        engine
            .install_stage1_table_arena_source(table_source)
            .map_err(|e| carrier_failed(format!("install soft root table arena source: {e}")))?;
        engine
            .publish_initial_stage1_root(&mut |_| Ok(()))
            .map_err(|e| carrier_failed(format!("publish soft initial stage-1 root: {e}")))?;
    }

    stamp_identity_page(&mut engine, &dispatcher, &root_ctx)
        .map_err(|e| carrier_failed(format!("stamp identity page: {e}")))?;
    // The engine names the root's own MM, as an HVF initial runner binds it
    // (`admit_bound_mm`), before its first load: the MM ids come from one
    // process-wide source, so a second soft run's root is not MM 1, and the
    // owner BIND and every owner transfer authenticate against this id.
    // The root's ASID is the fixed soft root ASID; its generation is the
    // MM's, as on HVF without a process context.
    let root_mm = root_ctx.shared().mm().id().raw();
    engine.bind_task_snapshot_identity(root_mm, root_mm);
    {
        let root_ttbr0 = engine
            .vcpu()
            .get_sys_reg(carrick_hal::SysReg::Ttbr0)
            .map_err(|e| carrier_failed(format!("read soft initial root TTBR0: {e}")))?;
        let root_gpa =
            carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(
                root_ttbr0 & carrick_aarch64::fork_crossing::AARCH64_ROOT_ADDRESS_MASK,
            ))
            .ok_or_else(|| carrier_failed("soft initial root TTBR0 unaligned".into()))?;
        let mm = carrick_el1_abi::ReservationMm::new(root_mm)
            .ok_or_else(|| carrier_failed("soft initial root MM invalid".into()))?;
        let root_context_gen = ContextGeneration::new(
            NonZeroU64::new(root_mm)
                .ok_or_else(|| carrier_failed("soft initial root MM zero".into()))?,
        );
        // A fresh zeroed EL1 region's initial `SharedReservations::publish`
        // stamps `epoch + 1 == 1` (`NonZeroU64::MIN`) on both the root's
        // `ReservationRoot` and its admitted `SpaceEntry` notifications, while
        // `CurrentTask.root_generation` carries the root's ASID generation
        // (`root_mm`, matching `bind_task_snapshot_identity` and `publish_loaded_thread`).
        engine
            .vm()
            .register_root_mm(mm, NonZeroU64::MIN, root_gpa, root_context_gen)
            .map_err(|e| carrier_failed(format!("register soft root MM in fork stock: {e:?}")))?;
    }
    let visible_pid = carrick_kernel::namespace::pid::ns_visible_task_pid(root_ctx.task())
        .ok_or_else(|| carrier_failed("soft root task has no namespace identity".to_owned()))?;
    let visible_tid = carrick_kernel::namespace::pid::ns_visible_thread_tid(root_ctx.thread())
        .ok_or_else(|| carrier_failed("soft root thread has no namespace identity".to_owned()))?;
    engine
        .set_guest_thread_id(((visible_pid as u64) << 32) | (visible_tid as u64))
        .map_err(|e| carrier_failed(format!("stamp guest thread id: {e}")))?;

    let mut aperture_scope = El1ApertureScope {
        el1_host_ptr: 0,
        lifecycle: None,
        _lease: carrier_lease,
    };
    if let Some(el1_host_ptr) = carrick_hal::GuestVmBackend::host_ptr(
        engine.backend(),
        LINUX_EL1_KERNEL_BASE,
        LINUX_EL1_KERNEL_SIZE as usize,
    ) {
        let ptr = el1_host_ptr as usize;
        // SAFETY: `el1_host_ptr` backs the full writable EL1 region for `aperture_scope`,
        // and no vCPU or host signal producer has accessed the ingress queue yet.
        unsafe {
            carrick_el1_abi::SharedSignalIngressQueue::initialize_at(
                (ptr + carrick_el1_abi::EL1_SIGNAL_INGRESS_OFFSET as usize)
                    as *mut carrick_el1_abi::SharedSignalIngressQueue,
            );
        }
        record_el1_region_host_ptr(ptr);
        aperture_scope.el1_host_ptr = ptr;
        // The engine published the initial realtime calibration from
        // `carrick_host::clock::host_realtime_offset_ns()` at bring-up (#4156).
        // Bind the container's `ClockDomain` to that same single calibration so
        // every subsequent offset change (`clock_settime`, `settimeofday`,
        // `adjtimex`) re-publishes the ring realtime word, matching HVF and
        // x86 CPL0 (#4125).
        if let Some(host_off) = carrick_el1_abi::zone_tables().and_then(|z| z.realtime_offset()) {
            dispatcher
                .container()
                .clock()
                .bind_ring_realtime(carrick_kernel::kernel::RingRealtimeWord::new(
                    host_off,
                    |offset_ns| {
                        if let Some(zone) = carrick_el1_abi::zone_tables() {
                            zone.publish_realtime_offset(offset_ns);
                        }
                    },
                ))
                .map_err(|_| {
                    carrier_failed("soft A64 container clock already bound a carrier".to_owned())
                })?;
        }
        if let Some(ipc_backing) = &ipc {
            // SAFETY: `engine` retains `ipc_backing` across the entire lifetime of `aperture_scope`.
            let window = unsafe {
                IpcWindow::new(
                    ipc_backing.directory_ptr() as usize,
                    ipc_backing.directory_len(),
                    ipc_backing.pool_ptr() as usize,
                    ipc_backing.pool_len(),
                )
            };
            record_ipc_window_host(window);
            if let Some(map) = ipc_table_map_host() {
                map.publish_window();
            }
        }
        let tid = root_ctx.thread().key().tid.raw();
        let file_table_id = root_ctx.resources().files().id().raw();
        let root_generation =
            if let Some(existing) = root_ctx.thread().execution_state().generation() {
                SnapshotGeneration::from_raw(existing.raw())
            } else {
                // The pool's scheduler publishes the root's first image, gated,
                // as every carrier pool does; a first image is always the
                // initial generation.
                SnapshotGeneration::from_raw(
                    carrick_kernel::kernel::objects::ExecutionGeneration::INITIAL.raw(),
                )
            };
        if let Some(root_mm_nz) = NonZeroU64::new(root_mm) {
            publish_current_task(
                0,
                El1TaskId::from_linux_tid(tid),
                root_generation,
                file_table_id,
                visible_pid,
                false,
                ContextGeneration::new(root_mm_nz),
            );
        }
        // SAFETY: `el1_host_ptr` points to the live `LINUX_EL1_KERNEL_SIZE` stage-2 window,
        // and `EL1_CURRENT_TASKS_OFFSET` is aligned to `CurrentTask` inside that window.
        let current_task = unsafe {
            &*((el1_host_ptr as usize + EL1_CURRENT_TASKS_OFFSET as usize) as *const CurrentTask)
        };
        current_task.mm.key.store(
            root_ctx.shared().mm().id().raw(),
            std::sync::atomic::Ordering::Relaxed,
        );
        current_task.mm.thread_generation.store(
            root_ctx.thread().key().serial.raw(),
            std::sync::atomic::Ordering::Release,
        );
        {
            // SAFETY: `el1_host_ptr` points to the live `LINUX_EL1_KERNEL_SIZE`
            // stage-2 window, and `EL1_MM_PORTAL_OFFSET` is aligned inside it.
            let portal =
                unsafe { &*((ptr + EL1_MM_PORTAL_OFFSET as usize) as *const MmPortalSlots) };
            // Owner-memory waits authenticate against this binding: it is the
            // carrier's one identity, the one its stage-2 core was minted with.
            if !portal.bind_carrier(engine.backend().carrier().raw()) {
                return Err(carrier_failed(
                    "soft carrier MM portal is already bound".to_owned(),
                ));
            }
            // The soft engine has no owner-transfer custody, so the root's
            // MM opens on the legacy venue and only the owner could write a
            // signal frame there: EL1 accepts a caught handler only for an
            // owner-admitted MM (#2814 retires this).
            if !portal.publish_signal_frame_custody(SignalFrameCustody::AdmittedOwner) {
                return Err(carrier_failed(
                    "soft carrier signal-frame custody is already published".to_owned(),
                ));
            }
        }
        aperture_scope.lifecycle =
            Some(publish_root_lifecycle(&engine, &root_ctx).map_err(carrier_failed)?);
        // The first load's `Bind` admission imports the root's reservation
        // root through this carrier's provider, as an HVF binding installs
        // it: without one, EL1 never admits the root and refuses its BIND.
        let retained_metadata = engine
            .backend()
            .retained_metadata()
            .map_err(|e| carrier_failed(format!("retain the soft carrier's EL1 region: {e:?}")))?;
        dispatcher
            .install_reservation_provider(Arc::new(CarrierReservations::new(
                retained_metadata.clone(),
            )))
            .map_err(|e| {
                carrier_failed(format!(
                    "install the soft carrier's reservation provider: {e:?}"
                ))
            })?;
        root_ctx
            .kernel()
            .bind_zone_namespace(Arc::new(retained_metadata))
            .map_err(|_| {
                carrier_failed("soft carrier zone namespace resolver is already bound".to_owned())
            })?;
        // EL1 admits the root against the zone's own PID namespace and
        // issuers: hand the kernel's births to them before the first entry,
        // as the HVF and x86 carriers bind theirs.
        let births = engine
            .vm()
            .birth_serial_source()
            .map_err(|e| carrier_failed(format!("soft carrier birth source: {e}")))?;
        root_ctx
            .kernel()
            .bind_initial_birth_source(births)
            .map_err(|e| carrier_failed(format!("bind the soft carrier birth source: {e}")))?;
    }

    dispatcher
        .activate_file_authority(root_ctx.resources().files())
        .map_err(|e| carrier_failed(format!("activate file authority: {e:?}")))?;
    let wake_slot = Arc::new(SingleCarrierHandbackWait::for_current_thread());
    if aperture_scope.el1_host_ptr != 0 {
        register_handback_publisher(wake_slot.publisher());
        publish_file_table(&root_ctx);
    }

    Ok(SoftRootBoot {
        engine,
        dispatcher,
        root: root_ctx,
        wake_slot,
        scope: aperture_scope,
    })
}

/// The host-signal scope of one soft run: the process's pending host
/// signal sets start and end empty, and the signal pump wakes the run by
/// kicking the root's vCPU. Every soft run driver holds one for the run.
pub struct SoftHostSignalScope {
    #[cfg(not(target_os = "macos"))]
    pump_wake: Option<carrick_hal::signal_pump::PumpWakeBinding>,
}

impl SoftHostSignalScope {
    /// Bind the scope to `engine`'s vCPU kick.
    pub fn bind<X>(engine: &SoftAarch64Engine<X>) -> Self
    where
        X: SpawnExecutor + Send + 'static,
        X::Error: core::fmt::Debug,
    {
        #[cfg(not(target_os = "macos"))]
        {
            carrick_signal_linux::clear_proc_pending();
            carrick_signal_linux::clear_thread_pending();
            let pump_kick = engine.kick_handle();
            Self {
                pump_wake: Some(carrick_hal::signal_pump::bind_pump_wake::<SoftSignalGlue>(
                    Arc::new(move || {
                        carrick_hal::VcpuKick::kick(&pump_kick);
                    }),
                )),
            }
        }
        #[cfg(target_os = "macos")]
        {
            let _ = engine;
            Self {}
        }
    }
}

impl Drop for SoftHostSignalScope {
    fn drop(&mut self) {
        // The pump stops kicking this run before its pending sets clear.
        #[cfg(not(target_os = "macos"))]
        {
            drop(self.pump_wake.take());
            carrick_signal_linux::clear_proc_pending();
            carrick_signal_linux::clear_thread_pending();
        }
    }
}

/// Publish the root thread's lifecycle page and control slot on mailbox slot
/// 0 through the shared carrier lifecycle publisher, mapping each retained
/// slab into this carrier's EL1 dynamic metadata aperture, exactly as an HVF
/// executor does when it loads a task.
fn publish_root_lifecycle<X>(
    engine: &SoftAarch64Engine<X>,
    root: &carrick_kernel::kernel::KernelContext,
) -> Result<CarrierLifecycleMappings<SoftRetainedMetadata>, String>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    // The single-process facade has no sibling vCPU (#1236 M2): a thread
    // clone is a counted EAGAIN in ring, never a thread that never runs (#3352).
    let mappings = CarrierLifecycleMappings::new(
        engine
            .backend()
            .retained_metadata()
            .map_err(|e| format!("retain the soft carrier's EL1 region: {e:?}"))?,
    );
    let control = root.thread().control_lease();
    if control.visible_tid().is_none() {
        let tid = carrick_kernel::namespace::pid::ns_visible_thread_tid(root.thread())
            .ok_or_else(|| "soft root thread has no namespace identity".to_owned())?;
        if !control.publish_visible_tid(tid) {
            return Err("soft root thread changed lifecycle identity".to_owned());
        }
    }
    mappings
        .publish(0, control)
        .map_err(|error| format!("soft root lifecycle publication failed: {error:?}"))?;
    Ok(mappings)
}

/// A finished soft run's summary, sampled the one way every soft A64
/// driver samples it ([`finish_single_process_summary`]).
pub struct SingleProcessSummary {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub syscalls_dispatched: u64,
    pub reply_census: Hvc2ReplyCensus,
    pub terminating_fault: Option<SoftFaultTermination>,
    pub counted_enosys: Vec<(u64, &'static str, u64)>,
    pub vmas: Vec<VmaSummary>,
    pub frame_inventory: FrameInventorySnapshot,
}

/// A pending default action that ends the soft root's run before an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoftRootEnd {
    /// The signal whose default action ends the run (status `128 + signum`).
    pub signum: i32,
    /// The synchronous fault behind it, when a settled native fault ends it.
    pub fault: Option<SoftFaultTermination>,
}

/// The boundary checks before every soft root entry, shared by every soft
/// A64 driver (#3631 L2b-2): take a pending kernel signal's default action
/// and a settled native synchronous fault's termination, then publish the
/// root's file table and revalidate its current-task record.
pub fn soft_root_entry_verdict<X>(
    engine: &mut SoftAarch64Engine<X>,
    dispatcher: &SyscallDispatcher,
    pre_ctx: &carrick_kernel::kernel::KernelContext,
    job_control: carrick_guest_arch::carrier_capabilities::JobControl,
) -> Result<Option<SoftRootEnd>, String>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    if let Some(signum) = default_signal_death(dispatcher, pre_ctx, job_control)? {
        return Ok(Some(SoftRootEnd {
            signum,
            fault: None,
        }));
    }
    if let PendingNativeFault::DefaultTermination {
        signum,
        si_code,
        si_addr,
    } = settle_pending_native_synchronous_fault(pre_ctx.thread().control_slot(), engine)
        .map_err(|e| format!("settle pending native synchronous fault: {e}"))?
    {
        pre_ctx.thread().control_slot().clear_synchronous_fault();
        let elr = engine.vcpu().get_reg(carrick_hal::Reg::ElrEl1).ok();
        return Ok(Some(SoftRootEnd {
            signum,
            fault: Some(SoftFaultTermination {
                signum,
                si_code,
                fault_addr: si_addr,
                elr,
                syndrome: None,
            }),
        }));
    }
    publish_file_table(pre_ctx);
    let tid = pre_ctx.thread().key().tid.raw();
    let _ = revalidate_current_task(
        0,
        El1TaskId::from_linux_tid(tid),
        pre_ctx.resources().files().id().raw(),
    );

    Ok(None)
}

/// After the entry's host signals were published: when the native signal
/// owner has signal work, enter EL1's signal checkpoint, or owe it to the
/// EL0 boundary a pending syscall return reaches (#3368).
pub fn soft_native_signal_checkpoint<X>(
    engine: &mut SoftAarch64Engine<X>,
    pre_ctx: &carrick_kernel::kernel::KernelContext,
) -> Result<(), String>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    let thread = pre_ctx.thread();
    let control = thread.control_slot();
    if !control.native_signal_owner() {
        return Ok(());
    }
    // EL1 can drain ingress and then defer delivery for host work. Once
    // that work settles, the exact member's pending projection still owes
    // the checkpoint, even if EL0 never issues another syscall (#4061).
    let ingress = carrick_el1_abi::signal_ingress_host().is_some_and(|queue| !queue.is_empty());
    let pending = carrick_abi::SigSet::from_raw(
        control.pending().load().0 | pre_ctx.lifecycle_page().pending().load().0,
    );
    if ingress || !pending.difference(thread.blocked_mask()).is_empty() {
        let returning = engine
            .vcpu()
            .pending_syscall_return()
            .map_err(|e| format!("pending soft syscall return: {e}"))?
            .is_some();
        if returning {
            // EL1 still owes this syscall's return: the checkpoint cannot
            // enter here without losing it. The kick that surfaced this
            // exit was settled with it, so owe the queued signal to the
            // EL0 boundary the return reaches: the run stops in EL1 on
            // this kick and the engine absorbs it there (`OwedKick`),
            // and EL0 takes the kick IRQ into the `hvc #4` boundary,
            // where the checkpoint enters. Left unowed, a root spinning
            // at EL0 never surfaces again and the signal is lost (#3368).
            carrick_hal::VcpuKick::kick(&engine.kick_handle());
        } else if engine
            .vcpu()
            .get_reg(carrick_hal::Reg::Pstate)
            .map_err(|e| format!("read soft PSTATE: {e}"))?
            & 0xf
            == 0
        {
            engine
                .vcpu_mut()
                .enter_native_signal_checkpoint_el0()
                .map_err(|e| format!("enter soft native signal checkpoint: {e}"))?;
        }
    }

    Ok(())
}

/// What the soft carrier made of one EL0 fault of its root.
pub enum SoftEl0FaultVerdict {
    /// First touch resolved it, or the owner took a signal for it: the root
    /// enters again.
    Resumed,
    /// The fault ends the run with Linux default signal death.
    Terminated(SoftFaultTermination),
}

/// Serve the root's EL0 fault `err` (a [`TrapError::EL0Fault`]) the one way
/// every soft A64 driver does (#3631 L2b-2): a settled native default
/// termination retires the run; first touch resolves it under the root's
/// executor `participation`; otherwise the lowered signal goes to the
/// owner, who injects it or terminates. Any other error is the caller's.
pub fn serve_soft_el0_fault<X>(
    engine: &mut SoftAarch64Engine<X>,
    dispatcher: &mut SyscallDispatcher,
    participation: Option<&mut MmExecutorParticipation>,
    pre_ctx: &carrick_kernel::kernel::KernelContext,
    wake_slot: &SingleCarrierHandbackWait,
    err: TrapError,
) -> Result<SoftEl0FaultVerdict, String>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    let TrapError::EL0Fault {
        syndrome,
        elr,
        far,
        from_el0_direct,
        ..
    } = err
    else {
        return Err(format!("engine next_syscall failed: {err}"));
    };
    // If the native signal owner already settled a published
    // synchronous fault to default termination and forwarded back
    // through `Action::Forward`, retire immediately instead of
    // re-running first-touch resolution or re-publishing.
    if let Some(settled) = SoftFaultTermination::settled_in_ring(pre_ctx.thread().control_slot()) {
        return Ok(SoftEl0FaultVerdict::Terminated(SoftFaultTermination {
            elr: Some(elr),
            syndrome: Some(syndrome),
            ..settled
        }));
    }
    let access = carrick_aarch64::esr::el0_fault_access(syndrome);
    let fault_kind = carrick_aarch64::esr::el0_fault_kind(syndrome);
    let is_write_permission = access == Some(carrick_mmu_core::aarch64::LeafAccess::Write)
        && fault_kind == Some(carrick_mmu_core::aarch64::Stage1FaultKind::Permission);
    let root_mm = pre_ctx.shared().mm().id().raw();
    let ttbr0 = engine
        .vcpu()
        .get_sys_reg(carrick_hal::SysReg::Ttbr0)
        .map_err(|e| format!("read soft root TTBR0 for COW check: {e}"))?;
    let cow_supplied = loop {
        match engine
            .vm()
            .try_serve_root_cow_fault(root_mm, far, ttbr0, is_write_permission)
            .map_err(|e| format!("serve soft root COW fault: {e}"))?
        {
            carrick_aarch64::fork_crossing::ArmExcludedOutcome::Served(true) => break true,
            carrick_aarch64::fork_crossing::ArmExcludedOutcome::Served(false) => break false,
            carrick_aarch64::fork_crossing::ArmExcludedOutcome::Wait(wait) => {
                let venue = carrick_kernel::dispatch::carrier_loop::OwnerWaitVenue::published()?;
                carrick_kernel::dispatch::carrier_loop::wait_for_owner_memory_release(
                    venue, pre_ctx, wait, wake_slot,
                )?;
            }
        }
    };
    if cow_supplied {
        return Ok(SoftEl0FaultVerdict::Resumed);
    }
    let (resolved, _owner_waits) = resolve_host_first_touch_with_owner_wait(
        engine,
        dispatcher,
        participation,
        pre_ctx,
        wake_slot,
        far,
        access,
        fault_kind,
    )?;
    if resolved {
        return Ok(SoftEl0FaultVerdict::Resumed);
    }
    if let Some((raw_signum, raw_si_code, fault_addr)) =
        carrick_aarch64::esr::lower_el0_fault(syndrome, elr, far)
    {
        let (signum, si_code) =
            classify_synchronous_fault(&*engine, dispatcher, raw_signum, raw_si_code, fault_addr);
        let interrupted_pc = from_el0_direct.then_some(elr);
        loop {
            match deliver_synchronous_fault_to_owner(
                engine,
                dispatcher,
                pre_ctx,
                pre_ctx.thread().registry_id(),
                signum,
                si_code,
                fault_addr,
                interrupted_pc,
            )
            .map_err(|e| format!("deliver synchronous fault signal: {e}"))?
            {
                Ok(SynchronousFaultDelivery::Injected) => return Ok(SoftEl0FaultVerdict::Resumed),
                Ok(SynchronousFaultDelivery::Terminate(term_signum)) => {
                    return Ok(SoftEl0FaultVerdict::Terminated(SoftFaultTermination {
                        signum: term_signum,
                        si_code,
                        fault_addr,
                        elr: Some(elr),
                        syndrome: Some(syndrome),
                    }));
                }
                Ok(SynchronousFaultDelivery::DeliveryFault) => {
                    return Ok(SoftEl0FaultVerdict::Terminated(SoftFaultTermination {
                        signum: carrick_abi::LINUX_SIGSEGV,
                        si_code,
                        fault_addr,
                        elr: Some(elr),
                        syndrome: Some(syndrome),
                    }));
                }
                Err(wait) => {
                    let venue =
                        carrick_kernel::dispatch::carrier_loop::OwnerWaitVenue::published()?;
                    carrick_kernel::dispatch::carrier_loop::wait_for_owner_memory_release(
                        venue, pre_ctx, wait, wake_slot,
                    )?;
                }
            }
        }
    }
    Err(format!("engine next_syscall failed: {err}"))
}

/// The errno the soft carrier's capability profile refuses the stopped
/// syscall `raw` with (a refused fork or exec, a refused handler), its
/// arguments read from `engine`'s guest memory; `None` when the profile
/// admits it. The one capability check every soft A64 stop takes: the soft
/// root lane's and the shared executor's soft exit service.
pub fn soft_capability_refusal<X>(
    capabilities: &carrick_guest_arch::carrier_capabilities::CarrierCapabilities,
    raw: &carrick_hal::RawSyscall,
    engine: &SoftAarch64Engine<X>,
) -> Option<carrick_abi::LinuxErrno>
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    carrick_kernel::dispatch::classify_capability_refusal(
        capabilities,
        raw.number,
        &raw.args,
        |addr| {
            let bytes = engine.read_bytes(addr, 8).ok()?;
            let word = <[u8; 8]>::try_from(bytes.as_slice()).ok()?;
            Some(u64::from_le_bytes(word))
        },
    )
    .map(|refusal| refusal.errno())
}

/// Take the Linux default action of a kernel signal left deliverable at the
/// guest's return boundary (for example `SIGPIPE` from a write to a widowed
/// pipe). The runner refuses custom handlers, so the disposition is `SIG_DFL`:
/// default-ignore signals and `SIGCONT` (the process is never stopped) are
/// discarded, terminating ones end the process, and a stop signal, which has
/// no job control here, fails the run closed.
fn default_signal_death(
    dispatcher: &SyscallDispatcher,
    context: &carrick_kernel::kernel::KernelContext,
    job_control: carrick_guest_arch::carrier_capabilities::JobControl,
) -> Result<Option<i32>, String> {
    let tid = context.thread().registry_id();
    while let Some(signum) = dispatcher.take_deliverable_pending(context, tid) {
        if is_default_ignore_signal(signum) || signum == carrick_abi::LINUX_SIGCONT {
            continue;
        }
        if is_default_stop_signal(signum) {
            // A stop the kernel itself queued (a background tty read, VSUSP)
            // has no refusal errno: the calls that send one are refused by
            // `classify_capability_refusal`. Never drop it silently (the
            // guest would retry its `EINTR` read forever); end the run and
            // name the carrier row.
            return Err(format!(
                "pending stop signal {signum}: carrier job control is {job_control:?}, and the single-process soft runner serves no stop"
            ));
        }
        return Ok(Some(signum));
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments, reason = "one finished run's whole record")]
pub fn finish_single_process_summary<X>(
    engine: &SoftAarch64Engine<X>,
    dispatcher: &mut SyscallDispatcher,
    kernel: &Kernel,
    reporter: CompatReporter,
    refused_by_runner: &std::collections::BTreeMap<u64, u64>,
    exit_code: i32,
    syscalls_dispatched: u64,
    reply_census: Hvc2ReplyCensus,
    terminating_fault: Option<SoftFaultTermination>,
) -> SingleProcessSummary
where
    X: SpawnExecutor + Send + 'static,
    X::Error: core::fmt::Debug,
{
    let frame_inventory = kernel.frame_inventory().snapshot();
    let vmas = dispatcher
        .vma_snapshot_source()
        .snapshot(Instant::now() + Duration::from_secs(1))
        .map_or_else(|_| Vec::new(), |snap| snap.vmas);
    dispatcher.cleanup_sysv_ipc_on_process_exit();
    let mut counted_enosys = sample_el1_counted_enosys(engine);
    let mut merge_count = |nr: u64, count: u64| {
        if let Some(existing) = counted_enosys.iter_mut().find(|(n, _, _)| *n == nr) {
            existing.2 = existing.2.saturating_add(count);
        } else {
            let name = lookup_aarch64(nr).map_or("unknown", |call| call.name);
            counted_enosys.push((nr, name, count));
        }
    };
    let report = reporter.finish();
    for entry in report
        .unhandled_syscalls
        .iter()
        .chain(&report.deferred_syscalls)
    {
        merge_count(entry.number, entry.count);
    }
    for (&nr, &count) in refused_by_runner {
        merge_count(nr, count);
    }
    counted_enosys.sort_by_key(|(nr, _, _)| *nr);
    SingleProcessSummary {
        exit_code,
        stdout: dispatcher.stdout(),
        stderr: dispatcher.stderr(),
        syscalls_dispatched,
        reply_census,
        terminating_fault,
        counted_enosys,
        vmas,
        frame_inventory,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrick_kernel::dispatch::{DispatchOutcome, SyscallRequest};
    use carrick_signal_linux::HostSignalGlue as _;

    static SOFT_SIGNAL_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct SoftSignalGuard;

    impl Drop for SoftSignalGuard {
        fn drop(&mut self) {
            carrick_signal_linux::clear_proc_pending();
            carrick_signal_linux::clear_thread_pending();
        }
    }

    /// #3631 L2b-2 + #3833: the soft dispatcher's bridges are the same ones
    /// every product carrier hands its dispatchers (`KickerGuestTimers`), and
    /// its POSIX timers live on its carrier kernel's per-process
    /// `PosixTimerTable` / `TimerOwner` through the production
    /// `SyscallDispatcher`.
    #[test]
    fn soft_bridges_create_and_arm_a_posix_timer() {
        use carrick_kernel::compat::SyscallArgs;
        use carrick_kernel::dispatch::LinearMemory;

        let _guard = SOFT_SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut dispatcher = SyscallDispatcher::with_bridges(soft_bridges());
        let ctx = dispatcher
            .capture_one_task_context()
            .expect("capture root KernelContext");
        dispatcher.bind_process_timer_delivery(&ctx);
        let mut memory = LinearMemory::new(0x4000, vec![0; 0x100]);
        let reporter = CompatReporter::default();
        let mut far = [0u8; 32];
        far[16..24].copy_from_slice(&3600_i64.to_le_bytes());
        memory.write_bytes(0x4040, &far).expect("write itimerspec");

        assert_eq!(
            dispatcher
                .dispatch(
                    &ctx,
                    SyscallRequest::new(
                        carrick_abi::syscall::nr::TIMER_CREATE.raw(),
                        SyscallArgs::from(
                            [carrick_abi::LINUX_CLOCK_MONOTONIC, 0, 0x4000, 0, 0, 0,]
                        ),
                    ),
                    &mut memory,
                    &reporter,
                )
                .expect("dispatch timer_create"),
            DispatchOutcome::Returned { value: 0 }
        );
        let id = u64::from(u32::from_le_bytes(
            memory
                .read_bytes(0x4000, 4)
                .expect("read timer id")
                .try_into()
                .expect("4-byte timer id"),
        ));
        assert_eq!(id, 1, "the soft carrier allocates its own first timer id");
        assert_eq!(
            dispatcher
                .dispatch(
                    &ctx,
                    SyscallRequest::new(
                        carrick_abi::syscall::nr::TIMER_SETTIME.raw(),
                        SyscallArgs::from([id, 0, 0x4040, 0, 0, 0]),
                    ),
                    &mut memory,
                    &reporter,
                )
                .expect("dispatch timer_settime"),
            DispatchOutcome::Returned { value: 0 }
        );
        assert_eq!(
            dispatcher
                .dispatch(
                    &ctx,
                    SyscallRequest::new(
                        carrick_abi::syscall::nr::TIMER_GETTIME.raw(),
                        SyscallArgs::from([id, 0x4080, 0, 0, 0, 0]),
                    ),
                    &mut memory,
                    &reporter,
                )
                .expect("dispatch timer_gettime"),
            DispatchOutcome::Returned { value: 0 }
        );
        let cur = memory.read_bytes(0x4080, 32).expect("read cur itimerspec");
        let rem_sec = i64::from_le_bytes(cur[16..24].try_into().expect("tv_sec"));
        let rem_nsec = i64::from_le_bytes(cur[24..32].try_into().expect("tv_nsec"));
        assert!(
            rem_sec > 0 || rem_nsec > 0,
            "the armed soft timer {id} has no remaining time: ({rem_sec}, {rem_nsec})"
        );
        assert_eq!(
            dispatcher
                .dispatch(
                    &ctx,
                    SyscallRequest::new(
                        carrick_abi::syscall::nr::TIMER_DELETE.raw(),
                        SyscallArgs::from([id, 0, 0, 0, 0, 0]),
                    ),
                    &mut memory,
                    &reporter,
                )
                .expect("dispatch timer_delete"),
            DispatchOutcome::Returned { value: 0 }
        );
        assert_eq!(
            ctx.kernel().guest_timer_census(),
            carrick_hal::timer_owner::TimerOwnerCensus {
                armed: 0,
                thread_live: false,
                shut_down: false,
            },
            "deleting the last soft timer joins the carrier's timer thread"
        );
    }

    /// Minimal valid static AArch64 ELF (one executable page with a single NOP)
    /// for booting a production soft A64 carrier via [`boot_soft_root`].
    fn minimal_soft_aarch64_elf() -> Vec<u8> {
        const ENTRY_VA: u64 = 0x0040_0000;
        const A64_NOP: u32 = 0xd503_201f;
        let mut elf = vec![0u8; 0x2000];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[6] = 1; // EV_CURRENT
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        elf[24..32].copy_from_slice(&ENTRY_VA.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        let ph = 64usize;
        elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        elf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
        elf[ph + 8..ph + 16].copy_from_slice(&0x1000u64.to_le_bytes()); // p_offset
        elf[ph + 16..ph + 24].copy_from_slice(&ENTRY_VA.to_le_bytes()); // p_vaddr
        elf[ph + 24..ph + 32].copy_from_slice(&ENTRY_VA.to_le_bytes()); // p_paddr
        elf[ph + 32..ph + 40].copy_from_slice(&0x1000u64.to_le_bytes()); // p_filesz
        elf[ph + 40..ph + 48].copy_from_slice(&0x1000u64.to_le_bytes()); // p_memsz
        elf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align
        elf[0x1000..0x1004].copy_from_slice(&A64_NOP.to_le_bytes());
        elf
    }

    struct BootOnlySoftExecutor;

    impl carrick_softcpu_aarch64::dispatch::ExecuteBlock for BootOnlySoftExecutor {
        type Error = String;
        type Code = ();

        fn prepare(
            &mut self,
            _block: &carrick_softcpu_aarch64::translate::TranslatedBlock,
        ) -> Result<(), Self::Error> {
            Ok(())
        }

        fn execute(
            &mut self,
            _block: &carrick_softcpu_aarch64::translate::TranslatedBlock,
            _code: &(),
            _cpu: &mut carrick_softcpu_aarch64::state::CpuState,
        ) -> Result<usize, Self::Error> {
            Err("BootOnlySoftExecutor does not execute guest blocks".to_owned())
        }
    }

    impl SpawnExecutor for BootOnlySoftExecutor {
        type Spawner = ();

        fn spawner(&self) -> Self::Spawner {}

        fn spawn(_spawner: &Self::Spawner) -> Result<Self, Self::Error> {
            Ok(Self)
        }
    }

    /// Boot one soft root through the production entry, serialized with
    /// every other soft root boot in this binary (one carrier lease).
    fn boot_fork_stock_witness(
        path: &str,
    ) -> (
        std::sync::MutexGuard<'static, ()>,
        SoftSeatCarrier<BootOnlySoftExecutor>,
    ) {
        let guard = SOFT_SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let elf = minimal_soft_aarch64_elf();
        let config = SoftSingleProcessConfig::new(&elf, path);
        let carrier = boot_soft_root(&config, BootOnlySoftExecutor)
            .expect("boot soft root")
            .into_carrier();
        (guard, carrier)
    }

    fn fork_pool_slot(index: u64) -> carrick_guest_arch::RootGpa {
        carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(
            carrick_el1_abi::AARCH64_STAGE1_TABLE_POOL_BASE
                + index * carrick_aarch64::stage1_authority::STAGE1_TABLE_ARENA_SIZE,
        ))
        .expect("a pool slot is page aligned")
    }

    /// #4102 L6a-2 PR 2 part 2a: the production soft boot installs the
    /// carrier's one native fork stock before the guest runs. Every stocked
    /// table page lies in the first stage-1 pool slots and resolves, clean,
    /// through the soft frame venue. Every lifecycle record lies in the one
    /// extent the stock mapped, which the aperture authenticates by its
    /// grant identity, and resolves through the venue to that extent's
    /// window, not to another owner's retained window.
    #[test]
    fn soft_boot_installs_one_native_fork_stock_that_its_frame_venue_resolves() {
        use carrick_hal::fork_stock::frame_venue::{lifecycle_window, tables_clean};
        let (_guard, carrier) = boot_fork_stock_witness("/soft-fork-stock");
        let engine = carrier.engine.as_ref().expect("booted engine");
        let arenas = carrick_aarch64::Aarch64Vmm::native_fork_table_arenas(engine.vm());
        assert_eq!(arenas, 8);
        let pool = carrick_el1_abi::AARCH64_STAGE1_TABLE_POOL_BASE;
        let arena = carrick_aarch64::stage1_authority::STAGE1_TABLE_ARENA_SIZE;
        engine.vm().with_fork_stock(|stock, stage2, extent| {
            let tables = stock.table_stock();
            assert_eq!(
                tables.len(),
                arenas * (arena / 4096) as usize,
                "the booted carrier stocked no table, or not every arena's"
            );
            assert!(
                tables.iter().all(|page| {
                    let raw = page.address().raw();
                    raw >= pool && raw < pool + arenas as u64 * arena
                }),
                "a stocked table page lies outside the first pool slots"
            );
            // SAFETY: the stock's own table frames, in arena windows the
            // stage 2 (borrowed for this read) keeps installed read-write;
            // no guest runs on this booted carrier, so nothing writes them.
            assert!(
                unsafe { tables_clean(stage2, tables) },
                "a stocked table page does not resolve through the soft venue, or is dirty"
            );
            let lifecycles = stock.lifecycle_stock();
            assert_eq!(
                lifecycles.len(),
                carrick_el1_abi::EL1_DYNAMIC_METADATA_EXTENT_SIZE
                    / carrick_el1_abi::LIFECYCLE_SLOT_STRIDE as usize,
                "the booted carrier stocked no lifecycle record, or not one extent's"
            );
            let extent =
                extent.expect("the stock's lifecycle extent is not one the aperture holds");
            assert_eq!(
                extent.len(),
                carrick_el1_abi::EL1_DYNAMIC_METADATA_EXTENT_SIZE as u64
            );
            assert!(
                lifecycles.iter().all(|life| {
                    let page = life.page.raw();
                    page >= extent.base()
                        && page < extent.base() + extent.len()
                        // SAFETY: the stock's own lifecycle record in its
                        // retained read-write extent; the window is dropped
                        // at once, unread.
                        && unsafe { lifecycle_window(stage2, *life) }.is_some()
                }),
                "a stocked lifecycle record lies outside the stock's own extent, or has no window"
            );
        });
    }

    /// The root's ASID is the carrier allocator's, the allocator the fork
    /// stock hands every child's ASID from: the next ASID the stock or the
    /// hook hands out is not the root's, nor each other's.
    #[test]
    fn soft_root_asid_comes_from_the_allocator_that_hands_out_child_asids() {
        let (_guard, mut carrier) = boot_fork_stock_witness("/soft-root-asid");
        carrier.start_zone().expect("start the root's zone");
        let root_asid = carrier.zone.as_ref().expect("the root's zone").root_ttbr0() >> 48;
        assert_ne!(root_asid, 0, "the root runs on the maintenance root's ASID");
        let engine = carrier.engine.as_ref().expect("booted engine");
        let stock_child = engine.vm().with_fork_stock(|stock, _, _| {
            stock
                .tags()
                .allocate()
                .expect("a child's ASID from the stock")
        });
        assert_ne!(
            u64::from(stock_child.raw()),
            root_asid,
            "the fork stock handed a child the root's ASID"
        );
        let hook_child = carrick_aarch64::Aarch64Vmm::carrier_asid_allocator(engine.vm())
            .expect("the soft carrier's ASID allocator")
            .allocate()
            .expect("a child's ASID");
        assert_ne!(
            u64::from(hook_child.raw()),
            root_asid,
            "the carrier allocator handed a child the root's ASID"
        );
        assert_ne!(
            hook_child.raw(),
            stock_child.raw(),
            "the hook's allocator is not the stock's"
        );
    }

    /// #4208: a cancellation and a scheduling prompt can arrive in either
    /// order before the first block. The production dispatcher must return
    /// the cancellation and retain the independent scheduling request. No
    /// block executor is called before this stop.
    #[test]
    fn soft_zone_reschedule_survives_a_concurrent_host_kick() {
        use carrick_aarch64::{Aarch64Vcpu, vmm::Aarch64Exit};

        for host_first in [false, true] {
            let (_guard, mut carrier) = boot_fork_stock_witness("/soft-zone-kick");
            carrier.start_zone().expect("start the root's zone");
            let engine = carrier.engine.as_mut().expect("booted engine");
            let handle = engine.kick_handle();
            assert!(!handle.run_requested());
            if host_first {
                carrick_kernel::el1_zone::kick_slot(SOFT_ZONE_SLOT);
            }
            let before = crate::SoftKickHandle::requests_on_current_thread();
            carrick_kernel::el1_zone::resched_slot(SOFT_ZONE_SLOT);
            let after = crate::SoftKickHandle::requests_on_current_thread();
            assert_eq!(after.2, before.2 + 1, "reschedule must notify WFI once");
            assert!(handle.run_requested(), "reschedule must interrupt a run");
            if !host_first {
                carrick_kernel::el1_zone::kick_slot(SOFT_ZONE_SLOT);
            }
            assert!(matches!(
                Aarch64Vcpu::run(engine.vcpu_mut()),
                Ok(Aarch64Exit::Kicked)
            ));
            assert!(
                handle.run_requested(),
                "host cancellation consumed the reschedule (host_first={host_first})"
            );
        }
    }

    /// #4141: `ZoneTables::queued_on_cpu(cpu)` sums only the slots bound to
    /// `cpu`. The soft A64 carrier runs guest CPU 0 on `SOFT_ZONE_SLOT`, so
    /// starting its zone, vacating for idle, and reloading a task must publish
    /// `bound_cpu` (`Some(0)` by default) instead of `None`.
    #[test]
    fn soft_zone_publishes_bound_cpu_across_start_vacate_and_reload() {
        let (_guard, mut carrier) = boot_fork_stock_witness("/soft-zone-bound-cpu");
        carrier.start_zone().expect("start the root's zone");
        let zone = carrick_el1_abi::zone_tables().expect("soft zone tables published");
        assert_eq!(
            zone.slot(SOFT_ZONE_SLOT).bound_cpu(),
            Some(0),
            "start_zone must publish slot 0's bound guest CPU"
        );

        let passes = carrick_el1_abi::OwedPasses::new();
        let member = zone
            .alloc_record(carrick_el1_abi::ThreadIdentity {
                tid: 41_410,
                serial: 41_410,
                mm: carrier.zone.as_ref().expect("soft zone").mm.raw(),
                file_table: 0,
                generation: 1,
                affinity_source: carrier
                    .root
                    .as_ref()
                    .expect("root thread")
                    .control_slot()
                    .affinity_source(),
                affinity: 1 << 0,
                lifecycle_page: 0,
                control_slot: 0,
            })
            .expect("allocate member record");
        assert!(
            zone.requeue_preempted(SOFT_ZONE_SLOT, member, &passes)
                .is_queued()
        );
        assert_eq!(
            zone.queued_on_cpu(0),
            1,
            "a ring member queued on soft slot 0 must register as CPU 0 demand"
        );
        assert_eq!(zone.queued_on_cpu(1), 0);

        let generation = carrick_kernel::kernel::objects::ExecutionGeneration::from_raw(1);
        let _ = carrier.zone.as_mut().expect("soft zone").vacate_task_slot();
        assert_eq!(
            zone.slot(SOFT_ZONE_SLOT).bound_cpu(),
            Some(0),
            "vacating slot 0 for idle must keep its bound guest CPU"
        );
        assert_eq!(zone.queued_on_cpu(0), 1);

        let root = Arc::clone(carrier.root.as_ref().expect("root thread"));
        carrier
            .zone
            .as_mut()
            .expect("soft zone")
            .occupy_task_slot(&root, generation, 0)
            .map(|loaded| assert_eq!(loaded, ResidentSlotLoaded::Runs))
            .expect("reoccupy slot 0");
        assert_eq!(
            zone.slot(SOFT_ZONE_SLOT).bound_cpu(),
            Some(0),
            "reloading slot 0 must keep its bound guest CPU"
        );
        assert_eq!(zone.queued_on_cpu(0), 1);

        // Updating `bound_cpu` (as `SoftA64Seat::note_bound_cpu` does) moves
        // the published CPU on the next idle/load boundary; `None` unbinds it.
        carrier.set_bound_cpu(Some(carrick_hal::GuestCpuId::new(2)));
        let _ = carrier.zone.as_mut().expect("soft zone").vacate_task_slot();
        assert_eq!(zone.slot(SOFT_ZONE_SLOT).bound_cpu(), Some(2));
        assert_eq!(zone.queued_on_cpu(2), 1);
        assert_eq!(zone.queued_on_cpu(0), 0);
        carrier
            .zone
            .as_mut()
            .expect("soft zone")
            .occupy_task_slot(&root, generation, 0)
            .map(|loaded| assert_eq!(loaded, ResidentSlotLoaded::Runs))
            .expect("reoccupy slot 0 on CPU 2");
        assert_eq!(zone.slot(SOFT_ZONE_SLOT).bound_cpu(), Some(2));
        assert_eq!(zone.queued_on_cpu(2), 1);

        carrier.set_bound_cpu(None);
        let _ = carrier.zone.as_mut().expect("soft zone").vacate_task_slot();
        assert_eq!(zone.slot(SOFT_ZONE_SLOT).bound_cpu(), None);
        assert_eq!(zone.queued_on_cpu(0), 0);
        assert_eq!(zone.queued_on_cpu(2), 0);

        // Drain the synthetic queued record and drop our root Arc before
        // carrier retirement unmaps the EL1 region.
        drop(root);
        let _ = zone.drain_slot(
            SOFT_ZONE_SLOT,
            &mut |record, _| zone.free_record(record.id),
            &passes,
        );
        carrier.retire().expect("retire carrier");
    }

    /// #4280 (Defect B): `enter_idle_entry` overwrites `TTBR0`/`TTBR1` with the
    /// carrier maintenance root. On `SoftZoneExit::Requeued`, `installed_space`
    /// still names the root's `mm`. If `SoftZone::serve_idle_exit` does not
    /// release `installed_space` after moving to the maintenance root (mirroring
    /// `carrick-el1::sched::leave_space`), the next `sched::idle` switch-in
    /// feeds `(installed=mm, live=idle)` to `switch_in_root` and triggers
    /// `SwitchInStaleRoot`. `SoftZone::run_idle` must likewise refuse to enter
    /// idle while a space is still installed on slot 0.
    #[test]
    fn soft_zone_serve_idle_exit_vacates_installed_space_and_run_idle_refuses_it() {
        use carrick_aarch64::{Aarch64Vcpu as _, Aarch64Vmm as _};
        use carrick_hal::SysReg;
        use carrick_sched_core::{KeptAuthority, KeptGrant, SwitchInRoot, switch_in_root};

        const TTBR_BADDR: u64 = 0x0000_ffff_ffff_fffe;

        let (_guard, mut carrier) = boot_fork_stock_witness("/soft-zone-idle-leave-space");
        carrier.start_zone().expect("start the root's zone");
        let zone = carrick_el1_abi::zone_tables().expect("soft zone tables published");
        let soft_zone = carrier.zone.as_ref().expect("soft zone");
        let mm = soft_zone.mm.raw();
        assert_eq!(
            zone.installed_space(SOFT_ZONE_SLOT),
            mm,
            "start_zone installs the root's space on slot 0"
        );
        let engine = carrier.engine.as_mut().expect("booted engine");
        let idle = engine
            .vm()
            .carrier_maintenance_root()
            .expect("maintenance root")
            .raw();
        let before_ttbr0 = engine
            .vcpu()
            .get_sys_reg(SysReg::Ttbr0)
            .expect("read live TTBR0");
        assert_ne!(
            before_ttbr0 & TTBR_BADDR,
            idle & TTBR_BADDR,
            "root starts on its own page-table root, not the maintenance root"
        );
        let dispatcher = carrier
            .dispatcher
            .as_ref()
            .expect("dispatcher")
            .lock()
            .expect("lock dispatcher");
        soft_zone
            .serve_idle_exit(engine, &dispatcher)
            .expect("serve_idle_exit with installed space");
        drop(dispatcher);

        let after_ttbr0 = engine
            .vcpu()
            .get_sys_reg(SysReg::Ttbr0)
            .expect("read TTBR0 after serve_idle_exit");
        let after_ttbr1 = engine
            .vcpu()
            .get_sys_reg(SysReg::Ttbr1)
            .expect("read TTBR1 after serve_idle_exit");
        let after_pc = engine
            .vcpu()
            .get_reg(carrick_hal::Reg::Pc)
            .expect("read PC after serve_idle_exit");
        let after_installed = zone.installed_space(SOFT_ZONE_SLOT);
        let authority = match zone.spaces.kept_authority(mm) {
            KeptAuthority::Open(grant) => KeptAuthority::Open(KeptGrant {
                root: grant.root & TTBR_BADDR,
                ..grant
            }),
            other => other,
        };
        let decision = switch_in_root(
            after_installed,
            mm,
            Some(after_ttbr0 & TTBR_BADDR),
            authority,
            idle & TTBR_BADDR,
        );

        let mut failures = Vec::new();
        if after_ttbr0 != idle || after_ttbr1 != idle {
            failures.push(format!(
                "expected idle roots {idle:#x}, got ttbr0={after_ttbr0:#x} ttbr1={after_ttbr1:#x}"
            ));
        }
        if after_pc != carrick_mem::memory::el1_idle_entry_va() {
            failures.push(format!("expected el1_idle_entry_va, got pc={after_pc:#x}"));
        }
        if after_installed != 0 {
            failures.push(format!(
                "serve_idle_exit left installed_space={after_installed:#x} under maintenance root"
            ));
        }
        if decision == SwitchInRoot::StaleWord {
            failures.push("next switch_in_root hit SwitchInRoot::StaleWord".to_owned());
        }

        // `run_idle` must refuse to enter the idle loop with a space installed.
        let installed_again = zone
            .install_space(SOFT_ZONE_SLOT, mm)
            .expect("reinstall root space for run_idle guard check");
        assert_eq!(zone.installed_space(SOFT_ZONE_SLOT), mm);
        engine
            .vcpu_mut()
            .set_sys_reg(SysReg::Ttbr0, installed_again.ttbr0)
            .expect("restore root ttbr0");
        engine
            .vcpu_mut()
            .set_sys_reg(SysReg::Ttbr1, installed_again.ttbr1)
            .expect("restore root ttbr1");
        let run_idle_result = soft_zone.run_idle(engine, |_| ());
        if run_idle_result.is_ok() {
            failures.push("run_idle entered idle with installed_space != 0".to_owned());
        }
        let _ = zone.release_space(SOFT_ZONE_SLOT);
        carrier.retire().expect("retire carrier");
        assert!(
            failures.is_empty(),
            "SoftZone idle entry violated #1100:\n{}",
            failures.join("\n")
        );
    }

    /// The install hook on the booted carrier: an identical install is a
    /// no-op, and an install of other arenas is refused with the stock and
    /// the stage 2 unchanged.
    #[test]
    fn soft_fork_stock_hook_keeps_an_identical_install_and_refuses_another() {
        use carrick_aarch64::Aarch64Vmm as _;
        use carrick_hal::fork_stock::NativeForkStockResources;
        let (_guard, carrier) = boot_fork_stock_witness("/soft-fork-stock-hook");
        let engine = carrier.engine.as_ref().expect("booted engine");
        let inventory = carrier
            .kernel
            .as_ref()
            .expect("booted kernel")
            .physical_frame_inventory();
        let stocked = || {
            engine
                .vm()
                .with_fork_stock(|stock, _, extent| (stock.table_stock().to_vec(), extent))
        };
        let before = stocked();

        engine
            .vm()
            .install_native_fork_stock(NativeForkStockResources {
                tables: crate::facade::SoftForkTables::first_pool_slots(
                    engine.vm().native_fork_table_arenas(),
                )
                .expect("the boot's arenas"),
                inventory: Arc::clone(&inventory),
            })
            .expect("an identical install is a no-op");
        assert_eq!(stocked(), before, "an identical install changed the stock");

        let foreign = fork_pool_slot(100);
        let refused = engine
            .vm()
            .install_native_fork_stock(NativeForkStockResources {
                tables: crate::facade::SoftForkTables::from_arenas(vec![foreign]),
                inventory,
            });
        let Err(carrick_hal::TrapError::Hypervisor(message)) = refused else {
            panic!("an install of other arenas answered {refused:?}");
        };
        assert!(
            message.contains("already installed"),
            "the refusal was not the installed stock's: {message}"
        );
        assert_eq!(stocked(), before, "a refused install changed the stock");
        assert!(
            carrick_hal::GuestVmBackend::host_ptr(engine.backend(), foreign.address().raw(), 4096)
                .is_none(),
            "a refused install mapped its arena"
        );
    }

    /// #4125 (P3 of #4114): the production soft A64 root boot binds the
    /// carrier's single realtime calibration (#4156) to the container's
    /// `ClockDomain`, as HVF and x86 CPL0 do, so EL1 serves CLOCK_REALTIME
    /// (`counter_ns + word`) for ring-owned threads AND every container clock
    /// adjustment (`clock_settime`, `settimeofday`, `adjtimex`) re-publishes
    /// the ring realtime word.
    #[test]
    fn soft_a64_root_boot_binds_the_ring_realtime_word() {
        let _guard = SOFT_SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let elf = minimal_soft_aarch64_elf();
        let config = SoftSingleProcessConfig::new(&elf, "/soft-realtime-witness");
        let unix_ns = || {
            u64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("wall clock after the Unix epoch")
                    .as_nanos(),
            )
            .expect("wall clock in u64 nanoseconds")
        };
        let booted = boot_soft_root(&config, BootOnlySoftExecutor).expect("boot soft root");
        let container = booted.dispatcher.container();
        let carrier = booted.into_carrier();
        let word = carrick_el1_abi::zone_tables()
            .expect("the booted soft root's zone tables")
            .realtime_offset()
            .expect("the soft root boot publishes the ring realtime word");
        let before = unix_ns();
        let count = carrier
            .engine()
            .expect("booted soft engine")
            .vcpu()
            .virtual_clock()
            .now()
            .raw();
        let after = unix_ns();
        let realtime = count.wrapping_add(word);
        // The word was calibrated during boot from the shared host uptime
        // clock (#4156); a second either side covers preemption skew.
        assert!(
            realtime >= before.saturating_sub(1_000_000_000)
                && realtime <= after.saturating_add(1_000_000_000),
            "counter_ns + word is the wall clock: count {count}, word {word}, \
             realtime {realtime}, wall clock [{before}, {after}]"
        );
        // Stepping the container's ClockDomain must re-publish the ring
        // realtime word (and expose the carrier's bound calibration on
        // `vvar_realtime_off_ns`); without `bind_ring_realtime`, the zone
        // word stays frozen at its boot value.
        const STEP_NS: i64 = 5_123_456_789;
        container
            .clock()
            .try_step_realtime_offset_ns(STEP_NS)
            .expect("step container realtime clock");
        let expected = word.wrapping_add(STEP_NS as u64);
        let updated = carrick_el1_abi::zone_tables()
            .expect("the booted soft root's zone tables")
            .realtime_offset()
            .expect("ring realtime word remains published after step");
        assert_eq!(
            updated, expected,
            "container clock step must re-publish the soft A64 ring realtime word"
        );
        assert_eq!(
            container.clock().vvar_realtime_off_ns(),
            Some(expected),
            "container clock must keep the soft carrier's bound realtime calibration"
        );
    }

    /// #3833: the production soft A64 carrier (`boot_soft_root` ->
    /// `SoftSeatCarrier`) binds the shared per-process `ProcessTimerDelivery`
    /// onto its carrier `Kernel`'s `PosixTimerTable` / `TimerOwner`:
    ///
    /// - a POSIX timer armed through the booted dispatcher actually FIRES from
    ///   the carrier's `TimerOwner` thread, wakes the root task, and delivers
    ///   `SIGALRM` with the exact `SI_TIMER` `si_timerid` and high-bit 64-bit
    ///   `si_value` through `rt_sigtimedwait`;
    /// - a second live soft carrier/process using `soft_bridges()` gets its own
    ///   per-process timer table starting at id 1, is refused (`EINVAL`) on the
    ///   root's timers, and delivers its own expiry only to itself;
    /// - retiring `SoftSeatCarrier` shuts down the carrier's `TimerOwner` and
    ///   joins its thread even when an external `Arc<Kernel>` clone outlives
    ///   the carrier.
    #[test]
    fn soft_a64_carrier_posix_timer_fires_on_per_process_table() {
        use carrick_kernel::compat::SyscallArgs;
        use carrick_kernel::dispatch::LinearMemory;
        use carrick_kernel::kernel::objects::TaskWakeEnrollment;

        let _guard = SOFT_SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let elf = minimal_soft_aarch64_elf();
        let config = SoftSingleProcessConfig::new(&elf, "/soft-timer-witness");
        let mut carrier = boot_soft_root(&config, BootOnlySoftExecutor)
            .expect("boot soft root")
            .into_carrier();

        let kernel_probe = {
            let SoftRootView {
                context,
                dispatcher,
                kernel,
                ..
            } = carrier.root_view().expect("booted soft root view");
            let mut dispatcher = dispatcher.lock().expect("lock soft dispatcher");
            let mut memory = LinearMemory::new(0x4000, vec![0; 0x300]);
            let reporter = CompatReporter::default();

            // Write a sigevent (SIGEV_SIGNAL = 0, SIGALRM, asymmetric high-bit si_value)
            // so truncation or sign-extension of the 64-bit payload fails loudly.
            let expected_si_value: i64 = i64::MIN + 0x5a5a_0001;
            let mut sigev = [0u8; 16];
            sigev[0..8].copy_from_slice(&expected_si_value.to_le_bytes());
            sigev[8..12].copy_from_slice(&carrick_abi::LINUX_SIGALRM.to_le_bytes());
            sigev[12..16].copy_from_slice(&0_i32.to_le_bytes());
            memory.write_bytes(0x4000, &sigev).expect("write sigevent");

            // Create timer 1 on the soft root process.
            assert_eq!(
                dispatcher
                    .dispatch(
                        context,
                        SyscallRequest::new(
                            carrick_abi::syscall::nr::TIMER_CREATE.raw(),
                            SyscallArgs::from([
                                carrick_abi::LINUX_CLOCK_MONOTONIC,
                                0x4000,
                                0x4020,
                                0,
                                0,
                                0,
                            ]),
                        ),
                        &mut memory,
                        &reporter,
                    )
                    .expect("dispatch timer_create"),
                DispatchOutcome::Returned { value: 0 }
            );
            let root_id = u64::from(u32::from_le_bytes(
                memory
                    .read_bytes(0x4020, 4)
                    .expect("read root timer id")
                    .try_into()
                    .expect("4-byte id"),
            ));
            assert_eq!(root_id, 1, "soft root allocates from its own first id");

            // Subscribe to the task's wake before arming so wakeup is event-driven.
            let wake_gen = context.task().wake_generation();
            let (wake_tx, wake_rx) = std::sync::mpsc::channel::<()>();
            let wake_tx = std::sync::Mutex::new(Some(wake_tx));
            let wake_enrollment = context.task().subscribe_wake(
                wake_gen,
                Arc::new(move |_| {
                    if let Some(tx) = wake_tx
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take()
                    {
                        let _ = tx.send(());
                    }
                }),
            );

            // Arm a 1 ms one-shot timer.
            let mut short_spec = [0u8; 32];
            short_spec[24..32].copy_from_slice(&1_000_000_i64.to_le_bytes());
            memory
                .write_bytes(0x4040, &short_spec)
                .expect("write short itimerspec");
            assert_eq!(
                dispatcher
                    .dispatch(
                        context,
                        SyscallRequest::new(
                            carrick_abi::syscall::nr::TIMER_SETTIME.raw(),
                            SyscallArgs::from([root_id, 0, 0x4040, 0, 0, 0]),
                        ),
                        &mut memory,
                        &reporter,
                    )
                    .expect("dispatch timer_settime"),
                DispatchOutcome::Returned { value: 0 }
            );

            // Wait for the carrier's TimerOwner thread to fire and wake the root task.
            match wake_enrollment {
                TaskWakeEnrollment::Ready(_) => {}
                TaskWakeEnrollment::Subscribed(_sub) => {
                    wake_rx
                        .recv_timeout(Duration::from_secs(5))
                        .expect("soft carrier POSIX timer must fire and wake the root task");
                }
            }

            // Consume the delivered signal + SI_TIMER payload via production rt_sigtimedwait.
            let alrm_mask = 1u64 << (carrick_abi::LINUX_SIGALRM - 1);
            memory
                .write_bytes(0x4080, &alrm_mask.to_le_bytes())
                .expect("write sigset");
            memory
                .write_bytes(0x4090, &[0u8; 16])
                .expect("write zero timespec");
            memory
                .write_bytes(0x4100, &[0xa5u8; 128])
                .expect("poison siginfo_t");
            assert_eq!(
                dispatcher
                    .dispatch(
                        context,
                        SyscallRequest::new(
                            carrick_abi::syscall::nr::RT_SIGTIMEDWAIT.raw(),
                            SyscallArgs::from([0x4080, 0x4100, 0x4090, 8, 0, 0]),
                        ),
                        &mut memory,
                        &reporter,
                    )
                    .expect("dispatch rt_sigtimedwait"),
                DispatchOutcome::Returned {
                    value: i64::from(carrick_abi::LINUX_SIGALRM),
                }
            );
            let siginfo = memory.read_bytes(0x4100, 32).expect("read siginfo_t");
            let si_signo = i32::from_le_bytes(siginfo[0..4].try_into().expect("si_signo"));
            let si_code = i32::from_le_bytes(siginfo[8..12].try_into().expect("si_code"));
            let si_timerid = i32::from_le_bytes(siginfo[16..20].try_into().expect("si_timerid"));
            let si_value = i64::from_le_bytes(siginfo[24..32].try_into().expect("si_value"));
            assert_eq!(si_signo, carrick_abi::LINUX_SIGALRM);
            assert_eq!(si_code, carrick_abi::LINUX_SI_TIMER);
            assert_eq!(si_timerid, 1);
            assert_eq!(si_value, expected_si_value);

            // Second live soft carrier/process in the same host process uses
            // its own per-process PosixTimerTable + TimerOwner and cannot see
            // or receive the first carrier's timers.
            assert_eq!(
                dispatcher
                    .dispatch(
                        context,
                        SyscallRequest::new(
                            carrick_abi::syscall::nr::TIMER_CREATE.raw(),
                            SyscallArgs::from([
                                carrick_abi::LINUX_CLOCK_MONOTONIC,
                                0,
                                0x4020,
                                0,
                                0,
                                0,
                            ]),
                        ),
                        &mut memory,
                        &reporter,
                    )
                    .expect("dispatch root second timer_create"),
                DispatchOutcome::Returned { value: 0 }
            );
            let root_second = u64::from(u32::from_le_bytes(
                memory
                    .read_bytes(0x4020, 4)
                    .expect("read root second timer id")
                    .try_into()
                    .expect("4-byte id"),
            ));
            assert_eq!(root_second, 2);

            let mut peer = SyscallDispatcher::with_bridges(soft_bridges());
            let peer_ctx = peer
                .capture_one_task_context()
                .expect("capture peer KernelContext");
            peer.bind_process_timer_delivery(&peer_ctx);
            assert_eq!(
                peer.dispatch(
                    &peer_ctx,
                    SyscallRequest::new(
                        carrick_abi::syscall::nr::TIMER_CREATE.raw(),
                        SyscallArgs::from(
                            [carrick_abi::LINUX_CLOCK_MONOTONIC, 0, 0x4020, 0, 0, 0,]
                        ),
                    ),
                    &mut memory,
                    &reporter,
                )
                .expect("dispatch peer timer_create"),
                DispatchOutcome::Returned { value: 0 }
            );
            let peer_first = u64::from(u32::from_le_bytes(
                memory
                    .read_bytes(0x4020, 4)
                    .expect("read peer timer id")
                    .try_into()
                    .expect("4-byte id"),
            ));
            assert_eq!(peer_first, 1, "peer allocates from its own first id");
            assert_eq!(
                peer.dispatch(
                    &peer_ctx,
                    SyscallRequest::new(
                        carrick_abi::syscall::nr::TIMER_GETTIME.raw(),
                        SyscallArgs::from([root_second, 0x4040, 0, 0, 0, 0]),
                    ),
                    &mut memory,
                    &reporter,
                )
                .expect("dispatch peer timer_gettime on root timer"),
                DispatchOutcome::Errno {
                    errno: carrick_abi::LINUX_EINVAL,
                },
                "peer must not read root's POSIX timer"
            );
            // Fire peer's timer and verify it lands only on peer, never on root.
            let peer_wake_gen = peer_ctx.task().wake_generation();
            let (peer_tx, peer_rx) = std::sync::mpsc::channel::<()>();
            let peer_tx = std::sync::Mutex::new(Some(peer_tx));
            let peer_wake = peer_ctx.task().subscribe_wake(
                peer_wake_gen,
                Arc::new(move |_| {
                    if let Some(tx) = peer_tx
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take()
                    {
                        let _ = tx.send(());
                    }
                }),
            );
            assert_eq!(
                peer.dispatch(
                    &peer_ctx,
                    SyscallRequest::new(
                        carrick_abi::syscall::nr::TIMER_SETTIME.raw(),
                        SyscallArgs::from([peer_first, 0, 0x4040, 0, 0, 0]),
                    ),
                    &mut memory,
                    &reporter,
                )
                .expect("arm peer short timer"),
                DispatchOutcome::Returned { value: 0 }
            );
            match peer_wake {
                TaskWakeEnrollment::Ready(_) => {}
                TaskWakeEnrollment::Subscribed(_sub) => {
                    peer_rx
                        .recv_timeout(Duration::from_secs(5))
                        .expect("peer soft timer must fire and wake peer");
                }
            }
            assert_eq!(
                peer.dispatch(
                    &peer_ctx,
                    SyscallRequest::new(
                        carrick_abi::syscall::nr::RT_SIGTIMEDWAIT.raw(),
                        SyscallArgs::from([0x4080, 0x4100, 0x4090, 8, 0, 0]),
                    ),
                    &mut memory,
                    &reporter,
                )
                .expect("consume peer signal"),
                DispatchOutcome::Returned {
                    value: i64::from(carrick_abi::LINUX_SIGALRM),
                }
            );
            assert_eq!(
                dispatcher
                    .dispatch(
                        context,
                        SyscallRequest::new(
                            carrick_abi::syscall::nr::RT_SIGTIMEDWAIT.raw(),
                            SyscallArgs::from([0x4080, 0x4100, 0x4090, 8, 0, 0]),
                        ),
                        &mut memory,
                        &reporter,
                    )
                    .expect("root must have no leaked signal from peer"),
                DispatchOutcome::Errno {
                    errno: carrick_abi::LINUX_EAGAIN,
                }
            );
            assert_eq!(
                peer.dispatch(
                    &peer_ctx,
                    SyscallRequest::new(
                        carrick_abi::syscall::nr::TIMER_DELETE.raw(),
                        SyscallArgs::from([peer_first, 0, 0, 0, 0, 0]),
                    ),
                    &mut memory,
                    &reporter,
                )
                .expect("delete peer timer"),
                DispatchOutcome::Returned { value: 0 }
            );

            // Arm a far periodic timer on the root process and hold an Arc<Kernel>
            // across SoftSeatCarrier::retire to prove teardown closes TimerOwner.
            let mut periodic = [0u8; 32];
            periodic[8..16].copy_from_slice(&1_000_000_i64.to_le_bytes()); // it_interval = 1 ms
            periodic[16..24].copy_from_slice(&3600_i64.to_le_bytes()); // it_value = 1 hour
            memory
                .write_bytes(0x4040, &periodic)
                .expect("write periodic itimerspec");
            assert_eq!(
                dispatcher
                    .dispatch(
                        context,
                        SyscallRequest::new(
                            carrick_abi::syscall::nr::TIMER_SETTIME.raw(),
                            SyscallArgs::from([root_second, 0, 0x4040, 0, 0, 0]),
                        ),
                        &mut memory,
                        &reporter,
                    )
                    .expect("arm periodic timer before carrier retire"),
                DispatchOutcome::Returned { value: 0 }
            );
            assert_eq!(
                kernel.guest_timer_census(),
                carrick_hal::timer_owner::TimerOwnerCensus {
                    armed: 1,
                    thread_live: true,
                    shut_down: false,
                }
            );
            Arc::clone(kernel)
        };

        let engine = carrier.retire().expect("retire soft carrier");
        let after_retire = kernel_probe.guest_timer_census();
        // Drop the extra Kernel clone before the engine unmaps the EL1 region
        // (even if the assertion below fails).
        drop(kernel_probe);
        drop(engine);
        assert_eq!(
            after_retire,
            carrick_hal::timer_owner::TimerOwnerCensus {
                armed: 0,
                thread_live: false,
                shut_down: true,
            },
            "SoftSeatCarrier::retire must close the carrier kernel's TimerOwner"
        );
    }

    #[test]
    fn soft_bridges_deliver_host_sigterm_via_signal_linux() {
        let _lock = SOFT_SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        carrick_signal_linux::clear_proc_pending();
        carrick_signal_linux::clear_thread_pending();
        let _guard = SoftSignalGuard;

        let bridges = soft_bridges();
        assert!(
            !SoftSignalGlue::is_claimed(carrick_abi::LINUX_SIGKILL),
            "SIGKILL is uncatchable and must not be claimed"
        );
        assert!(SoftSignalGlue::is_claimed(carrick_abi::LINUX_SIGTERM));

        carrick_signal_linux::publish_process_signal(carrick_abi::LINUX_SIGTERM);
        let event = bridges
            .host_signal
            .take_pending_event_for(1)
            .expect("soft_bridges must drain host SIGTERM from carrick-signal-linux");
        assert_eq!(event.signum, carrick_abi::LINUX_SIGTERM);
    }

    /// #3531: a stop the kernel itself queued (thread-directed `SIGSTOP`, or a
    /// process-directed tty `SIGTTIN`) reaches the runner's pre-entry decision
    /// through the real dispatcher pending queues. Under `JobControl::Refused`
    /// the decision errors and names the row; ignored signals and `SIGCONT`
    /// ahead of it are discarded. The full run loop needs a separate witness
    /// (#3572).
    #[test]
    fn kernel_queued_stop_is_refused_by_soft_preentry_decision() {
        use carrick_guest_arch::carrier_capabilities::JobControl;

        for (stop, process_directed) in [
            (carrick_abi::LINUX_SIGSTOP, false),
            (carrick_abi::LINUX_SIGTTIN, true),
        ] {
            let dispatcher = SyscallDispatcher::new();
            let context = dispatcher
                .capture_one_task_context()
                .expect("capture root KernelContext");
            let tid = context.thread().registry_id();

            // Discarded signals alone never end the run.
            dispatcher.mark_signal_pending(&context, tid, carrick_abi::LINUX_SIGCONT);
            dispatcher.mark_signal_pending(&context, tid, carrick_abi::LINUX_SIGCHLD);
            assert_eq!(
                default_signal_death(&dispatcher, &context, JobControl::Refused),
                Ok(None),
                "SIGCONT and default-ignore signals are discarded before re-entry"
            );

            dispatcher.mark_signal_pending(&context, tid, carrick_abi::LINUX_SIGCHLD);
            if process_directed {
                dispatcher.mark_process_signal_pending(&context, stop);
            } else {
                dispatcher.mark_signal_pending(&context, tid, stop);
            }
            let verdict = default_signal_death(&dispatcher, &context, JobControl::Refused);
            let error = verdict.expect_err(
                "a kernel-queued stop under JobControl::Refused must end the run before re-entry",
            );
            assert!(
                error.contains(&format!("pending stop signal {stop}")) && error.contains("Refused"),
                "the refusal names the stop and the job-control row: {error}"
            );
            assert_eq!(
                dispatcher.take_deliverable_pending(&context, tid),
                None,
                "the stop was consumed by the decision, not left for re-entry"
            );
        }
    }

    #[test]
    fn soft_signal_glue_binds_pump_wake_without_refusal() {
        let _lock = SOFT_SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        carrick_signal_linux::clear_proc_pending();
        carrick_signal_linux::clear_thread_pending();
        let _guard = SoftSignalGuard;

        #[cfg(not(target_os = "macos"))]
        let _binding = carrick_hal::signal_pump::bind_pump_wake::<SoftSignalGlue>(Arc::new(|| {}));
        SoftSignalGlue::install_kick_handler();
        SoftSignalGlue::poke();
        assert_eq!(SoftSignalGlue::host_to_linux(15), 15);
        assert_eq!(SoftSignalGlue::linux_to_host(15), 15);
    }

    /// #4078 C3: `boot_soft_root` applies `SoftSingleProcessConfig::stdio`
    /// using the same `StdioMode` type as `carrick run`:
    /// - `Captured` (default) buffers fd 1/2 in `dispatcher.stdout()` / `stderr()`.
    /// - `Inherit` writes directly to inherited host fds, leaving the capture
    ///   buffers empty so `carrick debug soft-run` streams output live.
    /// - `Piped` is refused cleanly without poisoning `SoftCarrierLease`.
    #[test]
    fn boot_soft_root_applies_stdio_mode_and_refuses_piped() {
        use carrick_kernel::compat::SyscallArgs;
        use carrick_kernel::dispatch::{LinearMemory, StdioMode};

        let _guard = SOFT_SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let elf = minimal_soft_aarch64_elf();

        // 1. Negative witness: `Piped` is refused before acquiring the lease.
        let mut piped = SoftSingleProcessConfig::new(&elf, "/soft-stdio-piped");
        piped.stdio = StdioMode::Piped;
        let err = boot_soft_root(&piped, BootOnlySoftExecutor)
            .err()
            .expect("boot_soft_root must refuse StdioMode::Piped without a caller sink");
        assert!(
            err.contains("StdioMode::Piped"),
            "refusal must name StdioMode::Piped, got: {err}"
        );

        // 2. Default `Captured`: fd 1/2 writes land in dispatcher capture buffers.
        {
            let captured = SoftSingleProcessConfig::new(&elf, "/soft-stdio-captured");
            assert_eq!(captured.stdio, StdioMode::Captured);
            let mut carrier = boot_soft_root(&captured, BootOnlySoftExecutor)
                .expect("boot soft root in Captured mode")
                .into_carrier();
            {
                let SoftRootView {
                    context,
                    dispatcher,
                    ..
                } = carrier.root_view().expect("root view");
                let mut dispatcher = dispatcher.lock().expect("lock dispatcher");
                let mut memory = LinearMemory::new(0x4000, vec![0; 0x100]);
                memory.write_bytes(0x4000, b"CAP\n").expect("write stdout");
                memory.write_bytes(0x4040, b"CER\n").expect("write stderr");
                let reporter = CompatReporter::default();
                assert_eq!(
                    dispatcher
                        .dispatch(
                            context,
                            SyscallRequest::new(
                                carrick_abi::syscall::nr::WRITE.raw(),
                                SyscallArgs::from([1, 0x4000, 4, 0, 0, 0]),
                            ),
                            &mut memory,
                            &reporter,
                        )
                        .expect("dispatch write(1)"),
                    DispatchOutcome::Returned { value: 4 }
                );
                assert_eq!(
                    dispatcher
                        .dispatch(
                            context,
                            SyscallRequest::new(
                                carrick_abi::syscall::nr::WRITE.raw(),
                                SyscallArgs::from([2, 0x4040, 4, 0, 0, 0]),
                            ),
                            &mut memory,
                            &reporter,
                        )
                        .expect("dispatch write(2)"),
                    DispatchOutcome::Returned { value: 4 }
                );
                assert_eq!(dispatcher.stdout(), b"CAP\n");
                assert_eq!(dispatcher.stderr(), b"CER\n");
            }
            carrier.retire().expect("retire carrier");
        }

        // 3. `Inherit`: fd 1/2 writes stream directly and leave capture buffers empty.
        {
            let mut inherited = SoftSingleProcessConfig::new(&elf, "/soft-stdio-inherit");
            inherited.stdio = StdioMode::Inherit;
            let mut carrier = boot_soft_root(&inherited, BootOnlySoftExecutor)
                .expect("boot soft root in Inherit mode")
                .into_carrier();
            {
                let SoftRootView {
                    context,
                    dispatcher,
                    ..
                } = carrier.root_view().expect("root view");
                let mut dispatcher = dispatcher.lock().expect("lock dispatcher");
                let mut memory = LinearMemory::new(0x4000, vec![0; 0x100]);
                memory.write_bytes(0x4000, b"INH\n").expect("write stdout");
                memory.write_bytes(0x4040, b"IER\n").expect("write stderr");
                let reporter = CompatReporter::default();
                assert_eq!(
                    dispatcher
                        .dispatch(
                            context,
                            SyscallRequest::new(
                                carrick_abi::syscall::nr::WRITE.raw(),
                                SyscallArgs::from([1, 0x4000, 4, 0, 0, 0]),
                            ),
                            &mut memory,
                            &reporter,
                        )
                        .expect("dispatch write(1)"),
                    DispatchOutcome::Returned { value: 4 }
                );
                assert_eq!(
                    dispatcher
                        .dispatch(
                            context,
                            SyscallRequest::new(
                                carrick_abi::syscall::nr::WRITE.raw(),
                                SyscallArgs::from([2, 0x4040, 4, 0, 0, 0]),
                            ),
                            &mut memory,
                            &reporter,
                        )
                        .expect("dispatch write(2)"),
                    DispatchOutcome::Returned { value: 4 }
                );
                assert!(
                    dispatcher.stdout().is_empty(),
                    "StdioMode::Inherit must stream stdout directly, not buffer into dispatcher.stdout()"
                );
                assert!(
                    dispatcher.stderr().is_empty(),
                    "StdioMode::Inherit must stream stderr directly, not buffer into dispatcher.stderr()"
                );
            }
            carrier.retire().expect("retire carrier");
        }
    }

    /// #4164: `SoftZone::settle_idle_host_work` runs on parked/requeued/idle
    /// exits where no forwarded syscall is pending. If EL1 left
    /// `served_with_work` armed from an earlier ring-served syscall that exited
    /// with pending host work, settling idle host work must consume that
    /// `ServedBoundary` through `settle_el1_boundary_for` so the next forwarded
    /// syscall (`getrandom(b.ptr, 256, 0)`) does not falsely take `Completed`
    /// and return `raw.args[0]` (`b.ptr`) as its byte count.
    #[test]
    fn soft_zone_settle_idle_host_work_clears_stale_served_boundary() {
        let (_guard, mut carrier) = boot_fork_stock_witness("/soft-idle-served-boundary");
        carrier.start_zone().expect("start the root's zone");
        let region = carrick_el1_abi::get_el1_region_host_ptr();
        assert_ne!(region, 0, "booted soft carrier must publish the EL1 region");
        // SAFETY: `boot_fork_stock_witness` + `start_zone` keep the EL1 region
        // mapped for the lifetime of `carrier`, and slot 0 lies within the
        // `CurrentTask` table.
        let current_task = unsafe {
            &*((region
                + carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
                + SOFT_ZONE_SLOT.index() * core::mem::size_of::<carrick_el1_abi::CurrentTask>())
                as *const carrick_el1_abi::CurrentTask)
        };
        current_task.linux.record_completed_with_work();
        current_task.linux.mark_pending_host_work();

        {
            let zone = carrier.zone.as_ref().expect("the root's zone");
            let dispatcher = carrier
                .dispatcher
                .as_ref()
                .expect("the root's dispatcher")
                .lock()
                .expect("lock soft dispatcher");
            zone.settle_idle_host_work(&dispatcher);
        }

        assert_eq!(
            carrick_el1_abi::take_served_boundary(SOFT_ZONE_SLOT.index()),
            None,
            "SoftZone::settle_idle_host_work must consume any stale ServedBoundary"
        );
        assert!(
            !current_task.linux.has_pending_host_work(),
            "SoftZone::settle_idle_host_work must clear pending host work"
        );
        carrier.retire().expect("retire carrier");
    }

    /// #4102 L6a-2: an AArch64 EL1 fork (`fork_table_window`) requires the
    /// parent's published stage-1 root (`TTBR0 & PA`) to lie inside
    /// `AARCH64_STAGE1_TABLE_POOL_BASE`, disjoint from the fork stock's arenas.
    /// Production `boot_soft_root` relocates the bootstrap image into a pool
    /// slot and maps `AARCH64_STAGE1_TABLES_ALIAS_BASE` to it before the zone
    /// binds the root address space.
    #[test]
    fn soft_boot_relocates_root_stage1_tables_into_table_pool_outside_fork_stock() {
        use carrick_hal::fork_stock::frame_venue::ForkFrameVenue as _;
        let (_guard, mut carrier) = boot_fork_stock_witness("/soft-root-pool-slot");
        carrier.start_zone().expect("start the root's zone");
        let ttbr0 = carrier.zone.as_ref().expect("the root's zone").root_ttbr0();
        let root_pa = ttbr0 & carrick_sched_core::AARCH64_ROOT_ADDRESS_MASK;
        let pool_base = carrick_el1_abi::AARCH64_STAGE1_TABLE_POOL_BASE;
        let pool_end = pool_base + carrick_el1_abi::AARCH64_STAGE1_TABLE_POOL_SIZE;
        let arena = carrick_aarch64::stage1_authority::STAGE1_TABLE_ARENA_SIZE;
        let engine = carrier.engine.as_ref().expect("booted engine");
        let fork_arenas = carrick_aarch64::Aarch64Vmm::native_fork_table_arenas(engine.vm()) as u64;
        assert!(
            root_pa >= pool_base + fork_arenas * arena && root_pa + arena <= pool_end,
            "root stage-1 table {root_pa:#x} must lie in the stage-1 table pool after the {fork_arenas} fork-stock arenas ({:#x}..{pool_end:#x})",
            pool_base + fork_arenas * arena,
        );
        assert_eq!(
            root_pa % arena,
            0,
            "root stage-1 pool slot {root_pa:#x} must be 2 MiB aligned"
        );
        engine.vm().with_fork_stock(|stock, stage2, _| {
            assert!(
                stage2
                    .frame_host(carrick_guest_arch::FrameGpa::new(root_pa), arena as usize)
                    .is_some(),
                "root stage-1 pool slot {root_pa:#x} must be backed read-write in SoftStage2"
            );
            assert!(
                stock
                    .table_stock()
                    .iter()
                    .all(|page| page.address().raw() < root_pa
                        || page.address().raw() >= root_pa + arena),
                "root stage-1 pool slot {root_pa:#x} overlaps fork stock"
            );
        });
    }

    /// #4145 Child 2 `clone(220)` spin witness: once the root performs a guest
    /// COW write after fork, `CowGrantPool` holds a COMPLETED record for the
    /// root MM. EL1's next `clone(220)` sees `pool.has_completions_for(mm)` and
    /// posts `ServiceOperation::CarrierWork { demand: CarrierDemand::Work }`.
    /// Production `SoftZone::start()` must install `SoftGuestCowSettlement` so
    /// `settle_carrier_work` settles the completion under exclusion in 1
    /// placement (bounded <= 2, never spinning 610+ times), while preserving
    /// "not now" (`EditorHeld`) when an EL1 editor holds the MM, releasing
    /// unused pool grants on root retirement, and staying inert after carrier
    /// drop.
    #[test]
    fn soft_carrier_work_settles_root_cow_completions_in_bounded_placements() {
        use carrick_el1_abi::service::{
            CarrierDemand, CarrierWorkReply, ServiceBirth, ServiceIdentity, ServiceOperation,
            ServiceOrigin, ServiceRequest,
        };
        use carrick_el1_abi::{
            CowGrantCompletion, CowGrantPurpose, El1MmHandle, EntryThreadGeneration, RecordId,
            RecordRef, ReservationMm, SnapshotGeneration,
        };
        use carrick_kernel::dispatch::mem::el1_reservations::CarrierReservationAccess as _;
        use carrick_kernel::kernel::mm_occupancy::{
            GuestCowSettlement, settle_unsettled_guest_cow,
        };
        use carrick_sched_core::object_wait::OwnerEntry;
        use carrick_sched_core::spaces::notification::{
            SpaceAccess, SpaceReleaseVenue, SpaceWakeDelivery,
        };
        use carrick_sched_core::{EditorHolder, SlotId};

        let (_guard, mut carrier) = boot_fork_stock_witness("/soft-cow-settle");
        carrier.start_zone().expect("start the root's zone");

        let root_ttbr0 = carrier.zone.as_ref().expect("root zone").root_ttbr0();
        let root_mm = carrier
            .context
            .as_ref()
            .expect("root context")
            .shared()
            .mm()
            .id();
        let root_mm_raw = root_mm.raw();
        let retained = carrier
            .engine
            .as_ref()
            .expect("booted engine")
            .vm()
            .retained_metadata()
            .expect("soft retained metadata");
        let settlement = retained
            .guest_cow_settlement()
            .expect("SoftRetainedMetadata::guest_cow_settlement must return Some");

        let fault_va = 0x420000u64;
        let zone = carrick_el1_abi::zone_tables().expect("zone tables");
        let space_idx = zone.spaces.find(root_mm_raw).expect("published root space");
        assert!(zone.spaces.bind_selection(root_mm_raw));
        let root_window = carrick_el1_abi::PortalGrantWindow {
            operation: carrick_el1_abi::PortalOperation {
                carrier: retained.carrier_identity(),
                mm: ReservationMm::new(root_mm_raw).expect("nonzero root mm"),
                incarnation: NonZeroU64::MIN,
                sequence: NonZeroU64::new(1).expect("nonzero seq"),
            },
            mapping_incarnation: carrick_el1_abi::ReservationIncarnation::new(1).unwrap(),
            range: carrick_el1_abi::ReservationRange::new(fault_va, fault_va + GUEST_PAGE_BYTES)
                .unwrap(),
            protection: carrick_el1_abi::ReservationProtection::READ_WRITE,
            fault_page: fault_va,
            host_backing: None,
            fork_sequence: None,
        };
        let region_base = carrick_hal::retained_metadata::RetainedMetadataMapper::region(&retained)
            .expect("retained EL1 region");
        // SAFETY: `retained` keeps the initialized EL1 region mapped; slot 0 is stopped.
        let portal_slots = unsafe {
            &*(region_base
                .as_ptr()
                .add(carrick_el1_abi::EL1_MM_PORTAL_OFFSET as usize)
                .cast::<carrick_el1_abi::MmPortalSlots>())
        };
        assert!(
            portal_slots
                .grant(0)
                .expect("slot 0 grant")
                .publish_cow_fault_selection(1, root_window)
        );
        let supplied = carrier
            .engine
            .as_ref()
            .expect("booted engine")
            .vm()
            .try_serve_root_cow_fault(root_mm_raw, fault_va, root_ttbr0, true)
            .expect("supply soft root COW grants");
        assert_eq!(
            supplied,
            carrick_aarch64::fork_crossing::ArmExcludedOutcome::Served(true)
        );
        assert_eq!(zone.spaces.bound_selections(space_idx), 0);

        let pool =
            carrick_el1_abi::cow_grant_pool_host().expect("booted soft carrier owns CowGrantPool");
        assert!(
            pool.ready(root_mm_raw).next().is_some(),
            "root COW supply must publish ready grants into CowGrantPool"
        );

        let grant = pool
            .claim(root_mm_raw, 0)
            .expect("claim supplied root COW grant");
        assert!(pool.complete(&CowGrantCompletion {
            purpose: CowGrantPurpose::UserWrite,
            grant,
            span_va: fault_va,
            span_len: GUEST_PAGE_BYTES,
            old_ipa: 0x4000_0000,
            new_ipa: grant.physical_ipa,
            tables_linked: 0,
        }));
        assert!(pool.has_completions_for(root_mm_raw));

        let deliver = |_: &carrick_el1_abi::ZoneTables,
                       _: carrick_sched_core::Waker,
                       owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            '_,
            carrick_el1_abi::Aarch64ParkedContext,
        >| {
            let _ = owned.into_parts();
        };
        let access = SpaceAccess::notified(SpaceReleaseVenue {
            zone,
            waker: carrick_sched_core::Waker::Host,
            deliver: SpaceWakeDelivery::Captured(&deliver),
        });
        {
            let _editor = access
                .try_begin_edit(
                    space_idx,
                    root_mm_raw,
                    EditorHolder::from_slot(SlotId::new(1)),
                )
                .expect("acquire contending EL1 editor");
            assert_eq!(
                settle_unsettled_guest_cow(Some(pool), root_mm),
                GuestCowSettlement::EditorHeld,
                "contended EL1 editor must yield EditorHeld"
            );
            assert!(
                pool.has_completions_for(root_mm_raw),
                "contended settlement must leave completion pending"
            );
        }

        let kernel = carrier.kernel.as_ref().expect("booted kernel");
        let task_key = carrier.context.as_ref().expect("root context").task().key();
        // SAFETY: carrier_id, root_mm, and initial incarnation belong to this live
        // booted root space.
        let mm_handle = unsafe {
            El1MmHandle::from_admitted_owner(
                retained.carrier_identity(),
                ReservationMm::new(root_mm_raw).expect("nonzero root mm"),
                NonZeroU64::MIN,
            )
        };
        let request = ServiceRequest {
            identity: ServiceIdentity {
                birth: ServiceBirth {
                    origin: ServiceOrigin::Initial,
                    process: task_key,
                    thread: EntryThreadGeneration::from_raw(1),
                    record: RecordRef {
                        id: RecordId::from_raw(1).expect("record 1"),
                        incarnation: 1,
                    },
                    mm: mm_handle,
                },
                execution: SnapshotGeneration::INITIAL,
                sequence: NonZeroU64::MIN,
            },
            operation: ServiceOperation::CarrierWork {
                entry: OwnerEntry::Syscall,
                demand: CarrierDemand::Work,
            },
            fault_sequence: None,
        };
        let mut placements = 0usize;
        while pool.has_completions_for(root_mm_raw) && placements < 4 {
            placements += 1;
            let reply = carrick_kernel::el1_delegation::settle_carrier_work(
                kernel,
                Some(zone),
                &request,
                None,
            );
            assert_eq!(reply, CarrierWorkReply::Delivered);
        }
        assert!(
            !pool.has_completions_for(root_mm_raw),
            "CarrierWork must settle root COW completions instead of spinning (placements={placements})"
        );
        assert_eq!(placements, 1);

        let grant2 = pool
            .claim(root_mm_raw, 0)
            .expect("claim second root COW grant");
        assert!(pool.complete(&CowGrantCompletion {
            purpose: CowGrantPurpose::UserWrite,
            grant: grant2,
            span_va: fault_va + GUEST_PAGE_BYTES,
            span_len: GUEST_PAGE_BYTES,
            old_ipa: 0x4000_4000,
            new_ipa: grant2.physical_ipa,
            tables_linked: 0,
        }));
        assert!(pool.has_completions_for(root_mm_raw));
        {
            let _exclusion = carrick_kernel::kernel::mm_occupancy::exclude_el1_editor(root_mm)
                .expect("exclude root EL1 editor");
            assert!(
                !pool.has_completions_for(root_mm_raw),
                "exclude_el1_editor must settle pending root COW completions"
            );
        }

        assert!(zone.spaces.bind_selection(root_mm_raw));
        let root_window2 = carrick_el1_abi::PortalGrantWindow {
            operation: carrick_el1_abi::PortalOperation {
                sequence: NonZeroU64::new(2).expect("nonzero seq"),
                ..root_window.operation
            },
            ..root_window
        };
        assert!(
            portal_slots
                .grant(0)
                .expect("slot 0 grant")
                .publish_cow_fault_selection(2, root_window2)
        );
        assert_eq!(
            carrier
                .engine
                .as_ref()
                .expect("booted engine")
                .vm()
                .try_serve_root_cow_fault(root_mm_raw, fault_va, root_ttbr0, true)
                .expect("refill root COW grants before close"),
            carrick_aarch64::fork_crossing::ArmExcludedOutcome::Served(true)
        );
        assert!(
            pool.ready(root_mm_raw).next().is_some(),
            "unused grants remain ready before zone close"
        );
        carrier
            .zone
            .as_mut()
            .expect("root zone")
            .close()
            .expect("close soft zone");
        assert_eq!(
            pool.ready(root_mm_raw).count(),
            0,
            "zone close must release root COW pool records through SoftGuestCowSettlement::release"
        );
        drop(retained);
        carrier.retire().expect("retire soft carrier");
        let fake_spaces = carrick_sched_core::AddressSpaces::new();
        let unpublished = fake_spaces
            .unpublished(root_mm_raw)
            .expect("unpublished exclusion proof");
        settlement.settle(&unpublished);
        settlement.release(&unpublished);
    }

    /// #4145 (run 49746072988): after fork + EL1 guest COW repoints a root
    /// stack/data leaf in the live stage-1 table (`new_ipa != va`), host
    /// `GuestMemory::read_bytes` / `write_bytes` (e.g. a forwarded `write(1, buf, n)`
    /// reading a stack buffer) must walk the live stage-1 table to the active
    /// `new_ipa` instead of reading/writing stale pre-COW memory at identity
    /// `GPA == VA`.
    #[test]
    fn soft_host_guest_memory_follows_live_stage1_cow_repointed_root_page() {
        use carrick_hal::GuestVmBackend as _;
        use carrick_hal::RegAccess as _;

        let (_guard, mut carrier) = boot_fork_stock_witness("/soft-cow-host-rw");
        carrier.start_zone().expect("start the root's zone");

        let root_ttbr0 = carrier.zone.as_ref().expect("root zone").root_ttbr0();
        let root_gpa = root_ttbr0 & carrick_sched_core::AARCH64_ROOT_ADDRESS_MASK;
        let root_mm_raw = carrier
            .context
            .as_ref()
            .expect("root context")
            .shared()
            .mm()
            .id()
            .raw();
        let engine = carrier.engine.as_mut().expect("booted engine");
        let sp = engine.get_reg(carrick_hal::Reg::Sp).expect("read root SP");
        let stack_va = (sp & !0xfff) + 0x140;
        let stack_page = stack_va & !0xfff;

        let retained = engine.vm().retained_metadata().expect("retained metadata");
        let zone = carrick_el1_abi::zone_tables().expect("zone tables");
        assert!(zone.spaces.bind_selection(root_mm_raw));
        let window = carrick_el1_abi::PortalGrantWindow {
            operation: carrick_el1_abi::PortalOperation {
                carrier: carrick_kernel::dispatch::mem::el1_reservations::CarrierReservationAccess::carrier_identity(&retained),
                mm: carrick_el1_abi::ReservationMm::new(root_mm_raw).expect("nonzero root mm"),
                incarnation: NonZeroU64::MIN,
                sequence: NonZeroU64::new(1).expect("nonzero seq"),
            },
            mapping_incarnation: carrick_el1_abi::ReservationIncarnation::new(1).unwrap(),
            range: carrick_el1_abi::ReservationRange::new(stack_page, stack_page + GUEST_PAGE_BYTES)
                .unwrap(),
            protection: carrick_el1_abi::ReservationProtection::READ_WRITE,
            fault_page: stack_page,
            host_backing: None,
            fork_sequence: None,
        };
        let region_base = carrick_hal::retained_metadata::RetainedMetadataMapper::region(&retained)
            .expect("retained EL1 region");
        // SAFETY: `retained` keeps the initialized EL1 region mapped; slot 0 is stopped.
        let portal_slots = unsafe {
            &*(region_base
                .as_ptr()
                .add(carrick_el1_abi::EL1_MM_PORTAL_OFFSET as usize)
                .cast::<carrick_el1_abi::MmPortalSlots>())
        };
        assert!(
            portal_slots
                .grant(0)
                .expect("slot 0 grant")
                .publish_cow_fault_selection(1, window)
        );
        assert_eq!(
            engine
                .vm()
                .try_serve_root_cow_fault(root_mm_raw, stack_va, root_ttbr0, true)
                .expect("supply root COW grant"),
            carrick_aarch64::fork_crossing::ArmExcludedOutcome::Served(true)
        );
        let pool = carrick_el1_abi::cow_grant_pool_host().expect("cow grant pool");
        let grant = pool
            .claim(root_mm_raw, 0)
            .expect("claim root COW grant for repoint");
        let new_page_ipa = grant.physical_ipa;
        assert_ne!(new_page_ipa, stack_page);

        let expected = b"CHILD_STATUS=0x00006500\n";
        let old_zeros = [0u8; 24];
        {
            engine
                .vm()
                .write_gpa(stack_va, &old_zeros)
                .expect("zero old pre-COW stack bytes");
            engine
                .vm()
                .write_gpa(new_page_ipa + 0x140, expected)
                .expect("write post-COW payload into replacement IPA");
            let (entry_gpa, repointed) = engine.vm().with_fork_stock(|_, stage2, _| {
                let mut table_gpa = root_gpa;
                let shifts = [39u64, 30, 21, 12];
                for (level, shift) in shifts.iter().enumerate() {
                    let idx = (stack_page >> shift) & 511;
                    let entry_gpa = table_gpa + idx * 8;
                    let mut desc_bytes = [0u8; 8];
                    stage2
                        .read_gpa_bytes(entry_gpa, &mut desc_bytes)
                        .expect("read stage-1 descriptor");
                    let desc = u64::from_le_bytes(desc_bytes);
                    assert_ne!(desc & 1, 0, "level {level} descriptor must be valid");
                    if level < 3 {
                        assert_eq!(desc & 3, 3, "level {level} must be a table descriptor");
                        table_gpa = desc & 0x0000_FFFF_FFFF_F000;
                    } else {
                        let attrs = desc & !0x0000_FFFF_FFFF_F000;
                        let repointed = (new_page_ipa & 0x0000_FFFF_FFFF_F000) | attrs;
                        return (entry_gpa, repointed);
                    }
                }
                unreachable!()
            });
            engine
                .vm()
                .write_gpa(entry_gpa, &repointed.to_le_bytes())
                .expect("repoint live L3 leaf to COW replacement IPA");
        }

        let got = engine
            .read_bytes(stack_va, expected.len())
            .expect("host GuestMemory::read_bytes on COW-repointed stack page");
        assert_eq!(
            got.as_slice(),
            expected,
            "host read_bytes read stale pre-COW identity page instead of live COW-repointed IPA"
        );

        let host_write = b"HOST_WRITE_AFTER_COW!!!!";
        engine
            .write_bytes(stack_va, host_write)
            .expect("host GuestMemory::write_bytes on COW-repointed stack page");
        engine.vm().with_fork_stock(|_, stage2, _| {
            let mut new_buf = [0u8; 24];
            let mut old_buf = [0u8; 24];
            stage2
                .read_gpa_bytes(new_page_ipa + 0x140, &mut new_buf)
                .expect("read new_page_ipa");
            stage2
                .read_gpa_bytes(stack_va, &mut old_buf)
                .expect("read old identity page");
            assert_eq!(
                &new_buf, host_write,
                "host write must land in replacement IPA"
            );
            assert_eq!(
                &old_buf, &old_zeros,
                "host write must not mutate stale pre-COW page"
            );
        });

        drop(retained);
        carrier.retire().expect("retire soft carrier");
    }

    /// #4145 P0-2: when `owner_fork` splits a mixed parent block, it installs a
    /// parent table drawn from fork stock (`request.parent_tables`), which on
    /// soft boot lies at a GPA STRICTLY BELOW the relocated root slot. If a
    /// subsequent parent COW repoints an L3 leaf inside that fork-stock parent
    /// table, `Aarch64EngineCore::diagnostic_fault_page_tables` +
    /// `syscall_buffer_ipa` must walk into the below-root fork-stock table so
    /// host `GuestMemory::read_bytes` and `write_bytes` hit the replacement IPA
    /// rather than falling back to stale pre-COW identity memory.
    #[test]
    fn soft_host_guest_memory_follows_fork_stock_parent_table_below_root_after_cow() {
        use carrick_hal::GuestVmBackend as _;
        use carrick_hal::RegAccess as _;

        let (_guard, mut carrier) = boot_fork_stock_witness("/soft-cow-parent-table-below-root");
        carrier.start_zone().expect("start the root's zone");

        let root_ttbr0 = carrier.zone.as_ref().expect("root zone").root_ttbr0();
        let root_gpa = root_ttbr0 & carrick_sched_core::AARCH64_ROOT_ADDRESS_MASK;
        let root_mm_raw = carrier
            .context
            .as_ref()
            .expect("root context")
            .shared()
            .mm()
            .id()
            .raw();
        let engine = carrier.engine.as_mut().expect("booted engine");
        let sp = engine.get_reg(carrick_hal::Reg::Sp).expect("read root SP");
        let stack_va = (sp & !0xfff) + 0x180;
        let stack_page = stack_va & !0xfff;

        // Pick a real fork-stock table page STRICTLY BELOW `root_gpa` (as
        // `owner_fork`'s `request.parent_tables` draws on a mixed-block split).
        let fork_stock_l3_gpa = engine.vm().with_fork_stock(|stock, _, _| {
            stock
                .table_stock()
                .iter()
                .map(|p| p.address().raw())
                .find(|&gpa| gpa < root_gpa)
                .expect("fork stock must have table pages below relocated root slot")
        });
        assert!(
            fork_stock_l3_gpa < root_gpa,
            "fork-stock parent table {fork_stock_l3_gpa:#x} must lie below root {root_gpa:#x}"
        );

        // Supply a real COW grant replacement page in SoftStage2.
        let retained = engine.vm().retained_metadata().expect("retained metadata");
        let zone = carrick_el1_abi::zone_tables().expect("zone tables");
        assert!(zone.spaces.bind_selection(root_mm_raw));
        let window = carrick_el1_abi::PortalGrantWindow {
            operation: carrick_el1_abi::PortalOperation {
                carrier: carrick_kernel::dispatch::mem::el1_reservations::CarrierReservationAccess::carrier_identity(&retained),
                mm: carrick_el1_abi::ReservationMm::new(root_mm_raw).expect("nonzero root mm"),
                incarnation: NonZeroU64::MIN,
                sequence: NonZeroU64::new(1).expect("nonzero seq"),
            },
            mapping_incarnation: carrick_el1_abi::ReservationIncarnation::new(1).unwrap(),
            range: carrick_el1_abi::ReservationRange::new(stack_page, stack_page + GUEST_PAGE_BYTES)
                .unwrap(),
            protection: carrick_el1_abi::ReservationProtection::READ_WRITE,
            fault_page: stack_page,
            host_backing: None,
            fork_sequence: None,
        };
        let region_base = carrick_hal::retained_metadata::RetainedMetadataMapper::region(&retained)
            .expect("retained EL1 region");
        // SAFETY: `retained` keeps the initialized EL1 region mapped; slot 0 is stopped.
        let portal_slots = unsafe {
            &*(region_base
                .as_ptr()
                .add(carrick_el1_abi::EL1_MM_PORTAL_OFFSET as usize)
                .cast::<carrick_el1_abi::MmPortalSlots>())
        };
        assert!(
            portal_slots
                .grant(0)
                .expect("slot 0 grant")
                .publish_cow_fault_selection(1, window)
        );
        assert_eq!(
            engine
                .vm()
                .try_serve_root_cow_fault(root_mm_raw, stack_va, root_ttbr0, true)
                .expect("supply root COW grant"),
            carrick_aarch64::fork_crossing::ArmExcludedOutcome::Served(true)
        );
        let pool = carrick_el1_abi::cow_grant_pool_host().expect("cow grant pool");
        let grant = pool
            .claim(root_mm_raw, 0)
            .expect("claim root COW grant for parent-table split repoint");
        let new_page_ipa = grant.physical_ipa;
        assert_ne!(new_page_ipa, stack_page);

        // Relocate the L3 table covering `stack_page` into `fork_stock_l3_gpa`
        // (below `root_gpa`), link the root's L2 descriptor to that fork-stock
        // parent table, and repoint the L3 leaf for `stack_page` to `new_page_ipa`.
        let expected = b"PARENT_SPLIT_COW_DATA_OK";
        let old_stale = [0x5Au8; 24];
        {
            engine
                .vm()
                .write_gpa(stack_va, &old_stale)
                .expect("seed old pre-COW identity bytes");
            engine
                .vm()
                .write_gpa(new_page_ipa + 0x180, expected)
                .expect("write post-COW payload into replacement IPA");
            let (l2_entry_gpa, new_l2_desc, l3_bytes, l3_idx, new_l3_leaf) =
                engine.vm().with_fork_stock(|_, stage2, _| {
                    let mut table_gpa = root_gpa;
                    let shifts = [39u64, 30, 21, 12];
                    let mut l2_entry_gpa = 0u64;
                    let mut l2_attrs = 0u64;
                    for (level, shift) in shifts.iter().enumerate() {
                        let idx = (stack_page >> shift) & 511;
                        let entry_gpa = table_gpa + idx * 8;
                        let mut desc_bytes = [0u8; 8];
                        stage2
                            .read_gpa_bytes(entry_gpa, &mut desc_bytes)
                            .expect("read stage-1 descriptor");
                        let desc = u64::from_le_bytes(desc_bytes);
                        assert_ne!(desc & 1, 0, "level {level} must be valid");
                        if level < 3 {
                            assert_eq!(desc & 3, 3, "level {level} must be a table");
                            if level == 2 {
                                l2_entry_gpa = entry_gpa;
                                l2_attrs = desc & !0x0000_FFFF_FFFF_F000;
                            }
                            table_gpa = desc & 0x0000_FFFF_FFFF_F000;
                        } else {
                            let mut l3_bytes = [0u8; 4096];
                            stage2
                                .read_gpa_bytes(table_gpa, &mut l3_bytes)
                                .expect("copy original L3 table");
                            let leaf_attrs = desc & !0x0000_FFFF_FFFF_F000;
                            let new_l3_leaf = (new_page_ipa & 0x0000_FFFF_FFFF_F000) | leaf_attrs;
                            let new_l2_desc =
                                (fork_stock_l3_gpa & 0x0000_FFFF_FFFF_F000) | l2_attrs;
                            return (
                                l2_entry_gpa,
                                new_l2_desc,
                                l3_bytes,
                                idx as usize,
                                new_l3_leaf,
                            );
                        }
                    }
                    unreachable!()
                });
            let mut moved_l3 = l3_bytes;
            moved_l3[l3_idx * 8..l3_idx * 8 + 8].copy_from_slice(&new_l3_leaf.to_le_bytes());
            engine
                .vm()
                .write_gpa(fork_stock_l3_gpa, &moved_l3)
                .expect("install fork-stock parent L3 table below root");
            engine
                .vm()
                .write_gpa(l2_entry_gpa, &new_l2_desc.to_le_bytes())
                .expect("link root L2 descriptor to below-root fork-stock parent table");
        }

        // Host read_bytes must traverse the below-root fork-stock parent table
        // and read `expected` (never `old_stale`!).
        let got = engine
            .read_bytes(stack_va, expected.len())
            .expect("host GuestMemory::read_bytes through fork-stock parent table");
        assert_eq!(
            got.as_slice(),
            expected,
            "syscall_buffer_ipa missed fork-stock parent table below root and read stale pre-COW bytes"
        );

        // Host write_bytes must land in `new_page_ipa + 0x180`, leaving `old_stale` untouched.
        let host_write = b"HOST_WRITE_VIA_STOCK_L3!";
        engine
            .write_bytes(stack_va, host_write)
            .expect("host GuestMemory::write_bytes through fork-stock parent table");
        engine.vm().with_fork_stock(|_, stage2, _| {
            let mut new_buf = [0u8; 24];
            let mut old_buf = [0u8; 24];
            stage2
                .read_gpa_bytes(new_page_ipa + 0x180, &mut new_buf)
                .expect("read new_page_ipa");
            stage2
                .read_gpa_bytes(stack_va, &mut old_buf)
                .expect("read old identity page");
            assert_eq!(
                &new_buf, host_write,
                "host write through fork-stock parent table must land in replacement IPA"
            );
            assert_eq!(
                &old_buf, &old_stale,
                "host write must not overwrite stale pre-COW identity page"
            );
        });

        drop(retained);
        carrier.retire().expect("retire soft carrier");
    }

    /// P0 #1 witness: `sample_el1_*` read `Counters` through typed `&AtomicU64`
    /// (`with_el1_counters`) while raw `read_gpa` on `EL1_COUNTERS_BASE` fails.
    #[test]
    fn sample_el1_counters_reads_typed_atomics_while_raw_read_gpa_refuses_counters() {
        let (_guard, carrier) = boot_fork_stock_witness("/soft-typed-counters");
        let engine = carrier.engine.as_ref().expect("booted engine");

        // Raw `read_gpa` over `EL1_COUNTERS_BASE` must be refused.
        assert!(
            engine
                .backend()
                .read_gpa(carrick_el1_abi::EL1_COUNTERS_BASE, 8)
                .is_err(),
            "raw read_gpa on HostSharedAbi Counters must be refused"
        );

        // Stamp distinct asymmetric values through typed `&AtomicU64`.
        engine
            .backend()
            .with_el1_counters(|counters| {
                counters.served[64].store(0x8000_0001_0000_0007, Ordering::Release);
                counters.forwarded[64].store(0x0000_0000_0000_0013, Ordering::Release);
                counters.refused[64].store(0x0000_0000_0000_0005, Ordering::Release);
                counters.venue_refused[64].store(0x0000_0000_0000_0002, Ordering::Release);
                counters.lifecycle_declines[0].store(0x0000_0000_0000_0029, Ordering::Release);
                counters.process_entries[0].store(0x0000_0000_0000_003b, Ordering::Release);
            })
            .expect("typed Counters access");

        let served = sample_el1_served(engine);
        assert!(
            served
                .iter()
                .any(|&(nr, _, count)| nr == 64 && count == 0x8000_0001_0000_0007),
            "sample_el1_served must read typed AtomicU64, got {served:?}"
        );
        let enosys = sample_el1_counted_enosys(engine);
        assert!(
            enosys.iter().any(|&(nr, _, count)| nr == 64 && count == 7),
            "sample_el1_counted_enosys must sum refused + venue_refused via typed atomics, got {enosys:?}"
        );
        let declines = sample_el1_lifecycle_declines(engine);
        assert!(
            declines.iter().any(|&(reason, count)| reason
                == carrick_el1_abi::LifecycleDecline::ALL[0]
                && count == 0x29),
            "sample_el1_lifecycle_declines must read typed atomics, got {declines:?}"
        );
        let entries = sample_el1_process_entries(engine);
        assert_eq!(entries[0], 0x3b);
        let routes = sample_el1_routes(engine).expect("sample_el1_routes");
        assert!(routes.served >= 0x8000_0001_0000_0007);
        assert!(routes.forwarded >= 0x13);

        carrier.retire().expect("retire carrier");
    }
    /// #4142: an owed EL1 kick (`Aarch64Vcpu::publish_owed_kick`, raised when
    /// `PreemptionDriver` cancels a vCPU mid-EL1) must still set
    /// `pending_host_work` nonzero so the EL1 return vector and `dispatch_irq`
    /// bounce to the host before EL0 runs, WITHOUT counting as unsettled EL1
    /// syscall return work in `signal_delivery_before_work`. Otherwise a 4 ms
    /// preemption slice firing inside `el0_signal_hook_entry` (~5.5 ms on debug
    /// soft A64) defers `SIGURG` forever and livelocks static Go binaries.
    #[test]
    fn soft_vcpu_publish_owed_kick_bounces_boundary_without_deferring_signal_delivery() {
        use carrick_aarch64::Aarch64Vcpu as _;
        let (_guard, mut carrier) = boot_fork_stock_witness("/soft-owed-kick-signal");
        let engine = carrier.engine.as_mut().expect("booted engine");
        let slot = carrick_el1_abi::SlotId::new(0);
        if let Some(doorbell) = carrick_el1_abi::take_host_work_doorbell(0) {
            doorbell.settled();
        }
        assert!(
            !carrick_el1_abi::peek_pending_host_work(slot),
            "slot 0 starts with clear doorbell"
        );
        engine
            .vcpu_mut()
            .publish_owed_kick()
            .expect("publish owed kick on slot 0");
        assert!(
            carrick_el1_abi::peek_pending_host_work(slot),
            "an owed kick must still trigger the EL1 return host-boundary bounce"
        );
        let ptr = carrick_el1_abi::get_el1_region_host_ptr();
        assert_ne!(ptr, 0, "booted soft root publishes the EL1 region");
        // SAFETY: slot 0's CurrentTask lives in the mapped EL1 region for the
        // lifetime of `carrier`; `LinuxTaskState` reads only atomics.
        let current_task = unsafe {
            &*((ptr + carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize)
                as *const carrick_el1_abi::CurrentTask)
        };
        assert!(
            current_task.linux.has_pending_host_work(),
            "publish_owed_kick must set pending_host_work nonzero so EL1 bounces to the host"
        );
        assert!(
            !current_task.linux.has_owed_return_work(),
            "an owed host kick alone must not mark owed EL1 return work that defers signal delivery"
        );
        let doorbell = carrick_el1_abi::take_host_work_doorbell(0)
            .expect("taking the doorbell clears an owed host kick");
        doorbell.settled();
        assert!(
            !carrick_el1_abi::peek_pending_host_work(slot),
            "settled doorbell leaves slot 0 clear"
        );
        carrier.retire().expect("retire carrier");
    }

    /// Process-directed pending signals enter the native checkpoint only
    /// when the ring's blocked mask admits them.
    #[test]
    fn soft_native_signal_checkpoint_enters_for_process_wide_pending_signal() {
        use carrick_aarch64::Aarch64Vcpu as _;
        let (_guard, mut carrier) = boot_fork_stock_witness("/soft-process-pending");
        let sigusr1 = 1u64 << (carrick_abi::LINUX_SIGUSR1 - 1);
        {
            let SoftRootView {
                engine, context, ..
            } = carrier.root_view().expect("root view");
            let control = context.thread().control_slot();
            let custody = carrick_core::lifecycle::MemberControlCustody::retain(control)
                .expect("retain root control");
            custody.commit_registration();
            custody.commit_native_signal_owner();
            engine
                .vcpu_mut()
                .set_reg(carrick_hal::Reg::Pstate, 0x3c0)
                .expect("set EL0 PSTATE");
            let initial_pc = engine.vcpu().get_reg(carrick_hal::Reg::Pc).expect("get PC");
            let page = context.lifecycle_page();
            page.pending()
                .replace_from_locked_queue(carrick_el1_abi::PendingSignals(sigusr1));
            control.init_blocked(carrick_el1_abi::BlockedMask(sigusr1));
            soft_native_signal_checkpoint(engine, context)
                .expect("checkpoint with blocked process signal");
            assert_eq!(
                engine.vcpu().get_reg(carrick_hal::Reg::Pc).expect("get PC"),
                initial_pc,
                "blocked process-directed signal must not enter EL1 signal hook"
            );
            control.init_blocked(carrick_el1_abi::BlockedMask(0));
            soft_native_signal_checkpoint(engine, context)
                .expect("checkpoint with unblocked process signal");
            assert_eq!(
                engine.vcpu().get_reg(carrick_hal::Reg::Pc).expect("get PC"),
                carrick_mem::memory::el0_signal_hook_entry(),
                "unblocked process-directed signal must enter the EL1 signal hook"
            );
            page.pending()
                .clear(carrick_el1_abi::PendingSignals(sigusr1));
        }
        carrier.retire().expect("retire carrier");
    }
}
